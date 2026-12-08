// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Full PromQL function and aggregation evaluators for `promql-prometheus-3.1.0`
//! and `promql-prometheus-3.13.5` (`plan4` Task 4.4, obligations `D8-2`, `D8-3`, `O6-2`, `O71-1`).

use std::collections::{BTreeMap, HashMap};

use sp_goregex::Mode;
use sp_model::{CounterResetHint, Id, Label, NativeHistogram};

use crate::profile::{PROFILE_PROMQL_3_1_0, PROFILE_PROMQL_3_13_5, Profile};
use crate::promql::ast::{Node, NodeKind, TypedExpr};
use crate::promql::eval::{
    annotation_float, drop_metric_schema_labels, finalize_names, function_diagnostic,
    function_diagnostic_arg, grouping_labels, histogram_input_name, histogram_quantile_reason_key,
    histogram_reason_key, keyed, series_metric_name,
};
use crate::promql::histogram::{
    ClassicBucket, adjusted_hint, histogram_classic_fraction, histogram_classic_quantile,
    histogram_combine_for_profile, histogram_divide_for_profile, histogram_empty_shape,
    histogram_native_fraction, histogram_native_quantile, histogram_native_variance,
    histogram_reset_for_profile, histogram_value_string, interpolate_histogram, kahan_add,
    kahan_sum, openmetrics_float,
};
use crate::promql::lex::decode_raw_bytes_lossless;
use crate::promql::time::range_seconds;
use crate::syntax::{Diagnostic, LanguageError, QueryError, SourceRange};
use crate::value::{
    Account, EvalResult, Evaluation, ResultKind, Sample, Series, add, add_second, compare_labels,
    div, equivalent_histogram, exp2, float_histogram, get_label, go_nan, inherit_metadata,
    label_key, ln, log2, log10, mul, result_bytes, scale_histogram, set_label, sub,
};

pub struct Frame<'a> {
    pub profile: &'a Profile,
    pub evaluation: Evaluation,
    pub time_ns: i64,
    pub project: Id,
    pub account: &'a dyn Account,
    pub window_start: i64,
    pub window_end: i64,
    pub window_range: i64,
    pub window_step: i64,
    pub has_window: bool,
}

fn fn_err(expr: &TypedExpr, code: &str, msg: &str) -> QueryError {
    QueryError::Language(LanguageError::new(code, "execution", expr.node.range, msg))
}

fn fn_series(mut s: Series, point: Sample, drop: bool) -> Series {
    s.samples = vec![point];
    if drop {
        s.drop_name = true;
    }
    s
}

fn fn_label_valid(name: &str, profile_id: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    if profile_id == PROFILE_PROMQL_3_13_5 {
        return true;
    }
    for (idx, c) in name.chars().enumerate() {
        let ok = c == '_' || c.is_ascii_alphabetic() || (idx > 0 && c.is_ascii_digit());
        if !ok {
            return false;
        }
    }
    true
}

/// Matches Go amd64 `math.Sqrt`: hardware `SQRTSD` produces negative canonical quiet NaN
/// `0xfff8000000000000` for negative inputs while preserving existing NaN payloads.
#[inline]
fn go_amd64_sqrt(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    if x < 0.0 {
        return f64::from_bits(0xfff8_0000_0000_0000);
    }
    sp_gofmt::sqrt(x)
}

fn eval_unary_math(name: &str, x: f64) -> Option<f64> {
    let v = match name {
        "abs" => sp_gofmt::abs(x),
        "acos" => sp_gofmt::acos(x),
        "acosh" => sp_gofmt::acosh(x),
        "asin" => sp_gofmt::asin(x),
        "asinh" => sp_gofmt::asinh(x),
        "atan" => sp_gofmt::atan(x),
        "atanh" => sp_gofmt::atanh(x),
        "ceil" => sp_gofmt::ceil(x),
        "cos" => sp_gofmt::cos(x),
        "cosh" => sp_gofmt::cosh(x),
        "deg" => x * 180.0 / core::f64::consts::PI,
        "exp" => sp_gofmt::exp(x),
        "floor" => sp_gofmt::floor(x),
        "ln" => ln(x),
        "log10" => log10(x),
        "log2" => log2(x),
        "rad" => x * core::f64::consts::PI / 180.0,
        "sgn" => {
            if x < 0.0 {
                -1.0
            } else if x > 0.0 {
                1.0
            } else {
                x
            }
        }
        "sin" => sp_gofmt::sin(x),
        "sinh" => sp_gofmt::sinh(x),
        "sqrt" => go_amd64_sqrt(x),
        "tan" => sp_gofmt::tan(x),
        "tanh" => sp_gofmt::tanh(x),
        _ => return None,
    };
    Some(v)
}

fn is_date_fn(name: &str) -> bool {
    matches!(
        name,
        "day_of_month"
            | "day_of_week"
            | "day_of_year"
            | "days_in_month"
            | "hour"
            | "minute"
            | "month"
            | "year"
    )
}

fn civil_from_days_i64(z: i64) -> (i64, u32, u32) {
    let z = i128::from(z) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i128) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + i128::from(m <= 2)) as i64;
    (year, m as u32, d as u32)
}

fn eval_date_fn(name: &str, x: f64) -> f64 {
    // Match Go amd64 `time.Unix(int64(x), 0).UTC()` semantics:
    // 1. `CVTTSD2SI` maps NaN / out-of-range floats to `i64::MIN`.
    // 2. Go `time.Time` wraps `ext = secs + unixToInternal` and `abs = uint64(ext + internalToAbsolute)`.
    let secs: i64 = if x.is_nan() || x < -9223372036854775808.0 || x >= 9223372036854775808.0 {
        i64::MIN
    } else {
        x as i64
    };
    const UNIX_TO_ABSOLUTE_THRESHOLD: i128 = -9_223_372_028_715_321_600;
    let mut eff = i128::from(secs);
    if eff < UNIX_TO_ABSOLUTE_THRESHOLD {
        eff += 1i128 << 64;
    }
    let days = eff.div_euclid(86_400) as i64;
    let sec_of_day = eff.rem_euclid(86_400) as i64;
    let (year, month, day) = civil_from_days_i64(days);
    let hour = sec_of_day / 3600;
    let minute = (sec_of_day % 3600) / 60;
    // Unix epoch 1970-01-01 was Thursday (4); Sunday = 0.
    let weekday = (i128::from(days) + 4).rem_euclid(7) as i64;
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let days_before_month = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let day_of_year =
        days_before_month[(month - 1) as usize] + day as i32 + i32::from(is_leap && month > 2);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => 30,
    };
    match name {
        "day_of_month" => day as f64,
        "day_of_week" => weekday as f64,
        "day_of_year" => day_of_year as f64,
        "days_in_month" => days_in_month as f64,
        "hour" => hour as f64,
        "minute" => minute as f64,
        "month" => month as f64,
        "year" => year as f64,
        _ => go_nan(),
    }
}

fn scratch_reserve(args: &[EvalResult], account: &dyn Account) -> Result<i64, QueryError> {
    let mut n = 256i64;
    for arg in args {
        let size = result_bytes(arg);
        if size < 0 || size > (i64::MAX - n) / 4 {
            return Err(QueryError::fault(sp_model::Fault::from(
                sp_model::Cause::QuotaExceeded,
            )));
        }
        n += size * 4;
    }
    account.reserve(n)?;
    Ok(n)
}

/// Evaluates one PromQL function call.
pub fn eval_function(
    name: &str,
    expr: &TypedExpr,
    args: &[EvalResult],
    f: &Frame<'_>,
) -> Result<(EvalResult, Vec<Diagnostic>), QueryError> {
    f.account.check()?;
    let scratch = scratch_reserve(args, f.account)?;
    let res = eval_function_inner(name, expr, args, f);
    f.account.release(scratch);
    let (mut result, ds) = res?;
    let refs: Vec<&EvalResult> = args.iter().collect();
    inherit_metadata(&mut result, &refs);
    if !f.profile.has_feature("promql-delayed-name-removal") {
        finalize_names(&mut result, f.profile)?;
    }
    Ok((result, ds))
}

fn eval_function_inner(
    name: &str,
    expr: &TypedExpr,
    args: &[EvalResult],
    f: &Frame<'_>,
) -> Result<(EvalResult, Vec<Diagnostic>), QueryError> {
    let scalar_f = |idx: usize| args[idx].scalar.as_ref().map_or(0.0, Sample::as_f64);
    match name {
        "time" => {
            return Ok((
                EvalResult::scalar(Sample::from_f64(f.time_ns, f.time_ns as f64 / 1e9)),
                Vec::new(),
            ));
        }
        "pi" => {
            return Ok((
                EvalResult::scalar(Sample::from_f64(f.time_ns, core::f64::consts::PI)),
                Vec::new(),
            ));
        }
        "start" => {
            let at = if f.evaluation.instant {
                f.evaluation.time_ns
            } else {
                f.evaluation.start_ns
            };
            return Ok((
                EvalResult::scalar(Sample::from_f64(f.time_ns, at as f64 / 1e9)),
                Vec::new(),
            ));
        }
        "end" => {
            let at = if f.evaluation.instant {
                f.evaluation.time_ns
            } else {
                f.evaluation.end_ns
            };
            return Ok((
                EvalResult::scalar(Sample::from_f64(f.time_ns, at as f64 / 1e9)),
                Vec::new(),
            ));
        }
        "step" => {
            return Ok((
                EvalResult::scalar(Sample::from_f64(
                    f.time_ns,
                    f.evaluation.step_ns as f64 / 1e9,
                )),
                Vec::new(),
            ));
        }
        "range" => {
            return Ok((
                EvalResult::scalar(Sample::from_f64(
                    f.time_ns,
                    (f.evaluation.end_ns - f.evaluation.start_ns) as f64 / 1e9,
                )),
                Vec::new(),
            ));
        }
        "min_of" => {
            return Ok((
                EvalResult::scalar(Sample::from_f64(
                    f.time_ns,
                    sp_gofmt::min_f64(scalar_f(0), scalar_f(1)),
                )),
                Vec::new(),
            ));
        }
        "max_of" => {
            return Ok((
                EvalResult::scalar(Sample::from_f64(
                    f.time_ns,
                    sp_gofmt::max_f64(scalar_f(0), scalar_f(1)),
                )),
                Vec::new(),
            ));
        }
        "scalar" => {
            let mut x = go_nan();
            if f.profile.id == PROFILE_PROMQL_3_1_0 {
                if args[0].vector.len() == 1 && !args[0].vector[0].samples.is_empty() {
                    let point = &args[0].vector[0].samples[0];
                    x = if point.histogram.is_some() {
                        0.0
                    } else {
                        point.as_f64()
                    };
                }
                return Ok((
                    EvalResult::scalar(Sample::from_f64(f.time_ns, x)),
                    Vec::new(),
                ));
            }
            let mut count = 0usize;
            for s in &args[0].vector {
                if let Some(p) = s.samples.last()
                    && p.histogram.is_none()
                {
                    count += 1;
                    x = p.as_f64();
                }
            }
            if count != 1 {
                x = go_nan();
            }
            return Ok((
                EvalResult::scalar(Sample::from_f64(f.time_ns, x)),
                Vec::new(),
            ));
        }
        "vector" => {
            let out = EvalResult::vector(vec![Series {
                project: f.project,
                labels: Vec::new(),
                samples: vec![Sample::from_f64(f.time_ns, scalar_f(0))],
                drop_name: false,
            }]);
            return Ok((out, Vec::new()));
        }
        "absent" | "absent_over_time" => {
            let present = if name == "absent" {
                !args[0].vector.is_empty()
            } else {
                args[0].matrix.iter().any(|s| !s.samples.is_empty())
            };
            let mut out = EvalResult::vector(Vec::new());
            if !present {
                out.vector.push(Series {
                    project: f.project,
                    labels: absent_labels(expr),
                    samples: vec![Sample::from_f64(f.time_ns, 1.0)],
                    drop_name: false,
                });
            }
            return Ok((out, Vec::new()));
        }
        "label_join" | "label_replace" => return eval_label_fn(name, expr, args, f),
        "sort" | "sort_desc" | "sort_by_label" | "sort_by_label_desc" => {
            return eval_sort_fn(name, expr, args, f);
        }
        "info" => return eval_info_fn(expr, args, f),
        _ => {}
    }
    if name.starts_with("histogram_") {
        return eval_histogram_fn(name, expr, args, f);
    }
    if let Some(matrix_idx) = args.iter().position(|a| a.kind == ResultKind::Matrix) {
        return eval_range_fn(name, expr, args, matrix_idx, f);
    }

    let input: Vec<Series> = if !args.is_empty() {
        args[0].vector.clone()
    } else if is_date_fn(name) {
        vec![Series {
            project: f.project,
            labels: Vec::new(),
            samples: vec![Sample::from_f64(f.time_ns, f.time_ns as f64 / 1e9)],
            drop_name: false,
        }]
    } else {
        Vec::new()
    };

    let mut out = EvalResult::vector(Vec::new());
    for s in input {
        f.account.check()?;
        let Some(p) = s.samples.last() else {
            continue;
        };
        if name == "timestamp" {
            let sample_time = p.time_ns;
            out.vector.push(fn_series(
                s,
                Sample::from_f64(f.time_ns, sample_time as f64 / 1e9),
                true,
            ));
            continue;
        }
        if p.histogram.is_some() {
            continue;
        }
        let mut x = p.as_f64();
        if let Some(v) = eval_unary_math(name, x) {
            x = v;
        } else if is_date_fn(name) {
            x = eval_date_fn(name, x);
        } else {
            match name {
                "clamp" => {
                    let low = scalar_f(1);
                    let high = scalar_f(2);
                    if low > high {
                        continue;
                    }
                    x = sp_gofmt::max_f64(low, sp_gofmt::min_f64(high, x));
                }
                "clamp_min" => x = sp_gofmt::max_f64(x, scalar_f(1)),
                "clamp_max" => x = sp_gofmt::min_f64(x, scalar_f(1)),
                "round" => {
                    let nearest = if args.len() > 1 { scalar_f(1) } else { 1.0 };
                    let inv = 1.0 / nearest;
                    x = sp_gofmt::floor(x * inv + 0.5) / inv;
                }
                _ => {
                    return Err(fn_err(
                        expr,
                        "function.internal-unbound",
                        "unbound function implementation",
                    ));
                }
            }
        }
        out.vector
            .push(fn_series(s, Sample::from_f64(f.time_ns, x), true));
    }
    Ok((out, Vec::new()))
}

fn absent_labels(expr: &TypedExpr) -> Vec<Label> {
    let Some(mut arg) = expr.node.children.first() else {
        return Vec::new();
    };
    while matches!(arg.kind, NodeKind::Range | NodeKind::Paren) && arg.children.len() == 1 {
        arg = &arg.children[0];
    }
    if arg.kind != NodeKind::Selector {
        return Vec::new();
    }
    let mut labels = Vec::new();
    let mut seen_eq: HashMap<&str, bool> = HashMap::new();
    for m in &arg.matchers {
        if m.name == "__name__" {
            continue;
        }
        if m.op == "=" && !seen_eq.contains_key(m.name.as_str()) {
            labels = set_label(&labels, &m.name, &m.value);
            seen_eq.insert(&m.name, true);
        } else {
            labels = set_label(&labels, &m.name, "");
        }
    }
    labels
}

fn eval_label_fn(
    name: &str,
    expr: &TypedExpr,
    args: &[EvalResult],
    f: &Frame<'_>,
) -> Result<(EvalResult, Vec<Diagnostic>), QueryError> {
    let dest = &args[1].string;
    if !fn_label_valid(dest, &f.profile.id) {
        return Err(fn_err(
            expr,
            "function.invalid-label",
            "invalid destination label name",
        ));
    }
    let compiled = if name == "label_replace" {
        let edition = f.profile.regex_edition()?;
        let pat_raw = decode_raw_bytes_lossless(&args[4].string);
        let mut full_pat = Vec::with_capacity(pat_raw.len() + 7);
        full_pat.extend_from_slice(b"^(?s:");
        full_pat.extend_from_slice(&pat_raw);
        full_pat.extend_from_slice(b")$");
        let re =
            crate::scan::compile_checked_regex(edition, &full_pat, Mode::Search).map_err(|_| {
                fn_err(
                    expr,
                    "function.invalid-regex",
                    "invalid label replacement regex",
                )
            })?;
        Some(re)
    } else {
        None
    };

    let mut out = EvalResult::vector(Vec::new());
    for mut s in args[0].vector.clone() {
        f.account.check()?;
        if name == "label_join" {
            let mut parts = Vec::with_capacity(args.len().saturating_sub(3));
            for arg in &args[3..] {
                if !fn_label_valid(&arg.string, &f.profile.id) {
                    return Err(fn_err(
                        expr,
                        "function.invalid-label",
                        "invalid source label name",
                    ));
                }
                parts.push(get_label(&s.labels, &arg.string).to_owned());
            }
            s.labels = set_label(&s.labels, dest, &parts.join(&args[2].string));
        } else if let Some(re) = &compiled {
            let src_val = get_label(&s.labels, &args[3].string).to_owned();
            if re.is_match_bytes(src_val.as_bytes()) {
                let replaced = re.replace_all(&src_val, &args[2].string);
                s.labels = set_label(&s.labels, dest, &replaced);
            }
        }
        if dest == "__name__" {
            s.drop_name = false;
        }
        out.vector.push(s);
    }
    Ok((out, Vec::new()))
}

fn natural_cmp(mut a: &str, mut b: &str) -> core::cmp::Ordering {
    let orig_a = a;
    let orig_b = b;
    while !a.is_empty() && !b.is_empty() {
        let ab = a.as_bytes()[0];
        let bb = b.as_bytes()[0];
        if ab.is_ascii_digit() && bb.is_ascii_digit() {
            let i = a.bytes().take_while(u8::is_ascii_digit).count();
            let j = b.bytes().take_while(u8::is_ascii_digit).count();
            let x = a[..i].trim_start_matches('0');
            let y = b[..j].trim_start_matches('0');
            match x.len().cmp(&y.len()).then_with(|| x.cmp(y)) {
                core::cmp::Ordering::Equal => {
                    a = &a[i..];
                    b = &b[j..];
                    continue;
                }
                ord => return ord,
            }
        }
        match ab.cmp(&bb) {
            core::cmp::Ordering::Equal => {
                a = &a[1..];
                b = &b[1..];
            }
            ord => return ord,
        }
    }
    a.len().cmp(&b.len()).then_with(|| orig_a.cmp(orig_b))
}

fn eval_sort_fn(
    name: &str,
    expr: &TypedExpr,
    args: &[EvalResult],
    f: &Frame<'_>,
) -> Result<(EvalResult, Vec<Diagnostic>), QueryError> {
    let by_label = name.starts_with("sort_by_label");
    let desc = name.ends_with("desc");
    let mut vec: Vec<Series> = args[0]
        .vector
        .iter()
        .filter(|s| {
            !s.samples.is_empty()
                && (by_label
                    || s.samples[0].histogram.is_none()
                    || f.profile.id == PROFILE_PROMQL_3_1_0)
        })
        .cloned()
        .collect();
    vec.sort_by(|left, right| {
        let ord = if by_label {
            let mut cmp = core::cmp::Ordering::Equal;
            for arg in &args[1..] {
                cmp = natural_cmp(
                    get_label(&left.labels, &arg.string),
                    get_label(&right.labels, &arg.string),
                );
                if cmp != core::cmp::Ordering::Equal {
                    break;
                }
            }
            if cmp == core::cmp::Ordering::Equal {
                compare_labels(&left.labels, &right.labels)
            } else {
                cmp
            }
        } else {
            let a = left.samples[0].as_f64();
            let b = right.samples[0].as_f64();
            if a.is_nan() && b.is_nan() {
                core::cmp::Ordering::Equal
            } else if a.is_nan() {
                core::cmp::Ordering::Less
            } else if b.is_nan() {
                core::cmp::Ordering::Greater
            } else if a < b {
                core::cmp::Ordering::Less
            } else if a > b {
                core::cmp::Ordering::Greater
            } else {
                core::cmp::Ordering::Equal
            }
        };
        if desc { ord.reverse() } else { ord }
    });
    let mut ds = Vec::new();
    if !f.evaluation.instant && f.profile.id == PROFILE_PROMQL_3_13_5 {
        ds.push(function_diagnostic(Some(expr), "SortInRangeQueryWarning"));
    }
    Ok((EvalResult::vector(vec), ds))
}

fn eval_info_fn(
    expr: &TypedExpr,
    args: &[EvalResult],
    f: &Frame<'_>,
) -> Result<(EvalResult, Vec<Diagnostic>), QueryError> {
    if args.len() < 2 {
        return Ok((args[0].clone(), Vec::new()));
    }
    let identity = |s: &Series| -> Vec<u8> {
        let mut key = s.project.as_bytes().to_vec();
        key.extend_from_slice(&label_key(&[
            Label {
                name: "instance".to_owned(),
                value: get_label(&s.labels, "instance").to_owned(),
            },
            Label {
                name: "job".to_owned(),
                value: get_label(&s.labels, "job").to_owned(),
            },
        ]));
        key
    };
    let mut by_id: HashMap<Vec<u8>, Vec<&Series>> = HashMap::new();
    for s in &args[1].vector {
        if s.samples.is_empty() || s.samples[0].histogram.is_some() {
            continue;
        }
        by_id.entry(identity(s)).or_default().push(s);
    }
    let empty_matches = info_empty_matches(expr, f)?;
    let mut out = EvalResult::vector(Vec::new());
    for base in &args[0].vector {
        f.account.check()?;
        let mut selected: BTreeMap<String, &Series> = BTreeMap::new();
        if let Some(cands) = by_id.get(&identity(base)) {
            for &s in cands {
                let name = get_label(&s.labels, "__name__").to_owned();
                if let Some(&old) = selected.get(&name) {
                    if s.samples[0].time_ns == old.samples[0].time_ns {
                        return Err(fn_err(
                            expr,
                            "function.info-series-conflict",
                            "conflicting info series at the same timestamp",
                        ));
                    }
                    if s.samples[0].time_ns > old.samples[0].time_ns {
                        selected.insert(name, s);
                    }
                } else {
                    selected.insert(name, s);
                }
            }
        }
        let mut copied: HashMap<String, String> = HashMap::new();
        let mut labels = base.labels.clone();
        for s in selected.values() {
            for l in &s.labels {
                if matches!(l.name.as_str(), "__name__" | "job" | "instance") {
                    continue;
                }
                if let Some(old) = copied.get(&l.name)
                    && old != &l.value
                {
                    return Err(fn_err(
                        expr,
                        "function.info-label-conflict",
                        "conflicting info data labels",
                    ));
                }
                copied.insert(l.name.clone(), l.value.clone());
                if get_label(&base.labels, &l.name).is_empty() {
                    labels = set_label(&labels, &l.name, &l.value);
                }
            }
        }
        let mut keep = if f.profile.id == PROFILE_PROMQL_3_1_0 {
            !copied.is_empty()
        } else {
            !selected.is_empty()
        };
        if !keep {
            keep = empty_matches;
        }
        if keep {
            let mut s = base.clone();
            s.labels = labels;
            out.vector.push(s);
        }
    }
    Ok((out, Vec::new()))
}

fn info_empty_matches(expr: &TypedExpr, f: &Frame<'_>) -> Result<bool, QueryError> {
    let Some(sel) = expr.node.children.get(1) else {
        return Ok(true);
    };
    let edition = f.profile.regex_edition()?;
    for m in &sel.matchers {
        if m.name == "__name__" {
            continue;
        }
        match m.op.as_str() {
            "=" => {
                if !m.value.is_empty() {
                    return Ok(false);
                }
            }
            "!=" => {
                if m.value.is_empty() {
                    return Ok(false);
                }
            }
            "=~" | "!~" => {
                let pat = decode_raw_bytes_lossless(&m.value);
                let re = crate::scan::compile_checked_regex(edition, &pat, Mode::Label).map_err(
                    |_| {
                        QueryError::language(
                            "matcher.invalid-regex",
                            "syntax",
                            m.range,
                            "invalid regular expression",
                        )
                    },
                )?;
                let matched = re.is_match_bytes(b"");
                if (m.op == "=~" && !matched) || (m.op == "!~" && matched) {
                    return Ok(false);
                }
            }
            _ => {}
        }
    }
    Ok(true)
}

fn eval_histogram_fn(
    name: &str,
    expr: &TypedExpr,
    args: &[EvalResult],
    f: &Frame<'_>,
) -> Result<(EvalResult, Vec<Diagnostic>), QueryError> {
    if name == "histogram_quantiles" {
        let label = &args[1].string;
        if !fn_label_valid(label, PROFILE_PROMQL_3_13_5) {
            return Err(fn_err(
                expr,
                "function.invalid-label",
                "invalid quantile destination label",
            ));
        }
        let mut out = EvalResult::vector(Vec::new());
        let mut ds = Vec::new();
        for (i, quantile) in args[2..].iter().enumerate() {
            let q = quantile.scalar.as_ref().map_or(0.0, Sample::as_f64);
            if q.is_nan() || !(0.0..=1.0).contains(&q) {
                ds.push(keyed(
                    function_diagnostic_arg(Some(expr), "InvalidQuantileWarning", Some(2 + i)),
                    &[&annotation_float(q)],
                ));
            }
            let (r, r_ds) = eval_histogram_one(
                "histogram_quantile",
                expr,
                &[quantile.clone(), args[0].clone()],
                f,
                false,
            )?;
            ds.extend(r_ds);
            for mut s in r.vector {
                s.labels = set_label(&s.labels, label, &openmetrics_float(q));
                out.vector.push(s);
            }
        }
        return Ok((out, ds));
    }
    eval_histogram_one(name, expr, args, f, true)
}

fn eval_histogram_one(
    name: &str,
    expr: &TypedExpr,
    args: &[EvalResult],
    f: &Frame<'_>,
    report_invalid: bool,
) -> Result<(EvalResult, Vec<Diagnostic>), QueryError> {
    let mut out = EvalResult::vector(Vec::new());
    let mut ds = Vec::new();
    let idx = match name {
        "histogram_quantile" => 1,
        "histogram_fraction" => 2,
        _ => 0,
    };
    let is_quantile = name == "histogram_quantile";
    let is_fraction = name == "histogram_fraction";
    if !is_quantile && !is_fraction {
        for s in &args[idx].vector {
            f.account.check()?;
            let Some(p) = s.samples.first() else {
                continue;
            };
            let Some(h) = &p.histogram else {
                continue;
            };
            let view = float_histogram(h);
            let count = f64::from_bits(view.count_bits);
            let sum = f64::from_bits(view.sum_bits);
            let val = match name {
                "histogram_count" => count,
                "histogram_sum" => sum,
                "histogram_avg" => div(sum, count),
                "histogram_stdvar" => histogram_native_variance(h, &f.profile.id),
                "histogram_stddev" => go_amd64_sqrt(histogram_native_variance(h, &f.profile.id)),
                _ => {
                    return Err(fn_err(
                        expr,
                        "function.internal-unbound",
                        "unbound histogram function",
                    ));
                }
            };
            out.vector
                .push(fn_series(s.clone(), Sample::from_f64(f.time_ns, val), true));
        }
        return Ok((out, ds));
    }

    let q = args[0].scalar.as_ref().map_or(0.0, Sample::as_f64);
    if report_invalid && is_quantile && (q.is_nan() || !(0.0..=1.0).contains(&q)) {
        ds.push(keyed(
            function_diagnostic(Some(expr), "InvalidQuantileWarning"),
            &[&annotation_float(q)],
        ));
    }

    struct Group {
        series: Series,
        classic: Vec<ClassicBucket>,
        native: Option<NativeHistogram>,
    }
    let mut groups: HashMap<Vec<u8>, Group> = HashMap::new();
    let mut order: Vec<Vec<u8>> = Vec::new();

    for s in &args[idx].vector {
        f.account.check()?;
        let Some(p) = s.samples.first() else {
            continue;
        };
        let labels = if p.histogram.is_none() {
            if is_fraction && f.profile.id == PROFILE_PROMQL_3_1_0 {
                continue;
            }
            set_label(&s.labels, "le", "")
        } else {
            s.labels.clone()
        };
        let mut key = s.project.as_bytes().to_vec();
        key.extend_from_slice(&label_key(&labels));
        if p.histogram.is_none() {
            let le_str = get_label(&s.labels, "le");
            let Ok(upper) = sp_gofmt::parse_float(le_str) else {
                let mn = histogram_input_name(f.profile, series_metric_name(s));
                ds.push(keyed(
                    function_diagnostic(Some(expr), "BadBucketLabelWarning"),
                    &[le_str, mn],
                ));
                continue;
            };
            let entry = groups.entry(key.clone()).or_insert_with(|| {
                order.push(key);
                let mut base = s.clone();
                base.labels = labels;
                Group {
                    series: base,
                    classic: Vec::new(),
                    native: None,
                }
            });
            entry.classic.push(ClassicBucket {
                upper,
                count: p.as_f64(),
            });
        } else {
            let entry = groups.entry(key.clone()).or_insert_with(|| {
                order.push(key);
                let mut base = s.clone();
                base.labels = labels;
                Group {
                    series: base,
                    classic: Vec::new(),
                    native: None,
                }
            });
            if entry.native.is_some() {
                return Err(fn_err(
                    expr,
                    "result.duplicate-labelset",
                    "duplicate native histogram identity",
                ));
            }
            entry.native = p.histogram.clone();
        }
    }

    for key in &order {
        if let Some(entry) = groups.get(key)
            && entry.native.is_some()
            && !entry.classic.is_empty()
        {
            let mn = histogram_input_name(f.profile, series_metric_name(&entry.series));
            ds.push(keyed(
                function_diagnostic(Some(expr), "MixedClassicNativeHistogramsWarning"),
                &[mn],
            ));
            groups.remove(key);
        }
    }

    for native_pass in [true, false] {
        for key in &order {
            let Some(entry) = groups.get(key) else {
                continue;
            };
            if entry.native.is_some() != native_pass {
                continue;
            }
            let (val, reason) = if let Some(nh) = &entry.native {
                if is_quantile {
                    histogram_native_quantile(q, nh, &f.profile.id)
                } else {
                    let upper = args[1].scalar.as_ref().map_or(0.0, Sample::as_f64);
                    histogram_native_fraction(q, upper, nh, &f.profile.id)
                }
            } else if !entry.classic.is_empty() {
                if is_quantile {
                    let (v, forced) = histogram_classic_quantile(q, entry.classic.clone());
                    let r = if forced {
                        "HistogramQuantileForcedMonotonicityInfo"
                    } else {
                        ""
                    };
                    (v, r)
                } else {
                    let upper = args[1].scalar.as_ref().map_or(0.0, Sample::as_f64);
                    (
                        histogram_classic_fraction(q, upper, entry.classic.clone()),
                        "",
                    )
                }
            } else {
                continue;
            };
            if !reason.is_empty()
                && (f.profile.id == PROFILE_PROMQL_3_13_5
                    || reason == "HistogramQuantileForcedMonotonicityInfo")
            {
                ds.push(histogram_quantile_reason_key(
                    f.profile,
                    function_diagnostic(Some(expr), reason),
                    series_metric_name(&entry.series),
                ));
            }
            out.vector.push(fn_series(
                entry.series.clone(),
                Sample::from_f64(f.time_ns, val),
                true,
            ));
        }
    }
    Ok((out, ds))
}

// ----- Statistical & Range Functions -----------------------------------------

pub fn fn_quantile(q: f64, xs: &mut [f64]) -> f64 {
    if q.is_nan() || xs.is_empty() {
        return go_nan();
    }
    if q < 0.0 {
        return f64::NEG_INFINITY;
    }
    if q > 1.0 {
        return f64::INFINITY;
    }
    // Match Go's `sort.Sort(quantileHeap)` ordering where NaN compares less than everything.
    go_pdq_sort_quantile(xs);
    let rank = q * (xs.len() - 1) as f64;
    let lo = sp_gofmt::floor(rank) as usize;
    let hi = (lo + 1).min(xs.len() - 1);
    let weight = rank - lo as f64;
    add_second(mul(xs[lo], 1.0 - weight), mul(xs[hi], weight))
}

fn go_pdq_sort_quantile(xs: &mut [f64]) {
    // Go's quantileHeap.Less(i, j): `if math.IsNaN(s[i]) { return true }; return s[i] < s[j]`.
    // In Rust, `sort_by` requires a strict weak ordering, so we implement an insertion/heapsort
    // matching `Less` directly (inputs are small-to-medium; for stability/determinism use heapsort
    // or insertion sort).
    let n = xs.len();
    if n <= 1 {
        return;
    }
    // Go `sort.Sort` uses insertion sort for n <= 12, and pdqsort otherwise.
    // Using insertion sort for small slices matches Go's exact NaN payload placement!
    let less = |a: f64, b: f64| -> bool { a.is_nan() || a < b };
    if n <= 12 {
        for i in 1..n {
            let mut j = i;
            while j > 0 && less(xs[j], xs[j - 1]) {
                xs.swap(j, j - 1);
                j -= 1;
            }
        }
    } else {
        // Partition NaNs to the front preserving relative order, then sort non-NaNs.
        let mut nans = Vec::new();
        let mut rest = Vec::with_capacity(n);
        for &v in xs.iter() {
            if v.is_nan() {
                nans.push(v);
            } else {
                rest.push(v);
            }
        }
        rest.sort_by(|a, b| a.total_cmp(b));
        let k = nans.len();
        xs[..k].copy_from_slice(&nans);
        xs[k..].copy_from_slice(&rest);
    }
}

fn kahan_add_over_time_310(sum: f64, comp: f64, x: f64) -> (f64, f64) {
    let next = add(sum, x);
    if next.is_infinite() {
        return (next, 0.0);
    }
    if sum.abs() >= x.abs() {
        (next, add_second(comp, add(sub(sum, next), x)))
    } else {
        (next, add_second(comp, add(sub(x, next), sum)))
    }
}

pub fn fn_mean(xs: &[f64], profile_id: &str, over_time: bool) -> f64 {
    if xs.is_empty() {
        return go_nan();
    }
    if profile_id == PROFILE_PROMQL_3_13_5 {
        return fn_mean_3135(xs);
    }
    fn_mean_310(xs, over_time)
}

fn fn_mean_310(xs: &[f64], over_time: bool) -> f64 {
    let (mut sum, mut mean, mut count, mut comp) = (0.0, 0.0, 0.0, 0.0);
    let mut incremental = false;
    let k_add: fn(f64, f64, f64) -> (f64, f64) = if over_time {
        kahan_add_over_time_310
    } else {
        kahan_add
    };
    let final_add: fn(f64, f64) -> f64 = if over_time { add_second } else { add };
    for &x in xs {
        count += 1.0;
        if !incremental {
            let (next, next_comp) = k_add(sum, comp, x);
            if count == 1.0 || !next.is_infinite() {
                sum = next;
                comp = next_comp;
                continue;
            }
            incremental = true;
            mean = sum / (count - 1.0);
            comp /= count - 1.0;
        }
        if mean.is_infinite() {
            if x.is_infinite() && (mean > 0.0) == (x > 0.0) {
                continue;
            }
            if !x.is_infinite() && !x.is_nan() {
                continue;
            }
        }
        let corrected = add(mean, comp);
        (mean, comp) = k_add(mean, comp, sub(x / count, corrected / count));
    }
    if incremental {
        final_add(mean, comp)
    } else {
        div(final_add(sum, comp), count)
    }
}

fn fn_mean_3135(xs: &[f64]) -> f64 {
    let (mut sum, mut count) = (xs[0], 1.0);
    let (mut mean, mut comp) = (0.0, 0.0);
    let mut incremental = false;
    for (i, &x) in xs[1..].iter().enumerate() {
        count = (i + 2) as f64;
        if !incremental {
            let (next, next_comp) = kahan_add(sum, comp, x);
            if !next.is_infinite() {
                sum = next;
                comp = next_comp;
                continue;
            }
            incremental = true;
            mean = sum / (count - 1.0);
            comp /= count - 1.0;
        }
        let q = (count - 1.0) / count;
        let scaled_mean = q * mean;
        let scaled_comp = q * comp;
        (mean, comp) = kahan_add(scaled_mean, scaled_comp, x / count);
    }
    if incremental {
        add(mean, comp)
    } else {
        add(sum / count, comp / count)
    }
}

fn fn_range_variance(xs: &[f64]) -> f64 {
    let (mut count, mut mean, mut mean_comp, mut m2, mut m2_comp) = (0.0, 0.0, 0.0, 0.0, 0.0);
    for &x in xs {
        count += 1.0;
        let delta = sub(x, add(mean, mean_comp));
        (mean, mean_comp) = kahan_add(mean, mean_comp, div(delta, count));
        (m2, m2_comp) = kahan_add(m2, m2_comp, mul(delta, sub(x, add(mean, mean_comp))));
    }
    div(add(m2, m2_comp), count)
}

fn fn_variance(xs: &[f64]) -> f64 {
    let mut mean = xs[0];
    let mut m2 = if xs[0].is_nan() || xs[0].is_infinite() {
        go_nan()
    } else {
        0.0
    };
    let mut count = 1.0;
    for &x in &xs[1..] {
        count += 1.0;
        let delta = sub(x, mean);
        mean = add_second(mean, div(delta, count));
        m2 = add_second(m2, mul(delta, sub(x, mean)));
    }
    div(m2, count)
}

fn fn_regression(xs: &[Sample], reference: i64) -> (f64, f64) {
    if xs.len() < 2 {
        return (go_nan(), go_nan());
    }
    let first = xs[0].as_f64();
    let mut constant = true;
    let mut sums = [0.0f64; 4];
    let mut comp = [0.0f64; 4];
    for p in xs {
        let x = (p.time_ns - reference) as f64 / 1e9;
        let y = p.as_f64();
        if y != first {
            constant = false;
        }
        (sums[0], comp[0]) = kahan_add(sums[0], comp[0], x);
        (sums[1], comp[1]) = kahan_add(sums[1], comp[1], y);
        (sums[2], comp[2]) = kahan_add(sums[2], comp[2], mul(x, y));
        (sums[3], comp[3]) = kahan_add(sums[3], comp[3], mul(x, x));
    }
    if constant {
        if first.is_infinite() {
            return (go_nan(), go_nan());
        }
        return (0.0, first);
    }
    for i in 0..4 {
        sums[i] = add(sums[i], comp[i]);
    }
    let n = xs.len() as f64;
    let cov_xy = sub(sums[2], div(mul(sums[0], sums[1]), n));
    let var_x = sub(sums[3], div(mul(sums[0], sums[0]), n));
    let slope = div(cov_xy, var_x);
    (slope, sub(div(sums[1], n), div(mul(slope, sums[0]), n)))
}

fn range_extension(expr: &TypedExpr) -> &str {
    for c in &expr.node.children {
        if !c.extension.is_empty() {
            return &c.extension;
        }
    }
    for c in &expr.children {
        if !c.node.extension.is_empty() {
            return &c.node.extension;
        }
    }
    ""
}

fn range_bounds(expr: &TypedExpr, f: &Frame<'_>) -> (i64, i64, String) {
    let ext = range_extension(expr).to_owned();
    if f.has_window {
        return (f.window_start, f.window_end, ext);
    }
    let dur = 5 * 60 * 1_000_000_000i64;
    (f.time_ns - dur, f.time_ns, ext)
}

fn eval_range_fn(
    name: &str,
    expr: &TypedExpr,
    args: &[EvalResult],
    index: usize,
    f: &Frame<'_>,
) -> Result<(EvalResult, Vec<Diagnostic>), QueryError> {
    let mut out = EvalResult::vector(Vec::new());
    let mut ds = Vec::new();
    let (start, end, ext) = range_bounds(expr, f);
    if !ext.is_empty() {
        let allowed = matches!(name, "rate" | "increase" | "delta")
            || (ext == "anchored" && matches!(name, "changes" | "resets"));
        if !allowed {
            return Err(fn_err(
                expr,
                "function.range-extension",
                "range extension is invalid for this function",
            ));
        }
    }
    if name == "double_exponential_smoothing" {
        let sf = args[1].scalar.as_ref().map_or(0.0, Sample::as_f64);
        let tf = args[2].scalar.as_ref().map_or(0.0, Sample::as_f64);
        // Match Prometheus 3.13.5 `if sf <= 0 || sf >= 1 || tf <= 0 || tf >= 1`
        // (NaN comparisons are false, letting NaN factors propagate into sample values).
        if sf <= 0.0 || sf >= 1.0 || tf <= 0.0 || tf >= 1.0 {
            return Err(fn_err(
                expr,
                "function.invalid-parameter",
                "smoothing and trend factors must be between zero and one",
            ));
        }
    }
    if name == "quantile_over_time" {
        let q = args[0].scalar.as_ref().map_or(0.0, Sample::as_f64);
        if q.is_nan() || !(0.0..=1.0).contains(&q) {
            ds.push(keyed(
                function_diagnostic(Some(expr), "InvalidQuantileWarning"),
                &[&annotation_float(q)],
            ));
        }
    }

    for series in &args[index].matrix {
        f.account.check()?;
        let samples = &series.samples;
        if samples.is_empty() {
            continue;
        }
        if !ext.is_empty() {
            let (sample, emit, ext_ds) = if name == "changes" || name == "resets" {
                let (cnt, ok) = eval_anchored_changes(name, samples, start, f);
                (Sample::from_f64(f.time_ns, cnt), ok, Vec::new())
            } else {
                eval_extended_rate(name, expr, series, start, end, &ext, f)
            };
            ds.extend(ext_ds);
            if emit {
                out.vector.push(fn_series(series.clone(), sample, true));
            }
            continue;
        }

        let mut floats = Vec::with_capacity(samples.len());
        let mut xs = Vec::with_capacity(samples.len());
        let mut hist_count = 0usize;
        for p in samples {
            if p.histogram.is_none() {
                floats.push(p.clone());
                xs.push(p.as_f64());
            } else {
                hist_count += 1;
            }
        }
        let mixed = !floats.is_empty() && hist_count > 0;
        let mut emit = true;
        let mut drop = true;
        let mut sample = Sample::from_f64(f.time_ns, 0.0);
        let mut s_ds = Vec::new();

        match name {
            "last_over_time" | "first_over_time" => {
                let p = if name == "first_over_time" {
                    &samples[0]
                } else {
                    samples.last().expect("non-empty")
                };
                sample = p.clone();
                sample.time_ns = f.time_ns;
                drop = false;
            }
            "ts_of_first_over_time" => {
                sample = Sample::from_f64(f.time_ns, samples[0].time_ns as f64 / 1e9);
            }
            "ts_of_last_over_time" => {
                sample = Sample::from_f64(
                    f.time_ns,
                    samples.last().expect("non-empty").time_ns as f64 / 1e9,
                );
            }
            "count_over_time" => {
                sample = Sample::from_f64(f.time_ns, samples.len() as f64);
            }
            "present_over_time" => {
                sample = Sample::from_f64(f.time_ns, 1.0);
            }
            "changes" | "resets" => {
                sample = Sample::from_f64(f.time_ns, count_changes(name, samples, f));
            }
            "sum_over_time" | "avg_over_time" => {
                if mixed {
                    emit = false;
                    s_ds.push(keyed(
                        function_diagnostic(Some(expr), "MixedFloatsHistogramsWarning"),
                        &[series_metric_name(series)],
                    ));
                } else if hist_count > 0 {
                    let mut h = samples[0].histogram.clone().expect("hist");
                    for p in &samples[1..] {
                        let (next_h, reason) = histogram_combine_for_profile(
                            &h,
                            p.histogram.as_ref().expect("hist"),
                            false,
                            &f.profile.id,
                        );
                        if !reason.is_empty() {
                            s_ds.push(histogram_reason_key(
                                function_diagnostic(Some(expr), reason),
                                series_metric_name(series),
                                "aggregation",
                            ));
                            if next_h.is_none()
                                || (reason == "MismatchedCustomBucketsHistogramsInfo"
                                    && f.profile.id == PROFILE_PROMQL_3_1_0)
                            {
                                emit = false;
                                break;
                            }
                        }
                        if let Some(nh) = next_h {
                            h = nh;
                        } else {
                            emit = false;
                            break;
                        }
                    }
                    if emit {
                        if name == "avg_over_time" {
                            h = scale_histogram(&h, 1.0 / samples.len() as f64);
                        }
                        sample = Sample::histogram(f.time_ns, h);
                    }
                } else {
                    let x = if name == "avg_over_time" {
                        fn_mean(&xs, &f.profile.id, true)
                    } else {
                        kahan_sum(&xs)
                    };
                    sample = Sample::from_f64(f.time_ns, x);
                }
            }
            "rate" | "increase" | "delta" | "irate" | "idelta" => {
                let (s_out, ok, r_ds) = eval_rate_fn(name, expr, series, start, end, f);
                sample = s_out;
                emit = ok;
                s_ds = r_ds;
            }
            _ => {
                if floats.is_empty() {
                    emit = false;
                } else {
                    if mixed && f.profile.id == PROFILE_PROMQL_3_13_5 {
                        s_ds.push(keyed(
                            function_diagnostic(Some(expr), "HistogramIgnoredInMixedRangeInfo"),
                            &[series_metric_name(series)],
                        ));
                    }
                    let x = match name {
                        "min_over_time"
                        | "max_over_time"
                        | "ts_of_min_over_time"
                        | "ts_of_max_over_time" => {
                            let is_min = name.contains("min");
                            let is_ts = name.starts_with("ts_of_");
                            let mut chosen = &floats[0];
                            let mut best = chosen.as_f64();
                            for p in &floats[1..] {
                                let y = p.as_f64();
                                let better = best.is_nan()
                                    || (is_min && (y < best || (is_ts && y == best)))
                                    || (!is_min && (y > best || (is_ts && y == best)));
                                if better {
                                    chosen = p;
                                    best = y;
                                }
                            }
                            if is_ts {
                                chosen.time_ns as f64 / 1e9
                            } else {
                                best
                            }
                        }
                        "quantile_over_time" => {
                            let q = args[0].scalar.as_ref().map_or(0.0, Sample::as_f64);
                            let mut buf = xs.clone();
                            fn_quantile(q, &mut buf)
                        }
                        "mad_over_time" => {
                            let mut buf = xs.clone();
                            let median = fn_quantile(0.5, &mut buf);
                            let mut devs: Vec<f64> =
                                xs.iter().map(|&v| sp_gofmt::abs(sub(v, median))).collect();
                            fn_quantile(0.5, &mut devs)
                        }
                        "stdvar_over_time" => fn_range_variance(&xs),
                        "stddev_over_time" => go_amd64_sqrt(fn_range_variance(&xs)),
                        "deriv" | "predict_linear" => {
                            if floats.len() < 2 {
                                emit = false;
                                0.0
                            } else {
                                let reference = if name == "deriv" {
                                    floats[0].time_ns
                                } else {
                                    f.time_ns
                                };
                                let (slope, intercept) = fn_regression(&floats, reference);
                                if name == "predict_linear" {
                                    let dur = args[1].scalar.as_ref().map_or(0.0, Sample::as_f64);
                                    add(mul(slope, dur), intercept)
                                } else {
                                    slope
                                }
                            }
                        }
                        "double_exponential_smoothing" => {
                            if xs.len() < 2 {
                                emit = false;
                                0.0
                            } else {
                                let sf = args[1].scalar.as_ref().map_or(0.0, Sample::as_f64);
                                let tf = args[2].scalar.as_ref().map_or(0.0, Sample::as_f64);
                                let mut s1 = xs[0];
                                let mut b = sub(xs[1], xs[0]);
                                let mut s0 = 0.0;
                                for (i, &xi) in xs.iter().enumerate().skip(1) {
                                    let scaled = mul(sf, xi);
                                    if i > 1 {
                                        b = add(mul(tf, sub(s1, s0)), mul(1.0 - tf, b));
                                    }
                                    let y = mul(1.0 - sf, add(s1, b));
                                    s0 = s1;
                                    s1 = add_second(scaled, y);
                                }
                                s1
                            }
                        }
                        _ => {
                            return Err(fn_err(
                                expr,
                                "function.internal-unbound",
                                "unbound range function implementation",
                            ));
                        }
                    };
                    sample = Sample::from_f64(f.time_ns, x);
                }
            }
        }
        ds.extend(s_ds);
        if emit {
            out.vector.push(fn_series(series.clone(), sample, drop));
        }
    }
    Ok((out, ds))
}

fn start_timestamp_reset(prev: &Sample, curr: &Sample, f: &Frame<'_>) -> bool {
    if f.profile.id != PROFILE_PROMQL_3_13_5 || !f.profile.has_feature("use-start-timestamps") {
        return false;
    }
    let prev_st = prev.start_timestamp_ns.map_or(0, |t| t / 1_000_000);
    let curr_st = curr.start_timestamp_ns.map_or(0, |t| t / 1_000_000);
    let prev_t = prev.time_ns / 1_000_000;
    let curr_t = curr.time_ns / 1_000_000;
    if curr_st == 0 || curr_st > curr_t || curr_st < prev_t {
        return false;
    }
    if curr_st > prev_t {
        return true;
    }
    prev_st != 0 && prev_st <= prev_t
}

fn count_changes(name: &str, samples: &[Sample], f: &Frame<'_>) -> f64 {
    let mut count = 0.0;
    for w in samples.windows(2) {
        let (prev, curr) = (&w[0], &w[1]);
        let changed = if prev.histogram.is_none() != curr.histogram.is_none() {
            true
        } else if prev.histogram.is_none() {
            let (a, b) = (prev.as_f64(), curr.as_f64());
            if name == "resets" {
                b < a || start_timestamp_reset(prev, curr, f)
            } else {
                a != b && !(a.is_nan() && b.is_nan())
            }
        } else {
            let ha = prev.histogram.as_ref().expect("hist");
            let hb = curr.histogram.as_ref().expect("hist");
            if name == "resets" {
                histogram_reset_for_profile(ha, hb, &f.profile.id)
                    || start_timestamp_reset(prev, curr, f)
            } else {
                !equivalent_histogram(ha, hb)
            }
        };
        if changed {
            count += 1.0;
        }
    }
    count
}

fn possible_non_counter_notes(
    expr: &TypedExpr,
    labels: &[Label],
    f: &Frame<'_>,
) -> Vec<Diagnostic> {
    let mn = get_label(labels, "__name__");
    if mn.is_empty() {
        return Vec::new();
    }
    if f.profile.id == PROFILE_PROMQL_3_13_5 && f.profile.has_feature("type-and-unit-labels") {
        let mt = get_label(labels, "__type__");
        if mt != "counter" && mt != "histogram" {
            return vec![keyed(
                function_diagnostic(Some(expr), "PossibleNonCounterLabelInfo"),
                &[mt, mn],
            )];
        }
    } else if !mn.ends_with("_total")
        && !mn.ends_with("_sum")
        && !mn.ends_with("_count")
        && !mn.ends_with("_bucket")
    {
        return vec![keyed(
            function_diagnostic(Some(expr), "PossibleNonCounterInfo"),
            &[mn],
        )];
    }
    Vec::new()
}

fn eval_rate_fn(
    name: &str,
    expr: &TypedExpr,
    s: &Series,
    start: i64,
    end: i64,
    f: &Frame<'_>,
) -> (Sample, bool, Vec<Diagnostic>) {
    let instant = name == "irate" || name == "idelta";
    let counter = matches!(name, "rate" | "increase" | "irate");
    let mut points: Vec<&Sample> = if instant && f.profile.id == PROFILE_PROMQL_3_1_0 {
        s.samples.iter().filter(|p| p.histogram.is_none()).collect()
    } else {
        s.samples.iter().collect()
    };
    if instant && points.len() > 2 {
        points = points[points.len() - 2..].to_vec();
    }
    if points.len() < 2 {
        return (Sample::float(f.time_ns, 0), false, Vec::new());
    }
    let mut ds = Vec::new();
    let first = points[0];
    let last = points[points.len() - 1];
    let is_hist = first.histogram.is_some();
    for &p in &points {
        if p.histogram.is_some() != is_hist {
            return (
                Sample::float(f.time_ns, 0),
                false,
                vec![keyed(
                    function_diagnostic(Some(expr), "MixedFloatsHistogramsWarning"),
                    &[series_metric_name(s)],
                )],
            );
        }
    }
    let span = (last.time_ns - first.time_ns) as f64 / 1e9;
    if span <= 0.0 {
        return (Sample::float(f.time_ns, 0), false, Vec::new());
    }
    let counter_initial;
    let mut result = if is_hist {
        for &p in &points {
            let h = p.histogram.as_ref().expect("hist");
            let id = if counter && h.reset_hint == CounterResetHint::Gauge {
                "NativeHistogramNotCounterWarning"
            } else if !counter && h.reset_hint != CounterResetHint::Gauge {
                "NativeHistogramNotGaugeWarning"
            } else {
                ""
            };
            if !id.is_empty() {
                ds.push(keyed(
                    function_diagnostic(Some(expr), id),
                    &[series_metric_name(s)],
                ));
                break;
            }
        }
        let h0 = points[0].histogram.as_ref().expect("hist");
        let h1 = points[1].histogram.as_ref().expect("hist");
        let mut baseline = h0.clone();
        let mut first_ignored = false;
        if counter
            && f.profile.id == PROFILE_PROMQL_3_13_5
            && (histogram_reset_for_profile(h0, h1, &f.profile.id)
                || start_timestamp_reset(points[0], points[1], f))
        {
            baseline = histogram_empty_shape(h1);
            first_ignored = true;
        }
        counter_initial = f64::from_bits(float_histogram(h0).count_bits);
        let (h_opt, reason) = histogram_combine_for_profile(
            last.histogram.as_ref().expect("hist"),
            &baseline,
            true,
            &f.profile.id,
        );
        if !reason.is_empty() {
            ds.push(histogram_reason_key(
                function_diagnostic(Some(expr), reason),
                series_metric_name(s),
                "subtraction",
            ));
        }
        let Some(mut hist) = h_opt else {
            return (Sample::float(f.time_ns, 0), false, ds);
        };
        if counter {
            for i in 1..points.len() {
                let hp = points[i - 1].histogram.as_ref().expect("hist");
                let hc = points[i].histogram.as_ref().expect("hist");
                if histogram_reset_for_profile(hp, hc, &f.profile.id)
                    || start_timestamp_reset(points[i - 1], points[i], f)
                {
                    if i == 1 && first_ignored {
                        continue;
                    }
                    let (nh, r) = histogram_combine_for_profile(&hist, hp, false, &f.profile.id);
                    if !r.is_empty() {
                        ds.push(histogram_reason_key(
                            function_diagnostic(Some(expr), r),
                            series_metric_name(s),
                            "addition",
                        ));
                    }
                    let Some(next_h) = nh else {
                        return (Sample::float(f.time_ns, 0), false, ds);
                    };
                    hist = next_h;
                }
            }
        }
        let begin = usize::from(first_ignored);
        for &p in &points[begin..] {
            let empty = histogram_empty_shape(p.histogram.as_ref().expect("hist"));
            let (nh, r) = histogram_combine_for_profile(&hist, &empty, false, &f.profile.id);
            if !r.is_empty() {
                ds.push(histogram_reason_key(
                    function_diagnostic(Some(expr), r),
                    series_metric_name(s),
                    "addition",
                ));
            }
            let Some(next_h) = nh else {
                return (Sample::float(f.time_ns, 0), false, ds);
            };
            hist = next_h;
        }
        Sample::histogram(f.time_ns, hist)
    } else {
        counter_initial = first.as_f64();
        let mut change = last.as_f64() - first.as_f64();
        if counter {
            for i in 1..points.len() {
                let prev = points[i - 1].as_f64();
                let curr = points[i].as_f64();
                if curr < prev || start_timestamp_reset(points[i - 1], points[i], f) {
                    if instant {
                        change = curr;
                    } else {
                        change += prev;
                    }
                }
            }
        }
        if counter && !instant {
            ds.extend(possible_non_counter_notes(expr, &s.labels, f));
        }
        Sample::from_f64(f.time_ns, change)
    };

    if instant {
        if name == "irate" {
            if let Some(h) = result.histogram.take() {
                let mut h2 = crate::value::divide_histogram(&h, span);
                h2.reset_hint = CounterResetHint::Gauge;
                result.histogram = Some(h2);
            } else {
                result.float_bits = (result.as_f64() / span).to_bits();
            }
        } else if let Some(ref mut h) = result.histogram {
            h.reset_hint = CounterResetHint::Gauge;
        }
        return (result, true, ds);
    }

    let mut left = (first.time_ns - start) as f64 / 1e9;
    let mut right = (end - last.time_ns) as f64 / 1e9;
    let avg = span / (points.len() - 1) as f64;
    if left >= avg * 1.1 {
        left = avg / 2.0;
    }
    if right >= avg * 1.1 {
        right = avg / 2.0;
    }
    if counter {
        let change = if let Some(h) = &result.histogram {
            f64::from_bits(float_histogram(h).count_bits)
        } else {
            result.as_f64()
        };
        if (!is_hist || f.profile.id == PROFILE_PROMQL_3_13_5)
            && change > 0.0
            && counter_initial >= 0.0
        {
            let to_zero = span * (counter_initial / change);
            if to_zero < left {
                left = to_zero;
            }
        }
    }
    let mut factor = (span + left + right) / span;
    if name == "rate" {
        factor /= range_seconds(end - start);
    }
    if let Some(h) = result.histogram.take() {
        let mut h2 = scale_histogram(&h, factor);
        h2.reset_hint = CounterResetHint::Gauge;
        result.histogram = Some(h2);
    } else {
        result.float_bits = (result.as_f64() * factor).to_bits();
    }
    (result, true, ds)
}

// ----- Extended Range Selectors (`anchored` / `smoothed`) --------------------

pub fn extended_bounds(
    times: &dyn Fn(usize) -> i64,
    n: usize,
    start: i64,
    end: i64,
    smoothed: bool,
) -> (usize, usize) {
    let mut last = n - 1;
    let first_gt = (0..last).position(|i| times(i) > start).unwrap_or(last);
    let first = first_gt.saturating_sub(1);
    if smoothed {
        last = (0..last).position(|i| times(i) >= end).unwrap_or(last);
    }
    (first, last)
}

pub fn interpolate_float(t1: i64, y1: f64, t2: i64, y2: f64, t: i64, counter: bool) -> f64 {
    let y1 = if counter && y2 < y1 { 0.0 } else { y1 };
    y1 + (y2 - y1) * ((t - t1) as f64 / 1e6) / ((t2 - t1) as f64 / 1e6)
}

fn eval_anchored_changes(name: &str, samples: &[Sample], start: i64, f: &Frame<'_>) -> (f64, bool) {
    let mut anchor: Option<usize> = None;
    for (i, p) in samples.iter().enumerate() {
        if p.time_ns <= start {
            anchor = Some(i);
        }
    }
    if anchor == Some(samples.len() - 1) {
        return (0.0, false);
    }
    let begin = anchor.unwrap_or(0);
    (count_changes(name, &samples[begin..], f), true)
}

fn eval_extended_rate(
    name: &str,
    expr: &TypedExpr,
    series: &Series,
    start: i64,
    end: i64,
    ext: &str,
    f: &Frame<'_>,
) -> (Sample, bool, Vec<Diagnostic>) {
    let mut floats = Vec::new();
    let mut histograms = Vec::new();
    for p in &series.samples {
        if p.histogram.is_some() {
            histograms.push(p);
        } else {
            floats.push(p);
        }
    }
    if !floats.is_empty() && !histograms.is_empty() {
        return (
            Sample::float(f.time_ns, 0),
            false,
            vec![function_diagnostic(
                Some(expr),
                "MixedFloatsHistogramsWarning",
            )],
        );
    }
    let smoothed = ext == "smoothed";
    if !histograms.is_empty() {
        return eval_extended_histogram_rate(name, expr, &histograms, start, end, smoothed, f);
    }
    let counter = name != "delta";
    let times = |i: usize| floats[i].time_ns;
    let (mut first, mut last) = extended_bounds(&times, floats.len(), start, end, smoothed);
    if floats[last].time_ns <= start || (smoothed && floats[first].time_ns > end) {
        return (Sample::float(f.time_ns, 0), false, Vec::new());
    }
    let mut left = floats[first].as_f64();
    let mut right = floats[last].as_f64();
    if smoothed && floats[first].time_ns < start {
        left = interpolate_float(
            floats[first].time_ns,
            floats[first].as_f64(),
            floats[first + 1].time_ns,
            floats[first + 1].as_f64(),
            start,
            counter,
        );
    }
    if smoothed && last > 0 && floats[last].time_ns > end {
        right = interpolate_float(
            floats[last - 1].time_ns,
            floats[last - 1].as_f64(),
            floats[last].time_ns,
            floats[last].as_f64(),
            end,
            counter,
        );
    }
    let mut result = right - left;
    if counter {
        if floats[first].time_ns <= start {
            first += 1;
        }
        if floats[last].time_ns >= end {
            if last == 0 {
                // handled below
            } else {
                last -= 1;
            }
        }
        let mut correction = 0.0;
        let mut prev = left;
        if first <= last && floats[last].time_ns < end {
            for p in &floats[first..=last] {
                let v = p.as_f64();
                if v < prev {
                    correction += prev;
                }
                prev = v;
            }
        }
        if right < prev {
            correction += prev;
        }
        result += correction;
    }
    if name == "rate" {
        result /= range_seconds(end - start);
    }
    let notes = if counter {
        possible_non_counter_notes(expr, &series.labels, f)
    } else {
        Vec::new()
    };
    (Sample::from_f64(f.time_ns, result), true, notes)
}

fn eval_extended_histogram_rate(
    name: &str,
    expr: &TypedExpr,
    samples: &[&Sample],
    start: i64,
    end: i64,
    smoothed: bool,
    f: &Frame<'_>,
) -> (Sample, bool, Vec<Diagnostic>) {
    let mut notes = Vec::new();
    let mut note = |id: &str| notes.push(function_diagnostic(Some(expr), id));
    let counter = name != "delta";
    let times = |i: usize| samples[i].time_ns;
    let (first, last) = extended_bounds(&times, samples.len(), start, end, smoothed);
    if times(last) <= start || (smoothed && times(first) > end) {
        return (Sample::float(f.time_ns, 0), false, Vec::new());
    }
    let custom = samples[first].histogram.as_ref().expect("h").schema == -53;
    for &p in &samples[first..=last] {
        let h = p.histogram.as_ref().expect("h");
        if (h.schema == -53) != custom {
            note("MixedExponentialCustomHistogramsWarning");
            return (Sample::float(f.time_ns, 0), false, notes);
        }
        if counter && h.reset_hint == CounterResetHint::Gauge {
            note("NativeHistogramNotCounterWarning");
        }
    }
    let profile_id = f.profile.id.as_str();
    let mut boundary = |i: usize, at: i64, from: Option<usize>| -> Option<NativeHistogram> {
        let Some(other) = from else {
            return Some(samples[i].histogram.clone().expect("h"));
        };
        let (a, b) = if other < i { (other, i) } else { (i, other) };
        let (h_opt, reasons) = interpolate_histogram(
            samples[a],
            times(a),
            samples[b],
            times(b),
            at,
            counter,
            profile_id,
        );
        for r in reasons {
            note(r);
        }
        h_opt
    };
    let left_from = if smoothed && times(first) < start {
        Some(first + 1)
    } else {
        None
    };
    let right_from = if smoothed && last > 0 && times(last) > end {
        Some(last - 1)
    } else {
        None
    };
    let Some(left) = boundary(first, start, left_from) else {
        return (Sample::float(f.time_ns, 0), false, notes);
    };
    let Some(right) = boundary(last, end, right_from) else {
        return (Sample::float(f.time_ns, 0), false, notes);
    };
    if !counter
        && (left.reset_hint != CounterResetHint::Gauge
            || right.reset_hint != CounterResetHint::Gauge)
    {
        note("NativeHistogramNotGaugeWarning");
    }
    let qualify = |r: &str, subtract: bool| -> String {
        if r == "MismatchedCustomBucketsHistogramsInfo" {
            if subtract {
                format!("{r}/subtraction")
            } else {
                format!("{r}/addition")
            }
        } else {
            r.to_owned()
        }
    };
    let (res_opt, r1) = histogram_combine_for_profile(&right, &left, true, profile_id);
    if !r1.is_empty() && r1 != "HistogramCounterResetCollisionWarning" {
        note(&qualify(r1, true));
    }
    let Some(mut result) = res_opt else {
        return (Sample::float(f.time_ns, 0), false, notes);
    };
    result.reset_hint = adjusted_hint(right.reset_hint, left.reset_hint);

    if counter {
        let mut begin = first + 1;
        let mut prev = left.clone();
        if smoothed
            && times(first) < start
            && histogram_reset_for_profile(
                samples[first].histogram.as_ref().expect("h"),
                samples[first + 1].histogram.as_ref().expect("h"),
                profile_id,
            )
        {
            prev = samples[first + 1].histogram.clone().expect("h");
            begin += 1;
        }
        let mut correction: Option<NativeHistogram> = None;
        let mut add_corr = |h: &NativeHistogram, notes: &mut Vec<Diagnostic>| -> bool {
            let Some(curr) = correction.take() else {
                correction = Some(h.clone());
                return true;
            };
            let hint = adjusted_hint(curr.reset_hint, h.reset_hint);
            let (sum_opt, r) = histogram_combine_for_profile(&curr, h, false, profile_id);
            if !r.is_empty() && r != "HistogramCounterResetCollisionWarning" {
                notes.push(function_diagnostic(Some(expr), &qualify(r, false)));
            }
            let Some(mut sum) = sum_opt else {
                return false;
            };
            sum.reset_hint = hint;
            correction = Some(sum);
            true
        };
        if begin <= last {
            for &p in &samples[begin..last] {
                let ph = p.histogram.as_ref().expect("h");
                if histogram_reset_for_profile(&prev, ph, profile_id)
                    && !add_corr(&prev, &mut notes)
                {
                    return (Sample::float(f.time_ns, 0), false, notes);
                }
                prev = ph.clone();
            }
            if histogram_reset_for_profile(&prev, &right, profile_id)
                && !add_corr(&prev, &mut notes)
            {
                return (Sample::float(f.time_ns, 0), false, notes);
            }
        }
        if let Some(corr) = correction {
            let hint = adjusted_hint(result.reset_hint, corr.reset_hint);
            let (sum_opt, r) = histogram_combine_for_profile(&result, &corr, false, profile_id);
            if !r.is_empty() && r != "HistogramCounterResetCollisionWarning" {
                notes.push(function_diagnostic(Some(expr), &qualify(r, false)));
            }
            let Some(mut sum) = sum_opt else {
                return (Sample::float(f.time_ns, 0), false, notes);
            };
            sum.reset_hint = hint;
            result = sum;
        }
    }
    if name == "rate" {
        result = histogram_divide_for_profile(&result, range_seconds(end - start), profile_id);
    }
    result.reset_hint = CounterResetHint::Gauge;
    (Sample::histogram(f.time_ns, result), true, notes)
}

// ----- Aggregations ----------------------------------------------------------

/// Evaluates one grouped PromQL aggregation.
pub fn eval_aggregation(
    name: &str,
    expr: &TypedExpr,
    param: Option<&EvalResult>,
    input: &EvalResult,
    f: &Frame<'_>,
) -> Result<(EvalResult, Vec<Diagnostic>), QueryError> {
    f.account.check()?;
    let mut out = EvalResult::vector(Vec::new());
    let mut ds = Vec::new();
    let mut parameter = 0.0f64;
    if matches!(
        name,
        "topk" | "bottomk" | "limitk" | "limit_ratio" | "quantile"
    ) {
        let Some(p) = param else {
            return Err(fn_err(
                expr,
                "aggregation.parameter-type",
                "aggregation parameter requires scalar",
            ));
        };
        if p.kind != ResultKind::Scalar {
            return Err(fn_err(
                expr,
                "aggregation.parameter-type",
                "aggregation parameter requires scalar",
            ));
        }
        parameter = p.scalar.as_ref().map_or(0.0, Sample::as_f64);
    }
    if name == "count_values" {
        let Some(p) = param else {
            return Err(fn_err(
                expr,
                "aggregation.parameter-type",
                "count_values parameter requires string",
            ));
        };
        if p.kind != ResultKind::String {
            return Err(fn_err(
                expr,
                "aggregation.parameter-type",
                "count_values parameter requires string",
            ));
        }
        if !fn_label_valid(&p.string, &f.profile.id) {
            return Err(fn_err(
                expr,
                "aggregation.invalid-label",
                "invalid count_values label",
            ));
        }
    }
    if matches!(name, "topk" | "bottomk" | "limitk") {
        let mut upper = exp2(63.0);
        if f.profile.id == PROFILE_PROMQL_3_13_5 {
            if parameter < 1.0 {
                return Ok((out, ds));
            }
            upper = f64::from_bits(upper.to_bits() - 1);
        }
        if parameter.is_nan() || parameter < -exp2(63.0) || parameter >= upper {
            return Err(fn_err(
                expr,
                "aggregation.parameter-range",
                "aggregation parameter is outside int64 range",
            ));
        }
        if parameter < 1.0 {
            return Ok((out, ds));
        }
    }
    if name == "limit_ratio" {
        if parameter.is_nan() {
            return Err(fn_err(
                expr,
                "aggregation.parameter-nan",
                "limit ratio cannot be NaN",
            ));
        }
        if !(-1.0..=1.0).contains(&parameter) {
            let capped = sp_gofmt::max_f64(-1.0, sp_gofmt::min_f64(1.0, parameter));
            ds.push(keyed(
                function_diagnostic(Some(expr), "InvalidRatioWarning"),
                &[&annotation_float(parameter), &annotation_float(capped)],
            ));
            parameter = capped;
        }
    }
    if name == "quantile" && (parameter.is_nan() || !(0.0..=1.0).contains(&parameter)) {
        ds.push(keyed(
            function_diagnostic(Some(expr), "InvalidQuantileWarning"),
            &[&annotation_float(parameter)],
        ));
    }
    if input.vector.is_empty() {
        return Ok((out, ds));
    }

    let mut series = Vec::with_capacity(input.vector.len());
    let mut floats = Vec::with_capacity(input.vector.len());
    let mut histograms: Vec<&NativeHistogram> = Vec::new();
    let mut histogram_names: Vec<&str> = Vec::new();
    for s in &input.vector {
        f.account.check()?;
        if s.samples.is_empty() {
            continue;
        }
        if s.project != input.vector[0].project {
            return Err(fn_err(
                expr,
                "aggregation.project-mismatch",
                "aggregation cannot combine projects",
            ));
        }
        series.push(s.clone());
        if let Some(h) = &s.samples[0].histogram {
            histograms.push(h);
            histogram_names.push(series_metric_name(s));
        } else {
            floats.push(s.samples[0].as_f64());
        }
    }
    if series.is_empty() {
        return Ok((out, ds));
    }

    let mut base = series[0].clone();
    base.labels = grouping_labels(
        &series[0].labels,
        expr.node.labels.as_deref().unwrap_or(&[]),
        expr.node.group_without,
    );
    base.drop_name = false;

    match name {
        "topk" | "bottomk" => {
            let mut candidates: Vec<Series> = series
                .into_iter()
                .filter(|s| s.samples[0].histogram.is_none())
                .collect();
            if !histograms.is_empty() {
                ds.push(keyed(
                    function_diagnostic(Some(expr), "HistogramIgnoredInAggregationInfo"),
                    &[name],
                ));
            }
            candidates.sort_by(|a, b| {
                let (x, y) = (a.samples[0].as_f64(), b.samples[0].as_f64());
                match (x.is_nan(), y.is_nan()) {
                    (true, true) => core::cmp::Ordering::Equal,
                    (true, false) => core::cmp::Ordering::Greater,
                    (false, true) => core::cmp::Ordering::Less,
                    (false, false) => {
                        if name == "topk" {
                            y.total_cmp(&x)
                        } else {
                            x.total_cmp(&y)
                        }
                    }
                }
            });
            let k = (parameter as i64).max(0) as usize;
            if k < candidates.len() {
                candidates.truncate(k);
            }
            out.vector = candidates;
            return Ok((out, ds));
        }
        "limitk" => {
            let k = ((parameter as i64).max(0) as usize).min(series.len());
            let mut heap = Vec::with_capacity(k);
            for cand in series.into_iter().take(k) {
                selection_push(&mut heap, cand);
            }
            out.vector = heap;
            return Ok((out, ds));
        }
        "limit_ratio" => {
            if parameter == 0.0 {
                return Ok((out, ds));
            }
            let mut heap = Vec::new();
            for cand in series {
                let offset = label_hash(&cand.labels, &f.profile.id) as f64 / (u64::MAX as f64);
                let keep = (parameter >= 0.0 && offset < parameter)
                    || (parameter < 0.0 && offset >= 1.0 + parameter);
                if keep {
                    selection_push(&mut heap, cand);
                }
            }
            out.vector = heap;
            return Ok((out, ds));
        }
        "count_values" => {
            let dest_label = &param.expect("checked").string;
            let mut counts: HashMap<String, usize> = HashMap::new();
            let mut order: Vec<String> = Vec::new();
            for s in &series {
                let key = value_string(&s.samples[0]);
                if !counts.contains_key(&key) {
                    order.push(key.clone());
                }
                *counts.entry(key).or_insert(0) += 1;
            }
            for key in order {
                let mut s = base.clone();
                s.labels = set_label(&base.labels, dest_label, &key);
                s.samples = vec![Sample::from_f64(f.time_ns, counts[&key] as f64)];
                out.vector.push(s);
            }
            return Ok((out, ds));
        }
        _ => {}
    }

    let mut x = go_nan();
    let mut histogram_out: Option<NativeHistogram> = None;
    match name {
        "group" => x = 1.0,
        "count" => x = series.len() as f64,
        "sum" | "avg" => {
            if !floats.is_empty() && !histograms.is_empty() {
                ds.push(keyed(
                    function_diagnostic(Some(expr), "MixedFloatsHistogramsWarning"),
                    &["aggregation"],
                ));
                return Ok((out, ds));
            }
            if !histograms.is_empty() {
                let mut h = histograms[0].clone();
                for (i, &next) in histograms[1..].iter().enumerate() {
                    let (nh, reason) =
                        histogram_combine_for_profile(&h, next, false, &f.profile.id);
                    if !reason.is_empty() {
                        if reason == "MismatchedCustomBucketsHistogramsInfo"
                            && f.profile.id == PROFILE_PROMQL_3_1_0
                        {
                            ds.push(histogram_reason_key(
                                function_diagnostic(
                                    Some(expr),
                                    "MixedExponentialCustomHistogramsWarning",
                                ),
                                histogram_names[i + 1],
                                "aggregation",
                            ));
                            return Ok((out, ds));
                        }
                        if f.profile.id == PROFILE_PROMQL_3_13_5
                            || reason != "HistogramCounterResetCollisionWarning"
                        {
                            ds.push(histogram_reason_key(
                                function_diagnostic(Some(expr), reason),
                                histogram_names[i + 1],
                                "aggregation",
                            ));
                        }
                        if nh.is_none() {
                            return Ok((out, ds));
                        }
                    }
                    let Some(next_h) = nh else {
                        return Ok((out, ds));
                    };
                    h = next_h;
                }
                if name == "avg" {
                    h = scale_histogram(&h, 1.0 / histograms.len() as f64);
                }
                histogram_out = Some(h);
            } else {
                x = if name == "avg" {
                    fn_mean(&floats, &f.profile.id, false)
                } else {
                    kahan_sum(&floats)
                };
            }
        }
        "min" | "max" => {
            if floats.is_empty() {
                ds.push(keyed(
                    function_diagnostic(Some(expr), "HistogramIgnoredInAggregationInfo"),
                    &[name],
                ));
                return Ok((out, ds));
            }
            x = floats[0];
            for &y in &floats[1..] {
                if x.is_nan() || (name == "min" && y < x) || (name == "max" && y > x) {
                    x = y;
                }
            }
        }
        "stdvar" | "stddev" => {
            if floats.is_empty() {
                ds.push(keyed(
                    function_diagnostic(Some(expr), "HistogramIgnoredInAggregationInfo"),
                    &[name],
                ));
                return Ok((out, ds));
            }
            x = fn_variance(&floats);
            if name == "stddev" {
                x = go_amd64_sqrt(x);
            }
        }
        "quantile" => {
            if floats.is_empty() {
                if !histograms.is_empty() {
                    ds.push(keyed(
                        function_diagnostic(Some(expr), "HistogramIgnoredInAggregationInfo"),
                        &[name],
                    ));
                }
                return Ok((out, ds));
            }
            let mut buf = floats;
            x = fn_quantile(parameter, &mut buf);
        }
        _ => {
            return Err(fn_err(expr, "aggregation.unknown", "unknown aggregation"));
        }
    }
    if !histograms.is_empty() && matches!(name, "min" | "max" | "stddev" | "stdvar" | "quantile") {
        ds.push(keyed(
            function_diagnostic(Some(expr), "HistogramIgnoredInAggregationInfo"),
            &[name],
        ));
    }
    let sample = match histogram_out {
        Some(h) => Sample::histogram(f.time_ns, h),
        None => Sample::from_f64(f.time_ns, x),
    };
    base.samples = vec![sample];
    out.vector.push(base);
    Ok((out, ds))
}

fn value_string(point: &Sample) -> String {
    match &point.histogram {
        None => sp_gofmt::format_float(point.as_f64(), b'f', -1, 64),
        Some(h) => histogram_value_string(h),
    }
}

fn selection_push(heap: &mut Vec<Series>, series: Series) {
    heap.push(series);
    let mut child = heap.len() - 1;
    while child > 0 {
        let parent = (child - 1) / 2;
        let a = heap[child].samples[0].as_f64();
        let b = heap[parent].samples[0].as_f64();
        if !a.is_nan() && !matches!(a.partial_cmp(&b), Some(core::cmp::Ordering::Less)) {
            break;
        }
        heap.swap(parent, child);
        child = parent;
    }
}

/// XXH64 label hash matching Prometheus 3.1.0 (0xff-separated) and 3.13.5 (length-prefixed).
pub fn label_hash(labels: &[Label], profile_id: &str) -> u64 {
    let mut data = Vec::with_capacity(labels.len() * 24);
    if profile_id == PROFILE_PROMQL_3_13_5 {
        let append_str = |buf: &mut Vec<u8>, text: &str| {
            let len = text.len();
            if len < 255 {
                buf.push(len as u8);
            } else {
                buf.push(255);
                buf.push(len as u8);
                buf.push((len >> 8) as u8);
                buf.push((len >> 16) as u8);
            }
            buf.extend_from_slice(text.as_bytes());
        };
        for l in labels {
            append_str(&mut data, &l.name);
            append_str(&mut data, &l.value);
        }
    } else {
        for l in labels {
            data.extend_from_slice(l.name.as_bytes());
            data.push(255);
            data.extend_from_slice(l.value.as_bytes());
            data.push(255);
        }
    }
    xxh64(&data)
}

pub fn xxh64(mut data: &[u8]) -> u64 {
    const P1: u64 = 11_400_714_785_074_694_791;
    const P2: u64 = 14_029_467_366_897_019_727;
    const P3: u64 = 1_609_587_929_392_839_161;
    const P4: u64 = 9_650_029_242_287_828_579;
    const P5: u64 = 2_870_177_450_012_600_261;
    let round = |a: u64, b: u64| {
        a.wrapping_add(b.wrapping_mul(P2))
            .rotate_left(31)
            .wrapping_mul(P1)
    };
    let len = data.len() as u64;
    let mut hash = if data.len() >= 32 {
        let mut v1 = P1.wrapping_add(P2);
        let mut v2 = P2;
        let mut v3 = 0u64;
        let mut v4 = 0u64.wrapping_sub(P1);
        while data.len() >= 32 {
            v1 = round(v1, u64::from_le_bytes(data[0..8].try_into().unwrap()));
            v2 = round(v2, u64::from_le_bytes(data[8..16].try_into().unwrap()));
            v3 = round(v3, u64::from_le_bytes(data[16..24].try_into().unwrap()));
            v4 = round(v4, u64::from_le_bytes(data[24..32].try_into().unwrap()));
            data = &data[32..];
        }
        let mut h = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        for v in [v1, v2, v3, v4] {
            h ^= round(0, v);
            h = h.wrapping_mul(P1).wrapping_add(P4);
        }
        h
    } else {
        P5
    };
    hash = hash.wrapping_add(len);
    while data.len() >= 8 {
        hash ^= round(0, u64::from_le_bytes(data[0..8].try_into().unwrap()));
        hash = hash.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        data = &data[8..];
    }
    if data.len() >= 4 {
        hash ^= (u32::from_le_bytes(data[0..4].try_into().unwrap()) as u64).wrapping_mul(P1);
        hash = hash.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        data = &data[4..];
    }
    for &b in data {
        hash ^= (b as u64).wrapping_mul(P5);
        hash = hash.rotate_left(11).wrapping_mul(P1);
    }
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(P2);
    hash ^= hash >> 29;
    hash = hash.wrapping_mul(P3);
    hash ^= hash >> 32;
    hash
}

/// Keep unused helpers wired cleanly.
#[allow(clippy::type_complexity)]
pub fn _keep_imports(_: (&Node, SourceRange, fn(&[Label], &Profile) -> Vec<Label>)) {
    let _ = drop_metric_schema_labels;
}
