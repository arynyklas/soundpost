// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! LogQL metric range aggregations (`rate`, `rate_counter`, `count_over_time`, `bytes_rate`,
//! `bytes_over_time`, `sum_over_time`, `avg_over_time`, `min_over_time`, `max_over_time`,
//! `stddev_over_time`, `stdvar_over_time`, `quantile_over_time`, `first_over_time`,
//! `last_over_time`, `absent_over_time`) (`D8-4`, `R00-3`).

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use sp_model::{Cause, Cursor, Fault, Id, InvalidReason, Label};

use crate::logql::ast::{CallExpr, Expr, Matcher, RangeExpr};
use crate::logql::labels::{metric_stream_hash_bytes, metric_xxh64};
use crate::logql::order::EntryIterator;
use crate::logql::plan::PipelinePlan;
use crate::logql::typecheck::{check, is_range_name};
use crate::profile::Profile;
use crate::syntax::{QueryError, SourceRange};
use crate::value::{
    Account, EvalResult, ResultKind, Sample, Series, get_label, inherit_metadata, label_key,
    result_bytes, series_bytes,
};

/// Bounds total repetition unfolding steps per query (`O22-1` / `Quota` fault on overflow).
pub const MAX_ACCUMULATOR_REPETITIONS: u64 = 1 << 26;

#[derive(Clone, Debug)]
pub(crate) struct RepetitionBudget {
    pub left: u64,
}

impl RepetitionBudget {
    pub fn new() -> Self {
        Self {
            left: MAX_ACCUMULATOR_REPETITIONS,
        }
    }

    pub fn charge(&mut self, n: u64) -> Result<(), QueryError> {
        if n > self.left {
            self.left = 0;
            return Err(QueryError::Fault(Fault::from(Cause::QuotaExceeded)));
        }
        self.left -= n;
        Ok(())
    }
}

#[derive(Clone)]
pub struct RangePlan {
    pub function: String,
    pub range: RangeExpr,
    pub pipeline: PipelinePlan,
    pub parameter: f64,
    pub grouping: Option<Vec<String>>,
    pub without: bool,
    pub(crate) checked: bool,
}

pub struct Frame<'a> {
    pub time: i64,
    pub profile: Profile,
    pub project: Id,
    pub account: &'a dyn Account,
    pub(crate) budget: Option<&'a mut RepetitionBudget>,
}

#[derive(Clone, Debug)]
pub(crate) struct RangePoint {
    pub at: i64,
    pub v: f64,
    pub n: u64,
    pub hash: u64,
}

struct RangeGroup {
    labels: Vec<Label>,
    points: Vec<RangePoint>,
}

#[derive(Clone)]
pub(crate) struct RangeLabels {
    pub labels: Vec<Label>,
    pub category: String,
}

impl RangeLabels {
    pub fn new(labels: Vec<Label>) -> Self {
        let category = get_label(&labels, "__error__").to_string();
        Self { labels, category }
    }
}

pub(crate) struct RangeRow {
    pub retained: bool,
    pub at: i64,
    pub multiplicity: u64,
    pub labels: Option<Arc<RangeLabels>>,
    pub value: f64,
    pub has_value: bool,
    pub line_len: usize,
    pub hash: u64,
    pub language_error: bool,
    pub bytes: i64,
}

pub(crate) trait RangeRows {
    fn next_row(&mut self) -> Result<Option<RangeRow>, QueryError>;
    fn close(&mut self) -> Result<(), QueryError>;
    fn partial(&self) -> bool;
    fn watermarks(&self) -> Vec<Cursor>;
}

pub(crate) struct IteratorRows<'a> {
    pub input: Box<dyn EntryIterator + 'a>,
    hash_buffer: Vec<u8>,
}

impl<'a> IteratorRows<'a> {
    pub fn new(input: Box<dyn EntryIterator + 'a>) -> Self {
        Self {
            input,
            hash_buffer: Vec::new(),
        }
    }
}

impl<'a> RangeRows for IteratorRows<'a> {
    fn next_row(&mut self) -> Result<Option<RangeRow>, QueryError> {
        let Some(r) = self.input.next_entry()? else {
            return Ok(None);
        };
        if !r.retained {
            return Ok(Some(RangeRow {
                retained: false,
                at: r.entry.timestamp,
                multiplicity: 0,
                labels: None,
                value: 0.0,
                has_value: false,
                line_len: 0,
                hash: 0,
                language_error: false,
                bytes: r.bytes,
            }));
        }
        let hash = if !r.original_stream_labels.is_empty() {
            metric_stream_hash_bytes(&mut self.hash_buffer, &r.original_stream_labels);
            metric_xxh64(&self.hash_buffer)
        } else {
            0
        };
        Ok(Some(RangeRow {
            retained: true,
            at: r.entry.timestamp,
            multiplicity: r.entry.multiplicity,
            labels: Some(Arc::new(RangeLabels::new(r.labels))),
            value: r.unwrapped.unwrap_or(0.0),
            has_value: r.unwrapped.is_some(),
            line_len: r.entry.line.len(),
            hash,
            language_error: !r.entry.language_error.is_empty(),
            bytes: r.bytes,
        }))
    }

    fn close(&mut self) -> Result<(), QueryError> {
        self.input.close()
    }

    fn partial(&self) -> bool {
        self.input.partial()
    }

    fn watermarks(&self) -> Vec<Cursor> {
        self.input.watermarks()
    }
}

/// Evaluates one LogQL range function over an `EntryIterator` on window `(left, right]`.
pub fn evaluate_range<'a>(
    p: &RangePlan,
    input: Box<dyn EntryIterator + 'a>,
    frame: Frame<'a>,
) -> Result<EvalResult, QueryError> {
    let mut rows = IteratorRows::new(input);
    evaluate_range_rows(p, &mut rows, frame)
}

pub(crate) fn evaluate_range_rows(
    p: &RangePlan,
    rows: &mut dyn RangeRows,
    mut frame: Frame<'_>,
) -> Result<EvalResult, QueryError> {
    if p.range.interval < 0 || !is_range_name(&p.function) {
        let _ = rows.close();
        return Err(QueryError::Fault(Fault::from(Cause::Invalid(
            InvalidReason::Batch,
        ))));
    }
    let account = frame.account;
    let mut local_budget = RepetitionBudget::new();
    let budget = frame.budget.as_deref_mut().unwrap_or(&mut local_budget);
    let mut held = 0i64;
    let mut result = EvalResult {
        kind: ResultKind::Vector,
        ..EvalResult::default()
    };

    let eval_res: Result<(), QueryError> = (|| {
        account.check()?;
        if !p.checked {
            let mut args = Vec::new();
            if p.function == "quantile_over_time" {
                args.push(Expr::Literal {
                    span: SourceRange::default(),
                    value: p.parameter,
                });
            }
            args.push(Expr::Range(Box::new(p.range.clone())));
            let call = Expr::Call(CallExpr {
                span: SourceRange::default(),
                name: p.function.clone(),
                args,
                grouping: p.grouping.clone(),
                without: p.without,
            });
            check(&call, &frame.profile)?;
        }
        let right = metric_sub(frame.time, p.range.offset)?;
        let left = metric_sub(right, p.range.interval)?;
        let unwrap = p
            .range
            .log
            .stages
            .iter()
            .rev()
            .find(|s| s.kind == "unwrap")
            .map(|s| s.unwrap_label.as_str())
            .unwrap_or("");

        let mut groups: HashMap<Vec<u8>, RangeGroup> = HashMap::new();
        let mut any_entry = false;

        loop {
            account.check()?;
            let Some(r) = rows.next_row()? else {
                break;
            };
            if !r.retained || r.at <= left || r.at > right {
                account.release(r.bytes);
                continue;
            }
            let Some(ref rl) = r.labels else {
                account.release(r.bytes);
                return Err(QueryError::Fault(Fault::from(Cause::Corrupt)));
            };
            if !rl.category.is_empty() {
                account.release(r.bytes);
                return Err(QueryError::MetricPipeline {
                    category: rl.category.clone(),
                    engine_set: r.language_error,
                });
            }
            if r.multiplicity == 0 {
                account.release(r.bytes);
                return Err(QueryError::Fault(Fault::from(Cause::Corrupt)));
            }
            any_entry = true;
            if p.function == "absent_over_time" {
                account.release(r.bytes);
                continue;
            }

            let mut scratch = 256i64 + (rl.labels.len() as i64) * 64;
            for x in &rl.labels {
                scratch += ((x.name.len() + x.value.len()) as i64) * 2;
            }
            let mut g_labels = rl.labels.clone();
            if !unwrap.is_empty() {
                g_labels =
                    remove_metric_labels(&g_labels, &[unwrap, "__error__", "__error_details__"]);
            }
            if let Some(ref grouping) = p.grouping {
                g_labels = group_labels(&g_labels, grouping, p.without);
            }
            let key = label_key(&g_labels);
            let mut cost = 192i64;
            if !groups.contains_key(&key) {
                cost += (key.len() as i64)
                    + series_bytes(&Series {
                        project: frame.project,
                        labels: g_labels.clone(),
                        samples: Vec::new(),
                        drop_name: false,
                    });
            }
            if let Err(e) = account.reserve(scratch + cost) {
                account.release(r.bytes);
                return Err(QueryError::Fault(e));
            }
            held += scratch + cost;

            let v = if !unwrap.is_empty() {
                if !r.has_value {
                    account.release(r.bytes);
                    return Err(QueryError::Fault(Fault::from(Cause::Corrupt)));
                }
                r.value
            } else if p.function == "bytes_rate" || p.function == "bytes_over_time" {
                r.line_len as f64
            } else {
                1.0
            };

            let grp = groups.entry(key).or_insert_with(|| RangeGroup {
                labels: g_labels,
                points: Vec::new(),
            });
            grp.points.push(RangePoint {
                at: r.at,
                v,
                n: r.multiplicity,
                hash: r.hash,
            });
            account.release(r.bytes + scratch);
            held -= scratch;
        }

        if p.function == "absent_over_time" {
            if !any_entry {
                let labels = absent_labels(&p.range.log.matchers);
                result
                    .vector
                    .push(metric_series(frame.project, labels, frame.time, 1.0));
            }
            return Ok(());
        }

        let mut keys: Vec<Vec<u8>> = groups.keys().cloned().collect();
        keys.sort();
        for k in keys {
            account.check()?;
            let mut g = groups.remove(&k).unwrap();
            // Stable sort by timestamp, then ascending stream hash when both have one.
            g.points.sort_by(|a, b| {
                if a.at != b.at {
                    return a.at.cmp(&b.at);
                }
                if a.hash != 0 && b.hash != 0 {
                    a.hash.cmp(&b.hash)
                } else {
                    Ordering::Equal
                }
            });
            let mut chk = || account.check().map_err(QueryError::Fault);
            if let Some(v) = range_statistic(
                &p.function,
                &mut g.points,
                p.parameter,
                p.range.interval,
                Some(budget),
                &mut chk,
            )? {
                result
                    .vector
                    .push(metric_series(frame.project, g.labels, frame.time, v));
            }
        }
        Ok(())
    })();

    let close_err = rows.close();
    let meta = EvalResult {
        partial: rows.partial(),
        watermarks: rows.watermarks(),
        ..EvalResult::default()
    };
    inherit_metadata(&mut result, &[&meta]);
    account.release(held);
    eval_res?;
    close_err?;
    account.check()?;
    account.reserve(result_bytes(&result))?;
    Ok(result)
}

pub(crate) fn absent_labels(ms: &[Matcher]) -> Vec<Label> {
    let mut out: Vec<Label> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for m in ms {
        if m.name == "__name__" {
            continue;
        }
        if !seen.insert(m.name.as_str()) {
            out.retain(|l| l.name != m.name);
            continue;
        }
        if m.op == "=" {
            out.push(Label {
                name: m.name.clone(),
                value: m.value.clone(),
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

const INVALID_OPERATION_NAN: f64 = f64::from_bits(0xfff8_0000_0000_0000);
const GO_NAN: f64 = f64::from_bits(0x7ff8_0000_0000_0001);

pub(crate) fn next_mean(mean: f64, v: f64, n: u64) -> f64 {
    if n == 1 {
        return v;
    }
    if mean.is_nan() || v.is_nan() {
        return GO_NAN;
    }
    if mean.is_infinite() {
        if v.is_infinite() && mean != v {
            return GO_NAN;
        }
        return mean;
    }
    if v.is_infinite() {
        return v;
    }
    let c = n as f64;
    mean + (v / c - mean / c)
}

pub(crate) fn next_moments(mut mean: f64, m2: f64, v: f64, n: u64) -> (f64, f64) {
    if n == 1 {
        return (v, 0.0);
    }
    if mean.is_nan() || v.is_nan() {
        return (GO_NAN, GO_NAN);
    }
    if mean.is_infinite() {
        if v.is_infinite() && mean != v {
            mean = GO_NAN;
        }
        return (mean, GO_NAN);
    }
    if v.is_infinite() {
        return (v, GO_NAN);
    }
    let c = n as f64;
    let delta = v - mean;
    let mut next = mean + delta / c;
    if delta.is_infinite() {
        next = (mean * ((c - 1.0) / c)) + v / c;
    }
    let prod = delta * (v - next);
    (next, m2 + prod)
}

pub(crate) fn range_statistic(
    name: &str,
    ps: &mut [RangePoint],
    q: f64,
    interval: i64,
    mut budget: Option<&mut RepetitionBudget>,
    check: &mut dyn FnMut() -> Result<(), QueryError>,
) -> Result<Option<f64>, QueryError> {
    if ps.is_empty() {
        return Ok(None);
    }
    check()?;
    if name == "first_over_time" {
        return Ok(Some(ps[0].v));
    }
    if name == "last_over_time" {
        return Ok(Some(ps[ps.len() - 1].v));
    }

    let mut count = 0u64;
    let (mut sum, mut mean, mut m2) = (0.0f64, 0.0f64, 0.0f64);
    let (mut lo, mut hi) = (ps[0].v, ps[0].v);
    let accumulates = matches!(
        name,
        "sum_over_time"
            | "bytes_over_time"
            | "rate"
            | "bytes_rate"
            | "avg_over_time"
            | "stdvar_over_time"
            | "stddev_over_time"
    );

    for (i, p) in ps.iter().enumerate() {
        if i % 1024 == 0 {
            check()?;
        }
        if p.n > u64::MAX - count {
            return Err(QueryError::Fault(Fault::from(Cause::QuotaExceeded)));
        }
        let old = count;
        count += p.n;
        if lo.is_nan() || p.v < lo {
            lo = p.v;
        }
        if hi.is_nan() || p.v > hi {
            hi = p.v;
        }
        if !accumulates {
            continue;
        }
        if !matches!(
            name,
            "sum_over_time" | "bytes_over_time" | "rate" | "bytes_rate"
        ) && let Some(b) = budget.as_deref_mut()
        {
            b.charge(p.n)?;
        }
        for k in 0..p.n {
            if k & 1023 == 1023 {
                check()?;
            }
            match name {
                "sum_over_time" | "bytes_over_time" | "rate" | "bytes_rate" => {
                    if let Some(b) = budget.as_deref_mut() {
                        b.charge(1)?;
                    }
                    let next = sum + p.v;
                    if next == sum || sum.is_nan() {
                        break;
                    }
                    sum = next;
                }
                "avg_over_time" => {
                    mean = next_mean(mean, p.v, old + k + 1);
                }
                _ => {
                    let (nm, nm2) = next_moments(mean, m2, p.v, old + k + 1);
                    mean = nm;
                    m2 = nm2;
                }
            }
        }
    }

    match name {
        "count_over_time" => Ok(Some(count as f64)),
        "sum_over_time" | "bytes_over_time" => Ok(Some(sum)),
        "rate" | "bytes_rate" => Ok(Some(sum / ((interval as f64) / 1e9))),
        "avg_over_time" => Ok(Some(mean)),
        "min_over_time" => Ok(Some(lo)),
        "max_over_time" => Ok(Some(hi)),
        "stdvar_over_time" => {
            if mean.is_infinite() {
                Ok(Some(GO_NAN))
            } else {
                Ok(Some(m2 / (count as f64)))
            }
        }
        "stddev_over_time" => {
            if mean.is_infinite() {
                Ok(Some(GO_NAN))
            } else {
                Ok(Some((m2 / (count as f64)).sqrt()))
            }
        }
        "quantile_over_time" => Ok(Some(weighted_quantile(q, ps, count, check)?)),
        "rate_counter" => {
            if count < 2 {
                return Ok(Some(0.0));
            }
            let first = &ps[0];
            let last = &ps[ps.len() - 1];
            let elapsed = ((last.at - first.at) as f64) / 1000.0;
            if elapsed <= 0.0 {
                return Ok(Some(INVALID_OPERATION_NAN));
            }
            let mut increase = last.v - first.v;
            let mut previous = first.v;
            for (i, p) in ps[1..].iter().enumerate() {
                if i % 1024 == 0 {
                    check()?;
                }
                if p.v < previous {
                    increase += previous;
                }
                previous = p.v;
            }
            let mut to_start = ((interval / 1_000_000) as f64) / 1000.0;
            let spacing = elapsed / ((count - 1) as f64);
            if increase > 0.0 && first.v >= 0.0 {
                let to_zero = elapsed * (first.v / increase);
                if to_zero < to_start {
                    to_start = to_zero;
                }
            }
            let threshold = spacing * 1.1;
            if to_start >= threshold {
                to_start = spacing / 2.0;
            }
            let factor = (elapsed + to_start) / elapsed;
            Ok(Some(increase * factor / ((interval as f64) / 1e9)))
        }
        _ => Err(QueryError::Fault(Fault::from(Cause::Invalid(
            InvalidReason::Batch,
        )))),
    }
}

fn weighted_quantile(
    q: f64,
    ps: &mut [RangePoint],
    count: u64,
    check: &mut dyn FnMut() -> Result<(), QueryError>,
) -> Result<f64, QueryError> {
    if q.is_nan() {
        return Ok(GO_NAN);
    }
    if q < 0.0 {
        return Ok(f64::NEG_INFINITY);
    }
    if q > 1.0 {
        return Ok(f64::INFINITY);
    }
    ps.sort_by(|a, b| {
        if a.v.is_nan() {
            if b.v.is_nan() {
                Ordering::Equal
            } else {
                Ordering::Less
            }
        } else if b.v.is_nan() {
            Ordering::Greater
        } else {
            a.v.partial_cmp(&b.v).unwrap_or(Ordering::Equal)
        }
    });
    check()?;
    if q == 0.0 {
        return Ok(ps[0].v);
    }
    if q == 1.0 {
        return Ok(ps[ps.len() - 1].v);
    }
    let rank = q * ((count - 1) as f64);
    let mut low = rank.floor() as u64;
    if low >= count {
        low = count - 1;
    }
    let mut high = low;
    if rank > (low as f64) && low < count - 1 {
        high += 1;
    }
    let mut n = 0u64;
    let (mut lv, mut hv) = (ps[0].v, ps[ps.len() - 1].v);
    let mut found = false;
    for (i, p) in ps.iter().enumerate() {
        if i % 1024 == 0 {
            check()?;
        }
        n += p.n;
        if !found && low < n {
            lv = p.v;
            found = true;
        }
        if high < n {
            hv = p.v;
            break;
        }
    }
    if low == high {
        return Ok(lv);
    }
    let w = rank - (low as f64);
    Ok((lv * (1.0 - w)) + (hv * w))
}

pub(crate) fn metric_sub(a: i64, b: i64) -> Result<i64, QueryError> {
    a.checked_sub(b)
        .ok_or_else(|| QueryError::Fault(Fault::from(Cause::Invalid(InvalidReason::Batch))))
}

pub(crate) fn metric_series(project: Id, labels: Vec<Label>, at: i64, v: f64) -> Series {
    Series {
        project,
        labels,
        samples: vec![Sample::from_f64(at, v)],
        drop_name: false,
    }
}

pub(crate) fn remove_metric_labels(ls: &[Label], names: &[&str]) -> Vec<Label> {
    ls.iter()
        .filter(|l| !names.contains(&l.name.as_str()))
        .cloned()
        .collect()
}

pub(crate) fn remove_metric_labels_owned(ls: &[Label], names: &[String]) -> Vec<Label> {
    ls.iter()
        .filter(|l| !names.iter().any(|n| n == &l.name))
        .cloned()
        .collect()
}

pub(crate) fn group_labels(ls: &[Label], names: &[String], without: bool) -> Vec<Label> {
    ls.iter()
        .filter(|l| {
            if l.name == "__name__" {
                return false;
            }
            let found = names.iter().any(|n| n == &l.name);
            found != without
        })
        .cloned()
        .collect()
}
