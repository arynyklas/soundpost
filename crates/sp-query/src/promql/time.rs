// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Exact nanosecond and pinned millisecond-domain time math for PromQL evaluation
//! (`plan4` Task 4.4, obligation `O6-2`).

use crate::promql::ast::{Node, NodeKind};
use crate::promql::parse::{constant_number, duration_seconds};
use crate::promql::signatures::Plan;
use crate::syntax::{QueryError, SourceRange};
use crate::value::{Evaluation, add, div, mul, sub};

pub const MAX_EVALUATION_POINTS: u64 = 5_000_000;
pub const NANOS_PER_MILLISECOND: i64 = 1_000_000;

pub fn time_error() -> QueryError {
    QueryError::language(
        "time.bounds",
        "execution",
        SourceRange::default(),
        "evaluation time or duration is out of bounds",
    )
}

pub fn checked_add(a: i64, b: i64) -> Result<i64, QueryError> {
    a.checked_add(b).ok_or_else(time_error)
}

pub fn checked_sub(a: i64, b: i64) -> Result<i64, QueryError> {
    a.checked_sub(b).ok_or_else(time_error)
}

pub fn grid_count(e: Evaluation) -> Result<i64, QueryError> {
    if e.instant {
        return Ok(1);
    }
    if e.step_ns <= 0 || e.end_ns < e.start_ns {
        return Err(time_error());
    }
    let delta = (e.end_ns as i128 - e.start_ns as i128) as u128;
    let count = delta / (e.step_ns as u128);
    if count >= MAX_EVALUATION_POINTS as u128 {
        return Err(time_error());
    }
    Ok((count as i64) + 1)
}

/// Evaluation grid including `end_ns` only when it lies exactly on the grid.
pub fn evaluation_grid(e: Evaluation) -> Result<Vec<i64>, QueryError> {
    let n = grid_count(e)? as usize;
    if e.instant {
        return Ok(vec![e.time_ns]);
    }
    let mut out = Vec::with_capacity(n);
    let mut at = e.start_ns;
    for i in 0..n {
        out.push(at);
        if i + 1 < n {
            at = checked_add(at, e.step_ns)?;
        }
    }
    Ok(out)
}

fn seconds_ns(f: f64) -> Result<i64, QueryError> {
    if f.is_nan() || f.is_infinite() || f >= (i64::MAX as f64) / 1e9 || f < (i64::MIN as f64) / 1e9
    {
        return Err(time_error());
    }
    Ok((f * 1e9) as i64)
}

pub fn at_ns(text: &str, e: Evaluation) -> Result<i64, QueryError> {
    match text {
        "start()" => {
            return Ok(if e.instant { e.time_ns } else { e.start_ns });
        }
        "end()" => {
            return Ok(if e.instant { e.time_ns } else { e.end_ns });
        }
        _ => {}
    }
    let seconds = sp_gofmt::parse_float(text).map_err(|_| time_error())?;
    if seconds.is_nan() || seconds.is_infinite() {
        return Err(time_error());
    }
    let ms = sp_gofmt::round(seconds * 1000.0);
    if ms > (i64::MAX / NANOS_PER_MILLISECOND) as f64
        || ms < (i64::MIN / NANOS_PER_MILLISECOND) as f64
    {
        return Err(time_error());
    }
    Ok((ms as i64) * NANOS_PER_MILLISECOND)
}

pub fn duration_value(e: Option<&Node>, ev: Evaluation) -> Result<f64, QueryError> {
    let Some(n) = e else {
        return Ok(0.0);
    };
    match n.kind {
        NodeKind::Number => Ok(f64::from_bits(n.float_bits)),
        NodeKind::Paren => duration_value(n.children.first(), ev),
        NodeKind::Unary => {
            let v = duration_value(n.children.first(), ev)?;
            Ok(if n.text == "-" { -v } else { v })
        }
        NodeKind::Binary => {
            let a = duration_value(n.children.first(), ev)?;
            let b = duration_value(n.children.get(1), ev)?;
            let v = match n.text.as_str() {
                "+" => add(a, b),
                "-" => sub(a, b),
                "*" => mul(a, b),
                "/" => div(a, b),
                "%" => sp_gofmt::mod_f64(a, b),
                "^" => sp_gofmt::pow(a, b),
                _ => return Err(time_error()),
            };
            Ok(v)
        }
        NodeKind::DurationCall => match n.text.as_str() {
            "step" => Ok(ev.step_ns as f64 / 1e9),
            "range" => {
                if ev.instant {
                    return Ok(0.0);
                }
                let width = checked_sub(ev.end_ns, ev.start_ns)?;
                Ok(width as f64 / 1e9)
            }
            "min_of" | "max_of" => {
                if n.children.len() != 2 {
                    return Err(time_error());
                }
                let a = duration_value(Some(&n.children[0]), ev)?;
                let b = duration_value(Some(&n.children[1]), ev)?;
                if n.text == "min_of" {
                    Ok(sp_gofmt::min_f64(a, b))
                } else {
                    Ok(sp_gofmt::max_f64(a, b))
                }
            }
            _ => Err(time_error()),
        },
        _ => Err(time_error()),
    }
}

pub fn duration_ns(e: Option<&Node>, text: &str, ev: Evaluation) -> Result<i64, QueryError> {
    let f = if e.is_some() {
        duration_value(e, ev)?
    } else if !text.is_empty() {
        if let Some(s) = duration_seconds(text) {
            s
        } else {
            sp_gofmt::parse_float(text).map_err(|_| time_error())?
        }
    } else {
        0.0
    };
    seconds_ns(f)?;
    if let Some(node) = e
        && constant_number(node).is_some()
    {
        return Ok(
            ((sp_gofmt::round(f * 1e9) as i64) / NANOS_PER_MILLISECOND) * NANOS_PER_MILLISECOND
        );
    }
    let ms = sp_gofmt::trunc(f * 1000.0);
    if ms > (i64::MAX / NANOS_PER_MILLISECOND) as f64
        || ms < (i64::MIN / NANOS_PER_MILLISECOND) as f64
    {
        return Err(time_error());
    }
    Ok((ms as i64) * NANOS_PER_MILLISECOND)
}

pub fn selector_time(n: &Node, at_ns_val: i64, plan: &Plan) -> Result<i64, QueryError> {
    let mut t = at_ns_val;
    if !n.at.is_empty() {
        t = at_ns(&n.at, plan.evaluation)?;
    }
    let offset = duration_ns(n.offset_expr.as_deref(), &n.offset, plan.evaluation)?;
    checked_sub(t, offset)
}

pub fn first_subquery_point(left: i64, step: i64) -> Result<i64, QueryError> {
    if step <= 0 {
        return Err(time_error());
    }
    let mut rem = left % step;
    if rem < 0 {
        rem += step;
    }
    checked_add(left, step - rem)
}

pub fn floor_milliseconds_ns(t: i64) -> Result<i64, QueryError> {
    let mut q = t / NANOS_PER_MILLISECOND;
    let r = t % NANOS_PER_MILLISECOND;
    if r < 0 {
        q -= 1;
    }
    if q < i64::MIN / NANOS_PER_MILLISECOND {
        return Err(time_error());
    }
    Ok(q * NANOS_PER_MILLISECOND)
}

pub const fn trunc_milliseconds_ns(d: i64) -> i64 {
    (d / NANOS_PER_MILLISECOND) * NANOS_PER_MILLISECOND
}

/// Normalizes a plan into the pinned engines' whole-millisecond grid domain.
pub fn millisecond_domain(mut plan: Plan) -> Result<Plan, QueryError> {
    if plan.evaluation.instant {
        plan.evaluation.time_ns = floor_milliseconds_ns(plan.evaluation.time_ns)?;
    } else {
        plan.evaluation.start_ns = floor_milliseconds_ns(plan.evaluation.start_ns)?;
        plan.evaluation.end_ns = floor_milliseconds_ns(plan.evaluation.end_ns)?;
        plan.evaluation.step_ns = trunc_milliseconds_ns(plan.evaluation.step_ns);
    }
    plan.lookback_ns = trunc_milliseconds_ns(plan.lookback_ns);
    plan.subquery_step_ns = trunc_milliseconds_ns(plan.subquery_step_ns);
    Ok(plan)
}

pub fn range_seconds(d_ns: i64) -> f64 {
    (d_ns / 1_000_000_000) as f64 + (d_ns % 1_000_000_000) as f64 / 1e9
}
