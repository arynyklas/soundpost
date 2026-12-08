// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! PromQL evaluator, binary/set operators, annotations merging, sample-unit budget,
//! and shared range-scan optimization matching per-step evaluation bit-for-bit
//! (`plan4` Task 4.4, obligations `D8-3`, `O6-2`, `O71-1`).

use std::collections::{HashMap, HashSet};

use sp_goregex::ExecuteScope;
use sp_model::{Cause, CounterResetHint, Fault, Label};

use crate::profile::{PROFILE_PROMQL_3_1_0, PROFILE_PROMQL_3_13_5, Profile};
use crate::promql::ast::{Node, NodeKind, TypedExpr, VectorMatching};
use crate::promql::functions::{
    Frame, eval_aggregation, eval_function, extended_bounds, interpolate_float,
};
use crate::promql::histogram::{
    histogram_binary_profile, histogram_scale_for_profile, histogram_without_explicit_reset_hint,
    interpolate_histogram, stats_only_selectors, stats_only_sequence,
};
use crate::promql::signatures::{Plan, QueryStatistics, StepStatistics};
use crate::promql::time::{
    checked_add, checked_sub, duration_ns, evaluation_grid, first_subquery_point, grid_count,
    millisecond_domain, selector_time, time_error,
};
use crate::scan::{CompiledMatcherSet, LabelMatcher, MatchOp, MetricSelection, MetricSource};
use crate::syntax::{Diagnostic, LanguageError, QueryError, SourceRange};
use crate::value::{
    Account, EvalResult, Evaluation, ResultKind, Sample, Series, add, check_histogram_layout,
    compare_labels, div, exp2, float_histogram, get_label, histogram_bytes, inherit_metadata,
    label_key, mul, mul_second, result_bytes, sample_bytes, series_bytes, set_label, sub,
};

const FIRST_WINS_KEY: &str = "\x01first\x00";
const SHARED_GAP_FACTOR: i64 = 8;

/// Evaluates `plan` over `src` using the shared range-scan optimization.
pub fn evaluate(
    plan: &Plan,
    src: &dyn MetricSource,
    account: &dyn Account,
) -> Result<(EvalResult, Vec<Diagnostic>, QueryStatistics), QueryError> {
    evaluate_mode(plan, src, account, true)
}

/// Evaluates `plan` with `share_scans` switchable so tests can prove bit-exact
/// equivalence between shared range scans and per-step evaluation.
pub fn evaluate_mode(
    plan: &Plan,
    src: &dyn MetricSource,
    account: &dyn Account,
    share_scans: bool,
) -> Result<(EvalResult, Vec<Diagnostic>, QueryStatistics), QueryError> {
    let plan = millisecond_domain(plan.clone())?;
    let stats_only = stats_only_selectors(&plan.expr, &plan.profile.id);
    let re_scope = ExecuteScope::new(plan.profile.regex_edition()?, sp_goregex::Limits::default())
        .map_err(|_| {
            QueryError::fault(Fault::from(Cause::Invalid(sp_model::InvalidReason::Batch)))
        })?;
    let mut state = EvalState {
        plan,
        src,
        account,
        reserved: 0,
        units: 0,
        peak_units: 0,
        loaded: 0,
        annotations: Vec::new(),
        metadata: EvalResult::default(),
        grid_start: 0,
        stats_only,
        share_scans,
        scopes: Vec::new(),
        active_scope: None,
        unshared: 0,
        stats: QueryStatistics::default(),
        re_scope,
    };
    let res = state.run();
    state.release_all_scans();
    state.account.release(state.reserved);
    state.reserved = 0;
    state.stats.peak_samples = state.peak_units;
    match res {
        Ok(mut val) => {
            inherit_metadata(&mut val, &[&state.metadata]);
            Ok((val, state.annotations, state.stats))
        }
        Err(e) => Err(e),
    }
}

struct RangeEntry {
    dead: bool,
    from: i64,
    through: i64,
    series: Vec<Series>,
    meta: EvalResult,
    bytes: i64,
}

struct RangeScope {
    first: i64,
    last: i64,
    step: i64,
    entries: HashMap<usize, RangeEntry>,
    subqueries: HashMap<usize, Option<usize>>,
}

#[derive(Clone, Copy, Default)]
struct SelectOptions {
    preserve_time: bool,
    function_arg: bool,
    unshared: bool,
    stats_only: bool,
}

#[derive(Clone, Copy)]
struct SelectionBounds {
    target: i64,
    from: i64,
    through: i64,
    left: i64,
}

struct EvalState<'a> {
    plan: Plan,
    src: &'a dyn MetricSource,
    account: &'a dyn Account,
    reserved: i64,
    units: i64,
    peak_units: i64,
    loaded: i64,
    annotations: Vec<Diagnostic>,
    metadata: EvalResult,
    grid_start: i64,
    stats_only: HashSet<usize>,
    share_scans: bool,
    scopes: Vec<RangeScope>,
    active_scope: Option<usize>,
    unshared: usize,
    stats: QueryStatistics,
    re_scope: ExecuteScope,
}

impl<'a> EvalState<'a> {
    fn reserve(&mut self, n: i64) -> Result<(), QueryError> {
        self.account.check()?;
        match self.account.reserve(n) {
            Ok(()) => {
                self.reserved += n;
                Ok(())
            }
            Err(f) if f.code() == sp_model::Code::Quota && self.release_all_scans() => {
                self.account.reserve(n)?;
                self.reserved += n;
                Ok(())
            }
            Err(f) => Err(QueryError::Fault(f)),
        }
    }

    fn release_all_scans(&mut self) -> bool {
        let mut released = false;
        for sc in &mut self.scopes {
            for e in sc.entries.values_mut() {
                if e.bytes > 0 {
                    released = true;
                    self.account.release(e.bytes);
                    e.bytes = 0;
                    e.series.clear();
                    e.dead = true;
                }
            }
        }
        released
    }

    fn enter_scope(&mut self, first: i64, last: i64, step: i64) -> (Option<usize>, usize) {
        let outer = self.active_scope;
        let mark = self.scopes.len();
        if !self.share_scans || first == last {
            self.active_scope = None;
        } else {
            self.scopes.push(RangeScope {
                first,
                last,
                step,
                entries: HashMap::new(),
                subqueries: HashMap::new(),
            });
            self.active_scope = Some(mark);
        }
        (outer, mark)
    }

    fn leave_scope(&mut self, outer: Option<usize>, mark: usize) {
        for sc in &mut self.scopes[mark..] {
            for e in sc.entries.values_mut() {
                if e.bytes > 0 {
                    self.account.release(e.bytes);
                    e.bytes = 0;
                    e.series.clear();
                    e.dead = true;
                }
            }
        }
        self.scopes.truncate(mark);
        self.active_scope = outer;
    }

    fn enter_subquery(
        &mut self,
        node: &Node,
        first: i64,
        last: i64,
        step: i64,
        width: i64,
    ) -> (Option<usize>, Option<usize>) {
        if let Some(outer_idx) = self.active_scope
            && self.share_scans
            && self.unshared == 0
        {
            let existing = self.scopes[outer_idx].subqueries.get(&node.id).copied();
            let inner_opt = match existing {
                Some(opt) => opt,
                None => {
                    let built = self.compute_subquery_span(outer_idx, node, step, width);
                    let id_opt = built.map(|sc| {
                        let idx = self.scopes.len();
                        self.scopes.push(sc);
                        idx
                    });
                    self.scopes[outer_idx].subqueries.insert(node.id, id_opt);
                    id_opt
                }
            };
            if let Some(inner_idx) = inner_opt {
                let sc = &self.scopes[inner_idx];
                if first >= sc.first && last <= sc.last && sc.step == step {
                    self.active_scope = Some(inner_idx);
                    return (Some(outer_idx), None);
                }
            }
        }
        let (outer, mark) = self.enter_scope(first, last, step);
        (outer, Some(mark))
    }

    fn compute_subquery_span(
        &self,
        outer_idx: usize,
        n: &Node,
        step: i64,
        width: i64,
    ) -> Option<RangeScope> {
        let outer = &self.scopes[outer_idx];
        let first_target = selector_time(n, outer.first, &self.plan).ok()?;
        let last_target = selector_time(n, outer.last, &self.plan).ok()?;
        if first_target != last_target && outer.step > width {
            return None;
        }
        let left = checked_sub(first_target, width).ok()?;
        let first = first_subquery_point(left, step).ok()?;
        let rem = last_target.rem_euclid(step);
        let last = last_target - rem;
        if last <= first {
            return None;
        }
        Some(RangeScope {
            first,
            last,
            step,
            entries: HashMap::new(),
            subqueries: HashMap::new(),
        })
    }

    fn reserve_units(&mut self, n: i64) -> Result<(), QueryError> {
        self.units += n;
        if self.units > self.peak_units {
            self.peak_units = self.units;
        }
        if self.plan.budgeted && self.units > self.plan.max_samples {
            return Err(QueryError::Fault(Fault::from(Cause::QuotaExceeded)));
        }
        Ok(())
    }

    fn record_step(&mut self, at: i64) {
        if self.plan.per_step_stats {
            self.stats.per_step.push(StepStatistics {
                time_ns: at,
                samples: self.loaded,
            });
        }
        self.loaded = 0;
    }

    fn run(&mut self) -> Result<EvalResult, QueryError> {
        let count = grid_count(self.plan.evaluation)?;
        self.reserve(count * 8)?;
        let grid = evaluation_grid(self.plan.evaluation)?;
        if let Some(&first) = grid.first() {
            self.grid_start = first;
        }
        let root_expr = self.plan.expr.clone();
        if self.plan.evaluation.instant {
            let mut result = self.eval(&root_expr, grid[0])?;
            self.record_step(grid[0]);
            finalize_names(&mut result, &self.plan.profile)?;
            return Ok(result);
        }

        let (outer, mark) = self.enter_scope(
            grid[0],
            *grid.last().expect("non-empty grid"),
            self.plan.evaluation.step_ns,
        );
        let res = self.run_range(&root_expr, &grid);
        self.leave_scope(outer, mark);
        res
    }

    fn run_range(&mut self, root_expr: &TypedExpr, grid: &[i64]) -> Result<EvalResult, QueryError> {
        self.validate_range_aggregation_parameters(root_expr, grid)?;
        let mut result = EvalResult::matrix(Vec::new());
        let mut index: HashMap<Vec<u8>, usize> = HashMap::new();
        let legacy_delayed = self.plan.profile.id == PROFILE_PROMQL_3_1_0
            && self.plan.profile.has_feature("promql-delayed-name-removal");

        for &at in grid {
            let (mark, mark_units) = (self.reserved, self.units);
            let mut r = self.eval(root_expr, at)?;
            if legacy_delayed {
                check_duplicates(&r.vector)?;
            } else {
                finalize_names(&mut r, &self.plan.profile)?;
            }
            self.record_step(at);
            if r.kind == ResultKind::Scalar {
                let s = r.scalar.take().expect("scalar");
                r.vector = vec![Series {
                    project: self.src.project_id(),
                    labels: Vec::new(),
                    samples: vec![s],
                    drop_name: false,
                }];
            }
            let transient = self.reserved - mark;
            let transient_units = self.units - mark_units;
            for series in r.vector {
                let mut key = series.project.as_bytes().to_vec();
                key.extend_from_slice(&label_key(&series.labels));
                let existing = index.get(&key).copied();
                let mut cost = if existing.is_none() {
                    series_bytes(&Series {
                        project: series.project,
                        labels: series.labels.clone(),
                        samples: Vec::new(),
                        drop_name: false,
                    })
                } else {
                    0
                };
                for p in &series.samples {
                    cost += sample_bytes(p);
                }
                self.reserve(cost)?;
                self.reserve_units(series_units(std::slice::from_ref(&series)))?;
                let idx = match existing {
                    Some(i) => i,
                    None => {
                        let i = result.matrix.len();
                        index.insert(key, i);
                        result.matrix.push(Series {
                            project: series.project,
                            labels: series.labels,
                            samples: Vec::new(),
                            drop_name: series.drop_name,
                        });
                        i
                    }
                };
                result.matrix[idx].samples.extend(series.samples);
            }
            self.account.release(transient);
            self.reserved -= transient;
            self.units -= transient_units;
        }
        if legacy_delayed {
            finalize_names(&mut result, &self.plan.profile)?;
        }
        result
            .matrix
            .sort_by(|a, b| compare_labels(&a.labels, &b.labels));
        Ok(result)
    }

    fn validate_range_aggregation_parameters(
        &mut self,
        root: &TypedExpr,
        grid: &[i64],
    ) -> Result<(), QueryError> {
        if self.plan.profile.id != PROFILE_PROMQL_3_13_5 || grid.len() < 2 {
            return Ok(());
        }
        let mut aggs = Vec::new();
        collect_truncating_aggs(
            root,
            self.plan
                .profile
                .has_feature("promql-experimental-functions"),
            &mut aggs,
        );
        let upper = f64::from_bits(exp2(63.0).to_bits() - 1);
        let lower = -exp2(63.0);
        for agg in aggs {
            let param = &agg.children[0];
            let (mut any_ge_one, mut any_invalid) = (false, false);
            for &at in grid {
                let (mark, mark_units, loaded, ann_len) = (
                    self.reserved,
                    self.units,
                    self.loaded,
                    self.annotations.len(),
                );
                let r = self.eval(param, at)?;
                self.account.release(self.reserved - mark);
                self.reserved = mark;
                self.units = mark_units;
                self.loaded = loaded;
                self.annotations.truncate(ann_len);
                if r.kind != ResultKind::Scalar {
                    any_ge_one = false;
                    break;
                }
                let v = r.scalar.as_ref().map_or(0.0, Sample::as_f64);
                any_ge_one = any_ge_one || v >= 1.0;
                any_invalid = any_invalid || v.is_nan() || v <= lower || v >= upper;
            }
            if any_ge_one && any_invalid {
                return Err(QueryError::Language(LanguageError::new(
                    "aggregation.parameter-range",
                    "execution",
                    agg.node.range,
                    "aggregation parameter is outside int64 range",
                )));
            }
        }
        Ok(())
    }

    fn eval(&mut self, expr: &TypedExpr, at: i64) -> Result<EvalResult, QueryError> {
        let (mark, mark_units) = (self.reserved, self.units);
        let r = self.eval_node(expr, at);
        self.account.release(self.reserved - mark);
        self.reserved = mark;
        self.units = mark_units;
        let r = r?;
        self.reserve(result_bytes(&r))?;
        self.reserve_units(result_units(&r))?;
        Ok(r)
    }

    fn eval_function_window(
        &mut self,
        expr: &TypedExpr,
        at: i64,
    ) -> Result<EvalResult, QueryError> {
        self.account.check()?;
        let (mark, mark_units) = (self.reserved, self.units);
        let n = &expr.node;
        let r = self.select_metric(
            &n.children[0],
            Some(n),
            at,
            SelectOptions {
                function_arg: true,
                ..SelectOptions::default()
            },
        );
        self.account.release(self.reserved - mark);
        self.reserved = mark;
        self.units = mark_units;
        let r = r?;
        self.reserve(result_bytes(&r))?;
        self.reserve_units(result_units(&r))?;
        Ok(r)
    }

    fn eval_node(&mut self, expr: &TypedExpr, at: i64) -> Result<EvalResult, QueryError> {
        self.account.check()?;
        let n = &expr.node;
        match n.kind {
            NodeKind::Number => Ok(EvalResult::scalar(Sample::float(at, n.float_bits))),
            NodeKind::String => Ok(EvalResult::string(n.text.clone(), at)),
            NodeKind::Paren => self.eval(&expr.children[0], at),
            NodeKind::Selector => self.select_metric(n, None, at, SelectOptions::default()),
            NodeKind::Range => {
                self.select_metric(&n.children[0], Some(n), at, SelectOptions::default())
            }
            NodeKind::Subquery => self.eval_subquery(expr, at),
            NodeKind::Unary => {
                let mut r = self.eval(&expr.children[0], at)?;
                if n.text == "+" {
                    return Ok(r);
                }
                if r.kind == ResultKind::Scalar {
                    if let Some(ref mut s) = r.scalar {
                        s.float_bits ^= 1u64 << 63;
                    }
                    return Ok(r);
                }
                for s in &mut r.vector {
                    if s.samples.len() != 1 {
                        return Err(op_err(
                            n,
                            "execution.invalid-vector",
                            "invalid instant-vector sample count",
                        ));
                    }
                    let p = &mut s.samples[0];
                    if let Some(h) = p.histogram.take() {
                        p.histogram =
                            Some(histogram_scale_for_profile(&h, -1.0, &self.plan.profile.id));
                    } else {
                        p.float_bits ^= 1u64 << 63;
                    }
                    self.drop_name(s);
                }
                check_duplicates(&r.vector)?;
                Ok(r)
            }
            NodeKind::Binary => {
                let a = self.eval(&expr.children[0], at)?;
                let b = self.eval(&expr.children[1], at)?;
                let (mut r, ds) = self.eval_binary(n, &a, &b, at)?;
                inherit_metadata(&mut r, &[&a, &b]);
                append_annotations(&mut self.annotations, ds);
                Ok(r)
            }
            NodeKind::Call | NodeKind::DurationCall | NodeKind::Aggregate => {
                let mut args = Vec::with_capacity(expr.children.len() + 1);
                for (i, c) in expr.children.iter().enumerate() {
                    let mut raw = c;
                    while raw.node.kind == NodeKind::Paren {
                        raw = &raw.children[0];
                    }
                    let r =
                        if n.text == "timestamp" && i == 0 && raw.node.kind == NodeKind::Selector {
                            self.select_metric(
                                &raw.node,
                                None,
                                at,
                                SelectOptions {
                                    preserve_time: true,
                                    ..SelectOptions::default()
                                },
                            )?
                        } else if n.text == "info" && i == 1 {
                            let mut sel = c.node.clone();
                            let has_name = !sel.text.is_empty()
                                || sel.matchers.iter().any(|m| m.name == "__name__");
                            if !has_name {
                                sel.text = "target_info".to_owned();
                            }
                            self.select_metric(
                                &sel,
                                None,
                                at,
                                SelectOptions {
                                    preserve_time: true,
                                    unshared: true,
                                    ..SelectOptions::default()
                                },
                            )?
                        } else if raw.node.kind == NodeKind::Range {
                            self.eval_function_window(raw, at)?
                        } else {
                            let is_param_310 = n.kind == NodeKind::Aggregate
                                && i == 0
                                && expr.children.len() > 1
                                && n.text != "count_values"
                                && self.plan.profile.id == PROFILE_PROMQL_3_1_0;
                            let eval_at = if is_param_310 {
                                self.unshared += 1;
                                self.grid_start
                            } else {
                                at
                            };
                            let res = self.eval(c, eval_at);
                            if is_param_310 {
                                self.unshared -= 1;
                            }
                            res?
                        };
                    args.push(r);
                }
                if n.text == "info" && args.len() == 1 {
                    let mut sel = Node::new(NodeKind::Selector, SourceRange::default());
                    sel.text = "target_info".to_owned();
                    let r = self.select_metric(
                        &sel,
                        None,
                        at,
                        SelectOptions {
                            preserve_time: true,
                            unshared: true,
                            ..SelectOptions::default()
                        },
                    )?;
                    args.push(r);
                }
                let (w_start, w_end, w_range, w_step, has_w) = self.window_info(expr, at)?;
                if n.kind == NodeKind::Aggregate {
                    return self.eval_aggregate_node(
                        expr, &args, at, w_start, w_end, w_range, w_step, has_w,
                    );
                }
                let frame = Frame {
                    profile: &self.plan.profile,
                    evaluation: self.plan.evaluation,
                    time_ns: at,
                    project: self.src.project_id(),
                    account: self.account,
                    window_start: w_start,
                    window_end: w_end,
                    window_range: w_range,
                    window_step: w_step,
                    has_window: has_w,
                };
                let (r, ds) = eval_function(&n.text, expr, &args, &frame)?;
                append_annotations(&mut self.annotations, ds);
                Ok(r)
            }
            NodeKind::Invalid => Err(op_err(
                n,
                "execution.invalid-plan",
                "invalid executable expression",
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_aggregate_node(
        &mut self,
        expr: &TypedExpr,
        args: &[EvalResult],
        at: i64,
        w_start: i64,
        w_end: i64,
        w_range: i64,
        w_step: i64,
        has_w: bool,
    ) -> Result<EvalResult, QueryError> {
        let n = &expr.node;
        let mut out = EvalResult::vector(Vec::new());
        let refs: Vec<&EvalResult> = args.iter().collect();
        inherit_metadata(&mut out, &refs);
        if args.is_empty() {
            return Err(op_err(n, "aggregation.arity", "aggregation has no input"));
        }
        let vi = args.len() - 1;
        let mut names = n.labels.clone().unwrap_or_default();
        if n.text == "count_values" && args.len() == 2 {
            let dest = &args[0].string;
            names.retain(|x| x != dest);
            if n.group_without {
                names.push(dest.clone());
            }
        }
        let mut groups: Vec<Vec<Series>> = Vec::new();
        let mut indices: HashMap<Vec<u8>, usize> = HashMap::new();
        for s in &args[vi].vector {
            let mut key = s.project.as_bytes().to_vec();
            key.extend_from_slice(&label_key(&grouping_labels(
                &s.labels,
                &names,
                n.group_without,
            )));
            let idx = match indices.get(&key) {
                Some(&i) => i,
                None => {
                    let i = groups.len();
                    indices.insert(key, i);
                    groups.push(Vec::new());
                    i
                }
            };
            groups[idx].push(s.clone());
        }
        let param = if args.len() > 1 { Some(&args[0]) } else { None };
        for group in groups {
            self.account.check()?;
            let mut g_in = args[vi].clone();
            let proj = group[0].project;
            g_in.vector = group;
            let frame = Frame {
                profile: &self.plan.profile,
                evaluation: self.plan.evaluation,
                time_ns: at,
                project: proj,
                account: self.account,
                window_start: w_start,
                window_end: w_end,
                window_range: w_range,
                window_step: w_step,
                has_window: has_w,
            };
            let (r, ds) = eval_aggregation(&n.text, expr, param, &g_in, &frame)?;
            append_annotations(&mut self.annotations, ds);
            inherit_metadata(&mut out, &[&r]);
            out.vector.extend(r.vector);
        }
        check_duplicates(&out.vector)?;
        Ok(out)
    }

    fn window_info(
        &self,
        expr: &TypedExpr,
        at: i64,
    ) -> Result<(i64, i64, i64, i64, bool), QueryError> {
        for child in &expr.children {
            if child.value_type != crate::promql::ast::ValueType::Matrix {
                continue;
            }
            let mut n = &child.node;
            while n.kind == NodeKind::Paren {
                n = &n.children[0];
            }
            if !matches!(n.kind, NodeKind::Range | NodeKind::Subquery) {
                continue;
            }
            let end = selector_time(n, at, &self.plan)?;
            let width = duration_ns(n.range_expr.as_deref(), &n.range_text, self.plan.evaluation)?;
            let start = checked_sub(end, width)?;
            let step = if n.kind == NodeKind::Subquery {
                if n.step_expr.is_some() || !n.step.is_empty() {
                    duration_ns(n.step_expr.as_deref(), &n.step, self.plan.evaluation)?
                } else {
                    self.plan.subquery_step_ns
                }
            } else {
                0
            };
            return Ok((start, end, width, step, true));
        }
        Ok((0, 0, 0, 0, false))
    }

    fn eval_subquery(&mut self, expr: &TypedExpr, at: i64) -> Result<EvalResult, QueryError> {
        let n = &expr.node;
        let target = selector_time(n, at, &self.plan)?;
        let width = duration_ns(n.range_expr.as_deref(), &n.range_text, self.plan.evaluation)?;
        if width <= 0 {
            return Err(time_error());
        }
        let step = if n.step_expr.is_some() || !n.step.is_empty() {
            duration_ns(n.step_expr.as_deref(), &n.step, self.plan.evaluation)?
        } else {
            self.plan.subquery_step_ns
        };
        let left = checked_sub(target, width)?;
        let start = first_subquery_point(left, step)?;
        let mut r = EvalResult::matrix(Vec::new());
        if start > target {
            return Ok(r);
        }
        let ev = Evaluation {
            instant: false,
            time_ns: 0,
            start_ns: start,
            end_ns: target,
            step_ns: step,
        };
        let count = grid_count(ev)?;
        self.reserve(count * 8)?;
        let grid = evaluation_grid(ev)?;
        let mut index: HashMap<Vec<u8>, usize> = HashMap::new();
        let outer_start = self.grid_start;
        self.grid_start = start;
        let (outer_scope, drop_mark) =
            self.enter_subquery(n, grid[0], *grid.last().expect("grid"), step, width);

        let mut loop_res = Ok(());
        for &t in &grid {
            let (mark, mark_units) = (self.reserved, self.units);
            let part = match self.eval(&expr.children[0], t) {
                Ok(p) => p,
                Err(e) => {
                    loop_res = Err(e);
                    break;
                }
            };
            inherit_metadata(&mut r, &[&part]);
            let transient = self.reserved - mark;
            let transient_units = self.units - mark_units;
            for series in part.vector {
                let mut key = series.project.as_bytes().to_vec();
                key.extend_from_slice(&label_key(&series.labels));
                let existing = index.get(&key).copied();
                let mut cost = if existing.is_none() {
                    series_bytes(&Series {
                        project: series.project,
                        labels: series.labels.clone(),
                        samples: Vec::new(),
                        drop_name: false,
                    })
                } else {
                    0
                };
                for p in &series.samples {
                    let mut p2 = p.clone();
                    p2.start_timestamp_ns = None;
                    cost += sample_bytes(&p2);
                }
                if let Err(e) = self
                    .reserve(cost)
                    .and_then(|()| self.reserve_units(series_units(std::slice::from_ref(&series))))
                {
                    loop_res = Err(e);
                    break;
                }
                let idx = match existing {
                    Some(i) => i,
                    None => {
                        let i = r.matrix.len();
                        index.insert(key, i);
                        r.matrix.push(Series {
                            project: series.project,
                            labels: series.labels,
                            samples: Vec::new(),
                            drop_name: series.drop_name,
                        });
                        i
                    }
                };
                for mut p in series.samples {
                    p.start_timestamp_ns = None;
                    if self.plan.profile.id == PROFILE_PROMQL_3_13_5
                        && let Some(h) = p.histogram.take()
                    {
                        p.histogram = Some(histogram_without_explicit_reset_hint(&h));
                    }
                    r.matrix[idx].samples.push(p);
                }
            }
            self.account.release(transient);
            self.reserved -= transient;
            self.units -= transient_units;
            if loop_res.is_err() {
                break;
            }
        }
        if let Some(m) = drop_mark {
            self.leave_scope(outer_scope, m);
        } else {
            self.active_scope = outer_scope;
        }
        self.grid_start = outer_start;
        loop_res?;
        Ok(r)
    }

    fn drop_name(&self, s: &mut Series) {
        if self.plan.profile.has_feature("promql-delayed-name-removal") {
            s.drop_name = true;
        } else {
            s.labels = drop_metric_schema_labels(&s.labels, &self.plan.profile);
        }
    }

    // ----- Metric Selection & Shared Range Scan ------------------------------

    fn selection_bounds(
        &self,
        node: &Node,
        window: Option<&Node>,
        target: i64,
    ) -> Result<SelectionBounds, QueryError> {
        let mut b = SelectionBounds {
            target,
            from: checked_sub(target, self.plan.lookback_ns)?,
            through: target,
            left: 0,
        };
        match window {
            None => {
                if node.extension == "smoothed" {
                    b.through = checked_add(target, self.plan.lookback_ns)?;
                }
            }
            Some(win) => {
                let width = duration_ns(
                    win.range_expr.as_deref(),
                    &win.range_text,
                    self.plan.evaluation,
                )?;
                let zero = width == 0 && self.plan.profile.id == PROFILE_PROMQL_3_1_0;
                if width < 0 || (width == 0 && !zero) {
                    return Err(time_error());
                }
                b.left = checked_sub(target, width)?;
                b.from = if zero {
                    checked_sub(b.left, 1)?
                } else {
                    b.left
                };
                match win.extension.as_str() {
                    "anchored" => {
                        b.from = checked_sub(b.left, self.plan.lookback_ns)?;
                    }
                    "smoothed" => {
                        b.from = checked_sub(b.left, self.plan.lookback_ns)?;
                        b.through = checked_add(target, self.plan.lookback_ns)?;
                    }
                    _ => {}
                }
            }
        }
        Ok(b)
    }

    fn selection_request(
        &self,
        sel: &Node,
        from: i64,
        through: i64,
    ) -> Result<(MetricSelection, CompiledMatcherSet), QueryError> {
        let start_ns = checked_add(from, 1)?;
        let end_ns = checked_add(through, 1)?;
        let mut matchers = Vec::with_capacity(sel.matchers.len() + 1);
        if !sel.text.is_empty() {
            matchers.push(LabelMatcher {
                name: "__name__".to_owned(),
                op: MatchOp::Eq,
                value: sel.text.clone(),
            });
        }
        for m in &sel.matchers {
            let op = MatchOp::parse(&m.op).ok_or_else(|| {
                QueryError::language(
                    "matcher.invalid-op",
                    "syntax",
                    m.range,
                    "invalid matcher op",
                )
            })?;
            matchers.push(LabelMatcher {
                name: m.name.clone(),
                op,
                value: m.value.clone(),
            });
        }
        let req = MetricSelection {
            start_ns,
            end_ns,
            matchers,
            profile: self.plan.profile.clone(),
        };
        let compiled = CompiledMatcherSet::compile(&self.plan.profile, &req.matchers)?;
        Ok((req, compiled))
    }

    fn try_shared_scan(
        &mut self,
        sel: &Node,
        node: &Node,
        window: Option<&Node>,
        at: i64,
        b: SelectionBounds,
        opts: SelectOptions,
    ) -> Option<(usize, usize)> {
        let sc_idx = self.active_scope?;
        if self.unshared > 0 || opts.unshared {
            return None;
        }
        let sc = &self.scopes[sc_idx];
        if at < sc.first || at > sc.last || (at - sc.first) % sc.step != 0 {
            return None;
        }
        if !sc.entries.contains_key(&node.id) {
            let entry = self.build_shared_entry(sc_idx, sel, node, window);
            self.scopes[sc_idx].entries.insert(node.id, entry);
        }
        let e = &self.scopes[sc_idx].entries[&node.id];
        if e.dead || b.from < e.from || b.through > e.through {
            return None;
        }
        Some((sc_idx, node.id))
    }

    fn build_shared_entry(
        &mut self,
        sc_idx: usize,
        sel: &Node,
        node: &Node,
        window: Option<&Node>,
    ) -> RangeEntry {
        let dead = || RangeEntry {
            dead: true,
            from: 0,
            through: 0,
            series: Vec::new(),
            meta: EvalResult::default(),
            bytes: 0,
        };
        let (sc_first, sc_last, sc_step) = {
            let sc = &self.scopes[sc_idx];
            (sc.first, sc.last, sc.step)
        };
        let Ok(first_time) = selector_time(node, sc_first, &self.plan) else {
            return dead();
        };
        let Ok(last_time) = selector_time(node, sc_last, &self.plan) else {
            return dead();
        };
        let Ok(first_b) = self.selection_bounds(node, window, first_time) else {
            return dead();
        };
        let Ok(last_b) = self.selection_bounds(node, window, last_time) else {
            return dead();
        };
        let Ok(span) = checked_sub(first_b.through, first_b.from) else {
            return dead();
        };
        if first_time != last_time && sc_step / SHARED_GAP_FACTOR > span {
            return dead();
        }
        let from = first_b.from.min(last_b.from);
        let through = first_b.through.max(last_b.through);
        let Ok((req, matchers)) = self.selection_request(sel, from, through) else {
            return dead();
        };
        let Ok(mut it) = self.src.select(&req) else {
            return dead();
        };
        let mut series_out = Vec::new();
        let mut bytes = 0i64;
        loop {
            let next_opt = match it.next_series() {
                Ok(v) => v,
                Err(_) => return dead(),
            };
            let Some(mut s) = next_opt else {
                break;
            };
            if self.account.check().is_err() || s.project != self.src.project_id() {
                return dead();
            }
            match matchers.matches(&s.labels, &mut self.re_scope) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(_) => return dead(),
            }
            for i in 0..s.samples.len() {
                if i > 0 && s.samples[i].time_ns <= s.samples[i - 1].time_ns {
                    return dead();
                }
                if let Some(h) = &s.samples[i].histogram
                    && check_histogram_layout(h).is_err()
                {
                    return dead();
                }
            }
            let lo = s.samples.partition_point(|p| p.time_ns <= from);
            let hi = lo + s.samples[lo..].partition_point(|p| p.time_ns <= through);
            if lo == hi {
                continue;
            }
            s.samples = s.samples[lo..hi].to_vec();
            bytes += series_bytes(&s);
            series_out.push(s);
        }
        let meta = EvalResult {
            partial: it.partial(),
            watermarks: it.watermarks().to_vec(),
            ..EvalResult::default()
        };
        if self.account.reserve(bytes).is_err() {
            return dead();
        }
        RangeEntry {
            dead: false,
            from,
            through,
            series: series_out,
            meta,
            bytes,
        }
    }

    fn select_metric(
        &mut self,
        sel: &Node,
        window: Option<&Node>,
        at: i64,
        mut opts: SelectOptions,
    ) -> Result<EvalResult, QueryError> {
        let node = window.unwrap_or(sel);
        opts.stats_only = self.stats_only.contains(&sel.id);
        let target = selector_time(node, at, &self.plan)?;
        let bounds = self.selection_bounds(node, window, target)?;

        if let Some((sc_idx, node_id)) = self.try_shared_scan(sel, node, window, at, bounds, opts) {
            let (series_list, meta) = {
                let e = &self.scopes[sc_idx].entries[&node_id];
                (e.series.clone(), e.meta.clone())
            };
            let mut r = if window.is_some() {
                EvalResult::matrix(Vec::new())
            } else {
                EvalResult::vector(Vec::new())
            };
            inherit_metadata(&mut r, &[&meta]);
            inherit_metadata(&mut self.metadata, &[&meta]);
            for held in &series_list {
                let lo = held.samples.partition_point(|p| p.time_ns <= bounds.from);
                let hi = lo + held.samples[lo..].partition_point(|p| p.time_ns <= bounds.through);
                if lo == hi {
                    continue;
                }
                self.account.check()?;
                let cut = Series {
                    project: held.project,
                    labels: held.labels.clone(),
                    samples: held.samples[lo..hi].to_vec(),
                    drop_name: false,
                };
                let picked = self.pick_samples(&cut, node, window, bounds, at, opts)?;
                if picked.is_empty() {
                    continue;
                }
                let retained = Series {
                    project: cut.project,
                    labels: cut.labels,
                    samples: picked,
                    drop_name: false,
                };
                if window.is_some() {
                    r.matrix.push(retained);
                } else {
                    r.vector.push(retained);
                }
            }
            self.account.check()?;
            check_duplicates(&r.vector)?;
            check_duplicates(&r.matrix)?;
            return Ok(r);
        }

        let (req, matchers) = self.selection_request(sel, bounds.from, bounds.through)?;
        let mut it = self.src.select(&req)?;
        let mut r = if window.is_some() {
            EvalResult::matrix(Vec::new())
        } else {
            EvalResult::vector(Vec::new())
        };
        while let Some(series) = it.next_series()? {
            self.account.check()?;
            if series.project != self.src.project_id() {
                return Err(QueryError::Fault(Fault::from(Cause::Corrupt)));
            }
            if !matchers.matches(&series.labels, &mut self.re_scope)? {
                continue;
            }
            for i in 0..series.samples.len() {
                if i > 0 && series.samples[i].time_ns <= series.samples[i - 1].time_ns {
                    return Err(QueryError::Fault(Fault::from(Cause::Corrupt)));
                }
                if let Some(h) = &series.samples[i].histogram {
                    check_histogram_layout(h)?;
                }
            }
            let picked = self.pick_samples(&series, node, window, bounds, at, opts)?;
            if picked.is_empty() {
                continue;
            }
            let retained = Series {
                project: series.project,
                labels: series.labels,
                samples: picked,
                drop_name: false,
            };
            if window.is_some() {
                r.matrix.push(retained);
            } else {
                r.vector.push(retained);
            }
        }
        let meta = EvalResult {
            partial: it.partial(),
            watermarks: it.watermarks().to_vec(),
            ..EvalResult::default()
        };
        inherit_metadata(&mut r, &[&meta]);
        inherit_metadata(&mut self.metadata, &[&meta]);
        self.account.check()?;
        check_duplicates(&r.vector)?;
        check_duplicates(&r.matrix)?;
        Ok(r)
    }

    fn pick_samples(
        &mut self,
        series: &Series,
        node: &Node,
        window: Option<&Node>,
        b: SelectionBounds,
        at: i64,
        opts: SelectOptions,
    ) -> Result<Vec<Sample>, QueryError> {
        let samples = &series.samples;
        if window.is_none() && node.extension == "smoothed" {
            return self.smooth_instant(series, node, b, at);
        }
        if window.is_none() {
            for (i, p) in samples.iter().enumerate().rev() {
                if p.time_ns > b.target {
                    continue;
                }
                if p.time_ns <= b.from || p.is_stale() {
                    break;
                }
                let mut out = self.retain(series, &[i], 0, opts.stats_only)?;
                if !opts.preserve_time {
                    out[0].time_ns = at;
                }
                return Ok(out);
            }
            return Ok(Vec::new());
        }
        let picked: Vec<usize> = samples
            .iter()
            .enumerate()
            .filter_map(|(i, p)| {
                (p.time_ns > b.from && p.time_ns <= b.through && !p.is_stale()).then_some(i)
            })
            .collect();
        if picked.is_empty() {
            return Ok(Vec::new());
        }
        let win = window.expect("window");
        if win.extension.is_empty() || opts.function_arg {
            return self.retain(series, &picked, 0, opts.stats_only);
        }
        self.extend_window(series, win, &picked, b)
    }

    fn retain(
        &mut self,
        series: &Series,
        picked: &[usize],
        spare: usize,
        stats_only: bool,
    ) -> Result<Vec<Sample>, QueryError> {
        let mut cost = series_bytes(&Series {
            project: series.project,
            labels: series.labels.clone(),
            samples: Vec::new(),
            drop_name: false,
        }) + (spare as i64) * sample_bytes(&Sample::float(0, 0));
        for &idx in picked {
            cost += sample_bytes(&series.samples[idx]);
        }
        self.reserve(cost)?;
        let mut out = Vec::with_capacity(picked.len() + spare);
        for &idx in picked {
            let mut s = series.samples[idx].clone();
            if let Some(h) = s.histogram.take() {
                s.histogram = Some(float_histogram(&h).into_native());
            }
            out.push(s);
        }
        if stats_only {
            stats_only_sequence(&mut out);
        }
        let loaded: i64 = out.iter().map(sample_units).sum();
        self.loaded += loaded;
        self.reserve_units(loaded + spare as i64)?;
        Ok(out)
    }

    fn smooth_instant(
        &mut self,
        series: &Series,
        node: &Node,
        b: SelectionBounds,
        at: i64,
    ) -> Result<Vec<Sample>, QueryError> {
        let picked: Vec<usize> = series
            .samples
            .iter()
            .enumerate()
            .filter_map(|(i, p)| {
                (p.time_ns > b.from && p.time_ns <= b.through && !p.is_stale()).then_some(i)
            })
            .collect();
        if picked.is_empty() {
            return Ok(Vec::new());
        }
        let h_cnt = picked
            .iter()
            .filter(|&&i| series.samples[i].histogram.is_some())
            .count();
        if h_cnt > 0 && h_cnt < picked.len() {
            append_annotations(
                &mut self.annotations,
                vec![range_diagnostic(node.range, "MixedFloatsHistogramsWarning")],
            );
            return Ok(Vec::new());
        }
        let next = picked.partition_point(|&i| series.samples[i].time_ns < b.target);
        let chosen: Vec<usize> =
            if next < picked.len() && series.samples[picked[next]].time_ns == b.target {
                vec![picked[next]]
            } else if next > 0 && next < picked.len() {
                vec![picked[next - 1], picked[next]]
            } else if next > 0 {
                vec![picked[next - 1]]
            } else {
                return Ok(Vec::new());
            };
        let stats_only = self.stats_only.contains(&node.id);
        let out = self.retain(series, &chosen, 0, stats_only)?;
        let mut res = if chosen.len() == 2 {
            out[0].clone()
        } else {
            out.last().expect("non-empty").clone()
        };
        if h_cnt == 0 {
            if chosen.len() == 2 {
                let f = interpolate_float(
                    series.samples[chosen[0]].time_ns,
                    out[0].as_f64(),
                    series.samples[chosen[1]].time_ns,
                    out[1].as_f64(),
                    b.target,
                    false,
                );
                res.float_bits = f.to_bits();
            }
        } else if chosen.len() == 2 {
            let h0 = out[0].histogram.as_ref().expect("h");
            let h1 = out[1].histogram.as_ref().expect("h");
            if (h0.schema == -53) != (h1.schema == -53) {
                append_annotations(
                    &mut self.annotations,
                    vec![range_diagnostic(
                        node.range,
                        "MixedExponentialCustomHistogramsWarning",
                    )],
                );
                return Ok(Vec::new());
            }
            let counter = h0.reset_hint != CounterResetHint::Gauge
                || h1.reset_hint != CounterResetHint::Gauge;
            let (h_opt, reasons) = interpolate_histogram(
                &out[0],
                series.samples[chosen[0]].time_ns,
                &out[1],
                series.samples[chosen[1]].time_ns,
                b.target,
                counter,
                &self.plan.profile.id,
            );
            for r in reasons {
                append_annotations(&mut self.annotations, vec![range_diagnostic(node.range, r)]);
            }
            let Some(h) = h_opt else {
                return Ok(Vec::new());
            };
            res.histogram = Some(h);
        } else if series.samples[chosen[0]].time_ns != b.target
            && let Some(ref mut h) = res.histogram
        {
            h.reset_hint = CounterResetHint::Unknown;
        }
        res.time_ns = at;
        res.start_timestamp_ns = None;
        Ok(vec![res])
    }

    fn extend_window(
        &mut self,
        series: &Series,
        window: &Node,
        picked: &[usize],
        b: SelectionBounds,
    ) -> Result<Vec<Sample>, QueryError> {
        for &idx in picked {
            if series.samples[idx].histogram.is_some() {
                return Err(QueryError::language(
                    "range.extension-histogram",
                    "execution",
                    SourceRange::default(),
                    format!(
                        "{} modifier is not supported with histograms",
                        window.extension
                    ),
                ));
            }
        }
        let smoothed = window.extension == "smoothed";
        let (lo, hi) = (b.left, b.target);
        let times = |i: usize| series.samples[picked[i]].time_ns;
        let val = |i: usize| series.samples[picked[i]].as_f64();
        let (mut first, last) = extended_bounds(&times, picked.len(), lo, hi, smoothed);
        if times(last) <= lo {
            return Ok(Vec::new());
        }
        let mut left = val(first);
        let mut right = val(last);
        if smoothed && times(first) < lo {
            left = interpolate_float(
                times(first),
                val(first),
                times(first + 1),
                val(first + 1),
                lo,
                false,
            );
        }
        if smoothed && last > 0 && times(last) > hi {
            right = interpolate_float(
                times(last - 1),
                val(last - 1),
                times(last),
                val(last),
                hi,
                false,
            );
        }
        if times(first) <= lo {
            first += 1;
        }
        let interior = if times(last) >= hi {
            if last == 0 || first > last - 1 {
                &[]
            } else {
                &picked[first..last]
            }
        } else if first <= last {
            &picked[first..=last]
        } else {
            &[]
        };
        let retained = self.retain(series, interior, 2, false)?;
        let mut out = Vec::with_capacity(retained.len() + 2);
        out.push(Sample::from_f64(lo, left));
        out.extend(retained);
        out.push(Sample::from_f64(hi, right));
        Ok(out)
    }

    // ----- Binary & Set Operators --------------------------------------------

    fn sample_binary(
        &self,
        n: &Node,
        a: &Sample,
        b: &Sample,
        at: i64,
    ) -> Result<(Sample, bool, Vec<Diagnostic>), QueryError> {
        if a.histogram.is_some() || b.histogram.is_some() || matches!(n.text.as_str(), "</" | ">/")
        {
            let (mut p, mut keep, mut ds) =
                histogram_binary_profile(&n.text, a, b, &self.plan.profile);
            for d in &mut ds {
                d.range = n.range;
            }
            if n.is_bool && is_comparison(&n.text) && ds.is_empty() {
                p.histogram = None;
                p.float_bits = if keep { 1.0f64.to_bits() } else { 0 };
                keep = true;
            }
            p.time_ns = at;
            return Ok((p, keep, ds));
        }
        let (x, y) = (a.as_f64(), b.as_f64());
        let (mut v, mut keep) = float_operator(&n.text, x, y)
            .ok_or_else(|| op_err(n, "binary.operator-invalid", "invalid binary operator"))?;
        if n.text == "*" && self.plan.profile.id == PROFILE_PROMQL_3_1_0 {
            v = mul_second(x, y);
        }
        if n.is_bool {
            v = if keep { 1.0 } else { 0.0 };
            keep = true;
        }
        Ok((Sample::from_f64(at, v), keep, Vec::new()))
    }

    fn eval_binary(
        &self,
        n: &Node,
        a: &EvalResult,
        b: &EvalResult,
        at: i64,
    ) -> Result<(EvalResult, Vec<Diagnostic>), QueryError> {
        if a.kind == ResultKind::Scalar && b.kind == ResultKind::Scalar {
            if matches!(n.text.as_str(), "</" | ">/") {
                return Err(op_err(
                    n,
                    "binary.operand-type",
                    "histogram trimming is not allowed for scalar operations",
                ));
            }
            let sa = a.scalar.as_ref().expect("scalar");
            let sb = b.scalar.as_ref().expect("scalar");
            let (mut p, _, ds) = self.sample_binary(n, sa, sb, at)?;
            if n.text == "*" && self.plan.profile.id == PROFILE_PROMQL_3_1_0 {
                p.float_bits = mul(sa.as_f64(), sb.as_f64()).to_bits();
            }
            return Ok((EvalResult::scalar(p), ds));
        }
        if matches!(n.text.as_str(), "and" | "or" | "unless") {
            return Ok((eval_set_binary(n, a, b), Vec::new()));
        }
        let mut out = EvalResult::vector(Vec::new());
        let mut anns = Vec::new();
        if a.kind == ResultKind::Scalar || b.kind == ResultKind::Scalar {
            let left_scalar = a.kind == ResultKind::Scalar;
            let (vec, scalar) = if left_scalar {
                (&b.vector, a.scalar.as_ref().expect("scalar"))
            } else {
                (&a.vector, b.scalar.as_ref().expect("scalar"))
            };
            for s in vec {
                if s.samples.len() != 1 {
                    return Err(op_err(
                        n,
                        "execution.invalid-vector",
                        "invalid instant-vector sample count",
                    ));
                }
                let (x, y) = if left_scalar {
                    (scalar, &s.samples[0])
                } else {
                    (&s.samples[0], scalar)
                };
                let (mut p, keep, ds) = self.sample_binary(n, x, y, at)?;
                append_annotations(&mut anns, ds);
                if !keep {
                    continue;
                }
                if is_comparison(&n.text) && !n.is_bool {
                    p = s.samples[0].clone();
                    p.time_ns = at;
                }
                p.start_timestamp_ns = s.samples[0].start_timestamp_ns;
                let mut out_s = s.clone();
                out_s.samples = vec![p];
                if drops_metric_name(&n.text) || n.is_bool {
                    self.drop_name(&mut out_s);
                }
                out.vector.push(out_s);
            }
            check_duplicates(&out.vector)?;
            return Ok((out, anns));
        }

        let mut left_map: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        let mut right_map: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        for (i, s) in a.vector.iter().enumerate() {
            left_map
                .entry(matching_key(s, n.matching.as_ref()))
                .or_default()
                .push(i);
        }
        for (i, s) in b.vector.iter().enumerate() {
            right_map
                .entry(matching_key(s, n.matching.as_ref()))
                .or_default()
                .push(i);
        }
        let card = n.matching.as_ref().map_or("", |m| m.cardinality.as_str());
        let mut seen_right = vec![false; b.vector.len()];
        if !a.vector.is_empty() && !b.vector.is_empty() {
            let one = if card == "group_right" {
                &left_map
            } else {
                &right_map
            };
            for matches in one.values() {
                if matches.len() > 1 {
                    return Err(op_err(
                        n,
                        "binary.many-to-many",
                        "grouping requires unique samples on the one side",
                    ));
                }
            }
        }
        let legacy_repeat = self.plan.profile.id == PROFILE_PROMQL_3_1_0;
        let modern = self.plan.profile.id == PROFILE_PROMQL_3_13_5;
        let delayed = self.plan.profile.has_feature("promql-delayed-name-removal");
        let mut matched: HashMap<Vec<u8>, HashSet<Vec<u8>>> = HashMap::new();

        let mut emit = |lhs: &Series, rhs: &Series| -> Result<(), QueryError> {
            if lhs.samples.len() != 1 || rhs.samples.len() != 1 {
                return Err(op_err(
                    n,
                    "execution.invalid-vector",
                    "invalid instant-vector sample count",
                ));
            }
            let (mut p, keep, ds) = self.sample_binary(n, &lhs.samples[0], &rhs.samples[0], at)?;
            append_annotations(&mut anns, ds);
            if !keep {
                return Ok(());
            }
            let (mut res_s, one) = if card == "group_right" {
                (rhs.clone(), lhs)
            } else {
                (lhs.clone(), rhs)
            };
            if is_comparison(&n.text) && !n.is_bool {
                p = lhs.samples[0].clone();
                p.time_ns = at;
            }
            p.start_timestamp_ns = None;
            res_s.drop_name = n.is_bool && delayed;
            if drops_metric_name(&n.text) || (modern && n.is_bool && !delayed) {
                res_s.labels = drop_metric_schema_labels(&res_s.labels, &self.plan.profile);
            }
            res_s.samples = vec![p];
            if card.is_empty()
                && let Some(m) = &n.matching
            {
                if m.on {
                    res_s.labels = grouping_labels(&res_s.labels, &m.labels, false);
                } else {
                    res_s.labels.retain(|l| !m.labels.contains(&l.name));
                }
            }
            if let Some(m) = &n.matching {
                for name in &m.include {
                    res_s.labels = set_label(&res_s.labels, name, get_label(&one.labels, name));
                }
            }
            if n.is_bool && !modern && !delayed {
                res_s.labels = drop_metric_schema_labels(&res_s.labels, &self.plan.profile);
            }
            let mkey = matching_key(lhs, n.matching.as_ref());
            if card.is_empty() {
                if matched.contains_key(&mkey) {
                    return Err(op_err(
                        n,
                        "binary.matching-cardinality",
                        "many-to-many or ambiguous vector matching is not allowed",
                    ));
                }
                matched.insert(mkey, HashSet::new());
            } else {
                let okey = label_key(&res_s.labels);
                let set = matched.entry(mkey).or_default();
                if !set.insert(okey) {
                    return Err(op_err(
                        n,
                        "binary.matching-cardinality",
                        "grouping labels must ensure unique matches",
                    ));
                }
            }
            out.vector.push(res_s);
            Ok(())
        };

        for lhs in &a.vector {
            let key = matching_key(lhs, n.matching.as_ref());
            let matches = right_map.get(&key);
            if matches.is_none_or(Vec::is_empty) {
                if let Some(fr) = n.fill_right {
                    let mut rhs = lhs.clone();
                    rhs.samples = vec![Sample::float(at, fr)];
                    emit(lhs, &rhs)?;
                }
                continue;
            }
            let matches = matches.expect("non-empty");
            let l_len = left_map.get(&key).map_or(0, Vec::len);
            if (matches.len() > 1 && card != "group_right")
                || (l_len > 1 && card != "group_left" && !(legacy_repeat && card.is_empty()))
            {
                return Err(op_err(
                    n,
                    "binary.matching-cardinality",
                    "many-to-many or ambiguous vector matching is not allowed",
                ));
            }
            if (card == "group_left" && matches.len() != 1) || (card == "group_right" && l_len != 1)
            {
                return Err(op_err(
                    n,
                    "binary.matching-cardinality",
                    "grouping requires unique samples on the one side",
                ));
            }
            for &j in matches {
                seen_right[j] = true;
                emit(lhs, &b.vector[j])?;
            }
        }
        if let Some(fl) = n.fill_left {
            for (j, rhs) in b.vector.iter().enumerate() {
                if seen_right[j] {
                    continue;
                }
                let mut lhs = rhs.clone();
                lhs.samples = vec![Sample::float(at, fl)];
                emit(&lhs, rhs)?;
            }
        }
        check_duplicates(&out.vector)?;
        Ok((out, anns))
    }
}

// ----- Shared Helpers --------------------------------------------------------

fn op_err(n: &Node, code: &str, msg: &str) -> QueryError {
    QueryError::Language(LanguageError::new(code, "execution", n.operator_range, msg))
}

fn float_operator(op: &str, a: f64, b: f64) -> Option<(f64, bool)> {
    let r = match op {
        "+" => (add(a, b), true),
        "-" => (sub(a, b), true),
        "*" => (mul(a, b), true),
        "/" => (div(a, b), true),
        "%" => (sp_gofmt::mod_f64(a, b), true),
        "^" => (sp_gofmt::pow(a, b), true),
        "atan2" => (sp_gofmt::atan2(a, b), true),
        "==" => (a, a == b),
        "!=" => (a, a != b),
        ">" => (a, a > b),
        "<" => (a, a < b),
        ">=" => (a, a >= b),
        "<=" => (a, a <= b),
        _ => return None,
    };
    Some(r)
}

fn is_comparison(op: &str) -> bool {
    matches!(op, "==" | "!=" | ">" | "<" | ">=" | "<=")
}

fn drops_metric_name(op: &str) -> bool {
    matches!(op, "+" | "-" | "*" | "/" | "%" | "^" | "atan2")
}

pub fn grouping_labels(labels: &[Label], names: &[String], without: bool) -> Vec<Label> {
    let mut out = Vec::with_capacity(labels.len());
    for l in labels {
        if l.value.is_empty() {
            continue;
        }
        let found = names.iter().any(|n| n == &l.name);
        if (without && !found && l.name != "__name__") || (!without && found) {
            out.push(l.clone());
        }
    }
    out
}

fn matching_key(series: &Series, m: Option<&VectorMatching>) -> Vec<u8> {
    let mut key = series.project.as_bytes().to_vec();
    let ls = match m {
        None => grouping_labels(&series.labels, &[], true),
        Some(vm) => grouping_labels(&series.labels, &vm.labels, !vm.on),
    };
    key.extend_from_slice(&label_key(&ls));
    key
}

fn eval_set_binary(n: &Node, a: &EvalResult, b: &EvalResult) -> EvalResult {
    let mut out = EvalResult::vector(Vec::new());
    let left_keys: HashSet<Vec<u8>> = a
        .vector
        .iter()
        .map(|s| matching_key(s, n.matching.as_ref()))
        .collect();
    let right_keys: HashSet<Vec<u8>> = b
        .vector
        .iter()
        .map(|s| matching_key(s, n.matching.as_ref()))
        .collect();
    for s in &a.vector {
        let matched = right_keys.contains(&matching_key(s, n.matching.as_ref()));
        if n.text == "or" || (n.text == "and" && matched) || (n.text == "unless" && !matched) {
            out.vector.push(s.clone());
        }
    }
    if n.text == "or" {
        for s in &b.vector {
            if !left_keys.contains(&matching_key(s, n.matching.as_ref())) {
                out.vector.push(s.clone());
            }
        }
    }
    out
}

pub fn check_duplicates(series: &[Series]) -> Result<(), QueryError> {
    let mut seen: HashSet<Vec<u8>> = HashSet::with_capacity(series.len());
    for s in series {
        let mut key = s.project.as_bytes().to_vec();
        key.extend_from_slice(&label_key(&s.labels));
        if !seen.insert(key) {
            return Err(QueryError::language(
                "result.duplicate-labelset",
                "execution",
                SourceRange::default(),
                "vector contains duplicate output label sets",
            ));
        }
    }
    Ok(())
}

pub fn drop_metric_schema_labels(labels: &[Label], profile: &Profile) -> Vec<Label> {
    let modern = profile.id == PROFILE_PROMQL_3_13_5;
    labels
        .iter()
        .filter(|l| {
            !(l.name == "__name__" || (modern && (l.name == "__type__" || l.name == "__unit__")))
        })
        .cloned()
        .collect()
}

pub fn finalize_names(r: &mut EvalResult, profile: &Profile) -> Result<(), QueryError> {
    for s in &mut r.vector {
        if s.drop_name {
            s.labels = drop_metric_schema_labels(&s.labels, profile);
            s.drop_name = false;
        }
    }
    for s in &mut r.matrix {
        if s.drop_name {
            s.labels = drop_metric_schema_labels(&s.labels, profile);
            s.drop_name = false;
        }
    }
    check_duplicates(&r.vector)?;
    check_duplicates(&r.matrix)?;
    Ok(())
}

pub fn sample_units(s: &Sample) -> i64 {
    match &s.histogram {
        Some(h) => (histogram_bytes(h) + 8) / 16,
        None => 1,
    }
}

fn series_units(series: &[Series]) -> i64 {
    series
        .iter()
        .flat_map(|s| s.samples.iter())
        .map(sample_units)
        .sum()
}

fn result_units(r: &EvalResult) -> i64 {
    let mut n = series_units(&r.vector) + series_units(&r.matrix);
    if r.kind == ResultKind::Scalar
        && let Some(s) = &r.scalar
    {
        n += sample_units(s);
    }
    n
}

fn collect_truncating_aggs<'a>(e: &'a TypedExpr, experimental: bool, out: &mut Vec<&'a TypedExpr>) {
    if e.node.kind == NodeKind::Subquery {
        return;
    }
    if e.node.kind == NodeKind::Aggregate
        && e.children.len() == 2
        && (matches!(e.node.text.as_str(), "topk" | "bottomk")
            || (e.node.text == "limitk" && experimental))
    {
        out.push(e);
    }
    for c in &e.children {
        collect_truncating_aggs(c, experimental, out);
    }
}

// ----- Annotations Helpers ---------------------------------------------------

pub fn function_annotation_text(id: &str) -> &str {
    match id {
        "InvalidRatioWarning" => "ratio value should be between -1 and 1",
        "InvalidQuantileWarning" => "quantile value should be between 0 and 1",
        "BadBucketLabelWarning" => "bucket label is missing or has a malformed value",
        "MixedFloatsHistogramsWarning" => "encountered a mix of histograms and floats",
        "MixedClassicNativeHistogramsWarning" => {
            "vector contains a mix of classic and native histograms"
        }
        "NativeHistogramNotCounterWarning" => "this native histogram metric is not a counter",
        "NativeHistogramNotGaugeWarning" => "this native histogram metric is not a gauge",
        "MixedExponentialCustomHistogramsWarning" => {
            "vector contains a mix of histograms with exponential and custom bucket schemas"
        }
        "IncompatibleBucketLayoutInBinOpWarning" => {
            "incompatible bucket layout encountered for binary operator"
        }
        "IncompatibleCustomBucketsHistogramsWarning" => {
            "histograms have incompatible custom bucket bounds"
        }
        "SortInRangeQueryWarning" => {
            "sort is ineffective for range queries since results are ordered by labels"
        }
        "PossibleNonCounterInfo" => {
            "metric might not be a counter; name does not end in _total/_sum/_count/_bucket"
        }
        "PossibleNonCounterLabelInfo" => {
            "metric might not be a counter; __type__ is not counter or histogram"
        }
        "HistogramQuantileForcedMonotonicityInfo" => {
            "input to histogram_quantile needed to be fixed for monotonicity"
        }
        "IncompatibleTypesInBinOpInfo" => {
            "incompatible sample types encountered for binary operator"
        }
        "HistogramIgnoredInAggregationInfo" => "ignored histogram in float aggregation",
        "HistogramIgnoredInMixedRangeInfo" => {
            "ignored histograms in a range containing both floats and histograms"
        }
        "NativeHistogramQuantileNaNResultInfo" => {
            "input to histogram_quantile has NaN observations; result is NaN"
        }
        "NativeHistogramQuantileNaNSkewInfo" => {
            "input to histogram_quantile has NaN observations; result is skewed higher"
        }
        "NativeHistogramFractionNaNsInfo" => {
            "input to histogram_fraction has NaN observations excluded from all fractions"
        }
        "HistogramCounterResetCollisionWarning" => {
            "conflicting counter resets during histogram addition"
        }
        "MismatchedCustomBucketsHistogramsInfo" => "mismatched custom buckets were reconciled",
        _ => id,
    }
}

fn split_annotation_op(id: &str) -> (&str, String) {
    match id.split_once('/') {
        Some((base, op)) => (base, format!(" during {op}")),
        None => (id, String::new()),
    }
}

pub fn range_diagnostic(r: SourceRange, id: &str) -> Diagnostic {
    let (base, op) = split_annotation_op(id);
    Diagnostic::new(base, r, format!("{}{}", function_annotation_text(base), op))
}

pub fn function_diagnostic(expr: Option<&TypedExpr>, id: &str) -> Diagnostic {
    function_diagnostic_arg(expr, id, None)
}

pub fn function_diagnostic_arg(
    expr: Option<&TypedExpr>,
    id: &str,
    arg_override: Option<usize>,
) -> Diagnostic {
    let (base, op) = split_annotation_op(id);
    let mut r = SourceRange::default();
    if let Some(e) = expr {
        r = e.node.range;
        let n = &e.node;
        if !n.children.is_empty() && base != "SortInRangeQueryWarning" {
            let arg = arg_override.unwrap_or_else(|| {
                if n.kind == NodeKind::Call {
                    match n.text.as_str() {
                        "histogram_quantile" => {
                            if base == "InvalidQuantileWarning"
                                || base.starts_with("NativeHistogramQuantile")
                            {
                                0
                            } else {
                                1
                            }
                        }
                        "histogram_fraction" => {
                            if base == "NativeHistogramFractionNaNsInfo" {
                                0
                            } else {
                                2
                            }
                        }
                        "histogram_quantiles"
                            if base == "HistogramQuantileForcedMonotonicityInfo" =>
                        {
                            1
                        }
                        "histogram_quantiles" => 0,
                        _ => 0,
                    }
                } else {
                    0
                }
            });
            if (n.kind == NodeKind::Call
                || (n.kind == NodeKind::Aggregate
                    && matches!(base, "InvalidQuantileWarning" | "InvalidRatioWarning")))
                && arg < n.children.len()
            {
                r = n.children[arg].range;
            }
            if n.kind == NodeKind::Aggregate
                && !matches!(base, "InvalidQuantileWarning" | "InvalidRatioWarning")
                && !matches!(n.text.as_str(), "topk" | "bottomk")
            {
                r = n.children[n.children.len() - 1].range;
            }
        }
    }
    Diagnostic::new(base, r, format!("{}{}", function_annotation_text(base), op))
}

pub fn annotation_float(x: f64) -> String {
    sp_gofmt::format_float(x, b'g', -1, 64)
}

pub fn series_metric_name(s: &Series) -> &str {
    get_label(&s.labels, "__name__")
}

pub fn keyed(mut d: Diagnostic, details: &[&str]) -> Diagnostic {
    let mut key = format!("{}\x00{}\x00", d.category, d.safe_message);
    key.push_str(&details.join("\x00"));
    d.key = key;
    d
}

pub fn keyed_first(mut d: Diagnostic, details: &[&str]) -> Diagnostic {
    let mut key = format!("{FIRST_WINS_KEY}{}\x00{}\x00", d.category, d.safe_message);
    key.push_str(&details.join("\x00"));
    d.key = key;
    d
}

pub fn histogram_reason_key(d: Diagnostic, name: &str, operation: &str) -> Diagnostic {
    match d.category.as_str() {
        "MixedExponentialCustomHistogramsWarning"
        | "IncompatibleCustomBucketsHistogramsWarning" => keyed(d, &[name]),
        "MismatchedCustomBucketsHistogramsInfo" | "HistogramCounterResetCollisionWarning" => {
            keyed(d, &[operation])
        }
        _ => d,
    }
}

pub fn histogram_input_name<'a>(profile: &Profile, name: &'a str) -> &'a str {
    if profile.id == PROFILE_PROMQL_3_13_5 && !profile.has_feature("promql-delayed-name-removal") {
        ""
    } else {
        name
    }
}

pub fn histogram_quantile_reason_key(profile: &Profile, d: Diagnostic, name: &str) -> Diagnostic {
    if profile.id != PROFILE_PROMQL_3_13_5 {
        return keyed(d, &[""]);
    }
    let name = histogram_input_name(profile, name);
    if d.category == "HistogramQuantileForcedMonotonicityInfo" {
        keyed_first(d, &[name])
    } else {
        keyed(d, &[name])
    }
}

pub fn binary_operand_type(s: &Sample) -> &'static str {
    if s.histogram.is_some() {
        "histogram"
    } else {
        "float"
    }
}

pub fn binary_histogram_operation(op: &str) -> &'static str {
    if op == "-" { "subtraction" } else { "addition" }
}

pub fn binary_reason_key(profile: &Profile, d: Diagnostic, op: &str) -> Diagnostic {
    let _ = profile;
    if d.category == "IncompatibleBucketLayoutInBinOpWarning" {
        return keyed(d, &[op]);
    }
    histogram_reason_key(d, "", binary_histogram_operation(op))
}

pub fn append_annotations(dst: &mut Vec<Diagnostic>, src: Vec<Diagnostic>) {
    for mut d in src {
        if d.key.is_empty() && d.category == "SortInRangeQueryWarning" {
            d = keyed(d, &[]);
        }
        let mut seen = false;
        for old in dst.iter_mut() {
            if !d.key.is_empty() && old.key == d.key {
                if !d.key.starts_with(FIRST_WINS_KEY) {
                    *old = d.clone();
                }
                seen = true;
                break;
            }
            if *old == d {
                seen = true;
                break;
            }
        }
        if !seen {
            dst.push(d);
        }
    }
}
