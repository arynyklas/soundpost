// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Full LogQL 3.5.2 metric & log query evaluator: vector aggregations (`sum`, `avg`, `min`, `max`,
//! `count`, `stddev`, `stdvar`, `topk`, `bottomk`, `approx_topk` CMS 27183x7, `sort`, `sort_desc`),
//! binary/set operations, `label_replace`, multi-variant queries, range union optimization with
//! quota fallback, and interval-thinned log queries (`D8-4`, `D8-5`, `O22-1`, `R00-3`).

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use sp_gofmt::{mod_f64, pow};
use sp_goregex::{ExecuteScope, Mode};
use sp_model::{Cause, Code, Cursor, Fault, Id, InvalidReason, Label};

use crate::logql::ast::{
    CallExpr, Expr, LogExpr, LogqlType, PipelineResult, RangeExpr, VariantsExpr, VectorMatching,
};
use crate::logql::labels::{
    label_string, metric_append_label_bytes, metric_stream_hash_bytes, metric_xxh64,
    regex_err_to_query,
};
use crate::logql::order::{EntryIterator, LogBound, LogOrder, OrderedLogs, merge_bounded};
use crate::logql::pipeline::run_log_row;
use crate::logql::plan::{PipelinePlan, Plan, new_regex_scope};
use crate::logql::range::{
    Frame, RangeLabels, RangePlan, RangePoint, RangeRow, RangeRows, RepetitionBudget,
    evaluate_range, evaluate_range_rows, group_labels, metric_series, metric_sub, range_statistic,
    remove_metric_labels_owned,
};
use crate::logql::typecheck::{
    check, check_capabilities, default_template_runtime, is_range_name, type_error,
};
use crate::profile::Profile;
use crate::scan::{LabelMatcher, LogIterator, LogSelection, LogSource, MatchOp};
use crate::syntax::{Diagnostic, QueryError};
use crate::value::{
    Account, EvalResult, LogEntry, ResultKind, Sample, Series, compare_labels, get_label,
    inherit_metadata, label_key, log_bytes, result_bytes, series_bytes, set_label,
};

const METRIC_SKETCH_WIDTH: usize = 27_183;
const METRIC_SKETCH_DEPTH: usize = 7;
const RETAINED_ROW_BYTES: i64 = 192;

struct PipelineEntries<'a> {
    input: Box<dyn LogIterator + 'a>,
    plan: PipelinePlan,
    account: &'a dyn Account,
}

impl<'a> EntryIterator for PipelineEntries<'a> {
    fn next_entry(&mut self) -> Result<Option<PipelineResult>, QueryError> {
        loop {
            let Some(row) = self.input.next_log()? else {
                return Ok(None);
            };
            let r = run_log_row(&mut self.plan, &row, self.account)?;
            if r.retained {
                return Ok(Some(r));
            }
            self.account.release(r.bytes);
        }
    }

    fn watermarks(&self) -> Vec<Cursor> {
        self.input.watermarks().to_vec()
    }

    fn partial(&self) -> bool {
        self.input.partial()
    }

    fn close(&mut self) -> Result<(), QueryError> {
        Ok(())
    }
}

struct RangeEntry {
    at: i64,
    multiplicity: u64,
    labels: Option<Arc<RangeLabels>>,
    value: f64,
    has_value: bool,
    line_len: usize,
    hash: u64,
    language_error: bool,
    bytes: i64,
    err: Option<QueryError>,
}

struct RangeUnion {
    entries: Vec<RangeEntry>,
    sorted: bool,
    terminal: Option<QueryError>,
    close_err: Option<QueryError>,
    is_partial: bool,
    marks: Vec<Cursor>,
    held: i64,
}

struct UnionRows<'a> {
    union: &'a RangeUnion,
    account: &'a dyn Account,
    left: i64,
    right: i64,
    at: usize,
}

impl<'a> RangeRows for UnionRows<'a> {
    fn next_row(&mut self) -> Result<Option<RangeRow>, QueryError> {
        let entries = &self.union.entries;
        while self.at < entries.len() {
            let e = &entries[self.at];
            let ts = e.at;
            if ts > self.right && self.union.sorted {
                self.at = entries.len();
                break;
            }
            self.at += 1;
            if ts <= self.left || ts > self.right {
                continue;
            }
            if let Some(ref err) = e.err {
                return Err(err.clone());
            }
            self.account.reserve(e.bytes)?;
            return Ok(Some(RangeRow {
                retained: true,
                at: e.at,
                multiplicity: e.multiplicity,
                labels: e.labels.clone(),
                value: e.value,
                has_value: e.has_value,
                line_len: e.line_len,
                hash: e.hash,
                language_error: e.language_error,
                bytes: e.bytes,
            }));
        }
        if let Some(ref err) = self.union.terminal {
            return Err(err.clone());
        }
        Ok(None)
    }

    fn close(&mut self) -> Result<(), QueryError> {
        match &self.union.close_err {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }

    fn partial(&self) -> bool {
        self.union.is_partial
    }

    fn watermarks(&self) -> Vec<Cursor> {
        self.union.marks.clone()
    }
}

struct VariantSource {
    project: Id,
    rows: Vec<LogEntry>,
    metadata: EvalResult,
}

struct VariantIter<'a> {
    source: &'a VariantSource,
    start: i64,
    end: i64,
    at: usize,
}

impl<'a> LogIterator for VariantIter<'a> {
    fn next_log(&mut self) -> Result<Option<LogEntry>, QueryError> {
        while self.at < self.source.rows.len() {
            let r = &self.source.rows[self.at];
            self.at += 1;
            if r.timestamp_ns >= self.start && r.timestamp_ns < self.end {
                return Ok(Some(r.clone()));
            }
        }
        Ok(None)
    }

    fn watermarks(&self) -> &[Cursor] {
        &self.source.metadata.watermarks
    }

    fn partial(&self) -> bool {
        self.source.metadata.partial
    }
}

impl LogSource for VariantSource {
    fn project_id(&self) -> Id {
        self.project
    }

    fn select(&self, selection: &LogSelection) -> Result<Box<dyn LogIterator + '_>, QueryError> {
        Ok(Box::new(VariantIter {
            source: self,
            start: selection.start_ns,
            end: selection.end_ns,
            at: 0,
        }))
    }
}

struct MetricState<'a> {
    plan: &'a Plan,
    src: &'a dyn LogSource,
    account: &'a dyn Account,
    held: i64,
    metadata: EvalResult,
    variant_input: bool,
    regex_scope: Option<Arc<Mutex<ExecuteScope>>>,
    budget: RepetitionBudget,
    per_step: bool,
    unions: HashMap<usize, Arc<RangeUnion>>,
    union_held: i64,
    union_tried: bool,
}

impl<'a> MetricState<'a> {
    fn reserve(&mut self, n: i64) -> Result<(), QueryError> {
        self.account.check()?;
        self.account.reserve(n)?;
        self.held += n;
        Ok(())
    }

    fn drop_unions(&mut self) {
        self.account.release(self.union_held);
        self.union_held = 0;
        self.unions.clear();
        self.per_step = true;
    }

    fn pipeline_for(&self, log: &LogExpr) -> Result<PipelinePlan, QueryError> {
        for p in &self.plan.pipelines {
            if same_pipeline(p, log) {
                return Ok(p.clone());
            }
        }
        let mut p = PipelinePlan {
            matchers: log.matchers.clone(),
            stages: log.stages.clone(),
            profile: self.plan.profile.clone(),
            evaluation: self.plan.evaluation,
            templates: default_template_runtime(),
            regex_scope: None,
            compiled: Vec::new(),
            selectors: Vec::new(),
        };
        p.compile()?;
        Ok(p)
    }

    fn select_rows<'s>(
        &'s self,
        p: &PipelinePlan,
        start: i64,
        end: i64,
    ) -> Result<Box<dyn LogIterator + 's>, QueryError> {
        select_rows_from(self.src, &self.plan.profile, p, start, end)
    }

    fn select_entries<'s>(
        &'s self,
        p: PipelinePlan,
        start: i64,
        end: i64,
    ) -> Result<Box<dyn EntryIterator + 's>, QueryError> {
        select_entries_from(self.src, &self.plan.profile, self.account, p, start, end)
    }

    fn union_hull(&self, rg: &RangeExpr) -> Option<(i64, i64)> {
        let ev = &self.plan.evaluation;
        if self.per_step
            || self.variant_input
            || ev.instant
            || rg.interval <= 0
            || ev.step_ns <= 0
            || ev.step_ns > rg.interval
            || ev.end_ns <= ev.start_ns
        {
            return None;
        }
        let span = (ev.end_ns as i128) - (ev.start_ns as i128);
        if span <= 0 || span > i64::MAX as i128 {
            return None;
        }
        let steps = (span as u64) / (ev.step_ns as u64);
        if steps == 0 {
            return None;
        }
        let last_at = ev
            .start_ns
            .checked_add((steps as i64).checked_mul(ev.step_ns)?)?;
        let right0 = metric_sub(ev.start_ns, rg.offset).ok()?;
        let left0 = metric_sub(right0, rg.interval).ok()?;
        let right_n = metric_sub(last_at, rg.offset).ok()?;
        if right_n == i64::MAX {
            return None;
        }
        Some((left0 + 1, right_n + 1))
    }

    fn get_union(
        &mut self,
        rg: &RangeExpr,
        p: &PipelinePlan,
    ) -> Result<Option<Arc<RangeUnion>>, QueryError> {
        let key = rg as *const RangeExpr as usize;
        if let Some(u) = self.unions.get(&key) {
            return Ok(Some(Arc::clone(u)));
        }
        let Some((first, last)) = self.union_hull(rg) else {
            return Ok(None);
        };
        let mut q = p.clone();
        q.regex_scope = None;
        if q.compile().is_err() {
            return Ok(None);
        }
        self.union_tried = true;
        let u = self.read_union(q, first, last)?;
        let held = u.held;
        let arc = Arc::new(u);
        self.unions.insert(key, Arc::clone(&arc));
        self.union_held += held;
        Ok(Some(arc))
    }

    fn read_union(
        &self,
        mut p: PipelinePlan,
        first: i64,
        last: i64,
    ) -> Result<RangeUnion, QueryError> {
        let mut it = self.select_rows(&p, first, last)?;
        let mut ru = RangeUnion {
            entries: Vec::new(),
            sorted: true,
            terminal: None,
            close_err: None,
            is_partial: false,
            marks: Vec::new(),
            held: 0,
        };
        let mut sets: HashMap<Vec<u8>, Arc<RangeLabels>> = HashMap::new();
        let mut hash_buf = Vec::new();
        let mut prev_ts = 0i64;

        let res: Result<(), QueryError> = (|| {
            loop {
                self.account.check()?;
                let row = match it.next_log() {
                    Ok(Some(r)) => r,
                    Ok(None) => break,
                    Err(e) => {
                        if is_quota(&e) || self.account.check().is_err() {
                            return Err(e);
                        }
                        ru.terminal = Some(e);
                        break;
                    }
                };
                let r = match run_log_row(&mut p, &row, self.account) {
                    Ok(r) => r,
                    Err(e) => {
                        if is_quota(&e) || self.account.check().is_err() {
                            return Err(e);
                        }
                        self.account.reserve(RETAINED_ROW_BYTES)?;
                        ru.held += RETAINED_ROW_BYTES;
                        if !ru.entries.is_empty() && row.timestamp_ns < prev_ts {
                            ru.sorted = false;
                        }
                        prev_ts = row.timestamp_ns;
                        ru.entries.push(RangeEntry {
                            at: row.timestamp_ns,
                            multiplicity: 0,
                            labels: None,
                            value: 0.0,
                            has_value: false,
                            line_len: 0,
                            hash: 0,
                            language_error: false,
                            bytes: 0,
                            err: Some(e),
                        });
                        continue;
                    }
                };
                if !r.retained {
                    self.account.release(r.bytes);
                    continue;
                }
                let key = label_key(&r.labels);
                let labels = if let Some(existing) = sets.get(&key) {
                    Arc::clone(existing)
                } else {
                    let c = 2
                        * (series_bytes(&Series {
                            project: self.src.project_id(),
                            labels: r.labels.clone(),
                            samples: Vec::new(),
                            drop_name: false,
                        }) + key.len() as i64)
                        + 128;
                    if let Err(e) = self.account.reserve(c) {
                        self.account.release(r.bytes);
                        return Err(QueryError::Fault(e));
                    }
                    ru.held += c;
                    let arc = Arc::new(RangeLabels::new(r.labels.clone()));
                    sets.insert(key, Arc::clone(&arc));
                    arc
                };
                let hash = if !r.original_stream_labels.is_empty() {
                    metric_stream_hash_bytes(&mut hash_buf, &r.original_stream_labels);
                    metric_xxh64(&hash_buf)
                } else {
                    0
                };
                let entry = RangeEntry {
                    at: r.entry.timestamp,
                    multiplicity: r.entry.multiplicity,
                    labels: Some(labels),
                    value: r.unwrapped.unwrap_or(0.0),
                    has_value: r.unwrapped.is_some(),
                    line_len: r.entry.line.len(),
                    hash,
                    language_error: !r.entry.language_error.is_empty(),
                    bytes: r.bytes,
                    err: None,
                };
                self.account.release(r.bytes);
                self.account.reserve(RETAINED_ROW_BYTES)?;
                ru.held += RETAINED_ROW_BYTES;
                if !ru.entries.is_empty() && entry.at < prev_ts {
                    ru.sorted = false;
                }
                prev_ts = entry.at;
                ru.entries.push(entry);
            }
            Ok(())
        })();

        if let Err(e) = res {
            self.account.release(ru.held);
            return Err(e);
        }
        ru.is_partial = it.partial();
        ru.marks = it.watermarks().to_vec();
        Ok(ru)
    }

    fn eval(&mut self, e: &Expr, at: i64) -> Result<EvalResult, QueryError> {
        self.account.check()?;
        let mark = self.held;
        let r = self.eval_node(e, at);
        self.account.release(self.held - mark);
        self.held = mark;
        let res = r?;
        self.reserve(result_bytes(&res))?;
        Ok(res)
    }

    fn eval_node(&mut self, e: &Expr, at: i64) -> Result<EvalResult, QueryError> {
        match e {
            Expr::Literal { value, .. } => Ok(EvalResult {
                kind: ResultKind::Scalar,
                scalar: Some(Sample::from_f64(at, *value)),
                ..EvalResult::default()
            }),
            Expr::Unary { op, expr, .. } => {
                let mut r = self.eval(expr, at)?;
                if op == "-" {
                    if r.kind == ResultKind::Scalar {
                        if let Some(ref mut sc) = r.scalar {
                            sc.float_bits ^= 1u64 << 63;
                        }
                    } else {
                        for s in &mut r.vector {
                            if let Some(sm) = s.samples.first_mut() {
                                sm.float_bits ^= 1u64 << 63;
                            }
                        }
                    }
                }
                Ok(r)
            }
            Expr::Binary {
                span,
                op,
                left,
                right,
                matching,
                return_bool,
            } => {
                let a = self.eval(left, at)?;
                let b = self.eval(right, at)?;
                self.reserve((result_bytes(&a) + result_bytes(&b)) * 4)?;
                let mut chk = || self.account.check().map_err(QueryError::Fault);
                binary_metric(
                    *span,
                    op,
                    matching,
                    *return_bool,
                    &a,
                    &b,
                    at,
                    self.src.project_id(),
                    &mut chk,
                )
            }
            Expr::Call(c) => self.eval_call(c, at),
            Expr::Variants(v) => self.eval_variants(v, at),
            _ => Err(QueryError::Fault(Fault::from(Cause::Invalid(
                InvalidReason::Batch,
            )))),
        }
    }

    fn eval_call(&mut self, c: &CallExpr, at: i64) -> Result<EvalResult, QueryError> {
        if is_range_name(&c.name) {
            let mut idx = 0usize;
            let mut parameter = 0.0;
            if c.name == "quantile_over_time" {
                idx = 1;
                let r = self.eval(&c.args[0], at)?;
                parameter = r.scalar.map_or(0.0, |s| s.as_f64());
            }
            let Expr::Range(rg) = &c.args[idx] else {
                return Err(QueryError::Fault(Fault::from(Cause::Invalid(
                    InvalidReason::Batch,
                ))));
            };
            let mut p = self.pipeline_for(&rg.log)?;
            if self.variant_input {
                p.matchers.clear();
                p.selectors.clear();
            }
            let right = metric_sub(at, rg.offset)?;
            let left = metric_sub(right, rg.interval)?;
            if right == i64::MAX {
                return Err(QueryError::Fault(Fault::from(Cause::Invalid(
                    InvalidReason::Batch,
                ))));
            }
            let rp = RangePlan {
                function: c.name.clone(),
                range: (**rg).clone(),
                pipeline: p.clone(),
                parameter,
                grouping: c.grouping.clone(),
                without: c.without,
                checked: true,
            };
            let union_opt = self.get_union(rg, &p)?;
            let r = if let Some(u) = union_opt {
                let start_at = if u.sorted {
                    u.entries.partition_point(|e| e.at <= left)
                } else {
                    0
                };
                let mut rows = UnionRows {
                    union: &u,
                    account: self.account,
                    left,
                    right,
                    at: start_at,
                };
                let frame = Frame {
                    time: at,
                    profile: self.plan.profile.clone(),
                    project: self.src.project_id(),
                    account: self.account,
                    budget: Some(&mut self.budget),
                };
                evaluate_range_rows(&rp, &mut rows, frame)
            } else {
                let it = select_entries_from(
                    self.src,
                    &self.plan.profile,
                    self.account,
                    p,
                    left + 1,
                    right + 1,
                )?;
                let frame = Frame {
                    time: at,
                    profile: self.plan.profile.clone(),
                    project: self.src.project_id(),
                    account: self.account,
                    budget: Some(&mut self.budget),
                };
                evaluate_range(&rp, it, frame)
            };
            if let Ok(ref ok_r) = r {
                inherit_metadata(&mut self.metadata, &[ok_r]);
                self.held += result_bytes(ok_r);
            }
            return r;
        }
        if c.name == "vector" {
            let r = self.eval(&c.args[0], at)?;
            let v = r.scalar.map_or(0.0, |s| s.as_f64());
            return Ok(EvalResult {
                kind: ResultKind::Vector,
                vector: vec![metric_series(self.src.project_id(), Vec::new(), at, v)],
                ..EvalResult::default()
            });
        }
        if c.name == "label_replace" {
            let r = self.eval(&c.args[0], at)?;
            return self.eval_label_replace(c, r);
        }
        let mut args = Vec::with_capacity(c.args.len());
        for a in &c.args {
            args.push(self.eval(a, at)?);
        }
        if c.name == "approx_topk" && !self.plan.evaluation.instant {
            return Err(QueryError::Language(type_error(
                c.span,
                "approx_topk supports only instant queries",
                "type.expression-invalid",
            )));
        }
        let mut scratch = result_bytes(args.last().unwrap()) * 6;
        if c.name == "approx_topk" {
            scratch += (METRIC_SKETCH_WIDTH * METRIC_SKETCH_DEPTH * 8) as i64;
        }
        self.reserve(scratch)?;
        let mut chk = || self.account.check().map_err(QueryError::Fault);
        aggregate_metric(
            c,
            &args,
            at,
            self.src.project_id(),
            &self.plan.profile,
            &mut chk,
        )
    }

    fn eval_label_replace(
        &mut self,
        c: &CallExpr,
        mut r: EvalResult,
    ) -> Result<EvalResult, QueryError> {
        let Expr::StringLit { value: dst, .. } = &c.args[1] else {
            return Err(QueryError::Fault(Fault::from(Cause::Invalid(
                InvalidReason::Batch,
            ))));
        };
        let Expr::StringLit { value: repl, .. } = &c.args[2] else {
            return Err(QueryError::Fault(Fault::from(Cause::Invalid(
                InvalidReason::Batch,
            ))));
        };
        let Expr::StringLit { value: src_lbl, .. } = &c.args[3] else {
            return Err(QueryError::Fault(Fault::from(Cause::Invalid(
                InvalidReason::Batch,
            ))));
        };
        let Expr::StringLit { value: pat, .. } = &c.args[4] else {
            return Err(QueryError::Fault(Fault::from(Cause::Invalid(
                InvalidReason::Batch,
            ))));
        };
        if self.regex_scope.is_none()
            && let Some(p0) = self.plan.pipelines.first()
        {
            self.regex_scope = p0.regex_scope.clone();
        }
        if self.regex_scope.is_none() {
            self.regex_scope = Some(new_regex_scope()?);
        }
        let scope_arc = Arc::clone(self.regex_scope.as_ref().unwrap());
        let mut scope = scope_arc
            .lock()
            .map_err(|_| QueryError::Fault(Fault::from(Cause::Corrupt)))?;
        let re = scope
            .compile(pat, Mode::Label, None)
            .map_err(regex_err_to_query)?;
        for s in &mut r.vector {
            self.account.check()?;
            let text = get_label(&s.labels, src_lbl).to_string();
            let yes = scope
                .is_match(&re, &text, None)
                .map_err(regex_err_to_query)?;
            if !yes {
                continue;
            }
            if repl.len() > i32::MAX as usize || text.len() > i32::MAX as usize {
                return Err(QueryError::Fault(Fault::from(Cause::QuotaExceeded)));
            }
            let bound = ((text.len() as i64) + 1) * ((repl.len() as i64) + 1) + 128;
            self.account.reserve(bound)?;
            self.held += bound;
            let next = scope
                .replace_all(&re, &text, repl, None)
                .map_err(regex_err_to_query)?;
            s.labels = set_label(&s.labels, dst, &next);
        }
        unique_metric_series(&r.vector)?;
        Ok(r)
    }

    fn eval_variants(&mut self, n: &VariantsExpr, at: i64) -> Result<EvalResult, QueryError> {
        let (left, right) = variants_window(n, at)?;
        let (fetch_left, fetch_right) = self.variants_fetch(n)?;
        let first = (left + 1).max(fetch_left);
        let last = right.min(fetch_right);
        let p = self.pipeline_for(&n.range.log)?;
        let mut selector = PipelinePlan {
            matchers: p.matchers.clone(),
            stages: Vec::new(),
            profile: p.profile.clone(),
            evaluation: p.evaluation,
            templates: p.templates.clone(),
            regex_scope: p.regex_scope.clone(),
            compiled: Vec::new(),
            selectors: Vec::new(),
        };
        selector.compile()?;

        let mut snapshot = VariantSource {
            project: self.src.project_id(),
            rows: Vec::new(),
            metadata: EvalResult::default(),
        };

        if first <= last {
            let mut input = select_rows_from(self.src, &self.plan.profile, &p, first, last + 1)?;
            let mut added_held = 0i64;
            let read_res: Result<(), QueryError> = (|| {
                loop {
                    self.account.check()?;
                    let Some(row) = input.next_log()? else {
                        break;
                    };
                    let selected = run_log_row(&mut selector, &row, self.account)?;
                    if !selected.retained {
                        self.account.release(selected.bytes);
                        continue;
                    }
                    let cost = selected.bytes + 512;
                    if let Err(e) = self.account.reserve(cost) {
                        self.account.release(selected.bytes);
                        return Err(QueryError::Fault(e));
                    }
                    added_held += cost;
                    snapshot.rows.push(row);
                    self.account.release(selected.bytes);
                }
                Ok(())
            })();
            self.held += added_held;
            let meta = EvalResult {
                partial: input.partial(),
                watermarks: input.watermarks().to_vec(),
                ..EvalResult::default()
            };
            drop(input);
            inherit_metadata(&mut self.metadata, &[&meta]);
            snapshot.metadata = meta;
            read_res?;
        }

        let mut result = EvalResult {
            kind: ResultKind::Vector,
            ..EvalResult::default()
        };
        // Evaluate each variant against the single authorized snapshot.
        let mut sub_state = MetricState {
            plan: self.plan,
            src: &snapshot,
            account: self.account,
            held: 0,
            metadata: EvalResult::default(),
            variant_input: true,
            regex_scope: self.regex_scope.clone(),
            budget: self.budget.clone(),
            per_step: true,
            unions: HashMap::new(),
            union_held: 0,
            union_tried: false,
        };

        let eval_res: Result<(), QueryError> = (|| {
            for (index, expr) in n.variants.iter().enumerate() {
                let r = sub_state.eval(expr, at)?;
                sub_state.reserve(result_bytes(&r) * 2)?;
                for mut series in r.vector {
                    series.labels = set_label(&series.labels, "__variant__", &index.to_string());
                    result.vector.push(series);
                }
            }
            Ok(())
        })();

        self.budget = sub_state.budget;
        inherit_metadata(&mut self.metadata, &[&sub_state.metadata]);
        self.account.release(sub_state.held);
        eval_res?;
        Ok(result)
    }

    fn variants_fetch(&self, n: &VariantsExpr) -> Result<(i64, i64), QueryError> {
        let (start, end) = if self.plan.evaluation.instant {
            (self.plan.evaluation.time_ns, self.plan.evaluation.time_ns)
        } else {
            (self.plan.evaluation.start_ns, self.plan.evaluation.end_ns)
        };
        let last = metric_sub(end, n.range.offset)?;
        let first = metric_sub(metric_sub(start, n.range.offset)?, n.range.interval)?;
        Ok((first, last))
    }
}

fn select_rows_from<'s>(
    src: &'s dyn LogSource,
    profile: &Profile,
    p: &PipelinePlan,
    start: i64,
    end: i64,
) -> Result<Box<dyn LogIterator + 's>, QueryError> {
    let matchers: Vec<LabelMatcher> = p
        .matchers
        .iter()
        .map(|m| LabelMatcher {
            name: m.name.clone(),
            op: MatchOp::parse(&m.op).unwrap_or(MatchOp::Eq),
            value: m.value.clone(),
        })
        .collect();
    let selection = LogSelection {
        start_ns: start,
        end_ns: end,
        matchers,
        backward: false,
        profile: profile.clone(),
    };
    src.select(&selection)
}

fn select_entries_from<'s>(
    src: &'s dyn LogSource,
    profile: &Profile,
    account: &'s dyn Account,
    p: PipelinePlan,
    start: i64,
    end: i64,
) -> Result<Box<dyn EntryIterator + 's>, QueryError> {
    let it = select_rows_from(src, profile, &p, start, end)?;
    Ok(Box::new(PipelineEntries {
        input: it,
        plan: p,
        account,
    }))
}

/// Evaluates a compiled LogQL plan (streams, instant metric, or range matrix) against `src`.
pub fn evaluate(
    plan: &Plan,
    src: &dyn LogSource,
    account: &dyn Account,
) -> Result<(EvalResult, Vec<Diagnostic>), QueryError> {
    evaluate_mode(plan, src, account, false)
}

/// Evaluates a compiled LogQL plan, optionally forcing per-step evaluation (disabling union scan)
/// for differential verification.
pub fn evaluate_mode(
    plan: &Plan,
    src: &dyn LogSource,
    account: &dyn Account,
    per_step: bool,
) -> Result<(EvalResult, Vec<Diagnostic>), QueryError> {
    let (checked, ds) = check(&plan.expression.expr, &plan.profile)?;
    check_capabilities(&plan.expression.expr, &plan.profile)?;
    if checked.value_type != plan.expression.value_type {
        return Err(QueryError::Fault(Fault::from(Cause::Invalid(
            InvalidReason::Batch,
        ))));
    }
    if checked.value_type == LogqlType::Logs {
        let r = evaluate_logs(plan, src, LogOrder::Backward, 5_000_000, account)?;
        return Ok((r, ds));
    }

    let mut state = MetricState {
        plan,
        src,
        account,
        held: 0,
        metadata: EvalResult::default(),
        variant_input: false,
        regex_scope: None,
        budget: RepetitionBudget::new(),
        per_step,
        unions: HashMap::new(),
        union_held: 0,
        union_tried: false,
    };

    let (start, end, step) = if plan.evaluation.instant {
        (plan.evaluation.time_ns, plan.evaluation.time_ns, 1i64)
    } else {
        if plan.evaluation.step_ns <= 0 || plan.evaluation.end_ns < plan.evaluation.start_ns {
            return Err(QueryError::Fault(Fault::from(Cause::Invalid(
                InvalidReason::Batch,
            ))));
        }
        (
            plan.evaluation.start_ns,
            plan.evaluation.end_ns,
            plan.evaluation.step_ns,
        )
    };
    let count = ((end as i128 - start as i128) as u128) / (step as u128);
    if count >= 5_000_000 {
        return Err(QueryError::Fault(Fault::from(Cause::QuotaExceeded)));
    }

    let mut result = EvalResult {
        kind: if plan.evaluation.instant {
            ResultKind::Vector
        } else {
            ResultKind::Matrix
        },
        ..EvalResult::default()
    };

    let run_res: Result<(), QueryError> = (|| {
        let mut index: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut at = start;
        loop {
            let mark = state.held;
            let mut r = if state.per_step {
                state.eval(&plan.expression.expr, at)?
            } else {
                let saved_budget = state.budget.clone();
                let saved_meta = state.metadata.clone();
                match state.eval(&plan.expression.expr, at) {
                    Ok(ok) => ok,
                    Err(e) if state.union_tried && is_quota(&e) => {
                        state.drop_unions();
                        state.budget = saved_budget;
                        state.metadata = saved_meta;
                        state.eval(&plan.expression.expr, at)?
                    }
                    Err(e) => return Err(e),
                }
            };
            floor_sample_times(&mut r);
            if plan.evaluation.instant {
                if r.kind == ResultKind::Vector
                    && !metric_preserves_value_order(&plan.expression.expr)
                {
                    r.vector
                        .sort_by(|a, b| compare_labels(&a.labels, &b.labels));
                    account.check()?;
                }
                result = r;
                return Ok(());
            }
            let transient = state.held - mark;
            if r.kind == ResultKind::Scalar {
                let v = r.scalar.as_ref().map_or(0.0, Sample::as_f64);
                r.vector = vec![metric_series(src.project_id(), Vec::new(), at, v)];
            }
            floor_sample_times(&mut r);
            for series in r.vector {
                let key = label_key(&series.labels);
                let existing = index.get(&key).copied();
                let mut cost = 48i64;
                if existing.is_none() {
                    cost += series_bytes(&Series {
                        project: src.project_id(),
                        labels: series.labels.clone(),
                        samples: Vec::new(),
                        drop_name: false,
                    }) + (key.len() as i64)
                        + 64;
                }
                if let Err(e) = state.reserve(cost) {
                    if state.union_held > 0 && is_quota(&e) {
                        state.drop_unions();
                        state.reserve(cost)?;
                    } else {
                        return Err(e);
                    }
                }
                let idx = match existing {
                    Some(i) => i,
                    None => {
                        let i = result.matrix.len();
                        index.insert(key, i);
                        result.matrix.push(Series {
                            project: src.project_id(),
                            labels: series.labels,
                            samples: Vec::new(),
                            drop_name: false,
                        });
                        i
                    }
                };
                result.matrix[idx].samples.extend(series.samples);
            }
            account.release(transient);
            state.held -= transient;
            if (end as i128 - at as i128) < (step as i128) {
                break;
            }
            at += step;
        }
        state.drop_unions();
        result
            .matrix
            .sort_by(|a, b| compare_labels(&a.labels, &b.labels));
        account.check()?;
        Ok(())
    })();

    state.drop_unions();
    inherit_metadata(&mut result, &[&state.metadata]);
    account.release(state.held);
    run_res?;
    account.check()?;
    account.reserve(result_bytes(&result))?;
    Ok((result, ds))
}

/// Evaluates a raw log query with direction and limit.
pub fn evaluate_logs(
    plan: &Plan,
    src: &dyn LogSource,
    order: LogOrder,
    limit: u64,
    account: &dyn Account,
) -> Result<EvalResult, QueryError> {
    evaluate_logs_interval(plan, src, order, limit, 0, account)
}

/// Evaluates a raw log query with direction, limit, and interval thinning (preserving pre-epoch
/// multiplicity semantics).
pub fn evaluate_logs_interval(
    plan: &Plan,
    src: &dyn LogSource,
    order: LogOrder,
    limit: u64,
    interval: i64,
    account: &dyn Account,
) -> Result<EvalResult, QueryError> {
    if interval < 0 {
        return Err(QueryError::Fault(Fault::from(Cause::Invalid(
            InvalidReason::Batch,
        ))));
    }
    let Expr::Log(log) = &plan.expression.expr else {
        return Err(QueryError::Fault(Fault::from(Cause::Invalid(
            InvalidReason::Batch,
        ))));
    };
    check(&plan.expression.expr, &plan.profile)?;

    let (start, end) = if plan.evaluation.instant {
        let end = plan.evaluation.time_ns;
        let mut lookback = 30_000_000_000i64;
        if let Some(raw) = plan.profile.configuration.get("instant_log_lookback_ns") {
            lookback = config_i64(raw)?;
            if lookback <= 0 {
                return Err(QueryError::Fault(Fault::from(Cause::Invalid(
                    InvalidReason::Batch,
                ))));
            }
        }
        let left = metric_sub(end, lookback)?;
        (left, end)
    } else {
        (plan.evaluation.start_ns, plan.evaluation.end_ns)
    };
    if start >= end {
        return Err(QueryError::Fault(Fault::from(Cause::Invalid(
            InvalidReason::Batch,
        ))));
    }

    let state = MetricState {
        plan,
        src,
        account,
        held: 0,
        metadata: EvalResult::default(),
        variant_input: false,
        regex_scope: None,
        budget: RepetitionBudget::new(),
        per_step: true,
        unions: HashMap::new(),
        union_held: 0,
        union_tried: false,
    };
    let p = state.pipeline_for(log)?;
    let mut bound = LogBound {
        units: limit,
        per_row: interval > 0,
    };

    let mut result = EvalResult {
        kind: ResultKind::Streams,
        ..EvalResult::default()
    };
    let mut held = 0i64;

    let run_res: Result<(), QueryError> = (|| {
        loop {
            let input = state.select_entries(p.clone(), start, end)?;
            let mut inputs: Vec<Box<dyn EntryIterator + '_>> = vec![input];
            let mut merged = merge_bounded(&mut inputs, order, bound, account, true)?;
            if limit == 0 {
                let meta = EvalResult {
                    partial: merged.partial(),
                    watermarks: merged.watermarks(),
                    ..EvalResult::default()
                };
                inherit_metadata(&mut result, &[&meta]);
                merged.close()?;
                return Ok(());
            }
            let emitted = emit_logs(
                src.project_id(),
                account,
                &mut merged,
                order,
                limit,
                interval,
                &mut result,
                &mut held,
            )?;
            let truncated = merged.truncated;
            let partial = merged.partial();
            let watermarks = merged.watermarks();
            merged.close()?;
            if interval == 0 || emitted == limit || !truncated {
                let meta = EvalResult {
                    partial,
                    watermarks,
                    ..EvalResult::default()
                };
                inherit_metadata(&mut result, &[&meta]);
                return Ok(());
            }
            account.release(held);
            held = 0;
            result.logs.clear();
            bound.units = if bound.units > u64::MAX / 4 {
                u64::MAX
            } else {
                bound.units * 4
            };
        }
    })();

    account.release(held);
    run_res?;
    present_logs(&mut result.logs);
    account.check()?;
    account.reserve(result_bytes(&result))?;
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn emit_logs(
    project: Id,
    account: &dyn Account,
    merged: &mut OrderedLogs<'_>,
    order: LogOrder,
    limit: u64,
    interval: i64,
    result: &mut EvalResult,
    held: &mut i64,
) -> Result<u64, QueryError> {
    let mut previous = 0i64;
    let mut have_previous = false;
    let mut emitted = 0u64;
    while let Some(mut r) = merged.next_entry()? {
        if interval > 0 && have_previous && previous >= 0 {
            let distance = match order {
                LogOrder::Backward => (previous as i128 - r.entry.timestamp as i128) as u128,
                LogOrder::Forward => (r.entry.timestamp as i128 - previous as i128) as u128,
            };
            if distance < interval as u128 {
                account.release(r.bytes);
                continue;
            }
        }
        if interval > 0 && r.entry.timestamp >= 0 {
            r.entry.multiplicity = 1;
        }
        if limit > 0 && r.entry.multiplicity > limit - emitted {
            r.entry.multiplicity = limit - emitted;
        }
        let l = LogEntry {
            project,
            id: r.entry.id,
            source: r.entry.source,
            timestamp_ns: r.entry.timestamp,
            multiplicity: r.entry.multiplicity,
            line: r.entry.line,
            labels: r.labels,
            stream_labels: r.original_stream_labels,
            structured_metadata: r.original_structured_metadata,
        };
        let cost = log_bytes(&l) + 64;
        if let Err(e) = account.reserve(cost) {
            account.release(r.bytes);
            return Err(QueryError::Fault(e));
        }
        *held += cost;
        previous = l.timestamp_ns;
        have_previous = true;
        emitted += l.multiplicity;
        result.logs.push(l);
        account.release(r.bytes);
        if limit > 0 && emitted == limit {
            break;
        }
    }
    Ok(emitted)
}

fn present_logs(logs: &mut [LogEntry]) {
    let mut i = 0usize;
    while i < logs.len() {
        let mut j = i + 1;
        while j < logs.len() && logs[j].timestamp_ns == logs[i].timestamp_ns {
            j += 1;
        }
        if j - i > 1 {
            let mut keyed: Vec<(String, LogEntry)> = logs[i..j]
                .iter()
                .map(|l| (label_string(&l.labels), l.clone()))
                .collect();
            keyed.sort_by(|a, b| a.0.cmp(&b.0));
            for (k, (_, l)) in keyed.into_iter().enumerate() {
                logs[i + k] = l;
            }
        }
        i = j;
    }
}

fn aggregate_metric(
    n: &CallExpr,
    args: &[EvalResult],
    at: i64,
    project: Id,
    p: &Profile,
    check: &mut dyn FnMut() -> Result<(), QueryError>,
) -> Result<EvalResult, QueryError> {
    let mut r = EvalResult {
        kind: ResultKind::Vector,
        ..EvalResult::default()
    };
    let last_arg = args.last().unwrap();
    if last_arg.kind != ResultKind::Vector {
        return Err(QueryError::Language(type_error(
            n.span,
            "aggregation operand is not a vector",
            "function.arguments",
        )));
    }
    let mut v = last_arg.vector.clone();
    if n.name == "approx_topk" {
        v = approximate_metric(&v, p, check)?;
    }
    if n.name == "sort" || n.name == "sort_desc" {
        sort_metric(&mut v, n.name == "sort_desc");
        check()?;
        r.vector = v;
        return Ok(r);
    }
    let mut k = 0usize;
    if matches!(n.name.as_str(), "topk" | "bottomk" | "approx_topk") {
        let f = args[0].scalar.as_ref().map_or(0.0, Sample::as_f64);
        if f.is_nan() || f.is_infinite() || f >= (i64::MAX as f64) || f < (i64::MIN as f64) {
            return Err(QueryError::Language(type_error(
                n.span,
                "aggregation parameter outside integer range",
                "type.expression-invalid",
            )));
        }
        if f <= 0.0 {
            return Ok(r);
        }
        k = f as usize;
    }

    let mut groups: HashMap<Vec<u8>, (Vec<Label>, Vec<Series>)> = HashMap::new();
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let grouping = n.grouping.as_deref().unwrap_or(&[]);
    for series in v {
        check()?;
        let labels = group_labels(&series.labels, grouping, n.without);
        let key = label_key(&labels);
        if !groups.contains_key(&key) {
            keys.push(key.clone());
            groups.insert(key.clone(), (labels, Vec::new()));
        }
        groups.get_mut(&key).unwrap().1.push(series);
    }
    keys.sort();
    for key in keys {
        check()?;
        let (labels, mut g_series) = groups.remove(&key).unwrap();
        if k > 0 {
            sort_metric(&mut g_series, n.name != "bottomk");
            r.vector.extend(g_series.into_iter().take(k));
            continue;
        }
        let mut ps: Vec<RangePoint> = g_series
            .iter()
            .map(|s| RangePoint {
                at,
                v: s.samples.first().map_or(0.0, Sample::as_f64),
                n: 1,
                hash: 0,
            })
            .collect();
        let stat_name = if n.name == "count" {
            "count_over_time".to_string()
        } else {
            format!("{}_over_time", n.name)
        };
        if let Some(f) = range_statistic(&stat_name, &mut ps, 0.0, 1, None, check)? {
            r.vector.push(metric_series(project, labels, at, f));
        }
    }
    Ok(r)
}

fn sort_metric(v: &mut [Series], desc: bool) {
    v.sort_by(|sa, sb| {
        let a = sa.samples.first().map_or(0.0, Sample::as_f64);
        let b = sb.samples.first().map_or(0.0, Sample::as_f64);
        if a.is_nan() && b.is_nan() {
            return Ordering::Equal;
        }
        if a.is_nan() {
            return Ordering::Greater;
        }
        if b.is_nan() {
            return Ordering::Less;
        }
        if a == b {
            return compare_labels(&sa.labels, &sb.labels);
        }
        if desc {
            b.partial_cmp(&a).unwrap_or(Ordering::Equal)
        } else {
            a.partial_cmp(&b).unwrap_or(Ordering::Equal)
        }
    });
}

fn approximate_metric(
    v: &[Series],
    p: &Profile,
    check: &mut dyn FnMut() -> Result<(), QueryError>,
) -> Result<Vec<Series>, QueryError> {
    let mut capacity: i64 = 10_000;
    if let Some(raw) = p.configuration.get("count_min_sketch_heap_size") {
        capacity = config_i64(raw)?;
    }
    if capacity < -1 {
        return Err(QueryError::Fault(Fault::from(Cause::Invalid(
            InvalidReason::Batch,
        ))));
    }
    if capacity <= 0 {
        return Ok(Vec::new());
    }
    let cap = capacity as usize;
    let mut buckets = vec![0.0f64; METRIC_SKETCH_WIDTH * METRIC_SKETCH_DEPTH];
    let mut items: Vec<(Series, u64, [usize; METRIC_SKETCH_DEPTH])> = Vec::new();
    let mut observed: HashSet<u64> = HashSet::with_capacity(cap.min(v.len()));
    let mut buf = Vec::new();

    let estimate = |buckets: &[f64], positions: &[usize; METRIC_SKETCH_DEPTH]| -> f64 {
        let mut res = u64::MAX as f64;
        for &pos in positions {
            if buckets[pos] < res {
                res = buckets[pos];
            }
        }
        res
    };

    let sift_up = |items: &mut Vec<(Series, u64, [usize; METRIC_SKETCH_DEPTH])>,
                   buckets: &[f64],
                   mut i: usize| {
        while i > 0 {
            let parent = (i - 1) / 2;
            if estimate(buckets, &items[i].2) < estimate(buckets, &items[parent].2) {
                items.swap(i, parent);
                i = parent;
            } else {
                break;
            }
        }
    };

    let sift_down = |items: &mut Vec<(Series, u64, [usize; METRIC_SKETCH_DEPTH])>,
                     buckets: &[f64],
                     mut i: usize| {
        loop {
            let left = 2 * i + 1;
            if left >= items.len() {
                break;
            }
            let mut smallest = left;
            if left + 1 < items.len()
                && estimate(buckets, &items[left + 1].2) < estimate(buckets, &items[left].2)
            {
                smallest = left + 1;
            }
            if estimate(buckets, &items[smallest].2) < estimate(buckets, &items[i].2) {
                items.swap(i, smallest);
                i = smallest;
            } else {
                break;
            }
        }
    };

    for series in v {
        check()?;
        metric_append_label_bytes(&mut buf, &series.labels);
        let id = metric_xxh64(&buf);
        let positions = metric_sketch_positions(&buf);
        let weight = series.samples.first().map_or(0.0, Sample::as_f64);
        for &pos in &positions {
            buckets[pos] += weight;
        }
        if observed.insert(id) {
            items.push((series.clone(), id, positions));
            let last = items.len() - 1;
            sift_up(&mut items, &buckets, last);
        } else if !items.is_empty()
            && compare_labels(&items[0].0.labels, &series.labels) == Ordering::Equal
        {
            sift_down(&mut items, &buckets, 0);
        }
        if items.len() > cap {
            let gone = items.swap_remove(0);
            if !items.is_empty() {
                sift_down(&mut items, &buckets, 0);
            }
            observed.remove(&gone.1);
        }
    }

    let out = items
        .into_iter()
        .map(|(mut series, _, positions)| {
            let est = estimate(&buckets, &positions);
            let t = series.samples.first().map_or(0, |s| s.time_ns);
            series.samples = vec![Sample::from_f64(t, est)];
            series
        })
        .collect();
    Ok(out)
}

fn metric_sketch_positions(data: &[u8]) -> [usize; METRIC_SKETCH_DEPTH] {
    // FNV-1a 32-bit
    let mut first: u32 = 2_166_136_261;
    for &b in data {
        first ^= b as u32;
        first = first.wrapping_mul(16_777_619);
    }
    // Jenkins one-at-a-time 32-bit
    let mut second: u32 = 0;
    for &b in data {
        second = second.wrapping_add(b as u32).wrapping_mul(1025);
        second ^= second >> 6;
    }
    second = second.wrapping_mul(9);
    second ^= second >> 11;
    second = second.wrapping_mul(32_769);

    let mut out = [0usize; METRIC_SKETCH_DEPTH];
    for (row, slot) in out.iter_mut().enumerate() {
        let col =
            first.wrapping_add((row as u32).wrapping_mul(second)) % (METRIC_SKETCH_WIDTH as u32);
        *slot = (col as usize) + row * METRIC_SKETCH_WIDTH;
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn binary_metric(
    span: crate::syntax::SourceRange,
    op: &str,
    matching: &VectorMatching,
    return_bool: bool,
    a: &EvalResult,
    b: &EvalResult,
    at: i64,
    project: Id,
    check: &mut dyn FnMut() -> Result<(), QueryError>,
) -> Result<EvalResult, QueryError> {
    let mut r = EvalResult {
        kind: ResultKind::Vector,
        ..EvalResult::default()
    };
    if a.kind == ResultKind::Scalar && b.kind == ResultKind::Scalar {
        let av = a.scalar.as_ref().map_or(0.0, Sample::as_f64);
        let bv = b.scalar.as_ref().map_or(0.0, Sample::as_f64);
        let (f, _) = metric_operation(op, av, bv)?;
        return Ok(EvalResult {
            kind: ResultKind::Scalar,
            scalar: Some(Sample::from_f64(at, f)),
            ..EvalResult::default()
        });
    }
    if a.kind == ResultKind::Scalar || b.kind == ResultKind::Scalar {
        let left_scalar = a.kind == ResultKind::Scalar;
        let (vec_side, sc_val) = if left_scalar {
            (&b.vector, a.scalar.as_ref().map_or(0.0, Sample::as_f64))
        } else {
            (&a.vector, b.scalar.as_ref().map_or(0.0, Sample::as_f64))
        };
        for series in vec_side {
            check()?;
            let sv = series.samples.first().map_or(0.0, Sample::as_f64);
            let (x, y) = if left_scalar {
                (sc_val, sv)
            } else {
                (sv, sc_val)
            };
            let (mut f, keep) = metric_operation(op, x, y)?;
            if is_comparison_metric(op) && !return_bool {
                f = sv;
            }
            if keep || return_bool {
                r.vector
                    .push(metric_series(project, series.labels.clone(), at, f));
            }
        }
        return Ok(r);
    }

    let is_set = matches!(op, "and" | "or" | "unless");
    let swap = !is_set && matching.cardinality == "group_right";
    let (left, right) = if swap {
        (&b.vector, &a.vector)
    } else {
        (&a.vector, &b.vector)
    };
    let mut groups: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut used: HashSet<usize> = HashSet::new();
    for (i, x) in right.iter().enumerate() {
        check()?;
        let key = match_metric_labels(&x.labels, matching);
        let entry = groups.entry(key).or_default();
        if !is_set && !entry.is_empty() {
            return Err(QueryError::Language(type_error(
                span,
                "many-to-many vector matching is not allowed",
                "type.expression-invalid",
            )));
        }
        entry.push(i);
    }
    for x in left {
        check()?;
        let key = match_metric_labels(&x.labels, matching);
        let matches = groups.get(&key);
        if is_set {
            let has_match = matches.is_some_and(|m| !m.is_empty());
            let keep = op == "or" || (op == "and" && has_match) || (op == "unless" && !has_match);
            if keep {
                r.vector.push(x.clone());
            }
            if let Some(ms) = matches {
                for &j in ms {
                    used.insert(j);
                }
            }
            continue;
        }
        let Some(ms) = matches else {
            continue;
        };
        if ms.is_empty() {
            continue;
        }
        if !seen.insert(key) && matching.cardinality.is_empty() {
            return Err(QueryError::Language(type_error(
                span,
                "many-to-one vector matching requires grouping",
                "type.expression-invalid",
            )));
        }
        let y = &right[ms[0]];
        let xv = x.samples.first().map_or(0.0, Sample::as_f64);
        let yv = y.samples.first().map_or(0.0, Sample::as_f64);
        let (xf, yf) = if swap { (yv, xv) } else { (xv, yv) };
        let (mut f, keep) = metric_operation(op, xf, yf)?;
        if is_comparison_metric(op) && !return_bool {
            f = xf;
        }
        let mut labels = x.labels.clone();
        if matching.cardinality.is_empty() {
            if matching.on {
                labels = on_metric_labels(&labels, matching.labels.as_deref().unwrap_or(&[]));
            } else if let Some(ref ign) = matching.labels {
                labels = remove_metric_labels_owned(&labels, ign);
            }
        } else {
            for name in &matching.include {
                let val = get_label(&y.labels, name).to_string();
                labels = set_label(&labels, name, &val);
            }
        }
        if keep || return_bool {
            r.vector.push(metric_series(project, labels, at, f));
        }
    }
    if op == "or" {
        for (i, y) in right.iter().enumerate() {
            check()?;
            if !used.contains(&i) {
                r.vector.push(y.clone());
            }
        }
    }
    if !is_set {
        unique_metric_series(&r.vector)?;
    }
    Ok(r)
}

fn match_metric_labels(ls: &[Label], m: &VectorMatching) -> Vec<u8> {
    if m.on {
        return label_key(&on_metric_labels(ls, m.labels.as_deref().unwrap_or(&[])));
    }
    let mut drop_names = vec!["__name__".to_string()];
    if let Some(ref extra) = m.labels {
        drop_names.extend(extra.iter().cloned());
    }
    label_key(&remove_metric_labels_owned(ls, &drop_names))
}

fn on_metric_labels(ls: &[Label], names: &[String]) -> Vec<Label> {
    ls.iter()
        .filter(|l| names.iter().any(|n| n == &l.name))
        .cloned()
        .collect()
}

fn is_comparison_metric(op: &str) -> bool {
    matches!(op, "==" | "!=" | ">" | "<" | ">=" | "<=")
}

fn metric_operation(op: &str, a: f64, b: f64) -> Result<(f64, bool), QueryError> {
    let yes = match op {
        "+" => return Ok((a + b, true)),
        "-" => return Ok((a - b, true)),
        "*" => return Ok((a * b, true)),
        "/" => return Ok((a / b, true)),
        "%" => return Ok((mod_f64(a, b), true)),
        "^" => return Ok((pow(a, b), true)),
        "==" => a == b,
        "!=" => a != b,
        ">" => a > b,
        "<" => a < b,
        ">=" => a >= b,
        "<=" => a <= b,
        _ => {
            return Err(QueryError::Fault(Fault::from(Cause::Invalid(
                InvalidReason::Batch,
            ))));
        }
    };
    Ok(if yes { (1.0, true) } else { (0.0, false) })
}

fn unique_metric_series(v: &[Series]) -> Result<(), QueryError> {
    let mut seen = HashSet::with_capacity(v.len());
    for s in v {
        if !seen.insert(label_key(&s.labels)) {
            return Err(QueryError::Fault(Fault::from(Cause::Conflict)));
        }
    }
    Ok(())
}

fn variants_window(n: &VariantsExpr, at: i64) -> Result<(i64, i64), QueryError> {
    let mut ranges: Vec<&RangeExpr> = Vec::new();
    fn collect<'a>(x: &'a Expr, out: &mut Vec<&'a RangeExpr>) {
        match x {
            Expr::Range(r) => out.push(r),
            Expr::Unary { expr, .. } => collect(expr, out),
            Expr::Binary { left, right, .. } => {
                collect(left, out);
                collect(right, out);
            }
            Expr::Call(c) => {
                for a in &c.args {
                    collect(a, out);
                }
            }
            _ => {}
        }
    }
    for v in &n.variants {
        collect(v, &mut ranges);
    }
    if ranges.is_empty() {
        ranges.push(&n.range);
    }
    let mut left = 0i64;
    let mut right = 0i64;
    for (i, r) in ranges.iter().enumerate() {
        let hi = metric_sub(at, r.offset)?;
        let lo = metric_sub(hi, r.interval)?;
        if hi == i64::MAX {
            return Err(QueryError::Fault(Fault::from(Cause::Invalid(
                InvalidReason::Batch,
            ))));
        }
        if i == 0 || lo < left {
            left = lo;
        }
        if i == 0 || hi > right {
            right = hi;
        }
    }
    Ok((left, right))
}

fn same_pipeline(p: &PipelinePlan, l: &LogExpr) -> bool {
    if p.matchers.len() != l.matchers.len() || p.stages.len() != l.stages.len() {
        return false;
    }
    for (a, b) in p.matchers.iter().zip(&l.matchers) {
        if a != b {
            return false;
        }
    }
    for (a, b) in p.stages.iter().zip(&l.stages) {
        if a.span != b.span {
            return false;
        }
    }
    true
}

fn is_quota(e: &QueryError) -> bool {
    matches!(e, QueryError::Fault(f) if f.code() == Code::Quota)
}

fn metric_preserves_value_order(expr: &Expr) -> bool {
    if matches!(expr, Expr::Variants(_)) {
        return false;
    }
    fn visit(e: &Expr) -> bool {
        match e {
            Expr::Call(c) => {
                if c.name == "sort" || c.name == "sort_desc" {
                    return true;
                }
                c.args.iter().any(visit)
            }
            Expr::Binary { left, right, .. } => visit(left) || visit(right),
            Expr::Unary { expr, .. } => visit(expr),
            _ => false,
        }
    }
    visit(expr)
}

fn config_i64(raw: &serde_json::Value) -> Result<i64, QueryError> {
    if let Some(s) = raw.as_str() {
        return s
            .parse::<i64>()
            .map_err(|_| QueryError::Fault(Fault::from(Cause::Invalid(InvalidReason::Batch))));
    }
    raw.as_i64()
        .ok_or_else(|| QueryError::Fault(Fault::from(Cause::Invalid(InvalidReason::Batch))))
}

fn floor_sample_times(r: &mut EvalResult) {
    let floor = |v: i64| -> i64 {
        const MS: i64 = 1_000_000;
        if v % MS == 0 {
            return v;
        }
        let mut q = v / MS;
        if v < 0 {
            q -= 1;
        }
        q * MS
    };
    if r.kind == ResultKind::Scalar
        && let Some(ref mut sc) = r.scalar
    {
        sc.time_ns = floor(sc.time_ns);
    }
    for s in &mut r.vector {
        for sm in &mut s.samples {
            sm.time_ns = floor(sm.time_ns);
        }
    }
}
