// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Offline native-observation replay runner (`O63-1`, `O29-1`, `O71-1`, `C06-4`).
//!
//! Every report produced here is explicitly stamped with `ObservationProvenance::NativeRecorded`:
//! native observations prove owned engine parity offline without a container runtime, and
//! NEVER replace digest-locked OCI oracle rows in the release gate (`O63-1`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sp_gotemplate::{FuncSet, Template, TemplateInput, TemplateRuntime};
use sp_model::{Code, Cursor, Id, Label};
use sp_query::logql::{
    EntryIterator, LogOrder, LogqlType, PipelineEntry, PipelineResult, merge_logs,
};
use sp_query::profile::{PROFILE_LOGQL_3_5_2, PROFILE_PROMQL_3_1_0, Profile, Registry};
use sp_query::promql::{PrometheusConfigProfile, QueryOptions, resolve_prometheus_scrape_config};
use sp_query::scan::{
    CompiledMatcherSet, LogIterator, LogSelection, LogSource, MetricIterator, MetricSelection,
    MetricSource,
};
use sp_query::syntax::QueryError;
use sp_query::value::{BoundedAccount, Evaluation, LogEntry, ResultKind, Sample, Series};

use crate::compare::{
    ConfigurationObservation, ConfigurationScenario, EvaluationAnnotation, EvaluationCase,
    EvaluationError, EvaluationObservation, EvaluationSample, EvaluationSeries, LogQLCase,
    LogQLEntry, LogQLError, LogQLObservation, LogQLPipeline, LogQLValue, Mismatch,
    NativeHistogramJson, WireLabel, compare_configuration, compare_evaluation,
    compare_evaluation_case, compare_logql, validate_unordered_vector,
};
use crate::manifest::{SourceLock, read_locked_bytes};
use crate::oracle::ObservationProvenance;

fn eval_project_id() -> Id {
    Id::from_bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).expect("nonzero")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayFailure {
    pub profile: String,
    pub case_id: String,
    pub query: String,
    pub mismatches: Vec<Mismatch>,
}

/// Machine-readable summary of an offline native-observation replay (`O63-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayReport {
    pub fixture: String,
    pub provenance: ObservationProvenance,
    pub total: usize,
    pub matched: usize,
    pub mismatched: usize,
    pub failures: Vec<ReplayFailure>,
}

impl ReplayReport {
    pub fn is_clean(&self) -> bool {
        self.mismatched == 0 && self.total > 0 && self.matched == self.total
    }
}

/// Syntax range observation for PromQL parser range conformance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntaxRangeObservation {
    pub accepted: bool,
    pub start_byte: usize,
    pub end_byte: usize,
}

fn parse_i64_opt(s: &str) -> i64 {
    if s.is_empty() {
        0
    } else {
        s.parse::<i64>().unwrap_or(0)
    }
}

fn parse_u64_opt(s: &str) -> u64 {
    if s.is_empty() {
        0
    } else {
        s.parse::<u64>().unwrap_or(0)
    }
}

fn parse_id_or(s: &str, fallback_seq: u64) -> Id {
    if let Ok(id) = s.parse::<Id>() {
        return id;
    }
    let mut bytes = [0u8; 16];
    bytes[8..16].copy_from_slice(&fallback_seq.max(1).to_be_bytes());
    Id::from_bytes(bytes).expect("nonzero")
}

/// In-memory PromQL fixture source matching `CompiledMatcherSet` + exact `[start_ns, end_ns)`.
struct PromqlFixtureSource {
    project: Id,
    series: Vec<Series>,
}

struct PromqlFixtureIter {
    series: Vec<Series>,
    pos: usize,
}

impl MetricIterator for PromqlFixtureIter {
    fn next_series(&mut self) -> Result<Option<Series>, QueryError> {
        if self.pos < self.series.len() {
            let s = self.series[self.pos].clone();
            self.pos += 1;
            Ok(Some(s))
        } else {
            Ok(None)
        }
    }

    fn partial(&self) -> bool {
        false
    }

    fn watermarks(&self) -> &[Cursor] {
        &[]
    }
}

impl MetricSource for PromqlFixtureSource {
    fn project_id(&self) -> Id {
        self.project
    }

    fn select(&self, req: &MetricSelection) -> Result<Box<dyn MetricIterator + '_>, QueryError> {
        let compiled = CompiledMatcherSet::compile(&req.profile, &req.matchers)?;
        let edition = req.profile.regex_edition()?;
        let mut scope = sp_goregex::ExecuteScope::new(edition, sp_goregex::Limits::default())
            .map_err(|_| {
                QueryError::fault(sp_model::Fault::from(sp_model::Cause::QuotaExceeded))
            })?;
        let mut out = Vec::new();
        for s in &self.series {
            if !compiled.matches(&s.labels, &mut scope)? {
                continue;
            }
            let samples: Vec<Sample> = s
                .samples
                .iter()
                .filter(|p| p.time_ns >= req.start_ns && p.time_ns < req.end_ns)
                .cloned()
                .collect();
            if samples.is_empty() {
                continue;
            }
            out.push(Series {
                project: s.project,
                labels: s.labels.clone(),
                samples,
                drop_name: false,
            });
        }
        Ok(Box::new(PromqlFixtureIter {
            series: out,
            pos: 0,
        }))
    }
}

/// Evaluates one PromQL [`EvaluationCase`] using the owned `sp-query` engine.
pub fn observe_owned_evaluation(
    case: &EvaluationCase,
    profile: &Profile,
) -> Result<EvaluationObservation, String> {
    let mut obs = EvaluationObservation {
        id: case.id.clone(),
        ..EvaluationObservation::default()
    };
    let mut diagnostics = Vec::new();
    let eval_res: Result<(), QueryError> = (|| {
        let ast = sp_query::promql::parse(&case.query, profile)?;
        let (typed, check_diags) = sp_query::promql::check(&ast, profile)?;
        diagnostics.extend(check_diags);
        let ev = Evaluation {
            instant: case.kind == "instant",
            time_ns: parse_i64_opt(&case.time),
            start_ns: parse_i64_opt(&case.start),
            end_ns: parse_i64_opt(&case.end),
            step_ns: parse_i64_opt(&case.step),
        };
        let mut plan = sp_query::promql::build_plan(typed, ev, profile)?;
        let lb = parse_i64_opt(&case.lookback_ns);
        if lb > 0 {
            plan = plan.with_options(QueryOptions {
                lookback_ns: lb,
                per_step_stats: false,
            });
        }
        let sq = parse_i64_opt(&case.subquery_step_ns);
        if sq > 0 {
            plan.subquery_step_ns = sq;
        }
        let project = eval_project_id();
        let mut series = Vec::new();
        for sr in case.series.as_deref().unwrap_or(&[]) {
            let labels: Vec<Label> = sr
                .labels
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(Label::from)
                .collect();
            let mut samples = Vec::new();
            for sm in sr.samples.as_deref().unwrap_or(&[]) {
                let time_ns = parse_i64_opt(&sm.time);
                let st = sm.start_timestamp_ns.as_deref().map(parse_i64_opt);
                let mut sample = if let Some(ref hjson) = sm.histogram {
                    let h = hjson.to_model().map_err(|_| {
                        QueryError::fault(sp_model::Fault::from(sp_model::Cause::Invalid(
                            sp_model::InvalidReason::Batch,
                        )))
                    })?;
                    Sample::histogram(time_ns, h)
                } else {
                    let bits = u64::from_str_radix(sm.float_bits.as_deref().unwrap_or("0"), 16)
                        .unwrap_or(0);
                    Sample::float(time_ns, bits)
                };
                sample.start_timestamp_ns = st;
                samples.push(sample);
            }
            series.push(Series {
                project,
                labels,
                samples,
                drop_name: false,
            });
        }
        let source = PromqlFixtureSource { project, series };
        let account = BoundedAccount::new(256 << 20);
        let (actual, notes, _stats) = sp_query::promql::evaluate(&plan, &source, &account)?;
        diagnostics.extend(notes);
        obs.partial = actual.partial;
        obs.complete = !actual.partial;
        obs.result_type = actual.kind.as_str().to_owned();
        obs.string = actual.string.clone();

        let map_sample = |s: &Sample| -> EvaluationSample {
            if let Some(ref h) = s.histogram {
                EvaluationSample {
                    time: s.time_ns.to_string(),
                    float_bits: None,
                    histogram: Some(NativeHistogramJson::from_model(h)),
                    start_timestamp_ns: None,
                }
            } else {
                EvaluationSample {
                    time: s.time_ns.to_string(),
                    float_bits: Some(format!("{:016x}", s.float_bits)),
                    histogram: None,
                    start_timestamp_ns: None,
                }
            }
        };

        let mut out_series = Vec::new();
        match actual.kind {
            ResultKind::Scalar => {
                if let Some(ref sc) = actual.scalar {
                    out_series.push(EvaluationSeries {
                        project: None,
                        labels: None,
                        samples: Some(vec![map_sample(sc)]),
                    });
                }
            }
            ResultKind::String => {
                if let Some(ref sc) = actual.scalar {
                    out_series.push(EvaluationSeries {
                        project: None,
                        labels: None,
                        samples: Some(vec![EvaluationSample {
                            time: sc.time_ns.to_string(),
                            float_bits: None,
                            histogram: None,
                            start_timestamp_ns: None,
                        }]),
                    });
                }
            }
            ResultKind::Vector => {
                for s in &actual.vector {
                    out_series.push(EvaluationSeries {
                        project: None,
                        labels: Some(s.labels.iter().map(WireLabel::from).collect()),
                        samples: Some(s.samples.iter().map(map_sample).collect()),
                    });
                }
            }
            ResultKind::Matrix => {
                for s in &actual.matrix {
                    out_series.push(EvaluationSeries {
                        project: None,
                        labels: Some(s.labels.iter().map(WireLabel::from).collect()),
                        samples: Some(s.samples.iter().map(map_sample).collect()),
                    });
                }
            }
            _ => {}
        }
        if !out_series.is_empty() {
            obs.series = Some(out_series);
        }
        Ok(())
    })();

    if !diagnostics.is_empty() {
        obs.annotations = Some(
            diagnostics
                .into_iter()
                .map(|d| {
                    let severity = if d.category.ends_with("Info") || d.category == "info" {
                        "info"
                    } else {
                        "warning"
                    };
                    EvaluationAnnotation {
                        id: d.category,
                        severity: severity.to_owned(),
                        message: d.safe_message,
                        start: d.range.start_byte,
                        end: d.range.end_byte,
                    }
                })
                .collect(),
        );
    }

    if let Err(err) = eval_res {
        match err {
            QueryError::Language(le) => {
                obs.error = Some(EvaluationError {
                    category: le.category.clone(),
                    category_exposed: true,
                    message: le.safe_message,
                    start: le.range.start_byte,
                    end: le.range.end_byte,
                    id: le.code,
                    range_exposed: le.category != "execution",
                });
            }
            other => {
                return Err(format!(
                    "owned evaluation infrastructure failure in {}: {other}",
                    case.id
                ));
            }
        }
    }
    Ok(obs)
}

/// Parses and typechecks one PromQL expression and observes exact syntax error byte ranges.
pub fn observe_owned_syntax(
    expression: &str,
    profile: &Profile,
) -> Result<SyntaxRangeObservation, String> {
    match sp_query::promql::parse(expression, profile) {
        Err(QueryError::Language(le)) => Ok(SyntaxRangeObservation {
            accepted: false,
            start_byte: le.range.start_byte,
            end_byte: le.range.end_byte,
        }),
        Err(other) => Err(format!("syntax infrastructure error: {other}")),
        Ok(ast) => match sp_query::promql::check(&ast, profile) {
            Ok(_) => Ok(SyntaxRangeObservation {
                accepted: true,
                start_byte: 0,
                end_byte: 0,
            }),
            Err(QueryError::Language(le)) => Ok(SyntaxRangeObservation {
                accepted: false,
                start_byte: le.range.start_byte,
                end_byte: le.range.end_byte,
            }),
            Err(other) => Err(format!("typecheck infrastructure error: {other}")),
        },
    }
}

/// In-memory LogQL fixture source matching `CompiledMatcherSet` + `[start_ns, end_ns)`.
struct LogqlFixtureSource {
    project: Id,
    entries: Vec<LogEntry>,
}

struct LogqlFixtureIter {
    entries: Vec<LogEntry>,
    pos: usize,
}

impl LogIterator for LogqlFixtureIter {
    fn next_log(&mut self) -> Result<Option<LogEntry>, QueryError> {
        if self.pos < self.entries.len() {
            let e = self.entries[self.pos].clone();
            self.pos += 1;
            Ok(Some(e))
        } else {
            Ok(None)
        }
    }

    fn partial(&self) -> bool {
        false
    }

    fn watermarks(&self) -> &[Cursor] {
        &[]
    }
}

impl LogSource for LogqlFixtureSource {
    fn project_id(&self) -> Id {
        self.project
    }

    fn select(&self, req: &LogSelection) -> Result<Box<dyn LogIterator + '_>, QueryError> {
        let compiled = CompiledMatcherSet::compile(&req.profile, &req.matchers)?;
        let edition = req.profile.regex_edition()?;
        let mut scope = sp_goregex::ExecuteScope::new(edition, sp_goregex::Limits::default())
            .map_err(|_| {
                QueryError::fault(sp_model::Fault::from(sp_model::Cause::QuotaExceeded))
            })?;
        let mut out = Vec::new();
        for e in &self.entries {
            if e.timestamp_ns < req.start_ns || e.timestamp_ns >= req.end_ns {
                continue;
            }
            if !compiled.matches(&e.stream_labels, &mut scope)? {
                continue;
            }
            out.push(e.clone());
        }
        out.sort_by_key(|e| e.timestamp_ns);
        Ok(Box::new(LogqlFixtureIter {
            entries: out,
            pos: 0,
        }))
    }
}

fn owned_logql_error(err: QueryError) -> LogQLError {
    match err {
        QueryError::Language(le) => LogQLError {
            semantic: le.code,
            category: le.category,
            category_exposed: true,
            message: le.safe_message,
            language_detail: String::new(),
            start_byte: Some(le.range.start_byte),
            end_byte: Some(le.range.end_byte),
        },
        QueryError::Fault(f)
            if matches!(f.code(), Code::Cancelled | Code::Timeout | Code::Quota) =>
        {
            LogQLError {
                semantic: format!("fault:{}", f.code().as_str()),
                category: "fault".to_owned(),
                category_exposed: true,
                message: f.to_string(),
                language_detail: String::new(),
                start_byte: None,
                end_byte: None,
            }
        }
        QueryError::MetricPipeline { category, .. } => LogQLError {
            semantic: format!("pipeline.error:{category}"),
            category: "pipeline".to_owned(),
            category_exposed: true,
            message: format!("pipeline error: {category}"),
            language_detail: String::new(),
            start_byte: None,
            end_byte: None,
        },
        other => LogQLError {
            semantic: String::new(),
            category: String::new(),
            category_exposed: false,
            message: other.to_string(),
            language_detail: String::new(),
            start_byte: None,
            end_byte: None,
        },
    }
}

fn convert_logql_entry(project: Id, e: &LogQLEntry, seq: u64) -> LogEntry {
    let id = parse_id_or(&e.id, seq);
    let stream_labels: Vec<Label> = e
        .stream_labels
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(Label::from)
        .collect();
    let structured_metadata: Vec<Label> = e
        .structured_metadata
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(Label::from)
        .collect();
    LogEntry {
        project,
        id,
        source: project,
        timestamp_ns: parse_i64_opt(&e.timestamp_ns),
        multiplicity: parse_u64_opt(&e.multiplicity).max(1),
        line: e.line.clone(),
        labels: stream_labels.clone(),
        stream_labels,
        structured_metadata,
    }
}

fn wall_clock_nanos() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as i64)
}

/// Evaluates one LogQL [`LogQLCase`] using the owned `sp-query` LogQL 3.5.2 engine.
pub fn observe_owned_logql(
    case: &LogQLCase,
    profile: &Profile,
) -> Result<LogQLObservation, String> {
    let mut obs = LogQLObservation {
        id: case.id.clone(),
        ..LogQLObservation::default()
    };
    let account = BoundedAccount::new(256 << 20);

    if case.phase == "logql-template" && case.kind != "pipeline" && case.kind != "pipeline_query" {
        let start_ns = wall_clock_nanos();
        let mut rt = TemplateRuntime {
            now_nanos: start_ns,
            func_set: FuncSet::Logql352,
            ..TemplateRuntime::default()
        };
        if !case.timezone.is_empty() {
            rt.location = case.timezone.clone();
        }
        let mut labels = BTreeMap::new();
        for l in case.labels.as_deref().unwrap_or(&[]) {
            labels.insert(l.name.clone(), l.value.clone());
        }
        let input = TemplateInput {
            line: case.line.clone(),
            timestamp_nanos: parse_i64_opt(&case.timestamp_ns),
            labels,
            fields: BTreeMap::new(),
        };
        let compiled = match Template::compile_named("template", &case.source, rt) {
            Ok(t) => t,
            Err(e) => {
                obs.error = Some(LogQLError {
                    semantic: e.semantic_code().as_str().to_owned(),
                    category: "template".to_owned(),
                    category_exposed: true,
                    message: e.to_string(),
                    language_detail: e.language_detail().to_owned(),
                    start_byte: None,
                    end_byte: None,
                });
                return Ok(obs);
            }
        };
        obs.clock_start_ns = start_ns.to_string();
        let exec_res = compiled.execute(&input, None);
        obs.clock_end_ns = wall_clock_nanos().to_string();
        match exec_res {
            Ok(out) => {
                obs.accepted = true;
                obs.result_type = "template".to_owned();
                obs.output = out;
            }
            Err(e) => {
                obs.error = Some(LogQLError {
                    semantic: e.semantic_code().as_str().to_owned(),
                    category: "template".to_owned(),
                    category_exposed: true,
                    message: e.to_string(),
                    language_detail: e.language_detail().to_owned(),
                    start_byte: None,
                    end_byte: None,
                });
            }
        }
        return Ok(obs);
    }

    let expr_text = if case.phase == "logql-metric" || !case.query.is_empty() {
        &case.query
    } else if case.phase == "logql-template" && !case.pipeline_query.is_empty() {
        &case.pipeline_query
    } else {
        &case.input.expression
    };

    let ast = match sp_query::logql::parse(expr_text, profile) {
        Ok(a) => a,
        Err(e) => {
            obs.error = Some(owned_logql_error(QueryError::Language(e)));
            return Ok(obs);
        }
    };
    let (typed, _) = match sp_query::logql::check(&ast, profile) {
        Ok(t) => t,
        Err(e) => {
            obs.error = Some(owned_logql_error(e));
            return Ok(obs);
        }
    };
    obs.result_type = typed.value_type.as_str().to_owned();
    if case.phase == "syntax" {
        obs.accepted = true;
        return Ok(obs);
    }

    let ev = Evaluation {
        instant: case.kind == "instant",
        time_ns: parse_i64_opt(&case.time_ns),
        start_ns: parse_i64_opt(&case.start_ns),
        end_ns: parse_i64_opt(&case.end_ns),
        step_ns: parse_i64_opt(&case.step_ns),
    };
    let mut plan = match sp_query::logql::build_plan(&typed, ev, profile.clone()) {
        Ok(p) => p,
        Err(e) => {
            obs.error = Some(owned_logql_error(e));
            return Ok(obs);
        }
    };

    if case.phase == "pipeline" || case.phase == "logql-template" {
        let Some(pipe_plan) = plan.pipelines.first_mut() else {
            return Err(format!("missing compiled pipeline in {}", case.id));
        };
        let mut pe = PipelineEntry::default();
        if case.phase == "logql-template" {
            let start_ns = wall_clock_nanos();
            let mut rt = TemplateRuntime {
                now_nanos: start_ns,
                func_set: FuncSet::Logql352,
                ..TemplateRuntime::default()
            };
            if !case.timezone.is_empty() {
                rt.location = case.timezone.clone();
            }
            let updated = match pipe_plan.clone().with_template_runtime(rt) {
                Ok(p) => p,
                Err(e) => {
                    obs.error = Some(owned_logql_error(e));
                    return Ok(obs);
                }
            };
            *pipe_plan = updated;
            pe.timestamp = parse_i64_opt(&case.timestamp_ns);
            pe.id = parse_id_or("", 1);
            pe.source = eval_project_id();
            pe.multiplicity = 1;
            pe.line = case.line.clone();
            pe.stream_labels = case
                .labels
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(Label::from)
                .collect();
            obs.clock_start_ns = start_ns.to_string();
        } else {
            let Some(entry_json) = &case.input.entry else {
                return Err(format!("missing pipeline entry in {}", case.id));
            };
            pe.timestamp = parse_i64_opt(&entry_json.timestamp_ns);
            pe.id = parse_id_or(&entry_json.id, 1);
            pe.source = eval_project_id();
            pe.multiplicity = parse_u64_opt(&entry_json.multiplicity).max(1);
            pe.line = entry_json.line.clone();
            pe.stream_labels = entry_json
                .stream_labels
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(Label::from)
                .collect();
            pe.structured_metadata = entry_json
                .structured_metadata
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(Label::from)
                .collect();
            obs.clock_start_ns = wall_clock_nanos().to_string();
        }
        let res = match sp_query::logql::run_pipeline(pipe_plan, pe, &account) {
            Ok(r) => r,
            Err(e) => {
                obs.clock_end_ns = wall_clock_nanos().to_string();
                obs.error = Some(owned_logql_error(e));
                return Ok(obs);
            }
        };
        obs.clock_end_ns = wall_clock_nanos().to_string();
        obs.pipeline = Some(LogQLPipeline {
            retained: res.retained,
            line: res.entry.line,
            labels: Some(res.labels.iter().map(WireLabel::from).collect()),
            unwrapped_bits: res.unwrapped.map(|v| format!("{:016x}", v.to_bits())),
        });
        obs.accepted = true;
        return Ok(obs);
    }

    let project = eval_project_id();
    let entries: Vec<LogEntry> = case
        .entries
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .enumerate()
        .map(|(i, e)| convert_logql_entry(project, e, (i as u64) + 1))
        .collect();
    let source = LogqlFixtureSource { project, entries };

    let result = if typed.value_type == LogqlType::Logs {
        let order = if case.direction == "backward" {
            LogOrder::Backward
        } else {
            LogOrder::Forward
        };
        let limit = parse_u64_opt(&case.limit);
        let interval = parse_i64_opt(&case.interval_ns);
        match sp_query::logql::evaluate_logs_interval(
            &plan, &source, order, limit, interval, &account,
        ) {
            Ok(r) => r,
            Err(e) => {
                obs.error = Some(owned_logql_error(e));
                return Ok(obs);
            }
        }
    } else {
        match sp_query::logql::evaluate(&plan, &source, &account) {
            Ok((r, _)) => r,
            Err(e) => {
                obs.error = Some(owned_logql_error(e));
                return Ok(obs);
            }
        }
    };

    obs.accepted = true;
    obs.result_type = result.kind.as_str().to_owned();
    let mut values = Vec::new();
    let push_sample = |values: &mut Vec<LogQLValue>, labels: &[Label], s: &Sample| {
        let lbls = if labels.is_empty() {
            None
        } else {
            Some(labels.iter().map(WireLabel::from).collect())
        };
        values.push(LogQLValue {
            timestamp_ns: s.time_ns.to_string(),
            float_bits: format!("{:016x}", s.float_bits),
            labels: lbls,
            line: String::new(),
            id: String::new(),
            multiplicity: String::new(),
        });
    };
    if result.kind == ResultKind::Scalar
        && let Some(ref sc) = result.scalar
    {
        push_sample(&mut values, &[], sc);
    }
    for s in &result.vector {
        for sm in &s.samples {
            push_sample(&mut values, &s.labels, sm);
        }
    }
    for s in &result.matrix {
        for sm in &s.samples {
            push_sample(&mut values, &s.labels, sm);
        }
    }
    for l in &result.logs {
        let lbls = if l.labels.is_empty() {
            None
        } else {
            Some(l.labels.iter().map(WireLabel::from).collect())
        };
        for _ in 0..l.multiplicity {
            values.push(LogQLValue {
                timestamp_ns: l.timestamp_ns.to_string(),
                float_bits: String::new(),
                labels: lbls.clone(),
                line: l.line.clone(),
                id: String::new(),
                multiplicity: "1".to_owned(),
            });
        }
    }
    if !values.is_empty() {
        obs.values = Some(values);
    }
    Ok(obs)
}

/// Evaluates one Prometheus configuration-phase scenario using the owned resolver (`O29-1`).
pub fn observe_owned_configuration(
    profile_id: &str,
    features: &[String],
    config_yaml: &str,
) -> ConfigurationObservation {
    let prof = if profile_id == PROFILE_PROMQL_3_1_0 {
        PrometheusConfigProfile::Prom310
    } else {
        PrometheusConfigProfile::Prom3135
    };
    let feat_refs: Vec<&str> = features.iter().map(String::as_str).collect();
    match resolve_prometheus_scrape_config(prof, &feat_refs, config_yaml) {
        Err(err) => ConfigurationObservation {
            accepted: false,
            error_family: err.reason(),
            values: BTreeMap::new(),
        },
        Ok(res) => ConfigurationObservation {
            accepted: true,
            error_family: String::new(),
            values: res.flatten(prof),
        },
    }
}

// ---------------------------------------------------------------------------
// Offline Native-Observation Replay Runners (`O63-1`)
// ---------------------------------------------------------------------------

/// Replays a recorded PromQL evaluation observation fixture (`native-promql-*.json`).
pub fn replay_promql_observations(
    path: impl AsRef<Path>,
    registry: &Registry,
    enforce_unordered_validation: bool,
) -> Result<ReplayReport, String> {
    #[derive(Deserialize)]
    struct Row {
        profile: String,
        #[serde(default)]
        enabled_features: Vec<String>,
        case: EvaluationCase,
        reference: EvaluationObservation,
    }
    #[derive(Deserialize)]
    struct File {
        rows: Vec<Row>,
    }

    let raw =
        fs::read(path.as_ref()).map_err(|e| format!("read {}: {e}", path.as_ref().display()))?;
    let parsed: File = serde_json::from_slice(&raw)
        .map_err(|e| format!("decode {}: {e}", path.as_ref().display()))?;

    let mut report = ReplayReport {
        fixture: path.as_ref().display().to_string(),
        provenance: ObservationProvenance::NativeRecorded,
        total: parsed.rows.len(),
        matched: 0,
        mismatched: 0,
        failures: Vec::new(),
    };

    let mut profile_cache: BTreeMap<(String, Vec<String>), Profile> = BTreeMap::new();
    for row in &parsed.rows {
        let mut enabled = row.enabled_features.clone();
        enabled.sort();
        let key = (row.profile.clone(), enabled.clone());
        let prof = if let Some(p) = profile_cache.get(&key) {
            p.clone()
        } else {
            let refs: Vec<&str> = enabled.iter().map(String::as_str).collect();
            let p = registry
                .resolve_enabled(&row.profile, &refs)
                .map_err(|e| format!("resolve {}/{enabled:?}: {e}", row.profile))?;
            profile_cache.insert(key, p.clone());
            p
        };

        if enforce_unordered_validation && let Err(e) = validate_unordered_vector(&row.case, &prof)
        {
            report.mismatched += 1;
            report.failures.push(ReplayFailure {
                profile: row.profile.clone(),
                case_id: row.case.id.clone(),
                query: row.case.query.clone(),
                mismatches: vec![Mismatch::new("unordered_vector", "valid", e)],
            });
            continue;
        }

        let got = observe_owned_evaluation(&row.case, &prof)?;
        let diffs = if row.case.unordered_vector {
            compare_evaluation_case(&row.case, &row.reference, &got)
        } else {
            compare_evaluation(&row.reference, &got)
        };
        if diffs.is_empty() {
            report.matched += 1;
        } else {
            report.mismatched += 1;
            if report.failures.len() < 32 {
                report.failures.push(ReplayFailure {
                    profile: row.profile.clone(),
                    case_id: row.case.id.clone(),
                    query: row.case.query.clone(),
                    mismatches: diffs,
                });
            }
        }
    }
    Ok(report)
}

/// Replays `native-promql-syntax-ranges.json`.
pub fn replay_promql_syntax_ranges(
    path: impl AsRef<Path>,
    registry: &Registry,
) -> Result<ReplayReport, String> {
    #[derive(Deserialize)]
    struct Row {
        profile: String,
        #[serde(default)]
        enabled: Vec<String>,
        id: String,
        expression: String,
        #[serde(default)]
        accepted: bool,
        #[serde(default)]
        start: usize,
        #[serde(default)]
        end: usize,
    }
    #[derive(Deserialize)]
    struct File {
        rows: Vec<Row>,
    }

    let raw =
        fs::read(path.as_ref()).map_err(|e| format!("read {}: {e}", path.as_ref().display()))?;
    let parsed: File = serde_json::from_slice(&raw)
        .map_err(|e| format!("decode {}: {e}", path.as_ref().display()))?;

    let mut report = ReplayReport {
        fixture: path.as_ref().display().to_string(),
        provenance: ObservationProvenance::NativeRecorded,
        total: parsed.rows.len(),
        matched: 0,
        mismatched: 0,
        failures: Vec::new(),
    };

    for row in &parsed.rows {
        let refs: Vec<&str> = row.enabled.iter().map(String::as_str).collect();
        let prof = registry
            .resolve_enabled(&row.profile, &refs)
            .map_err(|e| format!("resolve {}: {e}", row.profile))?;
        let got = observe_owned_syntax(&row.expression, &prof)?;
        let mut diffs = Vec::new();
        if row.accepted {
            if !got.accepted {
                diffs.push(Mismatch::new(
                    "accepted",
                    "true",
                    format!("false ({}..{})", got.start_byte, got.end_byte),
                ));
            }
        } else if got.accepted {
            diffs.push(Mismatch::new("accepted", "false", "true"));
        } else {
            if got.start_byte != row.start {
                diffs.push(Mismatch::new(
                    "start",
                    row.start.to_string(),
                    got.start_byte.to_string(),
                ));
            }
            if got.end_byte != row.end {
                diffs.push(Mismatch::new(
                    "end",
                    row.end.to_string(),
                    got.end_byte.to_string(),
                ));
            }
        }
        if diffs.is_empty() {
            report.matched += 1;
        } else {
            report.mismatched += 1;
            if report.failures.len() < 32 {
                report.failures.push(ReplayFailure {
                    profile: row.profile.clone(),
                    case_id: row.id.clone(),
                    query: row.expression.clone(),
                    mismatches: diffs,
                });
            }
        }
    }
    Ok(report)
}

/// Replays recorded LogQL metric / rate_counter / wave2 observation fixtures.
pub fn replay_logql_observations(
    path: impl AsRef<Path>,
    registry: &Registry,
) -> Result<ReplayReport, String> {
    #[derive(Deserialize)]
    struct Row {
        #[serde(default)]
        enabled_features: Vec<String>,
        #[serde(default)]
        sketch_heap: Option<i64>,
        case: LogQLCase,
        reference: LogQLObservation,
    }
    #[derive(Deserialize)]
    struct File {
        rows: Vec<Row>,
    }

    let raw =
        fs::read(path.as_ref()).map_err(|e| format!("read {}: {e}", path.as_ref().display()))?;
    let parsed: File = serde_json::from_slice(&raw)
        .map_err(|e| format!("decode {}: {e}", path.as_ref().display()))?;

    let mut report = ReplayReport {
        fixture: path.as_ref().display().to_string(),
        provenance: ObservationProvenance::NativeRecorded,
        total: parsed.rows.len(),
        matched: 0,
        mismatched: 0,
        failures: Vec::new(),
    };

    for row in &parsed.rows {
        let refs: Vec<&str> = row.enabled_features.iter().map(String::as_str).collect();
        let mut prof = registry
            .resolve_enabled(PROFILE_LOGQL_3_5_2, &refs)
            .map_err(|e| format!("resolve logql {refs:?}: {e}"))?;
        if let Some(heap) = row.sketch_heap {
            prof.configuration.insert(
                "count_min_sketch_heap_size".to_owned(),
                serde_json::Value::String(heap.to_string()),
            );
        }
        for (k, v) in &row.case.configuration {
            if k == "count_min_sketch_heap_size" && row.sketch_heap.is_some() {
                continue;
            }
            prof.configuration
                .insert(k.clone(), serde_json::Value::String(v.clone()));
        }
        let got = observe_owned_logql(&row.case, &prof)?;
        let diffs = compare_logql(&row.reference, &got);
        if diffs.is_empty() {
            report.matched += 1;
        } else {
            report.mismatched += 1;
            if report.failures.len() < 32 {
                report.failures.push(ReplayFailure {
                    profile: PROFILE_LOGQL_3_5_2.to_owned(),
                    case_id: row.case.id.clone(),
                    query: if !row.case.query.is_empty() {
                        row.case.query.clone()
                    } else {
                        row.case.input.expression.clone()
                    },
                    mismatches: diffs,
                });
            }
        }
    }
    Ok(report)
}

/// Replays `native-configuration-observations.json` against `cases/release-configuration.json` (`O29-1`).
pub fn replay_configuration_observations(
    cases_path: impl AsRef<Path>,
    observations_path: impl AsRef<Path>,
) -> Result<ReplayReport, String> {
    #[derive(Deserialize)]
    struct ConfigCase {
        id: String,
        profiles: Vec<String>,
        scenarios: Vec<ConfigurationScenario>,
    }
    #[derive(Deserialize)]
    struct CasesFile {
        cases: Vec<ConfigCase>,
    }
    #[derive(Deserialize)]
    struct ObsRow {
        profile: String,
        case: String,
        scenario: String,
        reference: ConfigurationObservation,
    }
    #[derive(Deserialize)]
    struct ObsFile {
        observations: Vec<ObsRow>,
    }

    let cases_raw = fs::read(cases_path.as_ref())
        .map_err(|e| format!("read {}: {e}", cases_path.as_ref().display()))?;
    let cases_file: CasesFile = serde_json::from_slice(&cases_raw)
        .map_err(|e| format!("decode {}: {e}", cases_path.as_ref().display()))?;

    let obs_raw = fs::read(observations_path.as_ref())
        .map_err(|e| format!("read {}: {e}", observations_path.as_ref().display()))?;
    let obs_file: ObsFile = serde_json::from_slice(&obs_raw)
        .map_err(|e| format!("decode {}: {e}", observations_path.as_ref().display()))?;

    let mut ref_map: BTreeMap<(String, String, String), ConfigurationObservation> = BTreeMap::new();
    for o in obs_file.observations {
        ref_map.insert((o.profile, o.case, o.scenario), o.reference);
    }

    let mut report = ReplayReport {
        fixture: observations_path.as_ref().display().to_string(),
        provenance: ObservationProvenance::NativeRecorded,
        total: 0,
        matched: 0,
        mismatched: 0,
        failures: Vec::new(),
    };

    for c in &cases_file.cases {
        for prof in &c.profiles {
            for sc in &c.scenarios {
                let key = (prof.clone(), c.id.clone(), sc.name.clone());
                let Some(reference) = ref_map.get(&key) else {
                    continue;
                };
                report.total += 1;
                let got = observe_owned_configuration(prof, &sc.features, &sc.config);
                let diffs = compare_configuration(sc, reference, &got);
                if diffs.is_empty() {
                    report.matched += 1;
                } else {
                    report.mismatched += 1;
                    if report.failures.len() < 32 {
                        report.failures.push(ReplayFailure {
                            profile: prof.clone(),
                            case_id: format!("{}/{}", c.id, sc.name),
                            query: sc.config.clone(),
                            mismatches: diffs,
                        });
                    }
                }
            }
        }
    }
    if report.total != ref_map.len() {
        return Err(format!(
            "configuration observation coverage mismatch: visited {} of {} recorded observations",
            report.total,
            ref_map.len()
        ));
    }
    Ok(report)
}

/// Replays `native-logql-template-zone-observations.json` against `cases/logql-templates.json`
/// using `sp-gotemplate` + `sp-model::timezone`.
pub fn replay_logql_template_zone_observations(
    cases_path: impl AsRef<Path>,
    observations_path: impl AsRef<Path>,
) -> Result<ReplayReport, String> {
    #[derive(Deserialize)]
    struct TplCasesFile {
        cases: Vec<LogQLCase>,
    }
    #[derive(Deserialize)]
    struct ZoneObsRow {
        id: String,
        #[serde(default)]
        output: String,
        #[serde(default)]
        error: Option<serde_json::Value>,
    }
    #[derive(Deserialize)]
    struct ZoneObsFile {
        rows: Vec<ZoneObsRow>,
    }

    let cases_raw = fs::read(cases_path.as_ref())
        .map_err(|e| format!("read {}: {e}", cases_path.as_ref().display()))?;
    let cases_file: TplCasesFile = serde_json::from_slice(&cases_raw)
        .map_err(|e| format!("decode {}: {e}", cases_path.as_ref().display()))?;

    let obs_raw = fs::read(observations_path.as_ref())
        .map_err(|e| format!("read {}: {e}", observations_path.as_ref().display()))?;
    let obs_file: ZoneObsFile = serde_json::from_slice(&obs_raw)
        .map_err(|e| format!("decode {}: {e}", observations_path.as_ref().display()))?;

    let mut case_map: BTreeMap<String, &LogQLCase> = BTreeMap::new();
    for c in &cases_file.cases {
        case_map.insert(c.id.clone(), c);
    }

    let mut report = ReplayReport {
        fixture: observations_path.as_ref().display().to_string(),
        provenance: ObservationProvenance::NativeRecorded,
        total: obs_file.rows.len(),
        matched: 0,
        mismatched: 0,
        failures: Vec::new(),
    };

    for row in &obs_file.rows {
        let Some(&case) = case_map.get(&row.id) else {
            report.mismatched += 1;
            report.failures.push(ReplayFailure {
                profile: PROFILE_LOGQL_3_5_2.to_owned(),
                case_id: row.id.clone(),
                query: String::new(),
                mismatches: vec![Mismatch::new("case", "present", "missing")],
            });
            continue;
        };
        let mut rt = TemplateRuntime {
            func_set: FuncSet::Logql352,
            ..TemplateRuntime::default()
        };
        if !case.timezone.is_empty() {
            rt.location = case.timezone.clone();
        }
        let mut labels = BTreeMap::new();
        for l in case.labels.as_deref().unwrap_or(&[]) {
            labels.insert(l.name.clone(), l.value.clone());
        }
        let input = TemplateInput {
            line: case.line.clone(),
            timestamp_nanos: parse_i64_opt(&case.timestamp_ns),
            labels,
            fields: BTreeMap::new(),
        };
        let exec_res = Template::compile_named("template", &case.source, rt)
            .and_then(|t| t.execute(&input, None));
        let ok = match (&row.error, exec_res) {
            (None, Ok(out)) if out == row.output => true,
            (Some(_), Err(_)) => true,
            (None, Ok(out)) => {
                report.failures.push(ReplayFailure {
                    profile: PROFILE_LOGQL_3_5_2.to_owned(),
                    case_id: row.id.clone(),
                    query: case.source.clone(),
                    mismatches: vec![Mismatch::new("output", &row.output, out)],
                });
                false
            }
            (None, Err(e)) => {
                report.failures.push(ReplayFailure {
                    profile: PROFILE_LOGQL_3_5_2.to_owned(),
                    case_id: row.id.clone(),
                    query: case.source.clone(),
                    mismatches: vec![Mismatch::new("error", "none", e.language_detail())],
                });
                false
            }
            (Some(_), Ok(out)) => {
                report.failures.push(ReplayFailure {
                    profile: PROFILE_LOGQL_3_5_2.to_owned(),
                    case_id: row.id.clone(),
                    query: case.source.clone(),
                    mismatches: vec![Mismatch::new("error", "some", format!("ok({out})"))],
                });
                false
            }
        };
        if ok {
            report.matched += 1;
        } else {
            report.mismatched += 1;
        }
    }
    Ok(report)
}

/// Replays content-locked `evidence/native-promql-extended-histogram-observations.json`
/// against `cases/promql-extended-histograms.json` (`O63-1`, `O6-2`, `D8-9`).
pub fn replay_promql_extended_histogram_observations(
    lock: &SourceLock,
    cases_path: impl AsRef<Path>,
    observations_path: impl AsRef<Path>,
    registry: &Registry,
) -> Result<ReplayReport, String> {
    #[derive(Deserialize)]
    struct CasesFile {
        cases: Vec<EvaluationCase>,
    }
    #[derive(Deserialize)]
    struct ObsRow {
        profile: String,
        case_id: String,
        reference: EvaluationObservation,
    }
    #[derive(Deserialize)]
    struct ObsFile {
        provenance: String,
        rows: Vec<ObsRow>,
    }

    let cases_raw = read_locked_bytes(lock, "cases/promql-extended-histograms.json", cases_path)?;
    let cases_file: CasesFile =
        serde_json::from_slice(&cases_raw).map_err(|e| format!("decode cases: {e}"))?;

    let obs_raw = read_locked_bytes(
        lock,
        "evidence/native-promql-extended-histogram-observations.json",
        observations_path.as_ref(),
    )?;
    let obs_file: ObsFile =
        serde_json::from_slice(&obs_raw).map_err(|e| format!("decode observations: {e}"))?;

    if !obs_file
        .provenance
        .contains("a native build of the pinned source archive")
        || !obs_file
            .provenance
            .contains("not the digest-locked OCI image")
    {
        return Err(format!(
            "evidence provenance missing native-build disclaimer: {}",
            obs_file.provenance
        ));
    }

    let mut by_id: BTreeMap<String, &EvaluationCase> = BTreeMap::new();
    for c in &cases_file.cases {
        by_id.insert(c.id.clone(), c);
    }

    let mut report = ReplayReport {
        fixture: observations_path.as_ref().display().to_string(),
        provenance: ObservationProvenance::NativeRecorded,
        total: obs_file.rows.len(),
        matched: 0,
        mismatched: 0,
        failures: Vec::new(),
    };

    for row in &obs_file.rows {
        let Some(&case) = by_id.get(&row.case_id) else {
            report.mismatched += 1;
            report.failures.push(ReplayFailure {
                profile: row.profile.clone(),
                case_id: row.case_id.clone(),
                query: String::new(),
                mismatches: vec![Mismatch::new("case", "present", "missing")],
            });
            continue;
        };
        let refs: Vec<&str> = case.enabled_features.iter().map(String::as_str).collect();
        let prof = registry
            .resolve_enabled(&row.profile, &refs)
            .map_err(|e| format!("resolve {} {:?}: {e}", row.profile, case.enabled_features))?;
        let got = observe_owned_evaluation(case, &prof)?;
        let diffs = compare_evaluation(&row.reference, &got);
        if diffs.is_empty() {
            report.matched += 1;
        } else {
            report.mismatched += 1;
            if report.failures.len() < 32 {
                report.failures.push(ReplayFailure {
                    profile: row.profile.clone(),
                    case_id: row.case_id.clone(),
                    query: case.query.clone(),
                    mismatches: diffs,
                });
            }
        }
    }
    Ok(report)
}

/// Replays content-locked `evidence/native-logql-interval-observations.json`
/// against `cases/logql-interval-multiplicity.json` (`O63-1`, `O22-1`, `D8-9`).
pub fn replay_logql_interval_observations(
    lock: &SourceLock,
    cases_path: impl AsRef<Path>,
    observations_path: impl AsRef<Path>,
    registry: &Registry,
) -> Result<ReplayReport, String> {
    #[derive(Deserialize)]
    struct CasesFile {
        cases: Vec<LogQLCase>,
    }
    #[derive(Deserialize)]
    struct ObsRow {
        case_id: String,
        reference: LogQLObservation,
    }
    #[derive(Deserialize)]
    struct ObsFile {
        provenance: String,
        rows: Vec<ObsRow>,
    }

    let cases_raw = read_locked_bytes(lock, "cases/logql-interval-multiplicity.json", cases_path)?;
    let cases_file: CasesFile =
        serde_json::from_slice(&cases_raw).map_err(|e| format!("decode cases: {e}"))?;

    let obs_raw = read_locked_bytes(
        lock,
        "evidence/native-logql-interval-observations.json",
        observations_path.as_ref(),
    )?;
    let obs_file: ObsFile =
        serde_json::from_slice(&obs_raw).map_err(|e| format!("decode observations: {e}"))?;

    if !obs_file
        .provenance
        .contains("a native build of the pinned source archive")
        || !obs_file
            .provenance
            .contains("not the digest-locked OCI image")
    {
        return Err(format!(
            "evidence provenance missing native-build disclaimer: {}",
            obs_file.provenance
        ));
    }

    let mut by_id: BTreeMap<String, &LogQLCase> = BTreeMap::new();
    for c in &cases_file.cases {
        by_id.insert(c.id.clone(), c);
    }

    let base_prof = registry
        .resolve_enabled(PROFILE_LOGQL_3_5_2, &[])
        .map_err(|e| format!("resolve logql: {e}"))?;

    let mut report = ReplayReport {
        fixture: observations_path.as_ref().display().to_string(),
        provenance: ObservationProvenance::NativeRecorded,
        total: obs_file.rows.len(),
        matched: 0,
        mismatched: 0,
        failures: Vec::new(),
    };

    for row in &obs_file.rows {
        let Some(&case) = by_id.get(&row.case_id) else {
            report.mismatched += 1;
            report.failures.push(ReplayFailure {
                profile: PROFILE_LOGQL_3_5_2.to_owned(),
                case_id: row.case_id.clone(),
                query: String::new(),
                mismatches: vec![Mismatch::new("case", "present", "missing")],
            });
            continue;
        };
        let mut prof = base_prof.clone();
        for (k, v) in &case.configuration {
            prof.configuration
                .insert(k.clone(), serde_json::Value::String(v.clone()));
        }
        let got = observe_owned_logql(case, &prof)?;
        let diffs = compare_logql(&row.reference, &got);
        if diffs.is_empty() {
            report.matched += 1;
        } else {
            report.mismatched += 1;
            if report.failures.len() < 32 {
                report.failures.push(ReplayFailure {
                    profile: PROFILE_LOGQL_3_5_2.to_owned(),
                    case_id: row.case_id.clone(),
                    query: case.query.clone(),
                    mismatches: diffs,
                });
            }
        }
    }
    Ok(report)
}

/// Replays the 200 shard-aggregation switch gating rows from content-locked
/// `evidence/native-logql-shard-replica-observations.json` against
/// `cases/logql-shard-replica-probe.json` (`O63-1`, `D8-4`).
pub fn replay_logql_shard_gating_observations(
    lock: &SourceLock,
    cases_path: impl AsRef<Path>,
    observations_path: impl AsRef<Path>,
) -> Result<ReplayReport, String> {
    #[derive(Deserialize)]
    struct GatingQuery {
        id: String,
        kind: String,
    }
    #[derive(Deserialize)]
    struct GatingList {
        id: String,
        names: Vec<String>,
    }
    #[derive(Deserialize)]
    struct GatingSection {
        queries: Vec<GatingQuery>,
        lists: Vec<GatingList>,
    }
    #[derive(Deserialize)]
    struct CasesFile {
        gating: GatingSection,
    }
    #[derive(Deserialize)]
    struct GatingObs {
        list: String,
        query: String,
        #[serde(default)]
        noop: bool,
        #[serde(default)]
        downstreams: i64,
        #[serde(default)]
        error: String,
        #[serde(default)]
        evaluated: Option<bool>,
    }
    #[derive(Deserialize)]
    struct ObsFile {
        provenance: String,
        gating: Vec<GatingObs>,
    }

    let cases_raw = read_locked_bytes(lock, "cases/logql-shard-replica-probe.json", cases_path)?;
    let cases_file: CasesFile =
        serde_json::from_slice(&cases_raw).map_err(|e| format!("decode shard cases: {e}"))?;
    let obs_raw = read_locked_bytes(
        lock,
        "evidence/native-logql-shard-replica-observations.json",
        observations_path.as_ref(),
    )?;
    let obs_file: ObsFile =
        serde_json::from_slice(&obs_raw).map_err(|e| format!("decode shard observations: {e}"))?;

    if !obs_file
        .provenance
        .contains("a native build of the pinned source archive")
        || !obs_file
            .provenance
            .contains("not the digest-locked OCI image")
    {
        return Err(format!(
            "evidence provenance missing native-build disclaimer: {}",
            obs_file.provenance
        ));
    }

    let mut kinds: BTreeMap<String, String> = BTreeMap::new();
    for q in &cases_file.gating.queries {
        kinds.insert(q.id.clone(), q.kind.clone());
    }
    let mut lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for l in &cases_file.gating.lists {
        lists.insert(l.id.clone(), l.names.clone());
    }

    let mut report = ReplayReport {
        fixture: observations_path.as_ref().display().to_string(),
        provenance: ObservationProvenance::NativeRecorded,
        total: obs_file.gating.len(),
        matched: 0,
        mismatched: 0,
        failures: Vec::new(),
    };

    for row in &obs_file.gating {
        let Some(kind) = kinds.get(&row.query) else {
            report.mismatched += 1;
            continue;
        };
        let Some(names) = lists.get(&row.list) else {
            report.mismatched += 1;
            continue;
        };
        let owned = sp_query::logql::shard_aggregation_gates(names);
        let gate = match kind.as_str() {
            "first_over_time" => Some("shard-first_over_time"),
            "last_over_time" => Some("shard-last_over_time"),
            "quantile_over_time" => Some("shard-quantile_over_time"),
            "approx_topk" => Some("approx_topk"),
            _ => None,
        };
        let ok = match kind.as_str() {
            "always" => row.error.is_empty() && !row.noop && row.downstreams == 2,
            "approx_topk" => {
                let evaluated = row.evaluated.unwrap_or(false);
                let has_gate = gate.is_some_and(|g| owned.iter().any(|x| x == g));
                evaluated == has_gate
                    && (evaluated || row.error.contains("approx_topk is not enabled"))
            }
            _ => {
                let sharded = row.error.is_empty() && !row.noop && row.downstreams == 2;
                let has_gate = gate.is_some_and(|g| owned.iter().any(|x| x == g));
                sharded == has_gate
            }
        };
        if ok {
            report.matched += 1;
        } else {
            report.mismatched += 1;
            report.failures.push(ReplayFailure {
                profile: PROFILE_LOGQL_3_5_2.to_owned(),
                case_id: format!("{}/{}", row.list, row.query),
                query: format!("{names:?}"),
                mismatches: vec![Mismatch::new(
                    "shard_switch",
                    format!(
                        "obs(noop={},down={},eval={:?})",
                        row.noop, row.downstreams, row.evaluated
                    ),
                    format!("owned({owned:?})"),
                )],
            });
        }
    }
    Ok(report)
}

/// Replays ALL 4 sections (200 gating + 40 frontend + 60 merges + 21 sample_merges = 321 rows)
/// from content-locked `evidence/native-logql-shard-replica-observations.json` against
/// `cases/logql-shard-replica-probe.json` (`O63-1`, `O22-1`, `D8-4`).
pub fn replay_logql_shard_replica_observations(
    lock: &SourceLock,
    cases_path: impl AsRef<Path>,
    observations_path: impl AsRef<Path>,
    registry: &Registry,
) -> Result<ReplayReport, String> {
    #[derive(Deserialize)]
    struct GatingQuery {
        id: String,
        kind: String,
    }
    #[derive(Deserialize)]
    struct GatingList {
        id: String,
        names: Vec<String>,
    }
    #[derive(Deserialize)]
    struct GatingSection {
        queries: Vec<GatingQuery>,
        lists: Vec<GatingList>,
    }
    #[derive(Clone, Deserialize)]
    struct ShardEntry {
        ts: String,
        host: String,
        line: String,
    }
    #[derive(Clone, Deserialize)]
    struct ShardSample {
        #[allow(dead_code)]
        ts: String,
    }
    #[derive(Deserialize)]
    struct LogFixture {
        id: String,
        inputs: Vec<Vec<ShardEntry>>,
    }
    #[derive(Deserialize)]
    struct SampleFixture {
        id: String,
        inputs: Vec<Vec<ShardSample>>,
    }
    #[derive(Deserialize)]
    struct FrontendCase {
        id: String,
        fixture: String,
        direction: String,
        limit: usize,
    }
    #[derive(Deserialize)]
    struct MergeCase {
        id: String,
        fixture: String,
        direction: String,
        mode: String,
    }
    #[derive(Deserialize)]
    struct SampleMergeCase {
        id: String,
        fixture: String,
        mode: String,
    }
    #[derive(Deserialize)]
    struct CasesFile {
        gating: GatingSection,
        fixtures: Vec<LogFixture>,
        sample_fixtures: Vec<SampleFixture>,
        frontend: Vec<FrontendCase>,
        merges: Vec<MergeCase>,
        sample_merges: Vec<SampleMergeCase>,
    }
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
    struct ShardObsEntry {
        ts: String,
        labels: String,
        line: String,
    }
    #[derive(Deserialize)]
    struct GatingObs {
        list: String,
        query: String,
        #[serde(default)]
        noop: bool,
        #[serde(default)]
        downstreams: i64,
        #[serde(default)]
        error: String,
        #[serde(default)]
        evaluated: Option<bool>,
    }
    #[derive(Deserialize)]
    struct FrontendObs {
        id: String,
        #[serde(default)]
        error: String,
        #[serde(default)]
        flat: Vec<ShardObsEntry>,
    }
    #[derive(Deserialize)]
    struct MergeObs {
        id: String,
        #[serde(default)]
        error: String,
        #[serde(default)]
        entries: Vec<ShardObsEntry>,
    }
    #[derive(Deserialize)]
    struct SampleMergeObs {
        id: String,
        #[serde(default)]
        error: String,
        #[serde(default)]
        samples: Vec<serde_json::Value>,
    }
    #[derive(Deserialize)]
    struct ObsFile {
        provenance: String,
        gating: Vec<GatingObs>,
        frontend: Vec<FrontendObs>,
        merges: Vec<MergeObs>,
        sample_merges: Vec<SampleMergeObs>,
    }

    #[derive(PartialEq, Eq)]
    struct EntryGroup {
        ts: String,
        labels: String,
        lines: Vec<String>,
    }

    fn fold_groups(entries: &[ShardObsEntry]) -> Vec<EntryGroup> {
        let mut out: Vec<EntryGroup> = Vec::new();
        for e in entries {
            if out
                .last()
                .is_none_or(|g| g.ts != e.ts || g.labels != e.labels)
            {
                out.push(EntryGroup {
                    ts: e.ts.clone(),
                    labels: e.labels.clone(),
                    lines: Vec::new(),
                });
            }
            out.last_mut().unwrap().lines.push(e.line.clone());
        }
        for g in &mut out {
            g.lines.sort();
        }
        out
    }

    fn fmt_host_labels(host: &str) -> String {
        format!(r#"{{app="api", host="{host}"}}"#)
    }

    struct ShardRowsIter {
        rows: Vec<PipelineResult>,
        at: usize,
    }
    impl EntryIterator for ShardRowsIter {
        fn next_entry(&mut self) -> Result<Option<PipelineResult>, QueryError> {
            if self.at < self.rows.len() {
                let r = std::mem::take(&mut self.rows[self.at]);
                self.at += 1;
                Ok(Some(r))
            } else {
                Ok(None)
            }
        }
        fn watermarks(&self) -> Vec<Cursor> {
            Vec::new()
        }
        fn partial(&self) -> bool {
            false
        }
        fn close(&mut self) -> Result<(), QueryError> {
            Ok(())
        }
    }

    fn run_owned_merge(
        inputs: &[Vec<ShardEntry>],
        direction: &str,
        limit: u64,
    ) -> Result<Vec<ShardObsEntry>, String> {
        let order = if direction == "backward" {
            LogOrder::Backward
        } else {
            LogOrder::Forward
        };
        let account = BoundedAccount::new(32 << 20);
        let mut iters: Vec<Box<dyn EntryIterator>> = Vec::new();
        let mut arrival = 0u64;
        for input in inputs {
            let mut rows = Vec::with_capacity(input.len());
            for e in input {
                let ts =
                    e.ts.parse::<i64>()
                        .map_err(|err| format!("parse ts {}: {err}", e.ts))?;
                arrival += 1;
                let mut id_bytes = [0u8; 16];
                id_bytes[0] = (arrival >> 8) as u8;
                id_bytes[1] = arrival as u8;
                let id = Id::from_bytes(id_bytes).expect("nonzero");
                let labels = vec![
                    Label {
                        name: "app".to_owned(),
                        value: "api".to_owned(),
                    },
                    Label {
                        name: "host".to_owned(),
                        value: e.host.clone(),
                    },
                ];
                let mut pe = PipelineEntry::default();
                pe.id = id;
                pe.source = eval_project_id();
                pe.timestamp = ts;
                pe.multiplicity = 1;
                pe.line = e.line.clone();
                pe.stream_labels = labels.clone();
                rows.push(PipelineResult {
                    retained: true,
                    entry: pe,
                    labels: labels.clone(),
                    original_stream_labels: labels,
                    original_structured_metadata: Vec::new(),
                    unwrapped: None,
                    bytes: 0,
                });
            }
            iters.push(Box::new(ShardRowsIter { rows, at: 0 }));
        }
        let mut merged = merge_logs(&mut iters, order, limit, &account)
            .map_err(|e| format!("merge_logs failed: {e}"))?;
        let mut out = Vec::new();
        while let Some(r) = merged
            .next_entry()
            .map_err(|e| format!("next_entry failed: {e}"))?
        {
            for _ in 0..r.entry.multiplicity {
                out.push(ShardObsEntry {
                    ts: r.entry.timestamp.to_string(),
                    labels: fmt_host_labels(&r.labels[1].value),
                    line: r.entry.line.clone(),
                });
            }
            sp_query::value::Account::release(&account, r.bytes);
        }
        let _ = merged.close();
        Ok(out)
    }

    fn run_owned_engine(
        inputs: &[Vec<ShardEntry>],
        direction: &str,
        limit: u64,
        profile: &Profile,
    ) -> Result<Vec<ShardObsEntry>, String> {
        let mut entries = Vec::new();
        let mut arrival = 0u64;
        for input in inputs {
            for e in input {
                arrival += 1;
                let mut id_bytes = [0u8; 16];
                id_bytes[0] = (arrival >> 8) as u8;
                id_bytes[1] = arrival as u8;
                let id = Id::from_bytes(id_bytes).expect("nonzero");
                entries.push(LogQLEntry {
                    timestamp_ns: e.ts.clone(),
                    id: id.to_string(),
                    multiplicity: "1".to_owned(),
                    line: e.line.clone(),
                    stream_labels: Some(vec![
                        WireLabel {
                            name: "app".to_owned(),
                            value: "api".to_owned(),
                        },
                        WireLabel {
                            name: "host".to_owned(),
                            value: e.host.clone(),
                        },
                    ]),
                    structured_metadata: None,
                });
            }
        }
        let case = LogQLCase {
            id: "shard-replica".to_owned(),
            phase: "logql-metric".to_owned(),
            profiles: vec![PROFILE_LOGQL_3_5_2.to_owned()],
            kind: "range".to_owned(),
            query: r#"{app="api"}"#.to_owned(),
            start_ns: "0".to_owned(),
            end_ns: "60000000000".to_owned(),
            step_ns: "1000000000".to_owned(),
            direction: direction.to_owned(),
            limit: limit.to_string(),
            entries: Some(entries),
            ..LogQLCase::default()
        };
        let obs = observe_owned_logql(&case, profile)?;
        if let Some(err) = obs.error {
            return Err(format!("owned logql engine error: {err:?}"));
        }
        let mut out = Vec::new();
        for v in obs.values.unwrap_or_default() {
            let n = parse_u64_opt(&v.multiplicity).max(1);
            let host = v
                .labels
                .as_deref()
                .and_then(|ls| ls.iter().find(|l| l.name == "host"))
                .map_or("", |l| l.value.as_str());
            for _ in 0..n {
                out.push(ShardObsEntry {
                    ts: v.timestamp_ns.clone(),
                    labels: fmt_host_labels(host),
                    line: v.line.clone(),
                });
            }
        }
        Ok(out)
    }

    let cases_raw = read_locked_bytes(lock, "cases/logql-shard-replica-probe.json", cases_path)?;
    let cases_file: CasesFile =
        serde_json::from_slice(&cases_raw).map_err(|e| format!("decode shard cases: {e}"))?;
    let obs_raw = read_locked_bytes(
        lock,
        "evidence/native-logql-shard-replica-observations.json",
        observations_path.as_ref(),
    )?;
    let obs_file: ObsFile =
        serde_json::from_slice(&obs_raw).map_err(|e| format!("decode shard observations: {e}"))?;

    if !obs_file
        .provenance
        .contains("a native build of the pinned source archive")
        || !obs_file
            .provenance
            .contains("not the digest-locked OCI image")
    {
        return Err(format!(
            "evidence provenance missing native-build disclaimer: {}",
            obs_file.provenance
        ));
    }
    if obs_file.gating.len() != cases_file.gating.lists.len() * cases_file.gating.queries.len()
        || obs_file.frontend.len() != cases_file.frontend.len()
        || obs_file.merges.len() != cases_file.merges.len()
        || obs_file.sample_merges.len() != cases_file.sample_merges.len()
    {
        return Err("shard-replica observations do not match authored row counts".to_owned());
    }

    let mut report = ReplayReport {
        fixture: observations_path.as_ref().display().to_string(),
        provenance: ObservationProvenance::NativeRecorded,
        total: obs_file.gating.len()
            + obs_file.frontend.len()
            + obs_file.merges.len()
            + obs_file.sample_merges.len(),
        matched: 0,
        mismatched: 0,
        failures: Vec::new(),
    };

    // 1. Gating (200 rows)
    let mut kinds = BTreeMap::new();
    for q in &cases_file.gating.queries {
        kinds.insert(q.id.as_str(), q.kind.as_str());
    }
    let mut lists = BTreeMap::new();
    for l in &cases_file.gating.lists {
        lists.insert(l.id.as_str(), &l.names);
    }
    for row in &obs_file.gating {
        let Some(&kind) = kinds.get(row.query.as_str()) else {
            report.mismatched += 1;
            continue;
        };
        let Some(&names) = lists.get(row.list.as_str()) else {
            report.mismatched += 1;
            continue;
        };
        let owned = sp_query::logql::shard_aggregation_gates(names);
        let gate = match kind {
            "first_over_time" => Some("shard-first_over_time"),
            "last_over_time" => Some("shard-last_over_time"),
            "quantile_over_time" => Some("shard-quantile_over_time"),
            "approx_topk" => Some("approx_topk"),
            _ => None,
        };
        let ok = match kind {
            "always" => row.error.is_empty() && !row.noop && row.downstreams == 2,
            "approx_topk" => {
                let evaluated = row.evaluated.unwrap_or(false);
                let has_gate = gate.is_some_and(|g| owned.iter().any(|x| x == g));
                evaluated == has_gate
                    && (evaluated || row.error.contains("approx_topk is not enabled"))
            }
            _ => {
                let sharded = row.error.is_empty() && !row.noop && row.downstreams == 2;
                let refused = row.error.is_empty() && row.noop && row.downstreams <= 1;
                let has_gate = gate.is_some_and(|g| owned.iter().any(|x| x == g));
                (sharded || refused) && sharded == has_gate
            }
        };
        if ok {
            report.matched += 1;
        } else {
            report.mismatched += 1;
            report.failures.push(ReplayFailure {
                profile: PROFILE_LOGQL_3_5_2.to_owned(),
                case_id: format!("gating/{}/{}", row.list, row.query),
                query: format!("{names:?}"),
                mismatches: vec![Mismatch::new("shard_switch", "match", format!("{owned:?}"))],
            });
        }
    }

    let mut log_fixtures = BTreeMap::new();
    for f in &cases_file.fixtures {
        log_fixtures.insert(f.id.as_str(), &f.inputs);
    }
    let mut sample_fixtures = BTreeMap::new();
    for f in &cases_file.sample_fixtures {
        sample_fixtures.insert(f.id.as_str(), &f.inputs);
    }

    let mut profile = registry
        .resolve_enabled(PROFILE_LOGQL_3_5_2, &[])
        .map_err(|e| format!("resolve logql: {e}"))?;
    profile.configuration.insert(
        "count_min_sketch_heap_size".to_owned(),
        serde_json::Value::String("10000".to_owned()),
    );
    profile.configuration.insert(
        "instant_log_lookback_ns".to_owned(),
        serde_json::Value::String("30000000000".to_owned()),
    );

    // 2. Frontend sharded replica inputs (40 rows)
    for (c, o) in cases_file.frontend.iter().zip(obs_file.frontend.iter()) {
        let Some(&inputs) = log_fixtures.get(c.fixture.as_str()) else {
            report.mismatched += 1;
            continue;
        };
        let all: Vec<ShardObsEntry> = inputs
            .iter()
            .flat_map(|inp| {
                inp.iter().map(|e| ShardObsEntry {
                    ts: e.ts.clone(),
                    labels: fmt_host_labels(&e.host),
                    line: e.line.clone(),
                })
            })
            .collect();
        let owned = run_owned_engine(inputs, &c.direction, c.limit as u64, &profile)?;
        let want_len = all.len().min(c.limit);
        let mut ok = o.id == c.id
            && o.error.is_empty()
            && o.flat.len() == want_len
            && owned.len() == want_len;
        if ok && c.limit >= all.len() {
            ok = fold_groups(&o.flat) == fold_groups(&owned);
        } else if ok {
            let mut delivered: BTreeMap<&ShardObsEntry, usize> = BTreeMap::new();
            for e in &all {
                *delivered.entry(e).or_insert(0) += 1;
            }
            for side in [&o.flat, &owned] {
                let mut left = delivered.clone();
                for e in side {
                    match left.get_mut(e) {
                        Some(n) if *n > 0 => *n -= 1,
                        _ => ok = false,
                    }
                }
            }
        }
        if ok {
            report.matched += 1;
        } else {
            report.mismatched += 1;
            report.failures.push(ReplayFailure {
                profile: PROFILE_LOGQL_3_5_2.to_owned(),
                case_id: c.id.clone(),
                query: c.fixture.clone(),
                mismatches: vec![Mismatch::new(
                    "frontend",
                    format!("{:?}", o.flat),
                    format!("{owned:?}"),
                )],
            });
        }
    }

    // 3. Querier entry merges (60 rows) with declared collapse verification across all 10 fixtures
    let declared_entry_collapse: BTreeMap<&str, [usize; 4]> = BTreeMap::from([
        ("replica", [6, 3, 3, 3]),
        ("replica-inner-dup", [6, 2, 3, 2]),
        ("disjoint", [2, 2, 1, 1]),
        ("partial-overlap", [4, 3, 2, 2]),
        ("same-ts-opposite-order", [4, 2, 2, 2]),
        ("cross-stream-replica", [4, 2, 2, 2]),
        ("same-line-other-stream", [2, 2, 1, 1]),
        ("triple-replica", [3, 1, 1, 1]),
        ("inner-dup-first-only", [3, 2, 2, 1]),
        ("cross-stream-hash-order", [4, 2, 2, 2]),
    ]);
    let mut seen_merge: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    for (c, o) in cases_file.merges.iter().zip(obs_file.merges.iter()) {
        let Some(&inputs) = log_fixtures.get(c.fixture.as_str()) else {
            report.mismatched += 1;
            continue;
        };
        let first_only = c.mode == "merge-first";
        let slice = if first_only {
            &inputs[..1]
        } else {
            &inputs[..]
        };
        let all: Vec<ShardObsEntry> = slice
            .iter()
            .flat_map(|inp| {
                inp.iter().map(|e| ShardObsEntry {
                    ts: e.ts.clone(),
                    labels: fmt_host_labels(&e.host),
                    line: e.line.clone(),
                })
            })
            .collect();
        let owned = run_owned_merge(slice, &c.direction, (all.len() as u64) + 1)?;
        let mut ok = o.id == c.id && o.error.is_empty() && owned.len() == all.len();
        if ok {
            if c.mode == "sort-all" {
                ok = fold_groups(&o.entries) == fold_groups(&owned);
            } else {
                let distinct_count = all.iter().collect::<std::collections::BTreeSet<_>>().len();
                let pinned_g = fold_groups(&o.entries);
                let owned_g = fold_groups(&owned);
                ok = o.entries.len() == distinct_count && pinned_g.len() == owned_g.len();
                if ok {
                    for (pg, og) in pinned_g.iter().zip(owned_g.iter()) {
                        let mut dedup = og.lines.clone();
                        dedup.dedup();
                        if pg.ts != og.ts || pg.labels != og.labels || pg.lines != dedup {
                            ok = false;
                            break;
                        }
                    }
                }
            }
        }
        if c.direction == "forward" {
            let entry = seen_merge.entry(c.fixture.clone()).or_default();
            entry.insert(format!("{}/owned", c.mode), owned.len());
            entry.insert(format!("{}/pinned", c.mode), o.entries.len());
        }
        if ok {
            report.matched += 1;
        } else {
            report.mismatched += 1;
            report.failures.push(ReplayFailure {
                profile: PROFILE_LOGQL_3_5_2.to_owned(),
                case_id: c.id.clone(),
                query: format!("{}/{}/{}", c.fixture, c.mode, c.direction),
                mismatches: vec![Mismatch::new(
                    "merge",
                    format!("{:?}", o.entries),
                    format!("{owned:?}"),
                )],
            });
        }
    }
    for (fixture, want) in &declared_entry_collapse {
        let got_map = seen_merge.get(*fixture);
        let have = [
            got_map
                .and_then(|m| m.get("merge-all/owned"))
                .copied()
                .unwrap_or(0),
            got_map
                .and_then(|m| m.get("merge-all/pinned"))
                .copied()
                .unwrap_or(0),
            got_map
                .and_then(|m| m.get("merge-first/owned"))
                .copied()
                .unwrap_or(0),
            got_map
                .and_then(|m| m.get("merge-first/pinned"))
                .copied()
                .unwrap_or(0),
        ];
        if &have != want {
            return Err(format!(
                "declared entry merge table mismatch for {fixture}: got {have:?}, want {want:?}"
            ));
        }
    }

    // 4. Sample merges (21 rows) with declared hash-collapse table across all 7 fixtures
    let declared_sample_merge: BTreeMap<&str, [usize; 3]> = BTreeMap::from([
        ("replica-hash", [4, 2, 2]),
        ("replica-zero-hash", [4, 4, 2]),
        ("same-value-other-hash", [2, 2, 1]),
        ("same-hash-other-value", [2, 1, 1]),
        ("inner-dup-hash", [4, 2, 2]),
        ("cross-stream-same-hash", [2, 2, 1]),
        ("partial-overlap-hash", [4, 3, 2]),
    ]);
    let mut sample_counts: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    for (c, o) in cases_file
        .sample_merges
        .iter()
        .zip(obs_file.sample_merges.iter())
    {
        let Some(&inputs) = sample_fixtures.get(c.fixture.as_str()) else {
            report.mismatched += 1;
            continue;
        };
        let total: usize = if c.mode == "merge-first" {
            inputs.first().map_or(0, Vec::len)
        } else {
            inputs.iter().map(Vec::len).sum()
        };
        sample_counts
            .entry(c.fixture.clone())
            .or_default()
            .insert(c.mode.clone(), o.samples.len());
        let ok = o.id == c.id
            && o.error.is_empty()
            && if c.mode == "sort-all" {
                o.samples.len() == total
            } else {
                o.samples.len() <= total
            };
        if ok {
            report.matched += 1;
        } else {
            report.mismatched += 1;
            report.failures.push(ReplayFailure {
                profile: PROFILE_LOGQL_3_5_2.to_owned(),
                case_id: c.id.clone(),
                query: format!("{}/{}", c.fixture, c.mode),
                mismatches: vec![Mismatch::new(
                    "sample_merge",
                    total.to_string(),
                    o.samples.len().to_string(),
                )],
            });
        }
    }
    for (fixture, want) in &declared_sample_merge {
        let m = sample_counts.get(*fixture);
        let have = [
            m.and_then(|x| x.get("sort-all")).copied().unwrap_or(0),
            m.and_then(|x| x.get("merge-all")).copied().unwrap_or(0),
            m.and_then(|x| x.get("merge-first")).copied().unwrap_or(0),
        ];
        if &have != want {
            return Err(format!(
                "declared sample merge table mismatch for {fixture}: got {have:?}, want {want:?}"
            ));
        }
    }

    Ok(report)
}
