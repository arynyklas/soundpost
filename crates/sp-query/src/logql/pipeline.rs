// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Project-local LogQL pipeline execution over immutable admitted safe log lines (`D8-4`, `D8-5`, `R00-3`).

use std::collections::BTreeMap;

use sp_gotemplate::{SemanticCode, TemplateError, TemplateInput, Value as TemplateValue};
use sp_model::{Cause, Fault, InvalidReason, Label};

use crate::logql::ast::{PipelineEntry, PipelineResult, Scalar};
use crate::logql::filters::{eval_predicate, filter_detail_bytes, line_matches, unwrap_value};
use crate::logql::labels::{
    combined_labels, entry_bytes, entry_label, label_value, match_static, mutate_labels,
    regex_err_to_query,
};
use crate::logql::parsers::{
    decolorize, parse_json_stage, parse_logfmt_stage, parse_pattern_stage, parse_regexp_stage,
    parse_unpack_stage,
};
use crate::logql::plan::PipelinePlan;
use crate::syntax::QueryError;
use crate::value::{Account, LogEntry};

/// Runs a compiled LogQL pipeline against one entry.
/// Language errors (`JSONParserErr`, `LogfmtParserErr`, `LabelFilterErr`, `SampleExtractionErr`,
/// `TemplateFormatErr`) are retained as `__error__`/`__error_details__` labels.
/// Operational faults (`Cancelled`, `Timeout`, `Quota`, `Invalid`, `Corrupt`) always propagate.
pub fn run_pipeline(
    plan: &mut PipelinePlan,
    record: PipelineEntry,
    account: &dyn Account,
) -> Result<PipelineResult, QueryError> {
    account.check()?;
    if plan.compiled.len() != plan.stages.len() || plan.regex_scope.is_none() {
        plan.compile()?;
    }
    let scope_arc = plan
        .regex_scope
        .as_ref()
        .ok_or_else(|| QueryError::Fault(Fault::from(Cause::Corrupt)))?
        .clone();

    // Stream selector check.
    {
        let mut scope = scope_arc
            .lock()
            .map_err(|_| QueryError::Fault(Fault::from(Cause::Corrupt)))?;
        for m in &plan.selectors {
            let v = label_value(&record.stream_labels, &m.matcher.name);
            let ok = if let Some(re) = &m.regex {
                let matched = scope.is_match(re, v, None).map_err(regex_err_to_query)?;
                if m.matcher.op == "!~" {
                    !matched
                } else {
                    matched
                }
            } else {
                match_static(&m.matcher, v)?
            };
            if !ok {
                return Ok(PipelineResult::default());
            }
        }
    }

    let mut held = 0i64;
    let reserve = |account: &dyn Account, held: &mut i64, n: i64| -> Result<(), QueryError> {
        if n < 0 || n > i64::MAX - *held {
            return Err(QueryError::Fault(Fault::from(Cause::QuotaExceeded)));
        }
        account.reserve(n)?;
        *held += n;
        Ok(())
    };

    let field_bytes: i64 = record
        .fields
        .iter()
        .map(|f| scalar_json_len(&f.value) as i64 + f.name.len() as i64)
        .sum();
    let original_bytes: i64 = record
        .stream_labels
        .iter()
        .chain(record.structured_metadata.iter())
        .map(|l| 32 + l.name.len() as i64 + l.value.len() as i64)
        .sum();

    let init_charge = entry_bytes(&record) * 2 + field_bytes + original_bytes + 128;
    if let Err(e) = reserve(account, &mut held, init_charge) {
        account.release(held);
        return Err(e);
    }

    let mut rec = record;
    let original_stream = rec.stream_labels.clone();
    let original_metadata = rec.structured_metadata.clone();
    rec.base_stream = Some(original_stream.clone());
    let mut unwrapped: Option<f64> = None;

    let run_res: Result<bool, QueryError> = (|| {
        let mut scope = scope_arc
            .lock()
            .map_err(|_| QueryError::Fault(Fault::from(Cause::Corrupt)))?;
        for c in &plan.compiled {
            account.check()?;
            let s = &c.stage;
            let mut scratch = ((rec.stream_labels.len()
                + rec.structured_metadata.len()
                + rec.parsed_labels.len()) as i64)
                * 192
                + 512;
            match s.kind.as_str() {
                "json" | "unpack" | "logfmt" => scratch += (rec.line.len() as i64) * 48,
                "pattern" => {
                    let plen = c.pattern.as_ref().map_or(0, |p| p.parts.len()) as i64;
                    scratch += (rec.line.len() as i64) * 4 + plen * 128;
                }
                "decolorize" => scratch += (rec.line.len() as i64) * 4,
                "regexp" => {
                    let nsub = c.regex.as_ref().map_or(0, |r| r.num_subexp()) as i64;
                    scratch += (nsub + 1) * 128;
                }
                "label_filter" => scratch += filter_detail_bytes(s.filter.as_ref(), &rec),
                "unwrap" => {
                    let text = entry_label(&rec, &s.unwrap_label).unwrap_or("");
                    scratch += (text.len() as i64) * 4 + 512;
                }
                _ => {}
            }
            reserve(account, &mut held, scratch)?;
            let mut stage_charged = 0i64;

            match s.kind.as_str() {
                "line_filter" => {
                    let negative = c
                        .lines
                        .first()
                        .is_some_and(|l| matches!(l.filter.op.as_str(), "!=" | "!~" | "!>"));
                    let mut pass = negative;
                    for f in &c.lines {
                        let ok = line_matches(f, &rec.line, &mut scope)?;
                        if negative {
                            pass = pass && ok;
                            if !pass {
                                break;
                            }
                        } else {
                            pass = pass || ok;
                            if pass {
                                break;
                            }
                        }
                    }
                    if !pass {
                        return Ok(false);
                    }
                }
                "label_filter" => {
                    let Some(pred) = &s.filter else {
                        return Err(QueryError::Fault(Fault::from(Cause::Invalid(
                            InvalidReason::Batch,
                        ))));
                    };
                    let mut chk = || account.check().map_err(QueryError::Fault);
                    let ok = eval_predicate(pred, &mut rec, &mut scope, &mut chk)?;
                    if !ok {
                        return Ok(false);
                    }
                }
                "json" => {
                    let mut chk = || account.check().map_err(QueryError::Fault);
                    let mut chg = |n: i64| {
                        reserve(account, &mut held, n)?;
                        stage_charged += n;
                        Ok(())
                    };
                    parse_json_stage(s, &mut rec, &mut chk, &mut chg)?;
                }
                "logfmt" => {
                    let mut chk = || account.check().map_err(QueryError::Fault);
                    parse_logfmt_stage(s, &mut rec, &mut chk)?;
                }
                "regexp" => {
                    let mut chk = || account.check().map_err(QueryError::Fault);
                    parse_regexp_stage(c, &mut rec, &mut scope, &mut chk)?;
                }
                "pattern" => {
                    let mut chk = || account.check().map_err(QueryError::Fault);
                    parse_pattern_stage(c, &mut rec, &mut chk)?;
                }
                "unpack" => {
                    let mut chk = || account.check().map_err(QueryError::Fault);
                    parse_unpack_stage(&mut rec, &mut chk)?;
                }
                "decolorize" => {
                    rec.line = decolorize(&rec.line);
                }
                "drop" | "keep" => {
                    let Some(lm) = &c.labels else {
                        return Err(QueryError::Fault(Fault::from(Cause::Invalid(
                            InvalidReason::Batch,
                        ))));
                    };
                    let mut chk = || account.check().map_err(QueryError::Fault);
                    mutate_labels(&mut rec, s, &mut scope, lm, &mut chk)?;
                }
                "unwrap" => match unwrap_value(s, &mut rec) {
                    Some(v) => unwrapped = Some(v),
                    None => return Ok(false),
                },
                "line_format" => {
                    let Some(Some(tmpl)) = c.templates.first() else {
                        return Err(QueryError::Fault(Fault::from(Cause::Invalid(
                            InvalidReason::Batch,
                        ))));
                    };
                    let input = build_template_input(&rec, &combined_labels(&rec));
                    let cancel = || account.check().is_err();
                    match tmpl.execute(&input, Some(&cancel)) {
                        Ok(line) => {
                            reserve(account, &mut held, (line.len() as i64) * 2)?;
                            rec.line = line;
                        }
                        Err(err) => {
                            let detail = classify_template_err(err, account)?;
                            reserve(account, &mut held, (detail.len() as i64) * 2 + 128)?;
                            rec.set_error("TemplateFormatErr", &detail);
                        }
                    }
                }
                "label_format" => {
                    let mut snapshot: Option<Vec<Label>> = None;
                    for (i, a) in s.assignments.iter().enumerate() {
                        if a.rename {
                            if let Some(v) = entry_label(&rec, &a.value).map(str::to_string) {
                                rec.delete(&a.value);
                                rec.set(&a.name, v);
                            }
                            continue;
                        }
                        let snap = snapshot.get_or_insert_with(|| combined_labels(&rec));
                        let Some(Some(tmpl)) = c.templates.get(i) else {
                            return Err(QueryError::Fault(Fault::from(Cause::Invalid(
                                InvalidReason::Batch,
                            ))));
                        };
                        let input = build_template_input(&rec, snap);
                        let cancel = || account.check().is_err();
                        match tmpl.execute(&input, Some(&cancel)) {
                            Ok(text) => {
                                reserve(
                                    account,
                                    &mut held,
                                    (text.len() as i64) * 2 + (a.name.len() as i64) + 64,
                                )?;
                                rec.set(&a.name, text);
                            }
                            Err(err) => {
                                let detail = classify_template_err(err, account)?;
                                reserve(account, &mut held, (detail.len() as i64) * 2 + 128)?;
                                rec.set_error("TemplateFormatErr", &detail);
                            }
                        }
                    }
                }
                _ => {
                    return Err(QueryError::Fault(Fault::from(Cause::Invalid(
                        InvalidReason::Batch,
                    ))));
                }
            }

            account.release(scratch + stage_charged);
            held -= scratch + stage_charged;
            let need = entry_bytes(&rec) * 2 + field_bytes + original_bytes + 128;
            if need > held {
                let delta = need - held;
                reserve(account, &mut held, delta)?;
            }
        }
        account.check()?;
        Ok(true)
    })();

    match run_res {
        Ok(true) => {
            rec.base_stream = None;
            let labels = combined_labels(&rec);
            Ok(PipelineResult {
                entry: rec,
                labels,
                original_stream_labels: original_stream,
                original_structured_metadata: original_metadata,
                retained: true,
                unwrapped,
                bytes: held,
            })
        }
        Ok(false) => {
            account.release(held);
            Ok(PipelineResult::default())
        }
        Err(e) => {
            account.release(held);
            Err(e)
        }
    }
}

fn classify_template_err(err: TemplateError, account: &dyn Account) -> Result<String, QueryError> {
    account.check()?;
    match err.semantic_code() {
        SemanticCode::Cancelled => Err(QueryError::Fault(Fault::from(Cause::Cancelled))),
        SemanticCode::Limit => Err(QueryError::Fault(Fault::from(Cause::QuotaExceeded))),
        SemanticCode::Configuration => Err(QueryError::Fault(Fault::from(Cause::Invalid(
            InvalidReason::Batch,
        )))),
        _ => Ok(err.language_detail().to_string()),
    }
}

fn build_template_input(rec: &PipelineEntry, labels: &[Label]) -> TemplateInput {
    let mut lmap = BTreeMap::new();
    for l in labels {
        lmap.insert(l.name.clone(), l.value.clone());
    }
    let mut fmap = BTreeMap::new();
    for f in &rec.fields {
        fmap.insert(f.name.clone(), scalar_to_template_value(&f.value));
    }
    TemplateInput {
        line: rec.line.clone(),
        timestamp_nanos: rec.timestamp,
        labels: lmap,
        fields: fmap,
    }
}

fn scalar_to_template_value(s: &Scalar) -> TemplateValue {
    match s {
        Scalar::Null => TemplateValue::Nil,
        Scalar::Bool(b) => TemplateValue::Bool(*b),
        Scalar::Int(i) => TemplateValue::Int(*i),
        Scalar::Uint(u) => TemplateValue::Uint(*u),
        Scalar::Float(f) => TemplateValue::Float(*f),
        Scalar::String(s) => TemplateValue::String(s.clone()),
        Scalar::Bytes(b) => TemplateValue::String(String::from_utf8_lossy(b).into_owned()),
    }
}

fn scalar_json_len(s: &Scalar) -> usize {
    match s {
        Scalar::Null => 4,
        Scalar::Bool(true) => 4,
        Scalar::Bool(false) => 5,
        Scalar::Int(_) | Scalar::Uint(_) | Scalar::Float(_) => 24,
        Scalar::String(s) => s.len() + 2,
        Scalar::Bytes(b) => b.len() * 2 + 2,
    }
}

/// Projects an admitted `LogEntry` into a query-owned `PipelineEntry` and runs `plan` (`D8-5`).
/// Never resolves templates; `line` is the immutable safe admission-rendered string.
pub fn run_log_row(
    plan: &mut PipelinePlan,
    row: &LogEntry,
    account: &dyn Account,
) -> Result<PipelineResult, QueryError> {
    if row.multiplicity == 0 {
        return Err(QueryError::Fault(Fault::from(Cause::Invalid(
            InvalidReason::Batch,
        ))));
    }
    account.check()?;
    let stream_labels = if row.stream_labels.is_empty() {
        row.labels.clone()
    } else {
        row.stream_labels.clone()
    };
    let mut structured_metadata = row.structured_metadata.clone();
    structured_metadata.sort_by(|a, b| a.name.cmp(&b.name));
    let entry = PipelineEntry {
        timestamp: row.timestamp_ns,
        id: row.id,
        source: row.source,
        multiplicity: row.multiplicity,
        line: row.line.clone(),
        stream_labels,
        structured_metadata,
        parsed_labels: Vec::new(),
        fields: Vec::new(),
        language_error: String::new(),
        language_error_details: String::new(),
        base_stream: None,
    };
    run_pipeline(plan, entry, account)
}
