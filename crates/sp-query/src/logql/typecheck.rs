// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! LogQL 3.5.2 typechecking, profile capability gating, and `shard_aggregations` mapping
//! (`D8-2`, `D8-4`, `R00-3`, `R04-1`).

use std::collections::HashSet;

use sp_goregex::Edition;
use sp_gotemplate::{FuncSet, Template, TemplateRuntime};

use crate::logql::ast::{
    CallExpr, Expr, LabelPredicate, LogqlType, Stage, TypedExpr, is_valid_label_name,
    language_error_code,
};
use crate::logql::filters::{parse_ip_set, parse_pattern};
use crate::logql::labels::match_static;
use crate::logql::parsers::json_path;
use crate::profile::Profile;
use crate::syntax::{Diagnostic, LanguageError, QueryError, SourceRange};

pub(crate) const AGGREGATE_NAMES: &[&str] = &[
    "sum",
    "avg",
    "min",
    "max",
    "count",
    "stddev",
    "stdvar",
    "topk",
    "bottomk",
    "sort",
    "sort_desc",
    "approx_topk",
];

pub(crate) const RANGE_NAMES: &[&str] = &[
    "rate",
    "rate_counter",
    "count_over_time",
    "bytes_rate",
    "bytes_over_time",
    "sum_over_time",
    "avg_over_time",
    "min_over_time",
    "max_over_time",
    "stddev_over_time",
    "stdvar_over_time",
    "quantile_over_time",
    "first_over_time",
    "last_over_time",
    "absent_over_time",
];

pub(crate) fn is_aggregate_name(w: &str) -> bool {
    AGGREGATE_NAMES.contains(&w)
}

pub(crate) fn is_range_name(w: &str) -> bool {
    RANGE_NAMES.contains(&w)
}

const SHARD_CAPABILITIES: [&str; 4] = [
    "first_over_time",
    "last_over_time",
    "quantile_over_time",
    "approx_topk",
];

/// Maps `shard_aggregations` configuration strings to the pinned profile gates they enable,
/// in fixed canonical order. Unknown/mis-cased/whitespace/empty entries are ignored.
pub fn shard_aggregation_gates(names: &[String]) -> Vec<String> {
    let mut seen = [false; 4];
    for name in names {
        for (i, cap) in SHARD_CAPABILITIES.iter().enumerate() {
            if name == cap {
                seen[i] = true;
            }
        }
    }
    let mut gates = Vec::new();
    for (i, cap) in SHARD_CAPABILITIES.iter().enumerate() {
        if seen[i] {
            if *cap == "approx_topk" {
                gates.push((*cap).to_string());
            } else {
                gates.push(format!("shard-{cap}"));
            }
        }
    }
    gates
}

pub(crate) fn default_template_runtime() -> TemplateRuntime {
    TemplateRuntime {
        now_nanos: 0,
        location: "UTC".to_string(),
        func_set: FuncSet::Logql352,
        ..TemplateRuntime::default()
    }
}

pub(crate) fn type_error(span: SourceRange, msg: &str, code: &str) -> LanguageError {
    language_error_code(code, "type", msg, span)
}

fn feature_enabled(p: &Profile, name: &str) -> bool {
    p.active_feature_set.enabled.iter().any(|g| g == name)
}

fn unique_names(names: &[String]) -> bool {
    let mut seen = HashSet::with_capacity(names.len());
    for n in names {
        if !seen.insert(n.as_str()) {
            return false;
        }
    }
    true
}

/// Type-checks a parsed LogQL expression against `p`.
pub fn check(expr: &Expr, p: &Profile) -> Result<(TypedExpr, Vec<Diagnostic>), QueryError> {
    if p.id != "logql-loki-3.5.2" || p.commit != "257d2f62bf8a81b44dea6fe88968d1d28c8e01e7" {
        return Err(QueryError::Language(language_error_code(
            "profile.unknown",
            "profile",
            "unsupported LogQL profile",
            SourceRange::default(),
        )));
    }
    let typ = check_expr(expr, p)?;
    if matches!(typ, LogqlType::Range | LogqlType::String) {
        return Err(QueryError::Language(type_error(
            expr.span(),
            "range and string expressions require a function",
            "type.root-invalid",
        )));
    }
    Ok((
        TypedExpr {
            expr: expr.clone(),
            value_type: typ,
        },
        Vec::new(),
    ))
}

/// Enforces profile feature gates (`approx_topk`, `multi-variant-queries`) at plan/eval time.
pub(crate) fn check_capabilities(expr: &Expr, p: &Profile) -> Result<(), QueryError> {
    match expr {
        Expr::Unary { expr, .. } => check_capabilities(expr, p),
        Expr::Binary { left, right, .. } => {
            check_capabilities(left, p)?;
            check_capabilities(right, p)
        }
        Expr::Call(c) => {
            if c.name == "approx_topk"
                && !feature_enabled(p, "approx_topk")
                && !feature_enabled(p, "shard-approx_topk")
            {
                return Err(QueryError::Language(type_error(
                    c.span,
                    "approx_topk capability is disabled",
                    "function.feature-disabled",
                )));
            }
            for a in &c.args {
                check_capabilities(a, p)?;
            }
            Ok(())
        }
        Expr::Variants(v) => {
            if !feature_enabled(p, "multi-variant-queries") {
                return Err(QueryError::Language(language_error_code(
                    "function.feature-disabled",
                    "feature",
                    "multi-variant queries are disabled",
                    v.span,
                )));
            }
            for a in &v.variants {
                check_capabilities(a, p)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn check_expr(expr: &Expr, p: &Profile) -> Result<LogqlType, QueryError> {
    match expr {
        Expr::Literal { .. } => Ok(LogqlType::Scalar),
        Expr::StringLit { .. } => Ok(LogqlType::String),
        Expr::Log(n) => {
            if n.matchers.is_empty() {
                return Err(QueryError::Language(type_error(
                    n.span,
                    "selector requires a nonempty matcher",
                    "selector.empty-compatible",
                )));
            }
            let mut nonempty = false;
            for m in &n.matchers {
                let ok = match_static(m, "").map_err(|_| {
                    QueryError::Language(type_error(
                        n.span,
                        "invalid selector regular expression",
                        "regex.invalid",
                    ))
                })?;
                nonempty = nonempty || !ok;
            }
            if !nonempty {
                return Err(QueryError::Language(type_error(
                    n.span,
                    "selector must exclude empty labels",
                    "selector.empty-compatible",
                )));
            }
            for s in &n.stages {
                check_stage(s)?;
            }
            Ok(LogqlType::Logs)
        }
        Expr::Range(n) => {
            if n.interval < 0 {
                return Err(QueryError::Language(type_error(
                    n.span,
                    "range must not be negative",
                    "range.duration-invalid",
                )));
            }
            check_expr(&Expr::Log(n.log.clone()), p)?;
            Ok(LogqlType::Range)
        }
        Expr::Unary { span, expr, .. } => {
            let t = check_expr(expr, p)?;
            if t != LogqlType::Scalar && t != LogqlType::Vector {
                return Err(QueryError::Language(type_error(
                    *span,
                    "unary operator requires samples",
                    "unary.operands-invalid",
                )));
            }
            Ok(t)
        }
        Expr::Binary {
            span,
            op,
            left,
            right,
            ..
        } => {
            let a = check_expr(left, p)?;
            let b = check_expr(right, p)?;
            if !matches!(a, LogqlType::Scalar | LogqlType::Vector)
                || !matches!(b, LogqlType::Scalar | LogqlType::Vector)
            {
                return Err(QueryError::Language(type_error(
                    *span,
                    "binary operators require scalar or vector operands",
                    "binary.operands-invalid",
                )));
            }
            let is_set = matches!(op.as_str(), "and" | "or" | "unless");
            if is_set && (a != LogqlType::Vector || b != LogqlType::Vector) {
                return Err(QueryError::Language(type_error(
                    *span,
                    "invalid set-operator operands or modifiers",
                    "binary.set-invalid",
                )));
            }
            if a == LogqlType::Vector || b == LogqlType::Vector {
                Ok(LogqlType::Vector)
            } else {
                Ok(LogqlType::Scalar)
            }
        }
        Expr::Call(c) => check_call(c, p),
        Expr::Variants(v) => {
            if v.variants.is_empty() {
                return Err(QueryError::Language(type_error(
                    v.span,
                    "variants requires expressions and source range",
                    "variants.source-invalid",
                )));
            }
            for x in &v.variants {
                let t = check_expr(x, p)?;
                if t != LogqlType::Vector {
                    return Err(QueryError::Language(type_error(
                        v.span,
                        "variant requires metric expression",
                        "variants.input-invalid",
                    )));
                }
            }
            check_expr(&Expr::Range(Box::new(v.range.clone())), p)?;
            Ok(LogqlType::Vector)
        }
    }
}

fn check_call(n: &CallExpr, p: &Profile) -> Result<LogqlType, QueryError> {
    let fail = |code: &str, msg: &str| Err(QueryError::Language(type_error(n.span, msg, code)));
    if let Some(ref g) = n.grouping
        && !unique_names(g)
    {
        return fail("grouping.labels-invalid", "invalid grouping labels");
    }
    let mut types = Vec::with_capacity(n.args.len());
    for a in &n.args {
        types.push(check_expr(a, p)?);
    }
    if matches!(n.name.as_str(), "sort" | "sort_desc")
        && n.grouping.as_ref().is_some_and(|g| !g.is_empty())
    {
        return fail(
            "grouping.unsupported",
            "sort operations do not allow grouping",
        );
    }
    if is_aggregate_name(&n.name) {
        let want = if matches!(n.name.as_str(), "topk" | "bottomk" | "approx_topk") {
            2
        } else {
            1
        };
        if types.len() != want || !matches!(types[want - 1], LogqlType::Vector | LogqlType::Scalar)
        {
            return fail("function.arguments", "aggregation requires vector argument");
        }
        if want == 2 && types[0] != LogqlType::Scalar {
            return fail(
                "function.arguments",
                "aggregation parameter requires scalar",
            );
        }
        if matches!(n.name.as_str(), "topk" | "bottomk") {
            match n.args[0] {
                Expr::Literal { value, .. } if value >= 1.0 && value.trunc() == value => {}
                _ => {
                    return fail(
                        "function.arguments",
                        "ranked aggregation parameter must be a positive integer",
                    );
                }
            }
        }
        if n.name == "approx_topk" {
            if n.grouping.is_some() {
                return fail(
                    "grouping.unsupported",
                    "approx_topk does not allow grouping",
                );
            }
            if let Expr::Literal { value, .. } = n.args[0]
                && (value <= 0.0 || value.trunc() != value)
            {
                return fail(
                    "function.arguments",
                    "approx_topk requires positive integer",
                );
            }
        }
        return Ok(LogqlType::Vector);
    }
    if is_range_name(&n.name) {
        let idx = usize::from(n.name == "quantile_over_time");
        if types.len() != idx + 1
            || types[idx] != LogqlType::Range
            || (idx == 1 && types[0] != LogqlType::Scalar)
        {
            return fail("range.input-invalid", "range function requires a log range");
        }
        let Expr::Range(rg) = &n.args[idx] else {
            return fail("range.input-invalid", "range function requires a log range");
        };
        let unwrap = rg.log.stages.iter().any(|s| s.kind == "unwrap");
        let log_only = matches!(
            n.name.as_str(),
            "count_over_time" | "bytes_over_time" | "bytes_rate"
        );
        let either = matches!(n.name.as_str(), "rate" | "absent_over_time");
        if (log_only && unwrap) || (!log_only && !either && !unwrap) {
            return fail(
                "range.unwrap-incompatible",
                "range function has incompatible unwrap input",
            );
        }
        let groupable = matches!(
            n.name.as_str(),
            "avg_over_time"
                | "min_over_time"
                | "max_over_time"
                | "stddev_over_time"
                | "stdvar_over_time"
                | "quantile_over_time"
                | "first_over_time"
                | "last_over_time"
        );
        if n.grouping.is_some() && !groupable {
            return fail(
                "grouping.unsupported",
                "grouping is not allowed for this range function",
            );
        }
        return Ok(LogqlType::Vector);
    }
    if n.grouping.is_some() {
        return fail("grouping.unsupported", "function does not allow grouping");
    }
    match n.name.as_str() {
        "vector" => {
            if types.len() != 1 || types[0] != LogqlType::Scalar {
                return fail("function.arguments", "vector requires numeric literal");
            }
            if !matches!(n.args[0], Expr::Literal { .. }) {
                return fail("function.arguments", "vector requires numeric literal");
            }
            Ok(LogqlType::Vector)
        }
        "label_replace" => {
            if types.len() != 5 || types[0] != LogqlType::Vector {
                return fail(
                    "function.arguments",
                    "label_replace requires vector and four strings",
                );
            }
            if !types[1..].iter().all(|t| *t == LogqlType::String) {
                return fail("function.arguments", "label_replace requires strings");
            }
            let Expr::StringLit { value: dst, .. } = &n.args[1] else {
                return fail("label.name-invalid", "invalid destination label");
            };
            if !is_valid_label_name(dst) {
                return fail("label.name-invalid", "invalid destination label");
            }
            let Expr::StringLit { value: pat, .. } = &n.args[4] else {
                return fail("regex.invalid", "invalid label_replace regex");
            };
            if crate::scan::compile_checked_regex(
                Edition::Go124,
                pat.as_bytes(),
                sp_goregex::Mode::Label,
            )
            .is_err()
            {
                return fail("regex.invalid", "invalid label_replace regex");
            }
            Ok(LogqlType::Vector)
        }
        _ => fail("function.unknown", "unknown LogQL function"),
    }
}

fn check_stage(s: &Stage) -> Result<(), QueryError> {
    let fail = |code: &str, msg: &str| {
        Err(QueryError::Language(language_error_code(
            code, "type", msg, s.span,
        )))
    };
    match s.kind.as_str() {
        "line_filter" => {
            for f in &s.lines {
                if f.ip {
                    if f.op != "|=" && f.op != "!=" {
                        return fail("ip.operator-invalid", "IP line filter requires equality");
                    }
                    if parse_ip_set(&f.value).is_err() {
                        return fail("ip.pattern-invalid", "invalid IP pattern");
                    }
                } else if f.op == "|~" || f.op == "!~" {
                    if crate::scan::compile_checked_regex(
                        Edition::Go124,
                        f.value.as_bytes(),
                        sp_goregex::Mode::Search,
                    )
                    .is_err()
                    {
                        return fail("regex.invalid", "invalid line regex");
                    }
                } else if (f.op == "|>" || f.op == "!>") && parse_pattern(&f.value, false).is_err()
                {
                    return fail("pattern.invalid", "invalid line pattern");
                }
            }
        }
        "json" => {
            for x in &s.extractions {
                if json_path(&x.path).is_err() {
                    return fail("syntax.unexpected-token", "invalid JSON extraction path");
                }
            }
        }
        "logfmt" => {
            for x in &s.extractions {
                if !is_valid_label_name(&x.path) {
                    return fail("syntax.unexpected-token", "invalid logfmt extraction key");
                }
            }
        }
        "regexp" => {
            let Ok(re) = crate::scan::compile_checked_regex(
                Edition::Go124,
                s.pattern.as_bytes(),
                sp_goregex::Mode::Search,
            ) else {
                return fail("regex.invalid", "invalid parser regular expression");
            };
            let mut found = false;
            let mut seen = HashSet::new();
            for n in re.subexp_names() {
                if !n.is_empty() {
                    if !is_valid_label_name(n) || !seen.insert(n.as_str()) {
                        return fail("regexp.capture-invalid", "invalid regex capture name");
                    }
                    found = true;
                }
            }
            if !found {
                return fail(
                    "regexp.capture-required",
                    "regexp parser requires named captures",
                );
            }
        }
        "pattern" => {
            if parse_pattern(&s.pattern, true).is_err() {
                return fail("pattern.invalid", "invalid parser pattern");
            }
        }
        "line_format" => {
            if Template::compile_named("line", &s.pattern, default_template_runtime()).is_err() {
                return fail("template.invalid", "invalid line template");
            }
        }
        "label_format" => {
            let mut names = HashSet::new();
            for a in &s.assignments {
                if a.name.is_empty() {
                    return fail(
                        "label-format.destination-invalid",
                        "invalid format destination",
                    );
                }
                if a.name == "__error__" {
                    return fail("label-format.reserved", "reserved format destination");
                }
                if !names.insert(a.name.as_str()) {
                    return fail("label-format.duplicate", "duplicate format destination");
                }
                if !a.rename
                    && Template::compile_named("label", &a.value, default_template_runtime())
                        .is_err()
                {
                    return fail("template.invalid", "invalid label template");
                }
            }
        }
        "drop" | "keep" => {
            for m in &s.labels {
                if m.name.is_empty() {
                    return fail("label.name-invalid", "invalid label name");
                }
                if !m.op.is_empty() && match_static(m, "").is_err() {
                    return fail("regex.invalid", "invalid label matcher");
                }
            }
        }
        "label_filter" => {
            if let Err(mut err) = check_predicate(s.filter.as_ref()) {
                err.range = s.span;
                return Err(QueryError::Language(err));
            }
        }
        "unwrap" => {
            if s.unwrap_label.is_empty() {
                return fail("label.name-invalid", "invalid unwrap label");
            }
            if !matches!(
                s.conversion.as_str(),
                "" | "bytes" | "duration" | "duration_seconds"
            ) {
                return fail("unwrap.conversion-invalid", "unknown unwrap conversion");
            }
        }
        "unpack" | "decolorize" => {}
        _ => return fail("pipeline.stage-unknown", "unknown pipeline stage"),
    }
    Ok(())
}

fn check_predicate(f: Option<&LabelPredicate>) -> Result<(), LanguageError> {
    let fail = |code: &str, msg: &str| {
        Err(language_error_code(
            code,
            "type",
            msg,
            SourceRange::default(),
        ))
    };
    let Some(f) = f else {
        return fail("label-filter.expression-invalid", "missing label predicate");
    };
    if let Some(left) = &f.left {
        check_predicate(Some(left))?;
        return check_predicate(f.right.as_deref());
    }
    if f.name.is_empty() {
        return fail("label.name-invalid", "invalid filter label");
    }
    match f.value_type.as_str() {
        "string" => {
            if !matches!(f.op.as_str(), "=" | "==" | "!=" | "=~" | "!~") {
                return fail(
                    "label-filter.operator-invalid",
                    "string filter requires equality or regex",
                );
            }
            if (f.op == "=~" || f.op == "!~")
                && crate::scan::compile_checked_regex(
                    Edition::Go124,
                    f.text.as_bytes(),
                    sp_goregex::Mode::Label,
                )
                .is_err()
            {
                return fail("regex.invalid", "invalid filter regex");
            }
        }
        "ip" => {
            if f.op != "=" && f.op != "!=" {
                return fail("ip.operator-invalid", "IP filter requires equality");
            }
            if parse_ip_set(&f.text).is_err() {
                return fail("ip.pattern-invalid", "invalid IP filter");
            }
        }
        _ => {
            if f.op == "=~" || f.op == "!~" {
                return fail(
                    "label-filter.operator-invalid",
                    "typed filter does not allow regex",
                );
            }
        }
    }
    Ok(())
}
