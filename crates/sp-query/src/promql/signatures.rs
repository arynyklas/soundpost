// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! PromQL function signatures, static type checker, and execution plan builder
//! (`plan4` Task 4.3, obligations `D8-1`, `D8-3`, `R00-1`).

use crate::profile::{PROFILE_PROMQL_3_1_0, PROFILE_PROMQL_3_13_5, Profile};
use crate::promql::ast::{Node, NodeKind, TypedExpr, ValueType};
use crate::promql::parse::{constant_number, validate_promql_profile};
use crate::promql::time::{duration_ns, grid_count, time_error};
use crate::syntax::{Diagnostic, LanguageError, QueryError, SourceRange};
use crate::value::Evaluation;

#[derive(Clone, Copy, Debug)]
pub struct Signature {
    pub args: &'static [ValueType],
    pub result: ValueType,
    /// `0` = exact arity; `> 0` = last arg optional up to `variadic` times; `< 0` = unbounded last arg.
    pub variadic: i32,
    pub gate: &'static str,
}

const V: &[ValueType] = &[ValueType::Vector];
const M: &[ValueType] = &[ValueType::Matrix];
const S: &[ValueType] = &[ValueType::Scalar];
const EMPTY: &[ValueType] = &[];
const VS: &[ValueType] = &[ValueType::Vector, ValueType::Scalar];
const VSS: &[ValueType] = &[ValueType::Vector, ValueType::Scalar, ValueType::Scalar];
const MS: &[ValueType] = &[ValueType::Matrix, ValueType::Scalar];
const MSS: &[ValueType] = &[ValueType::Matrix, ValueType::Scalar, ValueType::Scalar];
const SM: &[ValueType] = &[ValueType::Scalar, ValueType::Matrix];
const SV: &[ValueType] = &[ValueType::Scalar, ValueType::Vector];
const SSV: &[ValueType] = &[ValueType::Scalar, ValueType::Scalar, ValueType::Vector];
const SS: &[ValueType] = &[ValueType::Scalar, ValueType::Scalar];
const VV: &[ValueType] = &[ValueType::Vector, ValueType::Vector];
const V_STR: &[ValueType] = &[ValueType::Vector, ValueType::String];
const V_STR3: &[ValueType] = &[
    ValueType::Vector,
    ValueType::String,
    ValueType::String,
    ValueType::String,
];
const V_STR4: &[ValueType] = &[
    ValueType::Vector,
    ValueType::String,
    ValueType::String,
    ValueType::String,
    ValueType::String,
];
const V_STR_SS: &[ValueType] = &[
    ValueType::Vector,
    ValueType::String,
    ValueType::Scalar,
    ValueType::Scalar,
];

pub fn lookup_signature(profile_id: &str, name: &str) -> Option<Signature> {
    let is_3135 = match profile_id {
        PROFILE_PROMQL_3_1_0 => false,
        PROFILE_PROMQL_3_13_5 => true,
        _ => return None,
    };
    let sig = match name {
        "abs" | "acos" | "acosh" | "asin" | "asinh" | "atan" | "atanh" | "ceil" | "cos"
        | "cosh" | "deg" | "exp" | "floor" | "ln" | "log10" | "log2" | "rad" | "sgn" | "sin"
        | "sinh" | "sqrt" | "tan" | "tanh" | "timestamp" | "absent" | "histogram_avg"
        | "histogram_count" | "histogram_sum" | "histogram_stddev" | "histogram_stdvar"
        | "sort" | "sort_desc" => Signature {
            args: V,
            result: ValueType::Vector,
            variadic: 0,
            gate: "",
        },
        "absent_over_time" | "avg_over_time" | "changes" | "count_over_time" | "delta"
        | "deriv" | "idelta" | "increase" | "irate" | "last_over_time" | "max_over_time"
        | "min_over_time" | "present_over_time" | "rate" | "resets" | "stddev_over_time"
        | "stdvar_over_time" | "sum_over_time" => Signature {
            args: M,
            result: ValueType::Vector,
            variadic: 0,
            gate: "",
        },
        "clamp" => Signature {
            args: VSS,
            result: ValueType::Vector,
            variadic: 0,
            gate: "",
        },
        "clamp_max" | "clamp_min" => Signature {
            args: VS,
            result: ValueType::Vector,
            variadic: 0,
            gate: "",
        },
        "round" => Signature {
            args: VS,
            result: ValueType::Vector,
            variadic: 1,
            gate: "",
        },
        "days_in_month" | "day_of_month" | "day_of_week" | "day_of_year" | "hour" | "minute"
        | "month" | "year" => Signature {
            args: V,
            result: ValueType::Vector,
            variadic: 1,
            gate: "",
        },
        "histogram_fraction" => Signature {
            args: SSV,
            result: ValueType::Vector,
            variadic: 0,
            gate: "",
        },
        "histogram_quantile" => Signature {
            args: SV,
            result: ValueType::Vector,
            variadic: 0,
            gate: "",
        },
        "double_exponential_smoothing" => Signature {
            args: MSS,
            result: ValueType::Vector,
            variadic: 0,
            gate: "promql-experimental-functions",
        },
        "info" => Signature {
            args: VV,
            result: ValueType::Vector,
            variadic: 1,
            gate: "promql-experimental-functions",
        },
        "label_replace" => Signature {
            args: V_STR4,
            result: ValueType::Vector,
            variadic: 0,
            gate: "",
        },
        "label_join" => Signature {
            args: V_STR3,
            result: ValueType::Vector,
            variadic: -1,
            gate: "",
        },
        "mad_over_time" => Signature {
            args: M,
            result: ValueType::Vector,
            variadic: 0,
            gate: "promql-experimental-functions",
        },
        "pi" | "time" => Signature {
            args: EMPTY,
            result: ValueType::Scalar,
            variadic: 0,
            gate: "",
        },
        "predict_linear" => Signature {
            args: MS,
            result: ValueType::Vector,
            variadic: 0,
            gate: "",
        },
        "quantile_over_time" => Signature {
            args: SM,
            result: ValueType::Vector,
            variadic: 0,
            gate: "",
        },
        "scalar" => Signature {
            args: V,
            result: ValueType::Scalar,
            variadic: 0,
            gate: "",
        },
        "vector" => Signature {
            args: S,
            result: ValueType::Vector,
            variadic: 0,
            gate: "",
        },
        "sort_by_label" | "sort_by_label_desc" => Signature {
            args: V_STR,
            result: ValueType::Vector,
            variadic: -1,
            gate: "promql-experimental-functions",
        },
        // 3.13.5-only functions
        "first_over_time"
        | "ts_of_first_over_time"
        | "ts_of_max_over_time"
        | "ts_of_min_over_time"
        | "ts_of_last_over_time"
            if is_3135 =>
        {
            Signature {
                args: M,
                result: ValueType::Vector,
                variadic: 0,
                gate: "promql-experimental-functions",
            }
        }
        "histogram_quantiles" if is_3135 => Signature {
            args: V_STR_SS,
            result: ValueType::Vector,
            variadic: 9,
            gate: "promql-experimental-functions",
        },
        "start" | "end" | "step" | "range" if is_3135 => Signature {
            args: EMPTY,
            result: ValueType::Scalar,
            variadic: 0,
            gate: "promql-experimental-functions",
        },
        "min_of" | "max_of" if is_3135 => Signature {
            args: SS,
            result: ValueType::Scalar,
            variadic: 0,
            gate: "promql-experimental-functions",
        },
        _ => return None,
    };
    Some(sig)
}

pub fn has_signature(profile_id: &str, name: &str) -> bool {
    lookup_signature(profile_id, name).is_some()
}

/// Type-checks `node` against `profile`.
pub fn check(node: &Node, profile: &Profile) -> Result<(TypedExpr, Vec<Diagnostic>), QueryError> {
    validate_promql_profile(profile)?;
    let typed = check_node(node, profile)?;
    Ok((typed, Vec::new()))
}

fn check_node(n: &Node, p: &Profile) -> Result<TypedExpr, QueryError> {
    let fail = |code: &str, msg: &str| {
        Err(QueryError::Language(LanguageError::new(
            code, "type", n.range, msg,
        )))
    };
    let mut children = Vec::with_capacity(n.children.len());
    for c in &n.children {
        children.push(check_node(c, p)?);
    }

    let value_type;
    let mut float_bits = 0u64;
    let mut overload_id = String::new();

    match n.kind {
        NodeKind::Number => {
            value_type = ValueType::Scalar;
            float_bits = n.float_bits;
        }
        NodeKind::String => {
            value_type = ValueType::String;
        }
        NodeKind::Selector => {
            value_type = ValueType::Vector;
        }
        NodeKind::Paren => {
            value_type = children[0].value_type;
            float_bits = children[0].float_bits;
        }
        NodeKind::Unary => {
            value_type = children[0].value_type;
            if value_type != ValueType::Scalar && value_type != ValueType::Vector {
                return fail(
                    "unary.operand-type",
                    "unary operator requires scalar or instant vector",
                );
            }
            if let Some(f) = constant_number(n) {
                float_bits = f.to_bits();
            }
        }
        NodeKind::Range => {
            if children[0].value_type != ValueType::Vector {
                return fail("range.input-type", "range requires instant vector");
            }
            value_type = ValueType::Matrix;
        }
        NodeKind::Subquery => {
            if children[0].value_type != ValueType::Vector {
                return fail("subquery.input-type", "subquery requires instant vector");
            }
            value_type = ValueType::Matrix;
        }
        NodeKind::Call | NodeKind::DurationCall => {
            let Some(sig) = lookup_signature(&p.id, &n.text) else {
                return Err(QueryError::Language(LanguageError::new(
                    "function.unknown",
                    "type",
                    function_name_range(n),
                    "unknown function",
                )));
            };
            let gate = if n.kind == NodeKind::DurationCall {
                "promql-duration-expr"
            } else {
                sig.gate
            };
            if !p.has_feature(gate) {
                return Err(QueryError::Language(LanguageError::new(
                    "function.feature-disabled",
                    "type",
                    function_name_range(n),
                    format!("function requires enabled feature {gate}"),
                )));
            }
            let (min_args, max_args) = if sig.variadic != 0 {
                let min_a = sig.args.len() - 1;
                let max_a = if sig.variadic < 0 {
                    None
                } else {
                    Some(min_a + sig.variadic as usize)
                };
                (min_a, max_a)
            } else {
                (sig.args.len(), Some(sig.args.len()))
            };
            if children.len() < min_args || max_args.is_some_and(|m| children.len() > m) {
                return fail("function.arity", "invalid function argument count");
            }
            for (i, a) in children.iter().enumerate() {
                let j = i.min(sig.args.len().saturating_sub(1));
                if sig.args.is_empty() || a.value_type != sig.args[j] {
                    return Err(QueryError::Language(LanguageError::new(
                        "function.argument-type",
                        "type",
                        n.children[i].range,
                        "invalid function argument type",
                    )));
                }
            }
            if n.text == "info" && n.children.len() > 1 {
                let sel = &n.children[1];
                if sel.kind != NodeKind::Selector || !sel.text.is_empty() {
                    return Err(QueryError::Language(LanguageError::new(
                        "function.argument-type",
                        "type",
                        sel.range,
                        "info second argument requires label-only selector",
                    )));
                }
            }
            value_type = sig.result;
            overload_id = if n.kind == NodeKind::DurationCall {
                format!("{}/duration/{}", p.id, n.text)
            } else {
                format!("{}/function/{}", p.id, n.text)
            };
        }
        NodeKind::Aggregate => {
            if matches!(n.text.as_str(), "limitk" | "limit_ratio")
                && !p.has_feature("promql-experimental-functions")
            {
                let r = if n.gate_range.is_empty() {
                    n.range
                } else {
                    n.gate_range
                };
                return Err(QueryError::Language(LanguageError::new(
                    "aggregation.feature-disabled",
                    "type",
                    r,
                    "aggregation requires experimental feature",
                )));
            }
            let want = if matches!(
                n.text.as_str(),
                "topk" | "bottomk" | "quantile" | "count_values" | "limitk" | "limit_ratio"
            ) {
                2
            } else {
                1
            };
            if children.len() != want {
                return fail("aggregation.arity", "invalid aggregation argument count");
            }
            if children[want - 1].value_type != ValueType::Vector {
                return Err(QueryError::Language(LanguageError::new(
                    "aggregation.input-type",
                    "type",
                    n.children[want - 1].range,
                    "aggregation requires instant vector",
                )));
            }
            if want == 2 {
                let arg_ty = if n.text == "count_values" {
                    ValueType::String
                } else {
                    ValueType::Scalar
                };
                if children[0].value_type != arg_ty {
                    return Err(QueryError::Language(LanguageError::new(
                        "aggregation.parameter-type",
                        "type",
                        n.children[0].range,
                        "invalid aggregation parameter",
                    )));
                }
            }
            value_type = ValueType::Vector;
            overload_id = format!("{}/aggregation/{}", p.id, n.text);
        }
        NodeKind::Binary => {
            let (a, b) = (children[0].value_type, children[1].value_type);
            if a != ValueType::Scalar && a != ValueType::Vector {
                return Err(QueryError::Language(LanguageError::new(
                    "binary.operand-type",
                    "type",
                    n.children[0].range,
                    "binary operands require scalar or instant vector",
                )));
            }
            if b != ValueType::Scalar && b != ValueType::Vector {
                return Err(QueryError::Language(LanguageError::new(
                    "binary.operand-type",
                    "type",
                    n.children[1].range,
                    "binary operands require scalar or instant vector",
                )));
            }
            let is_set = matches!(n.text.as_str(), "and" | "or" | "unless");
            let is_cmp = matches!(n.text.as_str(), "==" | "!=" | ">" | "<" | ">=" | "<=");
            let op_part_range = || {
                let mut r = n.operator_range;
                if r.end_byte > r.start_byte {
                    r.end_byte -= 1;
                    r.end_rune = r.end_rune.saturating_sub(1);
                }
                r
            };
            if matches!(n.text.as_str(), "</" | ">/") && p.id != PROFILE_PROMQL_3_13_5 {
                return Err(QueryError::Language(LanguageError::new(
                    "binary.operator-profile",
                    "type",
                    n.operator_range,
                    "operator is not in the pinned profile",
                )));
            }
            if n.is_bool && !is_cmp {
                return Err(QueryError::Language(LanguageError::new(
                    "binary.bool-modifier",
                    "type",
                    op_part_range(),
                    "bool only applies to comparison",
                )));
            }
            if a == ValueType::Scalar && b == ValueType::Scalar && is_cmp && !n.is_bool {
                return Err(QueryError::Language(LanguageError::new(
                    "binary.scalar-comparison-bool",
                    "type",
                    op_part_range(),
                    "scalar comparison requires bool",
                )));
            }
            if is_set && (a != ValueType::Vector || b != ValueType::Vector) {
                return fail(
                    "binary.operand-type",
                    "set operator requires instant vectors",
                );
            }
            if (n.fill_left.is_some() || n.fill_right.is_some())
                && (a != ValueType::Vector || b != ValueType::Vector || is_set)
            {
                return fail(
                    "binary.fill-operands",
                    "fill requires arithmetic or comparison between instant vectors",
                );
            }
            if let Some(m) = &n.matching {
                if a != ValueType::Vector || b != ValueType::Vector {
                    return fail(
                        "binary.matching-operands",
                        "vector matching requires two instant vectors",
                    );
                }
                if is_set && !m.cardinality.is_empty() {
                    return fail("binary.set-grouping", "set operators reject grouping");
                }
                if m.on {
                    for x in &m.labels {
                        if m.include.contains(x) {
                            return Err(QueryError::Language(LanguageError::new(
                                "binary.matching-label-overlap",
                                "type",
                                op_part_range(),
                                "label appears in matching and grouping",
                            )));
                        }
                    }
                }
            }
            value_type = if a == ValueType::Vector || b == ValueType::Vector {
                ValueType::Vector
            } else {
                ValueType::Scalar
            };
        }
        NodeKind::Invalid => {
            return fail("type.expression-invalid", "invalid expression kind");
        }
    }

    for d in [&n.range_expr, &n.step_expr, &n.offset_expr]
        .into_iter()
        .flatten()
    {
        let dt = check_node(d, p)?;
        if dt.value_type != ValueType::Scalar {
            return fail(
                "duration.argument-type",
                "duration expression requires scalar",
            );
        }
    }
    if (n.fill_left.is_some() || n.fill_right.is_some())
        && (!p.has_feature("promql-binop-fill-modifiers") || p.id != PROFILE_PROMQL_3_13_5)
    {
        return fail(
            "binary.fill-feature-disabled",
            "fill requires enabled feature",
        );
    }
    if !n.extension.is_empty()
        && (!p.has_feature("promql-extended-range-selectors") || p.id != PROFILE_PROMQL_3_13_5)
    {
        return fail(
            "range.extension-feature-disabled",
            "range extension requires enabled feature",
        );
    }
    if (!n.offset.is_empty() || !n.at.is_empty())
        && !matches!(
            n.kind,
            NodeKind::Selector | NodeKind::Range | NodeKind::Subquery
        )
    {
        return fail(
            "time.modifier-target",
            "time modifier requires selector or subquery",
        );
    }

    Ok(TypedExpr {
        node: n.clone(),
        value_type,
        float_bits,
        overload_id,
        profile_id: p.id.clone(),
        profile_identity: p.identity.clone(),
        feature_set_id: p.active_feature_set.id.clone(),
        children,
    })
}

fn function_name_range(n: &Node) -> SourceRange {
    let mut r = n.range;
    r.end_byte = r.end_byte.min(r.start_byte + n.text.len());
    r.end_rune = r.end_rune.min(r.start_rune + n.text.chars().count());
    r
}

pub const DEFAULT_MAX_SAMPLES: i64 = 50_000_000;
pub const DEFAULT_LOOKBACK_NS: i64 = 300_000_000_000;
pub const DEFAULT_SUBQUERY_STEP_NS: i64 = 60_000_000_000;

/// Executable PromQL query plan bound to a resolved profile, evaluation grid, and limits.
#[derive(Clone, Debug)]
pub struct Plan {
    pub expr: TypedExpr,
    pub evaluation: Evaluation,
    pub profile: Profile,
    pub lookback_ns: i64,
    pub subquery_step_ns: i64,
    pub max_samples: i64,
    pub budgeted: bool,
    pub per_step_stats: bool,
}

#[derive(Clone, Debug, Default)]
pub struct QueryOptions {
    pub lookback_ns: i64,
    pub per_step_stats: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StepStatistics {
    pub time_ns: i64,
    pub samples: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueryStatistics {
    pub peak_samples: i64,
    pub per_step: Vec<StepStatistics>,
}

impl Plan {
    pub fn with_options(mut self, opts: QueryOptions) -> Self {
        if opts.lookback_ns > 0 {
            self.lookback_ns = opts.lookback_ns;
        }
        self.per_step_stats = opts.per_step_stats
            && self
                .profile
                .config_bool("engine.enable-per-step-stats", false);
        self
    }
}

pub fn build_plan(
    expr: TypedExpr,
    evaluation: Evaluation,
    profile: &Profile,
) -> Result<Plan, QueryError> {
    validate_promql_profile(profile)?;
    if expr.profile_id != profile.id
        || expr.profile_identity != profile.identity
        || expr.feature_set_id != profile.active_feature_set.id
    {
        return Err(QueryError::language(
            "plan.profile-mismatch",
            "plan",
            SourceRange::default(),
            "typed expression profile does not match execution profile",
        ));
    }
    grid_count(evaluation)?;
    if !evaluation.instant
        && expr.value_type != ValueType::Scalar
        && expr.value_type != ValueType::Vector
    {
        return Err(QueryError::language(
            "evaluation.range-type",
            "type",
            expr.node.range,
            "range evaluation requires scalar or instant vector",
        ));
    }
    let mut lookback_ns = DEFAULT_LOOKBACK_NS;
    let mut subquery_step_ns = DEFAULT_SUBQUERY_STEP_NS;
    if let Some(raw) = profile.configuration.get("lookback_delta_ns") {
        let Some(text) = raw.as_str() else {
            return Err(time_error());
        };
        let n = text.parse::<i64>().map_err(|_| time_error())?;
        if n < 0 {
            return Err(time_error());
        }
        if n != 0 {
            lookback_ns = n;
        }
    }
    if let Some(raw) = profile.configuration.get("default_subquery_step_ns") {
        let Some(text) = raw.as_str() else {
            return Err(time_error());
        };
        let n = text.parse::<i64>().map_err(|_| time_error())?;
        if n <= 0 {
            return Err(time_error());
        }
        subquery_step_ns = n;
    }
    validate_engine_options(&expr.node, profile, evaluation)?;
    let max_samples = profile
        .config_i64("query.max-samples")
        .filter(|&v| v >= 0)
        .unwrap_or(DEFAULT_MAX_SAMPLES);

    Ok(Plan {
        expr,
        evaluation,
        profile: profile.clone(),
        lookback_ns,
        subquery_step_ns,
        max_samples,
        budgeted: true,
        per_step_stats: false,
    })
}

fn validate_engine_options(
    node: &Node,
    profile: &Profile,
    ev: Evaluation,
) -> Result<(), QueryError> {
    let at_enabled = profile.config_bool("engine.enable-at-modifier", true);
    let neg_enabled = profile.config_bool("engine.enable-negative-offset", true);
    if at_enabled && neg_enabled {
        return Ok(());
    }
    let mut failure: Option<QueryError> = None;
    node.walk(&mut |n| {
        if failure.is_some() {
            return false;
        }
        if !at_enabled && !n.at.is_empty() {
            failure = Some(QueryError::language(
                "engine.at-modifier-disabled",
                "plan",
                n.range,
                "@ modifier is disabled",
            ));
            return false;
        }
        if !neg_enabled
            && (n.offset_expr.is_some() || !n.offset.is_empty())
            && let Ok(offset) = duration_ns(n.offset_expr.as_deref(), &n.offset, ev)
            && offset < 0
        {
            failure = Some(QueryError::language(
                "engine.negative-offset-disabled",
                "plan",
                n.range,
                "negative offset is disabled",
            ));
            return false;
        }
        true
    });
    match failure {
        Some(err) => Err(err),
        None => Ok(()),
    }
}
