// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! LogQL 3.5.2 planner and compiled pipeline representation (`D8-2`, `D8-4`, `R00-3`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use sp_goregex::{Edition, ExecuteScope, Limits as RegexLimits, Mode, Regexp};
use sp_gotemplate::{FuncSet, Template, TemplateRuntime};

use crate::logql::ast::{Expr, LineFilter, LogqlType, Matcher, Stage, TypedExpr};
use crate::logql::filters::{IpSet, LinePattern, parse_ip_set, parse_pattern};
use crate::logql::labels::regex_err_to_query;
use crate::logql::typecheck::{check, check_capabilities, default_template_runtime, type_error};
use crate::profile::Profile;
use crate::syntax::QueryError;
use crate::value::Evaluation;

#[derive(Clone)]
pub struct Plan {
    pub expression: TypedExpr,
    pub evaluation: Evaluation,
    pub profile: Profile,
    pub pipeline: Option<PipelinePlan>,
    pub pipelines: Vec<PipelinePlan>,
}

#[derive(Clone)]
pub struct PipelinePlan {
    pub matchers: Vec<Matcher>,
    pub stages: Vec<Stage>,
    pub profile: Profile,
    pub evaluation: Evaluation,
    pub templates: TemplateRuntime,
    pub(crate) regex_scope: Option<Arc<Mutex<ExecuteScope>>>,
    pub(crate) compiled: Vec<CompiledStage>,
    pub(crate) selectors: Vec<CompiledMatcher>,
}

#[derive(Clone)]
pub(crate) struct CompiledMatcher {
    pub matcher: Matcher,
    pub regex: Option<Arc<Regexp>>,
}

#[derive(Clone)]
pub(crate) struct CompiledLine {
    pub filter: LineFilter,
    pub regex: Option<Arc<Regexp>>,
    pub pattern: Option<LinePattern>,
    pub ip: Option<IpSet>,
}

#[derive(Clone)]
pub(crate) struct LabelMatchers {
    pub by_name: HashMap<String, Vec<CompiledMatcher>>,
}

#[derive(Clone)]
pub(crate) struct CompiledStage {
    pub stage: Stage,
    pub lines: Vec<CompiledLine>,
    pub regex: Option<Arc<Regexp>>,
    pub pattern: Option<LinePattern>,
    pub templates: Vec<Option<Template>>,
    pub labels: Option<LabelMatchers>,
}

pub(crate) fn new_regex_scope() -> Result<Arc<Mutex<ExecuteScope>>, QueryError> {
    let scope = ExecuteScope::new(
        Edition::Go124,
        RegexLimits {
            cache_entries: 1024,
            cache_pattern_bytes: 4 << 20,
            program_units: 8 << 20,
            pattern_bytes: 1 << 20,
            input_bytes: 256 << 20,
            work: 1 << 40,
            matches: 1 << 20,
            output_bytes: 256 << 20,
        },
    )
    .map_err(regex_err_to_query)?;
    Ok(Arc::new(Mutex::new(scope)))
}

/// Builds an immutable LogQL execution plan after typechecking and profile capability verification.
pub fn build_plan(
    expr: &TypedExpr,
    evaluation: Evaluation,
    profile: Profile,
) -> Result<Plan, QueryError> {
    let (checked, _) = check(&expr.expr, &profile)?;
    check_capabilities(&expr.expr, &profile)?;
    if expr.value_type != checked.value_type {
        return Err(QueryError::Language(type_error(
            expr.expr.span(),
            "typed expression does not match syntax",
            "type.expression-invalid",
        )));
    }
    let scope = new_regex_scope()?;
    let mut pipelines = Vec::new();
    collect_pipelines(&expr.expr, &profile, &evaluation, &scope, &mut pipelines)?;
    let pipeline = if expr.value_type == LogqlType::Logs && pipelines.len() == 1 {
        Some(pipelines[0].clone())
    } else {
        None
    };
    Ok(Plan {
        expression: checked,
        evaluation,
        profile,
        pipeline,
        pipelines,
    })
}

fn collect_pipelines(
    expr: &Expr,
    profile: &Profile,
    evaluation: &Evaluation,
    scope: &Arc<Mutex<ExecuteScope>>,
    out: &mut Vec<PipelinePlan>,
) -> Result<(), QueryError> {
    match expr {
        Expr::Log(n) => {
            let mut q = PipelinePlan {
                matchers: n.matchers.clone(),
                stages: n.stages.clone(),
                profile: profile.clone(),
                evaluation: *evaluation,
                templates: default_template_runtime(),
                regex_scope: Some(Arc::clone(scope)),
                compiled: Vec::new(),
                selectors: Vec::new(),
            };
            q.compile()?;
            out.push(q);
            Ok(())
        }
        Expr::Range(rg) => {
            collect_pipelines(&Expr::Log(rg.log.clone()), profile, evaluation, scope, out)
        }
        Expr::Unary { expr, .. } => collect_pipelines(expr, profile, evaluation, scope, out),
        Expr::Binary { left, right, .. } => {
            collect_pipelines(left, profile, evaluation, scope, out)?;
            collect_pipelines(right, profile, evaluation, scope, out)
        }
        Expr::Call(c) => {
            for a in &c.args {
                collect_pipelines(a, profile, evaluation, scope, out)?;
            }
            Ok(())
        }
        Expr::Variants(v) => {
            for a in &v.variants {
                collect_pipelines(a, profile, evaluation, scope, out)?;
            }
            collect_pipelines(
                &Expr::Range(Box::new(v.range.clone())),
                profile,
                evaluation,
                scope,
                out,
            )
        }
        Expr::Literal { .. } | Expr::StringLit { .. } => Ok(()),
    }
}

impl PipelinePlan {
    /// Binds an explicit sans-IO template runtime (clock + pinned IANA zone) and recompiles templates.
    pub fn with_template_runtime(
        mut self,
        mut runtime: TemplateRuntime,
    ) -> Result<Self, QueryError> {
        runtime.func_set = FuncSet::Logql352;
        self.templates = runtime;
        self.compile()?;
        Ok(self)
    }

    pub(crate) fn compile(&mut self) -> Result<(), QueryError> {
        if self.regex_scope.is_none() {
            self.regex_scope = Some(new_regex_scope()?);
        }
        let scope_arc = Arc::clone(self.regex_scope.as_ref().unwrap());
        let mut scope = scope_arc
            .lock()
            .map_err(|_| QueryError::Fault(sp_model::Fault::from(sp_model::Cause::Corrupt)))?;
        self.selectors.clear();
        self.compiled.clear();
        for m in &self.matchers {
            let regex = if m.op == "=~" || m.op == "!~" {
                Some(
                    scope
                        .compile(&m.value, Mode::Label, None)
                        .map_err(regex_err_to_query)?,
                )
            } else {
                None
            };
            self.selectors.push(CompiledMatcher {
                matcher: m.clone(),
                regex,
            });
        }
        self.stages = hoist_line_filters(&self.stages);
        for s in &self.stages {
            let mut c = CompiledStage {
                stage: s.clone(),
                lines: Vec::new(),
                regex: None,
                pattern: None,
                templates: Vec::new(),
                labels: None,
            };
            match s.kind.as_str() {
                "line_filter" => {
                    for f in &s.lines {
                        let mut cl = CompiledLine {
                            filter: f.clone(),
                            regex: None,
                            pattern: None,
                            ip: None,
                        };
                        if f.ip {
                            cl.ip = Some(parse_ip_set(&f.value).map_err(|_| {
                                QueryError::Fault(sp_model::Fault::from(sp_model::Cause::Invalid(
                                    sp_model::InvalidReason::Batch,
                                )))
                            })?);
                        } else if f.op == "|~" || f.op == "!~" {
                            cl.regex = Some(
                                scope
                                    .compile(&f.value, Mode::Search, None)
                                    .map_err(regex_err_to_query)?,
                            );
                        } else if f.op == "|>" || f.op == "!>" {
                            cl.pattern = Some(parse_pattern(&f.value, false).map_err(|_| {
                                QueryError::Fault(sp_model::Fault::from(sp_model::Cause::Invalid(
                                    sp_model::InvalidReason::Batch,
                                )))
                            })?);
                        }
                        c.lines.push(cl);
                    }
                }
                "keep" | "drop" => {
                    let mut by_name: HashMap<String, Vec<CompiledMatcher>> =
                        HashMap::with_capacity(s.labels.len());
                    for m in &s.labels {
                        let regex = if m.op == "=~" || m.op == "!~" {
                            Some(
                                scope
                                    .compile(&m.value, Mode::Label, None)
                                    .map_err(regex_err_to_query)?,
                            )
                        } else {
                            None
                        };
                        by_name
                            .entry(m.name.clone())
                            .or_default()
                            .push(CompiledMatcher {
                                matcher: m.clone(),
                                regex,
                            });
                    }
                    c.labels = Some(LabelMatchers { by_name });
                }
                "regexp" => {
                    c.regex = Some(
                        scope
                            .compile(&s.pattern, Mode::Search, None)
                            .map_err(regex_err_to_query)?,
                    );
                }
                "pattern" => {
                    c.pattern = Some(parse_pattern(&s.pattern, true).map_err(|_| {
                        QueryError::Fault(sp_model::Fault::from(sp_model::Cause::Invalid(
                            sp_model::InvalidReason::Batch,
                        )))
                    })?);
                }
                "line_format" => {
                    let mut rt = self.templates.clone();
                    rt.func_set = FuncSet::Logql352;
                    let t = Template::compile_named("line", &s.pattern, rt).map_err(|_| {
                        QueryError::Fault(sp_model::Fault::from(sp_model::Cause::Invalid(
                            sp_model::InvalidReason::Batch,
                        )))
                    })?;
                    c.templates.push(Some(t));
                }
                "label_format" => {
                    let mut rt = self.templates.clone();
                    rt.func_set = FuncSet::Logql352;
                    for a in &s.assignments {
                        if a.rename {
                            c.templates.push(None);
                        } else {
                            let t = Template::compile_named("label", &a.value, rt.clone())
                                .map_err(|_| {
                                    QueryError::Fault(sp_model::Fault::from(
                                        sp_model::Cause::Invalid(sp_model::InvalidReason::Batch),
                                    ))
                                })?;
                            c.templates.push(Some(t));
                        }
                    }
                }
                _ => {}
            }
            self.compiled.push(c);
        }
        Ok(())
    }
}

/// Moves line filters to the head of each segment delimited by `line_format` or `unpack`.
/// `decolorize` does not terminate a segment.
pub(crate) fn hoist_line_filters(stages: &[Stage]) -> Vec<Stage> {
    let mut out = Vec::with_capacity(stages.len());
    let mut filters = Vec::new();
    let mut rest = Vec::new();
    for s in stages {
        match s.kind.as_str() {
            "line_filter" => filters.push(s.clone()),
            "line_format" | "unpack" => {
                out.append(&mut filters);
                out.append(&mut rest);
                out.push(s.clone());
            }
            _ => rest.push(s.clone()),
        }
    }
    out.append(&mut filters);
    out.append(&mut rest);
    out
}
