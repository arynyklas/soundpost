// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Bounded sans-IO Go `text/template` evaluator.
//!
//! Enforces strict step, recursion-depth, output-byte, and cooperative cancellation
//! bounds, failing closed without ever fabricating partial output (`D8-2`).

use std::collections::BTreeMap;

use sp_goregex::{Edition, ExecuteScope, Limits as RegexLimits};
use sp_model::timezone::Zone;

use crate::error::TemplateError;
use crate::funcs::{CallEnv, CallFail, FuncSet, invoke_function, invoke_method};
use crate::parser::{Arg, Command, Node, NumberLit, ParsedTemplate, Pipe, Span, parse};
use crate::value::Value;

/// Operational limits for template compilation and execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TemplateLimits {
    pub max_source_bytes: usize,
    pub max_steps: u64,
    pub max_depth: usize,
    pub max_output_bytes: usize,
}

impl Default for TemplateLimits {
    fn default() -> Self {
        Self {
            max_source_bytes: 256 * 1024,
            max_steps: 1_000_000,
            max_depth: 128,
            max_output_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Sans-IO runtime configuration (explicit clock timestamp and pinned IANA zone, never host clock/tz).
#[derive(Clone, Debug)]
pub struct TemplateRuntime {
    /// Explicit "now" timestamp in Unix nanoseconds for `now` / `date` fallback.
    pub now_nanos: i64,
    /// Pinned IANA timezone name (validated against `sp-model::timezone::Zone`).
    pub location: String,
    /// Active function whitelist.
    pub func_set: FuncSet,
    /// Operational bounds.
    pub limits: TemplateLimits,
}

impl Default for TemplateRuntime {
    fn default() -> Self {
        Self {
            now_nanos: 0,
            location: "UTC".to_string(),
            func_set: FuncSet::Full,
            limits: TemplateLimits::default(),
        }
    }
}

/// Input passed to a single template execution.
#[derive(Clone, Debug, Default)]
pub struct TemplateInput {
    pub line: String,
    pub timestamp_nanos: i64,
    pub labels: BTreeMap<String, String>,
    pub fields: BTreeMap<String, Value>,
}

/// Compiled immutable Go `text/template`.
#[derive(Clone, Debug)]
pub struct Template {
    parsed: ParsedTemplate,
    runtime: TemplateRuntime,
}

impl Template {
    /// Compiles a template named `"line"` using `runtime`.
    pub fn compile(source: &str, runtime: TemplateRuntime) -> Result<Self, TemplateError> {
        Self::compile_named("line", source, runtime)
    }

    /// Compiles a template with an explicit `root_name` (e.g. `"line"` or `"label"`).
    pub fn compile_named(
        root_name: &str,
        source: &str,
        runtime: TemplateRuntime,
    ) -> Result<Self, TemplateError> {
        if runtime.location.is_empty() {
            return Err(TemplateError::configuration("missing timezone location"));
        }
        if runtime.location != "UTC" && Zone::load(&runtime.location).is_err() {
            return Err(TemplateError::configuration(format!(
                "unknown pinned timezone: {}",
                runtime.location
            )));
        }
        if source.len() > runtime.limits.max_source_bytes {
            return Err(TemplateError::limit("source"));
        }
        let func_set = runtime.func_set;
        let parsed = parse(root_name, source, |name| func_set.contains(name))?;
        Ok(Self { parsed, runtime })
    }

    /// Executes the template against `input` with optional cooperative cancellation callback.
    ///
    /// Fails closed on any execution error, limit exceeded, or cancellation: never returns
    /// partial output (`D8-2`).
    pub fn execute(
        &self,
        input: &TemplateInput,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<String, TemplateError> {
        let root_data = build_root_data(input);
        self.execute_value(&root_data, &input.line, input.timestamp_nanos, cancel)
    }

    /// Executes the template directly against an arbitrary [`Value`] as root `.` / `$`.
    pub fn execute_value(
        &self,
        root_data: &Value,
        line: &str,
        timestamp_nanos: i64,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<String, TemplateError> {
        let regex_scope = ExecuteScope::new(
            Edition::Go124,
            RegexLimits {
                output_bytes: self.runtime.limits.max_output_bytes.max(1) as u64,
                input_bytes: self.runtime.limits.max_output_bytes.max(1) as u64,
                ..RegexLimits::default()
            },
        )
        .map_err(|_| TemplateError::configuration("invalid template regex scope"))?;

        let mut state = State {
            tmpl: self,
            cur_template: self.parsed.root_name.clone(),
            line,
            timestamp_nanos,
            steps: 0,
            depth: 0,
            vars: vec![("$".to_string(), root_data.clone())],
            output: String::new(),
            regex_scope,
            cancel,
        };

        state.charge(1)?;
        match state.walk(self.parsed.root_nodes(), root_data)? {
            Flow::Normal => Ok(state.output),
            Flow::Break | Flow::Continue => Err(TemplateError::execution(
                &state.cur_template,
                1,
                1,
                "",
                "unexpected break/continue",
            )),
        }
    }
}

fn build_root_data(input: &TemplateInput) -> Value {
    if input.fields.is_empty() {
        return Value::StringMap(input.labels.clone());
    }
    let mut root = input.fields.clone();
    for (k, v) in &input.labels {
        root.insert(k.clone(), Value::String(v.clone()));
    }
    Value::RootMap(root)
}

enum Flow {
    Normal,
    Break,
    Continue,
}

struct State<'a> {
    tmpl: &'a Template,
    cur_template: String,
    line: &'a str,
    timestamp_nanos: i64,
    steps: u64,
    depth: usize,
    vars: Vec<(String, Value)>,
    output: String,
    regex_scope: ExecuteScope,
    cancel: Option<&'a dyn Fn() -> bool>,
}

impl<'a> State<'a> {
    fn charge(&mut self, n: u64) -> Result<(), TemplateError> {
        if self.cancel.is_some_and(|f| f()) {
            return Err(TemplateError::cancelled());
        }
        self.steps = self.steps.saturating_add(n);
        if self.steps > self.tmpl.runtime.limits.max_steps {
            return Err(TemplateError::limit("work"));
        }
        Ok(())
    }

    fn write_out(&mut self, s: &str) -> Result<(), TemplateError> {
        let new_len = self.output.len().saturating_add(s.len());
        if new_len > self.tmpl.runtime.limits.max_output_bytes {
            return Err(TemplateError::limit("output"));
        }
        self.output.push_str(s);
        Ok(())
    }

    fn fail(&self, span: &Span, expr: &str, reason: impl Into<String>) -> TemplateError {
        TemplateError::execution(&self.cur_template, span.line, span.col, expr, reason)
    }

    fn get_var(&self, name: &str, span: &Span, expr: &str) -> Result<Value, TemplateError> {
        for (k, v) in self.vars.iter().rev() {
            if k == name {
                return Ok(v.clone());
            }
        }
        Err(self.fail(span, expr, format!("undefined variable: {name}")))
    }

    fn set_var(
        &mut self,
        name: &str,
        val: Value,
        span: &Span,
        expr: &str,
    ) -> Result<(), TemplateError> {
        for (k, v) in self.vars.iter_mut().rev() {
            if k == name {
                *v = val;
                return Ok(());
            }
        }
        Err(self.fail(span, expr, format!("undefined variable: {name}")))
    }

    fn walk(&mut self, nodes: &[Node], dot: &Value) -> Result<Flow, TemplateError> {
        self.depth += 1;
        if self.depth > self.tmpl.runtime.limits.max_depth {
            self.depth -= 1;
            return Err(TemplateError::limit("depth"));
        }
        let res = self.walk_inner(nodes, dot);
        self.depth -= 1;
        res
    }

    fn walk_inner(&mut self, nodes: &[Node], dot: &Value) -> Result<Flow, TemplateError> {
        let vars_mark = self.vars.len();
        for node in nodes {
            self.charge(1)?;
            match node {
                Node::Text(s) => self.write_out(s)?,
                Node::Break(_) => {
                    self.vars.truncate(vars_mark);
                    return Ok(Flow::Break);
                }
                Node::Continue(_) => {
                    self.vars.truncate(vars_mark);
                    return Ok(Flow::Continue);
                }
                Node::Action(pipe) => {
                    let val = self.eval_pipeline(pipe, dot)?;
                    if pipe.decls.is_empty() {
                        let rendered = val.render_action();
                        self.write_out(&rendered)?;
                    }
                }
                Node::If {
                    pipe,
                    list,
                    else_list,
                    ..
                } => {
                    let mark = self.vars.len();
                    let val = self.eval_pipeline(pipe, dot)?;
                    let flow = if val.is_truthy() {
                        self.walk(list, dot)?
                    } else {
                        self.walk(else_list, dot)?
                    };
                    self.vars.truncate(mark);
                    if !matches!(flow, Flow::Normal) {
                        self.vars.truncate(vars_mark);
                        return Ok(flow);
                    }
                }
                Node::With {
                    pipe,
                    list,
                    else_list,
                    ..
                } => {
                    let mark = self.vars.len();
                    let val = self.eval_pipeline(pipe, dot)?;
                    let flow = if val.is_truthy() {
                        self.walk(list, &val)?
                    } else {
                        self.walk(else_list, dot)?
                    };
                    self.vars.truncate(mark);
                    if !matches!(flow, Flow::Normal) {
                        self.vars.truncate(vars_mark);
                        return Ok(flow);
                    }
                }
                Node::Range {
                    pipe,
                    list,
                    else_list,
                    span,
                } => {
                    let mark = self.vars.len();
                    let val = self.eval_pipeline_no_decl(pipe, dot)?;
                    // Bind range declaration variables to `val` before iteration so `else`
                    // sees them initialized to `val` (matching Go text/template walkRange).
                    self.init_range_vars(pipe, &val)?;
                    let mut iterated = false;

                    match val {
                        Value::Nil => {}
                        Value::Slice(items) => {
                            for (idx, elem) in items.into_iter().enumerate() {
                                self.charge(1)?;
                                iterated = true;
                                self.update_range_vars(pipe, Value::Int(idx as i64), elem.clone())?;
                                let flow = self.walk(list, &elem)?;
                                match flow {
                                    Flow::Normal | Flow::Continue => {}
                                    Flow::Break => break,
                                }
                            }
                        }
                        Value::Bytes(bytes) => {
                            for (idx, b) in bytes.into_iter().enumerate() {
                                self.charge(1)?;
                                iterated = true;
                                let elem = Value::Uint8(b);
                                self.update_range_vars(pipe, Value::Int(idx as i64), elem.clone())?;
                                let flow = self.walk(list, &elem)?;
                                match flow {
                                    Flow::Normal | Flow::Continue => {}
                                    Flow::Break => break,
                                }
                            }
                        }
                        Value::Map(m) | Value::RootMap(m) => {
                            for (k, v) in m {
                                self.charge(1)?;
                                iterated = true;
                                self.update_range_vars(pipe, Value::String(k), v.clone())?;
                                let flow = self.walk(list, &v)?;
                                match flow {
                                    Flow::Normal | Flow::Continue => {}
                                    Flow::Break => break,
                                }
                            }
                        }
                        Value::StringMap(m) => {
                            for (k, v) in m {
                                self.charge(1)?;
                                iterated = true;
                                let elem = Value::String(v);
                                self.update_range_vars(pipe, Value::String(k), elem.clone())?;
                                let flow = self.walk(list, &elem)?;
                                match flow {
                                    Flow::Normal | Flow::Continue => {}
                                    Flow::Break => break,
                                }
                            }
                        }
                        Value::Int(n) => {
                            // Go 1.22+ range over integer: rejects more than one iteration variable
                            if pipe.decls.len() > 1 {
                                self.vars.truncate(mark);
                                return Err(self.fail(
                                    span,
                                    &pipe.display_expr(),
                                    format!("can't use {n} to iterate over more than one variable"),
                                ));
                            }
                            for idx in 0..n.max(0) {
                                self.charge(1)?;
                                iterated = true;
                                let elem = Value::Int(idx);
                                self.update_range_vars(pipe, elem.clone(), elem.clone())?;
                                let flow = self.walk(list, &elem)?;
                                match flow {
                                    Flow::Normal | Flow::Continue => {}
                                    Flow::Break => break,
                                }
                            }
                        }
                        other => {
                            self.vars.truncate(mark);
                            return Err(self.fail(
                                span,
                                &pipe.display_expr(),
                                format!("range can't iterate over {}", other.type_name()),
                            ));
                        }
                    }

                    let mut else_flow = Flow::Normal;
                    if !iterated && !else_list.is_empty() {
                        else_flow = self.walk(else_list, dot)?;
                    }
                    self.vars.truncate(mark);
                    // In Go text/template walkRange, `break` in an inner range's `else` is caught
                    // by the inner walkRange's defer (returning normally), whereas `continue`
                    // escapes to the enclosing range iteration.
                    if matches!(else_flow, Flow::Continue) {
                        self.vars.truncate(vars_mark);
                        return Ok(Flow::Continue);
                    }
                }
                Node::Template { name, pipe, span } => {
                    let Some(target_nodes) = self.tmpl.parsed.trees.get(name) else {
                        let expr = format!("{{{{template {name:?}}}}}");
                        return Err(self.fail(span, &expr, format!("no such template {name:?}")));
                    };
                    let sub_dot = match pipe {
                        Some(p) => self.eval_pipeline(p, dot)?,
                        None => Value::Nil,
                    };
                    let saved_name = std::mem::replace(&mut self.cur_template, name.clone());
                    let saved_vars =
                        std::mem::replace(&mut self.vars, vec![("$".to_string(), sub_dot.clone())]);
                    let res = self.walk(target_nodes, &sub_dot);
                    self.vars = saved_vars;
                    self.cur_template = saved_name;
                    res?;
                }
            }
        }
        self.vars.truncate(vars_mark);
        Ok(Flow::Normal)
    }

    fn init_range_vars(&mut self, pipe: &Pipe, val: &Value) -> Result<(), TemplateError> {
        for decl in &pipe.decls {
            if pipe.is_assign {
                self.set_var(decl, val.clone(), &pipe.span, &pipe.display_expr())?;
            } else {
                self.vars.push((decl.clone(), val.clone()));
            }
        }
        Ok(())
    }

    fn update_range_vars(
        &mut self,
        pipe: &Pipe,
        key: Value,
        elem: Value,
    ) -> Result<(), TemplateError> {
        match pipe.decls.len() {
            0 => Ok(()),
            1 => self.set_var(&pipe.decls[0], elem, &pipe.span, &pipe.display_expr()),
            2 => {
                self.set_var(&pipe.decls[0], key, &pipe.span, &pipe.display_expr())?;
                self.set_var(&pipe.decls[1], elem, &pipe.span, &pipe.display_expr())
            }
            _ => Ok(()),
        }
    }

    fn eval_pipeline(&mut self, pipe: &Pipe, dot: &Value) -> Result<Value, TemplateError> {
        let val = self.eval_pipeline_no_decl(pipe, dot)?;
        if pipe.decls.len() == 1 {
            if pipe.is_assign {
                self.set_var(
                    &pipe.decls[0],
                    val.clone(),
                    &pipe.span,
                    &pipe.display_expr(),
                )?;
            } else {
                self.vars.push((pipe.decls[0].clone(), val.clone()));
            }
        }
        Ok(val)
    }

    fn eval_pipeline_no_decl(&mut self, pipe: &Pipe, dot: &Value) -> Result<Value, TemplateError> {
        let mut prior: Option<Value> = None;
        for cmd in &pipe.cmds {
            self.charge(1)?;
            let v = self.eval_command(cmd, dot, prior)?;
            prior = Some(v);
        }
        Ok(prior.unwrap_or(Value::Nil))
    }

    fn eval_command(
        &mut self,
        cmd: &Command,
        dot: &Value,
        prior: Option<Value>,
    ) -> Result<Value, TemplateError> {
        let first = &cmd.args[0];
        let rest = &cmd.args[1..];

        // Short-circuiting `and` / `or` matching Go 1.18+ text/template semantics.
        if let Arg::Identifier { name, span } = first
            && (name == "and" || name == "or")
        {
            if rest.is_empty() && prior.is_none() {
                return Err(self.fail(
                    span,
                    &cmd.display_expr(),
                    format!("wrong number of args for {name}: want at least 1 got 0"),
                ));
            }
            let mut last = Value::Nil;
            for arg in rest {
                last = self.eval_arg(arg, dot)?;
                if (name == "and" && !last.is_truthy()) || (name == "or" && last.is_truthy()) {
                    return Ok(last);
                }
            }
            if let Some(p) = prior {
                last = p;
            }
            return Ok(last);
        }

        match first {
            Arg::Identifier { name, span } => {
                let mut eval_args = Vec::with_capacity(rest.len() + usize::from(prior.is_some()));
                for a in rest {
                    eval_args.push(self.eval_arg(a, dot)?);
                }
                if let Some(p) = prior {
                    eval_args.push(p);
                }
                let mut env = CallEnv {
                    func_set: self.tmpl.runtime.func_set,
                    line: self.line,
                    timestamp_nanos: self.timestamp_nanos,
                    now_nanos: self.tmpl.runtime.now_nanos,
                    location: &self.tmpl.runtime.location,
                    max_output_bytes: self.tmpl.runtime.limits.max_output_bytes,
                    regex_scope: &mut self.regex_scope,
                    cancel: self.cancel,
                };
                match invoke_function(name, eval_args, &mut env) {
                    Ok(v) => Ok(v),
                    Err(CallFail::Reason(r)) => Err(self.fail(span, &cmd.display_expr(), r)),
                    Err(CallFail::Limit(res)) => Err(TemplateError::limit(res)),
                    Err(CallFail::Cancelled) => Err(TemplateError::cancelled()),
                }
            }
            Arg::Field { idents, span } => {
                self.eval_field_or_method(dot, dot, idents, rest, prior, span, &cmd.display_expr())
            }
            Arg::Variable { idents, span } => {
                let base = self.get_var(&idents[0], span, &cmd.display_expr())?;
                if idents.len() == 1 {
                    if !rest.is_empty() || prior.is_some() {
                        return Err(self.fail(
                            span,
                            &cmd.display_expr(),
                            format!(
                                "can't give argument to non-function {}",
                                first.display_expr()
                            ),
                        ));
                    }
                    Ok(base)
                } else {
                    self.eval_field_or_method(
                        dot,
                        &base,
                        &idents[1..],
                        rest,
                        prior,
                        span,
                        &cmd.display_expr(),
                    )
                }
            }
            Arg::Chain { node, fields, span } => {
                let base = self.eval_arg(node, dot)?;
                self.eval_field_or_method(
                    dot,
                    &base,
                    fields,
                    rest,
                    prior,
                    span,
                    &cmd.display_expr(),
                )
            }
            Arg::Nil { span } => Err(self.fail(span, &cmd.display_expr(), "nil is not a command")),
            _ => {
                if !rest.is_empty() || prior.is_some() {
                    return Err(self.fail(
                        first.span(),
                        &cmd.display_expr(),
                        format!(
                            "can't give argument to non-function {}",
                            first.display_expr()
                        ),
                    ));
                }
                self.eval_arg(first, dot)
            }
        }
    }

    fn eval_arg(&mut self, arg: &Arg, dot: &Value) -> Result<Value, TemplateError> {
        self.charge(1)?;
        match arg {
            Arg::Dot { .. } => Ok(dot.clone()),
            Arg::Bool { val, .. } => Ok(Value::Bool(*val)),
            Arg::Nil { .. } => Ok(Value::Nil),
            Arg::String { val, .. } => Ok(Value::String(val.clone())),
            Arg::Number { lit, span } => eval_number_lit(lit)
                .ok_or_else(|| self.fail(span, &lit.raw, format!("{} overflows int", lit.raw))),
            Arg::Pipe { pipe, .. } => self.eval_pipeline(pipe, dot),
            Arg::Identifier { name, span } => {
                let mut env = CallEnv {
                    func_set: self.tmpl.runtime.func_set,
                    line: self.line,
                    timestamp_nanos: self.timestamp_nanos,
                    now_nanos: self.tmpl.runtime.now_nanos,
                    location: &self.tmpl.runtime.location,
                    max_output_bytes: self.tmpl.runtime.limits.max_output_bytes,
                    regex_scope: &mut self.regex_scope,
                    cancel: self.cancel,
                };
                match invoke_function(name, Vec::new(), &mut env) {
                    Ok(v) => Ok(v),
                    Err(CallFail::Reason(r)) => Err(self.fail(span, name, r)),
                    Err(CallFail::Limit(res)) => Err(TemplateError::limit(res)),
                    Err(CallFail::Cancelled) => Err(TemplateError::cancelled()),
                }
            }
            Arg::Field { idents, span } => {
                self.eval_field_or_method(dot, dot, idents, &[], None, span, &arg.display_expr())
            }
            Arg::Variable { idents, span } => {
                let base = self.get_var(&idents[0], span, &arg.display_expr())?;
                if idents.len() == 1 {
                    Ok(base)
                } else {
                    self.eval_field_or_method(
                        dot,
                        &base,
                        &idents[1..],
                        &[],
                        None,
                        span,
                        &arg.display_expr(),
                    )
                }
            }
            Arg::Chain { node, fields, span } => {
                let base = self.eval_arg(node, dot)?;
                self.eval_field_or_method(dot, &base, fields, &[], None, span, &arg.display_expr())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_field_or_method(
        &mut self,
        dot: &Value,
        receiver: &Value,
        idents: &[String],
        rest: &[Arg],
        prior: Option<Value>,
        span: &Span,
        expr: &str,
    ) -> Result<Value, TemplateError> {
        let mut cur = receiver.clone();
        let last_idx = idents.len() - 1;
        let has_args = !rest.is_empty() || prior.is_some();

        for (i, field) in idents.iter().enumerate() {
            self.charge(1)?;
            let is_last = i == last_idx;
            match cur {
                Value::Nil => {
                    return Err(self.fail(
                        span,
                        expr,
                        format!("nil pointer evaluating interface {{}}.{field}"),
                    ));
                }
                Value::RootMap(m) => {
                    if is_last && has_args {
                        return Err(self.fail(
                            span,
                            expr,
                            format!("{field} is not a method but has arguments"),
                        ));
                    }
                    cur = m
                        .get(field)
                        .cloned()
                        .unwrap_or_else(|| Value::String(String::new()));
                }
                Value::StringMap(m) => {
                    if is_last && has_args {
                        return Err(self.fail(
                            span,
                            expr,
                            format!("{field} is not a method but has arguments"),
                        ));
                    }
                    cur = Value::String(m.get(field).cloned().unwrap_or_default());
                }
                Value::Map(m) => {
                    if is_last && has_args {
                        return Err(self.fail(
                            span,
                            expr,
                            format!("{field} is not a method but has arguments"),
                        ));
                    }
                    cur = m.get(field).cloned().unwrap_or(Value::Nil);
                }
                Value::Time(_)
                | Value::Duration(_)
                | Value::Month(_)
                | Value::Weekday(_)
                | Value::Location(_) => {
                    let mut margs = Vec::new();
                    if is_last {
                        for a in rest {
                            margs.push(self.eval_arg(a, dot)?);
                        }
                        if let Some(p) = prior.clone() {
                            margs.push(p);
                        }
                    }
                    cur = match invoke_method(&cur, field, margs) {
                        Ok(v) => v,
                        Err(CallFail::Reason(r)) => return Err(self.fail(span, expr, r)),
                        Err(CallFail::Limit(res)) => return Err(TemplateError::limit(res)),
                        Err(CallFail::Cancelled) => return Err(TemplateError::cancelled()),
                    };
                }
                other => {
                    return Err(self.fail(
                        span,
                        expr,
                        format!("can't evaluate field {field} in type {}", other.type_name()),
                    ));
                }
            }
        }
        Ok(cur)
    }
}

fn eval_number_lit(lit: &NumberLit) -> Option<Value> {
    if let Some((re, im)) = lit.imag_val {
        return Some(Value::Complex(re, im));
    }
    if lit.is_float_syntax()
        && let Some(f) = lit.float_val
    {
        return Some(Value::Float(f));
    }
    if let Some(i) = lit.int_val {
        return Some(Value::Int(i));
    }
    if let Some(f) = lit.float_val
        && lit.uint_val.is_none()
    {
        return Some(Value::Float(f));
    }
    None
}
