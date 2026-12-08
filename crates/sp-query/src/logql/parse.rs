// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Recursive-descent LogQL 3.5.2 parser over a demand-driven lexer (`D8-2`, `D8-4`, `R00-3`).

use sp_gofmt::parse_duration;

use crate::logql::ast::{
    Assignment, CallExpr, Expr, Extraction, LabelPredicate, LineFilter, LogExpr, Matcher,
    RangeExpr, Stage, VariantsExpr, VectorMatching, language_error, language_error_code,
};
use crate::logql::filters::parse_byte_quantity;
use crate::logql::lex::{Lexer, Token};
use crate::logql::typecheck::{is_aggregate_name, is_range_name};
use crate::profile::Profile;
use crate::syntax::{LanguageError, SourceRange};

struct Parser<'a> {
    l: Lexer<'a>,
    cur: Token,
    last: Token,
    have: bool,
    consumed: bool,
    lex_err: Option<LanguageError>,
    num_err: Option<LanguageError>,
    ranked_err: Option<SourceRange>,
    depth: usize,
}

/// Parses a LogQL 3.5.2 expression against a pinned profile.
pub fn parse(source: &str, p: &Profile) -> Result<Expr, LanguageError> {
    if p.id != "logql-loki-3.5.2" || p.commit != "257d2f62bf8a81b44dea6fe88968d1d28c8e01e7" {
        return Err(language_error(
            "profile",
            "unsupported LogQL profile",
            SourceRange::default(),
        ));
    }
    if source.len() >= 131_072 {
        return Err(language_error_code(
            "syntax.input-limit",
            "syntax",
            "query input exceeds profile limit",
            SourceRange::default(),
        ));
    }
    let mut r = Parser {
        l: Lexer::new(source),
        cur: Token::default(),
        last: Token::default(),
        have: false,
        consumed: false,
        lex_err: None,
        num_err: None,
        ranked_err: None,
        depth: 0,
    };
    let mut res = r.expression(0);
    if res.is_ok() && r.peek().kind != "eof" {
        res = Err(r.fail("unexpected trailing input"));
    }
    if let Some(lex_err) = r.lex_err {
        return Err(lex_err);
    }
    let expr = res?;
    if let Some(num_err) = r.num_err {
        return Err(num_err);
    }
    Ok(expr)
}

impl<'a> Parser<'a> {
    fn peek(&mut self) -> Token {
        if !self.have {
            let t = match self.l.next() {
                Ok(tok) => tok,
                Err(err) => {
                    let span = err.range;
                    self.lex_err = Some(err);
                    Token {
                        kind: "error".to_string(),
                        span,
                        ..Token::default()
                    }
                }
            };
            self.cur = t;
            self.have = true;
        }
        self.cur.clone()
    }

    fn take(&mut self) -> Token {
        let t = self.peek();
        if t.kind != "eof" && t.kind != "error" {
            self.have = false;
            self.last = t.clone();
            self.consumed = true;
        }
        t
    }

    fn is(&mut self, s: &str) -> bool {
        let t = self.peek();
        t.kind == s || (t.kind == "kw" && t.text == s)
    }

    fn accept(&mut self, s: &str) -> bool {
        if self.is(s) {
            self.take();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, s: &str) -> Result<(), LanguageError> {
        if !self.accept(s) {
            return Err(self.fail(&format!("expected {s}")));
        }
        Ok(())
    }

    fn fail(&mut self, s: &str) -> LanguageError {
        let span = self.peek().span;
        language_error("parse", s, span)
    }

    fn name(&mut self) -> Result<String, LanguageError> {
        if self.peek().kind != "ident" {
            return Err(self.fail("expected identifier"));
        }
        Ok(self.take().value)
    }

    fn str_lit(&mut self) -> Result<String, LanguageError> {
        if self.peek().kind != "string" {
            return Err(self.fail("expected string"));
        }
        Ok(self.take().value)
    }

    fn span_from(&self, start: SourceRange) -> SourceRange {
        let end = if self.consumed { self.last.span } else { start };
        SourceRange {
            start_byte: start.start_byte,
            end_byte: end.end_byte,
            start_rune: start.start_rune,
            end_rune: end.end_rune,
        }
    }

    fn float_of(&mut self, t: &Token) -> f64 {
        match sp_gofmt::parse_float(&t.value) {
            Ok(v) => v,
            Err(_) => {
                if self.num_err.is_none() {
                    self.num_err = Some(language_error_code(
                        "syntax.number",
                        "syntax",
                        "invalid number",
                        t.span,
                    ));
                }
                0.0
            }
        }
    }

    fn number_expr(&mut self, t: Token) -> Expr {
        let v = self.float_of(&t);
        Expr::Literal {
            span: self.span_from(t.span),
            value: v,
        }
    }

    fn expression(&mut self, min_prec: i32) -> Result<Expr, LanguageError> {
        self.depth += 1;
        if self.depth > 512 {
            self.depth -= 1;
            let span = self.peek().span;
            return Err(language_error_code(
                "syntax.nesting-limit",
                "syntax",
                "expression nesting limit",
                span,
            ));
        }
        let res = (|| {
            let left = self.primary()?;
            self.binary(left, min_prec)
        })();
        self.depth -= 1;
        res
    }

    fn binary(&mut self, mut left: Expr, min_prec: i32) -> Result<Expr, LanguageError> {
        loop {
            let peek = self.peek();
            let op = binary_op(&peek);
            let prec = precedence(op);
            if prec < min_prec {
                break;
            }
            let op_str = op.to_string();
            let start = left.span();
            self.take();
            let return_bool = self.accept("bool");
            let mut matching = VectorMatching::default();
            if self.is("on") || self.is("ignoring") {
                matching.on = self.take().text == "on";
                matching.labels = Some(self.names()?);
                if self.is("group_left") || self.is("group_right") {
                    matching.cardinality = self.take().text;
                    if self.is("(") {
                        matching.include = self.names()?;
                    }
                }
            }
            let next_prec = if op_str == "^" { prec } else { prec + 1 };
            let right = self.expression(next_prec)?;
            let span = self.span_from(start);
            left = Expr::Binary {
                span,
                op: op_str,
                left: Box::new(left),
                right: Box::new(right),
                matching,
                return_bool,
            };
        }
        Ok(left)
    }

    fn metric_expr(&mut self) -> Result<Expr, LanguageError> {
        let e = self.expression(0)?;
        if matches!(e, Expr::Log(_)) {
            return Err(self.fail("a log expression is not a metric expression"));
        }
        Ok(e)
    }

    fn primary(&mut self) -> Result<Expr, LanguageError> {
        let t = self.peek();
        let start = t.span;
        if t.kind == "+" || t.kind == "-" {
            let op = self.take().text;
            if self.peek().kind != "number" {
                return Err(self.fail("expected number after sign"));
            }
            let num_tok = self.take();
            let lit = self.number_expr(num_tok);
            return Ok(Expr::Unary {
                span: self.span_from(start),
                op,
                expr: Box::new(lit),
            });
        }
        if t.kind == "(" {
            self.take();
            let inner = self.expression(0)?;
            self.expect(")")?;
            return Ok(inner);
        }
        if t.kind == "{" {
            return Ok(Expr::Log(self.log_expr()?));
        }
        if t.kind == "number" {
            let tok = self.take();
            return Ok(self.number_expr(tok));
        }
        if t.kind == "kw" {
            let name = t.text.as_str();
            if name == "variants" {
                return self.variants(start);
            }
            if name == "vector" {
                return self.vector(start);
            }
            if name == "label_replace" {
                return self.label_replace(start);
            }
            if is_aggregate_name(name) {
                return self.vector_call(start);
            }
            if is_range_name(name) {
                return self.range_call(start);
            }
        }
        Err(self.fail("expected expression"))
    }

    fn log_expr(&mut self) -> Result<LogExpr, LanguageError> {
        let start = self.peek().span;
        let mut log = self.selector()?;
        self.stages(&mut log, false)?;
        log.span = self.span_from(start);
        Ok(log)
    }

    fn vector(&mut self, start: SourceRange) -> Result<Expr, LanguageError> {
        let name = self.take().text;
        self.expect("(")?;
        let arg = self.peek();
        if arg.kind != "number" {
            return Err(self.fail("vector requires a numeric token"));
        }
        let value = self.float_of(&arg);
        self.take();
        self.expect(")")?;
        Ok(Expr::Call(CallExpr {
            span: self.span_from(start),
            name,
            args: vec![Expr::Literal {
                span: arg.span,
                value,
            }],
            grouping: None,
            without: false,
        }))
    }

    fn label_replace(&mut self, start: SourceRange) -> Result<Expr, LanguageError> {
        let name = self.take().text;
        self.expect("(")?;
        let first = self.metric_expr()?;
        let mut args = vec![first];
        for _ in 0..4 {
            self.expect(",")?;
            let t = self.peek();
            if t.kind != "string" {
                return Err(self.fail("expected string"));
            }
            self.take();
            args.push(Expr::StringLit {
                span: t.span,
                value: t.value,
            });
        }
        self.expect(")")?;
        Ok(Expr::Call(CallExpr {
            span: self.span_from(start),
            name,
            args,
            grouping: None,
            without: false,
        }))
    }

    fn grouping(&mut self, c: &mut CallExpr) -> Result<(), LanguageError> {
        c.without = self.take().text == "without";
        c.grouping = Some(self.names()?);
        Ok(())
    }

    fn vector_call(&mut self, start: SourceRange) -> Result<Expr, LanguageError> {
        let mut c = CallExpr {
            span: SourceRange::default(),
            name: self.take().text,
            args: Vec::new(),
            grouping: None,
            without: false,
        };
        if self.is("by") || self.is("without") {
            self.grouping(&mut c)?;
        }
        self.expect("(")?;
        if matches!(c.name.as_str(), "topk" | "bottomk" | "approx_topk") {
            self.ranked_operands(&mut c)?;
        } else {
            self.operand_list(&mut c)?;
        }
        self.expect(")")?;
        if matches!(c.name.as_str(), "topk" | "bottomk" | "approx_topk") {
            self.check_ranked_parameter();
        }
        if self.is("by") || self.is("without") {
            if c.grouping.is_some() {
                return Err(self.fail("duplicate grouping"));
            }
            self.grouping(&mut c)?;
        }
        c.span = self.span_from(start);
        Ok(Expr::Call(c))
    }

    fn operand_list(&mut self, c: &mut CallExpr) -> Result<(), LanguageError> {
        loop {
            let arg = self.metric_expr()?;
            c.args.push(arg);
            if !self.accept(",") {
                return Ok(());
            }
        }
    }

    fn ranked_operands(&mut self, c: &mut CallExpr) -> Result<(), LanguageError> {
        if self.peek().kind == "number" {
            let t = self.take();
            if self.accept(",") {
                let param = self.ranked_parameter(&t);
                c.args.push(Expr::Literal {
                    span: t.span,
                    value: param,
                });
                let arg = self.metric_expr()?;
                c.args.push(arg);
                return Ok(());
            }
            let num = self.number_expr(t);
            let left = self.binary(num, 0)?;
            c.args.push(left);
            return Ok(());
        }
        let arg = self.metric_expr()?;
        c.args.push(arg);
        Ok(())
    }

    fn ranked_parameter(&mut self, t: &Token) -> f64 {
        match t.value.parse::<i64>() {
            Ok(k) if k > 0 => k as f64,
            _ => {
                self.ranked_err = Some(t.span);
                0.0
            }
        }
    }

    fn check_ranked_parameter(&mut self) {
        if let Some(span) = self.ranked_err.take()
            && self.num_err.is_none()
        {
            self.num_err = Some(language_error_code(
                "function.arguments",
                "function",
                "invalid parameter",
                span,
            ));
        }
    }

    fn range_call(&mut self, start: SourceRange) -> Result<Expr, LanguageError> {
        let mut c = CallExpr {
            span: SourceRange::default(),
            name: self.take().text,
            args: Vec::new(),
            grouping: None,
            without: false,
        };
        self.expect("(")?;
        if self.peek().kind == "number" {
            let num_tok = self.take();
            let lit = self.number_expr(num_tok);
            self.expect(",")?;
            c.args.push(lit);
        }
        let rg = self.log_range()?;
        c.args.push(Expr::Range(Box::new(rg)));
        self.expect(")")?;
        if self.is("by") || self.is("without") {
            self.grouping(&mut c)?;
        }
        c.span = self.span_from(start);
        Ok(Expr::Call(c))
    }

    fn log_range(&mut self) -> Result<RangeExpr, LanguageError> {
        let start = self.peek().span;
        let paren = self.accept("(");
        if paren && self.is("(") {
            let inner = self.log_range()?;
            self.expect(")")?;
            return Ok(inner);
        }
        if !self.is("{") {
            return Err(self.fail("expected selector"));
        }
        let mut log = self.selector()?;
        self.stages(&mut log, true)?;
        if paren && self.peek().kind == "range" {
            let rg = self.range_tail(log, start)?;
            self.expect(")")?;
            return Ok(rg);
        }
        if paren {
            self.expect(")")?;
        }
        self.range_tail(log, start)
    }

    fn range_tail(
        &mut self,
        mut log: LogExpr,
        start: SourceRange,
    ) -> Result<RangeExpr, LanguageError> {
        log.span = self.span_from(start);
        let interval = self.peek();
        if interval.kind != "range" {
            return Err(self.fail("expected range"));
        }
        self.take();
        let mut offset = 0i64;
        let mut offset_seen = false;
        if self.accept("offset") {
            offset_seen = true;
            offset = self.offset()?;
        }
        if log.stages.is_empty() {
            self.stages(&mut log, true)?;
            if !offset_seen && self.accept("offset") {
                offset = self.offset()?;
            }
        }
        Ok(RangeExpr {
            span: self.span_from(start),
            log,
            interval: interval.dur,
            offset,
        })
    }

    fn names(&mut self) -> Result<Vec<String>, LanguageError> {
        self.expect("(")?;
        let mut out = Vec::new();
        if self.accept(")") {
            return Ok(out);
        }
        loop {
            out.push(self.name()?);
            if self.accept(")") {
                return Ok(out);
            }
            self.expect(",")?;
        }
    }

    fn offset(&mut self) -> Result<i64, LanguageError> {
        let sign = if self.accept("-") {
            -1i64
        } else {
            self.accept("+");
            1i64
        };
        let t = self.peek();
        if t.kind != "duration" {
            return Err(self.fail("expected duration"));
        }
        self.take();
        let d = parse_query_duration(&t.value).unwrap_or(0);
        Ok(sign.wrapping_mul(d))
    }

    fn selector(&mut self) -> Result<LogExpr, LanguageError> {
        let start = self.take().span;
        let mut matchers = Vec::new();
        if self.accept("}") {
            return Ok(LogExpr {
                span: self.span_from(start),
                matchers,
                stages: Vec::new(),
            });
        }
        loop {
            let name = self.name()?;
            let op = self.peek();
            if !is_matcher_op(&op.kind) {
                return Err(self.fail("expected stream matcher"));
            }
            self.take();
            let value = self.str_lit()?;
            matchers.push(Matcher {
                name,
                op: op.kind,
                value,
            });
            if self.accept("}") {
                break;
            }
            self.expect(",")?;
        }
        Ok(LogExpr {
            span: self.span_from(start),
            matchers,
            stages: Vec::new(),
        })
    }

    fn stage_start(&mut self) -> bool {
        let k = self.peek().kind;
        k == "|" || is_line_op(&k)
    }

    fn stages(&mut self, log: &mut LogExpr, in_range: bool) -> Result<(), LanguageError> {
        while self.stage_start() {
            let unwrapped = log.stages.iter().any(|s| s.kind == "unwrap");
            let s = self.stage(in_range, unwrapped)?;
            log.stages.push(s);
        }
        Ok(())
    }

    fn stage(&mut self, in_range: bool, unwrapped: bool) -> Result<Stage, LanguageError> {
        let start = self.peek().span;
        if is_line_op(&self.peek().kind) {
            if unwrapped {
                return Err(self.fail("only label filters may follow unwrap"));
            }
            return self.line_filter(start);
        }
        self.take(); // '|'
        let head = self.peek();
        let mut s = Stage::new("");
        s.head = head.span;
        if unwrapped && head.kind != "ident" && head.kind != "(" {
            return Err(self.fail("only label filters may follow unwrap"));
        }
        if head.kind == "kw" {
            match head.text.as_str() {
                "json" | "logfmt" => {
                    s.kind = self.take().text;
                    if s.kind == "logfmt" {
                        while self.is("--strict") || self.is("--keep-empty") {
                            if self.take().text == "--strict" {
                                s.strict = true;
                            } else {
                                s.keep_empty = true;
                            }
                        }
                    }
                    if self.peek().kind == "ident" {
                        loop {
                            let name = self.name()?;
                            let path = if self.accept("=") {
                                self.str_lit()?
                            } else {
                                name.clone()
                            };
                            s.extractions.push(Extraction { name, path });
                            if !self.accept(",") {
                                break;
                            }
                        }
                    }
                }
                "regexp" | "pattern" | "line_format" => {
                    s.kind = self.take().text;
                    s.pattern = self.str_lit()?;
                }
                "unpack" | "decolorize" => {
                    s.kind = self.take().text;
                }
                "label_format" => {
                    s.kind = self.take().text;
                    loop {
                        let name = self.name()?;
                        self.expect("=")?;
                        let (value, rename) = if self.peek().kind == "string" {
                            (self.str_lit()?, false)
                        } else {
                            (self.name()?, true)
                        };
                        s.assignments.push(Assignment {
                            name,
                            value,
                            rename,
                        });
                        if !self.accept(",") {
                            break;
                        }
                    }
                }
                "drop" | "keep" => {
                    s.kind = self.take().text;
                    loop {
                        let name = self.name()?;
                        let mut m = Matcher {
                            name,
                            op: String::new(),
                            value: String::new(),
                        };
                        if is_matcher_op(&self.peek().kind) {
                            m.op = self.take().kind;
                            m.value = self.str_lit()?;
                        }
                        s.labels.push(m);
                        if !self.accept(",") {
                            break;
                        }
                    }
                }
                "unwrap" => {
                    if !in_range {
                        return Err(self.fail("unwrap requires a range"));
                    }
                    self.unwrap_stage(&mut s)?;
                }
                _ => return Err(self.fail("expected pipeline stage")),
            }
        } else if head.kind == "ident" || head.kind == "(" {
            s.kind = "label_filter".to_string();
            s.filter = Some(self.predicate(0)?);
        } else {
            return Err(self.fail("expected pipeline stage"));
        }
        s.span = self.span_from(start);
        Ok(s)
    }

    fn unwrap_stage(&mut self, s: &mut Stage) -> Result<(), LanguageError> {
        s.kind = self.take().text;
        let t = self.peek();
        if t.kind == "kw" && matches!(t.text.as_str(), "bytes" | "duration" | "duration_seconds") {
            s.conversion = self.take().text;
            self.expect("(")?;
            s.unwrap_label = self.name()?;
            self.expect(")")?;
            return Ok(());
        }
        if t.kind == "ident" {
            s.unwrap_label = self.take().value;
            return Ok(());
        }
        Err(self.fail("expected unwrap label"))
    }

    fn line_filter(&mut self, start: SourceRange) -> Result<Stage, LanguageError> {
        let mut s = Stage::new("line_filter");
        s.head = start;
        let op = self.take().kind;
        loop {
            let mut f = LineFilter {
                op: op.clone(),
                value: String::new(),
                ip: false,
            };
            if self.accept("ip") {
                f.ip = true;
                self.expect("(")?;
                f.value = self.str_lit()?;
                self.expect(")")?;
            } else {
                f.value = self.str_lit()?;
            }
            s.lines.push(f);
            if !self.accept("or") {
                break;
            }
        }
        s.span = self.span_from(start);
        Ok(s)
    }

    fn predicate(&mut self, min_prec: i32) -> Result<LabelPredicate, LanguageError> {
        self.depth += 1;
        if self.depth > 512 {
            self.depth -= 1;
            let span = self.peek().span;
            return Err(language_error_code(
                "syntax.nesting-limit",
                "syntax",
                "filter nesting limit",
                span,
            ));
        }
        let res = (|| {
            let mut f = if self.accept("(") {
                let inner = self.predicate(0)?;
                self.expect(")")?;
                inner
            } else {
                let name = self.name()?;
                let op = self.peek();
                if !is_label_comparison(&op.kind) {
                    return Err(self.fail("expected label comparison"));
                }
                self.take();
                let numeric_only = matches!(op.kind.as_str(), "==" | ">" | "<" | ">=" | "<=");
                let regex_op = matches!(op.kind.as_str(), "=~" | "!~");
                let mut pred = LabelPredicate {
                    op: op.kind,
                    name,
                    text: String::new(),
                    value_type: String::new(),
                    number: 0.0,
                    left: None,
                    right: None,
                };
                if self.peek().kind == "string" {
                    if numeric_only {
                        return Err(
                            self.fail("a numeric filter takes a number, duration or byte size")
                        );
                    }
                    pred.value_type = "string".to_string();
                    pred.text = self.take().value;
                } else if self.is("ip") && (numeric_only || regex_op) {
                    return Err(self.fail("ip() is only a value of = and !="));
                } else if self.accept("ip") {
                    pred.value_type = "ip".to_string();
                    self.expect("(")?;
                    pred.text = self.str_lit()?;
                    self.expect(")")?;
                } else if regex_op {
                    return Err(self.fail("a regular expression filter takes a string"));
                } else {
                    let sign = if self.is("+") || self.is("-") {
                        self.take().kind
                    } else {
                        String::new()
                    };
                    let t = self.peek();
                    if !matches!(t.kind.as_str(), "number" | "duration" | "bytes") {
                        return Err(self.fail("expected filter value"));
                    }
                    self.take();
                    pred.text = format!("{sign}{}", t.value);
                    pred.value_type = t.kind.clone();
                    match t.kind.as_str() {
                        "number" => {
                            let mut v = sp_gofmt::parse_float(&t.value).unwrap_or(0.0);
                            if sign == "-" {
                                v = -v;
                            }
                            pred.number = v;
                        }
                        "duration" => {
                            let v = parse_query_duration(&pred.text).unwrap_or(0);
                            pred.number = v as f64;
                        }
                        _ => match parse_byte_quantity(&pred.text) {
                            Ok(v) => pred.number = v,
                            Err(_) => {
                                let at = SourceRange {
                                    start_byte: t.span.end_byte,
                                    end_byte: t.span.end_byte,
                                    start_rune: t.span.end_rune,
                                    end_rune: t.span.end_rune,
                                };
                                return Err(language_error(
                                    "syntax",
                                    "invalid typed filter value",
                                    at,
                                ));
                            }
                        },
                    }
                }
                pred
            };

            loop {
                let t = self.peek();
                let mut op = if t.kind == "kw" {
                    t.text.clone()
                } else {
                    t.kind.clone()
                };
                let (prec, implicit) = if t.kind == "," || (t.kind == "kw" && t.text == "or") {
                    (1, false)
                } else if t.kind == "kw" && t.text == "and" {
                    (2, false)
                } else if t.kind == "ident" || t.kind == "(" {
                    op = "and".to_string();
                    (2, true)
                } else {
                    (-1, false)
                };
                if prec < min_prec {
                    break;
                }
                if !implicit {
                    self.take();
                }
                let next = if prec == 1 { prec } else { prec + 1 };
                let rhs = self.predicate(next)?;
                if op == "," {
                    op = "and".to_string();
                }
                f = LabelPredicate {
                    op,
                    name: String::new(),
                    text: String::new(),
                    value_type: String::new(),
                    number: 0.0,
                    left: Some(Box::new(f)),
                    right: Some(Box::new(rhs)),
                };
            }
            Ok(f)
        })();
        self.depth -= 1;
        res
    }

    fn variants(&mut self, start: SourceRange) -> Result<Expr, LanguageError> {
        self.take();
        self.expect("(")?;
        let mut variants = Vec::new();
        loop {
            variants.push(self.expression(0)?);
            if self.accept(")") {
                break;
            }
            self.expect(",")?;
        }
        self.expect("of")?;
        self.expect("(")?;
        let range = self.log_range()?;
        self.expect(")")?;
        Ok(Expr::Variants(Box::new(VariantsExpr {
            span: self.span_from(start),
            variants,
            range,
        })))
    }
}

fn precedence(op: &str) -> i32 {
    match op {
        "or" => 1,
        "and" | "unless" => 2,
        "==" | "!=" | ">" | "<" | ">=" | "<=" => 3,
        "+" | "-" => 4,
        "*" | "/" | "%" => 5,
        "^" => 6,
        _ => -1,
    }
}

fn binary_op(t: &Token) -> &str {
    if t.kind == "kw" {
        if matches!(t.text.as_str(), "or" | "and" | "unless") {
            return &t.text;
        }
        return "";
    }
    match t.kind.as_str() {
        "==" | "!=" | ">" | "<" | ">=" | "<=" | "+" | "-" | "*" | "/" | "%" | "^" => &t.kind,
        _ => "",
    }
}

fn is_matcher_op(kind: &str) -> bool {
    matches!(kind, "=" | "!=" | "=~" | "!~")
}

fn is_line_op(kind: &str) -> bool {
    matches!(kind, "|=" | "!=" | "|~" | "!~" | "|>" | "!>")
}

fn is_label_comparison(kind: &str) -> bool {
    matches!(
        kind,
        "=" | "==" | "!=" | "=~" | "!~" | ">" | "<" | ">=" | "<="
    )
}

pub(crate) fn parse_range_duration(mut s: &str) -> Result<i64, &'static str> {
    if s == "0" {
        return Ok(0);
    }
    let mut total: u64 = 0;
    let mut previous: i64 = i64::MAX;
    let mut parts = 0usize;
    const UNITS: &[(&str, i64)] = &[
        ("ms", 1_000_000),
        ("y", 365 * 24 * 3_600_000_000_000),
        ("w", 7 * 24 * 3_600_000_000_000),
        ("d", 24 * 3_600_000_000_000),
        ("h", 3_600_000_000_000),
        ("m", 60_000_000_000),
        ("s", 1_000_000_000),
    ];
    while !s.is_empty() {
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == 0 {
            return Err("syntax");
        }
        let n: u64 = s[..i].parse().map_err(|_| "range")?;
        s = &s[i..];
        let mut matched = None;
        for &(unit, scale) in UNITS {
            if s.starts_with(unit) {
                matched = Some((unit, scale));
                break;
            }
        }
        let Some((unit, scale)) = matched else {
            return Err("syntax");
        };
        if scale >= previous {
            return Err("syntax");
        }
        let sc = scale as u64;
        if n > (i64::MAX as u64) / sc || total > (i64::MAX as u64) - n * sc {
            return Err("range");
        }
        total += n * sc;
        previous = scale;
        s = &s[unit.len()..];
        parts += 1;
    }
    if parts == 0 {
        return Err("syntax");
    }
    Ok(total as i64)
}

pub(crate) fn parse_query_duration(s: &str) -> Result<i64, &'static str> {
    if let Ok(d) = parse_range_duration(s) {
        return Ok(d);
    }
    parse_duration(s).map_err(|_| "invalid duration")
}
