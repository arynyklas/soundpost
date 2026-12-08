// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Owned PromQL parser supporting both `promql-prometheus-3.1.0` and `promql-prometheus-3.13.5`
//! (`plan4` Task 4.3, obligations `D8-1`, `D8-2`, `D8-3`, `R00-1`).

use sp_goregex::Mode;

use crate::profile::{PROFILE_PROMQL_3_1_0, PROFILE_PROMQL_3_13_5, Profile};
use crate::promql::ast::{
    Matcher, Node, NodeKind, VectorMatching, format_expr, is_promql_identifier,
};
use crate::promql::lex::{Token, TokenKind, decode_raw_bytes_lossless, lex};
use crate::promql::signatures::has_signature;
use crate::syntax::{LanguageError, QueryError, SourceRange};

const MAX_PARSE_DEPTH: usize = 4096;

pub fn validate_promql_profile(profile: &Profile) -> Result<(), QueryError> {
    if profile.id != PROFILE_PROMQL_3_1_0 && profile.id != PROFILE_PROMQL_3_13_5 {
        return Err(QueryError::language(
            "profile.unsupported",
            "profile",
            SourceRange::default(),
            "unsupported pinned PromQL profile",
        ));
    }
    profile.validate_pinned()
}

pub fn parse(input: &str, profile: &Profile) -> Result<Node, QueryError> {
    validate_promql_profile(profile)?;
    let (ts, lex_err) = lex(input, profile);
    let mut p = Parser {
        s: input,
        ts,
        i: 0,
        profile,
        err: None,
        lex_err,
        sign_pos: 0,
        signed_paren: false,
        depth: 0,
        duration_mode: false,
        allow_empty: false,
    };
    let mut e = p.expr(0);
    if p.err.is_none() && p.peek().kind != TokenKind::Eof {
        let t = p.peek().clone();
        p.err = Some(LanguageError::new(
            "syntax.unexpected-token",
            "syntax",
            SourceRange::from_bytes(p.s, t.start, t.end),
            "unexpected token",
        ));
    }
    if let Some(err) = p.err {
        return Err(QueryError::Language(err));
    }
    let mut next_id = 0usize;
    e.assign_ids(&mut next_id);
    Ok(e)
}

fn precedence(op: &str) -> i32 {
    match op {
        "or" => 1,
        "and" | "unless" => 2,
        "==" | "!=" | ">" | "<" | ">=" | "<=" | "</" | ">/" => 3,
        "+" | "-" => 4,
        "*" | "/" | "%" | "atan2" => 5,
        "^" => 6,
        _ => 0,
    }
}

fn is_aggregate(name: &str) -> bool {
    matches!(
        name,
        "sum"
            | "min"
            | "max"
            | "avg"
            | "group"
            | "stddev"
            | "stdvar"
            | "count"
            | "count_values"
            | "bottomk"
            | "topk"
            | "quantile"
            | "limitk"
            | "limit_ratio"
    )
}

fn is_duration_keyword(name: &str) -> bool {
    matches!(name, "step" | "range" | "min_of" | "max_of")
}

fn is_reserved_operand(name: &str) -> bool {
    matches!(
        name,
        "on" | "ignoring" | "group_left" | "group_right" | "bool" | "atan2"
    )
}

fn is_number_token(t: &Token) -> bool {
    t.kind == TokenKind::Number
        || t.kind == TokenKind::Duration
        || (t.kind == TokenKind::Ident
            && (t.text.eq_ignore_ascii_case("inf") || t.text.eq_ignore_ascii_case("nan")))
}

/// Parses a Prometheus duration string (`<digits><unit>` in strictly descending order
/// `y, w, d, h, m, s, ms`) into seconds.
pub fn duration_seconds(s: &str) -> Option<f64> {
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total_ms = 0i64;
    let mut last_unit = i64::MAX;
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start || i >= bytes.len() {
            return None;
        }
        let n: i64 = s[num_start..i].parse().ok()?;
        let (unit_ms, adv) = if bytes[i] == b'm' && bytes.get(i + 1) == Some(&b's') {
            (1i64, 2usize)
        } else {
            let u = match bytes[i] {
                b's' => 1_000i64,
                b'm' => 60_000,
                b'h' => 3_600_000,
                b'd' => 86_400_000,
                b'w' => 604_800_000,
                b'y' => 31_536_000_000,
                _ => return None,
            };
            (u, 1usize)
        };
        if unit_ms >= last_unit {
            return None;
        }
        last_unit = unit_ms;
        if n > (i64::MAX - total_ms) / unit_ms {
            return None;
        }
        total_ms += n * unit_ms;
        i += adv;
    }
    if total_ms > i64::MAX / 1_000_000 {
        return None;
    }
    Some(total_ms as f64 / 1000.0)
}

fn matches_duration_shape(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let units: &[&[u8]] = &[b"y", b"w", b"d", b"h", b"m", b"s", b"ms"];
    let mut u_idx = 0usize;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
        let mut matched = None;
        for (idx, &u) in units.iter().enumerate().skip(u_idx) {
            if bytes[i..].starts_with(u) && !(u == b"m" && bytes[i..].starts_with(b"ms")) {
                matched = Some((idx, u.len()));
                break;
            }
        }
        let Some((idx, len)) = matched else {
            return false;
        };
        i += len;
        u_idx = idx + 1;
    }
    !bytes.is_empty()
}

pub fn constant_number(n: &Node) -> Option<f64> {
    match n.kind {
        NodeKind::Number => Some(f64::from_bits(n.float_bits)),
        NodeKind::Paren => constant_number(&n.children[0]),
        NodeKind::Unary => {
            let f = constant_number(&n.children[0])?;
            Some(if n.text == "-" { -f } else { f })
        }
        _ => None,
    }
}

fn literal_number(n: &Node) -> Option<f64> {
    match n.kind {
        NodeKind::Number => Some(f64::from_bits(n.float_bits)),
        NodeKind::Unary => {
            let f = literal_number(&n.children[0])?;
            Some(if n.text == "-" { -f } else { f })
        }
        _ => None,
    }
}

fn duration_operand(n: &Node) -> SourceRange {
    if matches!(n.kind, NodeKind::Binary | NodeKind::Paren) && !n.children.is_empty() {
        return duration_operand(&n.children[0]);
    }
    n.range
}

fn duration_text(n: &Node) -> String {
    if n.kind == NodeKind::Number && !n.range_text.is_empty() {
        return n.range_text.clone();
    }
    format_expr(n)
}

struct Parser<'a> {
    s: &'a str,
    ts: Vec<Token>,
    i: usize,
    profile: &'a Profile,
    err: Option<LanguageError>,
    lex_err: Option<LanguageError>,
    sign_pos: usize,
    signed_paren: bool,
    depth: usize,
    duration_mode: bool,
    allow_empty: bool,
}

impl<'a> Parser<'a> {
    fn peek(&mut self) -> &Token {
        let t = &self.ts[self.i];
        if t.kind == TokenKind::LexErr && self.err.is_none() {
            self.err = self.lex_err.clone();
        }
        &self.ts[self.i]
    }

    fn pop(&mut self) -> Token {
        let t = self.peek().clone();
        if t.kind != TokenKind::Eof && t.kind != TokenKind::LexErr {
            self.i += 1;
        }
        t
    }

    fn eat(&mut self, s: &str) -> bool {
        if self.peek().text == s {
            self.pop();
            true
        } else {
            false
        }
    }

    fn need(&mut self, s: &str) {
        if !self.eat(s) {
            self.fail(&format!("expected {s}"));
        }
    }

    fn fail(&mut self, msg: &str) {
        if self.err.is_none() {
            let t = self.peek().clone();
            self.err = Some(LanguageError::new(
                "",
                "syntax",
                SourceRange::from_bytes(self.s, t.start, t.end),
                msg,
            ));
        }
    }

    fn fail_tok(&mut self, t: &Token, msg: &str) {
        self.fail_range(SourceRange::from_bytes(self.s, t.start, t.end), msg);
    }

    fn fail_range(&mut self, r: SourceRange, msg: &str) {
        if self.err.is_none() {
            self.err = Some(LanguageError::new("", "syntax", r, msg));
        }
    }

    fn fail_code(&mut self, r: SourceRange, code: &str, msg: &str) {
        if self.err.is_none() {
            self.err = Some(LanguageError::new(code, "syntax", r, msg));
        }
    }

    fn too_deep(&mut self, extra: usize) -> bool {
        if self.depth + extra <= MAX_PARSE_DEPTH {
            return false;
        }
        let t = self.peek().clone();
        self.fail_code(
            SourceRange::from_bytes(self.s, t.start, t.end),
            "syntax.nesting-too-deep",
            "expression nesting is too deep",
        );
        true
    }

    fn span(&self, n: &mut Node, start: usize) {
        let end = if self.i > 0 {
            self.ts[self.i - 1].end
        } else {
            start
        };
        n.range = SourceRange::from_bytes(self.s, start, end);
    }

    fn reduced_range(&self, start: usize) -> SourceRange {
        let mut end = if self.i > 0 {
            self.ts[self.i - 1].end
        } else {
            start
        };
        if self.profile.id == PROFILE_PROMQL_3_13_5 {
            return SourceRange::from_bytes(self.s, start, end);
        }
        let limit = (self.i + 1).min(self.ts.len());
        for t in &self.ts[..limit] {
            if matches!(t.text.as_str(), ")" | "]" | "}") {
                end = end.max(t.end);
            }
        }
        SourceRange::from_bytes(self.s, start, end)
    }

    fn duration_gate(&mut self, r: SourceRange) {
        if self.profile.id != PROFILE_PROMQL_3_13_5
            || !self.profile.has_feature("promql-duration-expr")
        {
            self.fail_range(r, "experimental duration expression is not enabled");
        }
    }

    fn names(&mut self) -> Vec<String> {
        self.need("(");
        let mut names = Vec::new();
        if self.eat(")") {
            return names;
        }
        while self.err.is_none() {
            let t = self.pop();
            if t.kind != TokenKind::Ident && t.kind != TokenKind::String {
                self.fail_range(
                    SourceRange::from_bytes(self.s, t.start, t.end),
                    "expected label name",
                );
                break;
            }
            if t.value.is_empty() {
                self.fail_tok(&t, "invalid label name");
            }
            names.push(t.value);
            if self.eat(")") {
                break;
            }
            self.need(",");
            if self.eat(")") {
                break;
            }
        }
        names
    }

    fn fill_keyword(&mut self) -> Option<&'static str> {
        let profile_id = self.profile.id.clone();
        let t = self.peek();
        if profile_id != PROFILE_PROMQL_3_13_5 || t.kind != TokenKind::Ident {
            return None;
        }
        let kw = match t.text.as_str() {
            "fill" => "fill",
            "fill_left" => "fill_left",
            "fill_right" => "fill_right",
            _ => return None,
        };
        if self.i + 1 < self.ts.len() && self.ts[self.i + 1].text == "(" {
            Some(kw)
        } else {
            None
        }
    }

    fn fill_clause(&mut self, n: &mut Node, mode: &str) -> bool {
        self.pop();
        let gated = !self.profile.has_feature("promql-binop-fill-modifiers");
        let bits = self.fill_value().to_bits();
        if mode == "fill" || mode == "fill_left" {
            n.fill_left = Some(bits);
        }
        if mode == "fill" || mode == "fill_right" {
            n.fill_right = Some(bits);
        }
        gated
    }

    fn fill_value(&mut self) -> f64 {
        self.need("(");
        let negative = if self.eat("-") {
            true
        } else {
            self.eat("+");
            false
        };
        let t = self.peek().clone();
        if !is_number_token(&t) {
            self.fail_tok(&t, "fill requires numeric literal");
            return 0.0;
        }
        self.pop();
        let n = self.number(&t);
        self.need(")");
        let f = f64::from_bits(n.float_bits);
        if negative { -f } else { f }
    }

    fn expr(&mut self, min_prec: i32) -> Node {
        self.depth += 1;
        if self.too_deep(0) {
            self.depth -= 1;
            return Node::new(NodeKind::Invalid, SourceRange::default());
        }
        let mut left = self.primary();
        let mut chain = 0usize;
        while self.err.is_none() {
            let op = self.peek().clone();
            let prec = precedence(&op.text);
            if prec == 0 || prec < min_prec {
                break;
            }
            self.pop();
            if matches!(op.text.as_str(), "</" | ">/") && self.profile.id != PROFILE_PROMQL_3_13_5 {
                self.fail_range(
                    SourceRange::from_bytes(self.s, op.start + 1, op.end),
                    "operator is not in the pinned profile",
                );
                break;
            }
            if self.duration_mode && !matches!(op.text.as_str(), "+" | "-" | "*" | "/" | "%" | "^")
            {
                self.fail_tok(&op, "invalid duration operator");
                break;
            }
            chain += 1;
            if self.too_deep(chain) {
                break;
            }
            let left_start = left.range.start_byte;
            let mut n = Node::new(NodeKind::Binary, SourceRange::default());
            n.text = op.text.clone();
            n.is_bool = self.eat("bool");
            if matches!(self.peek().text.as_str(), "on" | "ignoring") {
                let t = self.pop();
                let labels = self.names();
                let end = self.ts[self.i - 1].end;
                n.matching = Some(VectorMatching {
                    on: t.text == "on",
                    labels,
                    cardinality: String::new(),
                    include: Vec::new(),
                    range: SourceRange::from_bytes(self.s, t.start, end),
                });
            }
            if n.matching.is_some()
                && matches!(self.peek().text.as_str(), "group_left" | "group_right")
            {
                let t = self.pop();
                let include = if self.peek().text == "(" {
                    self.names()
                } else {
                    Vec::new()
                };
                let end = self.ts[self.i - 1].end;
                if let Some(m) = &mut n.matching {
                    m.cardinality = t.text;
                    m.include = include;
                    m.range = SourceRange::from_bytes(self.s, t.start, end);
                }
            }
            let mut fill_gated = false;
            if let Some(mode) = self.fill_keyword() {
                fill_gated = self.fill_clause(&mut n, mode);
                if mode != "fill" {
                    let other = if mode == "fill_left" {
                        "fill_right"
                    } else {
                        "fill_left"
                    };
                    if self.fill_keyword() == Some(other) {
                        self.fill_clause(&mut n, other);
                    }
                }
            }
            n.operator_range = SourceRange::from_bytes(self.s, op.start, self.ts[self.i - 1].end);
            let next_prec = if op.text == "^" { prec } else { prec + 1 };
            let right = self.expr(next_prec);
            if fill_gated {
                self.fail_range(
                    SourceRange::from_bytes(self.s, left_start, self.ts[self.i - 1].end),
                    "syntax requires enabled feature promql-binop-fill-modifiers",
                );
            }
            if self.duration_mode && self.err.is_none() {
                let dr = duration_operand(&left);
                self.duration_gate(dr);
                if n.is_bool
                    || n.matching.is_some()
                    || n.fill_left.is_some()
                    || n.fill_right.is_some()
                {
                    self.fail("duration operators do not permit vector modifiers");
                }
                if (op.text == "/" || op.text == "%")
                    && literal_number(&right).is_some_and(|f| f == 0.0)
                {
                    let msg = if op.text == "/" {
                        "division by zero"
                    } else {
                        "modulo by zero"
                    };
                    self.fail_tok(&op, msg);
                }
            }
            n.children.push(left);
            n.children.push(right);
            self.span(&mut n, left_start);
            left = n;
        }
        self.depth -= 1;
        left
    }

    fn primary(&mut self) -> Node {
        let t = self.pop();
        let sign_pos = self.sign_pos;
        self.sign_pos = 0;
        let signed_paren = self.signed_paren;
        self.signed_paren = false;
        let mut n = Node::new(
            NodeKind::Invalid,
            SourceRange::from_bytes(self.s, t.start, t.end),
        );
        n.text = t.value.clone();

        if t.text == "+" || t.text == "-" {
            n.kind = NodeKind::Unary;
            n.text = t.text.clone();
            let child = self.expr(6);
            n.children.push(child);
        } else if t.text == "(" {
            n.kind = NodeKind::Paren;
            let child = self.expr(0);
            self.need(")");
            if self.duration_mode && self.err.is_none() && !signed_paren {
                let dr = duration_operand(&child);
                self.duration_gate(dr);
            }
            n.children.push(child);
        } else if is_number_token(&t) {
            n = self.number(&t);
        } else if t.kind == TokenKind::String {
            n.kind = NodeKind::String;
        } else if t.text == "{" {
            n.kind = NodeKind::Selector;
            n.text.clear();
            self.selector(&mut n);
        } else if t.kind == TokenKind::Ident {
            n.kind = NodeKind::Selector;
            if is_reserved_operand(&t.text) {
                self.fail_tok(&t, "unexpected keyword");
            } else if is_aggregate(&t.text)
                && matches!(self.peek().text.as_str(), "(" | "by" | "without")
            {
                n.kind = NodeKind::Aggregate;
                n.text = t.text.clone();
                if self.peek().text != "(" {
                    n.group_without = self.pop().text == "without";
                    n.labels = Some(self.names());
                }
                self.args(&mut n);
                if matches!(self.peek().text.as_str(), "by" | "without") {
                    if n.labels.is_some() {
                        self.fail("duplicate aggregation grouping");
                    }
                    n.group_without = self.pop().text == "without";
                    n.labels = Some(self.names());
                }
                n.gate_range = self.reduced_range(t.start);
            } else if self.duration_mode
                && self.profile.id == PROFILE_PROMQL_3_13_5
                && is_duration_keyword(&t.text)
                && self.peek().text == "("
            {
                n.kind = NodeKind::DurationCall;
                n.text = t.text.clone();
                self.duration_call(&mut n, sign_pos);
            } else if self.peek().text == "("
                && !(self.profile.id == PROFILE_PROMQL_3_13_5
                    && matches!(t.text.as_str(), "fill" | "fill_left" | "fill_right"))
                && !(self.profile.id == PROFILE_PROMQL_3_1_0
                    && matches!(t.text.as_str(), "start" | "end"))
            {
                n.kind = NodeKind::Call;
                self.args(&mut n);
                self.check_known_function(&n);
            } else if self.eat("{") {
                self.selector(&mut n);
            }
            if !is_promql_identifier(&t.text) {
                self.fail("UTF-8 metric names must be quoted");
            }
        } else {
            self.fail_range(
                SourceRange::from_bytes(self.s, t.start, t.end),
                "expected expression",
            );
        }

        self.span(&mut n, t.start);
        let mut wraps = 0usize;
        while self.err.is_none() {
            if self.duration_mode {
                if !matches!(
                    n.kind,
                    NodeKind::Number | NodeKind::Unary | NodeKind::Paren | NodeKind::DurationCall
                ) {
                    self.fail("invalid duration expression");
                }
                return n;
            }
            match self.peek().text.as_str() {
                "[" => {
                    let lb = self.pop();
                    let range_expr = self.duration_expr(true);
                    let range_text = duration_text(&range_expr);
                    let mut kind = NodeKind::Range;
                    let mut step_expr = None;
                    let mut step = String::new();
                    if self.eat(":") {
                        kind = NodeKind::Subquery;
                        if self.peek().text != "]" {
                            let se = self.duration_expr(true);
                            step = duration_text(&se);
                            step_expr = Some(Box::new(se));
                        }
                    }
                    self.need("]");
                    if self.err.is_none() && kind == NodeKind::Range {
                        let bracket =
                            SourceRange::from_bytes(self.s, lb.start, self.ts[self.i - 1].end);
                        if n.kind != NodeKind::Selector {
                            self.fail_range(bracket, "ranges only allowed for vector selectors");
                        } else if !n.offset.is_empty() || !n.at.is_empty() {
                            self.fail_range(
                                bracket,
                                "no offset or @ modifiers allowed before range",
                            );
                        }
                    }
                    let mut r = Node::new(kind, SourceRange::default());
                    r.children.push(n);
                    r.range_expr = Some(Box::new(range_expr));
                    r.range_text = range_text;
                    r.step_expr = step_expr;
                    r.step = step;
                    self.span(&mut r, t.start);
                    n = r;
                    wraps += 1;
                    if self.too_deep(wraps) {
                        return n;
                    }
                }
                "offset" => {
                    self.pop();
                    let e = self.offset_value();
                    if self.err.is_none() {
                        if !matches!(
                            n.kind,
                            NodeKind::Selector | NodeKind::Range | NodeKind::Subquery
                        ) {
                            self.fail_range(
                                n.range,
                                "offset modifier must be preceded by an instant vector selector or range vector selector or a subquery",
                            );
                        } else if !n.offset.is_empty() {
                            self.fail_range(n.range, "offset may not be set multiple times");
                        }
                    }
                    n.offset = duration_text(&e);
                    n.offset_expr = Some(Box::new(e));
                    self.span(&mut n, t.start);
                }
                "@" => {
                    self.pop();
                    let mut sign = "";
                    if self.peek().text == "+" {
                        sign = "+";
                        self.pop();
                    } else if self.peek().text == "-" {
                        sign = "-";
                        self.pop();
                    }
                    let tk = self.peek().clone();
                    let mut at = String::new();
                    if sign.is_empty() && matches!(tk.text.as_str(), "start" | "end") {
                        self.pop();
                        self.need("(");
                        self.need(")");
                        at = format!("{}()", tk.text);
                    } else if is_number_token(&tk) {
                        self.pop();
                        let num_node = self.number(&tk);
                        let unsigned = f64::from_bits(num_node.float_bits);
                        let f = if sign == "-" { -unsigned } else { unsigned };
                        if self.err.is_none()
                            && (f.is_infinite()
                                || f.is_nan()
                                || f >= (i64::MAX as f64)
                                || f <= (i64::MIN as f64))
                        {
                            self.fail_range(n.range, "timestamp out of bounds for @ modifier");
                        }
                        if tk.kind == TokenKind::Number
                            && sp_gofmt::parse_float(&tk.text).is_ok_and(|pf| pf == unsigned)
                        {
                            at = format!("{sign}{}", tk.text);
                        } else {
                            at = sp_gofmt::format_float(f, b'g', -1, 64);
                        }
                    } else {
                        self.fail_tok(&tk, "expected timestamp");
                    }
                    if self.err.is_none() {
                        if !matches!(
                            n.kind,
                            NodeKind::Selector | NodeKind::Range | NodeKind::Subquery
                        ) {
                            self.fail_range(
                                n.range,
                                "@ modifier must be preceded by an instant vector selector or range vector selector or a subquery",
                            );
                        } else if !n.at.is_empty() {
                            self.fail_range(n.range, "@ <timestamp> may not be set multiple times");
                        } else {
                            n.at = at;
                        }
                    }
                    self.span(&mut n, t.start);
                }
                "anchored" | "smoothed" => {
                    if self.profile.id != PROFILE_PROMQL_3_13_5 {
                        return n;
                    }
                    let ext = self.pop().text;
                    if !self.profile.has_feature("promql-extended-range-selectors") {
                        self.fail_range(
                            n.range,
                            &format!("{ext} modifier is experimental and not enabled"),
                        );
                    } else if n.kind == NodeKind::Subquery {
                        self.fail_code(
                            n.range,
                            "range.extension-subquery",
                            &format!("{ext} modifier is not supported for subqueries"),
                        );
                    } else if !n.extension.is_empty() && n.extension != ext {
                        self.fail_range(
                            n.range,
                            "anchored and smoothed modifiers cannot be used together",
                        );
                    } else if !matches!(n.kind, NodeKind::Range | NodeKind::Selector) {
                        self.fail_range(n.range, &format!("{ext} modifier not implemented"));
                    }
                    n.extension = ext;
                }
                _ => return n,
            }
        }
        n
    }

    fn duration_call(&mut self, n: &mut Node, sign_pos: usize) {
        self.need("(");
        if n.text == "step" || n.text == "range" {
            self.need(")");
            if self.err.is_none() {
                let mut r =
                    SourceRange::from_bytes(self.s, n.range.start_byte, self.ts[self.i - 1].end);
                if sign_pos > 0 {
                    let sb = sign_pos - 1;
                    r = SourceRange::from_bytes(self.s, sb, sb.max(r.end_byte));
                }
                self.duration_gate(r);
            }
            return;
        }
        let a = self.expr(0);
        self.need(",");
        let b = self.expr(0);
        self.need(")");
        if self.err.is_none() {
            let first = duration_operand(&a);
            let mut r = SourceRange::from_bytes(self.s, first.start_byte, b.range.end_byte);
            if sign_pos > 0 {
                let sb = sign_pos - 1;
                r = SourceRange::from_bytes(self.s, sb, sb.max(r.end_byte));
            }
            self.duration_gate(r);
        }
        n.children.push(a);
        n.children.push(b);
    }

    fn duration_expr(&mut self, positive: bool) -> Node {
        if self.profile.id == PROFILE_PROMQL_3_1_0 {
            let t = self.peek().clone();
            if t.kind != TokenKind::Number && t.kind != TokenKind::Duration {
                self.fail_tok(&t, "unexpected token, expected number or duration");
                return Node::new(NodeKind::Invalid, SourceRange::default());
            }
            self.pop();
            return self.number(&t);
        }
        let old = self.duration_mode;
        self.duration_mode = true;
        let e = self.expr(0);
        self.duration_mode = old;
        if self.err.is_some() {
            return e;
        }
        if let Some(f) = constant_number(&e)
            && (f.is_nan()
                || f.is_infinite()
                || f.abs() > (i64::MAX as f64) / 1e9
                || (positive && f <= 0.0))
        {
            self.fail_range(e.range, "duration out of range");
        }
        e
    }

    fn starts_offset_operand(&self, t: &Token) -> bool {
        if is_number_token(t) {
            return true;
        }
        if self.profile.id != PROFILE_PROMQL_3_13_5 {
            return false;
        }
        matches!(t.text.as_str(), "(" | "+" | "-")
            || (t.kind == TokenKind::Ident && is_duration_keyword(&t.text))
    }

    fn offset_value(&mut self) -> Node {
        let old = self.duration_mode;
        self.duration_mode = true;
        let sign = self.peek().clone();
        let signed = sign.text == "-" || sign.text == "+";
        if signed {
            if self.profile.id == PROFILE_PROMQL_3_1_0 && sign.text == "+" {
                self.duration_mode = old;
                self.fail_tok(&sign, "unexpected + in offset");
                return Node::new(NodeKind::Invalid, SourceRange::default());
            }
            self.pop();
        }
        let t = self.peek().clone();
        if !self.starts_offset_operand(&t) {
            self.duration_mode = old;
            self.fail_tok(&t, "unexpected token in offset");
            return Node::new(NodeKind::Invalid, SourceRange::default());
        }
        if signed && t.kind == TokenKind::Ident && is_duration_keyword(&t.text) {
            self.sign_pos = sign.start + 1;
        }
        if signed && t.text == "(" {
            self.signed_paren = true;
        }
        let mut e = self.primary();
        self.duration_mode = old;
        if signed {
            let mut u = Node::new(
                NodeKind::Unary,
                SourceRange::from_bytes(self.s, sign.start, e.range.end_byte),
            );
            u.text = sign.text;
            u.children.push(e);
            e = u;
        }
        if self.err.is_none()
            && self.profile.id == PROFILE_PROMQL_3_13_5
            && let Some(f) = literal_number(&e)
        {
            let bound = ((1u64 << 63) as f64) / 1e9;
            if f > bound || f < -bound {
                self.fail_range(e.range, "duration out of range");
            }
        }
        e
    }

    fn number(&mut self, t: &Token) -> Node {
        let mut n = Node::new(
            NodeKind::Number,
            SourceRange::from_bytes(self.s, t.start, t.end),
        );
        n.text = t.text.clone();
        if t.kind == TokenKind::Duration {
            match duration_seconds(&t.text) {
                None => {
                    if !matches_duration_shape(&t.text) {
                        self.fail_tok(t, "not a valid duration string");
                    } else {
                        self.fail_tok(t, "duration out of range");
                    }
                    n.float_bits = 0.0f64.to_bits();
                }
                Some(f) => {
                    if f == 0.0 && self.profile.id == PROFILE_PROMQL_3_1_0 {
                        self.fail_tok(t, "duration must be greater than 0");
                    }
                    n.float_bits = f.to_bits();
                }
            }
            n.range_text = t.text.clone();
            return n;
        }
        let f = if let Ok(iv) = sp_gofmt::parse_int(&t.text, 0, 64) {
            iv as f64
        } else {
            let (fv, err) = sp_gofmt::parse_float_go(&t.text, 64);
            if err.is_none() {
                if fv.is_nan() { sp_gofmt::go_nan() } else { fv }
            } else {
                self.fail_tok(t, "error parsing number");
                0.0
            }
        };
        n.float_bits = f.to_bits();
        n
    }

    fn args(&mut self, n: &mut Node) {
        self.need("(");
        if self.eat(")") {
            return;
        }
        while self.err.is_none() {
            let old = self.allow_empty;
            self.allow_empty =
                n.kind == NodeKind::Call && n.text == "info" && n.children.len() == 1;
            let arg = self.expr(0);
            self.allow_empty = old;
            n.children.push(arg);
            if self.eat(")") {
                break;
            }
            self.need(",");
            if self.err.is_none() && matches!(self.peek().text.as_str(), ")" | ",") {
                let comma = self.ts[self.i - 1].clone();
                self.fail_tok(&comma, "trailing commas not allowed in function call args");
            }
        }
    }

    fn check_known_function(&mut self, n: &Node) {
        if self.err.is_some() {
            return;
        }
        if !has_signature(&self.profile.id, &n.text) {
            let mut r = n.range;
            r.end_byte = r.end_byte.min(r.start_byte + n.text.len());
            r.end_rune = r.end_rune.min(r.start_rune + n.text.chars().count());
            self.err = Some(LanguageError::new(
                "function.unknown",
                "type",
                r,
                "unknown function",
            ));
        }
    }

    fn selector(&mut self, n: &mut Node) {
        let mut nonempty = !n.text.is_empty() || self.allow_empty;
        if self.eat("}") {
            if !nonempty {
                self.fail_range(
                    SourceRange::from_bytes(self.s, n.range.start_byte, self.ts[self.i - 1].end),
                    "selector must contain a nonempty matcher",
                );
            }
            return;
        }
        let mut twice = false;
        let edition = self
            .profile
            .regex_edition()
            .unwrap_or(sp_goregex::Edition::Go126);
        while self.err.is_none() {
            let t = self.pop();
            if t.kind == TokenKind::String
                && !matches!(self.peek().text.as_str(), "=" | "!=" | "=~" | "!~")
            {
                twice = twice || !n.text.is_empty();
                let val = t.value.clone();
                nonempty = nonempty || !val.is_empty();
                n.matchers.push(Matcher {
                    name: "__name__".to_owned(),
                    op: "=".to_owned(),
                    value: val,
                    range: SourceRange::from_bytes(self.s, t.start, t.end),
                });
            } else {
                if t.kind != TokenKind::Ident && t.kind != TokenKind::String {
                    self.fail_range(
                        SourceRange::from_bytes(self.s, t.start, t.end),
                        "expected label name",
                    );
                    break;
                }
                if t.value.is_empty()
                    || (t.kind == TokenKind::Ident
                        && (!is_promql_identifier(&t.value) || t.value.contains(':')))
                {
                    self.fail_tok(&t, "invalid label name");
                }
                let op = self.pop();
                if !matches!(op.text.as_str(), "=" | "!=" | "=~" | "!~") {
                    self.fail_range(
                        SourceRange::from_bytes(self.s, op.start, op.end),
                        "expected matcher operator",
                    );
                }
                let v = self.pop();
                if v.kind != TokenKind::String {
                    self.fail_range(
                        SourceRange::from_bytes(self.s, v.start, v.end),
                        "expected string",
                    );
                }
                let m = Matcher {
                    name: t.value.clone(),
                    op: op.text.clone(),
                    value: v.value.clone(),
                    range: SourceRange::from_bytes(self.s, t.start, v.end),
                };
                let mut empty = v.value.is_empty();
                if op.text == "=~" || op.text == "!~" {
                    let pat_bytes = decode_raw_bytes_lossless(&v.value);
                    match crate::scan::compile_checked_regex(edition, &pat_bytes, Mode::Label) {
                        Err(_) => {
                            self.fail_range(m.range, "invalid regular expression");
                        }
                        Ok(re) => {
                            empty = re.is_match_bytes(b"");
                        }
                    }
                }
                if op.text == "!=" || op.text == "!~" {
                    empty = !empty;
                }
                nonempty = nonempty || !empty;
                twice = twice || (t.value == "__name__" && !n.text.is_empty());
                n.matchers.push(m);
            }
            if self.eat("}") {
                break;
            }
            self.need(",");
            if self.eat("}") {
                break;
            }
        }
        if twice && self.err.is_none() {
            self.fail_range(
                SourceRange::from_bytes(self.s, n.range.start_byte, self.ts[self.i - 1].end),
                "metric name specified twice",
            );
        }
        if !nonempty {
            self.fail_range(
                SourceRange::from_bytes(self.s, n.range.start_byte, self.ts[self.i - 1].end),
                "selector must contain a nonempty matcher",
            );
        }
    }
}
