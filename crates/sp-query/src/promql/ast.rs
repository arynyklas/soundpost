// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! PromQL AST, typed expression tree, and lossless formatter (`plan4` Task 4.3, `D8-1`, `D8-3`).

use crate::syntax::SourceRange;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ValueType {
    Scalar,
    String,
    Vector,
    Matrix,
}

impl ValueType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Scalar => "scalar",
            Self::String => "string",
            Self::Vector => "vector",
            Self::Matrix => "matrix",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NodeKind {
    Number,
    String,
    Selector,
    Paren,
    Unary,
    Binary,
    Call,
    DurationCall,
    Aggregate,
    Range,
    Subquery,
    Invalid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Matcher {
    pub name: String,
    pub op: String,
    pub value: String,
    pub range: SourceRange,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VectorMatching {
    pub on: bool,
    pub labels: Vec<String>,
    pub cardinality: String,
    pub include: Vec<String>,
    pub range: SourceRange,
}

/// One node in the owned PromQL AST.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    /// Stable node identifier within a parsed tree (used by `stats_only` and `rangescan`).
    pub id: usize,
    pub range: SourceRange,
    pub operator_range: SourceRange,
    pub gate_range: SourceRange,
    pub kind: NodeKind,
    pub text: String,
    pub float_bits: u64,
    pub children: Vec<Node>,
    pub labels: Option<Vec<String>>,
    pub matchers: Vec<Matcher>,
    pub matching: Option<VectorMatching>,
    pub is_bool: bool,
    pub group_without: bool,
    pub range_text: String,
    pub step: String,
    pub offset: String,
    pub at: String,
    pub extension: String,
    pub range_expr: Option<Box<Node>>,
    pub step_expr: Option<Box<Node>>,
    pub offset_expr: Option<Box<Node>>,
    pub fill_left: Option<u64>,
    pub fill_right: Option<u64>,
}

impl Node {
    pub fn new(kind: NodeKind, range: SourceRange) -> Self {
        Self {
            id: 0,
            range,
            operator_range: SourceRange::default(),
            gate_range: SourceRange::default(),
            kind,
            text: String::new(),
            float_bits: 0,
            children: Vec::new(),
            labels: None,
            matchers: Vec::new(),
            matching: None,
            is_bool: false,
            group_without: false,
            range_text: String::new(),
            step: String::new(),
            offset: String::new(),
            at: String::new(),
            extension: String::new(),
            range_expr: None,
            step_expr: None,
            offset_expr: None,
            fill_left: None,
            fill_right: None,
        }
    }

    /// Assigns sequential unique IDs across the entire AST.
    pub fn assign_ids(&mut self, next: &mut usize) {
        self.id = *next;
        *next += 1;
        for c in &mut self.children {
            c.assign_ids(next);
        }
        if let Some(e) = &mut self.range_expr {
            e.assign_ids(next);
        }
        if let Some(e) = &mut self.step_expr {
            e.assign_ids(next);
        }
        if let Some(e) = &mut self.offset_expr {
            e.assign_ids(next);
        }
    }

    pub fn walk(&self, visit: &mut impl FnMut(&Node) -> bool) {
        if !visit(self) {
            return;
        }
        for c in &self.children {
            c.walk(visit);
        }
        if let Some(e) = &self.range_expr {
            e.walk(visit);
        }
        if let Some(e) = &self.step_expr {
            e.walk(visit);
        }
        if let Some(e) = &self.offset_expr {
            e.walk(visit);
        }
    }
}

/// Type-checked expression tree bound to a resolved pinned profile identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypedExpr {
    pub node: Node,
    pub value_type: ValueType,
    pub float_bits: u64,
    pub overload_id: String,
    pub profile_id: String,
    pub profile_identity: String,
    pub feature_set_id: String,
    pub children: Vec<TypedExpr>,
}

pub fn is_promql_identifier(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    for (i, c) in s.chars().enumerate() {
        let ok = c == '_' || c == ':' || c.is_ascii_alphabetic() || (i > 0 && c.is_ascii_digit());
        if !ok {
            return false;
        }
    }
    true
}

fn quote_promql(s: &str) -> String {
    if s.starts_with('\u{E0FF}') {
        let bytes = crate::promql::lex::decode_raw_bytes_lossless(s);
        let mut out = String::with_capacity(bytes.len() + 8);
        out.push('"');
        let mut i = 0;
        while i < bytes.len() {
            match std::str::from_utf8(&bytes[i..]) {
                Ok(valid) => {
                    let q = sp_gofmt::quote(valid).replace('\u{FFFD}', "\\ufffd");
                    out.push_str(&q[1..q.len() - 1]);
                    break;
                }
                Err(err) => {
                    let good = err.valid_up_to();
                    if good > 0 {
                        let valid = std::str::from_utf8(&bytes[i..i + good]).unwrap_or("");
                        let q = sp_gofmt::quote(valid).replace('\u{FFFD}', "\\ufffd");
                        out.push_str(&q[1..q.len() - 1]);
                        i += good;
                    }
                    let bad_len = err.error_len().unwrap_or(bytes.len() - i);
                    for &b in &bytes[i..i + bad_len] {
                        use std::fmt::Write;
                        let _ = write!(out, "\\x{b:02x}");
                    }
                    i += bad_len;
                }
            }
        }
        out.push('"');
        return out;
    }
    sp_gofmt::quote(s).replace('\u{FFFD}', "\\ufffd")
}

fn format_label(s: &str) -> String {
    if is_promql_identifier(s) && !s.contains(':') {
        s.to_owned()
    } else {
        quote_promql(s)
    }
}

fn format_labels(xs: &[String]) -> String {
    xs.iter()
        .map(|x| format_label(x))
        .collect::<Vec<_>>()
        .join(", ")
}

fn literal_text(bits: u64) -> String {
    let f = f64::from_bits(bits);
    if f.is_infinite() && f.is_sign_positive() {
        return "Inf".to_owned();
    }
    sp_gofmt::format_float(f, b'g', -1, 64)
}

/// Formats a PromQL AST preserving explicit parentheses and adding parentheses around binary operands.
pub fn format_expr(n: &Node) -> String {
    let mut s = match n.kind {
        NodeKind::Number => {
            if !n.range_text.is_empty() {
                n.range_text.clone()
            } else {
                literal_text(n.float_bits)
            }
        }
        NodeKind::String => quote_promql(&n.text),
        NodeKind::Selector => {
            let mut head = n.text.clone();
            let mut ms = Vec::new();
            if !head.is_empty() && !is_promql_identifier(&head) {
                ms.push(quote_promql(&head));
                head.clear();
            }
            for m in &n.matchers {
                ms.push(format!(
                    "{}{}{}",
                    format_label(&m.name),
                    m.op,
                    quote_promql(&m.value)
                ));
            }
            if !ms.is_empty() || head.is_empty() {
                head.push('{');
                head.push_str(&ms.join(", "));
                head.push('}');
            }
            head
        }
        NodeKind::Paren => format!("({})", format_expr(&n.children[0])),
        NodeKind::Unary => {
            let inner = format_expr(&n.children[0]);
            if n.children[0].kind == NodeKind::Binary {
                format!("{}({inner})", n.text)
            } else {
                format!("{}{inner}", n.text)
            }
        }
        NodeKind::Call | NodeKind::DurationCall | NodeKind::Aggregate => {
            let args: Vec<String> = n.children.iter().map(format_expr).collect();
            let mut out = n.text.clone();
            if n.kind == NodeKind::Aggregate
                && let Some(ls) = &n.labels
            {
                let group = if n.group_without { "without" } else { "by" };
                out.push_str(&format!(" {group} ({})", format_labels(ls)));
            }
            out.push('(');
            out.push_str(&args.join(", "));
            out.push(')');
            out
        }
        NodeKind::Binary => {
            let mut left = format_expr(&n.children[0]);
            let mut right = format_expr(&n.children[1]);
            if n.children[0].kind == NodeKind::Binary {
                left = format!("({left})");
            }
            if n.children[1].kind == NodeKind::Binary {
                right = format!("({right})");
            }
            let mut out = format!("{left} {}", n.text);
            if n.is_bool {
                out.push_str(" bool");
            }
            if let Some(m) = &n.matching {
                let mode = if m.on { "on" } else { "ignoring" };
                out.push_str(&format!(" {mode} ({})", format_labels(&m.labels)));
                if !m.cardinality.is_empty() {
                    out.push(' ');
                    out.push_str(&m.cardinality);
                    if !m.include.is_empty() {
                        out.push_str(&format!(" ({})", format_labels(&m.include)));
                    }
                }
            }
            if let Some(fl) = n.fill_left {
                out.push_str(&format!(" fill_left({})", literal_text(fl)));
            }
            if let Some(fr) = n.fill_right {
                out.push_str(&format!(" fill_right({})", literal_text(fr)));
            }
            out.push(' ');
            out.push_str(&right);
            out
        }
        NodeKind::Range | NodeKind::Subquery => {
            let mut inner = format_expr(&n.children[0]);
            if n.kind == NodeKind::Subquery && n.children[0].kind == NodeKind::Binary {
                inner = format!("({inner})");
            }
            let mut out = format!("{inner}[{}", n.range_text);
            if n.kind == NodeKind::Subquery {
                out.push(':');
                out.push_str(&n.step);
            }
            out.push(']');
            out
        }
        NodeKind::Invalid => String::new(),
    };
    if !n.offset.is_empty() {
        s.push_str(" offset ");
        s.push_str(&n.offset);
    }
    if !n.at.is_empty() {
        s.push_str(" @ ");
        s.push_str(&n.at);
    }
    if !n.extension.is_empty() {
        s.push(' ');
        s.push_str(&n.extension);
    }
    s
}
