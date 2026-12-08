// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Owned LogQL 3.5.2 abstract syntax tree and pipeline entry types (`D8-2`, `D8-4`, `R00-3`).

use sp_model::{Id, Label};

use crate::syntax::{LanguageError, SourceRange};

/// Typed field value carried on a log entry for template execution.
#[derive(Clone, Debug, PartialEq)]
pub enum Scalar {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    String(String),
    Bytes(Vec<u8>),
}

/// Sentinel non-zero ID used only by `PipelineEntry::default()`.
pub(crate) fn placeholder_id() -> Id {
    Id::from_bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).expect("nonzero")
}

/// LogQL static value type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LogqlType {
    Logs,
    Range,
    Vector,
    Scalar,
    String,
}

impl LogqlType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Logs => "streams",
            Self::Range => "range",
            Self::Vector => "vector",
            Self::Scalar => "scalar",
            Self::String => "string",
        }
    }
}

/// Owned LogQL expression AST node.
#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Literal {
        span: SourceRange,
        value: f64,
    },
    StringLit {
        span: SourceRange,
        value: String,
    },
    Log(LogExpr),
    Range(Box<RangeExpr>),
    Unary {
        span: SourceRange,
        op: String,
        expr: Box<Expr>,
    },
    Binary {
        span: SourceRange,
        op: String,
        left: Box<Expr>,
        right: Box<Expr>,
        matching: VectorMatching,
        return_bool: bool,
    },
    Call(CallExpr),
    Variants(Box<VariantsExpr>),
}

impl Expr {
    pub fn span(&self) -> SourceRange {
        match self {
            Self::Literal { span, .. }
            | Self::StringLit { span, .. }
            | Self::Unary { span, .. }
            | Self::Binary { span, .. } => *span,
            Self::Log(n) => n.span,
            Self::Range(n) => n.span,
            Self::Call(n) => n.span,
            Self::Variants(n) => n.span,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct LogExpr {
    pub span: SourceRange,
    pub matchers: Vec<Matcher>,
    pub stages: Vec<Stage>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RangeExpr {
    pub span: SourceRange,
    pub log: LogExpr,
    pub interval: i64,
    pub offset: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CallExpr {
    pub span: SourceRange,
    pub name: String,
    pub args: Vec<Expr>,
    pub grouping: Option<Vec<String>>,
    pub without: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct VariantsExpr {
    pub span: SourceRange,
    pub variants: Vec<Expr>,
    pub range: RangeExpr,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VectorMatching {
    pub on: bool,
    pub labels: Option<Vec<String>>,
    pub cardinality: String,
    pub include: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Matcher {
    pub name: String,
    pub op: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineFilter {
    pub op: String,
    pub value: String,
    pub ip: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extraction {
    pub name: String,
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assignment {
    pub name: String,
    pub value: String,
    pub rename: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LabelPredicate {
    pub op: String,
    pub name: String,
    pub text: String,
    pub value_type: String,
    pub number: f64,
    pub left: Option<Box<LabelPredicate>>,
    pub right: Option<Box<LabelPredicate>>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Stage {
    pub span: SourceRange,
    pub head: SourceRange,
    pub kind: String,
    pub lines: Vec<LineFilter>,
    pub extractions: Vec<Extraction>,
    pub pattern: String,
    pub strict: bool,
    pub keep_empty: bool,
    pub filter: Option<LabelPredicate>,
    pub assignments: Vec<Assignment>,
    pub labels: Vec<Matcher>,
    pub unwrap_label: String,
    pub conversion: String,
}

impl Stage {
    pub fn new(kind: &str) -> Self {
        Self {
            span: SourceRange::default(),
            head: SourceRange::default(),
            kind: kind.to_string(),
            lines: Vec::new(),
            extractions: Vec::new(),
            pattern: String::new(),
            strict: false,
            keep_empty: false,
            filter: None,
            assignments: Vec::new(),
            labels: Vec::new(),
            unwrap_label: String::new(),
            conversion: String::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TypedExpr {
    pub expr: Expr,
    pub value_type: LogqlType,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TypedField {
    pub name: String,
    pub value: Scalar,
}

/// Query-owned mutable log entry initialized from an immutable admission-rendered log line (`D8-5`).
#[derive(Clone, Debug, PartialEq)]
pub struct PipelineEntry {
    pub timestamp: i64,
    pub id: Id,
    pub source: Id,
    pub multiplicity: u64,
    pub line: String,
    pub stream_labels: Vec<Label>,
    pub structured_metadata: Vec<Label>,
    pub parsed_labels: Vec<Label>,
    pub fields: Vec<TypedField>,
    pub(crate) language_error: String,
    pub(crate) language_error_details: String,
    pub(crate) base_stream: Option<Vec<Label>>,
}

impl Default for PipelineEntry {
    fn default() -> Self {
        let id = placeholder_id();
        Self {
            timestamp: 0,
            id,
            source: id,
            multiplicity: 0,
            line: String::new(),
            stream_labels: Vec::new(),
            structured_metadata: Vec::new(),
            parsed_labels: Vec::new(),
            fields: Vec::new(),
            language_error: String::new(),
            language_error_details: String::new(),
            base_stream: None,
        }
    }
}

/// Result of running a LogQL pipeline on one admitted log row.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PipelineResult {
    pub entry: PipelineEntry,
    pub labels: Vec<Label>,
    pub original_stream_labels: Vec<Label>,
    pub original_structured_metadata: Vec<Label>,
    pub retained: bool,
    pub unwrapped: Option<f64>,
    pub bytes: i64,
}

pub(crate) fn language_error(category: &str, message: &str, range: SourceRange) -> LanguageError {
    let cat = if category == "parse" {
        "syntax"
    } else {
        category
    };
    let code = match cat {
        "syntax" => "syntax.unexpected-token",
        "profile" => "profile.unknown",
        _ => "type.expression-invalid",
    };
    LanguageError::new(code, cat, range, message)
}

pub(crate) fn language_error_code(
    code: &str,
    category: &str,
    message: &str,
    range: SourceRange,
) -> LanguageError {
    LanguageError::new(code, category, range, message)
}

pub(crate) fn is_valid_label_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    for (i, &c) in bytes.iter().enumerate() {
        let ok = c == b'_'
            || c.is_ascii_lowercase()
            || c.is_ascii_uppercase()
            || (i > 0 && c.is_ascii_digit());
        if !ok {
            return false;
        }
    }
    true
}

pub(crate) fn set_sorted_label(labels: &mut Vec<Label>, name: &str, value: String) {
    let mut at = labels.len();
    for (i, l) in labels.iter_mut().enumerate() {
        if l.name == name {
            l.value = value;
            return;
        }
        if l.name.as_str() > name {
            at = i;
            break;
        }
    }
    labels.insert(
        at,
        Label {
            name: name.to_string(),
            value,
        },
    );
}

pub(crate) fn remove_sorted_label(labels: &mut Vec<Label>, name: &str) {
    if let Some(pos) = labels.iter().position(|l| l.name == name) {
        labels.remove(pos);
    }
}
