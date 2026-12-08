// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Go `text/template` compatible error classification and bounded-limit failures.

use std::fmt;

/// Execution phase where a template failure occurred.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TemplatePhase {
    Configuration,
    Parse,
    Execution,
}

impl TemplatePhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::Parse => "parse",
            Self::Execution => "execution",
        }
    }
}

/// Fixed semantic failure-origin code matching `internal/query/logql/templates_errors.go`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SemanticCode {
    Configuration,
    Parse,
    Arity,
    ArgumentType,
    HelperCall,
    FieldMethod,
    Execution,
    Limit,
    Cancelled,
}

impl SemanticCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Configuration => "template.configuration",
            Self::Parse => "template.parse",
            Self::Arity => "template.arity",
            Self::ArgumentType => "template.argument-type",
            Self::HelperCall => "template.helper-call",
            Self::FieldMethod => "template.field-method",
            Self::Execution => "template.execution",
            Self::Limit => "template.limit",
            Self::Cancelled => "template.cancelled",
        }
    }

    /// Classifies an execution failure origin message identically to Go `templateFailureCode`.
    pub fn classify_reason(reason: &str) -> Self {
        if reason.starts_with("wrong number of args for ") {
            return Self::Arity;
        }
        if reason.starts_with("expected ")
            || reason.starts_with("cannot assign nil")
            || reason.starts_with("wrong type for value")
            || reason.starts_with("invalid value; expected")
            || reason.starts_with("can't handle ")
            || reason.ends_with("overflows int")
        {
            return Self::ArgumentType;
        }
        if reason.starts_with("error calling ") {
            return Self::HelperCall;
        }
        if reason.starts_with("nil pointer evaluating")
            || reason.starts_with("can't evaluate field")
            || reason.contains("unexported field")
            || reason.starts_with("invalid function signature")
            || reason.starts_with("function ")
            || reason.contains("method but has arguments")
            || reason.starts_with("can't give argument")
        {
            return Self::FieldMethod;
        }
        Self::Execution
    }
}

/// Error returned by template compilation or execution.
///
/// `Display` always renders safe diagnostic text without leaking user data;
/// `language_detail()` carries the Go-compatible detail string for authorized query labels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateError {
    phase: TemplatePhase,
    code: SemanticCode,
    language_detail: String,
    limit_resource: Option<&'static str>,
}

impl TemplateError {
    pub fn configuration(detail: impl Into<String>) -> Self {
        Self {
            phase: TemplatePhase::Configuration,
            code: SemanticCode::Configuration,
            language_detail: detail.into(),
            limit_resource: None,
        }
    }

    pub fn parse(name: &str, line: usize, reason: impl Into<String>) -> Self {
        let r = reason.into();
        Self {
            phase: TemplatePhase::Parse,
            code: SemanticCode::Parse,
            language_detail: format!("template: {name}:{line}: {r}"),
            limit_resource: None,
        }
    }

    pub fn execution(
        template_name: &str,
        line: usize,
        col: usize,
        expr: &str,
        reason: impl Into<String>,
    ) -> Self {
        let r = reason.into();
        let code = SemanticCode::classify_reason(&r);
        let detail = if expr.is_empty() {
            format!("template: {template_name}: {r}")
        } else {
            format!(
                "template: {template_name}:{line}:{col}: executing {template_name:?} at <{expr}>: {r}"
            )
        };
        Self {
            phase: TemplatePhase::Execution,
            code,
            language_detail: detail,
            limit_resource: None,
        }
    }

    pub fn limit(resource: &'static str) -> Self {
        Self {
            phase: TemplatePhase::Execution,
            code: SemanticCode::Limit,
            language_detail: format!("LogQL template {resource} limit exceeded"),
            limit_resource: Some(resource),
        }
    }

    pub fn cancelled() -> Self {
        Self {
            phase: TemplatePhase::Execution,
            code: SemanticCode::Cancelled,
            language_detail: "LogQL template execution cancelled".to_string(),
            limit_resource: None,
        }
    }

    pub fn phase(&self) -> TemplatePhase {
        self.phase
    }

    pub fn semantic_code(&self) -> SemanticCode {
        self.code
    }

    pub fn semantic_code_str(&self) -> &'static str {
        self.code.as_str()
    }

    pub fn language_detail(&self) -> &str {
        &self.language_detail
    }

    pub fn is_limit(&self) -> bool {
        self.limit_resource.is_some()
    }

    pub fn limit_resource(&self) -> Option<&'static str> {
        self.limit_resource
    }
}

impl fmt::Display for TemplateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(res) = self.limit_resource {
            write!(f, "LogQL template {res} limit exceeded")
        } else if self.code == SemanticCode::Cancelled {
            f.write_str("LogQL template execution cancelled")
        } else {
            write!(f, "LogQL template {} failed", self.phase.as_str())
        }
    }
}

impl std::error::Error for TemplateError {}
