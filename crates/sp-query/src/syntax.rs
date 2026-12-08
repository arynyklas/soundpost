// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Owned source ranges, safe diagnostics, and structured language/evaluation errors
//! (`plan4` Task 4.3, obligations `C06-1`, `D8-1`, `D8-2`).

use core::fmt;
use serde::{Deserialize, Serialize};
use sp_model::Fault;

/// Half-open source range with zero-based UTF-8 byte offsets and Unicode scalar (rune) offsets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SourceRange {
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_rune: usize,
    pub end_rune: usize,
}

impl SourceRange {
    /// Constructs a half-open range over `source` from byte offsets `[start, end)`.
    pub fn from_bytes(source: &str, start: usize, end: usize) -> Self {
        let len = source.len();
        let s = start.min(len);
        let e = end.min(len).max(s);
        let s = floor_char_boundary(source, s);
        let e = floor_char_boundary(source, e);
        let start_rune = source[..s].chars().count();
        let end_rune = start_rune + source[s..e].chars().count();
        Self {
            start_byte: s,
            end_byte: e,
            start_rune,
            end_rune,
        }
    }

    pub const fn is_empty(&self) -> bool {
        self.start_byte == 0 && self.end_byte == 0 && self.start_rune == 0 && self.end_rune == 0
    }
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Safe static diagnostic / evaluation annotation. Never carries raw query text or telemetry data.
///
/// `key` is the internal de-duplication identity matching pinned engine annotation merging;
/// it is never serialized on the wire.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Diagnostic {
    pub category: String,
    pub range: SourceRange,
    pub safe_message: String,
    #[serde(skip)]
    pub key: String,
}

impl Diagnostic {
    pub fn new(
        category: impl Into<String>,
        range: SourceRange,
        safe_message: impl Into<String>,
    ) -> Self {
        Self {
            category: category.into(),
            range,
            safe_message: safe_message.into(),
            key: String::new(),
        }
    }
}

/// Owned structured language error raised by PromQL or LogQL parsing, typechecking, planning, or evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanguageError {
    pub code: String,
    pub category: String,
    pub range: SourceRange,
    pub safe_message: String,
}

impl LanguageError {
    pub fn new(
        code: impl Into<String>,
        category: impl Into<String>,
        range: SourceRange,
        safe_message: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            category: category.into(),
            range,
            safe_message: safe_message.into(),
        }
    }
}

impl fmt::Display for LanguageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.category, self.safe_message)
    }
}

impl std::error::Error for LanguageError {}

/// Unified error type across query parsing, planning, scanning, and evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueryError {
    Language(LanguageError),
    Fault(Fault),
    Profile(String),
    MetricPipeline { category: String, engine_set: bool },
}

impl QueryError {
    pub fn language(
        code: impl Into<String>,
        category: impl Into<String>,
        range: SourceRange,
        msg: impl Into<String>,
    ) -> Self {
        Self::Language(LanguageError::new(code, category, range, msg))
    }

    pub fn fault(f: Fault) -> Self {
        Self::Fault(f)
    }

    pub fn profile(msg: impl Into<String>) -> Self {
        Self::Profile(msg.into())
    }
}

impl From<LanguageError> for QueryError {
    fn from(e: LanguageError) -> Self {
        Self::Language(e)
    }
}

impl From<Fault> for QueryError {
    fn from(f: Fault) -> Self {
        Self::Fault(f)
    }
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Language(e) => write!(f, "{e}"),
            Self::Fault(fault) => write!(f, "{fault}"),
            Self::Profile(msg) => write!(f, "profile: {msg}"),
            Self::MetricPipeline { category, .. } => {
                write!(f, "LogQL metric input contains pipeline error: {category}")
            }
        }
    }
}

impl std::error::Error for QueryError {}
