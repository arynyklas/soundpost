// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Metric and log scan traits, compiled regex/equality label matcher sets, and
//! project-local in-memory sources (`plan4` Tasks 4.4–4.6, obligations `C06-1`, `D8-5`).

use sp_goregex::{
    Edition, ErrorCode, ExecuteScope, Flags, LiteralSet, Mode, RegexError, Regexp, SyntaxError,
    syntax::{Expr, parse_bytes},
};
use sp_model::{Cause, Cursor, Fault, Id, Label};

/// Checks Go `regexp/syntax`'s recursive `repeatIsValid(re, 1000)` bound so nested repeats
/// such as `(a{1000}){1000}` fail closed during parsing before NFA expansion.
fn repeat_is_valid(expr: &Expr, limit: i32) -> bool {
    let mut n = limit;
    if let Expr::Repeat { min, max, .. } = *expr {
        let m = if max == 0 {
            return true;
        } else if max < 0 {
            min
        } else {
            max
        };
        if m > n {
            return false;
        }
        if m > 0 {
            n /= m;
        }
    }
    match expr {
        Expr::EmptyMatch
        | Expr::NoMatch
        | Expr::Literal { .. }
        | Expr::CharClass(_)
        | Expr::AnyCharNotNL
        | Expr::AnyChar
        | Expr::Empty(_) => true,
        Expr::Capture { sub, .. }
        | Expr::Star { sub, .. }
        | Expr::Plus { sub, .. }
        | Expr::Quest { sub, .. }
        | Expr::Repeat { sub, .. } => repeat_is_valid(sub, n),
        Expr::Concat(subs) | Expr::Alternate(subs) => subs.iter().all(|s| repeat_is_valid(s, n)),
    }
}

fn check_all_repeats(expr: &Expr) -> bool {
    if let Expr::Repeat { min, max, .. } = *expr
        && (min >= 2 || max >= 2)
        && !repeat_is_valid(expr, 1000)
    {
        return false;
    }
    match expr {
        Expr::EmptyMatch
        | Expr::NoMatch
        | Expr::Literal { .. }
        | Expr::CharClass(_)
        | Expr::AnyCharNotNL
        | Expr::AnyChar
        | Expr::Empty(_) => true,
        Expr::Capture { sub, .. }
        | Expr::Star { sub, .. }
        | Expr::Plus { sub, .. }
        | Expr::Quest { sub, .. }
        | Expr::Repeat { sub, .. } => check_all_repeats(sub),
        Expr::Concat(subs) | Expr::Alternate(subs) => subs.iter().all(check_all_repeats),
    }
}

/// Compiles a Go-compatible regex while enforcing Go's recursive nested-repeat size bound
/// (`repeatIsValid(..., 1000)`), preventing both syntax divergence and exponential NFA blowup.
pub fn compile_checked_regex(
    edition: Edition,
    pattern: &[u8],
    mode: Mode,
) -> Result<Regexp, RegexError> {
    let is_invalid_utf8_literal_set = mode == Mode::Label
        && matches!(edition, Edition::Go123 | Edition::Go126)
        && core::str::from_utf8(pattern).is_err()
        && LiteralSet::try_from_bytes(pattern).is_some();
    if !is_invalid_utf8_literal_set {
        let flags = match mode {
            Mode::Search => Flags::PERL,
            Mode::Label => Flags::PERL_DOT_NL,
        };
        let parsed = parse_bytes(edition, pattern, flags)?;
        if !check_all_repeats(&parsed.root) {
            return Err(RegexError::Syntax(SyntaxError {
                code: ErrorCode::InvalidRepeatSize,
                expr: String::from_utf8_lossy(pattern).into_owned(),
            }));
        }
    }
    Regexp::compile_bytes(edition, pattern, mode)
}

use crate::profile::Profile;
use crate::syntax::{QueryError, SourceRange};
use crate::value::{LogEntry, Series, get_label};

/// Label matcher operator (`=`, `!=`, `=~`, `!~`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MatchOp {
    Eq,
    Neq,
    RegexEq,
    RegexNeq,
}

impl MatchOp {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "=" => Some(Self::Eq),
            "!=" => Some(Self::Neq),
            "=~" => Some(Self::RegexEq),
            "!~" => Some(Self::RegexNeq),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "=",
            Self::Neq => "!=",
            Self::RegexEq => "=~",
            Self::RegexNeq => "!~",
        }
    }
}

/// One label matcher predicate.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LabelMatcher {
    pub name: String,
    pub op: MatchOp,
    pub value: String,
}

/// Compiled matcher set using `sp-goregex` in the profile's pinned Go edition.
pub struct CompiledMatcherSet {
    matchers: Vec<CompiledMatcher>,
}

enum CompiledMatcher {
    Eq {
        name: String,
        value: String,
    },
    Neq {
        name: String,
        value: String,
    },
    Regex {
        name: String,
        re: Regexp,
        negated: bool,
    },
}

impl CompiledMatcherSet {
    pub fn compile(profile: &Profile, matchers: &[LabelMatcher]) -> Result<Self, QueryError> {
        let edition = profile.regex_edition()?;
        let mut out = Vec::with_capacity(matchers.len());
        for m in matchers {
            match m.op {
                MatchOp::Eq => out.push(CompiledMatcher::Eq {
                    name: m.name.clone(),
                    value: m.value.clone(),
                }),
                MatchOp::Neq => out.push(CompiledMatcher::Neq {
                    name: m.name.clone(),
                    value: m.value.clone(),
                }),
                MatchOp::RegexEq | MatchOp::RegexNeq => {
                    let pat_bytes = crate::promql::lex::decode_raw_bytes_lossless(&m.value);
                    let re =
                        compile_checked_regex(edition, &pat_bytes, Mode::Label).map_err(|_| {
                            QueryError::language(
                                "matcher.invalid-regex",
                                "syntax",
                                SourceRange::default(),
                                "invalid regular expression",
                            )
                        })?;
                    out.push(CompiledMatcher::Regex {
                        name: m.name.clone(),
                        re,
                        negated: m.op == MatchOp::RegexNeq,
                    });
                }
            }
        }
        Ok(Self { matchers: out })
    }

    pub fn matches(&self, labels: &[Label], scope: &mut ExecuteScope) -> Result<bool, QueryError> {
        for m in &self.matchers {
            match m {
                CompiledMatcher::Eq { name, value } => {
                    if get_label(labels, name) != value {
                        return Ok(false);
                    }
                }
                CompiledMatcher::Neq { name, value } => {
                    if get_label(labels, name) == value {
                        return Ok(false);
                    }
                }
                CompiledMatcher::Regex { name, re, negated } => {
                    let val = get_label(labels, name);
                    if scope.is_cancelled() {
                        return Err(QueryError::fault(Fault::from(Cause::Cancelled)));
                    }
                    let matched = re.is_match_bytes(val.as_bytes());
                    if (*negated && matched) || (!*negated && !matched) {
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    }
}

/// Request sent to a `MetricSource`. Timestamps are half-open `[start_ns, end_ns)`.
#[derive(Clone, Debug)]
pub struct MetricSelection {
    pub start_ns: i64,
    pub end_ns: i64,
    pub matchers: Vec<LabelMatcher>,
    pub profile: Profile,
}

/// Iterator over scanned metric series.
pub trait MetricIterator {
    fn next_series(&mut self) -> Result<Option<Series>, QueryError>;
    fn partial(&self) -> bool;
    fn watermarks(&self) -> &[Cursor];
}

/// Project-local metric data source.
pub trait MetricSource {
    fn project_id(&self) -> Id;
    fn select(&self, req: &MetricSelection) -> Result<Box<dyn MetricIterator + '_>, QueryError>;
}

/// In-memory project-local metric source (for conformance, simulation, and tests).
#[derive(Clone, Debug)]
pub struct MemoryMetricSource {
    pub project: Id,
    pub series: Vec<Series>,
    pub partial: bool,
    pub watermarks: Vec<Cursor>,
}

impl MemoryMetricSource {
    pub fn new(project: Id, series: Vec<Series>) -> Self {
        Self {
            project,
            series,
            partial: false,
            watermarks: Vec::new(),
        }
    }
}

struct MemoryMetricIter<'a> {
    series: &'a [Series],
    pos: usize,
    start_ns: i64,
    end_ns: i64,
    partial: bool,
    watermarks: &'a [Cursor],
}

impl MetricIterator for MemoryMetricIter<'_> {
    fn next_series(&mut self) -> Result<Option<Series>, QueryError> {
        while self.pos < self.series.len() {
            let s = &self.series[self.pos];
            self.pos += 1;
            let samples: Vec<_> = s
                .samples
                .iter()
                .filter(|p| p.time_ns >= self.start_ns && p.time_ns < self.end_ns)
                .cloned()
                .collect();
            if samples.is_empty() {
                continue;
            }
            return Ok(Some(Series {
                project: s.project,
                labels: s.labels.clone(),
                samples,
                drop_name: false,
            }));
        }
        Ok(None)
    }

    fn partial(&self) -> bool {
        self.partial
    }

    fn watermarks(&self) -> &[Cursor] {
        self.watermarks
    }
}

impl MetricSource for MemoryMetricSource {
    fn project_id(&self) -> Id {
        self.project
    }

    fn select(&self, req: &MetricSelection) -> Result<Box<dyn MetricIterator + '_>, QueryError> {
        Ok(Box::new(MemoryMetricIter {
            series: &self.series,
            pos: 0,
            start_ns: req.start_ns,
            end_ns: req.end_ns,
            partial: self.partial,
            watermarks: &self.watermarks,
        }))
    }
}

/// Request sent to a `LogSource`. Timestamps are half-open `[start_ns, end_ns)`.
#[derive(Clone, Debug)]
pub struct LogSelection {
    pub start_ns: i64,
    pub end_ns: i64,
    pub matchers: Vec<LabelMatcher>,
    pub backward: bool,
    pub profile: Profile,
}

/// Iterator over scanned project-local log entries.
pub trait LogIterator {
    fn next_log(&mut self) -> Result<Option<LogEntry>, QueryError>;
    fn partial(&self) -> bool;
    fn watermarks(&self) -> &[Cursor];
}

/// Project-local log data source.
pub trait LogSource {
    fn project_id(&self) -> Id;
    fn select(&self, req: &LogSelection) -> Result<Box<dyn LogIterator + '_>, QueryError>;
}

/// In-memory project-local log source.
#[derive(Clone, Debug)]
pub struct MemoryLogSource {
    pub project: Id,
    pub logs: Vec<LogEntry>,
    pub partial: bool,
    pub watermarks: Vec<Cursor>,
}

impl MemoryLogSource {
    pub fn new(project: Id, logs: Vec<LogEntry>) -> Self {
        Self {
            project,
            logs,
            partial: false,
            watermarks: Vec::new(),
        }
    }
}

struct MemoryLogIter<'a> {
    logs: Vec<LogEntry>,
    pos: usize,
    partial: bool,
    watermarks: &'a [Cursor],
}

impl LogIterator for MemoryLogIter<'_> {
    fn next_log(&mut self) -> Result<Option<LogEntry>, QueryError> {
        if self.pos < self.logs.len() {
            let entry = self.logs[self.pos].clone();
            self.pos += 1;
            Ok(Some(entry))
        } else {
            Ok(None)
        }
    }

    fn partial(&self) -> bool {
        self.partial
    }

    fn watermarks(&self) -> &[Cursor] {
        self.watermarks
    }
}

impl LogSource for MemoryLogSource {
    fn project_id(&self) -> Id {
        self.project
    }

    fn select(&self, req: &LogSelection) -> Result<Box<dyn LogIterator + '_>, QueryError> {
        let mut logs: Vec<LogEntry> = self
            .logs
            .iter()
            .filter(|l| l.timestamp_ns >= req.start_ns && l.timestamp_ns < req.end_ns)
            .cloned()
            .collect();
        if req.backward {
            logs.sort_by_key(|l| std::cmp::Reverse(l.timestamp_ns));
        } else {
            logs.sort_by_key(|l| l.timestamp_ns);
        }
        Ok(Box::new(MemoryLogIter {
            logs,
            pos: 0,
            partial: self.partial,
            watermarks: &self.watermarks,
        }))
    }
}
