// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! PromQL 3.1.0 `FoldQuirk`, invalid-UTF8 byte-level `LiteralSet`, compiled `Regexp`,
//! and per-query bounded `ExecuteScope`.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, OnceLock};

use crate::exec::{
    ExecError, expand_bytes, find_all_submatch_bytes, is_match_bytes, pikevm_exec,
    replace_all_bytes, replace_all_literal_bytes,
};
use crate::prog::Program;
use crate::syntax::{Expr, Flags, SyntaxError, parse, parse_bytes};
use crate::unicode::{Edition, equal_fold_bytes};

/// Matching mode: unanchored search (`Compile`) or anchored whole-label (`CompileLabel`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    Search,
    Label,
}

/// Errors returned by [`Regexp`] compilation or [`ExecuteScope`] operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegexError {
    Syntax(SyntaxError),
    BudgetExceeded,
    Cancelled,
    WrongScope,
    InvalidLimits,
}

impl fmt::Display for RegexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(e) => e.fmt(f),
            Self::BudgetExceeded => f.write_str("query regex budget exhausted"),
            Self::Cancelled => f.write_str("query regex execution cancelled"),
            Self::WrongScope => f.write_str("compiled regex belongs to a different query scope"),
            Self::InvalidLimits => f.write_str("invalid query regex limits"),
        }
    }
}

impl std::error::Error for RegexError {}

impl From<SyntaxError> for RegexError {
    fn from(e: SyntaxError) -> Self {
        Self::Syntax(e)
    }
}

impl From<ExecError> for RegexError {
    fn from(e: ExecError) -> Self {
        match e {
            ExecError::Cancelled => Self::Cancelled,
        }
    }
}

/// Prometheus 3.1.0 `FastRegexMatcher` fast-path quirk (`fold_quirk`) for
/// `(?i)lit.*`, `(?i)lit.+`, `.*(?i)lit`, and `.+(?i)lit`.
///
/// Compares a byte slice of `literal.len()` with `strings.EqualFold`, so a fold-equivalent
/// rune of different UTF-8 byte length (e.g. Kelvin sign U+212A vs `k`) fails this fast path
/// during label selector matching while captures/replacements still use the compiled NFA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoldQuirk {
    pub literal: Vec<u8>,
    pub leading: bool,
    pub non_empty: bool,
}

impl FoldQuirk {
    /// Detects the 3.1.0 `fold_quirk` shape in a simplified `Perl | DotNL` AST.
    pub fn detect(tree: &Expr) -> Option<Self> {
        let Expr::Concat(subs) = tree else {
            return None;
        };
        if subs.len() != 2 {
            return None;
        }
        let (lit, rem, leading) = match &subs[0] {
            Expr::Literal { .. } => (&subs[0], &subs[1], true),
            _ => (&subs[1], &subs[0], false),
        };
        let Expr::Literal {
            chars,
            fold_case: true,
        } = lit
        else {
            return None;
        };
        let non_empty = match rem {
            Expr::Star { sub, .. } if matches!(sub.as_ref(), Expr::AnyChar) => false,
            Expr::Plus { sub, .. } if matches!(sub.as_ref(), Expr::AnyChar) => true,
            _ => return None,
        };
        let mut literal = Vec::new();
        for &r in chars {
            let ch = char::from_u32(r).unwrap_or('\u{FFFD}');
            let mut buf = [0u8; 4];
            literal.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
        Some(Self {
            literal,
            leading,
            non_empty,
        })
    }

    /// Evaluates the 3.1.0 byte-sliced `EqualFold` selector fast path.
    pub fn is_match_bytes(&self, input: &[u8]) -> bool {
        let n = self.literal.len();
        if input.len() < n {
            return false;
        }
        let (head, rest) = if self.leading {
            (&input[..n], &input[n..])
        } else {
            (&input[input.len() - n..], &input[..input.len() - n])
        };
        equal_fold_bytes(Edition::Go123, head, &self.literal)
            && (!self.non_empty || !rest.is_empty())
    }
}

/// Byte-level literal-alternative matcher for invalid-UTF8 PromQL label matchers.
///
/// PromQL 3.1.0 and 3.13.5 match `|`-separated metacharacter-free label patterns by raw byte
/// equality without invoking the UTF-8 regex parser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiteralSet {
    alternatives: Vec<Vec<u8>>,
}

const REGEX_META: &[u8] = br"\.+*?()|[]{}^$";

impl LiteralSet {
    /// Splits `pattern` on `|` and returns `Some(LiteralSet)` if every alternative is free
    /// of regexp metacharacters.
    pub fn try_from_bytes(pattern: &[u8]) -> Option<Self> {
        let mut alternatives = Vec::new();
        for alt in pattern.split(|&b| b == b'|') {
            if alt.iter().any(|b| REGEX_META.contains(b)) {
                return None;
            }
            alternatives.push(alt.to_vec());
        }
        Some(Self { alternatives })
    }

    pub fn is_match_bytes(&self, input: &[u8]) -> bool {
        self.alternatives.iter().any(|alt| alt.as_slice() == input)
    }

    pub fn program_units(&self) -> u64 {
        let mut n = 1u64;
        for alt in &self.alternatives {
            n = n.saturating_add(alt.len() as u64 + 1);
        }
        n
    }

    pub fn alternatives(&self) -> &[Vec<u8>] {
        &self.alternatives
    }
}

#[derive(Clone, Debug)]
enum Engine {
    Nfa(Program),
    Literal(LiteralSet),
}

/// Immutable compiled regular expression with edition-accurate semantics.
#[derive(Clone, Debug)]
pub struct Regexp {
    edition: Edition,
    mode: Mode,
    pattern: Vec<u8>,
    engine: Engine,
    fold_quirk: Option<FoldQuirk>,
    longest: bool,
    units: u64,
    scope_id: Option<u64>,
}

impl Regexp {
    /// Compiles an unanchored search regex (`Go regexp.Compile`) for `edition`.
    pub fn compile(edition: Edition, pattern: &str) -> Result<Self, RegexError> {
        Self::compile_bytes(edition, pattern.as_bytes(), Mode::Search)
    }

    /// Compiles an anchored whole-label regex (`Perl | DotNL` + `Simplify` + `^(?s:...)$`)
    /// with PromQL `LiteralSet` and 3.1.0 `FoldQuirk` parity.
    pub fn compile_label(edition: Edition, pattern: &str) -> Result<Self, RegexError> {
        Self::compile_bytes(edition, pattern.as_bytes(), Mode::Label)
    }

    /// Compiles from raw bytes (accepting invalid UTF-8 only for PromQL `Go123`/`Go126`
    /// metacharacter-free `LiteralSet` label matchers).
    pub fn compile_bytes(edition: Edition, pattern: &[u8], mode: Mode) -> Result<Self, RegexError> {
        if mode == Mode::Label
            && matches!(edition, Edition::Go123 | Edition::Go126)
            && std::str::from_utf8(pattern).is_err()
            && let Some(set) = LiteralSet::try_from_bytes(pattern)
        {
            let units = set.program_units();
            return Ok(Self {
                edition,
                mode,
                pattern: pattern.to_vec(),
                engine: Engine::Literal(set),
                fold_quirk: None,
                longest: false,
                units,
                scope_id: None,
            });
        }

        let (prog, fold_quirk) = match mode {
            Mode::Search => {
                let parsed = parse_bytes(edition, pattern, Flags::PERL)?;
                let simplified = parsed.root.simplify();
                let prog = Program::compile(edition, &simplified, parsed.num_cap, parsed.cap_names);
                (prog, None)
            }
            Mode::Label => {
                let parsed = parse_bytes(edition, pattern, Flags::PERL_DOT_NL)?;
                let simplified = parsed.root.simplify();
                let fold = if edition == Edition::Go123 {
                    FoldQuirk::detect(&simplified)
                } else {
                    None
                };
                let wrapped = format!("^(?s:{})$", simplified.to_pattern_string());
                let reparsed = parse(edition, &wrapped, Flags::PERL)?;
                let resimplified = reparsed.root.simplify();
                let prog =
                    Program::compile(edition, &resimplified, reparsed.num_cap, reparsed.cap_names);
                (prog, fold)
            }
        };

        let units = prog.units;
        Ok(Self {
            edition,
            mode,
            pattern: pattern.to_vec(),
            engine: Engine::Nfa(prog),
            fold_quirk,
            longest: false,
            units,
            scope_id: None,
        })
    }

    /// Returns a copy configured for leftmost-longest matching (`Regexp.Longest`).
    pub fn with_longest(mut self) -> Self {
        self.longest = true;
        self
    }

    pub fn edition(&self) -> Edition {
        self.edition
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn pattern_bytes(&self) -> &[u8] {
        &self.pattern
    }

    pub fn pattern_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.pattern).ok()
    }

    pub fn program_units(&self) -> u64 {
        self.units
    }

    pub fn num_subexp(&self) -> usize {
        match &self.engine {
            Engine::Nfa(p) => (p.num_cap / 2).saturating_sub(1),
            Engine::Literal(_) => 0,
        }
    }

    pub fn capture_slots(&self) -> usize {
        match &self.engine {
            Engine::Nfa(p) => p.num_cap,
            Engine::Literal(_) => 2,
        }
    }

    pub fn subexp_names(&self) -> &[String] {
        static LITERAL_NAMES: OnceLock<[String; 1]> = OnceLock::new();
        match &self.engine {
            Engine::Nfa(p) => &p.subexp_names,
            Engine::Literal(_) => LITERAL_NAMES.get_or_init(|| [String::new()]),
        }
    }

    pub fn has_fold_quirk(&self) -> bool {
        self.fold_quirk.is_some()
    }

    pub fn is_literal_set(&self) -> bool {
        matches!(self.engine, Engine::Literal(_))
    }

    pub fn is_match(&self, input: &str) -> bool {
        self.is_match_bytes(input.as_bytes())
    }

    pub fn is_match_bytes(&self, input: &[u8]) -> bool {
        if let Some(ref fq) = self.fold_quirk {
            return fq.is_match_bytes(input);
        }
        match &self.engine {
            Engine::Literal(set) => set.is_match_bytes(input),
            Engine::Nfa(p) => is_match_bytes(p, input, None).unwrap_or(false),
        }
    }

    pub fn find_submatch_index(&self, input: &str) -> Option<Vec<isize>> {
        self.find_submatch_index_bytes(input.as_bytes())
    }

    pub fn find_submatch_index_bytes(&self, input: &[u8]) -> Option<Vec<isize>> {
        match &self.engine {
            Engine::Literal(set) => {
                if set.is_match_bytes(input) {
                    Some(vec![0, input.len() as isize])
                } else {
                    None
                }
            }
            Engine::Nfa(p) => pikevm_exec(p, input, 0, p.num_cap, self.longest, None)
                .ok()
                .flatten(),
        }
    }

    pub fn find_all_submatch_index(&self, input: &str, limit: isize) -> Vec<Vec<isize>> {
        self.find_all_submatch_index_bytes(input.as_bytes(), limit)
    }

    pub fn find_all_submatch_index_bytes(&self, input: &[u8], limit: isize) -> Vec<Vec<isize>> {
        if limit == 0 {
            return Vec::new();
        }
        match &self.engine {
            Engine::Literal(set) => {
                if set.is_match_bytes(input) {
                    vec![vec![0, input.len() as isize]]
                } else {
                    Vec::new()
                }
            }
            Engine::Nfa(p) => {
                find_all_submatch_bytes(p, input, limit, self.longest, None).unwrap_or_default()
            }
        }
    }

    pub fn replace_all(&self, input: &str, replacement: &str) -> String {
        let bytes = self.replace_all_bytes(input.as_bytes(), replacement.as_bytes());
        String::from_utf8_lossy(&bytes).into_owned()
    }

    pub fn replace_all_bytes(&self, input: &[u8], replacement: &[u8]) -> Vec<u8> {
        match &self.engine {
            Engine::Literal(_) => input.to_vec(),
            Engine::Nfa(p) => replace_all_bytes(p, input, replacement, self.longest, None)
                .unwrap_or_else(|_| input.to_vec()),
        }
    }

    pub fn replace_all_literal(&self, input: &str, replacement: &str) -> String {
        let bytes = self.replace_all_literal_bytes(input.as_bytes(), replacement.as_bytes());
        String::from_utf8_lossy(&bytes).into_owned()
    }

    pub fn replace_all_literal_bytes(&self, input: &[u8], replacement: &[u8]) -> Vec<u8> {
        match &self.engine {
            Engine::Literal(_) => input.to_vec(),
            Engine::Nfa(p) => replace_all_literal_bytes(p, input, replacement, self.longest, None)
                .unwrap_or_else(|_| input.to_vec()),
        }
    }
}

/// Operational per-query regex budget limits matching `internal/query/regexcompat/scope.go`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub cache_entries: usize,
    pub cache_pattern_bytes: u64,
    pub program_units: u64,
    pub pattern_bytes: u64,
    pub input_bytes: u64,
    pub work: u64,
    pub matches: usize,
    pub output_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            cache_entries: 128,
            cache_pattern_bytes: 1 << 20,
            program_units: 1_000_000,
            pattern_bytes: 16_384,
            input_bytes: 16 << 20,
            work: 100_000_000,
            matches: 100_000,
            output_bytes: 16 << 20,
        }
    }
}

impl Limits {
    fn is_valid(&self) -> bool {
        self.cache_entries > 0
            && self.cache_pattern_bytes > 0
            && self.program_units > 0
            && self.pattern_bytes > 0
            && self.input_bytes > 0
            && self.work > 0
            && self.matches > 0
            && self.output_bytes > 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    pattern: Vec<u8>,
    mode: Mode,
}

/// Per-query execution scope enforcing compiled-regex cache caps, work step budgets,
/// output bounds, and cooperative cancellation (pure sans-IO).
pub struct ExecuteScope {
    id: u64,
    edition: Edition,
    limits: Limits,
    cache: HashMap<CacheKey, Arc<Regexp>>,
    pattern_bytes: u64,
    program_units: u64,
    remaining_work: u64,
    cancelled: bool,
}

static NEXT_SCOPE_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl ExecuteScope {
    /// Creates a new per-query [`ExecuteScope`] bound to `edition` and `limits`.
    pub fn new(edition: Edition, limits: Limits) -> Result<Self, RegexError> {
        if !limits.is_valid() {
            return Err(RegexError::InvalidLimits);
        }
        let id = NEXT_SCOPE_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(Self {
            id,
            edition,
            limits,
            cache: HashMap::new(),
            pattern_bytes: 0,
            program_units: 0,
            remaining_work: limits.work,
            cancelled: false,
        })
    }

    /// Marks this scope cancelled so all subsequent or in-flight operations fail closed.
    pub fn cancel(&mut self) {
        self.cancelled = true;
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    pub fn remaining_work(&self) -> u64 {
        self.remaining_work
    }

    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    fn check_cancel(&self, external: Option<&dyn Fn() -> bool>) -> Result<(), RegexError> {
        if self.cancelled || external.is_some_and(|f| f()) {
            return Err(RegexError::Cancelled);
        }
        Ok(())
    }

    fn charge(&mut self, units: u64) -> Result<(), RegexError> {
        if units > self.remaining_work {
            return Err(RegexError::BudgetExceeded);
        }
        self.remaining_work -= units;
        Ok(())
    }

    /// Compiles or returns a cached [`Regexp`] within this query scope.
    pub fn compile(
        &mut self,
        pattern: &str,
        mode: Mode,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<Arc<Regexp>, RegexError> {
        self.compile_bytes(pattern.as_bytes(), mode, cancel)
    }

    /// Byte-slice variant of [`Self::compile`].
    pub fn compile_bytes(
        &mut self,
        pattern: &[u8],
        mode: Mode,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<Arc<Regexp>, RegexError> {
        self.check_cancel(cancel)?;
        let key = CacheKey {
            pattern: pattern.to_vec(),
            mode,
        };
        if let Some(re) = self.cache.get(&key) {
            return Ok(Arc::clone(re));
        }

        let size = pattern.len() as u64;
        if size > self.limits.pattern_bytes
            || self.cache.len() >= self.limits.cache_entries
            || size > self.limits.cache_pattern_bytes - self.pattern_bytes
        {
            return Err(RegexError::BudgetExceeded);
        }
        let cost = size
            .checked_add(1)
            .and_then(|n| n.checked_mul(1000))
            .ok_or(RegexError::BudgetExceeded)?;
        self.charge(cost)?;

        let mut re = Regexp::compile_bytes(self.edition, pattern, mode)?;
        self.check_cancel(cancel)?;
        if re.units > self.limits.program_units - self.program_units {
            return Err(RegexError::BudgetExceeded);
        }
        re.scope_id = Some(self.id);
        let arc = Arc::new(re);
        self.pattern_bytes += size;
        self.program_units += arc.units;
        self.cache.insert(key, Arc::clone(&arc));
        Ok(arc)
    }

    fn admit(
        &mut self,
        re: &Regexp,
        input: &[u8],
        scans: u64,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<(), RegexError> {
        self.check_cancel(cancel)?;
        if re.scope_id != Some(self.id) {
            return Err(RegexError::WrongScope);
        }
        if (input.len() as u64) > self.limits.input_bytes {
            return Err(RegexError::BudgetExceeded);
        }
        let cost = (input.len() as u64)
            .checked_add(1)
            .and_then(|n| n.checked_mul(re.units))
            .and_then(|n| n.checked_mul(scans))
            .ok_or(RegexError::BudgetExceeded)?;
        self.charge(cost)
    }

    pub fn is_match(
        &mut self,
        re: &Regexp,
        input: &str,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<bool, RegexError> {
        self.is_match_bytes(re, input.as_bytes(), cancel)
    }

    pub fn is_match_bytes(
        &mut self,
        re: &Regexp,
        input: &[u8],
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<bool, RegexError> {
        self.admit(re, input, 1, cancel)?;
        if let Some(ref fq) = re.fold_quirk {
            return Ok(fq.is_match_bytes(input));
        }
        match &re.engine {
            Engine::Literal(set) => Ok(set.is_match_bytes(input)),
            Engine::Nfa(p) => Ok(is_match_bytes(p, input, cancel)?),
        }
    }

    pub fn find_submatch_index(
        &mut self,
        re: &Regexp,
        input: &str,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<Option<Vec<isize>>, RegexError> {
        self.find_submatch_index_bytes(re, input.as_bytes(), cancel)
    }

    pub fn find_submatch_index_bytes(
        &mut self,
        re: &Regexp,
        input: &[u8],
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<Option<Vec<isize>>, RegexError> {
        self.admit(re, input, 1, cancel)?;
        if (re.capture_slots() as u64) > self.limits.output_bytes / 8 {
            return Err(RegexError::BudgetExceeded);
        }
        match &re.engine {
            Engine::Literal(set) => {
                if set.is_match_bytes(input) {
                    Ok(Some(vec![0, input.len() as isize]))
                } else {
                    Ok(None)
                }
            }
            Engine::Nfa(p) => Ok(pikevm_exec(p, input, 0, p.num_cap, re.longest, cancel)?),
        }
    }

    pub fn find_all_submatch_index(
        &mut self,
        re: &Regexp,
        input: &str,
        limit: isize,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<Vec<Vec<isize>>, RegexError> {
        self.find_all_submatch_index_bytes(re, input.as_bytes(), limit, cancel)
    }

    pub fn find_all_submatch_index_bytes(
        &mut self,
        re: &Regexp,
        input: &[u8],
        limit: isize,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<Vec<Vec<isize>>, RegexError> {
        self.admit(re, input, 0, cancel)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let slots = re.capture_slots();
        if (slots as u64) > self.limits.output_bytes / 8 {
            return Err(RegexError::BudgetExceeded);
        }
        let mut out = Vec::new();
        let mut pos = 0usize;
        let mut last_end = -1isize;
        while pos <= input.len() && (limit < 0 || (out.len() as isize) < limit) {
            self.admit(re, input, 1, cancel)?;
            let m = match &re.engine {
                Engine::Literal(set) => {
                    if pos == 0 && set.is_match_bytes(input) {
                        Some(vec![0, input.len() as isize])
                    } else {
                        None
                    }
                }
                Engine::Nfa(p) => pikevm_exec(p, input, pos, p.num_cap, re.longest, cancel)?,
            };
            let Some(m) = m else {
                break;
            };
            let end = m[1] as usize;
            let accept;
            if end == pos {
                accept = m[0] != last_end;
                if pos == input.len() {
                    pos += 1;
                } else {
                    let (_, w) = crate::unicode::decode_rune_bytes(&input[pos..]);
                    pos += w.max(1);
                }
            } else {
                accept = true;
                pos = end;
            }
            last_end = end as isize;
            if accept {
                if out.len() >= self.limits.matches {
                    return Err(RegexError::BudgetExceeded);
                }
                let bytes = ((out.len() + 1) as u64)
                    .checked_mul((m.len() as u64).saturating_mul(8))
                    .ok_or(RegexError::BudgetExceeded)?;
                if bytes > self.limits.output_bytes {
                    return Err(RegexError::BudgetExceeded);
                }
                out.push(m);
            }
        }
        Ok(out)
    }

    pub fn replace_all(
        &mut self,
        re: &Regexp,
        input: &str,
        replacement: &str,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<String, RegexError> {
        let b =
            self.replace_all_bytes(re, input.as_bytes(), replacement.as_bytes(), false, cancel)?;
        Ok(String::from_utf8_lossy(&b).into_owned())
    }

    pub fn replace_all_literal(
        &mut self,
        re: &Regexp,
        input: &str,
        replacement: &str,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<String, RegexError> {
        let b =
            self.replace_all_bytes(re, input.as_bytes(), replacement.as_bytes(), true, cancel)?;
        Ok(String::from_utf8_lossy(&b).into_owned())
    }

    pub fn replace_all_bytes(
        &mut self,
        re: &Regexp,
        input: &[u8],
        replacement: &[u8],
        literal: bool,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<Vec<u8>, RegexError> {
        self.admit(re, input, 0, cancel)?;
        if (replacement.len() as u64) > self.limits.output_bytes {
            return Err(RegexError::BudgetExceeded);
        }
        if matches!(re.engine, Engine::Literal(_)) {
            if (input.len() as u64) > self.limits.output_bytes {
                return Err(RegexError::BudgetExceeded);
            }
            return Ok(input.to_vec());
        }
        let matches = self.find_all_submatch_index_bytes(re, input, -1, cancel)?;
        if matches.is_empty() {
            if (input.len() as u64) > self.limits.output_bytes {
                return Err(RegexError::BudgetExceeded);
            }
            return Ok(input.to_vec());
        }
        let per = (input.len() as u64)
            .checked_add(1)
            .and_then(|a| a.checked_mul((replacement.len() as u64).checked_add(1)?))
            .ok_or(RegexError::BudgetExceeded)?;
        let expanded = per
            .checked_mul(matches.len() as u64)
            .ok_or(RegexError::BudgetExceeded)?;
        if expanded > self.limits.output_bytes
            || (input.len() as u64) > self.limits.output_bytes - expanded
        {
            return Err(RegexError::BudgetExceeded);
        }

        let mut dst = Vec::with_capacity(input.len());
        let mut end = 0usize;
        for m in matches {
            self.check_cancel(cancel)?;
            dst.extend_from_slice(&input[end..m[0] as usize]);
            if literal {
                dst.extend_from_slice(replacement);
            } else {
                expand_bytes(
                    re.edition,
                    re.subexp_names(),
                    &mut dst,
                    replacement,
                    input,
                    &m,
                );
            }
            end = m[1] as usize;
        }
        dst.extend_from_slice(&input[end..]);
        self.check_cancel(cancel)?;
        Ok(dst)
    }
}
