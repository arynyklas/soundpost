// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Owned sans-IO linear-time RE2 / Go `regexp` compatible regular-expression engine
//! supporting all 3 pinned Go editions (`Go123` / `promql-3.1.0`, `Go124` / `logql-3.5.2`,
//! `Go126` / `promql-3.13.5`) (`plan4` Task 4.2, obligations `D8-2`, `R00-3`).

#![forbid(unsafe_code)]

mod exec;
mod prog;
pub mod scope;
pub mod syntax;
pub mod unicode;
mod unicode_data;

pub use scope::{ExecuteScope, FoldQuirk, Limits, LiteralSet, Mode, RegexError, Regexp};
pub use syntax::{ErrorCode, Flags, SyntaxError};
pub use unicode::{
    Edition, decode_rune_bytes, equal_fold_bytes, is_digit, is_letter, is_print, is_space,
    map_bytes_utf8, simple_fold, to_lower, to_lower_rune, to_title, to_title_rune, to_upper,
    to_upper_rune,
};

/// Crate marker version for Wave 0 workspace wiring.
pub const CRATE_NAME: &str = "sp-goregex";

/// Compiles an unanchored search regex for `edition`.
pub fn compile(edition: Edition, pattern: &str) -> Result<Regexp, RegexError> {
    Regexp::compile(edition, pattern)
}

/// Compiles an anchored whole-label regex (`Perl | DotNL` + `Simplify` + `^(?s:...)$`)
/// with `LiteralSet` and `promql-3.1.0` `FoldQuirk` semantics.
pub fn compile_label(edition: Edition, pattern: &str) -> Result<Regexp, RegexError> {
    Regexp::compile_label(edition, pattern)
}

/// Compiles an anchored whole-label regex from arbitrary bytes (supporting invalid UTF-8
/// literal alternatives in `Go123` and `Go126`).
pub fn compile_label_bytes(edition: Edition, pattern: &[u8]) -> Result<Regexp, RegexError> {
    Regexp::compile_bytes(edition, pattern, Mode::Label)
}
