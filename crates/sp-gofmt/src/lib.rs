// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Owned sans-IO Go 1.24 `strconv`/`fmt`, Go 1.27 `portablemath`, duration, and
//! time layout formatting/parsing primitives (`plan4` Task 4.2, obligation `D8-2`).

#![forbid(unsafe_code)]

pub mod duration;
pub mod go_fmt;
mod is_print_table;
pub mod portablemath;
pub mod strconv;
pub mod time_fmt;

pub use duration::{ParseDurationError, format_duration, parse_duration};
pub use go_fmt::{FmtValue, sprint, sprintf, sprintln};
pub use portablemath::{
    abs, acos, acosh, asin, asinh, atan, atan2, atanh, cbrt, ceil, copysign, cos, cosh, exp, exp2,
    expm1, floor, frexp, go_nan, hypot, is_inf, is_nan, ldexp, log, log1p, log2, log10, max_f64,
    min_f64, mod_f64, modf, pow, pow10, round, round_to_even, signbit, sin, sinh, sqrt, tan, tanh,
    trunc,
};
pub use strconv::{
    NumError, NumErrorKind, append_float, can_backquote, format_float, format_int, format_uint,
    is_print, parse_float, parse_float_go, parse_int, parse_uint, quote, quote_rune,
    quote_rune_to_ascii, quote_to_ascii,
};
pub use time_fmt::{
    ParseTimeError, ParsedTime, ZonedTime, civil_from_days, days_from_civil, format_time_go_string,
    format_time_layout, parse_time_layout, zoned_from_unix,
};

/// Crate marker version for Wave 0 workspace wiring.
pub const CRATE_NAME: &str = "sp-gofmt";
