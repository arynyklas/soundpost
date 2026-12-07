// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Owned sans-IO Go `text/template` compatible lexer, parser, and bounded evaluator
//! with pinned LogQL function whitelist, `sp-gofmt` formatting, `sp-goregex` bounded
//! matching, and `sp-model::timezone` pinned zone handling (`plan4` Task 4.2,
//! obligations `D8-2`, `R00-3`).

#![forbid(unsafe_code)]

pub mod error;
pub mod exec;
pub mod funcs;
pub mod lexer;
pub mod parser;
pub mod value;

pub use error::{SemanticCode, TemplateError, TemplatePhase};
pub use exec::{Template, TemplateInput, TemplateLimits, TemplateRuntime};
pub use funcs::FuncSet;
pub use value::{TemplateTime, Value};

/// Crate marker version for Wave 0 workspace wiring.
pub const CRATE_NAME: &str = "sp-gotemplate";
