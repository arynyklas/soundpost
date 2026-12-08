// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Soundpost CLI library module (`plan3` Task 3.8).

#![forbid(unsafe_code)]

pub mod cli;

pub use cli::{CliError, FlagParser, VERSION, dispatch, parse_go_duration};
