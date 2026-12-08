// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Private artifacts, VLQ source maps, sandboxed symbolication, session replay,
//! profile assembly, and trace critical-path analysis (`plan5` Wave 2).

#![forbid(unsafe_code)]

pub mod artifacts;
pub mod profiles;
pub mod replays;
pub mod sourcemap;
pub mod symbolicate;
pub mod traces;

/// Crate marker name.
pub const CRATE_NAME: &str = "sp-artifacts";
