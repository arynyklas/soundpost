// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Owned sans-IO query subsystem (`sp-query`): versioned language profiles (`D8-1`, `R04-1`),
//! exact nanosecond & Go/Prometheus NaN-bit value arithmetic with approved native histogram
//! bounds (`O6-2`, `C06-1`), full PromQL 3.1.0 & 3.13.5 engine + configuration resolver
//! (`D8-2`, `D8-3`, `O29-1`, `R00-1`), independently authored LogQL 3.5.2 engine (`D8-4`, `D8-5`,
//! `O22-1`, `R00-3`), fair admission scheduler (`O106-1`, `D13-5`), scoped cache (`D4-7`, `O51-1`),
//! and authorized query/discover/exemplars/format/live operations (`O24-1`, `O25-1`).

#![forbid(unsafe_code)]

pub mod cache;
pub mod logql;
pub mod ops;
pub mod profile;
pub mod promql;
pub mod scan;
pub mod scheduler;
pub mod syntax;
pub mod value;

/// Crate marker version for workspace wiring.
pub const CRATE_NAME: &str = "sp-query";
