// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Complete owned PromQL engine covering `promql-prometheus-3.1.0` and `promql-prometheus-3.13.5`
//! plus Prometheus configuration-phase resolution (`plan4` Tasks 4.3–4.4, obligations `D8-1`,
//! `D8-2`, `D8-3`, `O6-2`, `O29-1`, `O71-1`, `R00-1`, `R04-1`).

pub mod ast;
pub mod config;
pub mod eval;
pub mod functions;
pub mod histogram;
pub mod lex;
pub mod parse;
pub mod signatures;
pub mod time;

pub use ast::{Matcher, Node, NodeKind, TypedExpr, ValueType, VectorMatching, format_expr};
pub use config::{
    PrometheusConfigError, PrometheusConfigProfile, PrometheusGlobalSettings, PrometheusLimits,
    PrometheusScrapeJob, PrometheusScrapeResolution, resolve_prometheus_scrape_config,
};
pub use eval::{evaluate, evaluate_mode, sample_units};
pub use parse::parse;
pub use signatures::{Plan, QueryOptions, QueryStatistics, StepStatistics, build_plan, check};
pub use time::evaluation_grid;
