// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Independently authored LogQL 3.5.2 lexer, parser, typechecker, planner, pipeline,
//! bounded O(limit) k-way merge, and metric/log evaluator (`D8-2`, `D8-4`, `D8-5`, `O22-1`, `R00-3`).

pub mod ast;
pub mod filters;
pub mod labels;
pub mod lex;
pub mod metric;
pub mod order;
pub mod parse;
pub mod parsers;
pub mod pipeline;
pub mod plan;
pub mod range;
pub mod typecheck;

pub use ast::{
    Assignment, CallExpr, Expr, Extraction, LabelPredicate, LineFilter, LogExpr, LogqlType,
    Matcher, PipelineEntry, PipelineResult, RangeExpr, Stage, TypedExpr, TypedField, VariantsExpr,
    VectorMatching,
};
pub use labels::{combined_labels, label_string};
pub use metric::{evaluate, evaluate_logs, evaluate_logs_interval, evaluate_mode};
pub use order::{EntryIterator, LogOrder, OrderedLogs, merge_logs};
pub use parse::parse;
pub use pipeline::{run_log_row, run_pipeline};
pub use plan::{PipelinePlan, Plan, build_plan};
pub use range::{Frame, MAX_ACCUMULATOR_REPETITIONS, RangePlan, evaluate_range};
pub use typecheck::{check, shard_aggregation_gates};
