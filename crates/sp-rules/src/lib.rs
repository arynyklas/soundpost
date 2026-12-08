// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Owned sans-IO rule evaluation, alert state machine, recording-batch derivation,
//! fenced `(rule, version, at)` commit, bounded per-project scheduler, and conditions
//! reducer (`plan4` Task 4.7, obligations `C07-6`, `D7.2-12`, `D8-8`, `O108-1`).

#![forbid(unsafe_code)]

pub mod commit;
pub mod conditions;
pub mod evaluator;
pub mod recording;
pub mod reducer;
pub mod scheduler;
pub mod types;

pub use commit::{Fencer, InMemoryRuleStore, RuleStore, StaticFencer};
pub use conditions::{
    ConditionEventInput, ConditionFreshness, ConditionObservation, ConditionPhase,
    ConditionSeverityClass, ConditionState, join_condition, map_severity_class, observe_condition,
    reduce_condition,
};
pub use evaluator::{Evidence, EvidenceChecker, NoopEvidenceChecker, RuleEvaluator};
pub use recording::{
    RecordingBatch, RecordingRecord, RuleIntentKind, RuleOutboxIntent, build_recording_batches,
    to_outbox_intents,
};
pub use reducer::{merge_cursors, reduce};
pub use scheduler::{
    DEFAULT_MAX_BACKFILL, GridPlan, ProjectWorkerPool, RuleScheduler, RunReport, WorkerLimits,
    WorkerSlot, plan_grid,
};
pub use types::{
    AlertPhase, ConditionIntent, EvalMode, EvalOutcome, EvalRef, Evaluation, FenceToken,
    MissedInterval, MissingData, RecordedSample, RecordingIntent, RecordingProducer, ReplayWindow,
    Rule, RuleHealth, RuleKind, RuleState, SeriesState, Transition, derive_id, series_key,
    valid_severity,
};

/// Crate marker version for workspace wiring.
pub const CRATE_NAME: &str = "sp-rules";
