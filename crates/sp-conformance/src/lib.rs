// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Query conformance verification, content-locked manifest & SHA-256 enforcement,
//! semantic comparator (exact series order + `count_values` `unordered_vector` multiset
//! `O71-1` + error-family mapping `C06-4`/`D8-9`), offline native-observation replay
//! (`O63-1`: always labelled native, never replacing OCI release-gate rows), real
//! persisted-path smoke (`sp-storage` + `sp-control`), real Rust `queryinput` corpus
//! normalization, and full isolated OCI differential phase execution (`plan4` Task 4.8).

#![forbid(unsafe_code)]

pub mod compare;
pub mod manifest;
pub mod normalize;
pub mod oracle;
pub mod phases;
pub mod replay;
pub mod smoke;

pub use compare::{
    ConfigurationObservation, ConfigurationScenario, DiagnosticWire, EvaluationAnnotation,
    EvaluationCase, EvaluationError, EvaluationObservation, EvaluationSample, EvaluationSeries,
    HistogramWire, LanguageErrorWire, LogQLCase, LogQLCaseExpected, LogQLClock, LogQLEntry,
    LogQLError, LogQLObservation, LogQLPipeline, LogQLValue, Mismatch, OracleIdentity,
    OrderingFreedom, SemanticResult, ValueWire, compare, compare_configuration, compare_evaluation,
    compare_evaluation_case, compare_logql, validate_unordered_vector,
};
pub use manifest::{
    Artifact, ConfigurationOracle, ContentIdentity, GateDomains, InventorySummary, Obligation,
    ObligationLedger, ReleaseCaseFile, ReleaseCaseManifest, ReleasePolicy, SourceLock,
    SourceProfile, expected_commit, load_inventory, read_json, read_locked_bytes, read_locked_json,
    sha256_hex, validate_source_lock,
};
pub use normalize::{NormalizeReport, NormalizeRow, run_normalize};
pub use oracle::{
    AdapterInput, IDENTITY_BASIS_CONTENT, ObservationProvenance, OracleRun, OracleSuiteReport,
    ReleaseConfig, ReleaseReport, SourceAuditReport, audit_source_archive, build_oci_run_args,
    evaluate_release_gate, resolve_oracle_image, run_oracle, run_oracle_sanity_suite,
    serve_adapter,
};
pub use phases::{
    ConfigurationCaseComparison, ConfigurationPhaseReport, ConfigurationScenarioComparison,
    EvaluationCaseComparison, EvaluationPhaseReport, LogQLCaseComparison, LogQLPhaseReport,
    OwnedSyntaxObservation, ReferenceSyntaxObservation, ReleasePhaseFileSummary,
    ReleasePhasesReport, ReleaseRowFailure, SyntaxCaseComparison, SyntaxPhaseReport,
    load_locked_registry, run_logql_phase, run_promql_configuration_phase,
    run_promql_evaluation_phase, run_promql_syntax_phase, run_release_phases,
};
pub use replay::{
    ReplayFailure, ReplayReport, SyntaxRangeObservation, observe_owned_configuration,
    observe_owned_evaluation, observe_owned_logql, observe_owned_syntax,
    replay_configuration_observations, replay_logql_interval_observations,
    replay_logql_observations, replay_logql_shard_gating_observations,
    replay_logql_shard_replica_observations, replay_logql_template_zone_observations,
    replay_promql_extended_histogram_observations, replay_promql_observations,
    replay_promql_syntax_ranges,
};
pub use smoke::{SmokeReport, run_smoke, run_smoke_with_root};

/// Crate marker version for workspace wiring.
pub const CRATE_NAME: &str = "sp-conformance";
