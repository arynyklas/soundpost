// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Differential HTTPS test runner and discrepancy reporter comparing frozen Go reference
//! responses against Rust Soundpost responses.

use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::{DEFAULT_TIMEOUT, DiffClient, DiffRequest, DiffResponse, DiffTarget};
use crate::normalize::{
    ContractViolation, NormalizeConfig, NormalizedBody, NormalizedResponse, normalize_response,
};

/// Sentinel string rendered when a header, JSON key, or array element is absent on one side.
pub const ABSENT: &str = "<absent>";

/// Identifies which server produced an observation or contract violation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    Go,
    Rust,
}

/// A contract violation annotated with the side (`go` or `rust`) that produced it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SideViolation {
    pub side: Side,
    pub violation: ContractViolation,
}

/// An explicit ruling entry matching a known, spec-settled Go-vs-Rust difference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscrepancyRule {
    /// Ruling identifier (for example `"R-44"`, `"R-46"`, `"R-47"`).
    pub ruling_id: String,
    /// Discrepancy ledger ID (for example `"X-http-1"`).
    pub discrepancy_id: String,
    /// Exact case name, `"*"` for any case, or `"prefix*"` for prefix match.
    pub case_pattern: String,
    /// Exact field path (e.g. `"status"`, `"header:retry-after"`, `"body.latched_domains"`),
    /// `"*"` for any field, or `"prefix*"`.
    pub field_pattern: String,
    /// Optional fault `body.code` guard: when `Some`, both normalized JSON bodies must carry this
    /// exact `code` string so a fault-specific ruling (like `R-44` for `corrupt`) can never mask
    /// a regression on another fault code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault_code: Option<String>,
    /// Optional exact match guard on the normalized Go value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_go: Option<String>,
    /// Optional exact match guard on the normalized Rust value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_rust: Option<String>,
    /// Optional HTTP status code guard on the Go response (e.g. `Some(503)` for `R-46` unready).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_go_status: Option<u16>,
    /// Optional HTTP status code guard on the Rust response (e.g. `Some(503)` for `R-46` unready).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_rust_status: Option<u16>,
    /// Spec reference for `docs/obligations/discrepancies.md`.
    pub spec_text: String,
    /// Exact ruling form per `docs/obligations/README.md` (e.g. `"controller ruling R-46"`).
    pub ruling_text: String,
    /// Obligation ID owning this difference.
    pub obligation: String,
    /// Regression test path (`path::module::name`) citing the obligation.
    pub regression_test: String,
    /// Short explanation of why the difference is ruled.
    pub note: String,
}

impl DiscrepancyRule {
    #[allow(clippy::too_many_arguments)]
    fn matches(
        &self,
        case_name: &str,
        field: &str,
        go_val: &str,
        rust_val: &str,
        go_status: u16,
        rust_status: u16,
        go_fault_code: Option<&str>,
        rust_fault_code: Option<&str>,
    ) -> bool {
        if !pattern_matches(&self.case_pattern, case_name) {
            return false;
        }
        if !pattern_matches(&self.field_pattern, field) {
            return false;
        }
        if let Some(exp_gs) = self.expected_go_status
            && go_status != exp_gs
        {
            return false;
        }
        if let Some(exp_rs) = self.expected_rust_status
            && rust_status != exp_rs
        {
            return false;
        }
        if let Some(required_code) = &self.fault_code
            && (go_fault_code != Some(required_code.as_str())
                || rust_fault_code != Some(required_code.as_str()))
        {
            return false;
        }
        if let Some(exp_go) = &self.expected_go
            && go_val != exp_go
        {
            return false;
        }
        if let Some(exp_rust) = &self.expected_rust
            && rust_val != exp_rust
        {
            return false;
        }
        true
    }
}

/// Built-in Phase 3 controller rulings (`R-44`, `R-46`, `R-47`) from
/// `docs/superpowers/plans/2026-12-04-rust-rewrite-phase3.md`.
pub fn phase3_default_rulings() -> Vec<DiscrepancyRule> {
    vec![
        // R-46: `/readyz` unready (503) response names every latched write domain (`latched_domains`).
        // Guarded to 503 on both sides so a `latched_domains` leak on a 200 OK ready response is
        // NEVER excused by R-46.
        DiscrepancyRule {
            ruling_id: "R-46".to_owned(),
            discrepancy_id: "X-http-readyz-1".to_owned(),
            case_pattern: "readyz*".to_owned(),
            field_pattern: "body.latched_domains".to_owned(),
            fault_code: None,
            expected_go: Some(ABSENT.to_owned()),
            expected_rust: None,
            expected_go_status: Some(503),
            expected_rust_status: Some(503),
            spec_text: "ruling:R-46; ruling:R-27; design#§7.1".to_owned(),
            ruling_text: "controller ruling R-46".to_owned(),
            obligation: "D7.1-15".to_owned(),
            regression_test: "crates/sp-diffref/tests/diffref.rs::ruled_differences_are_classified_and_rendered".to_owned(),
            note: "Rust /readyz unready body includes latched_domains naming every latched write domain (R-46 / D7.1-15)".to_owned(),
        },
        // R-44: `corrupt` -> HTTP 500, retryable:false, no Retry-After (Go answered 503 retryable:true).
        DiscrepancyRule {
            ruling_id: "R-44".to_owned(),
            discrepancy_id: "X-http-corrupt-1".to_owned(),
            case_pattern: "*".to_owned(),
            field_pattern: "status".to_owned(),
            fault_code: Some("corrupt".to_owned()),
            expected_go: Some("503".to_owned()),
            expected_rust: Some("500".to_owned()),
            expected_go_status: None,
            expected_rust_status: None,
            spec_text: "ruling:R-44; contracts#§C01".to_owned(),
            ruling_text: "controller ruling R-44".to_owned(),
            obligation: "P-replay-8".to_owned(),
            regression_test: "crates/sp-diffref/tests/diffref.rs::ruled_differences_are_classified_and_rendered".to_owned(),
            note: "Rust maps corrupt faults to HTTP 500 rather than Go's 503 (R-44)".to_owned(),
        },
        DiscrepancyRule {
            ruling_id: "R-44".to_owned(),
            discrepancy_id: "X-http-corrupt-2".to_owned(),
            case_pattern: "*".to_owned(),
            field_pattern: "body.retryable".to_owned(),
            fault_code: Some("corrupt".to_owned()),
            expected_go: Some("true".to_owned()),
            expected_rust: Some("false".to_owned()),
            expected_go_status: None,
            expected_rust_status: None,
            spec_text: "ruling:R-44; contracts#§C01".to_owned(),
            ruling_text: "controller ruling R-44".to_owned(),
            obligation: "P-replay-8".to_owned(),
            regression_test: "crates/sp-diffref/tests/diffref.rs::ruled_differences_are_classified_and_rendered".to_owned(),
            note: "Rust marks corrupt faults retryable:false (R-44)".to_owned(),
        },
        DiscrepancyRule {
            ruling_id: "R-44".to_owned(),
            discrepancy_id: "X-http-corrupt-3".to_owned(),
            case_pattern: "*".to_owned(),
            field_pattern: "header:retry-after".to_owned(),
            fault_code: Some("corrupt".to_owned()),
            expected_go: None,
            expected_rust: Some(ABSENT.to_owned()),
            expected_go_status: None,
            expected_rust_status: None,
            spec_text: "ruling:R-44; contracts#§C01".to_owned(),
            ruling_text: "controller ruling R-44".to_owned(),
            obligation: "P-replay-8".to_owned(),
            regression_test: "crates/sp-diffref/tests/diffref.rs::ruled_differences_are_classified_and_rendered".to_owned(),
            note: "Rust omits Retry-After on non-retryable corrupt faults (R-44)".to_owned(),
        },
        // R-44: `timeout` -> HTTP 504, retryable:false, no Retry-After.
        DiscrepancyRule {
            ruling_id: "R-44".to_owned(),
            discrepancy_id: "X-http-timeout-1".to_owned(),
            case_pattern: "*".to_owned(),
            field_pattern: "status".to_owned(),
            fault_code: Some("timeout".to_owned()),
            expected_go: Some("503".to_owned()),
            expected_rust: Some("504".to_owned()),
            expected_go_status: None,
            expected_rust_status: None,
            spec_text: "ruling:R-44; contracts#§C01".to_owned(),
            ruling_text: "controller ruling R-44".to_owned(),
            obligation: "P-replay-8".to_owned(),
            regression_test: "crates/sp-diffref/tests/diffref.rs::ruled_differences_are_classified_and_rendered".to_owned(),
            note: "Rust maps timeout faults to HTTP 504 rather than Go's 503 (R-44)".to_owned(),
        },
        DiscrepancyRule {
            ruling_id: "R-44".to_owned(),
            discrepancy_id: "X-http-timeout-2".to_owned(),
            case_pattern: "*".to_owned(),
            field_pattern: "body.retryable".to_owned(),
            fault_code: Some("timeout".to_owned()),
            expected_go: Some("true".to_owned()),
            expected_rust: Some("false".to_owned()),
            expected_go_status: None,
            expected_rust_status: None,
            spec_text: "ruling:R-44; contracts#§C01".to_owned(),
            ruling_text: "controller ruling R-44".to_owned(),
            obligation: "P-replay-8".to_owned(),
            regression_test: "crates/sp-diffref/tests/diffref.rs::ruled_differences_are_classified_and_rendered".to_owned(),
            note: "Rust marks timeout faults retryable:false (R-44)".to_owned(),
        },
        DiscrepancyRule {
            ruling_id: "R-44".to_owned(),
            discrepancy_id: "X-http-timeout-3".to_owned(),
            case_pattern: "*".to_owned(),
            field_pattern: "header:retry-after".to_owned(),
            fault_code: Some("timeout".to_owned()),
            expected_go: None,
            expected_rust: Some(ABSENT.to_owned()),
            expected_go_status: None,
            expected_rust_status: None,
            spec_text: "ruling:R-44; contracts#§C01".to_owned(),
            ruling_text: "controller ruling R-44".to_owned(),
            obligation: "P-replay-8".to_owned(),
            regression_test: "crates/sp-diffref/tests/diffref.rs::ruled_differences_are_classified_and_rendered".to_owned(),
            note: "Rust omits Retry-After on non-retryable timeout faults (R-44)".to_owned(),
        },
        // R-44: `cancelled` -> HTTP 499/503, retryable:false, no Retry-After.
        DiscrepancyRule {
            ruling_id: "R-44".to_owned(),
            discrepancy_id: "X-http-cancelled-1".to_owned(),
            case_pattern: "*".to_owned(),
            field_pattern: "status".to_owned(),
            fault_code: Some("cancelled".to_owned()),
            expected_go: Some("503".to_owned()),
            expected_rust: Some("499".to_owned()),
            expected_go_status: None,
            expected_rust_status: None,
            spec_text: "ruling:R-44; contracts#§C01".to_owned(),
            ruling_text: "controller ruling R-44".to_owned(),
            obligation: "P-replay-8".to_owned(),
            regression_test: "crates/sp-diffref/tests/diffref.rs::ruled_differences_are_classified_and_rendered".to_owned(),
            note: "Rust maps cancelled faults to HTTP 499 rather than Go's 503 (R-44)".to_owned(),
        },
        DiscrepancyRule {
            ruling_id: "R-44".to_owned(),
            discrepancy_id: "X-http-cancelled-2".to_owned(),
            case_pattern: "*".to_owned(),
            field_pattern: "body.retryable".to_owned(),
            fault_code: Some("cancelled".to_owned()),
            expected_go: Some("true".to_owned()),
            expected_rust: Some("false".to_owned()),
            expected_go_status: None,
            expected_rust_status: None,
            spec_text: "ruling:R-44; contracts#§C01".to_owned(),
            ruling_text: "controller ruling R-44".to_owned(),
            obligation: "P-replay-8".to_owned(),
            regression_test: "crates/sp-diffref/tests/diffref.rs::ruled_differences_are_classified_and_rendered".to_owned(),
            note: "Rust marks cancelled faults retryable:false (R-44)".to_owned(),
        },
        DiscrepancyRule {
            ruling_id: "R-44".to_owned(),
            discrepancy_id: "X-http-cancelled-3".to_owned(),
            case_pattern: "*".to_owned(),
            field_pattern: "header:retry-after".to_owned(),
            fault_code: Some("cancelled".to_owned()),
            expected_go: None,
            expected_rust: Some(ABSENT.to_owned()),
            expected_go_status: None,
            expected_rust_status: None,
            spec_text: "ruling:R-44; contracts#§C01".to_owned(),
            ruling_text: "controller ruling R-44".to_owned(),
            obligation: "P-replay-8".to_owned(),
            regression_test: "crates/sp-diffref/tests/diffref.rs::ruled_differences_are_classified_and_rendered".to_owned(),
            note: "Rust omits Retry-After on non-retryable cancelled faults (R-44)".to_owned(),
        },
        // R-47: `/ingest/v1/*` source credential denials return content-free 403 forbidden.
        DiscrepancyRule {
            ruling_id: "R-47".to_owned(),
            discrepancy_id: "X-http-ingest-auth-1".to_owned(),
            case_pattern: "ingest_*".to_owned(),
            field_pattern: "status".to_owned(),
            fault_code: None,
            expected_go: Some("401".to_owned()),
            expected_rust: Some("403".to_owned()),
            expected_go_status: Some(401),
            expected_rust_status: Some(403),
            spec_text: "ruling:R-47; ingestion#L70\"deny with content-free\"".to_owned(),
            ruling_text: "controller ruling R-47".to_owned(),
            obligation: "O109-2".to_owned(),
            regression_test: "crates/sp-diffref/tests/diffref.rs::ruled_differences_are_classified_and_rendered".to_owned(),
            note: "All /ingest/v1/* source credential denials return 403 forbidden (R-47)".to_owned(),
        },
        DiscrepancyRule {
            ruling_id: "R-47".to_owned(),
            discrepancy_id: "X-http-ingest-auth-2".to_owned(),
            case_pattern: "ingest_*".to_owned(),
            field_pattern: "body.code".to_owned(),
            fault_code: None,
            expected_go: Some("\"unauthenticated\"".to_owned()),
            expected_rust: Some("\"forbidden\"".to_owned()),
            expected_go_status: Some(401),
            expected_rust_status: Some(403),
            spec_text: "ruling:R-47; ingestion#L70\"deny with content-free\"".to_owned(),
            ruling_text: "controller ruling R-47".to_owned(),
            obligation: "O109-2".to_owned(),
            regression_test: "crates/sp-diffref/tests/diffref.rs::ruled_differences_are_classified_and_rendered".to_owned(),
            note: "All /ingest/v1/* source credential denials carry fault code forbidden (R-47)".to_owned(),
        },
        DiscrepancyRule {
            ruling_id: "R-47".to_owned(),
            discrepancy_id: "X-http-ingest-auth-3".to_owned(),
            case_pattern: "ingest_*".to_owned(),
            field_pattern: "body.detail".to_owned(),
            fault_code: None,
            expected_go: Some("\"unauthenticated\"".to_owned()),
            expected_rust: Some("\"forbidden\"".to_owned()),
            expected_go_status: Some(401),
            expected_rust_status: Some(403),
            spec_text: "ruling:R-47; ingestion#L70\"deny with content-free\"".to_owned(),
            ruling_text: "controller ruling R-47".to_owned(),
            obligation: "O109-2".to_owned(),
            regression_test: "crates/sp-diffref/tests/diffref.rs::ruled_differences_are_classified_and_rendered".to_owned(),
            note: "All /ingest/v1/* source credential denials carry content-free detail forbidden (R-47)".to_owned(),
        },
        // R-48: Phase 4 (`QueryBackend`, `RulesBackend`) and Phase 5 (`WorkflowBackend`,
        // `ArtifactsBackend`, `ConsoleBackend`) seams return typed HTTP 501 `unsupported` in
        // Phase 3 while the frozen Go reference serves its full handler. Strictly guarded to
        // `phase4_*` / `phase5_*` seam cases where Rust returns 501 so a 501 on any Phase 3
        // route is NEVER excused.
        DiscrepancyRule {
            ruling_id: "R-48".to_owned(),
            discrepancy_id: "X-http-seam-p4-1".to_owned(),
            case_pattern: "phase4_*".to_owned(),
            field_pattern: "*".to_owned(),
            fault_code: None,
            expected_go: None,
            expected_rust: None,
            expected_go_status: None,
            expected_rust_status: Some(501),
            spec_text: "ruling:R-48; plan3#task-3.6".to_owned(),
            ruling_text: "controller ruling R-48".to_owned(),
            obligation: "O109-2".to_owned(),
            regression_test: "crates/sp-diffref/tests/diffref.rs::ruled_differences_are_classified_and_rendered".to_owned(),
            note: "Phase 4 query/rules seams return typed HTTP 501 unsupported until Phase 4 mounts (R-48)".to_owned(),
        },
        DiscrepancyRule {
            ruling_id: "R-48".to_owned(),
            discrepancy_id: "X-http-seam-p5-1".to_owned(),
            case_pattern: "phase5_*".to_owned(),
            field_pattern: "*".to_owned(),
            fault_code: None,
            expected_go: None,
            expected_rust: None,
            expected_go_status: None,
            expected_rust_status: Some(501),
            spec_text: "ruling:R-48; plan3#task-3.6".to_owned(),
            ruling_text: "controller ruling R-48".to_owned(),
            obligation: "O109-2".to_owned(),
            regression_test: "crates/sp-diffref/tests/diffref.rs::ruled_differences_are_classified_and_rendered".to_owned(),
            note: "Phase 5 workflow/artifacts/console seams return typed HTTP 501 unsupported until Phase 5 mounts (R-48)".to_owned(),
        },
    ]
}

/// One classified Go-vs-Rust difference. Ruled differences are always retained in the report
/// and never silently dropped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "classification", rename_all = "snake_case")]
pub enum Difference {
    Ruled {
        ruling_id: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        discrepancy_id: String,
        field: String,
        go_val: String,
        rust_val: String,
        note: String,
    },
    Unruled {
        field: String,
        go_val: String,
        rust_val: String,
    },
}

impl Difference {
    /// Returns `true` when this difference was matched by an explicit ruling.
    pub fn is_ruled(&self) -> bool {
        matches!(self, Difference::Ruled { .. })
    }

    /// Returns `true` when this difference has no matching ruling.
    pub fn is_unruled(&self) -> bool {
        matches!(self, Difference::Unruled { .. })
    }

    /// Field path of this difference.
    pub fn field(&self) -> &str {
        match self {
            Difference::Ruled { field, .. } | Difference::Unruled { field, .. } => field,
        }
    }
}

/// Differential execution outcome for one corpus request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseReport {
    pub name: String,
    pub method: String,
    pub path: String,
    pub go_status: Option<u16>,
    pub rust_status: Option<u16>,
    pub go_elapsed_ms: Option<u64>,
    pub rust_elapsed_ms: Option<u64>,
    pub go_error: Option<String>,
    pub rust_error: Option<String>,
    pub violations: Vec<SideViolation>,
    pub differences: Vec<Difference>,
}

impl CaseReport {
    /// Number of ruled differences recorded for this case.
    pub fn ruled_count(&self) -> usize {
        self.differences.iter().filter(|d| d.is_ruled()).count()
    }

    /// Number of unruled differences recorded for this case.
    pub fn unruled_count(&self) -> usize {
        self.differences.iter().filter(|d| d.is_unruled()).count()
    }

    /// Returns `true` iff there were no transport errors, no contract violations, and no unruled
    /// differences (ruled differences are permitted and explicitly recorded).
    pub fn is_clean(&self) -> bool {
        self.go_error.is_none()
            && self.rust_error.is_none()
            && self.violations.is_empty()
            && self.unruled_count() == 0
    }
}

/// Complete differential run report across all corpus requests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffReport {
    pub go_target: String,
    pub rust_target: String,
    pub total_cases: usize,
    pub identical_cases: usize,
    pub ruled_only_cases: usize,
    pub unruled_cases: usize,
    pub violation_cases: usize,
    pub error_cases: usize,
    pub ruled_differences: usize,
    pub unruled_differences: usize,
    pub contract_violations: usize,
    pub cases: Vec<CaseReport>,
}

impl DiffReport {
    /// Returns `true` iff every case completed without transport errors, contract violations,
    /// or unruled differences.
    pub fn is_clean(&self) -> bool {
        self.unruled_differences == 0 && self.contract_violations == 0 && self.error_cases == 0
    }

    /// Serialize this report to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Differential HTTPS runner comparing a frozen Go reference server and a Rust Soundpost server.
pub struct DiffRunner;

impl DiffRunner {
    /// Execute `corpus` sequentially against `go_target` and `rust_target` over TLS 1.3 HTTPS
    /// using default timeout and strict normalization settings.
    pub async fn run(
        go_target: &DiffTarget,
        rust_target: &DiffTarget,
        corpus: &[DiffRequest],
        ruled_allowlist: &[DiscrepancyRule],
    ) -> DiffReport {
        Self::run_with_config(
            go_target,
            rust_target,
            corpus,
            ruled_allowlist,
            &NormalizeConfig::default(),
            DEFAULT_TIMEOUT,
        )
        .await
    }

    /// Execute `corpus` with explicit normalization settings and per-request timeout.
    pub async fn run_with_config(
        go_target: &DiffTarget,
        rust_target: &DiffTarget,
        corpus: &[DiffRequest],
        ruled_allowlist: &[DiscrepancyRule],
        normalize_config: &NormalizeConfig,
        timeout: Duration,
    ) -> DiffReport {
        let go_client = DiffClient::with_timeout(go_target.clone(), timeout);
        let rust_client = DiffClient::with_timeout(rust_target.clone(), timeout);

        let mut cases = Vec::with_capacity(corpus.len());

        for req in corpus {
            let go_res = match &go_client {
                Ok(client) => client.execute(req).await,
                Err(e) => Err(e.clone()),
            };
            let rust_res = match &rust_client {
                Ok(client) => client.execute(req).await,
                Err(e) => Err(e.clone()),
            };

            let case_report = match (go_res, rust_res) {
                (Ok(go_resp), Ok(rust_resp)) => compare_responses(
                    &req.name,
                    &req.method,
                    &req.path,
                    &go_resp,
                    &rust_resp,
                    normalize_config,
                    ruled_allowlist,
                ),
                (go_outcome, rust_outcome) => {
                    let (go_status, go_elapsed_ms, go_error) = match go_outcome {
                        Ok(r) => (Some(r.status), Some(r.elapsed_ms), None),
                        Err(e) => (None, None, Some(e.to_string())),
                    };
                    let (rust_status, rust_elapsed_ms, rust_error) = match rust_outcome {
                        Ok(r) => (Some(r.status), Some(r.elapsed_ms), None),
                        Err(e) => (None, None, Some(e.to_string())),
                    };
                    CaseReport {
                        name: req.name.clone(),
                        method: req.method.clone(),
                        path: req.path.clone(),
                        go_status,
                        rust_status,
                        go_elapsed_ms,
                        rust_elapsed_ms,
                        go_error,
                        rust_error,
                        violations: Vec::new(),
                        differences: Vec::new(),
                    }
                }
            };
            cases.push(case_report);
        }

        summarize_report(go_target, rust_target, cases)
    }
}

/// Normalize and compare one captured Go response against one Rust response.
pub fn compare_responses(
    case_name: &str,
    method: &str,
    path: &str,
    go_resp: &DiffResponse,
    rust_resp: &DiffResponse,
    normalize_config: &NormalizeConfig,
    ruled_allowlist: &[DiscrepancyRule],
) -> CaseReport {
    let go_norm = normalize_response(go_resp, normalize_config);
    let rust_norm = normalize_response(rust_resp, normalize_config);

    let mut violations = Vec::new();
    for v in &go_norm.violations {
        violations.push(SideViolation {
            side: Side::Go,
            violation: v.clone(),
        });
    }
    for v in &rust_norm.violations {
        violations.push(SideViolation {
            side: Side::Rust,
            violation: v.clone(),
        });
    }

    let raw_diffs = diff_normalized(&go_norm, &rust_norm);
    let go_fault_code = extract_fault_code(&go_norm.body);
    let rust_fault_code = extract_fault_code(&rust_norm.body);

    let differences = raw_diffs
        .into_iter()
        .map(|(field, go_val, rust_val)| {
            if let Some(rule) = ruled_allowlist.iter().find(|r| {
                r.matches(
                    case_name,
                    &field,
                    &go_val,
                    &rust_val,
                    go_norm.status,
                    rust_norm.status,
                    go_fault_code,
                    rust_fault_code,
                )
            }) {
                Difference::Ruled {
                    ruling_id: rule.ruling_id.clone(),
                    discrepancy_id: rule.discrepancy_id.clone(),
                    field,
                    go_val,
                    rust_val,
                    note: rule.note.clone(),
                }
            } else {
                Difference::Unruled {
                    field,
                    go_val,
                    rust_val,
                }
            }
        })
        .collect();

    CaseReport {
        name: case_name.to_owned(),
        method: method.to_owned(),
        path: path.to_owned(),
        go_status: Some(go_resp.status),
        rust_status: Some(rust_resp.status),
        go_elapsed_ms: Some(go_resp.elapsed_ms),
        rust_elapsed_ms: Some(rust_resp.elapsed_ms),
        go_error: None,
        rust_error: None,
        violations,
        differences,
    }
}

/// Render Markdown discrepancy table rows matching `docs/obligations/discrepancies.md`:
/// `| ID | observation | spec text | ruling | obligation | regression test |`.
pub fn format_discrepancy_markdown(report: &DiffReport, allowlist: &[DiscrepancyRule]) -> String {
    let mut lines = Vec::new();
    let mut unruled_seq = 0usize;
    let mut violation_seq = 0usize;
    let mut error_seq = 0usize;

    for case in &report.cases {
        if let Some(err) = &case.go_error {
            error_seq += 1;
            let obs = format!(
                "Case `{}` ({} {}): Go target error: {}",
                case.name, case.method, case.path, err
            );
            lines.push(format_md_row(
                &format!("X-error-{error_seq}"),
                &obs,
                "TODO: fix Go target transport",
                "TRANSPORT ERROR",
                "O109-2",
                "TODO",
            ));
        }
        if let Some(err) = &case.rust_error {
            error_seq += 1;
            let obs = format!(
                "Case `{}` ({} {}): Rust target error: {}",
                case.name, case.method, case.path, err
            );
            lines.push(format_md_row(
                &format!("X-error-{error_seq}"),
                &obs,
                "TODO: fix Rust target transport",
                "TRANSPORT ERROR",
                "O109-2",
                "TODO",
            ));
        }

        for sv in &case.violations {
            violation_seq += 1;
            let side = match sv.side {
                Side::Go => "Go",
                Side::Rust => "Rust",
            };
            let obs = format!(
                "Case `{}` ({} {}): {} contract violation on `{}` (raw `{}`): {}",
                case.name,
                case.method,
                case.path,
                side,
                sv.violation.field,
                sv.violation.raw_value,
                sv.violation.reason
            );
            lines.push(format_md_row(
                &format!("X-violation-{violation_seq}"),
                &obs,
                "TODO: cite violated wire contract",
                "CONTRACT VIOLATION",
                "O109-2",
                "TODO",
            ));
        }

        for diff in &case.differences {
            match diff {
                Difference::Ruled {
                    ruling_id,
                    discrepancy_id,
                    field,
                    go_val,
                    rust_val,
                    note,
                } => {
                    let matched_rule = allowlist.iter().find(|r| {
                        r.ruling_id == *ruling_id
                            && (discrepancy_id.is_empty() || r.discrepancy_id == *discrepancy_id)
                    });
                    let id = if !discrepancy_id.is_empty() {
                        discrepancy_id.clone()
                    } else {
                        format!("X-{ruling_id}")
                    };
                    let obs = format!(
                        "Case `{}` ({} {}) field `{}`: Go=`{}`, Rust=`{}`. {}",
                        case.name, case.method, case.path, field, go_val, rust_val, note
                    );
                    let fallback_spec;
                    let fallback_ruling;
                    let (spec_text, ruling_text, obligation, regression_test) = match matched_rule {
                        Some(r) => (
                            r.spec_text.as_str(),
                            r.ruling_text.as_str(),
                            r.obligation.as_str(),
                            r.regression_test.as_str(),
                        ),
                        None => {
                            if ruling_id.starts_with("R-") {
                                fallback_spec = format!("ruling:{ruling_id}");
                                fallback_ruling = format!("controller ruling {ruling_id}");
                            } else {
                                fallback_spec = format!("ruling:{ruling_id}");
                                fallback_ruling = ruling_id.clone();
                            }
                            (
                                fallback_spec.as_str(),
                                fallback_ruling.as_str(),
                                "O109-2",
                                "TODO",
                            )
                        }
                    };
                    lines.push(format_md_row(
                        &id,
                        &obs,
                        spec_text,
                        ruling_text,
                        obligation,
                        regression_test,
                    ));
                }
                Difference::Unruled {
                    field,
                    go_val,
                    rust_val,
                } => {
                    unruled_seq += 1;
                    let obs = format!(
                        "Case `{}` ({} {}) field `{}`: Go=`{}`, Rust=`{}`.",
                        case.name, case.method, case.path, field, go_val, rust_val
                    );
                    lines.push(format_md_row(
                        &format!("X-unruled-{unruled_seq}"),
                        &obs,
                        "TODO: cite spec text",
                        "UNRULED",
                        "O109-2",
                        "TODO",
                    ));
                }
            }
        }
    }

    lines.join("\n")
}

fn format_md_row(
    id: &str,
    observation: &str,
    spec_text: &str,
    ruling: &str,
    obligation: &str,
    regression_test: &str,
) -> String {
    format!(
        "| {} | {} | {} | {} | {} | {} |",
        escape_md_cell(id),
        escape_md_cell(observation),
        escape_md_cell(spec_text),
        escape_md_cell(ruling),
        escape_md_cell(obligation),
        escape_md_cell(regression_test),
    )
}

fn escape_md_cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\r', '\n'], " ")
}

/// Summarize a completed list of [`CaseReport`]s into a [`DiffReport`].
pub fn summarize_report(
    go_target: &DiffTarget,
    rust_target: &DiffTarget,
    cases: Vec<CaseReport>,
) -> DiffReport {
    let total_cases = cases.len();
    let mut identical_cases = 0;
    let mut ruled_only_cases = 0;
    let mut unruled_cases = 0;
    let mut violation_cases = 0;
    let mut error_cases = 0;
    let mut ruled_differences = 0;
    let mut unruled_differences = 0;
    let mut contract_violations = 0;

    for c in &cases {
        let ruled = c.ruled_count();
        let unruled = c.unruled_count();
        let violations = c.violations.len();
        ruled_differences += ruled;
        unruled_differences += unruled;
        contract_violations += violations;

        if c.go_error.is_some() || c.rust_error.is_some() {
            error_cases += 1;
            continue;
        }
        if violations > 0 {
            violation_cases += 1;
        }
        if unruled > 0 {
            unruled_cases += 1;
        } else if ruled > 0 {
            if violations == 0 {
                ruled_only_cases += 1;
            }
        } else if violations == 0 {
            identical_cases += 1;
        }
    }

    DiffReport {
        go_target: go_target.origin(),
        rust_target: rust_target.origin(),
        total_cases,
        identical_cases,
        ruled_only_cases,
        unruled_cases,
        violation_cases,
        error_cases,
        ruled_differences,
        unruled_differences,
        contract_violations,
        cases,
    }
}

fn diff_normalized(
    go: &NormalizedResponse,
    rust: &NormalizedResponse,
) -> Vec<(String, String, String)> {
    let mut out = Vec::new();

    if go.status != rust.status {
        out.push((
            "status".to_owned(),
            go.status.to_string(),
            rust.status.to_string(),
        ));
    }

    let mut header_keys = BTreeSet::new();
    for k in go.headers.keys() {
        header_keys.insert(k.as_str());
    }
    for k in rust.headers.keys() {
        header_keys.insert(k.as_str());
    }

    for key in header_keys {
        let g = go.headers.get(key);
        let r = rust.headers.get(key);
        if g != r {
            let g_str = g
                .map(|v| serde_json::to_string(v).unwrap_or_else(|_| format!("{v:?}")))
                .unwrap_or_else(|| ABSENT.to_owned());
            let r_str = r
                .map(|v| serde_json::to_string(v).unwrap_or_else(|_| format!("{v:?}")))
                .unwrap_or_else(|| ABSENT.to_owned());
            out.push((format!("header:{key}"), g_str, r_str));
        }
    }

    match (&go.body, &rust.body) {
        (NormalizedBody::Json(g), NormalizedBody::Json(r)) => {
            diff_json("body", g, r, &mut out);
        }
        (NormalizedBody::Text(g), NormalizedBody::Text(r)) => {
            if g != r {
                out.push(("body".to_owned(), g.clone(), r.clone()));
            }
        }
        (NormalizedBody::Binary(g), NormalizedBody::Binary(r)) => {
            if g != r {
                out.push((
                    "body".to_owned(),
                    format!(
                        "<binary {} bytes sha256={}>",
                        g.len(),
                        sp_model::format_hash_hex(&sp_model::sha256(g))
                    ),
                    format!(
                        "<binary {} bytes sha256={}>",
                        r.len(),
                        sp_model::format_hash_hex(&sp_model::sha256(r))
                    ),
                ));
            }
        }
        (g, r) => {
            out.push(("body".to_owned(), describe_body(g), describe_body(r)));
        }
    }

    out
}

fn diff_json(path: &str, go: &Value, rust: &Value, out: &mut Vec<(String, String, String)>) {
    match (go, rust) {
        (Value::Object(gm), Value::Object(rm)) => {
            let mut keys = BTreeSet::new();
            for k in gm.keys() {
                keys.insert(k.as_str());
            }
            for k in rm.keys() {
                keys.insert(k.as_str());
            }
            for key in keys {
                let child_path = format!("{path}.{key}");
                match (gm.get(key), rm.get(key)) {
                    (Some(gv), Some(rv)) => diff_json(&child_path, gv, rv, out),
                    (Some(gv), None) => out.push((child_path, gv.to_string(), ABSENT.to_owned())),
                    (None, Some(rv)) => out.push((child_path, ABSENT.to_owned(), rv.to_string())),
                    (None, None) => {}
                }
            }
        }
        (Value::Array(ga), Value::Array(ra)) => {
            let max_len = ga.len().max(ra.len());
            for i in 0..max_len {
                let elem_path = format!("{path}[{i}]");
                match (ga.get(i), ra.get(i)) {
                    (Some(gv), Some(rv)) => diff_json(&elem_path, gv, rv, out),
                    (Some(gv), None) => out.push((elem_path, gv.to_string(), ABSENT.to_owned())),
                    (None, Some(rv)) => out.push((elem_path, ABSENT.to_owned(), rv.to_string())),
                    (None, None) => {}
                }
            }
        }
        _ => {
            if go != rust {
                out.push((path.to_owned(), go.to_string(), rust.to_string()));
            }
        }
    }
}

fn extract_fault_code(body: &NormalizedBody) -> Option<&str> {
    match body {
        NormalizedBody::Json(Value::Object(map)) => map.get("code").and_then(Value::as_str),
        _ => None,
    }
}

fn describe_body(body: &NormalizedBody) -> String {
    match body {
        NormalizedBody::Json(v) => format!("json:{v}"),
        NormalizedBody::Text(s) => format!("text:{s:?}"),
        NormalizedBody::Binary(b) => format!("binary:{} bytes", b.len()),
    }
}

fn pattern_matches(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return value.starts_with(prefix);
    }
    pattern == value
}
