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
        match &self.expected_go {
            Some(exp_go) if go_val != exp_go => return false,
            None if go_val == ABSENT => return false,
            _ => {}
        }
        match &self.expected_rust {
            Some(exp_rust) if rust_val != exp_rust => return false,
            None if rust_val == ABSENT => return false,
            _ => {}
        }
        true
    }
}

/// Helper constructing a scoped [`DiscrepancyRule`] with explicit status/value guards.
#[allow(clippy::too_many_arguments)]
fn scoped_rule(
    ruling_id: &str,
    discrepancy_id: &str,
    case_pattern: &str,
    field_pattern: &str,
    fault_code: Option<&str>,
    expected_go: Option<&str>,
    expected_rust: Option<&str>,
    expected_go_status: Option<u16>,
    expected_rust_status: Option<u16>,
    spec_text: &str,
    ruling_text: &str,
    obligation: &str,
    regression_test: &str,
    note: &str,
) -> DiscrepancyRule {
    DiscrepancyRule {
        ruling_id: ruling_id.to_owned(),
        discrepancy_id: discrepancy_id.to_owned(),
        case_pattern: case_pattern.to_owned(),
        field_pattern: field_pattern.to_owned(),
        fault_code: fault_code.map(str::to_owned),
        expected_go: expected_go.map(str::to_owned),
        expected_rust: expected_rust.map(str::to_owned),
        expected_go_status,
        expected_rust_status,
        spec_text: spec_text.to_owned(),
        ruling_text: ruling_text.to_owned(),
        obligation: obligation.to_owned(),
        regression_test: regression_test.to_owned(),
        note: note.to_owned(),
    }
}

/// Built-in Phase 3 rulings matching `docs/obligations/discrepancies.md` (`R-44`, `R-46`, `R-47`,
/// `R-48`, and spec-settled HTTP wire differences observed against the frozen Go reference).
#[allow(clippy::too_many_lines)]
pub fn phase3_default_rulings() -> Vec<DiscrepancyRule> {
    const READYZ_TEST: &str = "crates/sp-httpapi/tests/routes_and_security.rs::readyz_reports_version_cursor_when_ready_and_latched_domains_when_unready";
    const FAULT_TEST: &str = "crates/sp-httpapi/tests/fault_table.rs::canonical_fault_table_maps_every_cause_and_stage_without_invalid_combinations";
    const C01_TEST: &str = "crates/sp-model/tests/fault.rs::fault_envelope_matches_the_contract";
    const C01_CURSOR_TEST: &str = "crates/sp-model/tests/wire.rs::wire_cursor_and_receipt_serialize_index_as_canonical_decimal_string";
    const MIXED_SLOT_TEST: &str = "crates/sp-httpapi/tests/routes_and_security.rs::ingest_enforces_cors_credentials_cookies_size_encoding_mixed_slot_and_content_free_403";
    const UI_SHELL_TEST: &str = "crates/sp-httpapi/tests/routes_and_security.rs::ui_bundle_serves_all_22_console_routes_notices_hashed_assets_replay_frame_csp_and_404s";
    const SESSION_TEST: &str = "crates/sp-auth/tests/config_audit_service.rs::auth_service_full_authorization_elevation_cache_lease_and_isolation";
    const ADMIN_TEST: &str = "crates/sp-httpapi/tests/routes_and_security.rs::admin_csrf_ui_safe_text_export_quota_header_budget_and_phase45_unsupported_seams";
    const POLICY_TEST: &str =
        "crates/sp-ingest/tests/policy.rs::ed25519_policy_envelope_sign_verify_and_local_narrowing";
    const LIVE_TEST: &str = "crates/sp-httpapi/tests/live_sse.rs::live_routes_enforce_ticket_params_last_event_id_head_405_and_no_elevation";
    const DIFFREF_RULING_TEST: &str =
        "crates/sp-diffref/tests/diffref.rs::ruled_differences_are_classified_and_rendered";

    let mut rules = vec![
        // R-46: `/readyz` unready (503) response names every latched write domain (`latched_domains`).
        // Guarded to 503 on both sides so a `latched_domains` leak on a 200 OK ready response is
        // NEVER excused by R-46.
        scoped_rule(
            "R-46",
            "X-http-readyz-1",
            "readyz*",
            "body.latched_domains",
            None,
            Some(ABSENT),
            None,
            Some(503),
            Some(503),
            "ruling:R-46; ruling:R-27; design#L96\"marks the node unready\"",
            "controller ruling R-46",
            "D7.1-15",
            READYZ_TEST,
            "Rust /readyz unready body includes latched_domains naming every latched write domain (R-46 / D7.1-15)",
        ),
        // R-46: `/readyz` ready (200) body schema is `{ready: true, version, applied_cursor}`
        // (omitting Go's internal Raft `leader`/`role`/`term` fields, Go's `{group,index}` cursor
        // object, and Go's frozen build version). `body.ready` is NEVER excused.
        scoped_rule(
            "R-46",
            "X-http-readyz-2",
            "readyz*",
            "body.applied_cursor",
            None,
            None,
            None,
            Some(200),
            Some(200),
            "ruling:R-46; design#L96\"marks the node unready\"",
            "controller ruling R-46",
            "D7.1-15",
            READYZ_TEST,
            "Rust /readyz ready body reports canonical decimal applied_cursor per R-46 (Go returns {group,index})",
        ),
        scoped_rule(
            "R-46",
            "X-http-readyz-2",
            "readyz*",
            "body.leader",
            None,
            None,
            Some(ABSENT),
            Some(200),
            Some(200),
            "ruling:R-46; design#L96\"marks the node unready\"",
            "controller ruling R-46",
            "D7.1-15",
            READYZ_TEST,
            "Rust /readyz ready body omits Go's internal Raft leader field per R-46",
        ),
        scoped_rule(
            "R-46",
            "X-http-readyz-2",
            "readyz*",
            "body.role",
            None,
            None,
            Some(ABSENT),
            Some(200),
            Some(200),
            "ruling:R-46; design#L96\"marks the node unready\"",
            "controller ruling R-46",
            "D7.1-15",
            READYZ_TEST,
            "Rust /readyz ready body omits Go's internal Raft role field per R-46",
        ),
        scoped_rule(
            "R-46",
            "X-http-readyz-2",
            "readyz*",
            "body.term",
            None,
            None,
            Some(ABSENT),
            Some(200),
            Some(200),
            "ruling:R-46; design#L96\"marks the node unready\"",
            "controller ruling R-46",
            "D7.1-15",
            READYZ_TEST,
            "Rust /readyz ready body omits Go's internal Raft term field per R-46",
        ),
        scoped_rule(
            "R-46",
            "X-http-readyz-2",
            "readyz*",
            "body.version",
            None,
            None,
            Some("\"0.0.0-dev\""),
            Some(200),
            Some(200),
            "ruling:R-46; design#L96\"marks the node unready\"",
            "controller ruling R-46",
            "D7.1-15",
            READYZ_TEST,
            "Rust workspace build reports version 0.0.0-dev while frozen Go binary reports 1.0.1",
        ),
        // R-44: `corrupt` -> HTTP 500, retryable:false, no Retry-After (Go answered 503 retryable:true).
        scoped_rule(
            "R-44",
            "X-http-corrupt-1",
            "*",
            "status",
            Some("corrupt"),
            Some("503"),
            Some("500"),
            None,
            None,
            "ruling:R-44; replay#L44\"Unavailable, corrupt, timeout, stale and cancelled\"",
            "controller ruling R-44",
            "P-replay-8",
            FAULT_TEST,
            "Rust maps corrupt faults to HTTP 500 rather than Go's 503 (R-44)",
        ),
        scoped_rule(
            "R-44",
            "X-http-corrupt-1",
            "*",
            "body.retryable",
            Some("corrupt"),
            Some("true"),
            Some("false"),
            None,
            None,
            "ruling:R-44; replay#L44\"Unavailable, corrupt, timeout, stale and cancelled\"",
            "controller ruling R-44",
            "P-replay-8",
            FAULT_TEST,
            "Rust marks corrupt faults retryable:false (R-44)",
        ),
        scoped_rule(
            "R-44",
            "X-http-corrupt-1",
            "*",
            "header:retry-after",
            Some("corrupt"),
            None,
            Some(ABSENT),
            None,
            None,
            "ruling:R-44; replay#L44\"Unavailable, corrupt, timeout, stale and cancelled\"",
            "controller ruling R-44",
            "P-replay-8",
            FAULT_TEST,
            "Rust omits Retry-After on non-retryable corrupt faults (R-44)",
        ),
        // R-44: `timeout` -> HTTP 504, retryable:false, no Retry-After.
        scoped_rule(
            "R-44",
            "X-http-corrupt-1",
            "*",
            "status",
            Some("timeout"),
            Some("503"),
            Some("504"),
            None,
            None,
            "ruling:R-44; replay#L44\"Unavailable, corrupt, timeout, stale and cancelled\"",
            "controller ruling R-44",
            "P-replay-8",
            FAULT_TEST,
            "Rust maps timeout faults to HTTP 504 rather than Go's 503 (R-44)",
        ),
        scoped_rule(
            "R-44",
            "X-http-corrupt-1",
            "*",
            "body.retryable",
            Some("timeout"),
            Some("true"),
            Some("false"),
            None,
            None,
            "ruling:R-44; replay#L44\"Unavailable, corrupt, timeout, stale and cancelled\"",
            "controller ruling R-44",
            "P-replay-8",
            FAULT_TEST,
            "Rust marks timeout faults retryable:false (R-44)",
        ),
        scoped_rule(
            "R-44",
            "X-http-corrupt-1",
            "*",
            "header:retry-after",
            Some("timeout"),
            None,
            Some(ABSENT),
            None,
            None,
            "ruling:R-44; replay#L44\"Unavailable, corrupt, timeout, stale and cancelled\"",
            "controller ruling R-44",
            "P-replay-8",
            FAULT_TEST,
            "Rust omits Retry-After on non-retryable timeout faults (R-44)",
        ),
        // R-44: `cancelled` -> HTTP 499, retryable:false, no Retry-After.
        scoped_rule(
            "R-44",
            "X-http-corrupt-1",
            "*",
            "status",
            Some("cancelled"),
            Some("503"),
            Some("499"),
            None,
            None,
            "ruling:R-44; replay#L44\"Unavailable, corrupt, timeout, stale and cancelled\"",
            "controller ruling R-44",
            "P-replay-8",
            FAULT_TEST,
            "Rust maps cancelled faults to HTTP 499 rather than Go's 503 (R-44)",
        ),
        scoped_rule(
            "R-44",
            "X-http-corrupt-1",
            "*",
            "body.retryable",
            Some("cancelled"),
            Some("true"),
            Some("false"),
            None,
            None,
            "ruling:R-44; replay#L44\"Unavailable, corrupt, timeout, stale and cancelled\"",
            "controller ruling R-44",
            "P-replay-8",
            FAULT_TEST,
            "Rust marks cancelled faults retryable:false (R-44)",
        ),
        scoped_rule(
            "R-44",
            "X-http-corrupt-1",
            "*",
            "header:retry-after",
            Some("cancelled"),
            None,
            Some(ABSENT),
            None,
            None,
            "ruling:R-44; replay#L44\"Unavailable, corrupt, timeout, stale and cancelled\"",
            "controller ruling R-44",
            "P-replay-8",
            FAULT_TEST,
            "Rust omits Retry-After on non-retryable cancelled faults (R-44)",
        ),
        // R-47: `/ingest/v1/*` source credential denials return content-free 403 forbidden.
        scoped_rule(
            "R-47",
            "X-http-ingest-auth-1",
            "ingest_*",
            "status",
            None,
            Some("401"),
            Some("403"),
            Some(401),
            Some(403),
            "ruling:R-47; ingestion#L70\"deny with content-free\"",
            "controller ruling R-47",
            "O109-2",
            DIFFREF_RULING_TEST,
            "All /ingest/v1/* source credential denials return 403 forbidden (R-47)",
        ),
        scoped_rule(
            "R-47",
            "X-http-ingest-auth-1",
            "ingest_*",
            "body.code",
            None,
            Some("\"unauthenticated\""),
            Some("\"forbidden\""),
            Some(401),
            Some(403),
            "ruling:R-47; ingestion#L70\"deny with content-free\"",
            "controller ruling R-47",
            "O109-2",
            DIFFREF_RULING_TEST,
            "All /ingest/v1/* source credential denials carry fault code forbidden (R-47)",
        ),
        scoped_rule(
            "R-47",
            "X-http-ingest-auth-1",
            "ingest_*",
            "body.detail",
            None,
            Some("\"unauthenticated\""),
            Some("\"forbidden\""),
            Some(401),
            Some(403),
            "ruling:R-47; ingestion#L70\"deny with content-free\"",
            "controller ruling R-47",
            "O109-2",
            DIFFREF_RULING_TEST,
            "All /ingest/v1/* source credential denials carry content-free detail forbidden (R-47)",
        ),
        // R-48: Phase 4 (`QueryBackend`, `RulesBackend`) and Phase 5 (`WorkflowBackend`,
        // `ArtifactsBackend`, `ConsoleBackend`) seams return typed HTTP 501 `unsupported` in
        // Phase 3 while the frozen Go reference serves its full handler. Strictly scoped to
        // `status`, `body.code`, and `body.detail` on `phase4_*`/`phase5_*` cases so security
        // headers, `Content-Type`, `retryable: false`, and `request_id` are NEVER excused.
        scoped_rule(
            "R-48",
            "X-http-seam-p4-1",
            "phase4_*",
            "status",
            None,
            None,
            Some("501"),
            None,
            Some(501),
            "ruling:R-48; plan3#task-3.6",
            "controller ruling R-48",
            "O109-2",
            DIFFREF_RULING_TEST,
            "Phase 4 query/rules seams return typed HTTP 501 unsupported until Phase 4 mounts (R-48)",
        ),
        scoped_rule(
            "R-48",
            "X-http-seam-p4-1",
            "phase4_*",
            "body.code",
            None,
            None,
            Some("\"unsupported\""),
            None,
            Some(501),
            "ruling:R-48; plan3#task-3.6",
            "controller ruling R-48",
            "O109-2",
            DIFFREF_RULING_TEST,
            "Phase 4 query/rules seams return fault code unsupported until Phase 4 mounts (R-48)",
        ),
        scoped_rule(
            "R-48",
            "X-http-seam-p4-1",
            "phase4_*",
            "body.detail",
            None,
            None,
            Some("\"unsupported\""),
            None,
            Some(501),
            "ruling:R-48; plan3#task-3.6",
            "controller ruling R-48",
            "O109-2",
            DIFFREF_RULING_TEST,
            "Phase 4 query/rules seams return bounded detail unsupported until Phase 4 mounts (R-48)",
        ),
        scoped_rule(
            "R-48",
            "X-http-seam-p5-1",
            "phase5_*",
            "status",
            None,
            None,
            Some("501"),
            None,
            Some(501),
            "ruling:R-48; plan3#task-3.6",
            "controller ruling R-48",
            "O109-2",
            DIFFREF_RULING_TEST,
            "Phase 5 workflow/artifacts/console seams return typed HTTP 501 unsupported until Phase 5 mounts (R-48)",
        ),
        scoped_rule(
            "R-48",
            "X-http-seam-p5-1",
            "phase5_*",
            "body.code",
            None,
            None,
            Some("\"unsupported\""),
            None,
            Some(501),
            "ruling:R-48; plan3#task-3.6",
            "controller ruling R-48",
            "O109-2",
            DIFFREF_RULING_TEST,
            "Phase 5 workflow/artifacts/console seams return fault code unsupported until Phase 5 mounts (R-48)",
        ),
        scoped_rule(
            "R-48",
            "X-http-seam-p5-1",
            "phase5_*",
            "body.detail",
            None,
            None,
            Some("\"unsupported\""),
            None,
            Some(501),
            "ruling:R-48; plan3#task-3.6",
            "controller ruling R-48",
            "O109-2",
            DIFFREF_RULING_TEST,
            "Phase 5 workflow/artifacts/console seams return bounded detail unsupported until Phase 5 mounts (R-48)",
        ),
        // X-http-notfound-1 (C01-1): Unknown `/api/v1/*` routes return a typed C01 JSON `not_found`
        // fault with strict API CSP rather than falling through to Go's plain-text UI `http.NotFound`.
        scoped_rule(
            "C01-1",
            "X-http-notfound-1",
            "unknown_api_route_404",
            "header:content-security-policy",
            None,
            None,
            Some("[\"default-src 'none'; frame-ancestors 'none'\"]"),
            Some(404),
            Some(404),
            "contracts#L11\"enumerates `invalid`\"",
            "Rust matches spec",
            "C01-1",
            C01_TEST,
            "Unknown /api/v1/* routes carry strict API CSP rather than UI shell CSP",
        ),
        scoped_rule(
            "C01-1",
            "X-http-notfound-1",
            "unknown_api_route_404",
            "header:content-type",
            None,
            Some("[\"text/plain; charset=utf-8\"]"),
            Some("[\"application/json\"]"),
            Some(404),
            Some(404),
            "contracts#L11\"enumerates `invalid`\"",
            "Rust matches spec",
            "C01-1",
            C01_TEST,
            "Unknown /api/v1/* routes return application/json C01 fault envelope rather than Go text/plain 404",
        ),
        scoped_rule(
            "C01-1",
            "X-http-notfound-1",
            "unknown_api_route_404",
            "header:referrer-policy",
            None,
            Some("[\"no-referrer\"]"),
            Some(ABSENT),
            Some(404),
            Some(404),
            "contracts#L11\"enumerates `invalid`\"",
            "Rust matches spec",
            "C01-1",
            C01_TEST,
            "Unknown /api/v1/* JSON fault omits UI-only Referrer-Policy header emitted by Go UI fallback",
        ),
        scoped_rule(
            "C01-1",
            "X-http-notfound-1",
            "unknown_api_route_404",
            "body",
            None,
            Some("text:\"404 page not found\\n\""),
            Some(
                "json:{\"code\":\"not_found\",\"detail\":\"not_found\",\"request_id\":\"<ID>\",\"retryable\":false}",
            ),
            Some(404),
            Some(404),
            "contracts#L11\"enumerates `invalid`\"",
            "Rust matches spec",
            "C01-1",
            C01_TEST,
            "Unknown /api/v1/* routes return typed C01 JSON not_found fault instead of Go plain-text 404",
        ),
        // X-http-shell-1 (O33-1): Go's `http.ServeContent` emits `Accept-Ranges` and filesystem
        // mtime `Last-Modified` on `/` only; Rust serves the `no-store` HTML shell uniformly without them.
        scoped_rule(
            "D33",
            "X-http-shell-1",
            "console_shell_root",
            "header:accept-ranges",
            None,
            Some("[\"bytes\"]"),
            Some(ABSENT),
            Some(200),
            Some(200),
            "decision:D33; plan3#task-3.6",
            "spec silent: owner D33",
            "O33-1",
            UI_SHELL_TEST,
            "Rust omits http.ServeContent Accept-Ranges header on no-store console root shell",
        ),
        scoped_rule(
            "D33",
            "X-http-shell-1",
            "console_shell_root",
            "header:last-modified",
            None,
            None,
            Some(ABSENT),
            Some(200),
            Some(200),
            "decision:D33; plan3#task-3.6",
            "spec silent: owner D33",
            "O33-1",
            UI_SHELL_TEST,
            "Rust omits filesystem mtime Last-Modified header on no-store console root shell",
        ),
        // X-http-detail-1 (C01-1): Bounded safe `detail` reason code on invalid JSON (`"json"` vs `"invalid"`).
        scoped_rule(
            "C01-1",
            "X-http-detail-1",
            "bootstrap_invalid_body",
            "body.detail",
            Some("invalid"),
            Some("\"invalid\""),
            Some("\"json\""),
            Some(400),
            Some(400),
            "contracts#L11\"enumerates `invalid`\"",
            "Rust matches spec",
            "C01-1",
            C01_TEST,
            "Rust emits specific bounded reason code json for malformed/unknown-field JSON per C01-1",
        ),
        // X-http-mixedslot-1 (D6-10): Mixed-slot 422 emits bounded static `detail: "mixed_route_slot"`
        // plus structured safe `route_hints` rather than embedding expected slot inside `detail`.
        scoped_rule(
            "D6-10",
            "X-http-mixedslot-1",
            "ingest_batch_mixed_slot*",
            "body.detail",
            Some("invalid"),
            None,
            Some("\"mixed_route_slot\""),
            Some(422),
            Some(422),
            "design#L82\"Mixed-slot batches reject entirely\"; contracts#L67\"Routing v1 has 64 fixed virtual slots\"",
            "Rust matches spec",
            "D6-10",
            MIXED_SLOT_TEST,
            "Rust emits static bounded detail mixed_route_slot on 422 mixed-slot refusal (D6-10)",
        ),
        scoped_rule(
            "D6-10",
            "X-http-mixedslot-1",
            "ingest_batch_mixed_slot*",
            "body.route_hints",
            Some("invalid"),
            Some(ABSENT),
            None,
            Some(422),
            Some(422),
            "design#L82\"Mixed-slot batches reject entirely\"; contracts#L67\"Routing v1 has 64 fixed virtual slots\"",
            "Rust matches spec",
            "D6-10",
            MIXED_SLOT_TEST,
            "Rust emits structured safe route_hints [{record_index,expected_slot}] on 422 mixed-slot refusal (D6-10)",
        ),
        // X-http-cursor-1 (C01-5): Per-server slot group ID and initial Raft index (`"1"` on Go vs
        // `"2"` on Rust due to `raft-rs` election no-op entry at index 1); all other receipt fields
        // (`version`, `batch_id`, `hash`, deadlines, `historical`, `X-Soundpost-Receipt`) must match identically.
        scoped_rule(
            "C01-5",
            "X-http-cursor-1",
            "ingest_batch_valid",
            "header:x-soundpost-cursor",
            None,
            None,
            None,
            Some(200),
            Some(200),
            "ruling:R-5; contracts#L69\"cursor:{group,index}\"; ingestion#L42\"Decimal wire integers use\"",
            "Rust matches spec",
            "C01-5",
            C01_CURSOR_TEST,
            "Per-server slot group ID and Raft initial log index differ between independent Go and Rust servers",
        ),
        scoped_rule(
            "C01-5",
            "X-http-cursor-1",
            "ingest_batch_valid",
            "body.cursor.group",
            None,
            None,
            None,
            Some(200),
            Some(200),
            "ruling:R-5; contracts#L69\"cursor:{group,index}\"; ingestion#L42\"Decimal wire integers use\"",
            "Rust matches spec",
            "C01-5",
            C01_CURSOR_TEST,
            "Each server owns an independent 32-hex data-group ID for the route slot",
        ),
        scoped_rule(
            "C01-5",
            "X-http-cursor-1",
            "ingest_batch_valid",
            "body.cursor.index",
            None,
            Some("\"1\""),
            Some("\"2\""),
            Some(200),
            Some(200),
            "ruling:R-5; contracts#L69\"cursor:{group,index}\"; ingestion#L42\"Decimal wire integers use\"",
            "Rust matches spec",
            "C01-5",
            C01_CURSOR_TEST,
            "Rust raft-rs commits an election no-op at index 1 so the first data batch applies at canonical index 2",
        ),
        scoped_rule(
            "C01-5",
            "X-http-cursor-1",
            "ingest_receipt_lookup",
            "body.cursor.group",
            None,
            None,
            None,
            Some(200),
            Some(200),
            "ruling:R-5; contracts#L69\"cursor:{group,index}\"; ingestion#L42\"Decimal wire integers use\"",
            "Rust matches spec",
            "C01-5",
            C01_CURSOR_TEST,
            "Each server owns an independent 32-hex data-group ID for the route slot",
        ),
        scoped_rule(
            "C01-5",
            "X-http-cursor-1",
            "ingest_receipt_lookup",
            "body.cursor.index",
            None,
            Some("\"1\""),
            Some("\"2\""),
            Some(200),
            Some(200),
            "ruling:R-5; contracts#L69\"cursor:{group,index}\"; ingestion#L42\"Decimal wire integers use\"",
            "Rust matches spec",
            "C01-5",
            C01_CURSOR_TEST,
            "Rust raft-rs commits an election no-op at index 1 so the first data batch applies at canonical index 2",
        ),
        // X-http-live-1 (C06-3): Additive `expires_at_ns` alongside matched `expires_at` on live tickets.
        scoped_rule(
            "C06-3",
            "X-http-live-1",
            "stateful_live_ticket",
            "body.expires_at_ns",
            None,
            Some(ABSENT),
            Some("\"<UNIX_NS>\""),
            Some(200),
            Some(200),
            "contracts#L132\"establishes authenticated SSE\"",
            "Rust matches spec",
            "C06-3",
            LIVE_TEST,
            "Rust emits additive expires_at_ns alongside matched expires_at on POST /api/v1/live-tickets",
        ),
    ];

    // X-http-session-1 (C02-6): Additive canonical Rust fields on 200 OK session & elevation
    // responses alongside Go's matched console fields (`csrf`, `user`, `expires`, `id`).
    for case in [
        "stateful_bootstrap",
        "stateful_session_get",
        "stateful_login",
        "stateful_reauthenticate",
    ] {
        for (field, exp_rust) in [
            ("body.csrf_token", Some("\"<OPAQUE>\"")),
            ("body.expires_at_ns", Some("\"<UNIX_NS>\"")),
            ("body.is_instance_admin", Some("true")),
            ("body.session_id", Some("\"<ID>\"")),
            ("body.user_id", Some("\"<ID>\"")),
        ] {
            rules.push(scoped_rule(
                "C02-6",
                "X-http-session-1",
                case,
                field,
                None,
                Some(ABSENT),
                exp_rust,
                Some(200),
                Some(200),
                "contracts#L23\"owns injected `Service`\"",
                "Rust matches spec",
                "C02-6",
                SESSION_TEST,
                "Rust emits additive canonical session fields alongside matched console UI fields (csrf, user, expires)",
            ));
        }
    }
    for (field, exp_rust) in [
        ("body.audit_id", Some("\"<ID>\"")),
        ("body.expires_at_ns", Some("\"<UNIX_NS>\"")),
        ("body.orgs", None),
    ] {
        rules.push(scoped_rule(
            "C02-6",
            "X-http-session-1",
            "stateful_elevation",
            field,
            None,
            Some(ABSENT),
            exp_rust,
            Some(200),
            Some(200),
            "contracts#L23\"owns injected `Service`\"",
            "Rust matches spec",
            "C02-6",
            SESSION_TEST,
            "Rust emits additive canonical elevation fields alongside matched console UI fields (id, expires)",
        ));
    }

    // X-http-admin-1 (C11-1): Admin read/command/token/revocation lifecycle response shapes and
    // per-server control-log revision numbers (HTTP 200/202 on both sides).
    for (field, exp_rust) in [
        ("body.organizations", Some("[]")),
        ("body.orgs", Some("[]")),
    ] {
        rules.push(scoped_rule(
            "C11-1",
            "X-http-admin-1",
            "stateful_admin_read_orgs",
            field,
            None,
            Some(ABSENT),
            exp_rust,
            Some(200),
            Some(200),
            "contracts#L198\"owns authenticated `POST /api/v1/admin/commands`\"",
            "Rust matches spec",
            "C11-1",
            ADMIN_TEST,
            "Rust emits explicit empty arrays for organizations/orgs where Go omits empty slice via omitempty",
        ));
    }
    rules.push(scoped_rule(
        "C11-1",
        "X-http-admin-1",
        "stateful_admin_read_orgs",
        "body.revision",
        None,
        None,
        None,
        Some(200),
        Some(200),
        "contracts#L198\"owns authenticated `POST /api/v1/admin/commands`\"",
        "Rust matches spec",
        "C11-1",
        ADMIN_TEST,
        "Control log revision counts differ between Go and Rust bootstrap/session commit sequences",
    ));
    for case in [
        "stateful_admin_create_org",
        "stateful_admin_create_project",
        "stateful_admin_membership",
        "stateful_admin_grant",
    ] {
        rules.push(scoped_rule(
            "C11-1",
            "X-http-admin-1",
            case,
            "body.affected_ids",
            None,
            Some("null"),
            Some("[\"<ID>\"]"),
            Some(200),
            Some(200),
            "contracts#L198\"owns authenticated `POST /api/v1/admin/commands`\"",
            "Rust matches spec",
            "C11-1",
            ADMIN_TEST,
            "Rust returns created/modified IDs in affected_ids where Go returns null",
        ));
        rules.push(scoped_rule(
            "C11-1",
            "X-http-admin-1",
            case,
            "body.cursor",
            None,
            None,
            Some(ABSENT),
            Some(200),
            Some(200),
            "contracts#L198\"owns authenticated `POST /api/v1/admin/commands`\"",
            "Rust matches spec",
            "C11-1",
            ADMIN_TEST,
            "Rust omits Go's internal control-group cursor object from admin command responses",
        ));
        rules.push(scoped_rule(
            "C11-1",
            "X-http-admin-1",
            case,
            "body.phase",
            None,
            Some(ABSENT),
            Some("\"applied\""),
            Some(200),
            Some(200),
            "contracts#L198\"owns authenticated `POST /api/v1/admin/commands`\"",
            "Rust matches spec",
            "C11-1",
            ADMIN_TEST,
            "Rust reports lifecycle phase applied on synchronous admin commands per C11-1",
        ));
        rules.push(scoped_rule(
            "C11-1",
            "X-http-admin-1",
            case,
            "body.revision",
            None,
            None,
            None,
            Some(200),
            Some(200),
            "contracts#L198\"owns authenticated `POST /api/v1/admin/commands`\"",
            "Rust matches spec",
            "C11-1",
            ADMIN_TEST,
            "Control log revision counts differ between Go and Rust command commit sequences",
        ));
    }
    for (field, exp_go, exp_rust) in [
        ("body.barriers", Some("null"), Some(ABSENT)),
        ("body.epoch", None, Some(ABSENT)),
        ("body.operation", None, Some(ABSENT)),
        ("body.org", None, Some(ABSENT)),
        ("body.source", None, Some(ABSENT)),
        ("body.generation", Some(ABSENT), None),
        ("body.id", Some(ABSENT), Some("\"<ID>\"")),
        ("body.kind", Some(ABSENT), Some("\"source_revoke\"")),
        ("body.phase", Some("\"fencing\""), Some("\"applied\"")),
        ("body.progress", Some(ABSENT), Some("100")),
    ] {
        rules.push(scoped_rule(
            "C11-1",
            "X-http-admin-1",
            "stateful_source_revoke",
            field,
            None,
            exp_go,
            exp_rust,
            Some(202),
            Some(202),
            "contracts#L198\"owns authenticated `POST /api/v1/admin/commands`\"",
            "Rust matches spec",
            "C11-1",
            ADMIN_TEST,
            "Rust returns unified C11 LifecycleOperationView on 202 source revocation",
        ));
    }
    for field in ["body.org_id", "body.principal"] {
        rules.push(scoped_rule(
            "C11-1",
            "X-http-admin-1",
            "stateful_api_token_issue",
            field,
            None,
            Some(ABSENT),
            Some("\"<ID>\""),
            Some(200),
            Some(200),
            "contracts#L198\"owns authenticated `POST /api/v1/admin/commands`\"",
            "Rust matches spec",
            "C11-1",
            ADMIN_TEST,
            "Rust emits additive org_id/principal alongside matched token issue fields (id, token, expires)",
        ));
    }
    for (field, exp_rust) in [
        ("body.tokens[0].expires_at_ns", Some("\"<UNIX_NS>\"")),
        ("body.tokens[0].org_id", Some("\"<ID>\"")),
        ("body.tokens[0].revoked", Some("false")),
    ] {
        rules.push(scoped_rule(
            "C11-1",
            "X-http-admin-1",
            "stateful_api_token_list",
            field,
            None,
            Some(ABSENT),
            exp_rust,
            Some(200),
            Some(200),
            "contracts#L198\"owns authenticated `POST /api/v1/admin/commands`\"",
            "Rust matches spec",
            "C11-1",
            ADMIN_TEST,
            "Rust emits additive canonical token fields alongside matched console fields (id, principal, projects, permissions, expires, state)",
        ));
    }

    // X-http-source-1 (C09-2): Additive canonical metadata fields on source onboarding & signed
    // policy responses alongside Go's matched SDK fields (`credential`, `descriptor` with
    // `slots: 64`, signed Ed25519 `policy` envelope, `trusted_keys`).
    for (field, exp_rust) in [
        ("body.browser", Some("false")),
        ("body.key_id", Some("\"<OPAQUE>\"")),
        ("body.name", None),
        ("body.org_id", Some("\"<ID>\"")),
        ("body.policy_revision", Some("\"1\"")),
        ("body.project_id", Some("\"<ID>\"")),
        ("body.public_key_hex", Some("\"<OPAQUE>\"")),
        ("body.source_id", Some("\"<ID>\"")),
    ] {
        rules.push(scoped_rule(
            "C09-2",
            "X-http-source-1",
            "stateful_source_onboard",
            field,
            None,
            Some(ABSENT),
            exp_rust,
            Some(200),
            Some(200),
            "contracts#L174\"SDK policy trust uses an Ed25519 envelope\"",
            "Rust matches spec",
            "C09-2",
            POLICY_TEST,
            "Rust emits additive source metadata alongside matched SDK onboarding fields (credential, descriptor, policy, trusted_keys)",
        ));
    }
    for field in ["body.key_id", "body.public_key_hex"] {
        rules.push(scoped_rule(
            "C09-2",
            "X-http-source-1",
            "ingest_signed_policy",
            field,
            None,
            Some(ABSENT),
            Some("\"<OPAQUE>\""),
            Some(200),
            Some(200),
            "contracts#L174\"SDK policy trust uses an Ed25519 envelope\"",
            "Rust matches spec",
            "C09-2",
            POLICY_TEST,
            "Rust emits additive key_id/public_key_hex alongside matched SDK policy refresh fields (descriptor, policy, trusted_keys)",
        ));
    }

    rules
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
