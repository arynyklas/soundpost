// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Built-in Phase 3 differential HTTP request corpus.
//!
//! Covers every Phase 3 route family required for Go-reference vs Rust Soundpost comparison:
//! readiness (`/readyz`), security headers & `404` vs console section shell routes (`O33-1`),
//! session/bootstrap/login/CSRF refusal, ingestion CORS preflights, ingestion admission error
//! classes (`403`, cookie-rejection, invalid JSON / duplicate key, `413`, `415`, `422` mixed-slot),
//! receipt lookup, query, and admin commands.

use serde_json::json;
use sp_model::{Id, MAX_BATCH_BYTES, RouteSlot, Signal};

use crate::client::{DiffRequest, ORIGIN_PLACEHOLDER};

const FIXTURE_ORG: &str = "11111111111111111111111111111111";
const FIXTURE_PROJECT: &str = "22222222222222222222222222222222";
const FIXTURE_SOURCE: &str = "33333333333333333333333333333333";
const FIXTURE_PRODUCER: &str = "44444444444444444444444444444444";
const FIXTURE_BATCH_ID: &str = "55555555555555555555555555555555";
const FIXTURE_REC_A: &str = "66666666666666666666666666666666";
const FIXTURE_REC_B: &str = "77777777777777777777777777777777";
const FIXTURE_SERVICE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FIXTURE_ENV: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const FIXTURE_BUILD: &str = "cccccccccccccccccccccccccccccccc";
const FIXTURE_ENTITY: &str = "1234567890abcdef1234567890abcdef";

/// Optional credentials injected when running the Phase 3 corpus against bootstrapped servers
/// with provisioned sources so body-level ingestion checks (`400`/`413`/`415`/`422`) run past
/// source authentication.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CorpusCredentials {
    /// Private source bearer token (`Authorization: Bearer <token>`).
    pub source_bearer: Option<String>,
    /// Allowed browser origin for CORS preflight checks (defaults to an untrusted `.invalid` origin).
    pub browser_origin: Option<String>,
    /// Optional org ID matching the provisioned source (defaults to generic fixture ID).
    pub org_id: Option<String>,
    /// Optional project ID matching the provisioned source (defaults to generic fixture ID).
    pub project_id: Option<String>,
    /// Optional source ID matching the provisioned source (defaults to generic fixture ID).
    pub source_id: Option<String>,
}

/// Built-in Phase 3 differential request corpus (no live credentials required).
pub fn phase3_corpus() -> Vec<DiffRequest> {
    phase3_corpus_with_credentials(&CorpusCredentials::default())
}

/// Built-in Phase 3 differential request corpus parameterized with optional live credentials.
pub fn phase3_corpus_with_credentials(creds: &CorpusCredentials) -> Vec<DiffRequest> {
    let org_hex = creds.org_id.as_deref().unwrap_or(FIXTURE_ORG);
    let project_hex = creds.project_id.as_deref().unwrap_or(FIXTURE_PROJECT);
    let source_hex = creds.source_id.as_deref().unwrap_or(FIXTURE_SOURCE);
    let preflight_origin = creds
        .browser_origin
        .as_deref()
        .unwrap_or("https://foreign.example.invalid");

    let mut cases = Vec::new();

    // 1. Readiness probe (`GET /readyz`, R-46).
    cases.push(DiffRequest::new("readyz_get", "GET", "/readyz"));

    // 2. Security headers & unknown routes (`404`) vs console section shell routes (`O33-1`).
    cases.push(DiffRequest::new(
        "unknown_api_route_404",
        "GET",
        "/api/v1/nonexistent-route",
    ));
    cases.push(DiffRequest::new(
        "unknown_root_route_404",
        "GET",
        "/not-a-console-section",
    ));
    cases.push(DiffRequest::new("console_shell_root", "GET", "/"));
    cases.push(DiffRequest::new(
        "console_shell_section_incidents",
        "GET",
        "/incidents",
    ));
    cases.push(DiffRequest::new(
        "console_shell_entity_incident",
        "GET",
        format!("/incidents/{FIXTURE_ENTITY}"),
    ));
    cases.push(DiffRequest::new(
        "console_shell_invalid_entity_404",
        "GET",
        "/incidents/not-a-valid-32-hex-id",
    ));
    cases.push(DiffRequest::new(
        "console_shell_non_entity_section_404",
        "GET",
        format!("/metrics/{FIXTURE_ENTITY}"),
    ));

    // 3. Session probe (unauthenticated `401`).
    cases.push(DiffRequest::new(
        "session_unauthenticated",
        "GET",
        "/api/v1/session",
    ));

    // 4. Bootstrap, login, and CSRF-missing mutation refusal.
    cases.push(
        DiffRequest::new("bootstrap_missing_origin", "POST", "/api/v1/bootstrap")
            .with_header("Content-Type", "application/json")
            .with_body(b"{}".to_vec()),
    );
    cases.push(
        DiffRequest::new("bootstrap_invalid_body", "POST", "/api/v1/bootstrap")
            .with_header("Origin", ORIGIN_PLACEHOLDER)
            .with_header("Content-Type", "application/json")
            .with_body(b"{\"unknown_field\":true}".to_vec()),
    );
    cases.push(
        DiffRequest::new("login_missing_origin", "POST", "/api/v1/login")
            .with_header("Content-Type", "application/json")
            .with_body(b"{}".to_vec()),
    );
    cases.push(
        DiffRequest::new("login_invalid_credentials", "POST", "/api/v1/login")
            .with_header("Origin", ORIGIN_PLACEHOLDER)
            .with_header("Content-Type", "application/json")
            .with_body(
                json!({
                    "email": "nobody@example.invalid",
                    "password": "invalid-password-fixture"
                })
                .to_string()
                .into_bytes(),
            ),
    );
    cases.push(
        DiffRequest::new("csrf_missing_mutation_logout", "POST", "/api/v1/logout")
            .with_header("Origin", ORIGIN_PLACEHOLDER)
            .with_header("Cookie", "__Host-soundpost=invalid-session-fixture")
            .with_header("Content-Type", "application/json")
            .with_body(b"{}".to_vec()),
    );

    // 5. CORS preflights on all three `/ingest/v1/*` endpoints.
    for (name, path) in [
        ("cors_preflight_ingest_batches", "/ingest/v1/batches"),
        ("cors_preflight_ingest_receipts", "/ingest/v1/receipts"),
        ("cors_preflight_ingest_source", "/ingest/v1/source"),
    ] {
        cases.push(
            DiffRequest::new(name, "OPTIONS", path)
                .with_header("Origin", preflight_origin)
                .with_header("Access-Control-Request-Method", "POST")
                .with_header(
                    "Access-Control-Request-Headers",
                    "Content-Type, X-Soundpost-Source",
                ),
        );
    }

    // 6. `POST /ingest/v1/batches` — auth, cookie rejection, malformed/dup JSON, oversized,
    //    bad content-type/encoding, and mixed-slot (`422`).
    cases.push(
        DiffRequest::new(
            "ingest_batches_unauthenticated",
            "POST",
            "/ingest/v1/batches",
        )
        .with_header("Content-Type", "application/json")
        .with_body(b"{}".to_vec()),
    );
    cases.push(
        DiffRequest::new(
            "ingest_batches_cookie_rejected",
            "POST",
            "/ingest/v1/batches",
        )
        .with_header("Cookie", "__Host-soundpost=browser-cookie-not-allowed")
        .with_header("Authorization", "Bearer fixture-source-credential")
        .with_header("Content-Type", "application/json")
        .with_body(b"{}".to_vec()),
    );

    let mut invalid_json_req =
        DiffRequest::new("ingest_batches_invalid_json", "POST", "/ingest/v1/batches")
            .with_header("Content-Type", "application/json")
            .with_body(b"{\"version\":1,".to_vec());
    let mut dup_key_req =
        DiffRequest::new("ingest_batches_duplicate_key", "POST", "/ingest/v1/batches")
            .with_header("Content-Type", "application/json")
            .with_body(b"{\"version\":1,\"version\":1}".to_vec());
    let mut oversized_req =
        DiffRequest::new("ingest_batches_oversized", "POST", "/ingest/v1/batches")
            .with_header("Content-Type", "application/json")
            .with_body(build_oversized_json_body());
    let mut bad_ct_req = DiffRequest::new(
        "ingest_batches_bad_content_type",
        "POST",
        "/ingest/v1/batches",
    )
    .with_header("Content-Type", "text/plain")
    .with_header("Content-Encoding", "br")
    .with_body(b"not-a-json-batch".to_vec());
    let mut mixed_slot_req =
        DiffRequest::new("ingest_batches_mixed_slot", "POST", "/ingest/v1/batches")
            .with_header("Content-Type", "application/json")
            .with_body(build_mixed_slot_batch_body(
                org_hex,
                project_hex,
                source_hex,
            ));

    if let Some(bearer) = &creds.source_bearer {
        let auth_val = format!("Bearer {bearer}");
        invalid_json_req = invalid_json_req.with_header("Authorization", auth_val.clone());
        dup_key_req = dup_key_req.with_header("Authorization", auth_val.clone());
        oversized_req = oversized_req.with_header("Authorization", auth_val.clone());
        bad_ct_req = bad_ct_req.with_header("Authorization", auth_val.clone());
        mixed_slot_req = mixed_slot_req.with_header("Authorization", auth_val);
    }

    cases.push(invalid_json_req);
    cases.push(dup_key_req);
    cases.push(oversized_req);
    cases.push(bad_ct_req);
    cases.push(mixed_slot_req);

    // 7. `POST /ingest/v1/receipts` unauthenticated (`403`, R-47).
    cases.push(
        DiffRequest::new(
            "ingest_receipts_unauthenticated",
            "POST",
            "/ingest/v1/receipts",
        )
        .with_header("Content-Type", "application/json")
        .with_body(b"{}".to_vec()),
    );

    // 8. `POST /api/v1/query` unauthenticated (`401`).
    cases.push(
        DiffRequest::new("query_unauthenticated", "POST", "/api/v1/query")
            .with_header("Content-Type", "application/json")
            .with_body(b"{}".to_vec()),
    );

    // 9. `POST /api/v1/admin/commands` unauthenticated (`401`).
    cases.push(
        DiffRequest::new(
            "admin_commands_unauthenticated",
            "POST",
            "/api/v1/admin/commands",
        )
        .with_header("Origin", ORIGIN_PLACEHOLDER)
        .with_header("Content-Type", "application/json")
        .with_body(b"{}".to_vec()),
    );

    cases
}

fn build_oversized_json_body() -> Vec<u8> {
    let padding_len = MAX_BATCH_BYTES + 1024;
    let mut body = Vec::with_capacity(padding_len + 32);
    body.extend_from_slice(b"{\"pad\":\"");
    body.resize(body.len() + padding_len, b'a');
    body.extend_from_slice(b"\"}");
    body
}

/// Build a schema-valid batch whose two metric records deterministically hash to two distinct
/// fixed route slots via [`RouteSlot::owner`], forcing a terminal `422` mixed-slot refusal.
fn build_mixed_slot_batch_body(org_hex: &str, project_hex: &str, source_hex: &str) -> Vec<u8> {
    let org: Id = org_hex
        .parse()
        .unwrap_or_else(|_| FIXTURE_ORG.parse().expect("valid fixture org"));
    let project: Id = project_hex
        .parse()
        .unwrap_or_else(|_| FIXTURE_PROJECT.parse().expect("valid fixture project"));

    let metric_a = "diffref_metric_slot_a";
    let key_a = format!(r#"{{"labels":[],"name":"{metric_a}"}}"#);
    let slot_a = RouteSlot::owner(&org, &project, Signal::Metric, key_a.as_bytes());

    let mut metric_b = String::from("diffref_metric_slot_b_0");
    for i in 0..1024u32 {
        let candidate = format!("diffref_metric_slot_b_{i}");
        let key_b = format!(r#"{{"labels":[],"name":"{candidate}"}}"#);
        let slot_b = RouteSlot::owner(&org, &project, Signal::Metric, key_b.as_bytes());
        if slot_b != slot_a {
            metric_b = candidate;
            break;
        }
    }

    let resource = json!({
        "service_id": FIXTURE_SERVICE,
        "environment_id": FIXTURE_ENV,
        "build_id": FIXTURE_BUILD,
        "instance_pseudonym": "diffref-instance-01",
        "labels": []
    });

    let batch = json!({
        "version": 1,
        "project": project_hex,
        "source": source_hex,
        "producer": FIXTURE_PRODUCER,
        "id": FIXTURE_BATCH_ID,
        "policy_revision": "1",
        "route_slot": slot_a.get(),
        "records": [
            {
                "id": FIXTURE_REC_A,
                "kind": "metric",
                "observed_at_ns": "1764858190000000000",
                "resource": resource,
                "payload": {
                    "name": metric_a,
                    "labels": [],
                    "sample_kind": "float",
                    "value": "3ff0000000000000",
                    "unit": "1",
                    "type": "counter"
                }
            },
            {
                "id": FIXTURE_REC_B,
                "kind": "metric",
                "observed_at_ns": "1764858190000000001",
                "resource": resource,
                "payload": {
                    "name": metric_b,
                    "labels": [],
                    "sample_kind": "float",
                    "value": "4000000000000000",
                    "unit": "1",
                    "type": "counter"
                }
            }
        ]
    });

    batch.to_string().into_bytes()
}
