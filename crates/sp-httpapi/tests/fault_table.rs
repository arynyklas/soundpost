// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Exhaustive canonical HTTP fault-table matrix tests (`D6-9`, `D6-10`, `O13-1`, `P-ingest-9`,
//! `P-replay-8`, rulings `R-44` and `R-47`).

use http::StatusCode;
use sp_httpapi::{
    FixedRetryAfter, HttpFault, OperationKind, RouteHint, STATUS_CLIENT_CLOSED, SeededRetryAfter,
    SourceRange, WireFaultEnvelope, is_safe_reason_code, map_fault,
};
use sp_model::{Cause, Code, Fault, Id, InvalidReason, Refusal, RouteSlot, Stage};
use sp_sim::Seed;

fn sample_req_id() -> Id {
    Id::from_bytes([0xab; 16]).expect("nonzero id")
}

// obligation: D6-9, P-ingest-9, P-replay-8, O13-1
#[test]
fn canonical_fault_table_maps_every_cause_and_stage_without_invalid_combinations() {
    let req_id = sample_req_id();
    let fixed = FixedRetryAfter::new(2);

    // 1. Invalid -> 400 on Api/Query/Replay/Export/Live/Health, 422 on Ingest (D6-9, P-ingest-9).
    let invalid = Fault::from(Cause::Invalid(InvalidReason::Json));
    for op in [
        OperationKind::Api,
        OperationKind::Query,
        OperationKind::Replay,
        OperationKind::Export,
        OperationKind::Live,
        OperationKind::Health,
    ] {
        let m = map_fault(&invalid, op, req_id, &fixed);
        assert_eq!(m.status, StatusCode::BAD_REQUEST);
        assert!(!m.envelope.retryable);
        assert_eq!(m.retry_after_secs, None);
        assert_eq!(m.envelope.code, "invalid");
        assert_eq!(m.envelope.detail, "json");
        assert_eq!(m.envelope.request_id, req_id.to_string());
    }
    let ingest_invalid = map_fault(&invalid, OperationKind::Ingest, req_id, &fixed);
    assert_eq!(ingest_invalid.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!ingest_invalid.envelope.retryable);
    assert_eq!(ingest_invalid.retry_after_secs, None);

    // 2. Unauthenticated -> 401 on /api/v1/*, content-free 403 forbidden on /ingest/v1/* (R-47).
    let unauth = Fault::from(Cause::Unauthenticated);
    let api_unauth = map_fault(&unauth, OperationKind::Api, req_id, &fixed);
    assert_eq!(api_unauth.status, StatusCode::UNAUTHORIZED);
    assert_eq!(api_unauth.envelope.code, "unauthenticated");
    assert!(!api_unauth.envelope.retryable);
    assert_eq!(api_unauth.retry_after_secs, None);

    let ingest_unauth = map_fault(&unauth, OperationKind::Ingest, req_id, &fixed);
    assert_eq!(ingest_unauth.status, StatusCode::FORBIDDEN);
    assert_eq!(ingest_unauth.envelope.code, "forbidden");
    assert_eq!(ingest_unauth.envelope.detail, "forbidden");
    assert!(!ingest_unauth.envelope.retryable);
    assert_eq!(ingest_unauth.retry_after_secs, None);

    // Forbidden on ingest is byte-identical to Unauthenticated on ingest (content-free, R-47).
    let ingest_forb = map_fault(
        &Fault::from(Cause::Forbidden),
        OperationKind::Ingest,
        req_id,
        &fixed,
    );
    assert_eq!(ingest_unauth, ingest_forb);

    // 3. NotFound -> 404, Conflict -> 409, TooLarge -> 413, Unsupported -> 501.
    for (cause, want_status, want_code) in [
        (Cause::NotFound, StatusCode::NOT_FOUND, "not_found"),
        (Cause::Conflict, StatusCode::CONFLICT, "conflict"),
        (Cause::TooLarge, StatusCode::PAYLOAD_TOO_LARGE, "too_large"),
        (
            Cause::Unsupported,
            StatusCode::NOT_IMPLEMENTED,
            "unsupported",
        ),
    ] {
        let m = map_fault(&Fault::from(cause), OperationKind::Api, req_id, &fixed);
        assert_eq!(m.status, want_status);
        assert_eq!(m.envelope.code, want_code);
        assert!(!m.envelope.retryable);
        assert_eq!(m.retry_after_secs, None);
    }

    // 4. Quota (O13-1): retryable rate limit / export concurrency cap -> 429 + Retry-After (1..=3);
    //    permanent QuotaExceeded -> 400 without Retry-After.
    let retryable_quota = Fault::at(
        Stage::NotCommitted,
        Cause::RetryableRefusal(Refusal::RateLimited),
    );
    for op in [
        OperationKind::Export,
        OperationKind::Ingest,
        OperationKind::Api,
    ] {
        let m = map_fault(&retryable_quota, op, req_id, &fixed);
        assert_eq!(m.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(m.envelope.retryable);
        assert_eq!(m.retry_after_secs, Some(2));
        assert_eq!(m.envelope.code, "quota");
    }

    let permanent_quota = Fault::from(Cause::QuotaExceeded);
    for op in [OperationKind::Export, OperationKind::Api] {
        let m = map_fault(&permanent_quota, op, req_id, &fixed);
        assert_eq!(m.status, StatusCode::BAD_REQUEST);
        assert!(!m.envelope.retryable);
        assert_eq!(m.retry_after_secs, None);
        assert_eq!(m.envelope.code, "quota");
    }
    // P-ingest-9 / D6-9 / ingestion-v1.md:74: On `/ingest/v1/*`, QuotaExceeded from admission
    // reservation MUST map to HTTP 429 + Retry-After (1..=3), NEVER 400!
    let ingest_quota = map_fault(&permanent_quota, OperationKind::Ingest, req_id, &fixed);
    assert_eq!(ingest_quota.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(ingest_quota.envelope.retryable);
    assert_eq!(ingest_quota.retry_after_secs, Some(2));
    assert_eq!(ingest_quota.envelope.code, "quota");

    // 5. Transient Unavailable / Stale -> 503 + Retry-After (1..=3) (R-44, P-replay-8).
    for cause in [
        Cause::NoLeader,
        Cause::QuorumLostOnReadFence,
        Cause::RetryableRefusal(Refusal::Overloaded),
        Cause::RetryableRefusal(Refusal::CatchingUp),
        Cause::ReadBehind,
    ] {
        let f = Fault::at(Stage::NotCommitted, cause);
        let m = map_fault(&f, OperationKind::Replay, req_id, &fixed);
        assert_eq!(m.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(m.envelope.retryable);
        assert_eq!(m.retry_after_secs, Some(2));
    }

    // 6. Latched / Closing / FailedClosed / Untyped / AppliedRejected -> 503 retryable:false NO Retry-After!
    for f in [
        Fault::at(Stage::Ambiguous, Cause::Latched),
        Fault::from(Cause::Closing),
        Fault::from(Cause::FailedClosed),
        Fault::from(Cause::Untyped),
        Fault::at(Stage::AppliedRejected, Cause::NoLeader),
    ] {
        let m = map_fault(&f, OperationKind::Ingest, req_id, &fixed);
        assert_eq!(m.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!m.envelope.retryable);
        assert_eq!(m.retry_after_secs, None);
    }

    // 7. R-44 resolving P-replay-8 / R-10:
    //    Corrupt -> 500 retryable:false, Timeout -> 504 retryable:false, Cancelled -> 499 retryable:false.
    for op in [
        OperationKind::Replay,
        OperationKind::Ingest,
        OperationKind::Api,
        OperationKind::Query,
    ] {
        let corrupt = map_fault(&Fault::from(Cause::Corrupt), op, req_id, &fixed);
        assert_eq!(corrupt.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!corrupt.envelope.retryable);
        assert_eq!(corrupt.retry_after_secs, None);
        assert_eq!(corrupt.envelope.code, "corrupt");

        let timeout = map_fault(&Fault::from(Cause::DeadlineExceeded), op, req_id, &fixed);
        assert_eq!(timeout.status, StatusCode::GATEWAY_TIMEOUT);
        assert!(!timeout.envelope.retryable);
        assert_eq!(timeout.retry_after_secs, None);
        assert_eq!(timeout.envelope.code, "timeout");

        let cancelled = map_fault(&Fault::from(Cause::Cancelled), op, req_id, &fixed);
        assert_eq!(cancelled.status, STATUS_CLIENT_CLOSED);
        assert_eq!(cancelled.status.as_u16(), 499);
        assert!(!cancelled.envelope.retryable);
        assert_eq!(cancelled.retry_after_secs, None);
        assert_eq!(cancelled.envelope.code, "cancelled");
    }
}

// obligation: D6-9, D6-10, P-ingest-9
#[test]
fn retry_after_jitter_is_deterministic_and_bounded_1_to_3_and_envelopes_are_safe() {
    let req_id = sample_req_id();
    let seeded_a = SeededRetryAfter::new(Seed(42));
    let seeded_b = SeededRetryAfter::new(Seed(42));

    let fault = Fault::at(Stage::NotCommitted, Cause::NoLeader);
    let mut seen = [false; 4];
    for _ in 0..64 {
        let ma = map_fault(&fault, OperationKind::Ingest, req_id, &seeded_a);
        let mb = map_fault(&fault, OperationKind::Ingest, req_id, &seeded_b);
        assert_eq!(ma.retry_after_secs, mb.retry_after_secs);
        let secs = ma.retry_after_secs.expect("retryable 503 has Retry-After");
        assert!((1..=3).contains(&secs));
        seen[secs as usize] = true;
    }
    assert!(seen[1] && seen[2] && seen[3], "jitter covers 1..=3");

    // Mixed-slot 422 carries safe slot numbers only (D6-10) and filters invalid slot >= 64.
    let mixed = HttpFault::MixedSlot {
        route_hints: vec![
            RouteHint::new(0, RouteSlot::new(3).expect("valid slot")),
            RouteHint::new(1, RouteSlot::new(19).expect("valid slot")),
            RouteHint {
                record_index: 2,
                expected_slot: 99,
            },
        ],
    };
    let mapping = mixed
        .to_mapping(OperationKind::Ingest, req_id, &seeded_a)
        .expect("mixed slot maps to envelope");
    assert_eq!(mapping.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!mapping.envelope.retryable);
    assert_eq!(mapping.retry_after_secs, None);
    assert_eq!(mapping.envelope.detail, "mixed_route_slot");
    assert_eq!(mapping.envelope.route_hints.len(), 2);
    assert_eq!(mapping.envelope.route_hints[0].expected_slot, 3);
    assert_eq!(mapping.envelope.route_hints[1].expected_slot, 19);

    // Unsupported media type -> 415; RevisionStale -> 409.
    let umt = HttpFault::UnsupportedMediaType
        .to_mapping(OperationKind::Ingest, req_id, &seeded_a)
        .expect("415 mapping");
    assert_eq!(umt.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert!(!umt.envelope.retryable);
    assert_eq!(umt.retry_after_secs, None);

    let rev = HttpFault::RevisionStale
        .to_mapping(OperationKind::Api, req_id, &seeded_a)
        .expect("409 mapping");
    assert_eq!(rev.status, StatusCode::CONFLICT);
    assert!(!rev.envelope.retryable);
    assert_eq!(rev.envelope.detail, "revision_stale");

    // Reason codes are bounded lowercase safe tokens only; raw user text never passes.
    assert!(is_safe_reason_code("mixed_route_slot"));
    assert!(!is_safe_reason_code("user input with spaces"));
    assert!(!is_safe_reason_code("<script>alert(1)</script>"));
    assert!(!is_safe_reason_code(""));

    // WireFaultEnvelope serializes required C01-1 fields.
    let json = serde_json::to_string(&mapping.envelope).expect("serialize envelope");
    let parsed: WireFaultEnvelope = serde_json::from_str(&json).expect("round-trip envelope");
    assert_eq!(parsed.code, Code::Invalid.as_str());
    assert_eq!(parsed.request_id, req_id.to_string());

    // StaleShards::to_mapping MUST sanitize shard identifiers identically to into_response (O64-1).
    let stale_shards = HttpFault::StaleShards {
        shards: vec![
            "<script>alert(1)</script>".to_owned(),
            "slot-03".to_owned(),
            "slot_12".to_owned(),
            "".to_owned(),
        ],
        retryable: true,
    };
    let stale_map = stale_shards
        .to_mapping(OperationKind::Query, req_id, &seeded_a)
        .expect("stale shards mapping");
    assert_eq!(stale_map.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(stale_map.envelope.retryable);
    assert!(stale_map.retry_after_secs.is_some());
    assert_eq!(stale_map.envelope.stale_shards, vec!["slot-03", "slot_12"]);

    // LanguageFault produces owned 400 envelope with bounded fields (D8-6).
    let lang_resp = HttpFault::Language {
        language_code: "unexpected_token",
        category: "syntax",
        source_range: SourceRange {
            start_byte: 4,
            end_byte: 9,
            start_rune: 4,
            end_rune: 9,
        },
        detail: "unexpected_token",
    }
    .into_response(OperationKind::Query, req_id, &seeded_a);
    assert_eq!(lang_resp.status(), StatusCode::BAD_REQUEST);
}
