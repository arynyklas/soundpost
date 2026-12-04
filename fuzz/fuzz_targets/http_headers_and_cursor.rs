// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Phase 3 fuzz target (`I-g3-1`): HTTP CORS/Origin validation, header parsing, pagination cursor
//! HMAC sign/verify, live SSE query/header parsing, UI console path matching, and fault mapping.
#![no_main]

use core::time::Duration;

use http::{HeaderMap, HeaderName, HeaderValue, Method};
use libfuzzer_sys::fuzz_target;
use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch};
use sp_httpapi::cursor::{CursorBinding, CursorKey, issue_cursor, verify_cursor};
use sp_httpapi::fault_table::{
    FixedRetryAfter, OperationKind, is_safe_reason_code, map_fault, sanitize_reason_code,
};
use sp_httpapi::live_sse::parse_live_params;
use sp_httpapi::middleware::{
    check_same_origin, extract_bearer_token, extract_cookie, extract_csrf_token,
    extract_elevation_header, header_budget_bytes, is_exact_https_origin, parse_adapter_auth,
    parse_ingest_auth, resolve_request_id, sanitize_ui_plain_text, validate_ingest_preflight,
    validate_ui_bounded_text,
};
use sp_httpapi::uibundle::{is_console_entity_id, is_console_path, is_hashed_asset};
use sp_model::{Cause, Fault, Id, InvalidReason, Refusal};
use sp_sim::Wall;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);

    // 1. CORS/Origin, console path, and UI text sanitization.
    let _ = is_exact_https_origin(&text);
    let _ = is_console_path(&text);
    let _ = is_console_entity_id(&text);
    let _ = is_hashed_asset(&text);
    let sanitized = sanitize_ui_plain_text(&text, 256);
    assert!(!sanitized.contains('<') && !sanitized.contains('>'));
    let _ = validate_ui_bounded_text(&text, 256, false);
    let _ = is_safe_reason_code(&text);
    let safe_reason = sanitize_reason_code(&text, "invalid");
    assert!(is_safe_reason_code(safe_reason));

    // 2. Arbitrary HeaderMap construction from fuzz bytes (lines of `Name: Value`).
    let mut headers = HeaderMap::new();
    for line in text.split('\n').take(32) {
        if let Some((k, v)) = line.split_once(':')
            && let Ok(name) = HeaderName::from_bytes(k.trim().as_bytes())
            && let Ok(val) = HeaderValue::from_str(v.trim())
        {
            headers.append(name, val);
        }
    }
    let _ = header_budget_bytes(&headers);
    let _ = resolve_request_id(&headers);
    let _ = extract_bearer_token(&headers);
    let _ = extract_cookie(&headers, "__Host-soundpost");
    let _ = extract_csrf_token(&headers);
    let _ = parse_ingest_auth(&headers);
    let _ = parse_adapter_auth(&headers);
    let _ = validate_ingest_preflight(&headers);
    let _ = check_same_origin(&Method::POST, &headers, Some("localhost:8443"));
    let _ = check_same_origin(&Method::GET, &headers, Some("localhost:8443"));
    let _ = extract_elevation_header(&headers, OperationKind::Query);
    let _ = extract_elevation_header(&headers, OperationKind::Api);
    let _ = parse_live_params(Some(&text), &headers);

    // 3. Cursor HMAC-SHA256 verification on arbitrary tokens + round-trip with valid binding.
    let org = Id::from_bytes([1u8; 16]).expect("id");
    let proj = Id::from_bytes([2u8; 16]).expect("id");
    let principal = Id::from_bytes([3u8; 16]).expect("id");
    let scope = issue_scope(
        org,
        principal,
        PolicyEpoch::new(1),
        &[(proj, Permission::TelemetryRead)],
        &[],
    );
    let binding = CursorBinding::from_scope(&scope, &[proj], 1, "issues");
    let key = CursorKey::from_bytes([0x42u8; 32]);
    let now = Wall::from_nanos(1_765_000_000_000_000_000);
    let _ = verify_cursor(&key, &text, &binding, now);

    let last_key = text.chars().take(128).collect::<String>();
    if let Ok(tok) = issue_cursor(
        &key,
        &binding,
        data.len() as u64,
        &last_key,
        now,
        Duration::from_secs(60),
    ) {
        let verified = verify_cursor(&key, &tok, &binding, now).expect("valid cursor must verify");
        assert_eq!(verified.offset, data.len() as u64);
        assert_eq!(verified.last_key, last_key);
    }

    // 4. Fault mapping stability across operations.
    let cause = match data.first().copied().unwrap_or(0) % 9 {
        0 => Cause::Invalid(InvalidReason::Batch),
        1 => Cause::Unauthenticated,
        2 => Cause::Forbidden,
        3 => Cause::NotFound,
        4 => Cause::Conflict,
        5 => Cause::Corrupt,
        6 => Cause::DeadlineExceeded,
        7 => Cause::Cancelled,
        _ => Cause::RetryableRefusal(Refusal::Overloaded),
    };
    let fault = Fault::from(cause);
    let req_id = Id::from_bytes([9u8; 16]).expect("id");
    for op in [
        OperationKind::Api,
        OperationKind::Ingest,
        OperationKind::Query,
        OperationKind::Live,
    ] {
        let mapped = map_fault(&fault, op, req_id, &FixedRetryAfter::new(2));
        assert!(is_safe_reason_code(&mapped.envelope.detail));
    }
});
