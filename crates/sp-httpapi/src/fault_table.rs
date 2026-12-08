// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Canonical HTTP fault table (`D6-9`, `D6-10`, `O13-1`, `P-ingest-9`, `P-replay-8`,
//! controller rulings `R-44` and `R-47`).
//!
//! Every `(sp_model::Fault, OperationKind)` pair maps deterministically to an exact
//! `(StatusCode, Option<u64> retry_after_secs, FaultEnvelopeJson)` with NO invalid
//! `(status, retryable, Retry-After)` combinations:
//!
//! - `Invalid` -> `400` (`422` on `/ingest/v1/*` schema/route errors), `retryable: false`, no `Retry-After`
//! - `Unauthenticated` -> `401` on `/api/v1/*`; content-free `403 forbidden` on `/ingest/v1/*` (`R-47`)
//! - `Forbidden` -> `403` (`retryable: false`, content-free on `/ingest/v1/*`)
//! - `NotFound` -> `404` (`retryable: false`)
//! - `Conflict` -> `409` (`retryable: false`)
//! - `TooLarge` -> `413` (`retryable: false`)
//! - Unsupported media type / encoding -> `415` (`retryable: false`)
//! - Mixed-slot batch -> `422` (`D6-10`, safe `route_hints` with slot numbers only, zero raw payload)
//! - `Quota` -> `429` + `Retry-After: 1..=3` when retryable (`O13-1` — export concurrency cap is
//!   retryable) or on `/ingest/v1/*` (`P-ingest-9`, `D6-9`, `ingestion-v1.md:74`); `400` without
//!   `Retry-After` when permanent on non-ingest routes (`O13-1`)
//! - `Unavailable` / `Stale` -> `503` + `Retry-After: 1..=3` when retryable (`NoLeader`,
//!   `QuorumLostOnReadFence`, `RetryableRefusal`, `ReadBehind`); `503` `retryable: false` WITHOUT
//!   `Retry-After` when latched, closing, failed-closed, or applied-rejected
//! - `Corrupt` -> `500` `retryable: false`, no `Retry-After` (`R-44` resolving `P-replay-8` / `R-10`)
//! - `Timeout` -> `504` `retryable: false`, no `Retry-After` (`R-44`)
//! - `Cancelled` -> `499` `retryable: false`, no `Retry-After` (`R-44`)
//! - `Unsupported` -> `501` `retryable: false`, no `Retry-After`
//! - Optimistic revision conflict -> `409` `retryable: false`, no `Retry-After`

use std::sync::Mutex;

use axum::response::{IntoResponse, Response};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};
use sp_model::{Cause, Code, Fault, Id, RouteSlot};
use sp_sim::{Rng, Seed, SimRng};

/// HTTP status 499 Client Closed Request (`R-44`, `P-replay-8`).
pub const STATUS_CLIENT_CLOSED: StatusCode = match StatusCode::from_u16(499) {
    Ok(s) => s,
    Err(_) => unreachable!(),
};

/// Closed classification of the HTTP operation boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OperationKind {
    /// General `/api/v1/*` session, auth, admin, source-management, workflow, artifacts, console routes.
    Api,
    /// Source-authenticated `/ingest/v1/*` and `/adapters/v1/*` ingestion routes (`R-47`).
    Ingest,
    /// Query/format/discover/exemplar routes (`C06-2`, `D8-6`, `O64-1`).
    Query,
    /// Replay streaming and replay-indexed admission/lookup (`P-replay-8`, `R-44`).
    Replay,
    /// Asynchronous export submission and download (`O13-1`).
    Export,
    /// Live SSE ticket creation and stream delivery (`C05-10`, `C06-3`).
    Live,
    /// Node readiness probe (`GET /readyz`, `D7.1-15`, `R-46`).
    Health,
}

/// Deterministic, injectable generator for `Retry-After` jitter in `1..=3` seconds.
pub trait RetryAfterSource: Send + Sync {
    /// Returns a whole number of seconds in `1..=3`.
    fn next_retry_after_secs(&self) -> u64;
}

/// Seeded `SimRng`-backed `Retry-After` source producing uniform values in `1..=3`.
pub struct SeededRetryAfter {
    rng: Mutex<SimRng>,
}

impl SeededRetryAfter {
    /// Creates a new seeded retry-after generator from `seed`.
    pub fn new(seed: Seed) -> Self {
        Self {
            rng: Mutex::new(SimRng::new(seed)),
        }
    }
}

impl Default for SeededRetryAfter {
    fn default() -> Self {
        Self::new(Seed(0x5350_4854_5450_3031))
    }
}

impl RetryAfterSource for SeededRetryAfter {
    fn next_retry_after_secs(&self) -> u64 {
        let mut guard = self
            .rng
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        1 + (guard.next_u64() % 3)
    }
}

/// Fixed `Retry-After` source for deterministic unit assertions (clamped to `1..=3`).
#[derive(Clone, Copy, Debug)]
pub struct FixedRetryAfter(u64);

impl FixedRetryAfter {
    /// Creates a fixed retry-after generator clamped to `1..=3` seconds.
    pub const fn new(secs: u64) -> Self {
        let clamped = if secs < 1 {
            1
        } else if secs > 3 {
            3
        } else {
            secs
        };
        Self(clamped)
    }
}

impl RetryAfterSource for FixedRetryAfter {
    fn next_retry_after_secs(&self) -> u64 {
        self.0
    }
}

/// Safe slot hint returned on mixed-slot HTTP `422` refusals (`D6-10`): carries ONLY record index
/// and canonical slot number (`0..64`), NEVER any raw payload, label, or user input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteHint {
    pub record_index: usize,
    pub expected_slot: u16,
}

impl RouteHint {
    /// Builds a validated `RouteHint` from a canonical [`RouteSlot`].
    pub const fn new(record_index: usize, expected_slot: RouteSlot) -> Self {
        Self {
            record_index,
            expected_slot: expected_slot.get(),
        }
    }
}

/// Owned C06 language source span (`D8-6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRange {
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_rune: usize,
    pub end_rune: usize,
}

/// Owned C06 language diagnostic envelope (`D8-6`): never echoes query text or upstream HTTP status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanguageFault {
    pub code: String,
    pub language_code: String,
    pub category: String,
    pub source_range: SourceRange,
    pub detail: String,
    pub request_id: String,
}

/// Wire JSON error envelope (`C01-1`, `P-ingest-9`, `D6-10`, `O64-1`).
///
/// Every public error response carries `code`, `retryable`, `detail`, and `request_id` using
/// bounded static lowercase reason codes and NEVER echoes raw user input, payloads, or credentials.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireFaultEnvelope {
    pub code: String,
    pub retryable: bool,
    pub detail: String,
    pub request_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route_hints: Vec<RouteHint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stale_shards: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_version: Option<String>,
}

/// Result of mapping a fault onto the HTTP wire surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpFaultMapping {
    pub status: StatusCode,
    pub retry_after_secs: Option<u64>,
    pub envelope: WireFaultEnvelope,
}

impl HttpFaultMapping {
    /// Converts this fault mapping into an Axum HTTP response with mandatory API cache headers
    /// and conditional `Retry-After`.
    pub fn into_http_response(self) -> Response {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Some(secs) = self.retry_after_secs
            && let Ok(val) = HeaderValue::from_str(&secs.to_string())
        {
            headers.insert(header::RETRY_AFTER, val);
        }
        let body = serde_json::to_string(&self.envelope).unwrap_or_else(|_| {
            format!(
                "{{\"code\":\"unavailable\",\"retryable\":false,\"detail\":\"unavailable\",\"request_id\":\"{}\"}}",
                self.envelope.request_id
            )
        });
        (self.status, headers, body).into_response()
    }
}

/// Validates that a reason detail string is strictly a bounded safe reason code:
/// `1..=64` ASCII lowercase letters, digits, or underscores (never raw user input).
pub fn is_safe_reason_code(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Sanitizes any reason code to a closed bounded token, falling back to `fallback`.
pub fn sanitize_reason_code<'a>(candidate: &'a str, fallback: &'a str) -> &'a str {
    if is_safe_reason_code(candidate) {
        candidate
    } else {
        fallback
    }
}

/// Canonical mapping from every `(sp_model::Fault, OperationKind)` to `(StatusCode, Retry-After, Envelope)`.
///
/// Exhaustively matches every [`Code`] variant (no wildcard) so adding a new fault code in
/// `sp-model` fails compilation until classified here.
pub fn map_fault(
    fault: &Fault,
    op: OperationKind,
    request_id: Id,
    retry_after: &dyn RetryAfterSource,
) -> HttpFaultMapping {
    let req_id = request_id.to_string();

    // R-47: On `/ingest/v1/*`, ALL authentication and authorization denials collapse to
    // content-free `403 forbidden` with zero distinction between missing, invalid, or revoked keys.
    if op == OperationKind::Ingest
        && matches!(fault.code(), Code::Unauthenticated | Code::Forbidden)
    {
        return HttpFaultMapping {
            status: StatusCode::FORBIDDEN,
            retry_after_secs: None,
            envelope: WireFaultEnvelope {
                code: Code::Forbidden.as_str().to_owned(),
                retryable: false,
                detail: "forbidden".to_owned(),
                request_id: req_id,
                route_hints: Vec::new(),
                stale_shards: Vec::new(),
                current_version: None,
            },
        };
    }

    let (status, retryable, retry_after_secs) = match fault.code() {
        Code::Invalid => {
            let status = if op == OperationKind::Ingest {
                StatusCode::UNPROCESSABLE_ENTITY
            } else {
                StatusCode::BAD_REQUEST
            };
            (status, false, None)
        }
        Code::Unauthenticated => (StatusCode::UNAUTHORIZED, false, None),
        Code::Forbidden => (StatusCode::FORBIDDEN, false, None),
        Code::NotFound => (StatusCode::NOT_FOUND, false, None),
        Code::Conflict => (StatusCode::CONFLICT, false, None),
        Code::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, false, None),
        Code::Unsupported => (StatusCode::NOT_IMPLEMENTED, false, None),
        // O13-1 / P-ingest-9 / D6-9:
        // - On `/ingest/v1/*`, quota refusals (including `Cause::QuotaExceeded` from admission
        //   reservation) ALWAYS map to `429` + `Retry-After: 1..=3` (`ingestion-v1.md:74`).
        // - On non-ingest routes (`/api/v1/*`, `/exports`, etc.), retryable quota refusals (rate
        //   limit / export concurrency cap) map to `429` + `Retry-After: 1..=3`, while permanent
        //   quota exhaustion maps to `400` without `Retry-After` (`O13-1`).
        Code::Quota => {
            if fault.retryable() || op == OperationKind::Ingest {
                let secs = retry_after.next_retry_after_secs().clamp(1, 3);
                (StatusCode::TOO_MANY_REQUESTS, true, Some(secs))
            } else {
                (StatusCode::BAD_REQUEST, false, None)
            }
        }
        // R-44 & P-replay-8: transient Unavailable / Stale -> 503 + Retry-After (1..=3);
        // latched / closing / failed-closed / applied-rejected -> 503 retryable:false WITHOUT Retry-After.
        Code::Unavailable | Code::Stale => {
            if fault.retryable() && !fault.latched() {
                let secs = retry_after.next_retry_after_secs().clamp(1, 3);
                (StatusCode::SERVICE_UNAVAILABLE, true, Some(secs))
            } else {
                (StatusCode::SERVICE_UNAVAILABLE, false, None)
            }
        }
        // R-44 resolving P-replay-8 / R-10:
        Code::Corrupt => (StatusCode::INTERNAL_SERVER_ERROR, false, None),
        Code::Timeout => (StatusCode::GATEWAY_TIMEOUT, false, None),
        Code::Cancelled => (STATUS_CLIENT_CLOSED, false, None),
    };

    let code_str = fault.code().as_str();
    let detail_str = sanitize_reason_code(fault.detail(), code_str);

    HttpFaultMapping {
        status,
        retry_after_secs,
        envelope: WireFaultEnvelope {
            code: code_str.to_owned(),
            retryable,
            detail: detail_str.to_owned(),
            request_id: req_id,
            route_hints: Vec::new(),
            stale_shards: Vec::new(),
            current_version: None,
        },
    }
}

/// Rich HTTP-boundary error combining canonical [`sp_model::Fault`] with explicit HTTP-level
/// typed refusals (`415`, mixed-slot `422`, `RevisionStale` `409`, shard-named `Stale`,
/// explicit `RateLimited` `429`, and owned C06 `LanguageFault`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpFault {
    /// A core domain fault mapped through [`map_fault`].
    Model(Fault),
    /// Unsupported `Content-Type` or `Content-Encoding` (`415`, `P-ingest-9`, `D6-9`).
    UnsupportedMediaType,
    /// Schema/validation failure on ingestion (`422`, `D6-9`, `P-ingest-9`) with static bounded reason code.
    SchemaInvalid(&'static str),
    /// Generic `400 Bad Request` (`code: "invalid"`) with explicit static bounded reason code.
    BadRequest(&'static str),
    /// Mixed-slot batch refusal (`422`, `D6-10`) carrying ONLY safe slot hints, zero raw payload.
    MixedSlot { route_hints: Vec<RouteHint> },
    /// Optimistic revision/version conflict (`409`, `retryable: false`).
    RevisionStale,
    /// Optimistic version conflict carrying the authoritative current version (`409`, `C07-4`, `C08-1`).
    VersionConflict {
        detail: &'static str,
        current_version: u64,
    },
    /// Explicit rate-limit / throttle refusal with caller-bounded `Retry-After` (>= 1 s) (`O13-1`).
    RateLimited { retry_after_secs: u64 },
    /// Read behind requested cut naming the stale shards (`O64-1`).
    StaleShards {
        shards: Vec<String>,
        retryable: bool,
    },
    /// Owned C06 query language error (`D8-6`, `400`).
    Language {
        language_code: &'static str,
        category: &'static str,
        source_range: SourceRange,
        detail: &'static str,
    },
    /// Owned C06 query language error with owned static-safe strings from `sp-query` (`D8-6`, `400`).
    LanguageOwned {
        language_code: String,
        category: String,
        source_range: SourceRange,
        detail: String,
    },
}

impl From<Fault> for HttpFault {
    fn from(fault: Fault) -> Self {
        HttpFault::Model(fault)
    }
}

impl From<Cause> for HttpFault {
    fn from(cause: Cause) -> Self {
        HttpFault::Model(Fault::from(cause))
    }
}

impl From<sp_ingest::NormalizeError> for HttpFault {
    fn from(err: sp_ingest::NormalizeError) -> Self {
        match err {
            sp_ingest::NormalizeError::Fault(f) => HttpFault::Model(f),
            sp_ingest::NormalizeError::MixedSlot(m) => HttpFault::MixedSlot {
                route_hints: m
                    .hints
                    .into_iter()
                    .map(|h| RouteHint::new(h.record_index, h.expected_slot))
                    .collect(),
            },
            sp_ingest::NormalizeError::PolicyStale { .. } => {
                HttpFault::SchemaInvalid("policy_stale")
            }
        }
    }
}

impl From<sp_ingest::AdapterError> for HttpFault {
    fn from(err: sp_ingest::AdapterError) -> Self {
        match err {
            sp_ingest::AdapterError::Fault(f) => HttpFault::Model(f),
            sp_ingest::AdapterError::Normalize(n) => HttpFault::from(n),
            sp_ingest::AdapterError::PolicyStale { .. } => HttpFault::SchemaInvalid("policy_stale"),
            sp_ingest::AdapterError::Unrepresentable(_) => HttpFault::from(Cause::Unsupported),
            sp_ingest::AdapterError::PartialFailure(p) => HttpFault::Model(p.aggregate_fault),
        }
    }
}

impl From<sp_replica::reads::ReadError> for HttpFault {
    fn from(err: sp_replica::reads::ReadError) -> Self {
        HttpFault::Model(err.fault())
    }
}

fn sanitize_stale_shards(shards: &[String]) -> Vec<String> {
    shards
        .iter()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
        .take(128)
        .cloned()
        .collect()
}

impl HttpFault {
    /// Converts this `HttpFault` into a finalized HTTP [`Response`] carrying the request's
    /// correlation ID and canonical status/headers/envelope.
    pub fn into_response(
        self,
        op: OperationKind,
        request_id: Id,
        retry_after: &dyn RetryAfterSource,
    ) -> Response {
        if let Some(mapping) = self.to_mapping(op, request_id, retry_after) {
            return mapping.into_http_response();
        }
        match self {
            HttpFault::Language {
                language_code,
                category,
                source_range,
                detail,
            } => {
                let body = LanguageFault {
                    code: "language".to_owned(),
                    language_code: sanitize_reason_code(language_code, "syntax_error").to_owned(),
                    category: sanitize_reason_code(category, "syntax").to_owned(),
                    source_range,
                    detail: sanitize_reason_code(detail, "language_error").to_owned(),
                    request_id: request_id.to_string(),
                };
                let mut headers = HeaderMap::new();
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                let raw = serde_json::to_string(&body).unwrap_or_else(|_| {
                    format!(
                        "{{\"code\":\"language\",\"language_code\":\"syntax_error\",\"category\":\"syntax\",\"detail\":\"language_error\",\"request_id\":\"{request_id}\"}}"
                    )
                });
                (StatusCode::BAD_REQUEST, headers, raw).into_response()
            }
            HttpFault::LanguageOwned {
                language_code,
                category,
                source_range,
                detail,
            } => {
                let clean_code = if !language_code.is_empty()
                    && language_code.len() <= 96
                    && language_code
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
                {
                    language_code
                } else {
                    "syntax.error".to_owned()
                };
                let clean_cat = sanitize_reason_code(&category, "syntax").to_owned();
                let clean_detail: String = detail
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(256)
                    .collect();
                let body = LanguageFault {
                    code: "language".to_owned(),
                    language_code: clean_code,
                    category: clean_cat,
                    source_range,
                    detail: if clean_detail.is_empty() {
                        "language error".to_owned()
                    } else {
                        clean_detail
                    },
                    request_id: request_id.to_string(),
                };
                let mut headers = HeaderMap::new();
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                let raw = serde_json::to_string(&body).unwrap_or_else(|_| {
                    format!(
                        "{{\"code\":\"language\",\"language_code\":\"syntax.error\",\"category\":\"syntax\",\"detail\":\"language error\",\"request_id\":\"{request_id}\"}}"
                    )
                });
                (StatusCode::BAD_REQUEST, headers, raw).into_response()
            }
            _ => unreachable!("every non-Language HttpFault produces a mapping"),
        }
    }

    /// Maps an `HttpFault` to its [`HttpFaultMapping`] when it is a standard fault envelope.
    pub fn to_mapping(
        &self,
        op: OperationKind,
        request_id: Id,
        retry_after: &dyn RetryAfterSource,
    ) -> Option<HttpFaultMapping> {
        match self {
            HttpFault::Model(f) => Some(map_fault(f, op, request_id, retry_after)),
            HttpFault::UnsupportedMediaType => Some(HttpFaultMapping {
                status: StatusCode::UNSUPPORTED_MEDIA_TYPE,
                retry_after_secs: None,
                envelope: WireFaultEnvelope {
                    code: Code::Unsupported.as_str().to_owned(),
                    retryable: false,
                    detail: "unsupported_media_type".to_owned(),
                    request_id: request_id.to_string(),
                    route_hints: Vec::new(),
                    stale_shards: Vec::new(),
                    current_version: None,
                },
            }),
            HttpFault::SchemaInvalid(detail) => Some(HttpFaultMapping {
                status: StatusCode::UNPROCESSABLE_ENTITY,
                retry_after_secs: None,
                envelope: WireFaultEnvelope {
                    code: Code::Invalid.as_str().to_owned(),
                    retryable: false,
                    detail: sanitize_reason_code(detail, "invalid").to_owned(),
                    request_id: request_id.to_string(),
                    route_hints: Vec::new(),
                    stale_shards: Vec::new(),
                    current_version: None,
                },
            }),
            HttpFault::BadRequest(detail) => Some(HttpFaultMapping {
                status: StatusCode::BAD_REQUEST,
                retry_after_secs: None,
                envelope: WireFaultEnvelope {
                    code: Code::Invalid.as_str().to_owned(),
                    retryable: false,
                    detail: sanitize_reason_code(detail, "invalid").to_owned(),
                    request_id: request_id.to_string(),
                    route_hints: Vec::new(),
                    stale_shards: Vec::new(),
                    current_version: None,
                },
            }),
            HttpFault::MixedSlot { route_hints } => Some(HttpFaultMapping {
                status: StatusCode::UNPROCESSABLE_ENTITY,
                retry_after_secs: None,
                envelope: WireFaultEnvelope {
                    code: Code::Invalid.as_str().to_owned(),
                    retryable: false,
                    detail: "mixed_route_slot".to_owned(),
                    request_id: request_id.to_string(),
                    route_hints: route_hints
                        .iter()
                        .copied()
                        .filter(|h| h.expected_slot < sp_model::ROUTE_SLOTS)
                        .take(sp_model::MAX_RECORDS)
                        .collect(),
                    stale_shards: Vec::new(),
                    current_version: None,
                },
            }),
            HttpFault::RevisionStale => Some(HttpFaultMapping {
                status: StatusCode::CONFLICT,
                retry_after_secs: None,
                envelope: WireFaultEnvelope {
                    code: Code::Conflict.as_str().to_owned(),
                    retryable: false,
                    detail: "revision_stale".to_owned(),
                    request_id: request_id.to_string(),
                    route_hints: Vec::new(),
                    stale_shards: Vec::new(),
                    current_version: None,
                },
            }),
            HttpFault::VersionConflict {
                detail,
                current_version,
            } => Some(HttpFaultMapping {
                status: StatusCode::CONFLICT,
                retry_after_secs: None,
                envelope: WireFaultEnvelope {
                    code: Code::Conflict.as_str().to_owned(),
                    retryable: false,
                    detail: sanitize_reason_code(detail, "conflict").to_owned(),
                    request_id: request_id.to_string(),
                    route_hints: Vec::new(),
                    stale_shards: Vec::new(),
                    current_version: Some(sp_model::format_canonical_u64(*current_version)),
                },
            }),
            HttpFault::RateLimited { retry_after_secs } => Some(HttpFaultMapping {
                status: StatusCode::TOO_MANY_REQUESTS,
                retry_after_secs: Some((*retry_after_secs).max(1)),
                envelope: WireFaultEnvelope {
                    code: "rate_limited".to_owned(),
                    retryable: true,
                    detail: "rate_limited".to_owned(),
                    request_id: request_id.to_string(),
                    route_hints: Vec::new(),
                    stale_shards: Vec::new(),
                    current_version: None,
                },
            }),
            HttpFault::StaleShards { shards, retryable } => Some(HttpFaultMapping {
                status: StatusCode::SERVICE_UNAVAILABLE,
                retry_after_secs: if *retryable {
                    Some(retry_after.next_retry_after_secs().clamp(1, 3))
                } else {
                    None
                },
                envelope: WireFaultEnvelope {
                    code: Code::Stale.as_str().to_owned(),
                    retryable: *retryable,
                    detail: "read_behind".to_owned(),
                    request_id: request_id.to_string(),
                    route_hints: Vec::new(),
                    stale_shards: sanitize_stale_shards(shards),
                    current_version: None,
                },
            }),
            HttpFault::Language { .. } | HttpFault::LanguageOwned { .. } => None,
        }
    }
}
