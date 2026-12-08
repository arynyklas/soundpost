// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! HTTP security middleware, request correlation, header budget, strict `/ingest/v1/*` auth &
//! CORS enforcement, cookie/CSRF protection, and UI-safe plain-text guards
//! (`C03-4`, `C11-2`, `C11-5`, `D2-2`, `O64-1`, `P-ingest-5`).

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use sp_auth::oidc::TrustedProxySelector;
use sp_model::{Cause, Fault, Id, InvalidReason, sha256};

use crate::fault_table::{OperationKind, WireFaultEnvelope};

/// Maximum total request header budget in bytes (`D2-2`, `16384` bytes).
pub const MAX_HEADER_BYTES: usize = 16_384;

/// Maximum length of a UI-safe bounded plain-text value (`C11-5`).
pub const MAX_UI_TEXT_BYTES: usize = 512;

/// Canonical request correlation header.
pub const HEADER_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
/// Primary CSRF synchronizer token header (`C11-2`).
pub const HEADER_CSRF_PRIMARY: HeaderName = HeaderName::from_static("x-soundpost-csrf");
/// Compatibility CSRF header sent by unchanged console builds.
pub const HEADER_CSRF_COMPAT: HeaderName = HeaderName::from_static("x-csrf-token");
/// Browser ingestion source key header (`C03-4`, `P-ingest-5`).
pub const HEADER_INGEST_SOURCE: HeaderName = HeaderName::from_static("x-soundpost-source");
/// Scoped instance-admin elevation audit ID header (`O64-1`).
pub const HEADER_ELEVATION: HeaderName = HeaderName::from_static("x-soundpost-elevation");
/// Ingestion durable receipt ID response header (`C03-4`, `P-ingest-5`).
pub const HEADER_INGEST_RECEIPT: HeaderName = HeaderName::from_static("x-soundpost-receipt");
/// Ingestion durable cursor response header (`C03-4`, `P-ingest-5`).
pub const HEADER_INGEST_CURSOR: HeaderName = HeaderName::from_static("x-soundpost-cursor");

/// Default strict API Content-Security-Policy header.
pub const API_CSP: &str = "default-src 'none'; frame-ancestors 'none'";
/// Mandatory HSTS header value (`max-age=31536000`).
pub const HSTS_VALUE: &str = "max-age=31536000";
/// Exact allowed methods for `/ingest/v1/*` CORS preflight.
pub const INGEST_CORS_ALLOW_METHODS: &str = "POST, OPTIONS";
/// Exact allowed request headers for `/ingest/v1/*` CORS preflight.
pub const INGEST_CORS_ALLOW_HEADERS: &str = "Content-Type, Content-Encoding, X-Soundpost-Source";
/// Exposed response headers for `/ingest/v1/*` (`C03-4`, `P-ingest-5`).
pub const INGEST_CORS_EXPOSE_HEADERS: &str =
    "X-Request-ID, Retry-After, X-Soundpost-Receipt, X-Soundpost-Cursor";

/// Request-scoped correlation ID inserted into request extensions by [`security_middleware`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestId(pub Id);

/// Request-scoped resolved client IP inserted by [`security_middleware`] / TLS server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientIp(pub IpAddr);

static REQ_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Generates a fresh nonzero 128-bit correlation [`Id`] deterministically without ambient `rand`.
pub fn generate_request_id() -> Id {
    let seq = REQ_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut input = [0u8; 32];
    input[..16].copy_from_slice(b"sp-httpapi/reqid");
    input[16..24].copy_from_slice(&seq.to_be_bytes());
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0u64, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    input[24..32].copy_from_slice(&now_ns.to_be_bytes());
    let digest = sha256(&input);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    if bytes == [0u8; 16] {
        bytes[15] = 1;
    }
    Id::from_bytes(bytes).expect("nonzero request id")
}

/// Extracts an incoming canonical 32-hex `X-Request-ID` if single and valid, otherwise generates
/// a fresh [`Id`].
pub fn resolve_request_id(headers: &HeaderMap) -> Id {
    let mut iter = headers.get_all(&HEADER_REQUEST_ID).iter();
    if let Some(first) = iter.next()
        && iter.next().is_none()
        && let Ok(raw) = first.to_str()
        && let Ok(parsed) = raw.parse::<Id>()
    {
        return parsed;
    }
    generate_request_id()
}

/// Computes the total byte budget consumed by `headers` (name + `": "` + value + `"\r\n"`).
pub fn header_budget_bytes(headers: &HeaderMap) -> usize {
    headers
        .iter()
        .map(|(name, val)| name.as_str().len() + 2 + val.as_bytes().len() + 2)
        .sum()
}

/// Exact routes permitted to carry the `X-Soundpost-Elevation` header (`O64-1`).
const ELEVATION_ALLOWED_PATHS: [&str; 4] = [
    "/api/v1/query",
    "/api/v1/query/format",
    "/api/v1/discover",
    "/api/v1/exemplars",
];

/// Global security middleware enforcing:
/// - `X-Request-ID` propagation/generation
/// - `MAX_HEADER_BYTES` (`16384`) header budget enforcement
/// - Central `X-Soundpost-Elevation` route gate (`O64-1`: ONLY query/format/discover/exemplars)
/// - `X-Content-Type-Options: nosniff`
/// - `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` (unless UI route sets its own CSP)
/// - `Strict-Transport-Security: max-age=31536000`
/// - `Cache-Control: no-store` on API responses (unless explicitly set, e.g., hashed immutable UI assets)
/// - Prohibits `Set-Cookie` and `Access-Control-Allow-Credentials` on `/ingest/v1/*` and `/adapters/v1/*` (`C03-4`, `P-ingest-5`)
pub async fn security_middleware(mut req: Request, next: Next) -> Response {
    let request_id = resolve_request_id(req.headers());
    req.extensions_mut().insert(RequestId(request_id));
    let path = req.uri().path();
    let is_ingest_path = path.starts_with("/ingest/v1/") || path.starts_with("/adapters/v1/");
    let is_api_path = path.starts_with("/api/v1/") || is_ingest_path || path == "/readyz";

    if header_budget_bytes(req.headers()) > MAX_HEADER_BYTES {
        let mut resp = header_too_large_response(request_id);
        apply_security_headers(resp.headers_mut(), request_id, is_api_path, is_ingest_path);
        return resp;
    }

    // O64-1: Scoped elevation header is ONLY accepted on query/format/discover/exemplar reads.
    if req.headers().contains_key(&HEADER_ELEVATION) && !ELEVATION_ALLOWED_PATHS.contains(&path) {
        let mut resp = forbidden_response(request_id);
        apply_security_headers(resp.headers_mut(), request_id, true, is_ingest_path);
        return resp;
    }

    let mut resp = next.run(req).await;
    apply_security_headers(resp.headers_mut(), request_id, is_api_path, is_ingest_path);
    resp
}

fn forbidden_response(request_id: Id) -> Response {
    let env = WireFaultEnvelope {
        code: "forbidden".to_owned(),
        retryable: false,
        detail: "forbidden".to_owned(),
        request_id: request_id.to_string(),
        route_hints: Vec::new(),
        stale_shards: Vec::new(),
        current_version: None,
    };
    let body = serde_json::to_string(&env).unwrap_or_else(|_| {
        format!(
            "{{\"code\":\"forbidden\",\"retryable\":false,\"detail\":\"forbidden\",\"request_id\":\"{request_id}\"}}"
        )
    });
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::FORBIDDEN, headers, body).into_response()
}

fn header_too_large_response(request_id: Id) -> Response {
    let env = WireFaultEnvelope {
        code: "too_large".to_owned(),
        retryable: false,
        detail: "headers_too_large".to_owned(),
        request_id: request_id.to_string(),
        route_hints: Vec::new(),
        stale_shards: Vec::new(),
        current_version: None,
    };
    let body = serde_json::to_string(&env).unwrap_or_else(|_| {
        format!(
            "{{\"code\":\"too_large\",\"retryable\":false,\"detail\":\"headers_too_large\",\"request_id\":\"{request_id}\"}}"
        )
    });
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE, headers, body).into_response()
}

/// Applies mandatory security headers to `headers`.
pub fn apply_security_headers(
    headers: &mut HeaderMap,
    request_id: Id,
    is_api_path: bool,
    is_ingest_path: bool,
) {
    if let Ok(val) = HeaderValue::from_str(&request_id.to_string()) {
        headers.insert(HEADER_REQUEST_ID, val);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if !headers.contains_key(header::CONTENT_SECURITY_POLICY) {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(API_CSP),
        );
    }
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static(HSTS_VALUE),
    );
    if is_api_path && !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    // Defense-in-depth for C03-4 / P-ingest-5: ingestion endpoints NEVER emit cookies or
    // Access-Control-Allow-Credentials, and NEVER emit wildcard ACAO with credentials.
    if is_ingest_path {
        headers.remove(header::SET_COOKIE);
        headers.remove(header::ACCESS_CONTROL_ALLOW_CREDENTIALS);
    }
}

/// Resolves the effective client IP using `TrustedProxySelector` and optional `X-Forwarded-For`.
pub fn resolve_client_ip(
    selector: &TrustedProxySelector,
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
) -> Option<IpAddr> {
    let peer = peer_ip?;
    let xff = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok());
    Some(selector.select_client_ip(peer, xff))
}

/// Validated ingestion credential header parsed strictly per `C03-4` and `P-ingest-5`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngestAuthHeader {
    /// Private source token from `Authorization: Bearer <token>`.
    Private {
        token: String,
        origin: Option<String>,
    },
    /// Public browser key from `X-Soundpost-Source: <key>` with an exact HTTPS `Origin`.
    Browser { key: String, origin: String },
}

/// Validates whether `origin` is an exact `https://host[:port]` origin with no path, query,
/// fragment, credentials, whitespace, or wildcard (`C03-4`, `P-ingest-5`).
pub fn is_exact_https_origin(origin: &str) -> bool {
    let Some(rest) = origin.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty()
        || rest.len() > 255
        || rest.contains('*')
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return false;
    }
    // Reject trailing/leading colon or malformed IPv6 brackets.
    if rest.starts_with(':') || rest.ends_with(':') {
        return false;
    }
    if let Some(after_bracket) = rest.strip_prefix('[') {
        let Some((addr, port_part)) = after_bracket.split_once(']') else {
            return false;
        };
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if !port_part.is_empty() {
            let Some(port_str) = port_part.strip_prefix(':') else {
                return false;
            };
            return !port_str.is_empty() && port_str.parse::<u16>().is_ok_and(|p| p > 0);
        }
        return true;
    }
    let (host, port_opt) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return false;
    }
    if let Some(p) = port_opt {
        return !p.is_empty() && p.parse::<u16>().is_ok_and(|port| port > 0);
    }
    true
}

/// Parses and validates `/ingest/v1/*` authentication headers (`C03-4`, `P-ingest-5`, `R-47`).
///
/// Denies with `Cause::Forbidden` (which maps to content-free `403 forbidden` on ingest):
/// - Any `Cookie` header present
/// - Duplicate `Authorization`, `X-Soundpost-Source`, or `Origin` headers
/// - Simultaneous `Authorization` and `X-Soundpost-Source` (mixed credential classes)
/// - Browser ingest without an exact HTTPS `Origin`
/// - Missing or malformed `Bearer <token>` on private ingest
pub fn parse_ingest_auth(headers: &HeaderMap) -> Result<IngestAuthHeader, Fault> {
    if headers.contains_key(header::COOKIE) {
        return Err(Fault::from(Cause::Forbidden));
    }
    if headers.get_all(header::AUTHORIZATION).iter().count() > 1
        || headers.get_all(&HEADER_INGEST_SOURCE).iter().count() > 1
        || headers.get_all(header::ORIGIN).iter().count() > 1
    {
        return Err(Fault::from(Cause::Forbidden));
    }

    let origin_opt = match headers.get(header::ORIGIN) {
        Some(v) => {
            let s = v.to_str().map_err(|_| Fault::from(Cause::Forbidden))?;
            if s.is_empty() {
                return Err(Fault::from(Cause::Forbidden));
            }
            Some(s.to_owned())
        }
        None => None,
    };

    let browser_opt = headers.get(&HEADER_INGEST_SOURCE);
    let bearer_opt = headers.get(header::AUTHORIZATION);

    if let Some(browser_hdr) = browser_opt {
        if bearer_opt.is_some() {
            return Err(Fault::from(Cause::Forbidden));
        }
        let key = browser_hdr
            .to_str()
            .map_err(|_| Fault::from(Cause::Forbidden))?;
        if key.is_empty() || key.len() > 256 || key.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return Err(Fault::from(Cause::Forbidden));
        }
        let Some(origin) = origin_opt else {
            return Err(Fault::from(Cause::Forbidden));
        };
        if !is_exact_https_origin(&origin) {
            return Err(Fault::from(Cause::Forbidden));
        }
        return Ok(IngestAuthHeader::Browser {
            key: key.to_owned(),
            origin,
        });
    }

    let bearer_hdr = bearer_opt.ok_or_else(|| Fault::from(Cause::Forbidden))?;
    let raw_auth = bearer_hdr
        .to_str()
        .map_err(|_| Fault::from(Cause::Forbidden))?;
    let Some((scheme, token)) = raw_auth.split_once(' ') else {
        return Err(Fault::from(Cause::Forbidden));
    };
    if scheme != "Bearer"
        || token.is_empty()
        || token.len() > 512
        || token.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err(Fault::from(Cause::Forbidden));
    }
    Ok(IngestAuthHeader::Private {
        token: token.to_owned(),
        origin: origin_opt,
    })
}

/// Parses and validates `/adapters/v1/*` server-side input-bridge authentication (`C03-4`, `P-ingest-5`).
///
/// Server-side migration bridges accept ONLY `Authorization: Bearer <token>`: any `Cookie`,
/// `Origin`, or `X-Soundpost-Source` header is denied with content-free `403 forbidden`.
pub fn parse_adapter_auth(headers: &HeaderMap) -> Result<IngestAuthHeader, Fault> {
    if headers.contains_key(header::ORIGIN) || headers.contains_key(&HEADER_INGEST_SOURCE) {
        return Err(Fault::from(Cause::Forbidden));
    }
    match parse_ingest_auth(headers)? {
        auth @ IngestAuthHeader::Private { origin: None, .. } => Ok(auth),
        _ => Err(Fault::from(Cause::Forbidden)),
    }
}

/// Applies exact-origin CORS response headers for `/ingest/v1/*` (`C03-4`, `P-ingest-5`).
///
/// NEVER emits `Access-Control-Allow-Origin: *` and NEVER emits `Access-Control-Allow-Credentials`.
pub fn apply_ingest_cors_headers(headers: &mut HeaderMap, exact_origin: &str) {
    if !is_exact_https_origin(exact_origin) {
        return;
    }
    if let Ok(val) = HeaderValue::from_str(exact_origin) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
        headers.append(header::VARY, HeaderValue::from_static("Origin"));
        headers.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static(INGEST_CORS_EXPOSE_HEADERS),
        );
    }
}

/// Validates an `OPTIONS /ingest/v1/{batches,receipts,source}` CORS preflight request (`C03-4`, `P-ingest-5`).
///
/// Returns the validated exact `Origin` when valid, or `Err(Fault::from(Cause::Forbidden))`.
pub fn validate_ingest_preflight(headers: &HeaderMap) -> Result<String, Fault> {
    if headers.contains_key(header::COOKIE) {
        return Err(Fault::from(Cause::Forbidden));
    }
    if headers.get_all(header::ORIGIN).iter().count() != 1 {
        return Err(Fault::from(Cause::Forbidden));
    }
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| Fault::from(Cause::Forbidden))?;
    if !is_exact_https_origin(origin) {
        return Err(Fault::from(Cause::Forbidden));
    }

    if headers
        .get_all(header::ACCESS_CONTROL_REQUEST_METHOD)
        .iter()
        .count()
        != 1
    {
        return Err(Fault::from(Cause::Forbidden));
    }
    let req_method = headers
        .get(header::ACCESS_CONTROL_REQUEST_METHOD)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| Fault::from(Cause::Forbidden))?;
    if req_method != "POST" && req_method != "OPTIONS" {
        return Err(Fault::from(Cause::Forbidden));
    }

    for req_hdrs_val in headers.get_all(header::ACCESS_CONTROL_REQUEST_HEADERS) {
        let req_hdrs = req_hdrs_val
            .to_str()
            .map_err(|_| Fault::from(Cause::Forbidden))?;
        for part in req_hdrs.split(',') {
            let trimmed = part.trim().to_ascii_lowercase();
            if trimmed.is_empty() {
                continue;
            }
            if !matches!(
                trimmed.as_str(),
                "content-type" | "content-encoding" | "x-soundpost-source"
            ) {
                return Err(Fault::from(Cause::Forbidden));
            }
        }
    }

    Ok(origin.to_owned())
}

/// Builds a successful `204 No Content` CORS preflight response for `/ingest/v1/*`.
pub fn build_ingest_preflight_response(exact_origin: &str) -> Response {
    let mut headers = HeaderMap::new();
    apply_ingest_cors_headers(&mut headers, exact_origin);
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static(INGEST_CORS_ALLOW_METHODS),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(INGEST_CORS_ALLOW_HEADERS),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::NO_CONTENT, headers).into_response()
}

/// Extracts a named cookie value from the `Cookie` header(s).
///
/// Rejects duplicate cookies with the same name by returning `None`.
pub fn extract_cookie(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for raw_hdr in headers.get_all(header::COOKIE) {
        let Ok(s) = raw_hdr.to_str() else {
            return None;
        };
        for pair in s.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == cookie_name
            {
                if found.is_some() {
                    return None;
                }
                let val = v.trim();
                if val.is_empty() {
                    return None;
                }
                found = Some(val.to_owned());
            }
        }
    }
    found
}

/// Extracts a single `Authorization: Bearer <token>` header for `/api/v1/*` server tokens.
///
/// Returns `Ok(None)` when no `Authorization` header is present, `Ok(Some(token))` when valid,
/// or `Err(Unauthenticated)` on duplicate or malformed `Authorization` headers.
pub fn extract_bearer_token(headers: &HeaderMap) -> Result<Option<String>, Fault> {
    let count = headers.get_all(header::AUTHORIZATION).iter().count();
    if count == 0 {
        return Ok(None);
    }
    if count > 1 {
        return Err(Fault::from(Cause::Unauthenticated));
    }
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
    let Some((scheme, token)) = raw.split_once(' ') else {
        return Err(Fault::from(Cause::Unauthenticated));
    };
    if scheme != "Bearer"
        || token.is_empty()
        || token.len() > 512
        || token.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err(Fault::from(Cause::Unauthenticated));
    }
    Ok(Some(token.to_owned()))
}

/// Checks same-origin requirement for cookie-authenticated requests (`C11-2`).
///
/// - On state-changing methods (`POST`, `PUT`, `PATCH`, `DELETE`): an exact `https://<host>`
///   `Origin` matching `Host` is mandatory (duplicate or missing `Origin` is denied).
/// - On safe methods (`GET`, `HEAD`): an explicit `Origin` must match `https://<host>`, or if
///   absent, `Sec-Fetch-Site: same-origin` is accepted.
pub fn check_same_origin(
    method: &Method,
    headers: &HeaderMap,
    uri_authority: Option<&str>,
) -> bool {
    if headers.get_all(header::HOST).iter().count() > 1 {
        return false;
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or(uri_authority)
        .unwrap_or("");
    if host.is_empty() {
        return false;
    }

    let origin_count = headers.get_all(header::ORIGIN).iter().count();
    if origin_count > 1 {
        return false;
    }
    if origin_count == 0 {
        if *method != Method::GET && *method != Method::HEAD {
            return false;
        }
        return headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) == Some("same-origin");
    }

    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    if !is_exact_https_origin(origin) {
        return false;
    }
    let expected = format!("https://{host}");
    origin.eq_ignore_ascii_case(&expected)
}

/// Extracts the CSRF synchronizer token from `X-Soundpost-CSRF` (primary) or `X-CSRF-Token`
/// (compatibility with unchanged console builds) (`C11-2`).
///
/// Rejects duplicate headers or conflicting values between the two headers.
pub fn extract_csrf_token(headers: &HeaderMap) -> Result<String, Fault> {
    let primary_count = headers.get_all(&HEADER_CSRF_PRIMARY).iter().count();
    let compat_count = headers.get_all(&HEADER_CSRF_COMPAT).iter().count();
    if primary_count > 1 || compat_count > 1 {
        return Err(Fault::from(Cause::Forbidden));
    }
    let primary = headers
        .get(&HEADER_CSRF_PRIMARY)
        .and_then(|v| v.to_str().ok());
    let compat = headers
        .get(&HEADER_CSRF_COMPAT)
        .and_then(|v| v.to_str().ok());

    let token = match (primary, compat) {
        (Some(p), Some(c)) => {
            if p != c {
                return Err(Fault::from(Cause::Forbidden));
            }
            p
        }
        (Some(p), None) => p,
        (None, Some(c)) => c,
        (None, None) => return Err(Fault::from(Cause::Forbidden)),
    };
    if token.is_empty() || token.len() > 256 || token.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(Fault::from(Cause::Forbidden));
    }
    Ok(token.to_owned())
}

/// Extracts an optional scoped elevation audit ID from `X-Soundpost-Elevation` (`O64-1`).
///
/// Enforces that elevation headers are ONLY accepted on `OperationKind::Query` routes
/// (`query`, `query/format`, `discover`, `exemplars`); presenting `X-Soundpost-Elevation` on any
/// other route returns `Forbidden`.
pub fn extract_elevation_header(
    headers: &HeaderMap,
    op: OperationKind,
) -> Result<Option<Id>, Fault> {
    let count = headers.get_all(&HEADER_ELEVATION).iter().count();
    if count == 0 {
        return Ok(None);
    }
    if op != OperationKind::Query || count > 1 {
        return Err(Fault::from(Cause::Forbidden));
    }
    let raw = headers
        .get(&HEADER_ELEVATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Id)))?;
    let id = raw
        .parse::<Id>()
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Id)))?;
    Ok(Some(id))
}

/// Sanitizes arbitrary text into UI-safe plain text (`C11-5`):
/// - Strips ASCII control characters (except space), C1 controls, and Unicode bidirectional
///   override characters (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E`, `U+200F`, `U+061C`).
/// - Replaces HTML angle brackets `<` / `>` with safe plain-text equivalents or strips markup delimiters
///   so raw HTML/script payloads cannot enter UI-safe fields.
/// - Bounds the output strictly to `max_bytes` UTF-8 bytes without splitting a scalar value.
pub fn sanitize_ui_plain_text(input: &str, max_bytes: usize) -> String {
    let limit = max_bytes.min(MAX_UI_TEXT_BYTES);
    let mut out = String::with_capacity(input.len().min(limit));
    for ch in input.chars() {
        if is_disallowed_ui_char(ch) {
            continue;
        }
        // Escape raw angle brackets so plain text never parses as HTML markup even if misused.
        let replacement: &str = match ch {
            '<' => "\u{2039}",
            '>' => "\u{203A}",
            _ => {
                if out.len() + ch.len_utf8() > limit {
                    break;
                }
                out.push(ch);
                continue;
            }
        };
        if out.len() + replacement.len() > limit {
            break;
        }
        out.push_str(replacement);
    }
    out.trim().to_owned()
}

/// Strictly validates a bounded UI-safe plain-text value (`C11-5`), rejecting control characters,
/// bidi overrides, HTML `<`/`>` markup delimiters, empty strings (when `allow_empty == false`),
/// and strings exceeding `max_bytes`.
pub fn validate_ui_bounded_text(
    input: &str,
    max_bytes: usize,
    allow_empty: bool,
) -> Result<&str, Fault> {
    let limit = max_bytes.min(MAX_UI_TEXT_BYTES);
    let trimmed = input.trim();
    if (!allow_empty && trimmed.is_empty()) || input.len() > limit {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    if input
        .chars()
        .any(|c| is_disallowed_ui_char(c) || c == '<' || c == '>')
    {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    Ok(trimmed)
}

fn is_disallowed_ui_char(ch: char) -> bool {
    let cp = ch as u32;
    (cp < 0x20)
        || (0x7f..=0x9f).contains(&cp)
        || matches!(
            cp,
            0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069 | 0xFEFF
        )
}
