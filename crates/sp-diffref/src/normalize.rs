// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Strict contract-preserving response normalizer.
//!
//! Normalizes ONLY explicitly allowed ephemeral fields after validating their wire contract:
//! - `X-Request-ID` header and JSON `request_id` (must be a valid nonzero 32-lowercase-hex `Id`)
//! - Generated 32-hex opaque IDs in designated fields (`id`, `session_id`, `token_id`, `audit_id`,
//!   `operation_id`, and `batch_id` when configured as random)
//! - Ephemeral ISO-8601 / canonical decimal Unix-ns timestamps (`created_at`, `expires_at`,
//!   `dedup_until`, and `*_ns` fields)
//! - `Date` HTTP header (must be valid IMF-fixdate)
//! - `Retry-After` HTTP header (must be an exact integer in `1..=3`)
//!
//! NEVER normalizes or hides HTTP status codes, fault `code`, `retryable`, `detail` reason codes,
//! security headers, CORS headers, JSON key presence/absence, or contract arrays.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sp_model::{Id, parse_canonical_u64};

use crate::client::DiffResponse;

/// Placeholder replacing a validated nonzero 32-lowercase-hex ID.
pub const PLACEHOLDER_ID: &str = "<ID>";
/// Placeholder replacing a validated ISO-8601 / RFC 3339 timestamp.
pub const PLACEHOLDER_TIMESTAMP: &str = "<TIMESTAMP>";
/// Placeholder replacing a validated canonical decimal Unix-nanosecond timestamp string.
pub const PLACEHOLDER_UNIX_NS: &str = "<UNIX_NS>";
/// Placeholder replacing a validated IMF-fixdate `Date` header.
pub const PLACEHOLDER_HTTP_DATE: &str = "<HTTP_DATE>";
/// Placeholder replacing a validated `Retry-After` integer in `1..=3`.
pub const PLACEHOLDER_RETRY_AFTER: &str = "<RETRY_AFTER_1_3>";
/// Placeholder replacing a validated non-empty ephemeral opaque secret/token.
pub const PLACEHOLDER_OPAQUE: &str = "<OPAQUE>";

/// Designated JSON keys that carry generated 32-hex opaque IDs.
const DESIGNATED_ID_FIELDS: &[&str] = &["id", "session_id", "token_id", "audit_id", "operation_id"];

/// Additional 32-hex opaque ID fields normalized when `normalize_ephemeral_secrets` is enabled.
const STATEFUL_ID_FIELDS: &[&str] = &[
    "user_id",
    "user",
    "org_id",
    "project_id",
    "source_id",
    "principal",
];

/// Ephemeral secret/token fields normalized when `normalize_ephemeral_secrets` is enabled.
const STATEFUL_OPAQUE_FIELDS: &[&str] = &[
    "csrf",
    "csrf_token",
    "secret",
    "credential",
    "token",
    "ticket",
    "public_key_hex",
    "key_id",
    "signature",
];

/// Designated JSON keys that carry ISO-8601 (or canonical Unix-ns) timestamps.
const DESIGNATED_TIMESTAMP_FIELDS: &[&str] = &["created_at", "expires_at", "dedup_until"];

/// Pure HTTP/1.1 transport-framing headers excluded from normalized contract comparison.
const FRAMING_HEADERS: &[&str] = &[
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
];

/// Configuration for [`normalize_response`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizeConfig {
    /// Normalize `batch_id` when it is server-generated/random (default: `true`).
    /// Set to `false` when comparing a response that must echo a caller-fixed `batch_id`.
    pub normalize_batch_id: bool,
    /// Normalize ephemeral session cookies (`Set-Cookie` value only, preserving attributes),
    /// CSRF/ticket/credential secrets, and per-server entity IDs during stateful multi-step
    /// differential journeys (default: `false`).
    pub normalize_ephemeral_secrets: bool,
    /// Specific `*_ns` keys that represent fixed contract inputs/outputs rather than ephemeral
    /// server timestamps and therefore must NOT be normalized.
    pub pinned_ns_fields: BTreeSet<String>,
}

impl Default for NormalizeConfig {
    fn default() -> Self {
        Self {
            normalize_batch_id: true,
            normalize_ephemeral_secrets: false,
            pinned_ns_fields: BTreeSet::new(),
        }
    }
}

/// A wire-contract violation detected before normalization (for example an invalid `Retry-After`
/// outside `1..=3` or a non-32-hex `request_id`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractViolation {
    pub field: String,
    pub raw_value: String,
    pub reason: String,
}

/// Normalized representation of an HTTP response body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum NormalizedBody {
    Json(Value),
    Text(String),
    Binary(Vec<u8>),
}

/// Contract-normalized HTTP response ready for exact Go-vs-Rust diffing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedResponse {
    pub status: u16,
    pub headers: BTreeMap<String, Vec<String>>,
    pub body: NormalizedBody,
    pub violations: Vec<ContractViolation>,
}

/// Normalize one [`DiffResponse`] under the strict contract-preserving rules.
pub fn normalize_response(resp: &DiffResponse, config: &NormalizeConfig) -> NormalizedResponse {
    let mut violations = Vec::new();
    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut is_json_content = false;
    let mut header_request_id: Option<String> = None;

    for (raw_name, raw_value) in &resp.headers {
        let name = raw_name.to_ascii_lowercase();
        if FRAMING_HEADERS.contains(&name.as_str()) {
            continue;
        }
        let already_present = headers.contains_key(&name);
        if name == "content-type" {
            if already_present {
                violations.push(ContractViolation {
                    field: "header:content-type".to_owned(),
                    raw_value: raw_value.clone(),
                    reason: "duplicate Content-Type response header".to_owned(),
                });
            }
            if is_json_media_type(raw_value) {
                is_json_content = true;
            }
        }

        let normalized_val = match name.as_str() {
            "x-request-id" => {
                if already_present {
                    violations.push(ContractViolation {
                        field: "header:x-request-id".to_owned(),
                        raw_value: raw_value.clone(),
                        reason: "duplicate X-Request-ID response header".to_owned(),
                    });
                }
                if is_valid_id(raw_value) {
                    if header_request_id.is_none() {
                        header_request_id = Some(raw_value.clone());
                    }
                    PLACEHOLDER_ID.to_owned()
                } else {
                    violations.push(ContractViolation {
                        field: "header:x-request-id".to_owned(),
                        raw_value: raw_value.clone(),
                        reason: "X-Request-ID must be a nonzero 32-lowercase-hex ID".to_owned(),
                    });
                    raw_value.clone()
                }
            }
            "date" => {
                if already_present {
                    violations.push(ContractViolation {
                        field: "header:date".to_owned(),
                        raw_value: raw_value.clone(),
                        reason: "duplicate Date response header".to_owned(),
                    });
                }
                if is_valid_http_date(raw_value) {
                    PLACEHOLDER_HTTP_DATE.to_owned()
                } else {
                    violations.push(ContractViolation {
                        field: "header:date".to_owned(),
                        raw_value: raw_value.clone(),
                        reason: "Date header must be a valid IMF-fixdate (GMT)".to_owned(),
                    });
                    raw_value.clone()
                }
            }
            "retry-after" => {
                if already_present {
                    violations.push(ContractViolation {
                        field: "header:retry-after".to_owned(),
                        raw_value: raw_value.clone(),
                        reason: "duplicate Retry-After response header".to_owned(),
                    });
                }
                if is_valid_retry_after_1_3(raw_value) {
                    PLACEHOLDER_RETRY_AFTER.to_owned()
                } else {
                    violations.push(ContractViolation {
                        field: "header:retry-after".to_owned(),
                        raw_value: raw_value.clone(),
                        reason: "Retry-After must be an exact integer in 1..=3".to_owned(),
                    });
                    raw_value.clone()
                }
            }
            "x-soundpost-cursor" => {
                if already_present {
                    violations.push(ContractViolation {
                        field: "header:x-soundpost-cursor".to_owned(),
                        raw_value: raw_value.clone(),
                        reason: "duplicate X-Soundpost-Cursor response header".to_owned(),
                    });
                }
                if !is_valid_wire_cursor(raw_value) {
                    violations.push(ContractViolation {
                        field: "header:x-soundpost-cursor".to_owned(),
                        raw_value: raw_value.clone(),
                        reason: "X-Soundpost-Cursor must be <32-hex-id>:<canonical-u64>".to_owned(),
                    });
                }
                raw_value.clone()
            }
            "set-cookie" if config.normalize_ephemeral_secrets => {
                normalize_set_cookie_value(raw_value)
            }
            _ => raw_value.clone(),
        };

        headers.entry(name).or_default().push(normalized_val);
    }

    let body = normalize_body(
        resp.status,
        &resp.body,
        is_json_content,
        header_request_id.as_deref(),
        config,
        &mut violations,
    );

    NormalizedResponse {
        status: resp.status,
        headers,
        body,
        violations,
    }
}

fn normalize_body(
    status: u16,
    raw: &[u8],
    is_json_content: bool,
    header_request_id: Option<&str>,
    config: &NormalizeConfig,
    violations: &mut Vec<ContractViolation>,
) -> NormalizedBody {
    if status == 204 || status == 304 {
        if raw.is_empty() {
            return NormalizedBody::Text(String::new());
        }
        violations.push(ContractViolation {
            field: "body".to_owned(),
            raw_value: preview_bytes(raw),
            reason: format!("HTTP {status} response must have an empty body"),
        });
        return fallback_raw_body(raw);
    }

    if is_json_content {
        if let Err(fault) = sp_model::validate(raw) {
            violations.push(ContractViolation {
                field: "body".to_owned(),
                raw_value: preview_bytes(raw),
                reason: format!("JSON response failed strict validation: {fault}"),
            });
            return fallback_raw_body(raw);
        }
        match serde_json::from_slice::<Value>(raw) {
            Ok(mut value) => {
                normalize_json_value(&mut value, "body", header_request_id, config, violations);
                NormalizedBody::Json(value)
            }
            Err(err) => {
                violations.push(ContractViolation {
                    field: "body".to_owned(),
                    raw_value: preview_bytes(raw),
                    reason: format!("JSON response failed to parse: {err}"),
                });
                fallback_raw_body(raw)
            }
        }
    } else {
        fallback_raw_body(raw)
    }
}

fn fallback_raw_body(raw: &[u8]) -> NormalizedBody {
    match std::str::from_utf8(raw) {
        Ok(text) => NormalizedBody::Text(text.to_owned()),
        Err(_) => NormalizedBody::Binary(raw.to_vec()),
    }
}

fn normalize_json_value(
    value: &mut Value,
    path: &str,
    header_request_id: Option<&str>,
    config: &NormalizeConfig,
    violations: &mut Vec<ContractViolation>,
) {
    match value {
        Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                let child_path = format!("{path}.{key}");
                if key == "request_id" {
                    let expected_corr = if path == "body" {
                        header_request_id
                    } else {
                        None
                    };
                    normalize_request_id_field(child, &child_path, expected_corr, violations);
                } else if DESIGNATED_ID_FIELDS.contains(&key.as_str())
                    || (key == "batch_id" && config.normalize_batch_id)
                    || (config.normalize_ephemeral_secrets
                        && STATEFUL_ID_FIELDS.contains(&key.as_str()))
                {
                    normalize_id_field(child, &child_path, key, violations);
                } else if config.normalize_ephemeral_secrets && key == "affected_ids" {
                    if let Value::Array(items) = child {
                        for (idx, item) in items.iter_mut().enumerate() {
                            if let Value::String(s) = item
                                && is_valid_id(s)
                            {
                                *s = PLACEHOLDER_ID.to_owned();
                            } else {
                                normalize_json_value(
                                    item,
                                    &format!("{child_path}[{idx}]"),
                                    None,
                                    config,
                                    violations,
                                );
                            }
                        }
                    }
                } else if config.normalize_ephemeral_secrets && key == "trusted_keys" {
                    normalize_trusted_keys_field(child, &child_path, violations);
                } else if config.normalize_ephemeral_secrets && child_path == "body.policy.payload"
                {
                    normalize_policy_payload_field(child, &child_path, violations);
                } else if config.normalize_ephemeral_secrets
                    && child_path == "body.policy.signature"
                {
                    normalize_ed25519_signature_field(child, &child_path, violations);
                } else if config.normalize_ephemeral_secrets
                    && STATEFUL_OPAQUE_FIELDS.contains(&key.as_str())
                {
                    if let Value::String(s) = child
                        && !s.is_empty()
                    {
                        *s = PLACEHOLDER_OPAQUE.to_owned();
                    }
                } else if DESIGNATED_TIMESTAMP_FIELDS.contains(&key.as_str())
                    || (config.normalize_ephemeral_secrets && key == "expires")
                {
                    normalize_timestamp_field(child, &child_path, key, violations);
                } else if key.ends_with("_ns") && !config.pinned_ns_fields.contains(key) {
                    normalize_unix_ns_field(child, &child_path, key, violations);
                } else {
                    if key == "cursor" {
                        validate_cursor_object_field(child, &child_path, violations);
                    } else if child_path == "body.applied_cursor" {
                        validate_applied_cursor_field(child, &child_path, violations);
                    } else if child_path == "body.revision" || child_path == "body.generation" {
                        validate_canonical_u64_string(child, &child_path, key, violations);
                    } else if child_path == "body.route_hints" {
                        validate_route_hints_field(child, &child_path, violations);
                    }
                    normalize_json_value(child, &child_path, None, config, violations);
                }
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter_mut().enumerate() {
                let item_path = format!("{path}[{idx}]");
                normalize_json_value(item, &item_path, None, config, violations);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

fn normalize_request_id_field(
    val: &mut Value,
    path: &str,
    header_request_id: Option<&str>,
    violations: &mut Vec<ContractViolation>,
) {
    match val {
        Value::String(s) if is_valid_id(s) => {
            if let Some(expected) = header_request_id
                && s != expected
            {
                violations.push(ContractViolation {
                    field: path.to_owned(),
                    raw_value: s.clone(),
                    reason: format!("request_id does not match X-Request-ID header ({expected})"),
                });
                return;
            }
            *s = PLACEHOLDER_ID.to_owned();
        }
        other => {
            violations.push(ContractViolation {
                field: path.to_owned(),
                raw_value: other.to_string(),
                reason: "request_id must be a nonzero 32-lowercase-hex ID".to_owned(),
            });
        }
    }
}

fn normalize_id_field(
    val: &mut Value,
    path: &str,
    field_name: &str,
    violations: &mut Vec<ContractViolation>,
) {
    match val {
        Value::String(s) if is_valid_id(s) => {
            *s = PLACEHOLDER_ID.to_owned();
        }
        other => {
            violations.push(ContractViolation {
                field: path.to_owned(),
                raw_value: other.to_string(),
                reason: format!("{field_name} must be a nonzero 32-lowercase-hex ID"),
            });
        }
    }
}

fn normalize_timestamp_field(
    val: &mut Value,
    path: &str,
    field_name: &str,
    violations: &mut Vec<ContractViolation>,
) {
    match val {
        Value::String(s) if is_valid_iso8601(s) => {
            *s = PLACEHOLDER_TIMESTAMP.to_owned();
        }
        Value::String(s) if is_valid_unix_ns(s) => {
            *s = PLACEHOLDER_UNIX_NS.to_owned();
        }
        other => {
            violations.push(ContractViolation {
                field: path.to_owned(),
                raw_value: other.to_string(),
                reason: format!(
                    "{field_name} must be a valid ISO-8601 timestamp or canonical Unix-ns string"
                ),
            });
        }
    }
}

fn normalize_unix_ns_field(
    val: &mut Value,
    path: &str,
    field_name: &str,
    violations: &mut Vec<ContractViolation>,
) {
    match val {
        Value::String(s) if is_valid_unix_ns(s) => {
            *s = PLACEHOLDER_UNIX_NS.to_owned();
        }
        other => {
            violations.push(ContractViolation {
                field: path.to_owned(),
                raw_value: other.to_string(),
                reason: format!(
                    "{field_name} must be a canonical decimal uint64 string (never a JSON number)"
                ),
            });
        }
    }
}

fn normalize_trusted_keys_field(
    val: &mut Value,
    path: &str,
    violations: &mut Vec<ContractViolation>,
) {
    let Some(map) = val.as_object() else {
        violations.push(ContractViolation {
            field: path.to_owned(),
            raw_value: val.to_string(),
            reason: "trusted_keys must be a non-empty JSON object".to_owned(),
        });
        return;
    };
    if map.is_empty() {
        violations.push(ContractViolation {
            field: path.to_owned(),
            raw_value: "{}".to_owned(),
            reason: "trusted_keys must not be empty".to_owned(),
        });
        return;
    }
    let mut normalized = serde_json::Map::with_capacity(map.len());
    for (idx, (k, v)) in map.iter().enumerate() {
        let Some(pub_b64) = v.as_str() else {
            violations.push(ContractViolation {
                field: format!("{path}.{k}"),
                raw_value: v.to_string(),
                reason: "trusted_keys value must be a base64url Ed25519 public key string"
                    .to_owned(),
            });
            return;
        };
        let decoded = decode_base64url_nopad(pub_b64);
        if k.is_empty() || decoded.as_ref().is_none_or(|b| b.len() != 32) {
            violations.push(ContractViolation {
                field: format!("{path}.{k}"),
                raw_value: pub_b64.to_owned(),
                reason:
                    "trusted_keys entry must have non-empty key_id and 32-byte base64url Ed25519 key"
                        .to_owned(),
            });
            return;
        }
        normalized.insert(
            format!("<KEY_ID_{idx}>"),
            Value::String("<ED25519_PUBKEY>".to_owned()),
        );
    }
    *val = Value::Object(normalized);
}

fn normalize_policy_payload_field(
    val: &mut Value,
    path: &str,
    violations: &mut Vec<ContractViolation>,
) {
    let Some(b64) = val.as_str() else {
        violations.push(ContractViolation {
            field: path.to_owned(),
            raw_value: val.to_string(),
            reason: "policy.payload must be a base64url-encoded canonical JSON string".to_owned(),
        });
        return;
    };
    let Some(raw) = decode_base64url_nopad(b64) else {
        violations.push(ContractViolation {
            field: path.to_owned(),
            raw_value: b64.to_owned(),
            reason: "policy.payload is not valid unpadded base64url".to_owned(),
        });
        return;
    };
    match sp_model::canonicalize(&raw) {
        Ok(canon) if canon == raw => {}
        Ok(_) => {
            violations.push(ContractViolation {
                field: path.to_owned(),
                raw_value: preview_bytes(&raw),
                reason: "policy.payload bytes are not canonical JSON".to_owned(),
            });
            return;
        }
        Err(fault) => {
            violations.push(ContractViolation {
                field: path.to_owned(),
                raw_value: preview_bytes(&raw),
                reason: format!("policy.payload failed strict JSON validation: {fault}"),
            });
            return;
        }
    }
    let Ok(mut parsed) = serde_json::from_slice::<Value>(&raw) else {
        violations.push(ContractViolation {
            field: path.to_owned(),
            raw_value: preview_bytes(&raw),
            reason: "policy.payload failed JSON parse".to_owned(),
        });
        return;
    };
    let Some(obj) = parsed.as_object_mut() else {
        violations.push(ContractViolation {
            field: path.to_owned(),
            raw_value: preview_bytes(&raw),
            reason: "policy.payload must decode to a JSON object".to_owned(),
        });
        return;
    };
    if let Some(exp) = obj.get_mut("expires_ns") {
        normalize_unix_ns_field(exp, &format!("{path}.expires_ns"), "expires_ns", violations);
    } else {
        violations.push(ContractViolation {
            field: format!("{path}.expires_ns"),
            raw_value: "<absent>".to_owned(),
            reason: "policy.payload missing required expires_ns".to_owned(),
        });
        return;
    }
    *val = parsed;
}

fn normalize_ed25519_signature_field(
    val: &mut Value,
    path: &str,
    violations: &mut Vec<ContractViolation>,
) {
    let Some(sig_b64) = val.as_str() else {
        violations.push(ContractViolation {
            field: path.to_owned(),
            raw_value: val.to_string(),
            reason: "policy.signature must be an unpadded base64url Ed25519 signature".to_owned(),
        });
        return;
    };
    if decode_base64url_nopad(sig_b64).is_none_or(|b| b.len() != 64) {
        violations.push(ContractViolation {
            field: path.to_owned(),
            raw_value: sig_b64.to_owned(),
            reason: "policy.signature must decode to a 64-byte Ed25519 signature".to_owned(),
        });
        return;
    }
    *val = Value::String(PLACEHOLDER_OPAQUE.to_owned());
}

fn is_valid_wire_cursor(raw: &str) -> bool {
    let Some((group, index)) = raw.split_once(':') else {
        return false;
    };
    is_valid_id(group) && is_valid_unix_ns(index)
}

fn validate_cursor_object_field(val: &Value, path: &str, violations: &mut Vec<ContractViolation>) {
    let Some(obj) = val.as_object() else {
        violations.push(ContractViolation {
            field: path.to_owned(),
            raw_value: val.to_string(),
            reason: "cursor must be a JSON object with group and index".to_owned(),
        });
        return;
    };
    match obj.get("group").and_then(Value::as_str) {
        Some(g) if is_valid_id(g) => {}
        _ => violations.push(ContractViolation {
            field: format!("{path}.group"),
            raw_value: obj
                .get("group")
                .map_or_else(|| "<absent>".to_owned(), Value::to_string),
            reason: "cursor.group must be a nonzero 32-lowercase-hex ID".to_owned(),
        }),
    }
    match obj.get("index").and_then(Value::as_str) {
        Some(idx) if is_valid_unix_ns(idx) => {}
        _ => violations.push(ContractViolation {
            field: format!("{path}.index"),
            raw_value: obj
                .get("index")
                .map_or_else(|| "<absent>".to_owned(), Value::to_string),
            reason: "cursor.index must be a canonical decimal uint64 string".to_owned(),
        }),
    }
}

fn validate_applied_cursor_field(val: &Value, path: &str, violations: &mut Vec<ContractViolation>) {
    match val {
        Value::String(s) if is_valid_unix_ns(s) => {}
        Value::Object(_) => validate_cursor_object_field(val, path, violations),
        other => violations.push(ContractViolation {
            field: path.to_owned(),
            raw_value: other.to_string(),
            reason: "applied_cursor must be a canonical decimal uint64 string or {group,index}"
                .to_owned(),
        }),
    }
}

fn validate_canonical_u64_string(
    val: &Value,
    path: &str,
    field_name: &str,
    violations: &mut Vec<ContractViolation>,
) {
    match val {
        Value::String(s) if is_valid_unix_ns(s) => {}
        other => violations.push(ContractViolation {
            field: path.to_owned(),
            raw_value: other.to_string(),
            reason: format!("{field_name} must be a canonical decimal uint64 string"),
        }),
    }
}

fn validate_route_hints_field(val: &Value, path: &str, violations: &mut Vec<ContractViolation>) {
    let Some(items) = val.as_array() else {
        violations.push(ContractViolation {
            field: path.to_owned(),
            raw_value: val.to_string(),
            reason: "route_hints must be a non-empty JSON array".to_owned(),
        });
        return;
    };
    if items.is_empty() {
        violations.push(ContractViolation {
            field: path.to_owned(),
            raw_value: "[]".to_owned(),
            reason: "route_hints must contain at least one {record_index,expected_slot} hint"
                .to_owned(),
        });
        return;
    }
    for (idx, item) in items.iter().enumerate() {
        let valid = item.as_object().is_some_and(|obj| {
            obj.get("record_index").and_then(Value::as_u64).is_some()
                && obj
                    .get("expected_slot")
                    .and_then(Value::as_u64)
                    .is_some_and(|slot| slot < u64::from(sp_model::ROUTE_SLOTS))
        });
        if !valid {
            violations.push(ContractViolation {
                field: format!("{path}[{idx}]"),
                raw_value: item.to_string(),
                reason:
                    "route_hints entry must have integer record_index and expected_slot in 0..64"
                        .to_owned(),
            });
        }
    }
}

fn decode_base64url_nopad(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 == 1 {
        return None;
    }
    let val_of = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    for chunk in bytes.chunks(4) {
        let a = val_of(chunk[0])?;
        let b = val_of(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk.len() >= 3 {
            let c = val_of(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk.len() == 4 {
                let d = val_of(chunk[3])?;
                out.push((c << 6) | d);
            } else if (c & 0x03) != 0 {
                return None;
            }
        } else if (b & 0x0f) != 0 {
            return None;
        }
    }
    Some(out)
}

/// Returns `true` iff `s` is a valid C01 nonzero 32-lowercase-hex identifier.
pub fn is_valid_id(s: &str) -> bool {
    s.parse::<Id>().is_ok()
}

/// Returns `true` iff `s` is an exact canonical integer in `1..=3` (`"1"`, `"2"`, or `"3"`).
pub fn is_valid_retry_after_1_3(s: &str) -> bool {
    matches!(s, "1" | "2" | "3")
}

/// Returns `true` iff `s` is a valid canonical decimal uint64 string per C01.
pub fn is_valid_unix_ns(s: &str) -> bool {
    parse_canonical_u64(s).is_ok()
}

/// Returns `true` iff `s` is a strict RFC 3339 / ISO-8601 timestamp string
/// (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|[+-]HH:MM)`).
pub fn is_valid_iso8601(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return false;
    }
    let Some(year) = parse_fixed_digits(&bytes[0..4]) else {
        return false;
    };
    let Some(month) = parse_fixed_digits(&bytes[5..7]) else {
        return false;
    };
    let Some(day) = parse_fixed_digits(&bytes[8..10]) else {
        return false;
    };
    let Some(hour) = parse_fixed_digits(&bytes[11..13]) else {
        return false;
    };
    let Some(minute) = parse_fixed_digits(&bytes[14..16]) else {
        return false;
    };
    let Some(second) = parse_fixed_digits(&bytes[17..19]) else {
        return false;
    };

    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return false;
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return false;
    }
    if hour > 23 || minute > 59 || second > 60 {
        return false;
    }

    let mut pos = 19;
    if pos < bytes.len() && bytes[pos] == b'.' {
        pos += 1;
        let frac_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        let frac_len = pos - frac_start;
        if frac_len == 0 || frac_len > 9 {
            return false;
        }
    }

    let tz = &bytes[pos..];
    match tz {
        [b'Z'] | [b'z'] => true,
        [b'+' | b'-', h0, h1, b':', m0, m1] => {
            let Some(oh) = parse_fixed_digits(&[*h0, *h1]) else {
                return false;
            };
            let Some(om) = parse_fixed_digits(&[*m0, *m1]) else {
                return false;
            };
            oh <= 23 && om <= 59
        }
        _ => false,
    }
}

/// Returns `true` iff `s` is a valid IMF-fixdate HTTP `Date` header value
/// (`Day, DD Mon YYYY HH:MM:SS GMT`).
pub fn is_valid_http_date(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 29 {
        return false;
    }
    let valid_day_name = matches!(
        &bytes[0..3],
        b"Mon" | b"Tue" | b"Wed" | b"Thu" | b"Fri" | b"Sat" | b"Sun"
    );
    if !valid_day_name || &bytes[3..5] != b", " || bytes[7] != b' ' || bytes[11] != b' ' {
        return false;
    }
    let Some(day) = parse_fixed_digits(&bytes[5..7]) else {
        return false;
    };
    let month = match &bytes[8..11] {
        b"Jan" => 1,
        b"Feb" => 2,
        b"Mar" => 3,
        b"Apr" => 4,
        b"May" => 5,
        b"Jun" => 6,
        b"Jul" => 7,
        b"Aug" => 8,
        b"Sep" => 9,
        b"Oct" => 10,
        b"Nov" => 11,
        b"Dec" => 12,
        _ => return false,
    };
    let Some(year) = parse_fixed_digits(&bytes[12..16]) else {
        return false;
    };
    if bytes[16] != b' ' || bytes[19] != b':' || bytes[22] != b':' || &bytes[25..29] != b" GMT" {
        return false;
    }
    let Some(hour) = parse_fixed_digits(&bytes[17..19]) else {
        return false;
    };
    let Some(minute) = parse_fixed_digits(&bytes[20..22]) else {
        return false;
    };
    let Some(second) = parse_fixed_digits(&bytes[23..25]) else {
        return false;
    };

    (1970..=9999).contains(&year)
        && day >= 1
        && day <= days_in_month(year, month)
        && hour <= 23
        && minute <= 59
        && second <= 60
}

fn parse_fixed_digits(slice: &[u8]) -> Option<u32> {
    if slice.is_empty() || !slice.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut acc = 0u32;
    for &b in slice {
        acc = acc * 10 + u32::from(b - b'0');
    }
    Some(acc)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap =
                (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

fn normalize_set_cookie_value(raw: &str) -> String {
    let mut parts = raw.split(';');
    let Some(first) = parts.next() else {
        return raw.to_owned();
    };
    let Some((name, val)) = first.split_once('=') else {
        return raw.to_owned();
    };
    let normalized_first = if val.is_empty() {
        first.to_owned()
    } else {
        format!("{name}={PLACEHOLDER_OPAQUE}")
    };
    let mut attrs: Vec<String> = parts.map(|p| p.trim().to_owned()).collect();
    attrs.sort();
    if attrs.is_empty() {
        normalized_first
    } else {
        format!("{normalized_first}; {}", attrs.join("; "))
    }
}

fn is_json_media_type(content_type: &str) -> bool {
    let media = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media == "application/json" || media.ends_with("+json")
}

fn preview_bytes(raw: &[u8]) -> String {
    const LIMIT: usize = 256;
    let slice = if raw.len() > LIMIT {
        &raw[..LIMIT]
    } else {
        raw
    };
    let text = String::from_utf8_lossy(slice);
    if raw.len() > LIMIT {
        format!("{text}... ({} bytes total)", raw.len())
    } else {
        text.into_owned()
    }
}
