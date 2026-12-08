// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! HMAC-SHA256 authenticated, scope-bound, 15-minute expiring pagination cursors (`C06-2`).
//!
//! Cursors bind:
//! - organization ID (`org`)
//! - canonical sorted project list (`projects`)
//! - caller visibility fingerprint (`visibility_fingerprint`)
//! - organization `policy_epoch`
//! - organization `delete_generation`
//! - route/operation domain tag (`kind`)
//! - issuance and expiration wall timestamps (hard ceiling: 15 minutes = `900 s`)
//! - opaque pagination offset / key
//!
//! Any revocation, grant change (moves `policy_epoch` or `visibility_fingerprint`), deletion
//! (moves `delete_generation`), cross-org/project replay, tampering, or expiration past 15 minutes
//! invalidates the cursor immediately.

use core::time::Duration;

use serde::{Deserialize, Serialize};
use sp_auth::{PolicyEpoch, Scope, VisibilityFingerprint};
use sp_model::{Cause, Fault, Id, InvalidReason, sha256};
use sp_sim::Wall;

/// Hard maximum lifetime of any pagination cursor (15 minutes, `C06-2`).
pub const CURSOR_MAX_TTL: Duration = Duration::from_secs(15 * 60);
const CURSOR_MAX_TTL_NS: u64 = 15 * 60 * 1_000_000_000;
const CURSOR_VERSION: u8 = 1;
const CURSOR_MAC_DOMAIN: &[u8] = b"soundpost/httpapi-cursor/v1\x00";

/// 256-bit HMAC key sealing pagination cursors.
#[derive(Clone)]
pub struct CursorKey([u8; 32]);

impl CursorKey {
    /// Constructs a cursor MAC key from 32 secret bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte key material.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Computes domain-separated RFC 2104 HMAC-SHA256 over `payload`.
    fn mac(&self, payload: &[u8]) -> [u8; 32] {
        hmac_sha256(&self.0, CURSOR_MAC_DOMAIN, payload)
    }
}

impl core::fmt::Debug for CursorKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CursorKey([REDACTED])")
    }
}

/// Scope and freshness state that a pagination cursor is bound to (`C02-4`, `C06-2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CursorBinding {
    pub org: Id,
    pub projects: Vec<Id>,
    pub visibility_fingerprint: VisibilityFingerprint,
    pub policy_epoch: PolicyEpoch,
    pub delete_generation: u64,
    pub kind: String,
}

impl CursorBinding {
    /// Builds a normalized [`CursorBinding`] from a validated [`Scope`] and org `delete_generation`.
    pub fn from_scope(
        scope: &Scope,
        projects: &[Id],
        delete_generation: u64,
        kind: impl Into<String>,
    ) -> Self {
        let mut sorted = projects.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        Self {
            org: scope.org(),
            projects: sorted,
            visibility_fingerprint: scope.fingerprint(),
            policy_epoch: scope.policy_epoch(),
            delete_generation,
            kind: kind.into(),
        }
    }
}

/// Verified payload decoded from an authenticated pagination cursor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCursor {
    pub offset: u64,
    pub last_key: String,
    pub issued_at_ns: u64,
    pub expires_at_ns: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CursorPayload {
    v: u8,
    org: String,
    projects: Vec<String>,
    fp: String,
    epoch: u64,
    del_gen: u64,
    kind: String,
    issued_ns: u64,
    expires_ns: u64,
    offset: u64,
    last_key: String,
}

/// Issues a signed, scope-bound pagination cursor valid for at most 15 minutes (`C06-2`).
pub fn issue_cursor(
    key: &CursorKey,
    binding: &CursorBinding,
    offset: u64,
    last_key: &str,
    now: Wall,
    ttl: Duration,
) -> Result<String, Fault> {
    if last_key.len() > 256 || binding.kind.is_empty() || binding.kind.len() > 64 {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    let ttl_ns = u64::try_from(ttl.as_nanos())
        .unwrap_or(CURSOR_MAX_TTL_NS)
        .clamp(1, CURSOR_MAX_TTL_NS);
    let issued_ns = now.as_nanos();
    let expires_ns = issued_ns.saturating_add(ttl_ns);

    let mut projects = binding.projects.clone();
    projects.sort_unstable();
    projects.dedup();

    let payload = CursorPayload {
        v: CURSOR_VERSION,
        org: binding.org.to_string(),
        projects: projects.iter().map(Id::to_string).collect(),
        fp: binding.visibility_fingerprint.to_string(),
        epoch: binding.policy_epoch.get(),
        del_gen: binding.delete_generation,
        kind: binding.kind.clone(),
        issued_ns,
        expires_ns,
        offset,
        last_key: last_key.to_owned(),
    };
    let raw = serde_json::to_vec(&payload)
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
    let tag = key.mac(&raw);
    Ok(format!(
        "{}.{}",
        base64url_encode(&raw),
        base64url_encode(&tag)
    ))
}

/// Verifies a signed pagination cursor against `key`, `expected` scope/epoch/delete-generation
/// binding, and `now`.
///
/// Rejects tampered tokens, wrong key, wrong org/projects/fingerprint/policy_epoch/delete_generation,
/// wrong route kind, or expired cursors (> 15 minutes).
pub fn verify_cursor(
    key: &CursorKey,
    token: &str,
    expected: &CursorBinding,
    now: Wall,
) -> Result<VerifiedCursor, Fault> {
    if token.is_empty() || token.len() > 4096 {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    let Some((payload_b64, tag_b64)) = token.split_once('.') else {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    };
    if tag_b64.contains('.') {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    let raw = base64url_decode(payload_b64)
        .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
    let provided_tag = base64url_decode(tag_b64)
        .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
    if provided_tag.len() != 32 {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    let expected_tag = key.mac(&raw);
    if !ct_eq(&expected_tag, &provided_tag) {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }

    let payload: CursorPayload = serde_json::from_slice(&raw)
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
    if payload.v != CURSOR_VERSION {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    // Enforce hard 15-minute ceiling even if an older/corrupt token claimed longer.
    if payload.expires_ns < payload.issued_ns
        || payload.expires_ns.saturating_sub(payload.issued_ns) > CURSOR_MAX_TTL_NS
    {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    let now_ns = now.as_nanos();
    if now_ns < payload.issued_ns || now_ns >= payload.expires_ns {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }

    let mut expected_projects = expected.projects.clone();
    expected_projects.sort_unstable();
    expected_projects.dedup();
    let expected_proj_strs: Vec<String> = expected_projects.iter().map(Id::to_string).collect();

    if payload.org != expected.org.to_string()
        || payload.projects != expected_proj_strs
        || payload.fp != expected.visibility_fingerprint.to_string()
        || payload.epoch != expected.policy_epoch.get()
        || payload.del_gen != expected.delete_generation
        || payload.kind != expected.kind
    {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }

    Ok(VerifiedCursor {
        offset: payload.offset,
        last_key: payload.last_key,
        issued_at_ns: payload.issued_ns,
        expires_at_ns: payload.expires_ns,
    })
}

/// Pure-Rust RFC 2104 HMAC-SHA256 over `sp_model::sha256` with explicit domain separation.
pub(crate) fn hmac_sha256(key: &[u8; 32], domain: &[u8], message: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Vec::with_capacity(64 + domain.len() + message.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(domain);
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&opad);
    outer[64..].copy_from_slice(&inner_hash);
    sha256(&outer)
}

/// Constant-time byte-slice equality.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

const B64URL_ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub(crate) fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let (chunks, remainder) = input.as_chunks::<3>();
    for c in chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(B64URL_ALPHA[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHA[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHA[((n >> 6) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHA[(n & 0x3f) as usize] as char);
    }
    match remainder {
        [a] => {
            let n = (*a as u32) << 16;
            out.push(B64URL_ALPHA[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHA[((n >> 12) & 0x3f) as usize] as char);
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            out.push(B64URL_ALPHA[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHA[((n >> 12) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHA[((n >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

fn decode_b64url_byte(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

pub(crate) fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let (chunks, remainder) = bytes.as_chunks::<4>();
    for c in chunks {
        let a = decode_b64url_byte(c[0])? as u32;
        let b = decode_b64url_byte(c[1])? as u32;
        let x = decode_b64url_byte(c[2])? as u32;
        let d = decode_b64url_byte(c[3])? as u32;
        let n = (a << 18) | (b << 12) | (x << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    }
    match remainder {
        [] => {}
        [c0, c1] => {
            let a = decode_b64url_byte(*c0)? as u32;
            let b = decode_b64url_byte(*c1)? as u32;
            if (b & 0x0f) != 0 {
                return None;
            }
            let n = (a << 18) | (b << 12);
            out.push(((n >> 16) & 0xff) as u8);
        }
        [c0, c1, c2] => {
            let a = decode_b64url_byte(*c0)? as u32;
            let b = decode_b64url_byte(*c1)? as u32;
            let x = decode_b64url_byte(*c2)? as u32;
            if (x & 0x03) != 0 {
                return None;
            }
            let n = (a << 18) | (b << 12) | (x << 6);
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
        }
        _ => return None,
    }
    Some(out)
}
