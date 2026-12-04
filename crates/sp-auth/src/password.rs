// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Local account credential primitives: Argon2id password hashing (64 MiB default), RFC 6238 TOTP
//! (HMAC-SHA1, 6 digits, 30-second step, ±1 step window, replay-step guard), and single-use
//! recovery codes hashed with HMAC-SHA256.

use core::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use ring::hmac;
use serde::{Deserialize, Serialize};
use sp_sim::{Rng, Wall};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::encoding::{
    base32_decode, base32_encode, base64url_decode, base64url_encode, ct_eq, hex_decode, hex_encode,
};

/// Minimum allowed password length in bytes (matches Soundpost auth contract).
pub const MIN_PASSWORD_BYTES: usize = 16;
/// Maximum allowed password length in bytes.
pub const MAX_PASSWORD_BYTES: usize = 1024;

/// Default Argon2id memory cost: 64 MiB (`65536` KiB).
pub const DEFAULT_ARGON2_M_COST_KIB: u32 = 65_536;
/// Default Argon2id time cost (iterations).
pub const DEFAULT_ARGON2_T_COST: u32 = 3;
/// Default Argon2id parallelism.
pub const DEFAULT_ARGON2_P_COST: u32 = 1;
/// Argon2id output digest size in bytes.
pub const ARGON2_OUTPUT_LEN: usize = 32;
/// Argon2id salt size in bytes.
pub const ARGON2_SALT_LEN: usize = 16;

/// Upper bound on memory cost accepted when verifying stored hashes (256 MiB) to prevent DoS.
const MAX_VERIFY_M_COST_KIB: u32 = 262_144;
/// Upper bound on iterations accepted when verifying stored hashes.
const MAX_VERIFY_T_COST: u32 = 16;
/// Upper bound on parallelism accepted when verifying stored hashes.
const MAX_VERIFY_P_COST: u32 = 8;

/// RFC 6238 TOTP time step in seconds.
pub const TOTP_STEP_SECONDS: u64 = 30;
/// RFC 6238 TOTP digits.
pub const TOTP_DIGITS: u32 = 6;
/// Number of recovery codes generated per enrollment.
pub const DEFAULT_RECOVERY_CODE_COUNT: usize = 10;

const RECOVERY_HMAC_DOMAIN: &[u8] = b"soundpost/recovery-code/v1\x00";

/// Errors returned by password, TOTP, and recovery-code operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasswordError {
    /// Password length is outside `16..=1024` bytes.
    InvalidLength,
    /// Argon2id parameters are invalid.
    InvalidParams,
    /// Argon2id key derivation failed.
    KdfFailed,
    /// Encoded hash string is malformed or exceeds verification bounds.
    MalformedHash,
    /// TOTP secret encoding is invalid.
    InvalidTotpSecret,
}

impl fmt::Display for PasswordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PasswordError::InvalidLength => {
                write!(
                    f,
                    "password length must be between {MIN_PASSWORD_BYTES} and {MAX_PASSWORD_BYTES} bytes"
                )
            }
            PasswordError::InvalidParams => f.write_str("invalid Argon2id parameters"),
            PasswordError::KdfFailed => f.write_str("Argon2id key derivation failed"),
            PasswordError::MalformedHash => f.write_str("malformed password hash"),
            PasswordError::InvalidTotpSecret => f.write_str("invalid TOTP secret"),
        }
    }
}

impl core::error::Error for PasswordError {}

/// Argon2id KDF parameters.
///
/// Production code MUST use [`PasswordParams::PRODUCTION`] (64 MiB, `t=3`, `p=1`).
/// [`PasswordParams::fast_for_tests`] exists strictly for unit/simulation tests so test suites do
/// not spend seconds per hash while keeping production pinned at 64 MiB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordParams {
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl PasswordParams {
    /// Production Argon2id parameters: 64 MiB (`m=65536`), `t=3`, `p=1`.
    pub const PRODUCTION: PasswordParams = PasswordParams {
        m_cost_kib: DEFAULT_ARGON2_M_COST_KIB,
        t_cost: DEFAULT_ARGON2_T_COST,
        p_cost: DEFAULT_ARGON2_P_COST,
    };

    /// Low-cost parameters for tests only (256 KiB, `t=1`, `p=1`). Never use in production.
    pub const fn fast_for_tests() -> PasswordParams {
        PasswordParams {
            m_cost_kib: 256,
            t_cost: 1,
            p_cost: 1,
        }
    }

    /// Constructs custom Argon2id parameters after validating them with `argon2::Params`.
    pub fn custom(
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Result<PasswordParams, PasswordError> {
        if m_cost_kib > MAX_VERIFY_M_COST_KIB
            || t_cost == 0
            || t_cost > MAX_VERIFY_T_COST
            || p_cost == 0
            || p_cost > MAX_VERIFY_P_COST
        {
            return Err(PasswordError::InvalidParams);
        }
        Params::new(m_cost_kib, t_cost, p_cost, Some(ARGON2_OUTPUT_LEN))
            .map_err(|_| PasswordError::InvalidParams)?;
        Ok(PasswordParams {
            m_cost_kib,
            t_cost,
            p_cost,
        })
    }

    pub const fn m_cost_kib(self) -> u32 {
        self.m_cost_kib
    }

    pub const fn t_cost(self) -> u32 {
        self.t_cost
    }

    pub const fn p_cost(self) -> u32 {
        self.p_cost
    }

    fn to_argon2(self) -> Result<Argon2<'static>, PasswordError> {
        let params = Params::new(
            self.m_cost_kib,
            self.t_cost,
            self.p_cost,
            Some(ARGON2_OUTPUT_LEN),
        )
        .map_err(|_| PasswordError::InvalidParams)?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

impl Default for PasswordParams {
    fn default() -> Self {
        Self::PRODUCTION
    }
}

/// An encoded Argon2id password hash (`$argon2id$v=19$m=...,t=...,p=...$<salt>$<digest>`).
///
/// Its `Debug` representation is redacted so stored hashes never leak into logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordHash(String);

impl PasswordHash {
    /// Parses and validates an encoded PHC-formatted Argon2id hash string.
    pub fn parse(encoded: &str) -> Result<PasswordHash, PasswordError> {
        let _ = parse_phc(encoded)?;
        Ok(PasswordHash(encoded.to_owned()))
    }

    /// Returns the encoded PHC string for persistence in the control store.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the Argon2id parameters encoded inside this hash.
    pub fn params(&self) -> Result<PasswordParams, PasswordError> {
        let (params, _, _) = parse_phc(&self.0)?;
        Ok(params)
    }
}

impl fmt::Debug for PasswordHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasswordHash([REDACTED])")
    }
}

fn parse_phc(
    encoded: &str,
) -> Result<(PasswordParams, Vec<u8>, [u8; ARGON2_OUTPUT_LEN]), PasswordError> {
    let mut parts = encoded.split('$');
    if parts.next() != Some("") {
        return Err(PasswordError::MalformedHash);
    }
    if parts.next() != Some("argon2id") {
        return Err(PasswordError::MalformedHash);
    }
    if parts.next() != Some("v=19") {
        return Err(PasswordError::MalformedHash);
    }
    let param_str = parts.next().ok_or(PasswordError::MalformedHash)?;
    let salt_b64 = parts.next().ok_or(PasswordError::MalformedHash)?;
    let hash_b64 = parts.next().ok_or(PasswordError::MalformedHash)?;
    if parts.next().is_some() {
        return Err(PasswordError::MalformedHash);
    }

    let mut m_cost: Option<u32> = None;
    let mut t_cost: Option<u32> = None;
    let mut p_cost: Option<u32> = None;
    for kv in param_str.split(',') {
        let (k, v) = kv.split_once('=').ok_or(PasswordError::MalformedHash)?;
        let parsed: u32 = v.parse().map_err(|_| PasswordError::MalformedHash)?;
        match k {
            "m" if m_cost.is_none() => m_cost = Some(parsed),
            "t" if t_cost.is_none() => t_cost = Some(parsed),
            "p" if p_cost.is_none() => p_cost = Some(parsed),
            _ => return Err(PasswordError::MalformedHash),
        }
    }
    let params = PasswordParams::custom(
        m_cost.ok_or(PasswordError::MalformedHash)?,
        t_cost.ok_or(PasswordError::MalformedHash)?,
        p_cost.ok_or(PasswordError::MalformedHash)?,
    )
    .map_err(|_| PasswordError::MalformedHash)?;

    let salt = base64url_decode(salt_b64).ok_or(PasswordError::MalformedHash)?;
    if salt.len() < 8 || salt.len() > 64 {
        return Err(PasswordError::MalformedHash);
    }
    let digest_vec = base64url_decode(hash_b64).ok_or(PasswordError::MalformedHash)?;
    let digest: [u8; ARGON2_OUTPUT_LEN] = digest_vec
        .try_into()
        .map_err(|_| PasswordError::MalformedHash)?;
    Ok((params, salt, digest))
}

/// Hashes `password` with Argon2id using `params` and a fresh random salt from `rng`.
pub fn hash_password(
    password: &str,
    params: PasswordParams,
    rng: &mut dyn Rng,
) -> Result<PasswordHash, PasswordError> {
    if password.len() < MIN_PASSWORD_BYTES || password.len() > MAX_PASSWORD_BYTES {
        return Err(PasswordError::InvalidLength);
    }
    let mut salt = [0u8; ARGON2_SALT_LEN];
    rng.fill_bytes(&mut salt);
    let mut out = [0u8; ARGON2_OUTPUT_LEN];
    let hasher = params.to_argon2()?;
    hasher
        .hash_password_into(password.as_bytes(), &salt, &mut out)
        .map_err(|_| PasswordError::KdfFailed)?;
    let encoded = format!(
        "$argon2id$v=19$m={},t={},p={}${}${}",
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        base64url_encode(&salt),
        base64url_encode(&out)
    );
    out.zeroize();
    Ok(PasswordHash(encoded))
}

/// Verifies `password` against `stored` using constant-time digest comparison (`subtle`).
pub fn verify_password(password: &str, stored: &PasswordHash) -> bool {
    if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
        return false;
    }
    let Ok((params, salt, expected)) = parse_phc(&stored.0) else {
        return false;
    };
    let Ok(hasher) = params.to_argon2() else {
        return false;
    };
    let mut derived = [0u8; ARGON2_OUTPUT_LEN];
    if hasher
        .hash_password_into(password.as_bytes(), &salt, &mut derived)
        .is_err()
    {
        derived.zeroize();
        return false;
    }
    let ok = ct_eq(&derived, &expected);
    derived.zeroize();
    ok
}

/// Executes one Argon2id derivation with fixed dummy salt so missing/disabled accounts perform
/// equal KDF work to existing accounts.
pub fn dummy_verify_password(password: &str, params: PasswordParams) {
    let salt = b"soundpost-dummy!";
    let mut derived = [0u8; ARGON2_OUTPUT_LEN];
    if let Ok(hasher) = params.to_argon2() {
        let _ = hasher.hash_password_into(password.as_bytes(), salt, &mut derived);
    }
    derived.zeroize();
}

/// A 160-bit RFC 6238 TOTP shared secret, zeroized on drop and redacted in `Debug`.
#[derive(Clone)]
pub struct TotpSecret(Vec<u8>);

impl Drop for TotpSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for TotpSecret {}

impl fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpSecret([REDACTED])")
    }
}

impl TotpSecret {
    /// Generates a fresh 20-byte (160-bit) TOTP secret from `rng`.
    pub fn generate(rng: &mut dyn Rng) -> TotpSecret {
        let mut bytes = vec![0u8; 20];
        rng.fill_bytes(&mut bytes);
        TotpSecret(bytes)
    }

    /// Constructs a TOTP secret from raw bytes (at least 10 bytes, at most 64 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<TotpSecret, PasswordError> {
        if bytes.len() < 10 || bytes.len() > 64 {
            return Err(PasswordError::InvalidTotpSecret);
        }
        Ok(TotpSecret(bytes.to_vec()))
    }

    /// Decodes an unpadded RFC 4648 base32 TOTP secret.
    pub fn from_base32(encoded: &str) -> Result<TotpSecret, PasswordError> {
        let bytes = base32_decode(encoded).ok_or(PasswordError::InvalidTotpSecret)?;
        Self::from_bytes(&bytes)
    }

    /// Encodes the secret as unpadded uppercase RFC 4648 base32 (for enrollment QR / sealing).
    pub fn to_base32(&self) -> String {
        base32_encode(&self.0)
    }

    /// Raw key bytes (for explicit sealing only; never log).
    pub fn expose_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Computes the 6-digit RFC 6238 TOTP code (HMAC-SHA1) for a specific 30-second step.
pub fn totp_code_at_step(secret: &TotpSecret, step: u64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret.0);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let bytes = tag.as_ref();
    let offset = usize::from(bytes[bytes.len() - 1] & 0x0f);
    let binary = u32::from_be_bytes([
        bytes[offset] & 0x7f,
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ]);
    let code = binary % 10u32.pow(TOTP_DIGITS);
    format!("{code:06}")
}

/// Computes the TOTP time step for a wall-clock instant.
pub const fn totp_step(wall: Wall) -> u64 {
    (wall.as_nanos() / 1_000_000_000) / TOTP_STEP_SECONDS
}

/// Verifies a 6-digit RFC 6238 TOTP code within the `±1` step window with replay protection.
///
/// Only accepts a step strictly greater than `last_used_step` (when `Some`). Returns `Some(step)`
/// on success so the caller can persist `last_used_step = Some(step)`.
pub fn verify_totp(
    secret: &TotpSecret,
    code: &str,
    wall: Wall,
    last_used_step: Option<u64>,
) -> Option<u64> {
    if code.len() != TOTP_DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current = totp_step(wall);
    let min_step = current.saturating_sub(1);
    let max_step = current.saturating_add(1);
    let mut matched: Option<u64> = None;
    for step in min_step..=max_step {
        if last_used_step.is_some_and(|last| step <= last) {
            continue;
        }
        let expected = totp_code_at_step(secret, step);
        if ct_eq(expected.as_bytes(), code.as_bytes()) && matched.is_none() {
            matched = Some(step);
        }
    }
    matched
}

/// A keyed HMAC-SHA256 digest of a single-use recovery code with constant-time equality (`subtle`).
#[derive(Clone, Copy, Eq, Serialize, Deserialize)]
pub struct RecoveryCodeHash([u8; 32]);

impl PartialEq for RecoveryCodeHash {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

impl core::hash::Hash for RecoveryCodeHash {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

impl RecoveryCodeHash {
    pub const fn from_bytes(bytes: [u8; 32]) -> RecoveryCodeHash {
        RecoveryCodeHash(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }

    pub fn from_hex(s: &str) -> Result<RecoveryCodeHash, PasswordError> {
        let bytes = hex_decode(s).ok_or(PasswordError::MalformedHash)?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| PasswordError::MalformedHash)?;
        Ok(RecoveryCodeHash(arr))
    }
}

impl fmt::Debug for RecoveryCodeHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCodeHash([REDACTED])")
    }
}

/// Computes the domain-separated HMAC-SHA256 digest of a recovery code.
pub fn hash_recovery_code(hmac_key: &[u8; 32], code: &str) -> RecoveryCodeHash {
    let key = hmac::Key::new(hmac::HMAC_SHA256, hmac_key);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(RECOVERY_HMAC_DOMAIN);
    ctx.update(code.trim().as_bytes());
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    RecoveryCodeHash(out)
}

/// Generates `count` high-entropy single-use recovery codes and their HMAC-SHA256 hashes.
pub fn generate_recovery_codes(
    hmac_key: &[u8; 32],
    count: usize,
    rng: &mut dyn Rng,
) -> (Vec<String>, Vec<RecoveryCodeHash>) {
    let mut plaintext = Vec::with_capacity(count);
    let mut hashes = Vec::with_capacity(count);
    for _ in 0..count {
        let mut raw = [0u8; 10];
        rng.fill_bytes(&mut raw);
        let b32 = base32_encode(&raw); // 16 uppercase base32 chars = 80 bits of entropy
        let formatted = format!(
            "{}-{}-{}-{}",
            &b32[0..4],
            &b32[4..8],
            &b32[8..12],
            &b32[12..16]
        );
        hashes.push(hash_recovery_code(hmac_key, &formatted));
        plaintext.push(formatted);
        raw.zeroize();
    }
    (plaintext, hashes)
}

/// Verifies `code` against `hashes` in constant time and removes the matched hash so each recovery
/// code is strictly single-use.
pub fn verify_and_consume_recovery_code(
    hmac_key: &[u8; 32],
    code: &str,
    hashes: &mut Vec<RecoveryCodeHash>,
) -> bool {
    if code.trim().is_empty() {
        return false;
    }
    let candidate = hash_recovery_code(hmac_key, code);
    let mut found_idx: Option<usize> = None;
    for (idx, stored) in hashes.iter().enumerate() {
        if ct_eq(&stored.0, &candidate.0) && found_idx.is_none() {
            found_idx = Some(idx);
        }
    }
    if let Some(idx) = found_idx {
        hashes.remove(idx);
        true
    } else {
        false
    }
}
