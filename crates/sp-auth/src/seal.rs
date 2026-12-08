// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! AES-256-GCM envelope encryption (`C02-5`) via `ring::aead` with 96-bit nonces from
//! `&mut dyn sp_sim::Rng`, AAD binding, key-ID rotation, `ZeroizeOnDrop`, and redacted `Debug`.

use core::fmt;
use std::collections::BTreeMap;

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use sp_sim::Rng;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::encoding::{base64url_decode, base64url_encode};

/// Envelope format version.
pub const ENVELOPE_VERSION: u8 = 1;
/// AES-256 key length in bytes.
pub const ENVELOPE_KEY_LEN: usize = 32;
/// AES-GCM authentication tag length in bytes.
const AES_GCM_TAG_LEN: usize = 16;

/// Errors returned by envelope sealing and opening.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealError {
    /// Key ID is empty, longer than 63 bytes, or contains disallowed characters.
    InvalidKeyId,
    /// Envelope encoding or version is malformed.
    MalformedEnvelope,
    /// No key matching the envelope's `key_id` is loaded in the keyring.
    UnknownKeyId,
    /// AEAD sealing failed.
    SealFailed,
    /// AEAD authentication or decryption failed (wrong key, wrong AAD, or tampered ciphertext).
    AuthenticationFailed,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealError::InvalidKeyId => f.write_str("invalid envelope key id"),
            SealError::MalformedEnvelope => f.write_str("malformed sealed envelope"),
            SealError::UnknownKeyId => f.write_str("unknown envelope key id"),
            SealError::SealFailed => f.write_str("envelope sealing failed"),
            SealError::AuthenticationFailed => f.write_str("envelope authentication failed"),
        }
    }
}

impl core::error::Error for SealError {}

/// Validates a KEK/envelope key identifier (`[A-Za-z0-9][A-Za-z0-9._-]{0,62}`).
pub fn is_valid_key_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A 256-bit AES-GCM envelope key. Zeroized on drop and redacted in `Debug` (never logged, `C02-5`).
pub struct EnvelopeKey([u8; ENVELOPE_KEY_LEN]);

impl EnvelopeKey {
    /// Wraps raw 32-byte key material.
    pub fn from_bytes(bytes: [u8; ENVELOPE_KEY_LEN]) -> EnvelopeKey {
        EnvelopeKey(bytes)
    }

    /// Generates a fresh 256-bit key from `rng`.
    pub fn generate(rng: &mut dyn Rng) -> EnvelopeKey {
        let mut bytes = [0u8; ENVELOPE_KEY_LEN];
        rng.fill_bytes(&mut bytes);
        EnvelopeKey(bytes)
    }

    /// Seals `plaintext` with a fresh 96-bit nonce from `rng` and `aad` bound to the authentication tag.
    pub fn seal(
        &self,
        key_id: &str,
        plaintext: &[u8],
        aad: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<SealedEnvelope, SealError> {
        if !is_valid_key_id(key_id) {
            return Err(SealError::InvalidKeyId);
        }
        let unbound = UnboundKey::new(&AES_256_GCM, &self.0).map_err(|_| SealError::SealFailed)?;
        let key = LessSafeKey::new(unbound);
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut in_out = plaintext.to_vec();
        key.seal_in_place_append_tag(nonce, Aad::from(aad), &mut in_out)
            .map_err(|_| SealError::SealFailed)?;
        Ok(SealedEnvelope {
            version: ENVELOPE_VERSION,
            key_id: key_id.to_owned(),
            nonce: nonce_bytes,
            ciphertext: in_out,
        })
    }

    /// Opens and authenticates `envelope` using `aad`. Fails closed on any mismatch or tampering.
    pub fn open(&self, envelope: &SealedEnvelope, aad: &[u8]) -> Result<SecretBytes, SealError> {
        if envelope.version != ENVELOPE_VERSION
            || !is_valid_key_id(&envelope.key_id)
            || envelope.ciphertext.len() < AES_GCM_TAG_LEN
        {
            return Err(SealError::MalformedEnvelope);
        }
        let unbound =
            UnboundKey::new(&AES_256_GCM, &self.0).map_err(|_| SealError::AuthenticationFailed)?;
        let key = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key(envelope.nonce);
        let mut buf = envelope.ciphertext.clone();
        let plain_len = match key.open_in_place(nonce, Aad::from(aad), &mut buf) {
            Ok(plain) => plain.len(),
            Err(_) => {
                buf.zeroize();
                return Err(SealError::AuthenticationFailed);
            }
        };
        buf.truncate(plain_len);
        Ok(SecretBytes(buf))
    }
}

impl Drop for EnvelopeKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for EnvelopeKey {}

impl fmt::Debug for EnvelopeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EnvelopeKey([REDACTED])")
    }
}

/// Decrypted secret bytes: zeroized on drop and redacted in `Debug`.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> SecretBytes {
        SecretBytes(bytes)
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

/// AES-256-GCM ciphertext envelope with version, key ID, and 96-bit nonce.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedEnvelope {
    pub version: u8,
    pub key_id: String,
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl SealedEnvelope {
    /// Encodes as a compact ASCII string: `spenc:v1:<key_id>:<base64url(nonce || ciphertext)>`.
    pub fn encode_compact(&self) -> Result<String, SealError> {
        if self.version != ENVELOPE_VERSION
            || !is_valid_key_id(&self.key_id)
            || self.ciphertext.len() < AES_GCM_TAG_LEN
        {
            return Err(SealError::MalformedEnvelope);
        }
        let mut raw = Vec::with_capacity(NONCE_LEN + self.ciphertext.len());
        raw.extend_from_slice(&self.nonce);
        raw.extend_from_slice(&self.ciphertext);
        Ok(format!(
            "spenc:v{}:{}:{}",
            self.version,
            self.key_id,
            base64url_encode(&raw)
        ))
    }

    /// Decodes a compact ASCII envelope produced by [`SealedEnvelope::encode_compact`].
    pub fn decode_compact(encoded: &str) -> Result<SealedEnvelope, SealError> {
        let mut parts = encoded.split(':');
        if parts.next() != Some("spenc") {
            return Err(SealError::MalformedEnvelope);
        }
        let ver = parts.next().ok_or(SealError::MalformedEnvelope)?;
        if ver != "v1" {
            return Err(SealError::MalformedEnvelope);
        }
        let key_id = parts.next().ok_or(SealError::MalformedEnvelope)?;
        if !is_valid_key_id(key_id) {
            return Err(SealError::InvalidKeyId);
        }
        let body = parts.next().ok_or(SealError::MalformedEnvelope)?;
        if parts.next().is_some() {
            return Err(SealError::MalformedEnvelope);
        }
        let raw = base64url_decode(body).ok_or(SealError::MalformedEnvelope)?;
        if raw.len() < NONCE_LEN + AES_GCM_TAG_LEN {
            return Err(SealError::MalformedEnvelope);
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&raw[..NONCE_LEN]);
        let ciphertext = raw[NONCE_LEN..].to_vec();
        Ok(SealedEnvelope {
            version: ENVELOPE_VERSION,
            key_id: key_id.to_owned(),
            nonce,
            ciphertext,
        })
    }
}

/// Keyring holding an active sealing key plus retired decryption keys indexed by key ID (`C02-5`).
pub struct EnvelopeKeyRing {
    active_id: String,
    keys: BTreeMap<String, EnvelopeKey>,
}

impl fmt::Debug for EnvelopeKeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvelopeKeyRing")
            .field("active_id", &self.active_id)
            .field("key_count", &self.keys.len())
            .finish()
    }
}

impl EnvelopeKeyRing {
    /// Creates a keyring with one active key.
    pub fn new(active_id: &str, active_key: EnvelopeKey) -> Result<EnvelopeKeyRing, SealError> {
        if !is_valid_key_id(active_id) {
            return Err(SealError::InvalidKeyId);
        }
        let mut keys = BTreeMap::new();
        keys.insert(active_id.to_owned(), active_key);
        Ok(EnvelopeKeyRing {
            active_id: active_id.to_owned(),
            keys,
        })
    }

    /// Adds a previous key for decrypting older envelopes without changing the active sealing key.
    pub fn add_decryption_key(&mut self, key_id: &str, key: EnvelopeKey) -> Result<(), SealError> {
        if !is_valid_key_id(key_id) {
            return Err(SealError::InvalidKeyId);
        }
        self.keys.insert(key_id.to_owned(), key);
        Ok(())
    }

    /// Rotates the active sealing key while retaining previous keys for decryption.
    pub fn rotate(&mut self, new_active_id: &str, new_key: EnvelopeKey) -> Result<(), SealError> {
        if !is_valid_key_id(new_active_id) {
            return Err(SealError::InvalidKeyId);
        }
        self.keys.insert(new_active_id.to_owned(), new_key);
        self.active_id = new_active_id.to_owned();
        Ok(())
    }

    pub fn active_key_id(&self) -> &str {
        &self.active_id
    }

    /// Seals `plaintext` under the active key.
    pub fn seal(
        &self,
        plaintext: &[u8],
        aad: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<SealedEnvelope, SealError> {
        let key = self
            .keys
            .get(&self.active_id)
            .ok_or(SealError::UnknownKeyId)?;
        key.seal(&self.active_id, plaintext, aad, rng)
    }

    /// Opens `envelope` using the key identified by `envelope.key_id`.
    pub fn open(&self, envelope: &SealedEnvelope, aad: &[u8]) -> Result<SecretBytes, SealError> {
        let key = self
            .keys
            .get(&envelope.key_id)
            .ok_or(SealError::UnknownKeyId)?;
        key.open(envelope, aad)
    }
}
