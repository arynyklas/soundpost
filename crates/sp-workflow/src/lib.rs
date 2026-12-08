// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Soundpost workflow, lifecycle, retention, notification outbox, and backup/restore engine
//! (`plan5` Tasks 5.2–5.6).
//!
//! Pure sans-IO reducers (`traces`, `releases`, `issues`, `jobs`, `incidents`, `notify` policy and
//! outbox cores, `health`, `exports`, `console`, `retention`, `backup` authority/reconciliation)
//! never read the ambient clock or ambient randomness; production network/filesystem drivers are
//! explicitly scoped and enforce SSRF egress pinning and fail-closed verification.

#![forbid(unsafe_code)]

pub mod backup;
pub mod console;
pub mod exports;
pub mod gitlab;
pub mod health;
pub mod incidents;
pub mod issues;
pub mod jobs;
pub mod notify;
pub mod releases;
pub mod retention;
pub mod traces;

#[cfg(test)]
mod wire_tests;

use core::fmt;

/// Crate marker version for workspace wiring.
pub const CRATE_NAME: &str = "sp-workflow";

/// Canonical error class for workflow reducers, books, outbox, retention, and backup/restore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkflowError {
    /// Input failed validation (HTTP 400).
    Invalid(&'static str),
    /// Caller lacks required scope or capability (HTTP 403).
    Forbidden(&'static str),
    /// Target entity or scope does not exist (HTTP 404).
    NotFound(&'static str),
    /// Optimistic concurrency or semantic conflict (HTTP 409).
    Conflict {
        reason: &'static str,
        current_version: Option<u64>,
    },
    /// Hard bound or quota exceeded (HTTP 429 / 413).
    Quota(&'static str),
    /// Fence, lease, policy epoch, or deletion generation is stale (HTTP 409 / 412).
    Stale(&'static str),
    /// Stored state, signature, hash chain, or certificate failed verification.
    Corrupt(&'static str),
    /// Transient transport, backpressure, or dependency unavailability.
    Unavailable(&'static str),
}

impl WorkflowError {
    /// Constructs a conflict error without an attached version.
    pub const fn conflict(reason: &'static str) -> Self {
        Self::Conflict {
            reason,
            current_version: None,
        }
    }

    /// Constructs a stale-version conflict carrying the authoritative current version.
    pub const fn version_conflict(current_version: u64) -> Self {
        Self::Conflict {
            reason: "version_conflict",
            current_version: Some(current_version),
        }
    }

    /// Returns a closed, safe machine-readable code without leaking tenant text.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "invalid",
            Self::Forbidden(_) => "forbidden",
            Self::NotFound(_) => "not_found",
            Self::Conflict { .. } => "conflict",
            Self::Quota(_) => "quota",
            Self::Stale(_) => "stale",
            Self::Corrupt(_) => "corrupt",
            Self::Unavailable(_) => "unavailable",
        }
    }

    /// Maps the error to a standard `sp_model::Code`.
    pub const fn model_code(&self) -> sp_model::Code {
        match self {
            Self::Invalid(_) => sp_model::Code::Invalid,
            Self::Forbidden(_) => sp_model::Code::Forbidden,
            Self::NotFound(_) => sp_model::Code::NotFound,
            Self::Conflict { .. } => sp_model::Code::Conflict,
            Self::Quota(_) => sp_model::Code::Quota,
            Self::Stale(_) => sp_model::Code::Stale,
            Self::Corrupt(_) => sp_model::Code::Corrupt,
            Self::Unavailable(_) => sp_model::Code::Unavailable,
        }
    }
}

impl fmt::Display for WorkflowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(msg)
            | Self::Forbidden(msg)
            | Self::NotFound(msg)
            | Self::Quota(msg)
            | Self::Stale(msg)
            | Self::Corrupt(msg)
            | Self::Unavailable(msg) => write!(f, "{}: {msg}", self.code()),
            Self::Conflict {
                reason,
                current_version: Some(v),
            } => write!(f, "conflict: {reason} (current_version={v})"),
            Self::Conflict {
                reason,
                current_version: None,
            } => write!(f, "conflict: {reason}"),
        }
    }
}

impl std::error::Error for WorkflowError {}

/// Result alias for `sp-workflow` operations.
pub type WorkflowResult<T> = Result<T, WorkflowError>;

/// Encodes raw bytes as lowercase hex without allocating extra prefixes.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a lowercase or uppercase hex string into bytes.
pub(crate) fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Computes SHA-256 over multiple byte slices.
pub(crate) fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Computes a deterministic nonzero `sp_model::Id` from a SHA-256 hash.
pub(crate) fn deterministic_id(domain: &[u8], parts: &[&[u8]]) -> sp_model::Id {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(domain);
    for part in parts {
        hasher.update((part.len() as u32).to_be_bytes());
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&digest[..16]);
    if raw == [0u8; 16] {
        raw[15] = 1;
    }
    sp_model::Id::from_bytes(raw).expect("nonzero deterministic id")
}
