// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Append-only 365-day audit log schema (`D4-5`, `O47-1`) and export verifier that detects any
//! missing sequence gap and enforces the 365-day retention bound.
//!
//! By design, [`AuditEntry`] contains NO raw query literal or telemetry content fields (`D4-5`).

use core::fmt;

use serde::{Deserialize, Serialize};
use sp_model::Id;
use sp_sim::Wall;

use crate::scope::PolicyEpoch;

/// Default append-only audit retention in days (`D4-5`, `O47-1`).
pub const AUDIT_RETENTION_DAYS: u64 = 365;
/// 365 days in nanoseconds.
pub const AUDIT_RETENTION_NS: u64 = AUDIT_RETENTION_DAYS * 86_400 * 1_000_000_000;
/// Maximum action token length in bytes.
pub const MAX_AUDIT_ACTION_LEN: usize = 64;
/// Maximum reason length in bytes.
pub const MAX_AUDIT_REASON_LEN: usize = 512;
/// Maximum target IDs carried by a single audit entry.
pub const MAX_AUDIT_TARGETS: usize = 64;

/// Outcome of an audited security or administrative event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Allowed,
    Denied,
    Failed,
}

/// One append-only audit record (`D4-5`).
///
/// Intentionally holds only identifiers, bounded action/reason metadata, policy epoch, outcome,
/// request correlation ID, and timestamp — NEVER raw query text or telemetry payloads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub org: Option<Id>,
    pub principal: Id,
    pub action: String,
    pub target: Vec<Id>,
    pub reason: String,
    pub policy_epoch: PolicyEpoch,
    pub outcome: AuditOutcome,
    pub request_id: Id,
    pub time_ns: u64,
}

/// Errors produced when appending to or verifying an audit log export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditError {
    /// Sequence number must be strictly positive (1-based).
    ZeroSequence,
    /// Action name is empty, too long, or contains disallowed characters.
    InvalidAction,
    /// Reason exceeds 512 bytes or contains control characters.
    InvalidReason,
    /// Too many target IDs.
    TooManyTargets,
    /// Missing sequence range detected during export verification (`D4-5`).
    SequenceGap { expected: u64, found: u64 },
    /// Duplicate or out-of-order sequence number detected.
    OutOfOrder { expected: u64, found: u64 },
    /// Entry timestamp exceeds the 365-day retention bound (`O47-1`).
    RetentionBoundExceeded {
        seq: u64,
        time_ns: u64,
        cutoff_ns: u64,
    },
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuditError::ZeroSequence => f.write_str("audit sequence must be >= 1"),
            AuditError::InvalidAction => f.write_str("invalid audit action token"),
            AuditError::InvalidReason => f.write_str("invalid audit reason"),
            AuditError::TooManyTargets => f.write_str("too many audit targets"),
            AuditError::SequenceGap { expected, found } => {
                write!(
                    f,
                    "audit export missing sequence gap: expected {expected}, found {found}"
                )
            }
            AuditError::OutOfOrder { expected, found } => {
                write!(
                    f,
                    "audit export out-of-order sequence: expected {expected}, found {found}"
                )
            }
            AuditError::RetentionBoundExceeded {
                seq,
                time_ns,
                cutoff_ns,
            } => write!(
                f,
                "audit entry seq={seq} time_ns={time_ns} predates 365-day retention cutoff {cutoff_ns}"
            ),
        }
    }
}

impl core::error::Error for AuditError {}

/// Validates bounded fields on an [`AuditEntry`].
pub fn validate_audit_entry(entry: &AuditEntry) -> Result<(), AuditError> {
    if entry.seq == 0 {
        return Err(AuditError::ZeroSequence);
    }
    if entry.action.is_empty()
        || entry.action.len() > MAX_AUDIT_ACTION_LEN
        || !entry
            .action
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':'))
    {
        return Err(AuditError::InvalidAction);
    }
    if entry.reason.len() > MAX_AUDIT_REASON_LEN
        || entry.reason.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(AuditError::InvalidReason);
    }
    if entry.target.len() > MAX_AUDIT_TARGETS {
        return Err(AuditError::TooManyTargets);
    }
    Ok(())
}

/// Computes the inclusive 365-day retention cutoff timestamp at `now` (`now - 365 days`).
pub const fn retention_cutoff(now: Wall) -> Wall {
    Wall::from_nanos(now.as_nanos().saturating_sub(AUDIT_RETENTION_NS))
}

/// Reports whether a record timestamp `time_ns` is expired past the 365-day retention bound (`O47-1`).
pub const fn is_expired_past_retention(time_ns: u64, now: Wall) -> bool {
    time_ns < retention_cutoff(now).as_nanos()
}

/// Summary produced by [`verify_audit_export`] when an exported sequence range is intact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditExportReport {
    pub count: usize,
    pub first_seq: Option<u64>,
    pub last_seq: Option<u64>,
    pub retention_cutoff_ns: u64,
}

/// Verifies an exported slice of [`AuditEntry`] records:
/// - Rejects any missing sequence gap (`D4-5`) starting from `expected_first_seq` (must be >= 1).
/// - Rejects duplicate or out-of-order sequences and malformed entries.
/// - Enforces the 365-day retention bound (`O47-1`): no retained entry may predate `now - 365 days`.
pub fn verify_audit_export(
    entries: &[AuditEntry],
    expected_first_seq: u64,
    now: Wall,
) -> Result<AuditExportReport, AuditError> {
    if expected_first_seq == 0 {
        return Err(AuditError::ZeroSequence);
    }
    let cutoff = retention_cutoff(now).as_nanos();
    if entries.is_empty() {
        return Ok(AuditExportReport {
            count: 0,
            first_seq: None,
            last_seq: None,
            retention_cutoff_ns: cutoff,
        });
    }
    let mut expected: Option<u64> = Some(expected_first_seq);
    for entry in entries {
        validate_audit_entry(entry)?;
        let Some(want) = expected else {
            return Err(AuditError::OutOfOrder {
                expected: u64::MAX,
                found: entry.seq,
            });
        };
        if entry.seq > want {
            return Err(AuditError::SequenceGap {
                expected: want,
                found: entry.seq,
            });
        }
        if entry.seq < want {
            return Err(AuditError::OutOfOrder {
                expected: want,
                found: entry.seq,
            });
        }
        if entry.time_ns < cutoff {
            return Err(AuditError::RetentionBoundExceeded {
                seq: entry.seq,
                time_ns: entry.time_ns,
                cutoff_ns: cutoff,
            });
        }
        expected = want.checked_add(1);
    }
    Ok(AuditExportReport {
        count: entries.len(),
        first_seq: entries.first().map(|e| e.seq),
        last_seq: entries.last().map(|e| e.seq),
        retention_cutoff_ns: cutoff,
    })
}

/// Append-only in-memory audit log enforcing strictly contiguous sequence numbers and 365-day retention.
#[derive(Clone, Debug, Default)]
pub struct AuditLog {
    next_seq: u64,
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    pub fn new() -> AuditLog {
        AuditLog {
            next_seq: 1,
            entries: Vec::new(),
        }
    }

    /// Appends a new entry with the next strictly monotonic sequence number.
    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        org: Option<Id>,
        principal: Id,
        action: impl Into<String>,
        target: Vec<Id>,
        reason: impl Into<String>,
        policy_epoch: PolicyEpoch,
        outcome: AuditOutcome,
        request_id: Id,
        now: Wall,
    ) -> Result<&AuditEntry, AuditError> {
        let seq = if self.next_seq == 0 { 1 } else { self.next_seq };
        let entry = AuditEntry {
            seq,
            org,
            principal,
            action: action.into(),
            target,
            reason: reason.into(),
            policy_epoch,
            outcome,
            request_id,
            time_ns: now.as_nanos(),
        };
        validate_audit_entry(&entry)?;
        self.next_seq = seq.saturating_add(1);
        self.entries.push(entry);
        Ok(self.entries.last().expect("just pushed"))
    }

    /// Prunes entries older than the 365-day retention cutoff and returns the number removed (`O47-1`).
    pub fn prune_expired(&mut self, now: Wall) -> usize {
        let cutoff = retention_cutoff(now).as_nanos();
        let before = self.entries.len();
        self.entries.retain(|e| e.time_ns >= cutoff);
        before - self.entries.len()
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    pub fn next_seq(&self) -> u64 {
        if self.next_seq == 0 { 1 } else { self.next_seq }
    }
}
