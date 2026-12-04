// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Instance-wide `instance.admin` elevation (`C02-5`, `D4-4`).
//!
//! Elevation requires:
//! - `instance.admin` role,
//! - fresh reauthentication,
//! - non-empty operator reason (`1..=512` bytes),
//! - explicit non-empty set of target organizations,
//! - an already-committed audit record ID (`audit_id`),
//! - hard 15-minute (`900 s`) expiration.
//!
//! Per-query elevated reads must durably commit an audit record BEFORE releasing data (fail-closed)
//! and obtain a separate per-organization [`crate::Scope`].

use core::fmt;
use core::time::Duration;
use std::collections::BTreeSet;

use sp_model::Id;
use sp_sim::Wall;

use crate::audit::is_expired_past_retention;

/// Hard maximum lifetime of an instance-admin elevation (15 minutes = 900 seconds).
pub const ELEVATION_MAX_TTL: Duration = Duration::from_secs(900);
/// 15 minutes in nanoseconds.
pub const ELEVATION_MAX_TTL_NS: u64 = 900 * 1_000_000_000;
/// Maximum length of an elevation reason in bytes.
pub const MAX_ELEVATION_REASON_LEN: usize = 512;

/// Errors returned when validating or using an elevation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElevationError {
    /// Principal does not hold `instance.admin`.
    NotInstanceAdmin,
    /// Session is not freshly reauthenticated.
    ReauthenticationRequired,
    /// Reason is empty, whitespace-only, too long, or contains control characters.
    InvalidReason,
    /// Target organization list is empty.
    EmptyTargetOrgs,
    /// Elevation has expired (past its 15-minute hard deadline).
    Expired,
    /// Target organization is not in the elevation's explicit target org set.
    OrgNotScoped,
    /// Elevation belongs to a different principal or session.
    SessionMismatch,
}

impl fmt::Display for ElevationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ElevationError::NotInstanceAdmin => {
                f.write_str("elevation requires instance.admin role")
            }
            ElevationError::ReauthenticationRequired => {
                f.write_str("elevation requires fresh reauthentication")
            }
            ElevationError::InvalidReason => {
                f.write_str("elevation requires a non-empty reason (at most 512 bytes)")
            }
            ElevationError::EmptyTargetOrgs => {
                f.write_str("elevation requires at least one explicit target organization")
            }
            ElevationError::Expired => f.write_str("elevation has expired"),
            ElevationError::OrgNotScoped => {
                f.write_str("organization is outside the elevation target set")
            }
            ElevationError::SessionMismatch => {
                f.write_str("elevation does not match the active session")
            }
        }
    }
}

impl core::error::Error for ElevationError {}

/// Validates an elevation reason string (`1..=512` bytes, trimmed non-empty, no control bytes).
pub fn validate_elevation_reason(reason: &str) -> Result<(), ElevationError> {
    let trimmed = reason.trim();
    if trimmed.is_empty()
        || reason.len() > MAX_ELEVATION_REASON_LEN
        || reason.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(ElevationError::InvalidReason);
    }
    Ok(())
}

/// An active or historical instance-admin elevation record bound to a committed audit ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElevationRecord {
    /// Durable audit record ID committed BEFORE this elevation became usable (`C02-5`).
    pub audit_id: Id,
    /// Sequence number of the committed elevation audit record.
    pub audit_seq: u64,
    pub principal: Id,
    pub session_id: Id,
    pub target_orgs: BTreeSet<Id>,
    pub reason: String,
    pub issued_at: Wall,
    pub expires_at: Wall,
}

impl ElevationRecord {
    /// Constructs a validated elevation record with hard 15-minute expiry (`900 s`).
    ///
    /// Callers MUST commit the audit record (`audit_id`, `audit_seq`) to durable storage first.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        audit_id: Id,
        audit_seq: u64,
        principal: Id,
        session_id: Id,
        is_instance_admin: bool,
        session_is_fresh: bool,
        reason: &str,
        target_orgs: impl IntoIterator<Item = Id>,
        now: Wall,
    ) -> Result<ElevationRecord, ElevationError> {
        if !is_instance_admin {
            return Err(ElevationError::NotInstanceAdmin);
        }
        if !session_is_fresh {
            return Err(ElevationError::ReauthenticationRequired);
        }
        validate_elevation_reason(reason)?;
        let orgs: BTreeSet<Id> = target_orgs.into_iter().collect();
        if orgs.is_empty() {
            return Err(ElevationError::EmptyTargetOrgs);
        }
        let expires_at = Wall::from_nanos(now.as_nanos().saturating_add(ELEVATION_MAX_TTL_NS));
        Ok(ElevationRecord {
            audit_id,
            audit_seq,
            principal,
            session_id,
            target_orgs: orgs,
            reason: reason.to_owned(),
            issued_at: now,
            expires_at,
        })
    }

    /// Reports whether this elevation is still within its hard 15-minute window at `now`.
    pub fn is_active(&self, now: Wall) -> bool {
        now >= self.issued_at && now < self.expires_at
    }

    /// Checks whether this elevation authorizes a per-org read for `(principal, session_id, org)` at `now`.
    pub fn check_org_access(
        &self,
        principal: Id,
        session_id: Id,
        org: Id,
        now: Wall,
    ) -> Result<(), ElevationError> {
        if self.principal != principal || self.session_id != session_id {
            return Err(ElevationError::SessionMismatch);
        }
        if !self.is_active(now) {
            return Err(ElevationError::Expired);
        }
        if !self.target_orgs.contains(&org) {
            return Err(ElevationError::OrgNotScoped);
        }
        Ok(())
    }

    /// Reports whether this historical elevation record has aged past the 365-day audit retention (`O47-1`).
    pub fn is_past_retention(&self, now: Wall) -> bool {
        is_expired_past_retention(self.expires_at.as_nanos(), now)
    }
}
