//! Append-only per-record audit delta ledger (`plan2` Task 2.18; obligations `O49-1`, `C05-21`).
//!
//! Each elevated read audit or audited administrative/quota action appends ONE new per-record
//! delta keyed by its strictly monotonic `seq` without rewriting any prior audit record or whole
//! state.
//!
//! Pure sans-IO core scanned by `cargo xtask lint-seams`.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use sp_model::Id;

use crate::command::{CommandError, push_str, read_i64, read_id, read_str, read_u8, read_u64};
use crate::registry::{
    AUDIT_RETENTION_WINDOW_NS, DEFAULT_AUDIT_RETENTION_DAYS, MAX_RETENTION_DAYS, NANOS_PER_DAY,
};
use crate::table::LedgerTable;

/// Maximum UTF-8 byte length of an audit reason string (D45 / D86).
pub const MAX_AUDIT_REASON_BYTES: usize = 64;

/// Closed action kinds recorded in the append-only [`AuditLedger`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AuditAction {
    ElevatedRead = 1,
    QuotaChange = 2,
    PolicyChange = 3,
    ScopeDeletion = 4,
    CancelReservation = 5,
    Bootstrap = 6,
    OrgUpsert = 7,
    ProjectUpsert = 8,
    TeamChange = 9,
    UserUpsert = 10,
    MembershipChange = 11,
    RoleGrantChange = 12,
    TokenIssue = 13,
    TokenRevoke = 14,
    ElevationGrant = 15,
    SourceOnboard = 16,
    SourcePolicyPublish = 17,
    SourceCredentialRotate = 18,
    SourceRevoke = 19,
    RestrictedReaderChange = 20,
    RetentionChange = 21,
}

impl AuditAction {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<AuditAction> {
        match code {
            1 => Some(AuditAction::ElevatedRead),
            2 => Some(AuditAction::QuotaChange),
            3 => Some(AuditAction::PolicyChange),
            4 => Some(AuditAction::ScopeDeletion),
            5 => Some(AuditAction::CancelReservation),
            6 => Some(AuditAction::Bootstrap),
            7 => Some(AuditAction::OrgUpsert),
            8 => Some(AuditAction::ProjectUpsert),
            9 => Some(AuditAction::TeamChange),
            10 => Some(AuditAction::UserUpsert),
            11 => Some(AuditAction::MembershipChange),
            12 => Some(AuditAction::RoleGrantChange),
            13 => Some(AuditAction::TokenIssue),
            14 => Some(AuditAction::TokenRevoke),
            15 => Some(AuditAction::ElevationGrant),
            16 => Some(AuditAction::SourceOnboard),
            17 => Some(AuditAction::SourcePolicyPublish),
            18 => Some(AuditAction::SourceCredentialRotate),
            19 => Some(AuditAction::SourceRevoke),
            20 => Some(AuditAction::RestrictedReaderChange),
            21 => Some(AuditAction::RetentionChange),
            _ => None,
        }
    }

    /// Returns true for elevation audit actions subject to the strict 365-day ceiling (`O47-1`).
    pub const fn is_elevation_audit(self) -> bool {
        matches!(
            self,
            AuditAction::ElevatedRead | AuditAction::ElevationGrant
        )
    }
}

/// One append-only per-record audit delta (`O49-1`, `C05-21`, `D4-5`, `O47-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditRecord {
    /// Global strictly monotonic audit sequence across the control state.
    pub seq: u64,
    /// Strictly monotonic per-organization audit sequence assigned on commit (`D4-5`).
    pub org_seq: u64,
    pub audit_id: Id,
    pub principal: Id,
    pub org: Id,
    pub action: AuditAction,
    pub target_id: Id,
    pub policy_epoch: u64,
    pub outcome_code: u8,
    pub request_id: Id,
    pub at_ns: i64,
    pub reason: String,
}

impl AuditRecord {
    pub fn key_bytes(seq: u64) -> Vec<u8> {
        seq.to_be_bytes().to_vec()
    }

    pub fn encode(&self) -> Result<Vec<u8>, CommandError> {
        if self.reason.len() > MAX_AUDIT_REASON_BYTES {
            return Err(CommandError::Oversized {
                kind: "audit_reason",
                len: self.reason.len(),
                limit: MAX_AUDIT_REASON_BYTES,
            });
        }
        let mut out = Vec::with_capacity(112 + self.reason.len());
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(self.audit_id.as_bytes());
        out.extend_from_slice(self.principal.as_bytes());
        out.extend_from_slice(self.org.as_bytes());
        out.push(self.action.code());
        out.extend_from_slice(self.target_id.as_bytes());
        out.extend_from_slice(&self.policy_epoch.to_le_bytes());
        out.push(self.outcome_code);
        out.extend_from_slice(self.request_id.as_bytes());
        out.extend_from_slice(&self.at_ns.to_le_bytes());
        push_str(&mut out, &self.reason);
        out.extend_from_slice(&self.org_seq.to_le_bytes());
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<AuditRecord, CommandError> {
        let mut pos = 0usize;
        let seq = read_u64(src, &mut pos)?;
        let audit_id = read_id(src, &mut pos)?;
        let principal = read_id(src, &mut pos)?;
        let org = read_id(src, &mut pos)?;
        let action = AuditAction::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("audit_action"))?;
        let target_id = read_id(src, &mut pos)?;
        let policy_epoch = read_u64(src, &mut pos)?;
        let outcome_code = read_u8(src, &mut pos)?;
        let request_id = read_id(src, &mut pos)?;
        let at_ns = read_i64(src, &mut pos)?;
        let reason = read_str(src, &mut pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?;
        let org_seq = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(AuditRecord {
            seq,
            org_seq,
            audit_id,
            principal,
            org,
            action,
            target_id,
            policy_epoch,
            outcome_code,
            request_id,
            at_ns,
            reason,
        })
    }
}

/// Inclusive range `[expected_start, expected_end]` of missing per-org audit sequence numbers
/// detected during bounded audit export (`D4-5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditRangeGap {
    pub expected_start: u64,
    pub expected_end: u64,
}

/// Bounded audit export result returning ordered records and exact gap detection (`D4-5`, `O47-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditExportPage {
    pub org: Id,
    pub from_org_seq: u64,
    pub to_org_seq: u64,
    pub window_floor_ns: i64,
    pub records: Vec<AuditRecord>,
    pub missing_ranges: Vec<AuditRangeGap>,
    pub contiguous: bool,
}

/// Append-only per-record audit ledger behind [`LedgerTable`] (`O49-1`, `D4-5`, `O47-1`, D85, D86).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditLedger {
    records: BTreeMap<u64, AuditRecord>,
    last_seq: u64,
    per_org_last_seq: BTreeMap<Id, u64>,
    bytes_written: u64,
    touched_keys: usize,
}

impl AuditLedger {
    pub fn get(&self, seq: u64) -> Option<&AuditRecord> {
        self.records.get(&seq)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&u64, &AuditRecord)> {
        self.records.iter()
    }

    /// Returns the highest committed global audit sequence number (`0` if none).
    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    pub fn next_seq(&self) -> u64 {
        self.last_seq.saturating_add(1)
    }

    /// Returns the next strictly monotonic per-org audit sequence number (`1, 2, 3, ...`).
    pub fn next_org_seq(&self, org: Id) -> u64 {
        self.per_org_last_seq
            .get(&org)
            .copied()
            .unwrap_or(0)
            .saturating_add(1)
    }

    /// Returns the highest committed per-org audit sequence number for `org` (`0` if none).
    pub fn last_org_seq(&self, org: Id) -> u64 {
        self.per_org_last_seq.get(&org).copied().unwrap_or(0)
    }

    /// Exports audit records for `org` in inclusive `[from_org_seq, to_org_seq]` bounded by the
    /// default 365-day audit retention window, reporting any missing sequence ranges (`D4-5`, `O47-1`).
    pub fn export_org_365d(
        &self,
        org: Id,
        from_org_seq: u64,
        to_org_seq: u64,
        now_ns: i64,
    ) -> AuditExportPage {
        self.export_org_range(
            org,
            from_org_seq,
            to_org_seq,
            now_ns,
            DEFAULT_AUDIT_RETENTION_DAYS,
        )
    }

    /// Exports audit records for `org` in inclusive `[from_org_seq, to_org_seq]` bounded by
    /// `retention_days` (clamped to `365..=3650`, while elevation audits are strictly capped at
    /// `365` days per `O47-1`), detecting any missing sequence ranges (`D4-5`).
    pub fn export_org_range(
        &self,
        org: Id,
        from_org_seq: u64,
        to_org_seq: u64,
        now_ns: i64,
        retention_days: u16,
    ) -> AuditExportPage {
        let eff_days = retention_days.clamp(DEFAULT_AUDIT_RETENTION_DAYS, MAX_RETENTION_DAYS);
        let window_floor_ns =
            now_ns.saturating_sub(i64::from(eff_days).saturating_mul(NANOS_PER_DAY));
        let elevation_floor_ns = now_ns.saturating_sub(AUDIT_RETENTION_WINDOW_NS);

        if from_org_seq == 0 || from_org_seq > to_org_seq {
            return AuditExportPage {
                org,
                from_org_seq,
                to_org_seq,
                window_floor_ns,
                records: Vec::new(),
                missing_ranges: Vec::new(),
                contiguous: true,
            };
        }

        let mut records: Vec<AuditRecord> = self
            .records
            .values()
            .filter(|r| {
                if r.org != org || r.org_seq < from_org_seq || r.org_seq > to_org_seq {
                    return false;
                }
                let floor = if r.action.is_elevation_audit() {
                    elevation_floor_ns
                } else {
                    window_floor_ns
                };
                r.at_ns >= floor
            })
            .cloned()
            .collect();
        records.sort_by_key(|r| r.org_seq);

        let mut missing_ranges = Vec::new();
        let mut expected: Option<u64> = Some(from_org_seq);
        for rec in &records {
            if let Some(exp) = expected {
                if rec.org_seq > exp {
                    missing_ranges.push(AuditRangeGap {
                        expected_start: exp,
                        expected_end: rec.org_seq - 1,
                    });
                }
                if rec.org_seq >= exp {
                    expected = rec.org_seq.checked_add(1);
                }
            }
        }
        if let Some(exp) = expected
            && exp <= to_org_seq
        {
            missing_ranges.push(AuditRangeGap {
                expected_start: exp,
                expected_end: to_org_seq,
            });
        }

        let contiguous = missing_ranges.is_empty();
        AuditExportPage {
            org,
            from_org_seq,
            to_org_seq,
            window_floor_ns,
            records,
            missing_ranges,
            contiguous,
        }
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn append(&mut self, rec: AuditRecord) -> Result<(Vec<u8>, Vec<u8>), CommandError> {
        let k = AuditRecord::key_bytes(rec.seq);
        let v = rec.encode()?;
        if rec.seq > self.last_seq {
            self.last_seq = rec.seq;
        }
        let entry = self.per_org_last_seq.entry(rec.org).or_insert(0);
        if rec.org_seq > *entry {
            *entry = rec.org_seq;
        }
        self.records.insert(rec.seq, rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        Ok((k, v))
    }

    /// Prunes elevation audit records older than 365 days (`O47-1`), preserving monotonic
    /// `last_seq` and `per_org_last_seq` so sequence numbers are never reused.
    ///
    /// Returns `(deleted_audit_keys, pruned_org_hwms)` where `pruned_org_hwms` lists the
    /// `(org, last_org_seq)` pairs whose records were pruned so callers can persist their
    /// high-water marks durably across restarts and snapshots.
    pub(crate) fn prune_expired_elevation_audits(
        &mut self,
        now_ns: i64,
    ) -> (Vec<Vec<u8>>, Vec<(Id, u64)>) {
        let cutoff = now_ns.saturating_sub(AUDIT_RETENTION_WINDOW_NS);
        let dead: Vec<(u64, Id)> = self
            .records
            .iter()
            .filter(|(_, r)| r.action.is_elevation_audit() && r.at_ns < cutoff)
            .map(|(&seq, r)| (seq, r.org))
            .collect();
        let mut deleted = Vec::with_capacity(dead.len());
        let mut affected_orgs: BTreeMap<Id, u64> = BTreeMap::new();
        for (seq, org) in dead {
            self.records.remove(&seq);
            let k = AuditRecord::key_bytes(seq);
            self.bytes_written = self.bytes_written.saturating_add(k.len() as u64);
            self.touched_keys += 1;
            deleted.push(k);
            let hwm = self.last_org_seq(org);
            affected_orgs.insert(org, hwm);
        }
        (deleted, affected_orgs.into_iter().collect())
    }

    /// Restores durable global and per-org audit sequence high-water marks after loading from
    /// disk or snapshot so pruning the newest audit record can never regress sequence assignment.
    pub(crate) fn restore_hwms(&mut self, global_last_seq: u64, per_org: &BTreeMap<Id, u64>) {
        if global_last_seq > self.last_seq {
            self.last_seq = global_last_seq;
        }
        for (&org, &hwm) in per_org {
            let entry = self.per_org_last_seq.entry(org).or_insert(0);
            if hwm > *entry {
                *entry = hwm;
            }
        }
    }

    pub(crate) fn load(&mut self, rec: AuditRecord) {
        if rec.seq > self.last_seq {
            self.last_seq = rec.seq;
        }
        let entry = self.per_org_last_seq.entry(rec.org).or_insert(0);
        if rec.org_seq > *entry {
            *entry = rec.org_seq;
        }
        self.records.insert(rec.seq, rec);
    }
}

impl LedgerTable for AuditLedger {
    const NAME: &'static str = "audit_ledger";
    const MAX_KEY_BYTES: usize = 8;
    const MAX_VALUE_BYTES: usize = 256;

    fn record_count(&self) -> usize {
        self.records.len()
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn touched_keys(&self) -> usize {
        self.touched_keys
    }

    fn table_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::NAME.as_bytes());
        h.update((self.records.len() as u64).to_le_bytes());
        for (seq, rec) in &self.records {
            let v = rec.encode().unwrap_or_default();
            h.update(seq.to_be_bytes());
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}
