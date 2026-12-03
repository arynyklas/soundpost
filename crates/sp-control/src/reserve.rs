//! Hard quota reservations, org/project/source quotas, canonical per-project series cardinality,
//! pre-proposal token validation, and fence-before-evidence cancellation (`plan2` Task 2.18).
//!
//! Enforces obligations `C03-8`, `C03-9`, `D6-11`, `P-ingest-8`, `C12-2`, `C12-3`, `C12-13`,
//! `C12-14`, `C12-15`, `C12-16`, `D7.3-4`, `D7.3-9`, `C05-21`, and `O85-1`.
//!
//! Pure sans-IO core scanned by `cargo xtask lint-seams`.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};
use sp_model::{Cause, Fault, Id, InvalidReason, NormalizedBatch, Signal, Stage, sha256};
use sp_storage::pressure::{AdmissionDecision, PressureClass, PressureRefusal, PressureTracker};
use sp_storage::reservation::{CancelEvidence, CancelEvidenceOutcome};

use crate::command::{CommandError, read_bool, read_id, read_u8, read_u16, read_u32, read_u64};
use crate::state::ControlState;
use crate::table::LedgerTable;

/// Maximum canonical series IDs carried in a single batch reservation (bounded by `MAX_RECORDS`).
pub const MAX_RESERVATION_SERIES_IDS: usize = 512;

/// Canonical 16-byte series identity digest (per-project, independent of producer, `C12-15`).
pub type CanonicalSeriesId = [u8; 16];

/// Computes the canonical per-project series ID from `(org, project, owner_key)` — explicitly
/// excluding `producer` and `source` so two producers emitting the same metric series in one
/// project share a single canonical series ID (`C12-15`).
pub fn canonical_series_id(org: Id, project: Id, owner_key: &[u8]) -> CanonicalSeriesId {
    let mut buf = Vec::with_capacity(40 + owner_key.len());
    buf.extend_from_slice(b"sp-series-v1");
    buf.extend_from_slice(org.as_bytes());
    buf.extend_from_slice(project.as_bytes());
    buf.extend_from_slice(&(owner_key.len() as u32).to_le_bytes());
    buf.extend_from_slice(owner_key);
    let digest = sha256(&buf);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Lifecycle state of a durable quota reservation (`TwoSlotControl.tla`, `C12-2`, `C12-13`, `C12-14`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ReservationState {
    Reserved = 1,
    Cancelling = 2,
    Consumed = 3,
    Released = 4,
}

impl ReservationState {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<ReservationState> {
        match code {
            1 => Some(ReservationState::Reserved),
            2 => Some(ReservationState::Cancelling),
            3 => Some(ReservationState::Consumed),
            4 => Some(ReservationState::Released),
            _ => None,
        }
    }
}

/// Reason a reservation transitioned to [`ReservationState::Released`].
/// By construction (Amendment `C12-13`/`C12-14`), ONLY `FenceEvidence` exists — TTL, timeout,
/// router death, and crash can never produce a release!
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ReleaseReason {
    None = 0,
    FenceEvidence = 1,
}

impl ReleaseReason {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<ReleaseReason> {
        match code {
            0 => Some(ReleaseReason::None),
            1 => Some(ReleaseReason::FenceEvidence),
            _ => None,
        }
    }
}

/// Scope target of a per-record quota entry (`P-ingest-8`: organization, project, and source).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuotaTarget {
    Org { org: Id },
    Project { org: Id, project: Id },
    Source { org: Id, project: Id, source: Id },
}

impl QuotaTarget {
    pub fn org(self) -> Id {
        match self {
            QuotaTarget::Org { org }
            | QuotaTarget::Project { org, .. }
            | QuotaTarget::Source { org, .. } => org,
        }
    }

    pub fn key_bytes(self) -> Vec<u8> {
        match self {
            QuotaTarget::Org { org } => {
                let mut k = Vec::with_capacity(17);
                k.push(1);
                k.extend_from_slice(org.as_bytes());
                k
            }
            QuotaTarget::Project { org, project } => {
                let mut k = Vec::with_capacity(33);
                k.push(2);
                k.extend_from_slice(org.as_bytes());
                k.extend_from_slice(project.as_bytes());
                k
            }
            QuotaTarget::Source {
                org,
                project,
                source,
            } => {
                let mut k = Vec::with_capacity(49);
                k.push(3);
                k.extend_from_slice(org.as_bytes());
                k.extend_from_slice(project.as_bytes());
                k.extend_from_slice(source.as_bytes());
                k
            }
        }
    }

    pub fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.key_bytes());
    }

    pub fn decode(src: &[u8], pos: &mut usize) -> Result<QuotaTarget, CommandError> {
        match read_u8(src, pos)? {
            1 => Ok(QuotaTarget::Org {
                org: read_id(src, pos)?,
            }),
            2 => Ok(QuotaTarget::Project {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
            }),
            3 => Ok(QuotaTarget::Source {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                source: read_id(src, pos)?,
            }),
            _ => Err(CommandError::InvalidField("quota_target_tag")),
        }
    }
}

/// Per-record quota state stored in [`QuotaLedger`] (`P-ingest-8`, `C12-3`, `C12-16`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaRecord {
    pub target: QuotaTarget,
    pub byte_cap: u64,
    pub bytes_used: u64,
    pub series_cap: u64,
    pub series_used: u64,
    pub field_cap: u64,
    pub fields_used: u64,
    pub explicit_configured: bool,
    pub source_tier: u8,
    pub version: u64,
}

impl QuotaRecord {
    pub fn default_unlimited(target: QuotaTarget) -> QuotaRecord {
        QuotaRecord {
            target,
            byte_cap: u64::MAX,
            bytes_used: 0,
            series_cap: u64::MAX,
            series_used: 0,
            field_cap: u64::MAX,
            fields_used: 0,
            explicit_configured: false,
            source_tier: 1,
            version: 0,
        }
    }

    /// Checks whether adding `(bytes, series, fields)` stays within every configured cap.
    pub fn can_charge(&self, bytes: u64, series: u64, fields: u64) -> bool {
        self.bytes_used.saturating_add(bytes) <= self.byte_cap
            && self.series_used.saturating_add(series) <= self.series_cap
            && self.fields_used.saturating_add(fields) <= self.field_cap
    }

    /// Derives shared Org/Project caps from the first admitted source policy or tightens them to
    /// the minimum; NEVER raises any cap from a policy increase alone (`C12-3`), and NEVER
    /// overwrites or tightens caps that were explicitly configured via `SetQuota` (`contracts.md`
    /// L218, `ingestion-v1.md` L62).
    pub fn apply_policy_caps(&mut self, byte_cap: u64, series_cap: u64, field_cap: u64, tier: u8) {
        self.source_tier = tier;
        if self.explicit_configured {
            return;
        }
        self.byte_cap = self.byte_cap.min(byte_cap);
        self.series_cap = self.series_cap.min(series_cap);
        self.field_cap = self.field_cap.min(field_cap);
    }

    /// Updates the source-tier quota object to follow its current fenced source policy, including
    /// authorized increases, while preserving all existing charges (`C12-16`, `contracts.md` L218,
    /// `ingestion-v1.md` L62).
    pub fn apply_source_policy(
        &mut self,
        byte_cap: u64,
        series_cap: u64,
        field_cap: u64,
        tier: u8,
    ) {
        self.source_tier = tier;
        self.byte_cap = byte_cap;
        self.series_cap = series_cap;
        self.field_cap = field_cap;
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(112);
        self.target.encode(&mut out);
        out.extend_from_slice(&self.byte_cap.to_le_bytes());
        out.extend_from_slice(&self.bytes_used.to_le_bytes());
        out.extend_from_slice(&self.series_cap.to_le_bytes());
        out.extend_from_slice(&self.series_used.to_le_bytes());
        out.extend_from_slice(&self.field_cap.to_le_bytes());
        out.extend_from_slice(&self.fields_used.to_le_bytes());
        out.push(u8::from(self.explicit_configured));
        out.push(self.source_tier);
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<QuotaRecord, CommandError> {
        let mut pos = 0usize;
        let rec = QuotaRecord {
            target: QuotaTarget::decode(src, &mut pos)?,
            byte_cap: read_u64(src, &mut pos)?,
            bytes_used: read_u64(src, &mut pos)?,
            series_cap: read_u64(src, &mut pos)?,
            series_used: read_u64(src, &mut pos)?,
            field_cap: read_u64(src, &mut pos)?,
            fields_used: read_u64(src, &mut pos)?,
            explicit_configured: read_bool(src, &mut pos)?,
            source_tier: read_u8(src, &mut pos)?,
            version: read_u64(src, &mut pos)?,
        };
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(rec)
    }
}

/// Per-record quota table behind [`LedgerTable`] (`P-ingest-8`, `O85-1`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuotaLedger {
    records: BTreeMap<QuotaTarget, QuotaRecord>,
    bytes_written: u64,
    touched_keys: usize,
}

impl QuotaLedger {
    pub(crate) fn scrub_scopes(
        &mut self,
        erased_orgs: &std::collections::BTreeSet<Id>,
        erased_projects: &std::collections::BTreeSet<(Id, Id)>,
    ) -> usize {
        let before = self.records.len();
        self.records.retain(|target, _| match *target {
            QuotaTarget::Org { org } => !erased_orgs.contains(&org),
            QuotaTarget::Project { org, project } | QuotaTarget::Source { org, project, .. } => {
                !erased_orgs.contains(&org) && !erased_projects.contains(&(org, project))
            }
        });
        before - self.records.len()
    }

    pub fn get(&self, target: QuotaTarget) -> Option<&QuotaRecord> {
        self.records.get(&target)
    }

    pub fn version(&self, target: QuotaTarget) -> u64 {
        self.records.get(&target).map_or(0, |r| r.version)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&QuotaTarget, &QuotaRecord)> {
        self.records.iter()
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn put(&mut self, rec: QuotaRecord) -> (Vec<u8>, Vec<u8>) {
        let k = rec.target.key_bytes();
        let v = rec.encode();
        self.records.insert(rec.target, rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn load(&mut self, rec: QuotaRecord) {
        self.records.insert(rec.target, rec);
    }
}

impl LedgerTable for QuotaLedger {
    const NAME: &'static str = "quota_ledger";
    const MAX_KEY_BYTES: usize = 49;
    const MAX_VALUE_BYTES: usize = 128;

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
        for (target, rec) in &self.records {
            let k = target.key_bytes();
            let v = rec.encode();
            h.update((k.len() as u16).to_le_bytes());
            h.update(&k);
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}

/// Durable control reservation bound to `(batch_hash, slot, policy_epoch, admitted_bytes,
/// new_canonical_series_ids)` (`C03-8`, `C12-2`, `C12-13`, `C12-14`, `C12-15`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservationRecord {
    pub reservation_id: Id,
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub batch_id: Id,
    pub batch_hash: [u8; 32],
    pub slot: u16,
    pub policy_epoch: u64,
    pub admitted_bytes: u64,
    /// Exact canonical per-project series IDs newly charged by this reservation (`C12-15`).
    pub new_canonical_series_ids: Vec<CanonicalSeriesId>,
    /// Number of newly charged canonical series (equals `new_canonical_series_ids.len()`).
    pub charged_series: u64,
    pub charged_fields: u64,
    pub state: ReservationState,
    pub release_reason: ReleaseReason,
    pub commit_index: u64,
    pub finalized_group: Option<Id>,
    pub finalized_index: u64,
    pub finalize_count: u32,
    pub cancel_fence_index: u64,
    pub cancel_read_index: u64,
    pub version: u64,
}

impl ReservationRecord {
    pub fn key_bytes(reservation_id: Id) -> Vec<u8> {
        reservation_id.as_bytes().to_vec()
    }

    pub fn encode(&self) -> Result<Vec<u8>, CommandError> {
        if self.new_canonical_series_ids.len() > MAX_RESERVATION_SERIES_IDS {
            return Err(CommandError::Oversized {
                kind: "reservation_series_ids",
                len: self.new_canonical_series_ids.len(),
                limit: MAX_RESERVATION_SERIES_IDS,
            });
        }
        let mut out = Vec::with_capacity(200 + self.new_canonical_series_ids.len() * 16);
        out.extend_from_slice(self.reservation_id.as_bytes());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.source.as_bytes());
        out.extend_from_slice(self.batch_id.as_bytes());
        out.extend_from_slice(&self.batch_hash);
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.extend_from_slice(&self.policy_epoch.to_le_bytes());
        out.extend_from_slice(&self.admitted_bytes.to_le_bytes());
        out.extend_from_slice(&(self.new_canonical_series_ids.len() as u16).to_le_bytes());
        for sid in &self.new_canonical_series_ids {
            out.extend_from_slice(sid);
        }
        out.extend_from_slice(&self.charged_series.to_le_bytes());
        out.extend_from_slice(&self.charged_fields.to_le_bytes());
        out.push(self.state.code());
        out.push(self.release_reason.code());
        out.extend_from_slice(&self.commit_index.to_le_bytes());
        match self.finalized_group {
            Some(g) => {
                out.push(1);
                out.extend_from_slice(g.as_bytes());
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.finalized_index.to_le_bytes());
        out.extend_from_slice(&self.finalize_count.to_le_bytes());
        out.extend_from_slice(&self.cancel_fence_index.to_le_bytes());
        out.extend_from_slice(&self.cancel_read_index.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<ReservationRecord, CommandError> {
        let mut pos = 0usize;
        let reservation_id = read_id(src, &mut pos)?;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let source = read_id(src, &mut pos)?;
        let batch_id = read_id(src, &mut pos)?;
        if pos + 32 > src.len() {
            return Err(CommandError::Truncated);
        }
        let mut batch_hash = [0u8; 32];
        batch_hash.copy_from_slice(&src[pos..pos + 32]);
        pos += 32;
        let slot = read_u16(src, &mut pos)?;
        let policy_epoch = read_u64(src, &mut pos)?;
        let admitted_bytes = read_u64(src, &mut pos)?;
        let n_series = read_u16(src, &mut pos)? as usize;
        if n_series > MAX_RESERVATION_SERIES_IDS {
            return Err(CommandError::Oversized {
                kind: "reservation_series_ids",
                len: n_series,
                limit: MAX_RESERVATION_SERIES_IDS,
            });
        }
        if pos + n_series * 16 > src.len() {
            return Err(CommandError::Truncated);
        }
        let mut new_canonical_series_ids = Vec::with_capacity(n_series);
        for _ in 0..n_series {
            let mut sid = [0u8; 16];
            sid.copy_from_slice(&src[pos..pos + 16]);
            pos += 16;
            new_canonical_series_ids.push(sid);
        }
        let charged_series = read_u64(src, &mut pos)?;
        let charged_fields = read_u64(src, &mut pos)?;
        let state = ReservationState::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("reservation_state"))?;
        let release_reason = ReleaseReason::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("release_reason"))?;
        let commit_index = read_u64(src, &mut pos)?;
        let finalized_group = if read_bool(src, &mut pos)? {
            Some(read_id(src, &mut pos)?)
        } else {
            None
        };
        let finalized_index = read_u64(src, &mut pos)?;
        let finalize_count = read_u32(src, &mut pos)?;
        let cancel_fence_index = read_u64(src, &mut pos)?;
        let cancel_read_index = read_u64(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(ReservationRecord {
            reservation_id,
            org,
            project,
            source,
            batch_id,
            batch_hash,
            slot,
            policy_epoch,
            admitted_bytes,
            new_canonical_series_ids,
            charged_series,
            charged_fields,
            state,
            release_reason,
            commit_index,
            finalized_group,
            finalized_index,
            finalize_count,
            cancel_fence_index,
            cancel_read_index,
            version,
        })
    }
}

/// Per-record reservation ledger behind [`LedgerTable`] (`O85-1`, `I-ctl-3`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReservationLedger {
    records: BTreeMap<Id, ReservationRecord>,
    bytes_written: u64,
    touched_keys: usize,
}

impl ReservationLedger {
    pub(crate) fn scrub_scopes(
        &mut self,
        erased_orgs: &std::collections::BTreeSet<Id>,
        erased_projects: &std::collections::BTreeSet<(Id, Id)>,
    ) -> usize {
        let before = self.records.len();
        self.records.retain(|_, rec| {
            !erased_orgs.contains(&rec.org) && !erased_projects.contains(&(rec.org, rec.project))
        });
        before - self.records.len()
    }

    pub fn get(&self, reservation_id: Id) -> Option<&ReservationRecord> {
        self.records.get(&reservation_id)
    }

    pub fn version(&self, reservation_id: Id) -> u64 {
        self.records.get(&reservation_id).map_or(0, |r| r.version)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Id, &ReservationRecord)> {
        self.records.iter()
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn put(
        &mut self,
        rec: ReservationRecord,
    ) -> Result<(Vec<u8>, Vec<u8>), CommandError> {
        let k = ReservationRecord::key_bytes(rec.reservation_id);
        let v = rec.encode()?;
        self.records.insert(rec.reservation_id, rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        Ok((k, v))
    }

    pub(crate) fn load(&mut self, rec: ReservationRecord) {
        self.records.insert(rec.reservation_id, rec);
    }
}

impl LedgerTable for ReservationLedger {
    const NAME: &'static str = "reservation_ledger";
    const MAX_KEY_BYTES: usize = 16;
    const MAX_VALUE_BYTES: usize = 8 * 1024 + 256;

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
        for (id, rec) in &self.records {
            let v = rec.encode().unwrap_or_default();
            h.update(id.as_bytes());
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}

/// Canonical per-project metric series presence ledger (`C12-15`, `O85-1`).
/// Keyed by `(org, project, CanonicalSeriesId)` — explicitly independent of producer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProjectSeriesRecord {
    pub org: Id,
    pub project: Id,
    pub series_id: CanonicalSeriesId,
    /// Reservation that first reserved/admitted this series.
    pub owner_reservation: Id,
    pub finalized: bool,
    /// Number of active/overlapping reservations that depended on this unfinalized series
    /// (`>= 1`; prevents cancelling `owner_reservation` from erasing a series still referenced
    /// by another active or finalized batch).
    pub ref_count: u32,
}

impl ProjectSeriesRecord {
    pub fn key_bytes(org: Id, project: Id, series_id: CanonicalSeriesId) -> Vec<u8> {
        let mut k = Vec::with_capacity(48);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(&series_id);
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(69);
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(&self.series_id);
        out.extend_from_slice(self.owner_reservation.as_bytes());
        out.push(u8::from(self.finalized));
        out.extend_from_slice(&self.ref_count.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<ProjectSeriesRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        if pos + 16 > src.len() {
            return Err(CommandError::Truncated);
        }
        let mut series_id = [0u8; 16];
        series_id.copy_from_slice(&src[pos..pos + 16]);
        pos += 16;
        let owner_reservation = read_id(src, &mut pos)?;
        let finalized = read_bool(src, &mut pos)?;
        let ref_count = read_u32(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(ProjectSeriesRecord {
            org,
            project,
            series_id,
            owner_reservation,
            finalized,
            ref_count,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProjectSeriesLedger {
    records: BTreeMap<(Id, Id, CanonicalSeriesId), ProjectSeriesRecord>,
    bytes_written: u64,
    touched_keys: usize,
}

impl ProjectSeriesLedger {
    pub(crate) fn scrub_scopes(
        &mut self,
        erased_orgs: &std::collections::BTreeSet<Id>,
        erased_projects: &std::collections::BTreeSet<(Id, Id)>,
    ) -> usize {
        let before = self.records.len();
        self.records.retain(|&(org, project, _), _| {
            !erased_orgs.contains(&org) && !erased_projects.contains(&(org, project))
        });
        before - self.records.len()
    }

    pub fn contains(&self, org: Id, project: Id, series_id: CanonicalSeriesId) -> bool {
        self.records.contains_key(&(org, project, series_id))
    }

    pub fn get(
        &self,
        org: Id,
        project: Id,
        series_id: CanonicalSeriesId,
    ) -> Option<&ProjectSeriesRecord> {
        self.records.get(&(org, project, series_id))
    }

    pub fn project_cardinality(&self, org: Id, project: Id) -> usize {
        self.records
            .keys()
            .filter(|(o, p, _)| *o == org && *p == project)
            .count()
    }

    pub fn iter(
        &self,
    ) -> impl Iterator<Item = (&(Id, Id, CanonicalSeriesId), &ProjectSeriesRecord)> {
        self.records.iter()
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn put(&mut self, rec: ProjectSeriesRecord) -> (Vec<u8>, Vec<u8>) {
        let k = ProjectSeriesRecord::key_bytes(rec.org, rec.project, rec.series_id);
        let v = rec.encode();
        self.records
            .insert((rec.org, rec.project, rec.series_id), rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn remove(
        &mut self,
        org: Id,
        project: Id,
        series_id: CanonicalSeriesId,
    ) -> Option<Vec<u8>> {
        self.records.remove(&(org, project, series_id))?;
        let k = ProjectSeriesRecord::key_bytes(org, project, series_id);
        self.bytes_written = self.bytes_written.saturating_add(k.len() as u64);
        self.touched_keys += 1;
        Some(k)
    }

    pub(crate) fn load(&mut self, rec: ProjectSeriesRecord) {
        self.records
            .insert((rec.org, rec.project, rec.series_id), rec);
    }
}

impl LedgerTable for ProjectSeriesLedger {
    const NAME: &'static str = "series_ledger";
    const MAX_KEY_BYTES: usize = 48;
    const MAX_VALUE_BYTES: usize = 80;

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
        for ((o, p, s), rec) in &self.records {
            let v = rec.encode();
            h.update(o.as_bytes());
            h.update(p.as_bytes());
            h.update(s);
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}

/// Phase of a PR-9 `CancelReservation` command (`C05-21`, `C12-14`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelPhase {
    /// Phase 1: mark reservation `Cancelling` (keeping full quota charge held) and emit
    /// `ControlEffect::CancelFenceRequested` so the owner slot commits `CancelFence` first.
    Begin,
    /// Phase 2: complete cancellation ONLY with owner-group linearizable ReadIndex evidence at
    /// or after the committed cancellation fence (`C12-14`, `TwoSlotControl.tla`).
    Complete { evidence: CancelEvidence },
}

/// Pre-proposal reservation token validation under a fresh control ReadIndex round (`C03-8`,
/// `C03-9`, `D6-11`).
///
/// Refuses admission BEFORE any data-slot proposal if:
/// - `control_read_index` is missing (`0`) or behind the reservation's `commit_index` (no linearizable
///   control ReadIndex proof);
/// - the token is unknown (`Cause::NotFound`);
/// - the reservation is already `Consumed`, `Cancelling`, or `Released` (`Cause::Forbidden`);
/// - the org or project is closing/retired in control authority (`Cause::Forbidden`);
/// - the reservation's `policy_epoch` is stale below the org's current policy epoch (`Cause::Forbidden`);
/// - ANY bound field (`org`, `project`, `source`, `batch_id`, `batch_hash`, `slot`, `policy_epoch`,
///   `admitted_bytes`, or `new_canonical_series_ids`) mismatches the batch (`Cause::Conflict`).
pub fn validate_reservation_for_proposal<'a>(
    state: &'a ControlState,
    control_read_index: u64,
    batch: &NormalizedBatch,
    batch_new_canonical_series_ids: &[CanonicalSeriesId],
) -> Result<&'a ReservationRecord, Fault> {
    if control_read_index == 0 || control_read_index < state.applied_index() {
        return Err(Fault::at(Stage::NotCommitted, Cause::ReadBehind));
    }
    let Some(res) = state.reservations().get(batch.consumption.reservation_id) else {
        return Err(Fault::at(Stage::NotCommitted, Cause::NotFound));
    };
    if control_read_index < res.commit_index {
        return Err(Fault::at(Stage::NotCommitted, Cause::ReadBehind));
    }
    if res.state != ReservationState::Reserved {
        return Err(Fault::at(Stage::NotCommitted, Cause::Forbidden));
    }
    if let Some(org_auth) = state.authority().org(batch.org) {
        if org_auth.closing {
            return Err(Fault::at(Stage::NotCommitted, Cause::Forbidden));
        }
        if batch.policy_epoch < org_auth.policy_epoch || res.policy_epoch < org_auth.policy_epoch {
            return Err(Fault::at(Stage::NotCommitted, Cause::Forbidden));
        }
    }
    if state
        .authority()
        .projects()
        .get(&(batch.org, batch.project))
        .is_some_and(|p| p.closing)
    {
        return Err(Fault::at(Stage::NotCommitted, Cause::Forbidden));
    }
    if state.sagas().iter().any(|(_, s)| {
        s.org == batch.org
            && (s.project.is_none() || s.project == Some(batch.project))
            && (s.source.is_none() || s.source == Some(batch.source))
            && (s.kind == crate::fence::SagaKind::Deletion
                || batch.policy_epoch <= s.closing_epoch
                || res.policy_epoch <= s.closing_epoch)
    }) {
        return Err(Fault::at(Stage::NotCommitted, Cause::Forbidden));
    }
    // Check exact binding of all reservation fields (`C03-8`, `C03-9`).
    // A canonical series already present in the project's canonical series ledger (`C12-15`)
    // was deduplicated at reservation time and is valid alongside `res.new_canonical_series_ids`.
    let batch_series_set: BTreeSet<CanonicalSeriesId> =
        batch_new_canonical_series_ids.iter().copied().collect();
    let res_series_set: BTreeSet<CanonicalSeriesId> =
        res.new_canonical_series_ids.iter().copied().collect();
    let all_series_covered = batch_series_set.iter().all(|sid| {
        res_series_set.contains(sid) || state.series().contains(batch.org, batch.project, *sid)
    });
    if res.org != batch.org
        || res.project != batch.project
        || res.source != batch.source
        || res.batch_id != batch.batch
        || res.batch_hash != *batch.hash.as_bytes()
        || res.slot != batch.slot.get()
        || res.policy_epoch != batch.policy_epoch
        || res.admitted_bytes != batch.consumption.admitted_bytes
        || !all_series_covered
        || (batch_series_set.len() as u64) > batch.consumption.new_series_count
    {
        return Err(Fault::at(Stage::NotCommitted, Cause::Conflict));
    }
    Ok(res)
}

/// Typed refusal returned by pressure-aware reservation admission validation (`D12-2`, `D12-16`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservationPressureError {
    /// Denied before proposal due to PR-11 disk pressure (`DenyLow` or `DenyAll`).
    Pressure(PressureRefusal),
    /// Denied by reservation / authority / binding validation.
    Fault(Fault),
}

impl ReservationPressureError {
    /// Converts this refusal to a public domain [`Fault`].
    pub fn to_fault(self) -> Fault {
        match self {
            ReservationPressureError::Pressure(r) => r.to_fault(),
            ReservationPressureError::Fault(f) => f,
        }
    }
}

impl fmt::Display for ReservationPressureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReservationPressureError::Pressure(r) => write!(f, "{r}"),
            ReservationPressureError::Fault(fault) => write!(f, "{fault}"),
        }
    }
}

impl std::error::Error for ReservationPressureError {}

/// Checks whether a telemetry reservation covering `signals` is permitted under PR-11 disk
/// pressure (`D12-2`, `D12-15`, `D12-16`).
///
/// * At `Normal` and `Warn` (80%): allowed (capacity warning visible in [`PressureTracker::status`]).
/// * At `DenyLow` (90% or meter failure): denies any batch containing `replay_chunk`,
///   `profile_chunk`, or `span` with [`PressureRefusal::LowPriorityDenied`]; allows standard
///   telemetry (`metric`, `log`, `error`, `job_attempt`, `capability`, `loss`, `condition`).
/// * At `DenyAll` (95%): hard-denies all telemetry reservations with
///   [`PressureRefusal::AllTelemetryDenied`] to protect the consensus and audit reserve.
pub fn check_reservation_pressure(
    tracker: &mut PressureTracker,
    signals: &[Signal],
) -> Result<PressureClass, PressureRefusal> {
    match tracker.evaluate_signals(signals) {
        AdmissionDecision::Allow { class, .. } => Ok(class),
        AdmissionDecision::Deny(refusal) => Err(refusal),
    }
}

/// Pressure-aware pre-proposal reservation validation (`D12-2`, `C03-8`, `C03-9`).
///
/// Evaluates PR-11 disk pressure against `batch`'s record signals BEFORE checking or proposing
/// against the data slot, then runs [`validate_reservation_for_proposal`].
pub fn validate_reservation_for_proposal_with_pressure<'a>(
    state: &'a ControlState,
    control_read_index: u64,
    batch: &NormalizedBatch,
    batch_new_canonical_series_ids: &[CanonicalSeriesId],
    pressure: &mut PressureTracker,
) -> Result<&'a ReservationRecord, ReservationPressureError> {
    if let AdmissionDecision::Deny(refusal) = pressure.evaluate_batch(batch) {
        return Err(ReservationPressureError::Pressure(refusal));
    }
    validate_reservation_for_proposal(
        state,
        control_read_index,
        batch,
        batch_new_canonical_series_ids,
    )
    .map_err(ReservationPressureError::Fault)
}

/// Validates owner-group cancellation evidence inside deterministic control apply (`C12-14`).
pub fn validate_cancel_evidence(
    res: &ReservationRecord,
    ev: &CancelEvidence,
) -> Result<CancelEvidenceOutcome, Cause> {
    if res.state != ReservationState::Cancelling {
        return Err(Cause::Conflict);
    }
    if ev.reservation_id != res.reservation_id
        || ev.slot != res.slot
        || !ev.linearizable
        || ev.fence_index == 0
        || ev.read_index < ev.fence_index
    {
        return Err(Cause::Invalid(InvalidReason::Batch));
    }
    Ok(ev.outcome)
}
