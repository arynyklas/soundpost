//! Control-plane coordinated erasure operations, voter acknowledgements, fail-closed legal-hold
//! gate, control-domain filtered generation scrub, and erasure receipt issuance (Task 2.21;
//! design §12, D35, D41, D43, D44, D74, D110, D112 PR-12, R-42; obligations `O110-22`, `O44-1`,
//! `O43-1`, `O43-2`, `O41-1`, `O74-1`, `O74-2`).
//!
//! This module is pure sans-IO (`cargo xtask lint-seams`).

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};
use sp_model::{Cause, Id, Signal};
use sp_storage::entry::{EntityKind, ErasureModePredicate};
use sp_storage::erase::NOT_GUARANTEED;
use sp_storage::erase_voter::{LegalHoldCheck, LegalHoldGate, VoterErasureAck};

use crate::command::{
    CommandError, push_str, read_bool, read_i64, read_id, read_str, read_u8, read_u16, read_u32,
    read_u64,
};
use crate::state::ControlState;
use crate::table::LedgerTable;

const KEY_PREFIX_OP: u8 = b'O';
const KEY_PREFIX_HOLD: u8 = b'H';
const KEY_PREFIX_SCRUB: u8 = b'S';

/// Maximum reason text length for a legal hold record.
pub const MAX_HOLD_REASON_BYTES: usize = 128;

/// Maximum voters tracked in one erasure operation coverage set.
pub const MAX_COVERAGE_DISKS: usize = 64;

/// Identifies one physical voter disk incarnation `(voter, incarnation)` in an erasure coverage
/// set (`O43-1`, `O74-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VoterDiskId {
    pub voter: u64,
    pub incarnation: u64,
}

impl VoterDiskId {
    pub fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.voter.to_le_bytes());
        out.extend_from_slice(&self.incarnation.to_le_bytes());
    }

    pub fn decode(src: &[u8], pos: &mut usize) -> Result<VoterDiskId, CommandError> {
        let voter = read_u64(src, pos)?;
        let incarnation = read_u64(src, pos)?;
        if voter == 0 || incarnation == 0 {
            return Err(CommandError::InvalidField("zero voter or incarnation"));
        }
        Ok(VoterDiskId { voter, incarnation })
    }
}

/// Phase 2 control-plane erasure mode (`D112` PR-12: `retire_org`, `retire_project`,
/// `historical_range`; `Entity` is refused with `Cause::Unsupported` in Phase 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ControlErasureMode {
    RetireOrg {
        org: Id,
    },
    RetireProject {
        org: Id,
        project: Id,
    },
    HistoricalRange {
        org: Id,
        project: Id,
        signal: Signal,
        start_ns: i64,
        end_ns: i64,
    },
    Entity {
        org: Id,
        project: Id,
        kind: EntityKind,
        entity_id: Id,
    },
}

impl ControlErasureMode {
    pub const fn org(self) -> Id {
        match self {
            ControlErasureMode::RetireOrg { org }
            | ControlErasureMode::RetireProject { org, .. }
            | ControlErasureMode::HistoricalRange { org, .. }
            | ControlErasureMode::Entity { org, .. } => org,
        }
    }

    pub fn to_storage_predicate(self) -> ErasureModePredicate {
        match self {
            ControlErasureMode::RetireOrg { org } => ErasureModePredicate::RetireOrg { org },
            ControlErasureMode::RetireProject { org, project } => {
                ErasureModePredicate::RetireProject { org, project }
            }
            ControlErasureMode::HistoricalRange {
                org,
                project,
                signal,
                start_ns,
                end_ns,
            } => ErasureModePredicate::HistoricalRange {
                org,
                project,
                signal,
                start_ns,
                end_ns,
            },
            ControlErasureMode::Entity {
                org,
                project,
                kind,
                entity_id,
            } => ErasureModePredicate::Entity {
                org,
                project,
                kind,
                entity_id,
            },
        }
    }

    /// Validates Phase 2 mode rules; refuses `Entity` mode with [`Cause::Unsupported`].
    pub fn validate_phase2(self) -> Result<(), Cause> {
        match self {
            ControlErasureMode::RetireOrg { .. } | ControlErasureMode::RetireProject { .. } => {
                Ok(())
            }
            ControlErasureMode::HistoricalRange {
                start_ns, end_ns, ..
            } => {
                if start_ns < end_ns {
                    Ok(())
                } else {
                    Err(Cause::Invalid(sp_model::InvalidReason::Batch))
                }
            }
            ControlErasureMode::Entity { .. } => Err(Cause::Unsupported),
        }
    }

    pub fn encode(self, out: &mut Vec<u8>) {
        match self {
            ControlErasureMode::RetireOrg { org } => {
                out.push(1);
                out.extend_from_slice(org.as_bytes());
            }
            ControlErasureMode::RetireProject { org, project } => {
                out.push(2);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
            }
            ControlErasureMode::HistoricalRange {
                org,
                project,
                signal,
                start_ns,
                end_ns,
            } => {
                out.push(3);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.push(signal.code());
                out.extend_from_slice(&start_ns.to_le_bytes());
                out.extend_from_slice(&end_ns.to_le_bytes());
            }
            ControlErasureMode::Entity {
                org,
                project,
                kind,
                entity_id,
            } => {
                out.push(4);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.push(match kind {
                    EntityKind::Replay => 1,
                    EntityKind::Profile => 2,
                    EntityKind::Artifact => 3,
                });
                out.extend_from_slice(entity_id.as_bytes());
            }
        }
    }

    pub fn decode(src: &[u8], pos: &mut usize) -> Result<ControlErasureMode, CommandError> {
        match read_u8(src, pos)? {
            1 => Ok(ControlErasureMode::RetireOrg {
                org: read_id(src, pos)?,
            }),
            2 => Ok(ControlErasureMode::RetireProject {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
            }),
            3 => {
                let org = read_id(src, pos)?;
                let project = read_id(src, pos)?;
                let signal = Signal::from_code(read_u8(src, pos)?)
                    .ok_or(CommandError::InvalidField("erasure signal"))?;
                let start_ns = read_i64(src, pos)?;
                let end_ns = read_i64(src, pos)?;
                Ok(ControlErasureMode::HistoricalRange {
                    org,
                    project,
                    signal,
                    start_ns,
                    end_ns,
                })
            }
            4 => {
                let org = read_id(src, pos)?;
                let project = read_id(src, pos)?;
                let kind = match read_u8(src, pos)? {
                    1 => EntityKind::Replay,
                    2 => EntityKind::Profile,
                    3 => EntityKind::Artifact,
                    _ => return Err(CommandError::InvalidField("entity kind")),
                };
                let entity_id = read_id(src, pos)?;
                Ok(ControlErasureMode::Entity {
                    org,
                    project,
                    kind,
                    entity_id,
                })
            }
            _ => Err(CommandError::InvalidField("erasure mode tag")),
        }
    }
}

/// A committed legal-hold admission-gate record stored in control (`O110-22`, R-42).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegalHoldRecord {
    pub hold_id: Id,
    pub org: Id,
    pub project: Option<Id>,
    pub signal: Option<Signal>,
    pub time_range: Option<(i64, i64)>,
    pub active: bool,
    pub reason: String,
    pub version: u64,
}

impl LegalHoldRecord {
    pub fn validate(&self) -> Result<(), CommandError> {
        if self.reason.len() > MAX_HOLD_REASON_BYTES {
            return Err(CommandError::Oversized {
                kind: "legal_hold_reason",
                len: self.reason.len(),
                limit: MAX_HOLD_REASON_BYTES,
            });
        }
        if let Some((start, end)) = self.time_range
            && start >= end
        {
            return Err(CommandError::InvalidField("legal_hold time_range"));
        }
        Ok(())
    }

    /// Whether this active legal hold overlaps `predicate` (`O110-22`).
    pub fn overlaps(&self, predicate: &ErasureModePredicate) -> bool {
        if !self.active || self.org != predicate.org() {
            return false;
        }
        match *predicate {
            ErasureModePredicate::RetireOrg { .. } => true,
            ErasureModePredicate::RetireProject { project, .. } => {
                self.project.is_none_or(|p| p == project)
            }
            ErasureModePredicate::HistoricalRange {
                project,
                signal,
                start_ns,
                end_ns,
                ..
            } => {
                self.project.is_none_or(|p| p == project)
                    && self.signal.is_none_or(|s| s == signal)
                    && self
                        .time_range
                        .is_none_or(|(hs, he)| hs < end_ns && start_ns < he)
            }
            ErasureModePredicate::Entity { .. } => true,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.reason.len());
        out.extend_from_slice(self.hold_id.as_bytes());
        out.extend_from_slice(self.org.as_bytes());
        match self.project {
            None => out.push(0),
            Some(p) => {
                out.push(1);
                out.extend_from_slice(p.as_bytes());
            }
        }
        match self.signal {
            None => out.push(0),
            Some(s) => {
                out.push(1);
                out.push(s.code());
            }
        }
        match self.time_range {
            None => out.push(0),
            Some((s, e)) => {
                out.push(1);
                out.extend_from_slice(&s.to_le_bytes());
                out.extend_from_slice(&e.to_le_bytes());
            }
        }
        out.push(u8::from(self.active));
        push_str(&mut out, &self.reason);
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<LegalHoldRecord, CommandError> {
        let mut pos = 0usize;
        let hold_id = read_id(src, &mut pos)?;
        let org = read_id(src, &mut pos)?;
        let project = match read_u8(src, &mut pos)? {
            0 => None,
            1 => Some(read_id(src, &mut pos)?),
            _ => return Err(CommandError::InvalidField("legal_hold project flag")),
        };
        let signal = match read_u8(src, &mut pos)? {
            0 => None,
            1 => Some(
                Signal::from_code(read_u8(src, &mut pos)?)
                    .ok_or(CommandError::InvalidField("legal_hold signal"))?,
            ),
            _ => return Err(CommandError::InvalidField("legal_hold signal flag")),
        };
        let time_range = match read_u8(src, &mut pos)? {
            0 => None,
            1 => {
                let s = read_i64(src, &mut pos)?;
                let e = read_i64(src, &mut pos)?;
                if s >= e {
                    return Err(CommandError::InvalidField("legal_hold range"));
                }
                Some((s, e))
            }
            _ => return Err(CommandError::InvalidField("legal_hold range flag")),
        };
        let active = read_bool(src, &mut pos)?;
        let reason = read_str(src, &mut pos, MAX_HOLD_REASON_BYTES, "legal_hold_reason")?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(LegalHoldRecord {
            hold_id,
            org,
            project,
            signal,
            time_range,
            active,
            reason,
            version,
        })
    }
}

/// Fail-closed control-authority legal-hold gate implementing [`LegalHoldGate`] (`O110-22`).
///
/// Queries a quorum-confirmed read closure `F: Fn() -> Option<(u64, u64, Vec<LegalHoldRecord>)>`.
/// If `F` returns `None` (control quorum cannot be confirmed), returns
/// [`LegalHoldCheck::AuthorityUnconfirmed`] so the voter fails closed and erases nothing.
pub struct QuorumLegalHoldGate<F>
where
    F: Fn() -> Option<(u64, u64, Vec<LegalHoldRecord>)>,
{
    quorum_read: F,
}

impl<F> QuorumLegalHoldGate<F>
where
    F: Fn() -> Option<(u64, u64, Vec<LegalHoldRecord>)>,
{
    pub fn new(quorum_read: F) -> QuorumLegalHoldGate<F> {
        QuorumLegalHoldGate { quorum_read }
    }
}

impl<F> LegalHoldGate for QuorumLegalHoldGate<F>
where
    F: Fn() -> Option<(u64, u64, Vec<LegalHoldRecord>)>,
{
    fn check_legal_hold(&self, predicate: &ErasureModePredicate) -> LegalHoldCheck {
        let Some((control_term, control_read_index, holds)) = (self.quorum_read)() else {
            return LegalHoldCheck::AuthorityUnconfirmed {
                reason: "control authority quorum read could not be confirmed".to_owned(),
            };
        };
        for hold in holds {
            if hold.overlaps(predicate) {
                return LegalHoldCheck::Held {
                    hold_id: hold.hold_id,
                    reason: hold.reason,
                    control_term,
                    control_read_index,
                };
            }
        }
        LegalHoldCheck::Clear {
            control_term,
            control_read_index,
        }
    }
}

/// Control-domain erasure scrub state (`O41-1`, `ControlScrubAfterInstall`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ControlScrubState {
    pub erasure_era: u64,
    pub erased_orgs: BTreeSet<Id>,
    pub erased_projects: BTreeSet<(Id, Id)>,
    pub install_pending_scrub: bool,
    pub has_erased_scope: bool,
    pub scrubbed_generation: u64,
    pub scrub_acked: bool,
}

impl ControlScrubState {
    /// Whether the control domain is clean and scrubbed in the current erasure era (`O41-1`).
    pub fn is_clean_for_receipt(&self) -> bool {
        if self.erasure_era == 0 {
            return true;
        }
        self.scrub_acked
            && !self.install_pending_scrub
            && !self.has_erased_scope
            && self.scrubbed_generation >= 1
    }

    /// Marks that an erasure operation entered the control domain.
    pub fn note_erasure_mode(&mut self, mode: ControlErasureMode) {
        self.erasure_era = self.erasure_era.saturating_add(1);
        match mode {
            ControlErasureMode::RetireOrg { org } => {
                self.erased_orgs.insert(org);
            }
            ControlErasureMode::RetireProject { org, project } => {
                self.erased_projects.insert((org, project));
            }
            ControlErasureMode::HistoricalRange { .. } | ControlErasureMode::Entity { .. } => {}
        }
        self.has_erased_scope = true;
        self.scrub_acked = false;
    }

    /// Marks that a control snapshot was installed during an erasure era (`O41-1`).
    pub fn on_control_snapshot_installed(&mut self) {
        if self.erasure_era > 0 || !self.erased_orgs.is_empty() || !self.erased_projects.is_empty()
        {
            self.erasure_era = self.erasure_era.max(1);
            self.install_pending_scrub = true;
            self.has_erased_scope = true;
            self.scrub_acked = false;
        }
    }

    /// Marks that the control domain rebuilt a filtered generation scrubbed of erased scopes.
    pub fn on_scrubbed(&mut self, generation: u64) {
        self.scrubbed_generation = generation;
        self.install_pending_scrub = false;
        self.has_erased_scope = false;
        self.scrub_acked = true;
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&self.erasure_era.to_le_bytes());
        out.push(u8::from(self.install_pending_scrub));
        out.push(u8::from(self.has_erased_scope));
        out.push(u8::from(self.scrub_acked));
        out.extend_from_slice(&self.scrubbed_generation.to_le_bytes());
        out.extend_from_slice(&(self.erased_orgs.len() as u32).to_le_bytes());
        for org in &self.erased_orgs {
            out.extend_from_slice(org.as_bytes());
        }
        out.extend_from_slice(&(self.erased_projects.len() as u32).to_le_bytes());
        for (org, proj) in &self.erased_projects {
            out.extend_from_slice(org.as_bytes());
            out.extend_from_slice(proj.as_bytes());
        }
        out
    }

    pub fn decode(src: &[u8]) -> Result<ControlScrubState, CommandError> {
        let mut pos = 0usize;
        let erasure_era = read_u64(src, &mut pos)?;
        let install_pending_scrub = read_bool(src, &mut pos)?;
        let has_erased_scope = read_bool(src, &mut pos)?;
        let scrub_acked = read_bool(src, &mut pos)?;
        let scrubbed_generation = read_u64(src, &mut pos)?;
        let org_n = read_u32(src, &mut pos)? as usize;
        if org_n > 1024 {
            return Err(CommandError::Oversized {
                kind: "erased_orgs",
                len: org_n,
                limit: 1024,
            });
        }
        let mut erased_orgs = BTreeSet::new();
        for _ in 0..org_n {
            erased_orgs.insert(read_id(src, &mut pos)?);
        }
        let proj_n = read_u32(src, &mut pos)? as usize;
        if proj_n > 1024 {
            return Err(CommandError::Oversized {
                kind: "erased_projects",
                len: proj_n,
                limit: 1024,
            });
        }
        let mut erased_projects = BTreeSet::new();
        for _ in 0..proj_n {
            let o = read_id(src, &mut pos)?;
            let p = read_id(src, &mut pos)?;
            erased_projects.insert((o, p));
        }
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(ControlScrubState {
            erasure_era,
            erased_orgs,
            erased_projects,
            install_pending_scrub,
            has_erased_scope,
            scrubbed_generation,
            scrub_acked,
        })
    }
}

/// Report returned by [`crate::store::ControlDomain::scrub_erased_scopes`] (`O41-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlScrubReport {
    pub from_generation: u64,
    pub to_generation: u64,
    pub records_scrubbed: usize,
    pub files_removed: usize,
}

/// Issued coordinated erasure receipt (`O44-1`, `O74-1`, `O74-2`, `O42-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErasureReceipt {
    pub op_id: Id,
    pub coverage_epoch: u64,
    /// Data-group log read point (`>= deny_fence_index`).
    pub read_point: u64,
    /// Control-group read point at issuance; any notice committed after this index is covered by
    /// the next receipt (`O74-1`).
    pub control_read_index: u64,
    pub covered_disks: BTreeSet<VoterDiskId>,
    pub acked_disks: BTreeMap<VoterDiskId, VoterErasureAck>,
    pub proven_gone_disks: BTreeSet<VoterDiskId>,
    pub control_scrubbed_generation: u64,
    pub not_guaranteed: Vec<String>,
}

impl ErasureReceipt {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(self.op_id.as_bytes());
        out.extend_from_slice(&self.coverage_epoch.to_le_bytes());
        out.extend_from_slice(&self.read_point.to_le_bytes());
        out.extend_from_slice(&self.control_read_index.to_le_bytes());
        out.extend_from_slice(&self.control_scrubbed_generation.to_le_bytes());
        out.extend_from_slice(&(self.covered_disks.len() as u16).to_le_bytes());
        for d in &self.covered_disks {
            d.encode(&mut out);
        }
        out.extend_from_slice(&(self.acked_disks.len() as u16).to_le_bytes());
        for (d, ack) in &self.acked_disks {
            d.encode(&mut out);
            out.extend_from_slice(&ack.encode());
        }
        out.extend_from_slice(&(self.proven_gone_disks.len() as u16).to_le_bytes());
        for d in &self.proven_gone_disks {
            d.encode(&mut out);
        }
        out.extend_from_slice(&(self.not_guaranteed.len() as u16).to_le_bytes());
        for s in &self.not_guaranteed {
            push_str(&mut out, s);
        }
        out
    }

    pub fn decode(src: &[u8], pos: &mut usize) -> Result<ErasureReceipt, CommandError> {
        let op_id = read_id(src, pos)?;
        let coverage_epoch = read_u64(src, pos)?;
        let read_point = read_u64(src, pos)?;
        let control_read_index = read_u64(src, pos)?;
        let control_scrubbed_generation = read_u64(src, pos)?;
        let cov_n = read_u16(src, pos)? as usize;
        if cov_n > MAX_COVERAGE_DISKS {
            return Err(CommandError::InvalidField("covered_disks count"));
        }
        let mut covered_disks = BTreeSet::new();
        for _ in 0..cov_n {
            covered_disks.insert(VoterDiskId::decode(src, pos)?);
        }
        let ack_n = read_u16(src, pos)? as usize;
        if ack_n > MAX_COVERAGE_DISKS {
            return Err(CommandError::InvalidField("acked_disks count"));
        }
        let mut acked_disks = BTreeMap::new();
        for _ in 0..ack_n {
            let d = VoterDiskId::decode(src, pos)?;
            if *pos + VoterErasureAck::ENCODED_LEN > src.len() {
                return Err(CommandError::Truncated);
            }
            let ack = VoterErasureAck::decode(&src[*pos..*pos + VoterErasureAck::ENCODED_LEN])
                .map_err(|_| CommandError::InvalidField("voter ack"))?;
            *pos += VoterErasureAck::ENCODED_LEN;
            acked_disks.insert(d, ack);
        }
        let gone_n = read_u16(src, pos)? as usize;
        if gone_n > MAX_COVERAGE_DISKS {
            return Err(CommandError::InvalidField("proven_gone count"));
        }
        let mut proven_gone_disks = BTreeSet::new();
        for _ in 0..gone_n {
            proven_gone_disks.insert(VoterDiskId::decode(src, pos)?);
        }
        let ng_n = read_u16(src, pos)? as usize;
        if ng_n > 16 {
            return Err(CommandError::InvalidField("not_guaranteed count"));
        }
        let mut not_guaranteed = Vec::with_capacity(ng_n);
        for _ in 0..ng_n {
            not_guaranteed.push(read_str(src, pos, 512, "not_guaranteed")?);
        }
        Ok(ErasureReceipt {
            op_id,
            coverage_epoch,
            read_point,
            control_read_index,
            covered_disks,
            acked_disks,
            proven_gone_disks,
            control_scrubbed_generation,
            not_guaranteed,
        })
    }
}

/// Control-plane record for one coordinated erasure operation `(op_id, coverage_epoch)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErasureOpRecord {
    pub op_id: Id,
    pub coverage_epoch: u64,
    pub group: Id,
    pub org: Id,
    pub mode: ControlErasureMode,
    pub deny_fence_index: u64,
    pub deny_epoch: u64,
    pub control_commit_index: u64,
    pub coverage_set: BTreeSet<VoterDiskId>,
    pub current_voters: BTreeMap<u64, u64>,
    pub retired_disks: BTreeSet<VoterDiskId>,
    pub proven_gone_disks: BTreeSet<VoterDiskId>,
    pub acks: BTreeMap<VoterDiskId, VoterErasureAck>,
    pub receipt: Option<ErasureReceipt>,
    pub version: u64,
}

impl ErasureOpRecord {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(self.op_id.as_bytes());
        out.extend_from_slice(&self.coverage_epoch.to_le_bytes());
        out.extend_from_slice(self.group.as_bytes());
        out.extend_from_slice(self.org.as_bytes());
        self.mode.encode(&mut out);
        out.extend_from_slice(&self.deny_fence_index.to_le_bytes());
        out.extend_from_slice(&self.deny_epoch.to_le_bytes());
        out.extend_from_slice(&self.control_commit_index.to_le_bytes());

        out.extend_from_slice(&(self.coverage_set.len() as u16).to_le_bytes());
        for d in &self.coverage_set {
            d.encode(&mut out);
        }
        out.extend_from_slice(&(self.current_voters.len() as u16).to_le_bytes());
        for (&v, &inc) in &self.current_voters {
            out.extend_from_slice(&v.to_le_bytes());
            out.extend_from_slice(&inc.to_le_bytes());
        }
        out.extend_from_slice(&(self.retired_disks.len() as u16).to_le_bytes());
        for d in &self.retired_disks {
            d.encode(&mut out);
        }
        out.extend_from_slice(&(self.proven_gone_disks.len() as u16).to_le_bytes());
        for d in &self.proven_gone_disks {
            d.encode(&mut out);
        }
        out.extend_from_slice(&(self.acks.len() as u16).to_le_bytes());
        for (d, ack) in &self.acks {
            d.encode(&mut out);
            out.extend_from_slice(&ack.encode());
        }
        match &self.receipt {
            None => out.push(0),
            Some(r) => {
                out.push(1);
                out.extend_from_slice(&r.encode());
            }
        }
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<ErasureOpRecord, CommandError> {
        let mut pos = 0usize;
        let op_id = read_id(src, &mut pos)?;
        let coverage_epoch = read_u64(src, &mut pos)?;
        let group = read_id(src, &mut pos)?;
        let org = read_id(src, &mut pos)?;
        let mode = ControlErasureMode::decode(src, &mut pos)?;
        let deny_fence_index = read_u64(src, &mut pos)?;
        let deny_epoch = read_u64(src, &mut pos)?;
        let control_commit_index = read_u64(src, &mut pos)?;

        let cov_n = read_u16(src, &mut pos)? as usize;
        if cov_n > MAX_COVERAGE_DISKS {
            return Err(CommandError::InvalidField("coverage_set"));
        }
        let mut coverage_set = BTreeSet::new();
        for _ in 0..cov_n {
            coverage_set.insert(VoterDiskId::decode(src, &mut pos)?);
        }
        let cur_n = read_u16(src, &mut pos)? as usize;
        if cur_n > MAX_COVERAGE_DISKS {
            return Err(CommandError::InvalidField("current_voters"));
        }
        let mut current_voters = BTreeMap::new();
        for _ in 0..cur_n {
            let v = read_u64(src, &mut pos)?;
            let inc = read_u64(src, &mut pos)?;
            current_voters.insert(v, inc);
        }
        let ret_n = read_u16(src, &mut pos)? as usize;
        if ret_n > MAX_COVERAGE_DISKS {
            return Err(CommandError::InvalidField("retired_disks"));
        }
        let mut retired_disks = BTreeSet::new();
        for _ in 0..ret_n {
            retired_disks.insert(VoterDiskId::decode(src, &mut pos)?);
        }
        let gone_n = read_u16(src, &mut pos)? as usize;
        if gone_n > MAX_COVERAGE_DISKS {
            return Err(CommandError::InvalidField("proven_gone_disks"));
        }
        let mut proven_gone_disks = BTreeSet::new();
        for _ in 0..gone_n {
            proven_gone_disks.insert(VoterDiskId::decode(src, &mut pos)?);
        }
        let ack_n = read_u16(src, &mut pos)? as usize;
        if ack_n > MAX_COVERAGE_DISKS {
            return Err(CommandError::InvalidField("acks"));
        }
        let mut acks = BTreeMap::new();
        for _ in 0..ack_n {
            let d = VoterDiskId::decode(src, &mut pos)?;
            if pos + VoterErasureAck::ENCODED_LEN > src.len() {
                return Err(CommandError::Truncated);
            }
            let ack = VoterErasureAck::decode(&src[pos..pos + VoterErasureAck::ENCODED_LEN])
                .map_err(|_| CommandError::InvalidField("voter ack"))?;
            pos += VoterErasureAck::ENCODED_LEN;
            acks.insert(d, ack);
        }
        let receipt = match read_u8(src, &mut pos)? {
            0 => None,
            1 => Some(ErasureReceipt::decode(src, &mut pos)?),
            _ => return Err(CommandError::InvalidField("receipt flag")),
        };
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(ErasureOpRecord {
            op_id,
            coverage_epoch,
            group,
            org,
            mode,
            deny_fence_index,
            deny_epoch,
            control_commit_index,
            coverage_set,
            current_voters,
            retired_disks,
            proven_gone_disks,
            acks,
            receipt,
            version,
        })
    }
}

/// Live current state of a voter checked at receipt issuance (`O74-1`, `O74-2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoterLiveSnapshot {
    pub voter: u64,
    pub incarnation: u64,
    pub generation: u64,
    pub applied: u64,
    pub install_counter: u64,
    pub has_staged_stale_snapshot: bool,
    pub live_wal_has_match: bool,
    pub local_debt: bool,
}

/// Typed reason an erasure receipt cannot yet be issued (`O44-1`, `O74-1`, `O74-2`, `O41-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceiptPendingReason {
    UnknownOp {
        op_id: Id,
        coverage_epoch: u64,
    },
    InvalidReadPoint {
        read_point: u64,
        deny_fence_index: u64,
    },
    InvalidControlReadPoint {
        control_read_index: u64,
        op_commit_index: u64,
    },
    MissingLiveState {
        voter: u64,
    },
    MissingVoterAck {
        voter: u64,
        incarnation: u64,
    },
    StaleVoterAck {
        voter: u64,
        detail: String,
    },
    VoterStagedStaleSnapshot {
        voter: u64,
    },
    VoterLiveWalMatch {
        voter: u64,
    },
    VoterLocalDebt {
        voter: u64,
    },
    RetiredDiskUncovered(VoterDiskId),
    ControlScrubPending,
}

/// Re-validates every current voter's acknowledgement against its current live
/// `(incarnation, generation, cut, install_counter)` and `(op_id, coverage_epoch)`, checks every
/// retired disk in `coverage_set`, verifies control-domain scrub (`O41-1`), and builds the
/// [`ErasureReceipt`] stating its explicit read point (`O44-1`, `O74-1`, `O74-2`).
///
/// Pure function runnable identically on ANY answering voter holding replicated [`ControlState`].
pub fn validate_and_build_receipt(
    state: &ControlState,
    op_id: Id,
    coverage_epoch: u64,
    read_point: u64,
    control_read_index: u64,
    live_voters: &BTreeMap<u64, VoterLiveSnapshot>,
) -> Result<ErasureReceipt, ReceiptPendingReason> {
    let Some(op) = state.erasure().get_op(op_id, coverage_epoch) else {
        return Err(ReceiptPendingReason::UnknownOp {
            op_id,
            coverage_epoch,
        });
    };
    if read_point == 0 || read_point < op.deny_fence_index {
        return Err(ReceiptPendingReason::InvalidReadPoint {
            read_point,
            deny_fence_index: op.deny_fence_index,
        });
    }
    if control_read_index < op.control_commit_index {
        return Err(ReceiptPendingReason::InvalidControlReadPoint {
            control_read_index,
            op_commit_index: op.control_commit_index,
        });
    }
    if !state.erasure().scrub().is_clean_for_receipt() {
        return Err(ReceiptPendingReason::ControlScrubPending);
    }

    let mut validated_acks = BTreeMap::new();
    for (&voter, &expected_inc) in &op.current_voters {
        let Some(live) = live_voters.get(&voter) else {
            return Err(ReceiptPendingReason::MissingLiveState { voter });
        };
        if live.incarnation != expected_inc {
            return Err(ReceiptPendingReason::StaleVoterAck {
                voter,
                detail: format!(
                    "live incarnation {} != control incarnation {expected_inc}",
                    live.incarnation
                ),
            });
        }
        if live.has_staged_stale_snapshot {
            return Err(ReceiptPendingReason::VoterStagedStaleSnapshot { voter });
        }
        if live.live_wal_has_match {
            return Err(ReceiptPendingReason::VoterLiveWalMatch { voter });
        }
        if live.local_debt {
            return Err(ReceiptPendingReason::VoterLocalDebt { voter });
        }
        let disk_id = VoterDiskId {
            voter,
            incarnation: live.incarnation,
        };
        let Some(ack) = op.acks.get(&disk_id) else {
            return Err(ReceiptPendingReason::MissingVoterAck {
                voter,
                incarnation: live.incarnation,
            });
        };
        if ack.voter != voter
            || ack.incarnation != live.incarnation
            || ack.generation != live.generation
            || ack.install_counter != live.install_counter
            || ack.op_id != op_id
            || ack.coverage_epoch != coverage_epoch
            || ack.cut < op.deny_fence_index
            || ack.cut > live.applied
        {
            return Err(ReceiptPendingReason::StaleVoterAck {
                voter,
                detail: format!(
                    "ack (inc={}, gen={}, ic={}, cut={}, op={}, cov={}) failed re-validation against live (inc={}, gen={}, ic={}, applied={})",
                    ack.incarnation,
                    ack.generation,
                    ack.install_counter,
                    ack.cut,
                    ack.op_id,
                    ack.coverage_epoch,
                    live.incarnation,
                    live.generation,
                    live.install_counter,
                    live.applied,
                ),
            });
        }
        validated_acks.insert(disk_id, ack.clone());
    }

    let mut gone = BTreeSet::new();
    for &retired in &op.retired_disks {
        if op.proven_gone_disks.contains(&retired) {
            gone.insert(retired);
        } else if let Some(ack) = op.acks.get(&retired)
            && ack.voter == retired.voter
            && ack.incarnation == retired.incarnation
            && ack.op_id == op_id
            && ack.coverage_epoch == coverage_epoch
            && ack.cut >= op.deny_fence_index
        {
            validated_acks.insert(retired, ack.clone());
        } else {
            return Err(ReceiptPendingReason::RetiredDiskUncovered(retired));
        }
    }

    for &disk in &op.coverage_set {
        if !validated_acks.contains_key(&disk) && !gone.contains(&disk) {
            return Err(ReceiptPendingReason::RetiredDiskUncovered(disk));
        }
    }

    Ok(ErasureReceipt {
        op_id,
        coverage_epoch,
        read_point,
        control_read_index,
        covered_disks: op.coverage_set.clone(),
        acked_disks: validated_acks,
        proven_gone_disks: gone,
        control_scrubbed_generation: state.erasure().scrub().scrubbed_generation,
        not_guaranteed: NOT_GUARANTEED.iter().map(|s| (*s).to_owned()).collect(),
    })
}

/// Returns all erasure operations committed strictly AFTER `receipt.control_read_index` (or whose
/// `deny_fence_index > receipt.read_point`), proving they are outside `receipt` and covered by the
/// next receipt (`O74-1`).
pub fn notices_after_receipt(state: &ControlState, receipt: &ErasureReceipt) -> Vec<(Id, u64)> {
    state
        .erasure()
        .ops()
        .values()
        .filter(|op| {
            op.control_commit_index > receipt.control_read_index
                || (op.op_id != receipt.op_id && op.deny_fence_index > receipt.read_point)
        })
        .map(|op| (op.op_id, op.coverage_epoch))
        .collect()
}

/// Per-record control ledger table storing erasure operations, legal holds, and control scrub
/// state (`TableKind::Erasure = 19`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ErasureLedger {
    ops: BTreeMap<(Id, u64), ErasureOpRecord>,
    holds: BTreeMap<Id, LegalHoldRecord>,
    scrub: ControlScrubState,
    bytes_written: u64,
    touched: usize,
}

impl ErasureLedger {
    pub fn op_key(op_id: Id, coverage_epoch: u64) -> Vec<u8> {
        let mut k = Vec::with_capacity(25);
        k.push(KEY_PREFIX_OP);
        k.extend_from_slice(op_id.as_bytes());
        k.extend_from_slice(&coverage_epoch.to_le_bytes());
        k
    }

    pub fn hold_key(hold_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(17);
        k.push(KEY_PREFIX_HOLD);
        k.extend_from_slice(hold_id.as_bytes());
        k
    }

    pub fn scrub_key() -> Vec<u8> {
        vec![KEY_PREFIX_SCRUB]
    }

    pub fn ops(&self) -> &BTreeMap<(Id, u64), ErasureOpRecord> {
        &self.ops
    }

    pub fn holds(&self) -> &BTreeMap<Id, LegalHoldRecord> {
        &self.holds
    }

    pub fn active_holds(&self) -> Vec<LegalHoldRecord> {
        self.holds.values().filter(|h| h.active).cloned().collect()
    }

    pub fn scrub(&self) -> &ControlScrubState {
        &self.scrub
    }

    pub fn scrub_mut(&mut self) -> &mut ControlScrubState {
        &mut self.scrub
    }

    pub fn get_op(&self, op_id: Id, coverage_epoch: u64) -> Option<&ErasureOpRecord> {
        self.ops.get(&(op_id, coverage_epoch))
    }

    pub fn get_hold(&self, hold_id: Id) -> Option<&LegalHoldRecord> {
        self.holds.get(&hold_id)
    }

    pub fn op_version(&self, op_id: Id, coverage_epoch: u64) -> u64 {
        self.ops
            .get(&(op_id, coverage_epoch))
            .map_or(0, |r| r.version)
    }

    pub fn hold_version(&self, hold_id: Id) -> u64 {
        self.holds.get(&hold_id).map_or(0, |r| r.version)
    }

    pub fn put_op(&mut self, rec: ErasureOpRecord) -> (Vec<u8>, Vec<u8>) {
        let k = Self::op_key(rec.op_id, rec.coverage_epoch);
        let v = rec.encode();
        self.bytes_written += (k.len() + v.len()) as u64;
        self.touched += 1;
        self.ops.insert((rec.op_id, rec.coverage_epoch), rec);
        (k, v)
    }

    pub fn put_hold(&mut self, rec: LegalHoldRecord) -> (Vec<u8>, Vec<u8>) {
        let k = Self::hold_key(rec.hold_id);
        let v = rec.encode();
        self.bytes_written += (k.len() + v.len()) as u64;
        self.touched += 1;
        self.holds.insert(rec.hold_id, rec);
        (k, v)
    }

    pub fn put_scrub(&mut self, scrub: ControlScrubState) -> (Vec<u8>, Vec<u8>) {
        let k = Self::scrub_key();
        let v = scrub.encode();
        self.bytes_written += (k.len() + v.len()) as u64;
        self.touched += 1;
        self.scrub = scrub;
        (k, v)
    }

    pub fn load_row(&mut self, k: &[u8], v: &[u8]) -> Result<(), CommandError> {
        let Some(&prefix) = k.first() else {
            return Err(CommandError::InvalidField("empty erasure key"));
        };
        match prefix {
            KEY_PREFIX_OP => {
                let rec = ErasureOpRecord::decode(v)?;
                self.ops.insert((rec.op_id, rec.coverage_epoch), rec);
                Ok(())
            }
            KEY_PREFIX_HOLD => {
                let rec = LegalHoldRecord::decode(v)?;
                self.holds.insert(rec.hold_id, rec);
                Ok(())
            }
            KEY_PREFIX_SCRUB => {
                self.scrub = ControlScrubState::decode(v)?;
                Ok(())
            }
            _ => Err(CommandError::InvalidField("unknown erasure key prefix")),
        }
    }

    pub fn iter_rows(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut rows = Vec::with_capacity(self.ops.len() + self.holds.len() + 1);
        for rec in self.ops.values() {
            rows.push((Self::op_key(rec.op_id, rec.coverage_epoch), rec.encode()));
        }
        for rec in self.holds.values() {
            rows.push((Self::hold_key(rec.hold_id), rec.encode()));
        }
        if self.scrub != ControlScrubState::default() {
            rows.push((Self::scrub_key(), self.scrub.encode()));
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched = 0;
    }
}

impl LedgerTable for ErasureLedger {
    const NAME: &'static str = "erasure_ledger";
    const MAX_KEY_BYTES: usize = 32;
    const MAX_VALUE_BYTES: usize = 8192;

    fn record_count(&self) -> usize {
        self.ops.len() + self.holds.len() + usize::from(self.scrub != ControlScrubState::default())
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn touched_keys(&self) -> usize {
        self.touched
    }

    fn table_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::NAME.as_bytes());
        for (k, v) in self.iter_rows() {
            h.update((k.len() as u32).to_le_bytes());
            h.update(&k);
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}
