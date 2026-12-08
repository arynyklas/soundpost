//! Durable barrier saga state machine for deletion, policy restriction, source revocation,
//! and recording-intent fencing (`plan2` Task 2.18).
//!
//! Enforces obligations `C12-1`, `C12-8`..`C12-12`, `D6-14`, `P-ingest-12`, and `C05-21`.
//!
//! Pure sans-IO core scanned by `cargo xtask lint-seams`.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use sp_model::{Id, ROUTE_SLOTS};
use sp_storage::fence_entry::BarrierKind;

use crate::command::{CommandError, read_bool, read_id, read_u8, read_u16, read_u64};
use crate::state::ControlState;
use crate::table::LedgerTable;

/// Maximum target slots listed in one barrier saga (all 64 fixed route slots).
pub const MAX_SAGA_SLOTS: usize = ROUTE_SLOTS as usize;

/// Kind of durable barrier saga (`C12-1`, `C12-12`, `P-ingest-12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SagaKind {
    Deletion = 1,
    SourcePolicyChange = 2,
    RecordingIntentFence = 3,
}

impl SagaKind {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<SagaKind> {
        match code {
            1 => Some(SagaKind::Deletion),
            2 => Some(SagaKind::SourcePolicyChange),
            3 => Some(SagaKind::RecordingIntentFence),
            _ => None,
        }
    }

    pub const fn to_barrier_kind(self) -> BarrierKind {
        match self {
            SagaKind::Deletion => BarrierKind::Deletion,
            SagaKind::SourcePolicyChange => BarrierKind::SourcePolicyChange,
            SagaKind::RecordingIntentFence => BarrierKind::RecordingIntentFence,
        }
    }
}

/// Operation phase reported directly from control state (`plan2` Task 2.18, `D6-14`, `P-ingest-12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SagaPhase {
    Fencing = 1,
    Complete = 2,
    Held = 3,
    Failed = 4,
}

impl SagaPhase {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<SagaPhase> {
        match code {
            1 => Some(SagaPhase::Fencing),
            2 => Some(SagaPhase::Complete),
            3 => Some(SagaPhase::Held),
            4 => Some(SagaPhase::Failed),
            _ => None,
        }
    }

    /// Whether the operation is complete (`D6-14`: never reports success while `Fencing`, `Held`, or `Failed`).
    pub const fn is_complete(self) -> bool {
        matches!(self, SagaPhase::Complete)
    }
}

/// Persisted per-operation barrier saga record in [`SagaLedger`] (`C12-1`, `C12-9`, `C12-11`, `D6-14`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BarrierSagaRecord {
    pub operation_id: Id,
    pub kind: SagaKind,
    pub org: Id,
    pub project: Option<Id>,
    pub source: Option<Id>,
    /// The policy epoch being closed by this saga (`ctrlEpoch` before bump).
    pub closing_epoch: u64,
    /// Affected route slots that MUST commit and apply their barriers before completion (`C12-9`).
    pub target_slots: Vec<u16>,
    /// Exact committed+applied barrier cursor per slot recorded via `RecordBarrier` (`C05-21`).
    pub recorded_barriers: BTreeMap<u16, u64>,
    pub phase: SagaPhase,
    pub derived_effects_paused: bool,
    pub deleted_origin_suppressed: bool,
    pub version: u64,
}

impl BarrierSagaRecord {
    pub fn key_bytes(operation_id: Id) -> Vec<u8> {
        operation_id.as_bytes().to_vec()
    }

    /// Returns the list of target slots whose barrier cursor has NOT yet been recorded.
    pub fn missing_slots(&self) -> Vec<u16> {
        self.target_slots
            .iter()
            .copied()
            .filter(|s| !self.recorded_barriers.contains_key(s))
            .collect()
    }

    /// True iff every target slot has a nonzero recorded barrier cursor (`C12-9`).
    pub fn all_barriers_recorded(&self) -> bool {
        !self.target_slots.is_empty()
            && self
                .target_slots
                .iter()
                .all(|s| self.recorded_barriers.get(s).copied().unwrap_or(0) > 0)
    }

    pub fn encode(&self) -> Result<Vec<u8>, CommandError> {
        if self.target_slots.len() > MAX_SAGA_SLOTS {
            return Err(CommandError::Oversized {
                kind: "saga_target_slots",
                len: self.target_slots.len(),
                limit: MAX_SAGA_SLOTS,
            });
        }
        let mut out = Vec::with_capacity(128 + self.target_slots.len() * 12);
        out.extend_from_slice(self.operation_id.as_bytes());
        out.push(self.kind.code());
        out.extend_from_slice(self.org.as_bytes());
        match self.project {
            Some(p) => {
                out.push(1);
                out.extend_from_slice(p.as_bytes());
            }
            None => out.push(0),
        }
        match self.source {
            Some(s) => {
                out.push(1);
                out.extend_from_slice(s.as_bytes());
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.closing_epoch.to_le_bytes());
        out.extend_from_slice(&(self.target_slots.len() as u16).to_le_bytes());
        for &slot in &self.target_slots {
            out.extend_from_slice(&slot.to_le_bytes());
        }
        out.extend_from_slice(&(self.recorded_barriers.len() as u16).to_le_bytes());
        for (&slot, &idx) in &self.recorded_barriers {
            out.extend_from_slice(&slot.to_le_bytes());
            out.extend_from_slice(&idx.to_le_bytes());
        }
        out.push(self.phase.code());
        out.push(u8::from(self.derived_effects_paused));
        out.push(u8::from(self.deleted_origin_suppressed));
        out.extend_from_slice(&self.version.to_le_bytes());
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<BarrierSagaRecord, CommandError> {
        let mut pos = 0usize;
        let operation_id = read_id(src, &mut pos)?;
        let kind = SagaKind::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("saga_kind"))?;
        let org = read_id(src, &mut pos)?;
        let project = if read_bool(src, &mut pos)? {
            Some(read_id(src, &mut pos)?)
        } else {
            None
        };
        let source = if read_bool(src, &mut pos)? {
            Some(read_id(src, &mut pos)?)
        } else {
            None
        };
        let closing_epoch = read_u64(src, &mut pos)?;
        let n_slots = read_u16(src, &mut pos)? as usize;
        if n_slots > MAX_SAGA_SLOTS {
            return Err(CommandError::Oversized {
                kind: "saga_target_slots",
                len: n_slots,
                limit: MAX_SAGA_SLOTS,
            });
        }
        let mut target_slots = Vec::with_capacity(n_slots);
        for _ in 0..n_slots {
            target_slots.push(read_u16(src, &mut pos)?);
        }
        let n_recorded = read_u16(src, &mut pos)? as usize;
        if n_recorded > MAX_SAGA_SLOTS {
            return Err(CommandError::Oversized {
                kind: "saga_recorded_barriers",
                len: n_recorded,
                limit: MAX_SAGA_SLOTS,
            });
        }
        let mut recorded_barriers = BTreeMap::new();
        for _ in 0..n_recorded {
            let slot = read_u16(src, &mut pos)?;
            let idx = read_u64(src, &mut pos)?;
            recorded_barriers.insert(slot, idx);
        }
        let phase = SagaPhase::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("saga_phase"))?;
        let derived_effects_paused = read_bool(src, &mut pos)?;
        let deleted_origin_suppressed = read_bool(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(BarrierSagaRecord {
            operation_id,
            kind,
            org,
            project,
            source,
            closing_epoch,
            target_slots,
            recorded_barriers,
            phase,
            derived_effects_paused,
            deleted_origin_suppressed,
            version,
        })
    }
}

/// Per-record barrier saga table behind [`LedgerTable`] (`C12-1`, `D6-14`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SagaLedger {
    records: BTreeMap<Id, BarrierSagaRecord>,
    bytes_written: u64,
    touched_keys: usize,
}

impl SagaLedger {
    pub fn get(&self, operation_id: Id) -> Option<&BarrierSagaRecord> {
        self.records.get(&operation_id)
    }

    pub fn version(&self, operation_id: Id) -> u64 {
        self.records.get(&operation_id).map_or(0, |r| r.version)
    }

    pub fn phase(&self, operation_id: Id) -> Option<SagaPhase> {
        self.records.get(&operation_id).map(|r| r.phase)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Id, &BarrierSagaRecord)> {
        self.records.iter()
    }

    /// Returns all sagas still in [`SagaPhase::Fencing`] or [`SagaPhase::Held`] that MUST be
    /// resumed on restart or leader change before intake opens (`C12-11`, `P-ingest-12`).
    pub fn pending_sagas(&self) -> Vec<&BarrierSagaRecord> {
        self.records
            .values()
            .filter(|r| matches!(r.phase, SagaPhase::Fencing | SagaPhase::Held))
            .collect()
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn put(
        &mut self,
        rec: BarrierSagaRecord,
    ) -> Result<(Vec<u8>, Vec<u8>), CommandError> {
        let k = BarrierSagaRecord::key_bytes(rec.operation_id);
        let v = rec.encode()?;
        self.records.insert(rec.operation_id, rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        Ok((k, v))
    }

    pub(crate) fn load(&mut self, rec: BarrierSagaRecord) {
        self.records.insert(rec.operation_id, rec);
    }
}

impl LedgerTable for SagaLedger {
    const NAME: &'static str = "saga_ledger";
    const MAX_KEY_BYTES: usize = 16;
    const MAX_VALUE_BYTES: usize = 1024;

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

/// Restart / leader-change intake gate (`C12-11`, `P-ingest-12`):
/// returns `false` while ANY barrier saga covering `org` (or `source`) is still `Fencing` or `Held`
/// so pending fences MUST resume and complete before intake reopens after restart or leader change.
pub fn intake_allowed_after_restart(state: &ControlState, org: Id, source: Option<Id>) -> bool {
    for saga in state.sagas().pending_sagas() {
        if saga.org != org {
            continue;
        }
        match (saga.source, source) {
            (None, _) => return false,
            (Some(s_saga), Some(s_req)) if s_saga == s_req => return false,
            (Some(_), None) => return false,
            _ => {}
        }
    }
    true
}
