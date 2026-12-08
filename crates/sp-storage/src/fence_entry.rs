//! Data-slot barrier entries (`SPEB` v1) and control-to-data recording intents (`SPRI` v1)
//! (`plan2` Task 2.18; obligations `C12-1`, `C12-8`..`C12-12`).
//!
//! Pure sans-IO core scanned by `cargo xtask lint-seams`.
//!
//! # Wire formats
//!
//! 1. **EpochBarrier (`SPEB`, version 1)** — 82 bytes fixed:
//! ```text
//!   0   4  magic "SPEB"
//!   4   2  version, 1
//!   6   1  kind (1 = Deletion, 2 = SourcePolicyChange, 3 = RecordingIntentFence)
//!   7   1  reserved (must be 0)
//!   8  16  operation ID
//!  24  16  organization ID
//!  40   1  has_project (0 or 1)
//!  41  16  project ID (all zeros when has_project == 0)
//!  57   1  has_source (0 or 1)
//!  58  16  source ID (all zeros when has_source == 0)
//!  74   8  closing_epoch (u64 LE; any write/intent with policy_epoch <= closing_epoch ordered
//!          after this barrier is rejected durably)
//! ```
//!
//! 2. **RecordingIntentEntry (`SPRI`, version 1)** — 113 bytes fixed:
//! ```text
//!   0   4  magic "SPRI"
//!   4   2  version, 1
//!   6   2  reserved (must be 0)
//!   8  16  intent_id
//!  24  16  rule_id
//!  40  16  org
//!  56  16  project
//!  72   1  has_source (0 or 1)
//!  73  16  source ID (all zeros when has_source == 0)
//!  89   8  policy_epoch (u64 LE)
//!  97  32  payload_hash ([u8; 32])
//! ```

use std::collections::BTreeMap;

use sp_model::{Cause, Fault, Id};

use crate::entry::{Reader, Writer};

const BARRIER_MAGIC: [u8; 4] = *b"SPEB";
const BARRIER_VERSION: u16 = 1;
/// Exact encoded byte length of an [`EpochBarrier`] (`SPEB` v1).
pub const EPOCH_BARRIER_LEN: usize = 82;

const INTENT_MAGIC: [u8; 4] = *b"SPRI";
const INTENT_VERSION: u16 = 1;
/// Exact encoded byte length of a [`RecordingIntentEntry`] (`SPRI` v1).
pub const RECORDING_INTENT_LEN: usize = 129;

fn corrupt() -> Fault {
    Fault::from(Cause::Corrupt)
}

/// Kind of barrier saga that emitted a data-slot [`EpochBarrier`] (`C12-1`, `C12-12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum BarrierKind {
    Deletion = 1,
    SourcePolicyChange = 2,
    RecordingIntentFence = 3,
}

impl BarrierKind {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<BarrierKind> {
        match code {
            1 => Some(BarrierKind::Deletion),
            2 => Some(BarrierKind::SourcePolicyChange),
            3 => Some(BarrierKind::RecordingIntentFence),
            _ => None,
        }
    }
}

/// Replicated data-slot epoch barrier entry (`SPEB` v1).
///
/// Ordered into the slot's Raft log during step (2) of a barrier saga (`C12-1`, `C12-8`..`C12-12`).
/// Any batch or recording intent targeting the covered scope with `policy_epoch <= closing_epoch`
/// ordered AFTER this entry is durably rejected (`OutcomeKind::Denied`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EpochBarrier {
    pub operation: Id,
    pub kind: BarrierKind,
    pub org: Id,
    pub project: Option<Id>,
    pub source: Option<Id>,
    pub closing_epoch: u64,
}

/// Whether `payload` begins with the `SPEB` epoch-barrier magic.
pub fn is_epoch_barrier(payload: &[u8]) -> bool {
    payload.len() >= 4 && payload[..4] == BARRIER_MAGIC
}

/// Encodes `barrier` into its canonical 82-byte `SPEB` v1 WAL entry payload.
pub fn encode_epoch_barrier(barrier: &EpochBarrier) -> Vec<u8> {
    let mut w = Writer(Vec::with_capacity(EPOCH_BARRIER_LEN));
    w.raw(&BARRIER_MAGIC);
    w.u16(BARRIER_VERSION);
    w.u8(barrier.kind.code());
    w.u8(0);
    w.id(&barrier.operation);
    w.id(&barrier.org);
    match barrier.project {
        Some(p) => {
            w.u8(1);
            w.id(&p);
        }
        None => {
            w.u8(0);
            w.raw(&[0u8; 16]);
        }
    }
    match barrier.source {
        Some(s) => {
            w.u8(1);
            w.id(&s);
        }
        None => {
            w.u8(0);
            w.raw(&[0u8; 16]);
        }
    }
    w.u64(barrier.closing_epoch);
    debug_assert_eq!(w.0.len(), EPOCH_BARRIER_LEN);
    w.0
}

/// Decodes a canonical 82-byte `SPEB` v1 WAL entry payload.
pub fn decode_epoch_barrier(bytes: &[u8]) -> Result<EpochBarrier, Fault> {
    if bytes.len() != EPOCH_BARRIER_LEN {
        return Err(corrupt());
    }
    let mut r = Reader::new(bytes);
    if r.array::<4>()? != BARRIER_MAGIC || r.u16()? != BARRIER_VERSION {
        return Err(corrupt());
    }
    let kind = BarrierKind::from_code(r.u8()?).ok_or_else(corrupt)?;
    if r.u8()? != 0 {
        return Err(corrupt());
    }
    let operation = r.id()?;
    let org = r.id()?;
    let project = match r.u8()? {
        0 => {
            if r.array::<16>()? != [0u8; 16] {
                return Err(corrupt());
            }
            None
        }
        1 => Some(r.id()?),
        _ => return Err(corrupt()),
    };
    let source = match r.u8()? {
        0 => {
            if r.array::<16>()? != [0u8; 16] {
                return Err(corrupt());
            }
            None
        }
        1 => Some(r.id()?),
        _ => return Err(corrupt()),
    };
    let closing_epoch = r.u64()?;
    if closing_epoch == 0 || r.left() != 0 {
        return Err(corrupt());
    }
    Ok(EpochBarrier {
        operation,
        kind,
        org,
        project,
        source,
        closing_epoch,
    })
}

/// Replicated control-to-data recording intent entry (`SPRI` v1, `C12-12`).
///
/// Checked against the slot's [`SlotBarrierLedger`] at deterministic apply: a stale-epoch intent
/// (`policy_epoch <= closing_epoch`) ordered after a barrier is rejected durably (`OutcomeKind::Denied`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RecordingIntentEntry {
    pub intent_id: Id,
    pub rule_id: Id,
    pub org: Id,
    pub project: Id,
    pub source: Option<Id>,
    pub policy_epoch: u64,
    pub payload_hash: [u8; 32],
}

/// Whether `payload` begins with the `SPRI` recording-intent magic.
pub fn is_recording_intent(payload: &[u8]) -> bool {
    payload.len() >= 4 && payload[..4] == INTENT_MAGIC
}

/// Encodes `intent` into its canonical 129-byte `SPRI` v1 WAL entry payload.
pub fn encode_recording_intent(intent: &RecordingIntentEntry) -> Vec<u8> {
    let mut w = Writer(Vec::with_capacity(RECORDING_INTENT_LEN));
    w.raw(&INTENT_MAGIC);
    w.u16(INTENT_VERSION);
    w.u16(0);
    w.id(&intent.intent_id);
    w.id(&intent.rule_id);
    w.id(&intent.org);
    w.id(&intent.project);
    match intent.source {
        Some(s) => {
            w.u8(1);
            w.id(&s);
        }
        None => {
            w.u8(0);
            w.raw(&[0u8; 16]);
        }
    }
    w.u64(intent.policy_epoch);
    w.raw(&intent.payload_hash);
    debug_assert_eq!(w.0.len(), RECORDING_INTENT_LEN);
    w.0
}

/// Decodes a canonical 129-byte `SPRI` v1 WAL entry payload.
pub fn decode_recording_intent(bytes: &[u8]) -> Result<RecordingIntentEntry, Fault> {
    if bytes.len() != RECORDING_INTENT_LEN {
        return Err(corrupt());
    }
    let mut r = Reader::new(bytes);
    if r.array::<4>()? != INTENT_MAGIC || r.u16()? != INTENT_VERSION {
        return Err(corrupt());
    }
    if r.u16()? != 0 {
        return Err(corrupt());
    }
    let intent_id = r.id()?;
    let rule_id = r.id()?;
    let org = r.id()?;
    let project = r.id()?;
    let source = match r.u8()? {
        0 => {
            if r.array::<16>()? != [0u8; 16] {
                return Err(corrupt());
            }
            None
        }
        1 => Some(r.id()?),
        _ => return Err(corrupt()),
    };
    let policy_epoch = r.u64()?;
    let payload_hash = r.array::<32>()?;
    if r.left() != 0 {
        return Err(corrupt());
    }
    Ok(RecordingIntentEntry {
        intent_id,
        rule_id,
        org,
        project,
        source,
        policy_epoch,
        payload_hash,
    })
}

/// Scope key for a persisted data-slot barrier record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BarrierScopeKey {
    pub org: Id,
    pub project: Option<Id>,
    pub source: Option<Id>,
}

/// One persisted data-slot barrier record (`C12-1`, `C12-8`..`C12-12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotBarrierRecord {
    pub scope: BarrierScopeKey,
    pub closing_epoch: u64,
    pub barrier_index: u64,
    pub kind: BarrierKind,
    pub operation: Id,
}

/// In-memory and snapshot-restorable data-slot barrier ledger (`C12-8`, `C12-10`, `C12-12`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SlotBarrierLedger {
    scopes: BTreeMap<BarrierScopeKey, SlotBarrierRecord>,
    operations: BTreeMap<Id, u64>,
}

impl SlotBarrierLedger {
    pub fn new() -> SlotBarrierLedger {
        SlotBarrierLedger::default()
    }

    /// Records a committed and applied barrier at `barrier_index`.
    /// Monotonic per scope: never lowers `closing_epoch`. Returns the recorded cursor for
    /// `barrier.operation` (existing cursor if the same operation was already applied).
    pub fn record(
        &mut self,
        barrier: &EpochBarrier,
        barrier_index: u64,
    ) -> (SlotBarrierRecord, u64) {
        if let Some(&existing_idx) = self.operations.get(&barrier.operation) {
            let scope = BarrierScopeKey {
                org: barrier.org,
                project: barrier.project,
                source: barrier.source,
            };
            let rec = self
                .scopes
                .get(&scope)
                .copied()
                .unwrap_or(SlotBarrierRecord {
                    scope,
                    closing_epoch: barrier.closing_epoch,
                    barrier_index: existing_idx,
                    kind: barrier.kind,
                    operation: barrier.operation,
                });
            return (rec, existing_idx);
        }
        let scope = BarrierScopeKey {
            org: barrier.org,
            project: barrier.project,
            source: barrier.source,
        };
        let rec = match self.scopes.get(&scope) {
            Some(existing) if existing.closing_epoch >= barrier.closing_epoch => *existing,
            _ => {
                let rec = SlotBarrierRecord {
                    scope,
                    closing_epoch: barrier.closing_epoch,
                    barrier_index,
                    kind: barrier.kind,
                    operation: barrier.operation,
                };
                self.scopes.insert(scope, rec);
                rec
            }
        };
        self.operations.insert(barrier.operation, barrier_index);
        (rec, barrier_index)
    }

    /// Loads a persisted or snapshot-restored barrier record.
    pub fn load(&mut self, rec: SlotBarrierRecord) {
        match self.scopes.get(&rec.scope) {
            Some(existing) if existing.closing_epoch > rec.closing_epoch => {}
            _ => {
                self.scopes.insert(rec.scope, rec);
            }
        }
        self.operations
            .entry(rec.operation)
            .or_insert(rec.barrier_index);
    }

    /// Merges all barrier records from `other` (used when a joining replica inherits barriers
    /// before becoming ready, `C12-10`).
    pub fn merge_from(&mut self, other: &SlotBarrierLedger) {
        for rec in other.scopes.values() {
            self.load(*rec);
        }
        for (&op, &idx) in &other.operations {
            self.operations.entry(op).or_insert(idx);
        }
    }

    /// Highest `closing_epoch` in force across all matching barrier scopes (org-wide, project,
    /// source) for `(org, project, source)`.
    pub fn highest_closing_epoch(&self, org: Id, project: Option<Id>, source: Option<Id>) -> u64 {
        let mut best = 0u64;
        let candidates = [
            BarrierScopeKey {
                org,
                project: None,
                source: None,
            },
            BarrierScopeKey {
                org,
                project,
                source: None,
            },
            BarrierScopeKey {
                org,
                project: None,
                source,
            },
            BarrierScopeKey {
                org,
                project,
                source,
            },
        ];
        for key in candidates {
            if let Some(rec) = self.scopes.get(&key) {
                best = best.max(rec.closing_epoch);
            }
        }
        best
    }

    /// Whether a write or recording intent at `policy_epoch` for `(org, project, source)` is
    /// stale behind a committed barrier on this slot (`policy_epoch <= closing_epoch`, `C12-8`, `C12-12`).
    pub fn rejects_epoch(
        &self,
        org: Id,
        project: Option<Id>,
        source: Option<Id>,
        policy_epoch: u64,
    ) -> bool {
        let closed = self.highest_closing_epoch(org, project, source);
        closed > 0 && policy_epoch <= closed
    }

    /// Exact barrier log index recorded on this slot for `operation`, if applied.
    pub fn barrier_cursor_for(&self, operation: Id) -> Option<u64> {
        self.operations.get(&operation).copied()
    }

    /// Returns whether this ledger covers every barrier in `required` (joiner readiness gate, `C12-10`).
    pub fn covers_all(&self, required: &SlotBarrierLedger) -> bool {
        required.scopes.iter().all(|(scope, req)| {
            self.scopes
                .get(scope)
                .is_some_and(|have| have.closing_epoch >= req.closing_epoch)
        })
    }

    /// Sorted list of all active slot barrier records (for snapshots and diagnostics).
    pub fn records(&self) -> Vec<SlotBarrierRecord> {
        self.scopes.values().copied().collect()
    }

    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
    }
}
