//! Data-side quota reservation consumption ledger, linearizable cancellation evidence evaluation,
//! data-to-control consumption effects, and persistent `reservations.sprl` snapshots
//! (`plan2` Task 2.18; obligations `C03-8`, `C03-9`, `C05-17`, `C12-2`, `C12-14`, `D7.3-4`, `D7.3-9`).
//!
//! Pure sans-IO core scanned by `cargo xtask lint-seams`.

use std::collections::BTreeMap;

use sp_model::{Cause, Fault, Id};

use crate::entry::{self, Reader, Writer};
use crate::fence_entry::{BarrierKind, BarrierScopeKey, SlotBarrierLedger, SlotBarrierRecord};
use crate::wal::frame::crc32c;

/// Sealed sibling file name inside `gen-<n>/` carrying consumed reservations, cancel fences,
/// slot barriers, and the data-to-control effect pump cursor across cuts, erasures, and snapshots.
pub const RESERVATION_SNAPSHOT_FILE: &str = "reservations.sprl";

/// Format version of `reservations.sprl`.
pub const RESERVATION_SNAPSHOT_VERSION: u32 = 1;

const SNAP_MAGIC: [u8; 4] = *b"SPRL";

fn corrupt() -> Fault {
    Fault::from(Cause::Corrupt)
}

/// Durable data-side record of a consumed quota reservation (`C03-8`, `C12-2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsumedRecord {
    pub reservation_id: Id,
    pub batch_id: Id,
    pub index: u64,
    pub term: u64,
    pub admitted_bytes: u64,
    pub new_series_count: u64,
}

/// Durable data-side record of a committed reservation cancellation fence (`C12-14`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CancelFenceRecord {
    pub reservation_id: Id,
    pub fence_index: u64,
    pub term: u64,
}

/// Consumption effect `(group, index, reservation)` emitted by data-group apply for the leader's
/// effect pump to propose `FinalizeAdmission` to control (`C05-17`, `C12-2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataControlEffect {
    pub group: Id,
    pub slot: u16,
    pub index: u64,
    pub term: u64,
    pub reservation_id: Id,
    pub batch_id: Id,
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub admitted_bytes: u64,
    pub new_series_count: u64,
}

/// Linearizable outcome of owner-group cancellation evidence evaluated at or after a committed
/// `CancelFence` (`C12-14`, `TwoSlotControl.tla`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelEvidenceOutcome {
    /// No batch using `reservation_id` committed before `fence_index` (across snapshot-covered,
    /// live applied, and committed-but-unapplied entries). Safe for control to release & refund.
    FenceWon,
    /// A batch using `reservation_id` committed at `batch_index < fence_index` (and was not
    /// preceded by an earlier cancel fence). Control MUST finalize, NEVER refund.
    BatchWon { batch_id: Id, batch_index: u64 },
}

/// Owner-group linearizable cancellation evidence bound to `(slot, fence_index, read_index)`
/// (`C12-14`, `TwoSlotControl.tla`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CancelEvidence {
    pub reservation_id: Id,
    pub group: Id,
    pub slot: u16,
    pub fence_index: u64,
    pub read_index: u64,
    pub outcome: CancelEvidenceOutcome,
    /// True iff produced from a quorum-confirmed owner-group leader ReadIndex round at
    /// `read_index >= fence_index` evaluating all preceding committed entries (snapshot-covered,
    /// applied, and committed-but-unapplied).
    pub linearizable: bool,
}

/// Errors produced when evaluating owner-group cancellation evidence (`C12-14`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelEvidenceError {
    /// No committed `CancelFence` for this reservation exists at or before `read_index`.
    NoCommittedFence,
    /// The ReadIndex `read_index` is strictly below the committed `fence_index`.
    ReadBeforeFence,
    /// A committed-but-unapplied log entry failed to decode.
    CorruptEntry,
}

/// Evaluates owner-group linearizable cancellation evidence strictly per Amendment `C12-14` and
/// `TwoSlotControl.tla` (`ReadCancelEvidenceLinearizable`):
///
/// 1. Requires a committed `CancelFence { reservation: reservation_id }` at some `fence_index <= read_index`
///    (either already applied in `applied_cancelled` or committed-but-unapplied in `committed_unapplied`).
/// 2. Inspects EVERY preceding committed entry `< fence_index` across ALL three storage regions:
///    - snapshot-covered consumed reservations (`snapshot_consumed`),
///    - live applied consumed reservations (`applied_consumed`),
///    - committed-but-unapplied log entries `(applied_index + 1)..fence_index` (`committed_unapplied`).
/// 3. Returns `BatchWon` if any batch for `reservation_id` committed before `fence_index` without
///    an earlier cancel fence; returns `FenceWon` otherwise.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_cancel_evidence(
    group: Id,
    slot: u16,
    reservation_id: Id,
    read_index: u64,
    snapshot_consumed: &BTreeMap<Id, ConsumedRecord>,
    applied_consumed: &BTreeMap<Id, ConsumedRecord>,
    applied_cancelled: &BTreeMap<Id, CancelFenceRecord>,
    committed_unapplied: &[(u64, u64, Vec<u8>)],
) -> Result<CancelEvidence, CancelEvidenceError> {
    // 1. Locate the earliest committed CancelFence for `reservation_id` at index <= read_index.
    let mut fence_index = applied_cancelled
        .get(&reservation_id)
        .map(|rec| rec.fence_index);
    for (idx, _term, payload) in committed_unapplied {
        if *idx > read_index {
            continue;
        }
        if entry::is_cancel_fence(payload) {
            let cf = entry::decode_cancel_fence(payload)
                .map_err(|_| CancelEvidenceError::CorruptEntry)?;
            if cf.reservation == reservation_id {
                fence_index = Some(match fence_index {
                    Some(prev) => prev.min(*idx),
                    None => *idx,
                });
            }
        }
    }
    let Some(fence_index) = fence_index else {
        return Err(CancelEvidenceError::NoCommittedFence);
    };
    if read_index < fence_index {
        return Err(CancelEvidenceError::ReadBeforeFence);
    }

    // 2. Check snapshot-covered consumed reservations strictly before `fence_index`.
    if let Some(rec) = snapshot_consumed.get(&reservation_id)
        && rec.index < fence_index
    {
        return Ok(CancelEvidence {
            reservation_id,
            group,
            slot,
            fence_index,
            read_index,
            outcome: CancelEvidenceOutcome::BatchWon {
                batch_id: rec.batch_id,
                batch_index: rec.index,
            },
            linearizable: true,
        });
    }

    // 3. Check live applied consumed reservations strictly before `fence_index`.
    if let Some(rec) = applied_consumed.get(&reservation_id)
        && rec.index < fence_index
    {
        return Ok(CancelEvidence {
            reservation_id,
            group,
            slot,
            fence_index,
            read_index,
            outcome: CancelEvidenceOutcome::BatchWon {
                batch_id: rec.batch_id,
                batch_index: rec.index,
            },
            linearizable: true,
        });
    }

    // 4. Scan committed-but-unapplied entries strictly before `fence_index` in ascending index order.
    let mut unapplied_sorted: Vec<&(u64, u64, Vec<u8>)> = committed_unapplied
        .iter()
        .filter(|(idx, _, _)| *idx < fence_index)
        .collect();
    unapplied_sorted.sort_unstable_by_key(|(idx, _, _)| *idx);

    for (idx, _term, payload) in unapplied_sorted {
        if crate::apply::is_raft_internal(payload)
            || crate::deny::is_fence(payload)
            || crate::fence_entry::is_epoch_barrier(payload)
            || crate::fence_entry::is_recording_intent(payload)
        {
            continue;
        }
        if entry::is_cancel_fence(payload) {
            let cf = entry::decode_cancel_fence(payload)
                .map_err(|_| CancelEvidenceError::CorruptEntry)?;
            if cf.reservation == reservation_id {
                // Earlier cancel fence won before any unapplied batch.
                break;
            }
            continue;
        }
        let batch = entry::decode_batch(payload).map_err(|_| CancelEvidenceError::CorruptEntry)?;
        if batch.consumption.reservation_id == reservation_id {
            return Ok(CancelEvidence {
                reservation_id,
                group,
                slot,
                fence_index,
                read_index,
                outcome: CancelEvidenceOutcome::BatchWon {
                    batch_id: batch.batch,
                    batch_index: *idx,
                },
                linearizable: true,
            });
        }
    }

    Ok(CancelEvidence {
        reservation_id,
        group,
        slot,
        fence_index,
        read_index,
        outcome: CancelEvidenceOutcome::FenceWon,
        linearizable: true,
    })
}

/// Data-side reservation consumption & effect ledger held by [`crate::apply::ApplyState`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReservationLedger {
    consumed: BTreeMap<Id, ConsumedRecord>,
    cancelled: BTreeMap<Id, CancelFenceRecord>,
    effects: BTreeMap<u64, DataControlEffect>,
    effect_cursor: u64,
}

impl ReservationLedger {
    pub fn new() -> ReservationLedger {
        ReservationLedger::default()
    }

    pub fn is_consumed(&self, reservation_id: &Id) -> bool {
        self.consumed.contains_key(reservation_id)
    }

    pub fn consumed_record(&self, reservation_id: &Id) -> Option<&ConsumedRecord> {
        self.consumed.get(reservation_id)
    }

    pub fn consumed_map(&self) -> &BTreeMap<Id, ConsumedRecord> {
        &self.consumed
    }

    pub fn is_cancelled(&self, reservation_id: &Id) -> bool {
        self.cancelled.contains_key(reservation_id)
    }

    pub fn cancel_fence(&self, reservation_id: &Id) -> Option<&CancelFenceRecord> {
        self.cancelled.get(reservation_id)
    }

    pub fn cancelled_map(&self) -> &BTreeMap<Id, CancelFenceRecord> {
        &self.cancelled
    }

    pub fn effect_cursor(&self) -> u64 {
        self.effect_cursor
    }

    pub fn set_effect_cursor(&mut self, cursor: u64) {
        self.effect_cursor = self.effect_cursor.max(cursor);
    }

    pub fn record_consumed(&mut self, rec: ConsumedRecord) {
        self.consumed.entry(rec.reservation_id).or_insert(rec);
    }

    pub fn record_cancelled(&mut self, rec: CancelFenceRecord) {
        self.cancelled.entry(rec.reservation_id).or_insert(rec);
    }

    pub fn record_effect(&mut self, effect: DataControlEffect) {
        self.effects.insert(effect.index, effect);
    }

    /// Returns all recorded consumption effects strictly above `after_index`, in ascending index order.
    pub fn effects_above(&self, after_index: u64) -> Vec<DataControlEffect> {
        self.effects
            .range((after_index.saturating_add(1))..)
            .map(|(_, e)| *e)
            .collect()
    }

    /// Merges consumed reservations and cancel fences from a snapshot (`C12-14`, `C12-10`).
    pub fn load_snapshot(&mut self, snap: &ReservationSnapshot) {
        self.effect_cursor = self.effect_cursor.max(snap.effect_cursor);
        for rec in &snap.consumed {
            self.record_consumed(*rec);
        }
        for rec in &snap.cancelled {
            self.record_cancelled(*rec);
        }
    }
}

/// Persistent sealed sibling snapshot (`reservations.sprl`, `"SPRL"` v1 + CRC-32C) preserving
/// data-side consumed reservations, cancel fences, slot epoch barriers, and the effect pump cursor
/// across cuts, erasures, reopens, and snapshot installs (`C12-10`, `C12-14`, `C05-17`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservationSnapshot {
    pub group: Id,
    pub cut: u64,
    pub effect_cursor: u64,
    pub consumed: Vec<ConsumedRecord>,
    pub cancelled: Vec<CancelFenceRecord>,
    pub barriers: Vec<SlotBarrierRecord>,
}

impl ReservationSnapshot {
    /// Captures the current reservation and barrier ledgers at `cut`.
    pub fn capture(
        group: Id,
        cut: u64,
        reservations: &ReservationLedger,
        barriers: &SlotBarrierLedger,
    ) -> ReservationSnapshot {
        ReservationSnapshot {
            group,
            cut,
            effect_cursor: reservations.effect_cursor(),
            consumed: reservations.consumed_map().values().copied().collect(),
            cancelled: reservations.cancelled_map().values().copied().collect(),
            barriers: barriers.records(),
        }
    }

    /// Canonical binary encoding (`"SPRL"` v1, sorted keys, trailing CRC-32C).
    pub fn encode(&self) -> Vec<u8> {
        let mut consumed = self.consumed.clone();
        consumed.sort_unstable_by_key(|r| *r.reservation_id.as_bytes());
        consumed.dedup_by_key(|r| r.reservation_id);

        let mut cancelled = self.cancelled.clone();
        cancelled.sort_unstable_by_key(|r| *r.reservation_id.as_bytes());
        cancelled.dedup_by_key(|r| r.reservation_id);

        let mut barriers = self.barriers.clone();
        barriers.sort_unstable_by_key(|r| r.scope);
        barriers.dedup_by_key(|r| r.scope);

        let mut w = Writer::default();
        w.raw(&SNAP_MAGIC);
        w.u32(RESERVATION_SNAPSHOT_VERSION);
        w.id(&self.group);
        w.u64(self.cut);
        w.u64(self.effect_cursor);
        w.u32(u32::try_from(consumed.len()).unwrap_or(u32::MAX));
        w.u32(u32::try_from(cancelled.len()).unwrap_or(u32::MAX));
        w.u32(u32::try_from(barriers.len()).unwrap_or(u32::MAX));
        for rec in &consumed {
            w.id(&rec.reservation_id);
            w.id(&rec.batch_id);
            w.u64(rec.index);
            w.u64(rec.term);
            w.u64(rec.admitted_bytes);
            w.u64(rec.new_series_count);
        }
        for rec in &cancelled {
            w.id(&rec.reservation_id);
            w.u64(rec.fence_index);
            w.u64(rec.term);
        }
        for rec in &barriers {
            w.id(&rec.scope.org);
            match rec.scope.project {
                Some(p) => {
                    w.u8(1);
                    w.id(&p);
                }
                None => {
                    w.u8(0);
                    w.raw(&[0u8; 16]);
                }
            }
            match rec.scope.source {
                Some(s) => {
                    w.u8(1);
                    w.id(&s);
                }
                None => {
                    w.u8(0);
                    w.raw(&[0u8; 16]);
                }
            }
            w.u64(rec.closing_epoch);
            w.u64(rec.barrier_index);
            w.u8(rec.kind.code());
            w.id(&rec.operation);
        }
        let crc = crc32c(&w.0);
        w.u32(crc);
        w.0
    }

    /// Strict canonical decoder refusing corrupt CRC, wrong version, unsorted/duplicate keys, or
    /// trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<ReservationSnapshot, Fault> {
        // Header (4+4+16+8+8+12 = 52) + CRC (4) = 56 minimum.
        if bytes.len() < 56 {
            return Err(corrupt());
        }
        let (body, tail) = bytes.split_at(bytes.len() - 4);
        let want_crc = u32::from_le_bytes(tail.try_into().map_err(|_| corrupt())?);
        if crc32c(body) != want_crc {
            return Err(corrupt());
        }
        let mut r = Reader::new(body);
        if r.array::<4>()? != SNAP_MAGIC || r.u32()? != RESERVATION_SNAPSHOT_VERSION {
            return Err(corrupt());
        }
        let group = r.id()?;
        let cut = r.u64()?;
        let effect_cursor = r.u64()?;
        let n_consumed = r.u32()? as usize;
        let n_cancelled = r.u32()? as usize;
        let n_barriers = r.u32()? as usize;

        const CONSUMED_W: usize = 16 + 16 + 32; // 64
        const CANCELLED_W: usize = 16 + 16; // 32
        const BARRIER_W: usize = 16 + 17 + 17 + 16 + 1 + 16; // 83
        let needed = n_consumed
            .checked_mul(CONSUMED_W)
            .and_then(|a| a.checked_add(n_cancelled.checked_mul(CANCELLED_W)?))
            .and_then(|a| a.checked_add(n_barriers.checked_mul(BARRIER_W)?))
            .ok_or_else(corrupt)?;
        if needed != r.left() {
            return Err(corrupt());
        }

        let mut consumed = Vec::with_capacity(n_consumed);
        let mut last_c: Option<[u8; 16]> = None;
        for _ in 0..n_consumed {
            let reservation_id = r.id()?;
            let key = *reservation_id.as_bytes();
            if last_c.is_some_and(|prev| prev >= key) {
                return Err(corrupt());
            }
            last_c = Some(key);
            consumed.push(ConsumedRecord {
                reservation_id,
                batch_id: r.id()?,
                index: r.u64()?,
                term: r.u64()?,
                admitted_bytes: r.u64()?,
                new_series_count: r.u64()?,
            });
        }

        let mut cancelled = Vec::with_capacity(n_cancelled);
        let mut last_f: Option<[u8; 16]> = None;
        for _ in 0..n_cancelled {
            let reservation_id = r.id()?;
            let key = *reservation_id.as_bytes();
            if last_f.is_some_and(|prev| prev >= key) {
                return Err(corrupt());
            }
            last_f = Some(key);
            cancelled.push(CancelFenceRecord {
                reservation_id,
                fence_index: r.u64()?,
                term: r.u64()?,
            });
        }

        let mut barriers = Vec::with_capacity(n_barriers);
        let mut last_b: Option<BarrierScopeKey> = None;
        for _ in 0..n_barriers {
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
            let scope = BarrierScopeKey {
                org,
                project,
                source,
            };
            if last_b.is_some_and(|prev| prev >= scope) {
                return Err(corrupt());
            }
            last_b = Some(scope);
            let closing_epoch = r.u64()?;
            let barrier_index = r.u64()?;
            let kind = BarrierKind::from_code(r.u8()?).ok_or_else(corrupt)?;
            let operation = r.id()?;
            barriers.push(SlotBarrierRecord {
                scope,
                closing_epoch,
                barrier_index,
                kind,
                operation,
            });
        }

        if r.left() != 0 {
            return Err(corrupt());
        }
        Ok(ReservationSnapshot {
            group,
            cut,
            effect_cursor,
            consumed,
            cancelled,
            barriers,
        })
    }
}
