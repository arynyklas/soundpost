//! Data-to-control effect pump and control-side per-group high-water mark ledger (`plan2` Task 2.18).
//!
//! Enforces obligations `C05-17` and `C12-2`:
//! * Each data-group leader pumps consumed-reservation effects `(group, index, reservation_id,
//!   batch_id)` to control via `FinalizeAdmission` in strict index order and checkpoints its cursor.
//! * Control stores **one** [`GroupEffectHwmRecord`] per data group (O(1) bytes, completely
//!   independent of history) and applies an effect iff `index > group_high_water_mark` (with
//!   idempotent deduplication by `(reservation_id, batch_id)` under duplicate delivery and crashes
//!   at every pump step).
//!
//! Pure sans-IO core scanned by `cargo xtask lint-seams`.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use sp_model::Id;
use sp_storage::reservation::DataControlEffect;

use crate::command::{Body, Command, CommandError, CommandScope, Precondition, read_id, read_u64};
use crate::table::LedgerTable;

/// Control-side per-group high-water mark record (`C05-17`: ONE record per data group, bytes
/// independent of history).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupEffectHwmRecord {
    pub group: Id,
    pub high_water_index: u64,
    pub version: u64,
}

impl GroupEffectHwmRecord {
    pub fn key_bytes(group: Id) -> Vec<u8> {
        group.as_bytes().to_vec()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32);
        out.extend_from_slice(self.group.as_bytes());
        out.extend_from_slice(&self.high_water_index.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<GroupEffectHwmRecord, CommandError> {
        let mut pos = 0usize;
        let rec = GroupEffectHwmRecord {
            group: read_id(src, &mut pos)?,
            high_water_index: read_u64(src, &mut pos)?,
            version: read_u64(src, &mut pos)?,
        };
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(rec)
    }
}

/// Control-side per-group effect high-water mark ledger behind [`LedgerTable`] (`C05-17`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EffectHwmLedger {
    records: BTreeMap<Id, GroupEffectHwmRecord>,
    bytes_written: u64,
    touched_keys: usize,
}

impl EffectHwmLedger {
    pub fn get(&self, group: Id) -> Option<&GroupEffectHwmRecord> {
        self.records.get(&group)
    }

    pub fn high_water(&self, group: Id) -> u64 {
        self.records.get(&group).map_or(0, |r| r.high_water_index)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Id, &GroupEffectHwmRecord)> {
        self.records.iter()
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    pub(crate) fn put(&mut self, rec: GroupEffectHwmRecord) -> (Vec<u8>, Vec<u8>) {
        let k = GroupEffectHwmRecord::key_bytes(rec.group);
        let v = rec.encode();
        self.records.insert(rec.group, rec);
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn load(&mut self, rec: GroupEffectHwmRecord) {
        self.records.insert(rec.group, rec);
    }
}

impl LedgerTable for EffectHwmLedger {
    const NAME: &'static str = "effect_hwm_ledger";
    const MAX_KEY_BYTES: usize = 16;
    const MAX_VALUE_BYTES: usize = 32;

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
        for (group, rec) in &self.records {
            let v = rec.encode();
            h.update(group.as_bytes());
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}

/// Named crash points in the data-leader [`EffectPump`] lifecycle (`C05-17`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PumpCrashStep {
    /// Crash after data apply recorded the effect, before the pump sends `FinalizeAdmission`.
    BeforeSend,
    /// Crash after `FinalizeAdmission` was sent to control, before control applies it.
    InFlightBeforeControlApply,
    /// Crash after control applied `FinalizeAdmission`, before the data leader persists its checkpoint cursor.
    AfterControlApplyBeforeCheckpoint,
    /// Crash immediately after the data leader persisted its checkpoint cursor.
    AfterCheckpointPersisted,
}

/// Sans-IO data-leader effect pump (`plan2` Task 2.18, `C05-17`):
///
/// Buffers data-side consumption effects `(group, index, reservation_id, batch_id)` in strict
/// ascending log index order, proposes `FinalizeAdmission` to control one at a time in index order,
/// and checkpoints `checkpoint_cursor` only after control acknowledges application.
#[derive(Clone, Debug)]
pub struct EffectPump {
    group: Id,
    slot: u16,
    checkpoint_cursor: u64,
    pending: BTreeMap<u64, DataControlEffect>,
    inflight: Option<DataControlEffect>,
}

impl EffectPump {
    pub fn new(group: Id, slot: u16, persisted_checkpoint: u64) -> EffectPump {
        EffectPump {
            group,
            slot,
            checkpoint_cursor: persisted_checkpoint,
            pending: BTreeMap::new(),
            inflight: None,
        }
    }

    pub fn group(&self) -> Id {
        self.group
    }

    pub fn slot(&self) -> u16 {
        self.slot
    }

    pub fn checkpoint_cursor(&self) -> u64 {
        self.checkpoint_cursor
    }

    pub fn inflight(&self) -> Option<&DataControlEffect> {
        self.inflight.as_ref()
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Enqueues a newly applied data-group consumption effect (ignoring effects already at or below
    /// `checkpoint_cursor`).
    pub fn enqueue(&mut self, effect: DataControlEffect) {
        if effect.group != self.group || effect.index <= self.checkpoint_cursor {
            return;
        }
        self.pending.insert(effect.index, effect);
    }

    /// Pops and returns the next `FinalizeAdmission` control command in strict index order,
    /// marking it in-flight until [`Self::on_control_acked`] or [`Self::on_send_failed`].
    pub fn next_command(
        &mut self,
        command_id: Id,
        issued_at_ns: i64,
    ) -> Option<(DataControlEffect, Command)> {
        if self.inflight.is_some() {
            return None;
        }
        let (&first_idx, _) = self.pending.iter().next()?;
        let eff = self.pending.remove(&first_idx)?;
        self.inflight = Some(eff);
        let cmd = finalize_command_for(command_id, issued_at_ns, &eff);
        Some((eff, cmd))
    }

    /// Returns a retry `FinalizeAdmission` command for the currently in-flight effect (e.g.
    /// duplicate delivery or leader-call retry) using the SAME deterministic command or new command ID.
    pub fn retry_inflight(&self, command_id: Id, issued_at_ns: i64) -> Option<Command> {
        let eff = self.inflight.as_ref()?;
        Some(finalize_command_for(command_id, issued_at_ns, eff))
    }

    /// Re-queues the in-flight effect after a transient transport/leader failure without advancing
    /// `checkpoint_cursor`.
    pub fn on_send_failed(&mut self) {
        if let Some(eff) = self.inflight.take() {
            self.pending.insert(eff.index, eff);
        }
    }

    /// Advances `checkpoint_cursor` once control acknowledged application of `index` (caller must
    /// persist `checkpoint_cursor` to `MetaStore::set_effect_cursor`).
    pub fn on_control_acked(&mut self, index: u64) -> u64 {
        if self.inflight.is_some_and(|e| e.index == index) {
            self.inflight = None;
        }
        self.checkpoint_cursor = self.checkpoint_cursor.max(index);
        self.pending.retain(|&idx, _| idx > self.checkpoint_cursor);
        self.checkpoint_cursor
    }

    /// Simulates a crash/restart or leader failover: clears volatile in-flight state, restores
    /// `persisted_checkpoint`, and reloads all applied effects strictly above `persisted_checkpoint`.
    pub fn recover_from_applied(
        group: Id,
        slot: u16,
        persisted_checkpoint: u64,
        applied_effects: &[DataControlEffect],
    ) -> EffectPump {
        let mut pump = EffectPump::new(group, slot, persisted_checkpoint);
        for eff in applied_effects {
            pump.enqueue(*eff);
        }
        pump
    }
}

/// Builds the deterministic `FinalizeAdmission` control command for `eff`.
pub fn finalize_command_for(command_id: Id, issued_at_ns: i64, eff: &DataControlEffect) -> Command {
    Command {
        id: command_id,
        issued_at_ns,
        scope: CommandScope::OrgScoped { org: eff.org },
        precondition: Precondition::None,
        body: Body::FinalizeAdmission {
            group: eff.group,
            slot: eff.slot,
            index: eff.index,
            reservation_id: eff.reservation_id,
            batch_id: eff.batch_id,
            org: eff.org,
        },
    }
}
