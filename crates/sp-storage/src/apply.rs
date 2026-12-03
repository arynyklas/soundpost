//! Apply: the deterministic, ordered application of committed entries (design section 7.1; ingestion protocol v1,
//! "Fixed routing and atomic apply"; decision D110).
//!
//! An entry is applied against the state at its position in the one total order of the group, never against a stale
//! view (row `D6-16`): the dedup identity, the equal-time collapse of metric samples and the conflict check are all
//! decided here, **again** at apply, not only in a router preflight. The outcome of each entry is one of:
//!
//! * admitted: its rows join the window and its receipt is stored with the applied cut in one metadata transaction;
//! * a replay of an applied batch (same identity and same content): answered with the original receipt, nothing stored;
//! * rejected as a conflict (same identity, changed content; or a metric sample that conflicts with a stored one): an
//!   ordered durable rejection, nothing stored but the applied cut;
//! * rejected as invalid (a batch that breaks the shape or the routing the store requires): likewise.
//!
//! **An entry is decided once.** [`ApplyState::run`] decides the entries of a cohort and returns, with the receipts, the
//! terminal outcome of every entry ([`meta::Outcome`]: how it was decided, the WAL frame, the records that became rows,
//! the receipt it was answered with); the metadata transaction that commits the applied cut stores them all, so
//! "apply committed" means exactly that. What an open does with entries the store applied before ([`ApplyState::restore`])
//! is to read those outcomes back and rebuild the window and the series state from them: it decides nothing again, which
//! is what a later change of the state (an identity reused after its window, a cut that sealed the original) could
//! otherwise turn into another outcome. Entries the store never applied are decided by `run`, in log order, from the same
//! start state, which is what lets an open rebuild a damaged or rolled-back metadata file from the certified WAL
//! (ruling R-20).
//!
//! Time never enters it: the expiry of an old receipt is judged against the admission time the entry itself carries.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use sp_durablefs::Member;
use sp_model::{
    Cause, Cursor, Fault, Id, InvalidReason, NormalizedBatch, Payload, Receipt, Record, SIGNALS,
    Signal, Value,
};

use crate::deny::{self, DeletePredicate, DenySet};
use crate::entry::{self, decode_batch};
use crate::fence_entry::{self, SlotBarrierLedger, SlotBarrierRecord};
use crate::meta::{
    self, Deny, DenyKey, OrgEpoch, OutcomeKind, ReceiptKey, Snapshot, Tombstone, TombstoneKey, Tx,
};
use crate::receipt;
use crate::reservation::{
    CancelFenceRecord, ConsumedRecord, DataControlEffect, ReservationLedger, ReservationSnapshot,
};
use crate::segment::index_key;
use crate::wal::Locator;
use crate::window::Row;

/// A committed entry the owner hands to the apply: its place in the log and its payload.
#[derive(Clone, Debug)]
pub struct EntryRef {
    pub index: u64,
    pub term: u64,
    pub locator: Locator,
    pub payload: Arc<Vec<u8>>,
}

/// Magic prefix for a Raft `ConfChangeV2` entry stored inside the group's single WAL.
pub const RAFT_CONF_CHANGE_MAGIC: &[u8; 4] = b"SPCC";

/// Wraps raw protobuf `ConfChangeV2` bytes for storage inside the single data-group WAL.
pub fn encode_conf_change_entry(raw_cc: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(RAFT_CONF_CHANGE_MAGIC.len() + raw_cc.len());
    out.extend_from_slice(RAFT_CONF_CHANGE_MAGIC);
    out.extend_from_slice(raw_cc);
    out
}

/// Extracts raw protobuf `ConfChangeV2` bytes if `payload` carries [`RAFT_CONF_CHANGE_MAGIC`].
pub fn decode_conf_change_entry(payload: &[u8]) -> Option<&[u8]> {
    payload.strip_prefix(RAFT_CONF_CHANGE_MAGIC)
}

/// Whether `payload` is a Raft-internal log entry (empty leader no-op or `ConfChangeV2`).
pub fn is_raft_internal(payload: &[u8]) -> bool {
    payload.is_empty() || payload.starts_with(RAFT_CONF_CHANGE_MAGIC)
}

/// The outcome of applying one entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryOutcome {
    /// Admitted, or a replay of an applied batch: the (original) receipt.
    Admitted(Receipt),
    /// An ordered durable rejection.
    Rejected(Cause),
    /// A Raft-internal entry (leader no-op or membership change): no client receipt or rows.
    NoOp,
}

/// What applying a cohort produced, to be installed only after its metadata transaction committed.
#[derive(Debug)]
pub struct Staged {
    /// The index of the last entry of the cohort.
    pub cut: u64,
    pub term: u64,
    pub results: Vec<(u64, EntryOutcome)>,
    /// The rows of the admitted entries above the sealed cut.
    pub rows: Vec<Row>,
    /// The receipts to store.
    pub receipts: Vec<(ReceiptKey, meta::Receipt)>,
    /// The terminal outcome of every entry of the cohort, to store in the same transaction (empty when the entries were
    /// restored from outcomes the store already holds).
    pub outcomes: Vec<(u64, meta::Outcome)>,
    /// The highest admission time of the batches of the cohort: the log's own clock, with which a cut judges which
    /// receipts are past their dedup window for good.
    pub admitted_ns: u64,
    /// The deny set after the cohort, when the cohort held a fence: the owner publishes it in the step that learns of the
    /// commit.
    pub deny: Option<Arc<DenySet>>,
    /// Data-to-control consumption effects emitted by admitted batches of this cohort (`C05-17`).
    pub effects: Vec<DataControlEffect>,
    series: Vec<(Vec<u8>, (u8, u64))>,
    consumed: Vec<ConsumedRecord>,
    cancel_fences: Vec<CancelFenceRecord>,
    barriers: Vec<SlotBarrierRecord>,
    fields: Vec<((Id, Id), Vec<u8>)>,
}

/// The series identity prefix of a metric sample index key (`org || project || kind || owner_key`),
/// obtained by stripping the trailing 8-byte big-endian timestamp.
fn series_prefix(sample_key: &[u8]) -> &[u8] {
    &sample_key[..sample_key.len().saturating_sub(8)]
}

/// The tag and bits of a metric sample: its type and its exact value.
fn sample_of(value: Value) -> (u8, u64) {
    match value {
        Value::Float { bits } => (1, bits),
        Value::Count(n) => (2, n),
    }
}

/// The corrupt fault: the store and the log do not describe one history.
fn corrupt() -> Fault {
    Fault::from(Cause::Corrupt)
}

/// The receipt a fence is answered with: the cursor of its entry, no hash, no deadlines. It is never stored in the
/// receipt table (a fence has no identity to replay).
fn fence_receipt(group: Id, index: u64) -> meta::Receipt {
    meta::Receipt {
        hash: [0u8; 32],
        cursor: Cursor { group, index },
        retain_until_ns: 0,
        signal_deadlines: [0u64; SIGNALS],
        dedup_until_ns: 0,
    }
}

/// The row of record `ordinal` of the batch of `entry`.
fn row_of(entry: &EntryRef, batch: &NormalizedBatch, record: &Record, ordinal: usize) -> Row {
    Row {
        org: batch.org,
        project: batch.project,
        kind: record.kind,
        owner_key: Arc::from(&record.owner_key[..]),
        time_ns: record.time_ns,
        index: entry.index,
        batch: batch.batch,
        source: batch.source,
        source_class: batch.source_class,
        locator: entry.locator,
        record: u16::try_from(ordinal).unwrap_or(u16::MAX),
    }
}

/// What a stored outcome stands for, for the batch `batch`.
fn entry_outcome(stored: &meta::Outcome, batch: Id) -> Result<EntryOutcome, Fault> {
    Ok(match stored.kind {
        OutcomeKind::Admitted | OutcomeKind::Replayed | OutcomeKind::Fenced => {
            let Some(held) = stored.receipt else {
                return Err(corrupt());
            };
            EntryOutcome::Admitted(receipt::from_stored(batch, &held))
        }
        OutcomeKind::Conflict => EntryOutcome::Rejected(Cause::Conflict),
        OutcomeKind::InvalidRoute => EntryOutcome::Rejected(Cause::Invalid(InvalidReason::Route)),
        OutcomeKind::InvalidBatch => EntryOutcome::Rejected(Cause::Invalid(InvalidReason::Batch)),
        OutcomeKind::Denied => EntryOutcome::Rejected(Cause::Forbidden),
        OutcomeKind::NoOp => EntryOutcome::NoOp,
    })
}

/// The state apply decides against: the series of metric samples (the equal-time rule) of the window and of the sealed
/// segments, and the cut below which rows are already sealed.
#[derive(Debug)]
pub struct ApplyState {
    pub group: Id,
    pub generation: u64,
    sealed_cut: u64,
    series: BTreeMap<Vec<u8>, (u8, u64)>,
    known_series: BTreeMap<Vec<u8>, usize>,
    known_fields: BTreeMap<(Id, Id), BTreeSet<Vec<u8>>>,
    reservations: ReservationLedger,
    barriers: SlotBarrierLedger,
    enforce_reservations: bool,
    project_series_caps: BTreeMap<(Id, Id), u64>,
    project_field_caps: BTreeMap<(Id, Id), u64>,
    deny: Arc<DenySet>,
}

impl ApplyState {
    pub fn new(group: Id, generation: u64) -> ApplyState {
        ApplyState {
            group,
            generation,
            sealed_cut: 0,
            series: BTreeMap::new(),
            known_series: BTreeMap::new(),
            known_fields: BTreeMap::new(),
            reservations: ReservationLedger::new(),
            barriers: SlotBarrierLedger::new(),
            enforce_reservations: false,
            project_series_caps: BTreeMap::new(),
            project_field_caps: BTreeMap::new(),
            deny: Arc::new(DenySet::default()),
        }
    }

    /// Enables strict single-use quota reservation consumption enforcement and durable
    /// `consumed_reservations` persistence at ordered apply (`C03-8`, `C12-2`).
    pub fn set_enforce_reservations(&mut self, enforce: bool) {
        self.enforce_reservations = enforce;
    }

    /// Whether strict single-use quota reservation consumption enforcement is enabled.
    pub fn enforce_reservations(&self) -> bool {
        self.enforce_reservations
    }

    /// Configures deterministic per-project metric series and field cardinality caps enforced
    /// at ordered apply (`D7.3-4`, `D7.3-9`).
    pub fn set_project_caps(
        &mut self,
        org: Id,
        project: Id,
        series_cap: Option<u64>,
        field_cap: Option<u64>,
    ) {
        match series_cap {
            Some(c) => {
                self.project_series_caps.insert((org, project), c);
            }
            None => {
                self.project_series_caps.remove(&(org, project));
            }
        }
        match field_cap {
            Some(c) => {
                self.project_field_caps.insert((org, project), c);
            }
            None => {
                self.project_field_caps.remove(&(org, project));
            }
        }
    }

    /// Returns the number of canonical metric series currently indexed for `(org, project)`.
    pub fn project_series_count(&self, org: Id, project: Id) -> usize {
        let mut prefix = Vec::with_capacity(33);
        prefix.extend_from_slice(org.as_bytes());
        prefix.extend_from_slice(project.as_bytes());
        prefix.push(Signal::Metric.code());
        self.known_series
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .count()
    }

    /// Returns the number of distinct field keys currently indexed for `(org, project)`.
    pub fn project_field_count(&self, org: Id, project: Id) -> usize {
        self.known_fields
            .get(&(org, project))
            .map_or(0, BTreeSet::len)
    }

    /// Read-only view of the data-side reservation consumption & effect ledger.
    pub fn reservations(&self) -> &ReservationLedger {
        &self.reservations
    }

    /// Mutable view of the data-side reservation consumption & effect ledger (e.g. effect cursor).
    pub fn reservations_mut(&mut self) -> &mut ReservationLedger {
        &mut self.reservations
    }

    /// Read-only view of the data-slot epoch barrier ledger.
    pub fn barriers(&self) -> &SlotBarrierLedger {
        &self.barriers
    }

    /// Captures a persistent `reservations.sprl` snapshot at `cut`.
    pub fn capture_reservation_snapshot(&self, cut: u64) -> ReservationSnapshot {
        ReservationSnapshot::capture(self.group, cut, &self.reservations, &self.barriers)
    }

    /// Restores reservation and barrier ledgers from a `reservations.sprl` snapshot (`C12-10`, `C12-14`).
    pub fn load_reservation_snapshot(&mut self, snap: &ReservationSnapshot) {
        self.reservations.load_snapshot(snap);
        for rec in &snap.barriers {
            self.barriers.load(*rec);
        }
    }

    /// Loads a persisted consumed reservation record (used on open).
    pub(crate) fn load_consumed_reservation(&mut self, rec: ConsumedRecord) {
        self.reservations.record_consumed(rec);
    }

    /// Loads a persisted cancellation fence record (used on open).
    pub(crate) fn load_cancel_fence(&mut self, rec: CancelFenceRecord) {
        self.reservations.record_cancelled(rec);
    }

    /// Loads a persisted slot epoch barrier record (used on open).
    pub(crate) fn load_slot_barrier(&mut self, rec: SlotBarrierRecord) {
        self.barriers.load(rec);
    }

    /// The cut the sealed segments cover: rows of entries at or below it are not added to the window.
    pub fn sealed_cut(&self) -> u64 {
        self.sealed_cut
    }

    /// Records a sealed row's metric sample in the series state (an open loads the sealed segments with it).
    pub fn load_sample(&mut self, key: Vec<u8>, sample: (u8, u64)) {
        let prefix = series_prefix(&key).to_vec();
        if self.series.insert(key, sample).is_none() {
            *self.known_series.entry(prefix).or_insert(0) += 1;
        }
    }

    /// Loads the fences the metadata store holds (an open does, before it replays the entries above its applied cut).
    pub(crate) fn load_deny(&mut self, set: DenySet) {
        self.deny = Arc::new(set);
    }

    /// The deny set as of the last entry applied.
    pub(crate) fn deny_set(&self) -> Arc<DenySet> {
        self.deny.clone()
    }

    /// The series key and sample of a stored metric record.
    pub fn sample_key(
        org: &Id,
        project: &Id,
        owner_key: &[u8],
        time_ns: i64,
        value: Value,
    ) -> (Vec<u8>, (u8, u64)) {
        (
            index_key(org, project, Signal::Metric, owner_key, time_ns),
            sample_of(value),
        )
    }

    /// Declares that the sealed segments cover the entries up to `cut`.
    pub fn set_sealed_cut(&mut self, cut: u64) {
        self.sealed_cut = cut;
    }

    /// Forgets the metric samples an erasure removed (the series state is that of the rows that exist): a later write
    /// over the same series and time is decided against what is stored, not against a row that was erased.
    pub(crate) fn forget(&mut self, keys: &[Vec<u8>]) {
        for key in keys {
            if self.series.remove(key).is_some() {
                let prefix = series_prefix(key);
                if let Some(count) = self.known_series.get_mut(prefix) {
                    *count -= 1;
                    if *count == 0 {
                        self.known_series.remove(prefix);
                    }
                }
            }
        }
    }

    /// Decides `entries` (contiguous, in log order, never applied before) against the current state and the receipts
    /// `tx` holds; nothing is changed until [`ApplyState::install`] and the metadata transaction commit. An entry whose
    /// payload does not decode is `corrupt` (the log is certified, so it is damage, not input), and so is a receipt in
    /// the store that an entry of the log not yet applied would have written: the whole apply fails.
    pub fn run(&self, tx: &mut Tx<'_>, entries: &[EntryRef]) -> Result<Staged, Fault> {
        let mut staged_series: BTreeMap<Vec<u8>, (u8, u64)> = BTreeMap::new();
        let mut staged_known_series: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut staged_fields: BTreeMap<(Id, Id), BTreeSet<Vec<u8>>> = BTreeMap::new();
        let mut staged_consumed: BTreeMap<Id, ConsumedRecord> = BTreeMap::new();
        let mut staged_cancelled: BTreeMap<Id, CancelFenceRecord> = BTreeMap::new();
        let mut staged_barriers = self.barriers.clone();
        let mut new_barriers: Vec<SlotBarrierRecord> = Vec::new();
        let mut staged_effects: Vec<DataControlEffect> = Vec::new();
        let mut staged_receipts: BTreeMap<ReceiptKey, meta::Receipt> = BTreeMap::new();
        let mut results = Vec::with_capacity(entries.len());
        let mut outcomes = Vec::with_capacity(entries.len());
        let mut rows = Vec::new();
        let mut admitted_ns = 0u64;
        let mut receipts = Vec::new();
        let mut current = self.deny.clone();
        let mut fenced = false;
        for entry in entries {
            if is_raft_internal(&entry.payload) {
                let decided = meta::Outcome::new(
                    OutcomeKind::NoOp,
                    entry.locator.segment,
                    entry.locator.offset,
                    entry.locator.term,
                    None,
                )?;
                results.push((entry.index, EntryOutcome::NoOp));
                outcomes.push((entry.index, decided));
                continue;
            }
            if entry::is_cancel_fence(&entry.payload) {
                let cancel = entry::decode_cancel_fence(&entry.payload)?;
                let rec = CancelFenceRecord {
                    reservation_id: cancel.reservation,
                    fence_index: entry.index,
                    term: entry.term,
                };
                if !self.reservations.is_cancelled(&cancel.reservation)
                    && !staged_cancelled.contains_key(&cancel.reservation)
                {
                    tx.put_cancel_fence(&rec)?;
                    staged_cancelled.insert(cancel.reservation, rec);
                }
                let decided = meta::Outcome::new(
                    OutcomeKind::Fenced,
                    entry.locator.segment,
                    entry.locator.offset,
                    entry.locator.term,
                    Some(fence_receipt(self.group, entry.index)),
                )?;
                results.push((entry.index, entry_outcome(&decided, cancel.reservation)?));
                outcomes.push((entry.index, decided));
                continue;
            }
            if fence_entry::is_epoch_barrier(&entry.payload) {
                let barrier = fence_entry::decode_epoch_barrier(&entry.payload)?;
                let (rec, answer) = staged_barriers.record(&barrier, entry.index);
                tx.put_slot_barrier(&rec)?;
                new_barriers.push(rec);
                if barrier.project.is_none() && barrier.source.is_none() {
                    let next_epoch = barrier.closing_epoch.saturating_add(1);
                    let held = tx.org_epoch(&barrier.org)?;
                    if held.is_none_or(|h| h.epoch < next_epoch) {
                        tx.put_org_epoch(
                            &barrier.org,
                            &OrgEpoch {
                                epoch: next_epoch,
                                fence_index: entry.index,
                            },
                        )?;
                        current = Arc::new(current.with_org_epoch(barrier.org, next_epoch));
                        fenced = true;
                    }
                }
                let decided = meta::Outcome::new(
                    OutcomeKind::Fenced,
                    entry.locator.segment,
                    entry.locator.offset,
                    entry.locator.term,
                    Some(fence_receipt(self.group, answer)),
                )?;
                results.push((entry.index, entry_outcome(&decided, barrier.operation)?));
                outcomes.push((entry.index, decided));
                continue;
            }
            if fence_entry::is_recording_intent(&entry.payload) {
                let intent = fence_entry::decode_recording_intent(&entry.payload)?;
                let frame = (
                    entry.locator.segment,
                    entry.locator.offset,
                    entry.locator.term,
                );
                let stale = staged_barriers.rejects_epoch(
                    intent.org,
                    Some(intent.project),
                    intent.source,
                    intent.policy_epoch,
                ) || current
                    .org_epoch(intent.org)
                    .is_some_and(|e| intent.policy_epoch < e)
                    || current.denies_project(intent.org, intent.project);
                let decided = if stale {
                    meta::Outcome::new(OutcomeKind::Denied, frame.0, frame.1, frame.2, None)?
                } else {
                    meta::Outcome::new(
                        OutcomeKind::Fenced,
                        frame.0,
                        frame.1,
                        frame.2,
                        Some(fence_receipt(self.group, entry.index)),
                    )?
                };
                results.push((entry.index, entry_outcome(&decided, intent.intent_id)?));
                outcomes.push((entry.index, decided));
                continue;
            }
            if deny::is_fence(&entry.payload) {
                let fence = deny::decode_fence(&entry.payload)?;
                // a fence already in force (a retry, a periodic checkpoint, a replay of the log) writes nothing, publishes
                // nothing and is answered with the cursor of the fence that put it in force (row `D12-14`)
                let mut answer = entry.index;
                if let Some(original) = current.in_force(&fence) {
                    answer = original;
                } else {
                    // the organization's high-water mark of the policy epoch is a row of the `org_epochs` table, a key space
                    // of its own that no project or retirement key can equal: it only goes up (and is written only when it
                    // does), so it survives a reopen and the removal of the fences it came from
                    let held = tx.org_epoch(&fence.org)?;
                    if held.is_none_or(|held| held.epoch < fence.epoch) {
                        tx.put_org_epoch(
                            &fence.org,
                            &OrgEpoch {
                                epoch: fence.epoch,
                                fence_index: entry.index,
                            },
                        )?;
                    }
                    for predicate in &fence.predicates {
                        // a predicate that is in force keeps the fence that put it there
                        if current
                            .predicate_in_force(fence.org, fence.epoch, predicate)
                            .is_some()
                        {
                            continue;
                        }
                        match *predicate {
                            DeletePredicate::Project { project } => {
                                let key = DenyKey {
                                    org: fence.org,
                                    project,
                                };
                                // a fence of an older capability never lowers the epoch a project was retired at
                                let held = tx.deny(&key)?.map_or(0, |d| d.generation);
                                tx.put_deny(
                                    &key,
                                    &Deny {
                                        generation: held.max(fence.epoch),
                                        fence_index: entry.index,
                                    },
                                )?;
                            }
                            DeletePredicate::Range {
                                project,
                                signal,
                                start_ns,
                                end_ns,
                            } => {
                                let key = TombstoneKey::new(
                                    fence.org,
                                    project,
                                    signal,
                                    deny::bias(start_ns),
                                    fence.operation,
                                );
                                let held = tx.tombstone(&key)?;
                                tx.put_tombstone(
                                    &key,
                                    &Tombstone {
                                        end_ns: held
                                            .map_or(0, |t| t.end_ns)
                                            .max(deny::bias(end_ns)),
                                        epoch: held.map_or(0, |t| t.epoch).max(fence.epoch),
                                        fence_index: entry.index,
                                    },
                                )?;
                            }
                        }
                    }
                    current = Arc::new(current.with_fence(&fence, entry.index));
                    fenced = true;
                }
                let decided = meta::Outcome::new(
                    OutcomeKind::Fenced,
                    entry.locator.segment,
                    entry.locator.offset,
                    entry.locator.term,
                    Some(fence_receipt(self.group, answer)),
                )?;
                results.push((entry.index, entry_outcome(&decided, fence.operation)?));
                outcomes.push((entry.index, decided));
                continue;
            }
            let batch = decode_batch(&entry.payload)?;
            admitted_ns = admitted_ns.max(batch.admitted_ns);
            let frame = (
                entry.locator.segment,
                entry.locator.offset,
                entry.locator.term,
            );
            let rejected =
                |kind: OutcomeKind| meta::Outcome::new(kind, frame.0, frame.1, frame.2, None);
            let decided = 'entry: {
                if let Err(fault) = batch.validate() {
                    break 'entry rejected(if fault.detail() == "route" {
                        OutcomeKind::InvalidRoute
                    } else {
                        OutcomeKind::InvalidBatch
                    })?;
                }
                let key = receipt::identity(&batch)?;
                let stored = match staged_receipts.get(&key) {
                    Some(stored) => Some(*stored),
                    None => tx.receipt(&key)?,
                };
                if let Some(stored) = stored {
                    // only an entry of the log before this one can have admitted the identity
                    if stored.cursor.index >= entry.index {
                        return Err(corrupt());
                    }
                    if receipt::is_live(stored.dedup_until_ns, batch.admitted_ns) {
                        if stored.hash == *batch.hash.as_bytes() {
                            // a replay of an applied batch: the original receipt, unchanged
                            break 'entry meta::Outcome::new(
                                OutcomeKind::Replayed,
                                frame.0,
                                frame.1,
                                frame.2,
                                Some(stored),
                            )?;
                        }
                        // the same identity with changed content: an ordered durable rejection
                        break 'entry rejected(OutcomeKind::Conflict)?;
                    }
                }
                // a reservation cancellation fence ordered before this batch rejects its token durably (`D6-18`, `C12-14`)
                if self
                    .reservations
                    .is_cancelled(&batch.consumption.reservation_id)
                    || staged_cancelled.contains_key(&batch.consumption.reservation_id)
                {
                    break 'entry rejected(OutcomeKind::Denied)?;
                }
                // single-use reservation consumption check (`C03-8`, `C12-2`): a reservation consumed by
                // another batch cannot be consumed a second time.
                if self.enforce_reservations
                    && (self
                        .reservations
                        .is_consumed(&batch.consumption.reservation_id)
                        || staged_consumed.contains_key(&batch.consumption.reservation_id))
                {
                    break 'entry rejected(OutcomeKind::Denied)?;
                }
                // a fence or epoch barrier ordered before this batch denies what it covers (`C12-8`, `D12-4`)
                if current.rejects(&batch)
                    || staged_barriers.rejects_epoch(
                        batch.org,
                        Some(batch.project),
                        Some(batch.source),
                        batch.policy_epoch,
                    )
                {
                    break 'entry rejected(OutcomeKind::Denied)?;
                }
                // stateful consumption verification at ordered apply: unseen metric series introduced by this batch
                // cannot exceed `consumption.new_series_count` (mismatch is applied-rejected, never WAL corruption)
                let mut unseen_series: BTreeSet<Vec<u8>> = BTreeSet::new();
                let mut unseen_fields: BTreeSet<Vec<u8>> = BTreeSet::new();
                let proj_key = (batch.org, batch.project);
                let existing_fields = self.known_fields.get(&proj_key);
                let staged_proj_fields = staged_fields.get(&proj_key);
                for record in &batch.records {
                    if record.kind == Signal::Metric {
                        let k = index_key(
                            &batch.org,
                            &batch.project,
                            Signal::Metric,
                            &record.owner_key,
                            record.time_ns,
                        );
                        let prefix = series_prefix(&k);
                        if !self.known_series.contains_key(prefix)
                            && !staged_known_series.contains(prefix)
                        {
                            unseen_series.insert(prefix.to_vec());
                        }
                    }
                    let mut fk = Vec::with_capacity(1 + record.owner_key.len());
                    fk.push(record.kind.code());
                    fk.extend_from_slice(&record.owner_key);
                    if existing_fields.is_none_or(|s| !s.contains(&fk))
                        && staged_proj_fields.is_none_or(|s| !s.contains(&fk))
                    {
                        unseen_fields.insert(fk);
                    }
                }
                if (unseen_series.len() as u64) > batch.consumption.new_series_count {
                    break 'entry rejected(OutcomeKind::InvalidBatch)?;
                }
                // Deterministic per-project series and field cardinality cap enforcement (`D7.3-4`, `D7.3-9`):
                // new series/fields above the cap are rejected explicitly before ACK without growing any index.
                if let Some(&cap) = self.project_series_caps.get(&proj_key) {
                    let mut proj_prefix = Vec::with_capacity(33);
                    proj_prefix.extend_from_slice(batch.org.as_bytes());
                    proj_prefix.extend_from_slice(batch.project.as_bytes());
                    proj_prefix.push(Signal::Metric.code());
                    let staged_proj_series = staged_known_series
                        .iter()
                        .filter(|k| k.starts_with(&proj_prefix))
                        .count();
                    let cur_series =
                        self.project_series_count(batch.org, batch.project) + staged_proj_series;
                    if (cur_series as u64).saturating_add(unseen_series.len() as u64) > cap {
                        break 'entry rejected(OutcomeKind::Denied)?;
                    }
                }
                if let Some(&cap) = self.project_field_caps.get(&proj_key) {
                    let cur_fields = existing_fields.map_or(0, BTreeSet::len)
                        + staged_proj_fields.map_or(0, BTreeSet::len);
                    if (cur_fields as u64).saturating_add(unseen_fields.len() as u64) > cap {
                        break 'entry rejected(OutcomeKind::Denied)?;
                    }
                }
                let admitted_receipt = receipt::to_stored(&receipt::build(
                    &batch,
                    Cursor {
                        group: self.group,
                        index: entry.index,
                    },
                ));
                let mut admitted = meta::Outcome::new(
                    OutcomeKind::Admitted,
                    frame.0,
                    frame.1,
                    frame.2,
                    Some(admitted_receipt),
                )?;
                // the equal-time rule, against the state at this position of the order
                let mut entry_series: BTreeMap<Vec<u8>, (u8, u64)> = BTreeMap::new();
                let mut entry_rows = Vec::new();
                for (ordinal, record) in batch.records.iter().enumerate() {
                    if let Payload::Sample(value) = record.payload {
                        let sample = sample_of(value);
                        let k = index_key(
                            &batch.org,
                            &batch.project,
                            Signal::Metric,
                            &record.owner_key,
                            record.time_ns,
                        );
                        let known = entry_series
                            .get(&k)
                            .or_else(|| staged_series.get(&k))
                            .or_else(|| self.series.get(&k));
                        match known {
                            // identical type and value: the duplicate collapses, no second row
                            Some(known) if *known == sample => continue,
                            Some(_) => break 'entry rejected(OutcomeKind::Conflict)?,
                            None => {
                                entry_series.insert(k, sample);
                            }
                        }
                    }
                    admitted.mark_row(ordinal);
                    entry_rows.push(row_of(entry, &batch, record, ordinal));
                }
                staged_known_series.extend(unseen_series);
                staged_series.extend(entry_series);
                if !unseen_fields.is_empty() {
                    staged_fields
                        .entry(proj_key)
                        .or_default()
                        .extend(unseen_fields);
                }
                if entry.index > self.sealed_cut {
                    rows.extend(entry_rows);
                }
                staged_receipts.insert(key, admitted_receipt);
                receipts.push((key, admitted_receipt));
                let consumed_rec = ConsumedRecord {
                    reservation_id: batch.consumption.reservation_id,
                    batch_id: batch.batch,
                    index: entry.index,
                    term: entry.term,
                    admitted_bytes: batch.consumption.admitted_bytes,
                    new_series_count: batch.consumption.new_series_count,
                };
                if self.enforce_reservations {
                    tx.put_consumed_reservation(&consumed_rec)?;
                }
                staged_consumed
                    .entry(consumed_rec.reservation_id)
                    .or_insert(consumed_rec);
                staged_effects.push(DataControlEffect {
                    group: self.group,
                    slot: batch.slot.get(),
                    index: entry.index,
                    term: entry.term,
                    reservation_id: batch.consumption.reservation_id,
                    batch_id: batch.batch,
                    org: batch.org,
                    project: batch.project,
                    source: batch.source,
                    admitted_bytes: batch.consumption.admitted_bytes,
                    new_series_count: batch.consumption.new_series_count,
                });
                admitted
            };
            results.push((entry.index, entry_outcome(&decided, batch.batch)?));
            outcomes.push((entry.index, decided));
        }
        let last = entries.last();
        let flat_fields: Vec<((Id, Id), Vec<u8>)> = staged_fields
            .into_iter()
            .flat_map(|(pk, set)| set.into_iter().map(move |fk| (pk, fk)))
            .collect();
        Ok(Staged {
            cut: last.map_or(0, |e| e.index),
            term: last.map_or(0, |e| e.term),
            results,
            rows,
            receipts,
            outcomes,
            effects: staged_effects,
            series: staged_series.into_iter().collect(),
            consumed: staged_consumed.into_values().collect(),
            cancel_fences: staged_cancelled.into_values().collect(),
            barriers: new_barriers,
            fields: flat_fields,
            admitted_ns,
            deny: fenced.then_some(current),
        })
    }

    /// Serves `entries` (contiguous, in log order, above the cut of the live generation) that the store applied before:
    /// each is given the outcome the store holds for it, and the window rows and the series samples of the admitted ones
    /// are rebuilt from the records that outcome says became rows. Nothing is decided again. The store must hold what
    /// its outcomes say (the WAL frame the entry is in, the receipt an admission derives, the receipt of the identity or
    /// of a later admission of it): anything else is `corrupt`, and the open refuses.
    pub fn restore<M>(&self, store: &Snapshot<M>, entries: &[EntryRef]) -> Result<Staged, Fault>
    where
        M: Member + Send + 'static,
        M::File: Send + 'static,
    {
        let mut staged_series: BTreeMap<Vec<u8>, (u8, u64)> = BTreeMap::new();
        let mut staged_consumed: BTreeMap<Id, ConsumedRecord> = BTreeMap::new();
        let mut staged_cancelled: BTreeMap<Id, CancelFenceRecord> = BTreeMap::new();
        let mut staged_barriers = self.barriers.clone();
        let mut new_barriers: Vec<SlotBarrierRecord> = Vec::new();
        let mut staged_effects: Vec<DataControlEffect> = Vec::new();
        let mut staged_fields: Vec<((Id, Id), Vec<u8>)> = Vec::new();
        let mut results = Vec::with_capacity(entries.len());
        let mut rows = Vec::new();
        let mut admitted_ns = 0u64;
        for entry in entries {
            if is_raft_internal(&entry.payload) {
                let Some(stored) = store.outcome(&self.group, entry.index)? else {
                    return Err(corrupt());
                };
                let frame = (
                    entry.locator.segment,
                    entry.locator.offset,
                    entry.locator.term,
                );
                if (stored.segment, stored.offset, stored.term) != frame
                    || stored.kind != OutcomeKind::NoOp
                {
                    return Err(corrupt());
                }
                results.push((entry.index, EntryOutcome::NoOp));
                continue;
            }
            if entry::is_cancel_fence(&entry.payload) {
                let cancel = entry::decode_cancel_fence(&entry.payload)?;
                let Some(stored) = store.outcome(&self.group, entry.index)? else {
                    return Err(corrupt());
                };
                let frame = (
                    entry.locator.segment,
                    entry.locator.offset,
                    entry.locator.term,
                );
                if (stored.segment, stored.offset, stored.term) != frame
                    || stored.kind != OutcomeKind::Fenced
                    || stored.receipt != Some(fence_receipt(self.group, entry.index))
                {
                    return Err(corrupt());
                }
                staged_cancelled
                    .entry(cancel.reservation)
                    .or_insert(CancelFenceRecord {
                        reservation_id: cancel.reservation,
                        fence_index: entry.index,
                        term: entry.term,
                    });
                results.push((entry.index, entry_outcome(&stored, cancel.reservation)?));
                continue;
            }
            if fence_entry::is_epoch_barrier(&entry.payload) {
                let barrier = fence_entry::decode_epoch_barrier(&entry.payload)?;
                let Some(stored) = store.outcome(&self.group, entry.index)? else {
                    return Err(corrupt());
                };
                let frame = (
                    entry.locator.segment,
                    entry.locator.offset,
                    entry.locator.term,
                );
                let answered = stored
                    .receipt
                    .map(|held| held.cursor.index)
                    .filter(|at| *at <= entry.index && *at != 0);
                if (stored.segment, stored.offset, stored.term) != frame
                    || stored.kind != OutcomeKind::Fenced
                    || answered
                        .is_none_or(|at| stored.receipt != Some(fence_receipt(self.group, at)))
                {
                    return Err(corrupt());
                }
                let (rec, _) = staged_barriers.record(&barrier, answered.unwrap_or(entry.index));
                new_barriers.push(rec);
                results.push((entry.index, entry_outcome(&stored, barrier.operation)?));
                continue;
            }
            if fence_entry::is_recording_intent(&entry.payload) {
                let intent = fence_entry::decode_recording_intent(&entry.payload)?;
                let Some(stored) = store.outcome(&self.group, entry.index)? else {
                    return Err(corrupt());
                };
                let frame = (
                    entry.locator.segment,
                    entry.locator.offset,
                    entry.locator.term,
                );
                if (stored.segment, stored.offset, stored.term) != frame
                    || !matches!(stored.kind, OutcomeKind::Fenced | OutcomeKind::Denied)
                {
                    return Err(corrupt());
                }
                results.push((entry.index, entry_outcome(&stored, intent.intent_id)?));
                continue;
            }
            if deny::is_fence(&entry.payload) {
                let fence = deny::decode_fence(&entry.payload)?;
                let Some(stored) = store.outcome(&self.group, entry.index)? else {
                    return Err(corrupt());
                };
                let frame = (
                    entry.locator.segment,
                    entry.locator.offset,
                    entry.locator.term,
                );
                // the answer of a fence is the cursor of the fence that put it in force: its own entry, or an earlier one when
                // it was in force already (row `D12-14`)
                let answered = stored
                    .receipt
                    .map(|held| held.cursor.index)
                    .filter(|at| *at <= entry.index && *at != 0);
                if (stored.segment, stored.offset, stored.term) != frame
                    || stored.kind != OutcomeKind::Fenced
                    || answered
                        .is_none_or(|at| stored.receipt != Some(fence_receipt(self.group, at)))
                {
                    return Err(corrupt());
                }
                let own = answered == Some(entry.index);
                // the tables hold what the fence decided: its own rows, those of an earlier fence that already held it, or
                // those of a later fence over the same keys
                if store
                    .org_epoch(&fence.org)?
                    .is_none_or(|held| held.epoch < fence.epoch)
                {
                    return Err(corrupt());
                }
                for predicate in &fence.predicates {
                    let damaged = match *predicate {
                        DeletePredicate::Project { project } => store
                            .deny(&DenyKey {
                                org: fence.org,
                                project,
                            })?
                            .is_none_or(|d| {
                                d.generation < fence.epoch || (own && d.fence_index < entry.index)
                            }),
                        DeletePredicate::Range {
                            project,
                            signal,
                            start_ns,
                            ..
                        } => {
                            own && store
                                .tombstone(&TombstoneKey::new(
                                    fence.org,
                                    project,
                                    signal,
                                    deny::bias(start_ns),
                                    fence.operation,
                                ))?
                                .is_none_or(|t| t.fence_index < entry.index)
                        }
                    };
                    if damaged {
                        return Err(corrupt());
                    }
                }
                results.push((entry.index, entry_outcome(&stored, fence.operation)?));
                continue;
            }
            let batch = decode_batch(&entry.payload)?;
            admitted_ns = admitted_ns.max(batch.admitted_ns);
            let Some(stored) = store.outcome(&self.group, entry.index)? else {
                return Err(corrupt());
            };
            let frame = (
                entry.locator.segment,
                entry.locator.offset,
                entry.locator.term,
            );
            if (stored.segment, stored.offset, stored.term) != frame {
                return Err(corrupt());
            }
            let outcome = entry_outcome(&stored, batch.batch)?;
            match stored.kind {
                OutcomeKind::Admitted => {
                    let Some(held) = stored.receipt else {
                        return Err(corrupt());
                    };
                    // an admission's receipt is derived from its batch and its place in the log
                    let derived = receipt::to_stored(&receipt::build(
                        &batch,
                        Cursor {
                            group: self.group,
                            index: entry.index,
                        },
                    ));
                    if derived != held || stored.has_row_from(batch.records.len()) {
                        return Err(corrupt());
                    }
                    // the receipt table holds this admission, or a later one of the identity
                    let key = receipt::identity(&batch)?;
                    match store.receipt(&key)? {
                        Some(now) if now.cursor.index > entry.index || now == held => {}
                        _ => return Err(corrupt()),
                    }
                    for (ordinal, record) in batch.records.iter().enumerate() {
                        if !stored.has_row(ordinal) {
                            // only a sample equal to a stored one leaves no row
                            if !matches!(record.payload, Payload::Sample(_)) {
                                return Err(corrupt());
                            }
                            continue;
                        }
                        if let Payload::Sample(value) = record.payload {
                            let (k, sample) = ApplyState::sample_key(
                                &batch.org,
                                &batch.project,
                                &record.owner_key,
                                record.time_ns,
                                value,
                            );
                            staged_series.insert(k, sample);
                        }
                        let mut fk = Vec::with_capacity(1 + record.owner_key.len());
                        fk.push(record.kind.code());
                        fk.extend_from_slice(&record.owner_key);
                        staged_fields.push(((batch.org, batch.project), fk));
                        if entry.index > self.sealed_cut {
                            rows.push(row_of(entry, &batch, record, ordinal));
                        }
                    }
                    staged_consumed
                        .entry(batch.consumption.reservation_id)
                        .or_insert(ConsumedRecord {
                            reservation_id: batch.consumption.reservation_id,
                            batch_id: batch.batch,
                            index: entry.index,
                            term: entry.term,
                            admitted_bytes: batch.consumption.admitted_bytes,
                            new_series_count: batch.consumption.new_series_count,
                        });
                    staged_effects.push(DataControlEffect {
                        group: self.group,
                        slot: batch.slot.get(),
                        index: entry.index,
                        term: entry.term,
                        reservation_id: batch.consumption.reservation_id,
                        batch_id: batch.batch,
                        org: batch.org,
                        project: batch.project,
                        source: batch.source,
                        admitted_bytes: batch.consumption.admitted_bytes,
                        new_series_count: batch.consumption.new_series_count,
                    });
                }
                OutcomeKind::Replayed => {
                    let Some(held) = stored.receipt else {
                        return Err(corrupt());
                    };
                    // the original receipt of an earlier admission of the same content
                    if held.cursor.index >= entry.index || held.hash != *batch.hash.as_bytes() {
                        return Err(corrupt());
                    }
                }
                OutcomeKind::Conflict
                | OutcomeKind::InvalidRoute
                | OutcomeKind::InvalidBatch
                | OutcomeKind::Denied => {}
                // an entry that holds a batch was never a fence or Raft-internal no-op
                OutcomeKind::Fenced | OutcomeKind::NoOp => return Err(corrupt()),
            }
            results.push((entry.index, outcome));
        }
        let last = entries.last();
        Ok(Staged {
            cut: last.map_or(0, |e| e.index),
            term: last.map_or(0, |e| e.term),
            results,
            rows,
            receipts: Vec::new(),
            outcomes: Vec::new(),
            effects: staged_effects,
            series: staged_series.into_iter().collect(),
            consumed: staged_consumed.into_values().collect(),
            cancel_fences: staged_cancelled.into_values().collect(),
            barriers: new_barriers,
            fields: staged_fields,
            admitted_ns,
            deny: None,
        })
    }

    /// Makes what [`ApplyState::run`] or [`ApplyState::restore`] staged part of the state (after the metadata
    /// transaction of the former committed).
    pub fn install(&mut self, staged: &Staged) {
        for (key, sample) in &staged.series {
            self.load_sample(key.clone(), *sample);
        }
        for (pk, fk) in &staged.fields {
            self.known_fields.entry(*pk).or_default().insert(fk.clone());
        }
        for rec in &staged.consumed {
            self.reservations.record_consumed(*rec);
        }
        for rec in &staged.cancel_fences {
            self.reservations.record_cancelled(*rec);
        }
        for rec in &staged.barriers {
            self.barriers.load(*rec);
        }
        for eff in &staged.effects {
            self.reservations.record_effect(*eff);
        }
        if let Some(set) = &staged.deny {
            self.deny = set.clone();
        }
    }
}
