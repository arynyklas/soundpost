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
//! Apply is a pure function of the log: replaying the same entries from the same cut yields the same receipts, the same
//! rows and the same series state, which is what lets an open rebuild everything from the certified WAL (ruling R-20).
//! Time never enters it: the expiry of an old receipt is judged against the admission time the entry itself carries.

use std::collections::BTreeMap;
use std::sync::Arc;

use sp_durablefs::Member;
use sp_model::{Cause, Cursor, Fault, Id, InvalidReason, Payload, Receipt, Signal, Value};

use crate::entry::decode_batch;
use crate::meta::{self, ReceiptKey, Snapshot, Tx};
use crate::receipt;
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

/// The outcome of applying one entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryOutcome {
    /// Admitted, or a replay of an applied batch: the (original) receipt.
    Admitted(Receipt),
    /// An ordered durable rejection.
    Rejected(Cause),
}

/// Whether an apply writes the metadata store or only checks that what it derives is what the store holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// The entries are applied for the first time: their receipts are written with the applied cut.
    Commit,
    /// The entries were applied before (an open replays them to rebuild the window): a receipt the store holds must be
    /// the one derived, else the store is corrupt, and an entry that admits a batch must have its receipt.
    Verify,
}

/// Where a receipt is read from: a write transaction, or a pinned snapshot.
pub trait ReceiptSource {
    fn receipt(&mut self, key: &ReceiptKey) -> Result<Option<meta::Receipt>, Fault>;
}

impl ReceiptSource for Tx<'_> {
    fn receipt(&mut self, key: &ReceiptKey) -> Result<Option<meta::Receipt>, Fault> {
        Tx::receipt(self, key)
    }
}

/// A pinned snapshot of the metadata store as a receipt source.
pub struct SnapshotSource<'a, M>(pub &'a Snapshot<M>)
where
    M: Member + Send + 'static,
    M::File: Send + 'static;

impl<M> ReceiptSource for SnapshotSource<'_, M>
where
    M: Member + Send + 'static,
    M::File: Send + 'static,
{
    fn receipt(&mut self, key: &ReceiptKey) -> Result<Option<meta::Receipt>, Fault> {
        self.0.receipt(key)
    }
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
    series: Vec<(Vec<u8>, (u8, u64))>,
}

/// The tag and bits of a metric sample: its type and its exact value.
fn sample_of(value: Value) -> (u8, u64) {
    match value {
        Value::Float { bits } => (1, bits),
        Value::Count(n) => (2, n),
    }
}

/// The state apply decides against: the series of metric samples (the equal-time rule) of the window and of the sealed
/// segments, and the cut below which rows are already sealed.
#[derive(Debug)]
pub struct ApplyState {
    pub group: Id,
    pub generation: u64,
    sealed_cut: u64,
    series: BTreeMap<Vec<u8>, (u8, u64)>,
}

impl ApplyState {
    pub fn new(group: Id, generation: u64) -> ApplyState {
        ApplyState {
            group,
            generation,
            sealed_cut: 0,
            series: BTreeMap::new(),
        }
    }

    /// The cut the sealed segments cover: rows of entries at or below it are not added to the window.
    pub fn sealed_cut(&self) -> u64 {
        self.sealed_cut
    }

    /// Records a sealed row's metric sample in the series state (an open loads the sealed segments with it).
    pub fn load_sample(&mut self, key: Vec<u8>, sample: (u8, u64)) {
        self.series.insert(key, sample);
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

    /// Applies `entries` (contiguous, in log order) against the current state and `source`; nothing is changed until
    /// [`ApplyState::install`]. An entry whose payload does not decode is `corrupt` (the log is certified, so it is
    /// damage, not input): the whole apply fails.
    pub fn run(
        &self,
        source: &mut dyn ReceiptSource,
        entries: &[EntryRef],
        mode: Mode,
    ) -> Result<Staged, Fault> {
        let mut staged_series: BTreeMap<Vec<u8>, (u8, u64)> = BTreeMap::new();
        let mut staged_receipts: BTreeMap<ReceiptKey, meta::Receipt> = BTreeMap::new();
        let mut results = Vec::with_capacity(entries.len());
        let mut rows = Vec::new();
        let mut receipts = Vec::new();
        for entry in entries {
            let batch = decode_batch(&entry.payload)?;
            let outcome = 'entry: {
                if let Err(fault) = batch.validate() {
                    break 'entry EntryOutcome::Rejected(if fault.detail() == "route" {
                        Cause::Invalid(InvalidReason::Route)
                    } else {
                        Cause::Invalid(InvalidReason::Batch)
                    });
                }
                let key = receipt::identity(&batch)?;
                let stored = match staged_receipts.get(&key) {
                    Some(stored) => Some(*stored),
                    None => source.receipt(&key)?,
                };
                // the receipt of this very entry, when the store already holds it (a replay of what was applied)
                let mut own: Option<meta::Receipt> = None;
                // the store holds the receipt of a LATER admission of this identity (the identity was reused once its
                // window had expired): this entry is judged against the window as of its own admission time
                let mut superseded = false;
                if let Some(stored) = stored
                    && receipt::is_live(stored.dedup_until_ns, batch.admitted_ns)
                {
                    if stored.cursor.index == entry.index {
                        own = Some(stored);
                    } else if stored.cursor.index > entry.index {
                        // The store holds a later admission of the identity. That is legal only when it was admitted
                        // after this entry's window closed, so its deadline lies beyond this entry's own.
                        if stored.dedup_until_ns <= batch.dedup_until_ns {
                            return Err(Fault::from(Cause::Corrupt));
                        }
                        superseded = true;
                    } else if stored.hash == *batch.hash.as_bytes() {
                        // a replay of an applied batch: the original receipt, unchanged
                        break 'entry EntryOutcome::Admitted(receipt::from_stored(
                            batch.batch,
                            &stored,
                        ));
                    } else {
                        // the same identity with changed content: an ordered durable rejection
                        break 'entry EntryOutcome::Rejected(Cause::Conflict);
                    }
                }
                // Verifying an entry the store applied: its own receipt is what the store holds under the identity, even
                // when an earlier entry of this run staged another admission of it (a reuse after the window closed)
                if mode == Mode::Verify
                    && own.is_none()
                    && let Some(held) = source.receipt(&key)?
                    && held.cursor.index == entry.index
                {
                    own = Some(held);
                }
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
                            Some(_) => break 'entry EntryOutcome::Rejected(Cause::Conflict),
                            None => {
                                entry_series.insert(k, sample);
                            }
                        }
                    }
                    entry_rows.push(Row {
                        org: batch.org,
                        project: batch.project,
                        kind: record.kind,
                        owner_key: Arc::from(&record.owner_key[..]),
                        time_ns: record.time_ns,
                        index: entry.index,
                        batch: batch.batch,
                        locator: entry.locator,
                        record: u16::try_from(ordinal).unwrap_or(u16::MAX),
                    });
                }
                let receipt = receipt::build(
                    &batch,
                    Cursor {
                        group: self.group,
                        index: entry.index,
                    },
                );
                let stored = receipt::to_stored(&receipt);
                match (mode, own) {
                    (_, Some(own)) if own != stored => return Err(Fault::from(Cause::Corrupt)),
                    // an entry the store applied has its receipt: a store that lost it is not the store that applied
                    (Mode::Verify, None) if !superseded => return Err(Fault::from(Cause::Corrupt)),
                    _ => {}
                }
                staged_series.extend(entry_series);
                if entry.index > self.sealed_cut {
                    rows.extend(entry_rows);
                }
                staged_receipts.insert(key, stored);
                receipts.push((key, stored));
                EntryOutcome::Admitted(receipt)
            };
            results.push((entry.index, outcome));
        }
        let last = entries.last();
        Ok(Staged {
            cut: last.map_or(0, |e| e.index),
            term: last.map_or(0, |e| e.term),
            results,
            rows,
            receipts,
            series: staged_series.into_iter().collect(),
        })
    }

    /// Makes what [`ApplyState::run`] staged part of the state (after the metadata transaction committed).
    pub fn install(&mut self, staged: &Staged) {
        for (key, sample) in &staged.series {
            self.series.insert(key.clone(), *sample);
        }
    }
}
