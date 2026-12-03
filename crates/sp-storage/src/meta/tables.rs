//! The six typed tables of the metadata store and their key and value encodings (`docs/storage/format-v1.md`).
//!
//! Every key and every value is a **fixed-width byte array** built from identifiers, hashes and integers: there is no
//! variable-length field, no string and no byte string in any of them. A record payload, an index body or a
//! deletable string cannot be stored by construction (a constructor takes no such value, and `redb` is given
//! `&[u8; N]` keys and values, so it keeps no length arrays either). That is the D89 lesson: the B-tree holds small
//! bounded metadata only, and its commit cost is one root-to-leaf path per written table (D83).
//!
//! Values are little-endian. The integers inside a key that must sort (a tombstone's start time, the entry index of an
//! outcome) are big-endian, so the keys of a project's tombstones sort by time and a group's outcomes by entry.

use redb::TableDefinition;
use sp_model::{Cause, Cursor, Fault, Id, InvalidReason, MAX_RECORDS};

/// The route slots of a project (ingestion protocol: 64 fixed slots).
pub const SLOTS: u8 = 64;

/// The kinds of signal and their number (they live in `sp-model`: the normalized batch and the receipt name them too).
pub use sp_model::{SIGNALS, Signal};

/// A stored entry that does not decode: the file holds something this format never writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Corrupt(pub &'static str);

impl core::fmt::Display for Corrupt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "a stored metadata entry is malformed: {}", self.0)
    }
}

impl std::error::Error for Corrupt {}

impl From<Corrupt> for Fault {
    fn from(_: Corrupt) -> Fault {
        Fault::from(Cause::Corrupt)
    }
}

pub(crate) const ID_LEN: usize = 16;

/// Key of `applied`: the group.
pub const APPLIED_KEY_LEN: usize = ID_LEN;
/// Value of `applied`: index, term, generation.
pub const APPLIED_LEN: usize = 24;
/// Key of `receipts`: org, project, source, producer, slot, batch.
pub const RECEIPT_KEY_LEN: usize = 4 * ID_LEN + 1 + ID_LEN;
/// Value of `receipts`: version, hash, cursor, retain-until, the deadlines, dedup-until.
pub const RECEIPT_LEN: usize = 1 + 32 + ID_LEN + 8 + 8 + 8 * SIGNALS + 8;
/// Key of `tombstones`: org, project, signal, start, id.
pub const TOMBSTONE_KEY_LEN: usize = 2 * ID_LEN + 1 + 8 + ID_LEN;
/// Value of `tombstones`: end, epoch, fence index.
pub const TOMBSTONE_LEN: usize = 24;
/// Key of `deny`: org, project.
pub const DENY_KEY_LEN: usize = 2 * ID_LEN;
/// Value of `deny`: generation, fence index.
pub const DENY_LEN: usize = 16;
/// Key of `org_epochs`: the organization.
pub const ORG_EPOCH_KEY_LEN: usize = ID_LEN;
/// Value of `org_epochs`: policy epoch, fence index.
pub const ORG_EPOCH_LEN: usize = 16;
/// The width of the bitmap of the records of one batch that became rows: one bit for each of the most records a batch
/// may hold.
pub const OUTCOME_ROW_BYTES: usize = MAX_RECORDS.div_ceil(8);
/// Key of `outcomes`: group, entry index.
pub const OUTCOME_KEY_LEN: usize = ID_LEN + 8;
/// Value of `outcomes`: version, kind, the WAL frame (segment, offset, term), the bitmap of the records that became
/// rows, the receipt the entry was answered with.
pub const OUTCOME_LEN: usize = 2 + 3 * 8 + OUTCOME_ROW_BYTES + RECEIPT_LEN;

/// The version byte of a receipt value.
const RECEIPT_VERSION: u8 = 1;
/// The version byte of an outcome value.
const OUTCOME_VERSION: u8 = 1;
/// Where the row bitmap and the receipt start in an outcome value.
const OUTCOME_ROWS_AT: usize = 2 + 3 * 8;
const OUTCOME_RECEIPT_AT: usize = OUTCOME_ROWS_AT + OUTCOME_ROW_BYTES;

pub(crate) type AppliedTable =
    TableDefinition<'static, &'static [u8; APPLIED_KEY_LEN], &'static [u8; APPLIED_LEN]>;
pub(crate) type ReceiptTable =
    TableDefinition<'static, &'static [u8; RECEIPT_KEY_LEN], &'static [u8; RECEIPT_LEN]>;
pub(crate) type TombstoneTable =
    TableDefinition<'static, &'static [u8; TOMBSTONE_KEY_LEN], &'static [u8; TOMBSTONE_LEN]>;
pub(crate) type DenyTable =
    TableDefinition<'static, &'static [u8; DENY_KEY_LEN], &'static [u8; DENY_LEN]>;
pub(crate) type OrgEpochTable =
    TableDefinition<'static, &'static [u8; ORG_EPOCH_KEY_LEN], &'static [u8; ORG_EPOCH_LEN]>;
pub(crate) type OutcomeTable =
    TableDefinition<'static, &'static [u8; OUTCOME_KEY_LEN], &'static [u8; OUTCOME_LEN]>;

/// Key of `consumed_reservations`: reservation ID.
pub const CONSUMED_KEY_LEN: usize = ID_LEN;
/// Value of `consumed_reservations`: batch ID (16), index (8), term (8), admitted_bytes (8), new_series_count (8).
pub const CONSUMED_LEN: usize = ID_LEN + 32;
/// Key of `cancel_fences`: reservation ID.
pub const CANCEL_FENCE_KEY_LEN: usize = ID_LEN;
/// Value of `cancel_fences`: fence_index (8), term (8).
pub const CANCEL_FENCE_VAL_LEN: usize = 16;
/// Key of `slot_barriers`: org (16), has_project (1), project (16), has_source (1), source (16).
pub const SLOT_BARRIER_KEY_LEN: usize = 50;
/// Value of `slot_barriers`: closing_epoch (8), barrier_index (8), kind (1), operation (16).
pub const SLOT_BARRIER_VAL_LEN: usize = 33;
/// Key of `effect_cursors`: group ID.
pub const EFFECT_CURSOR_KEY_LEN: usize = ID_LEN;
/// Value of `effect_cursors`: checkpoint_index (8).
pub const EFFECT_CURSOR_VAL_LEN: usize = 8;

pub(crate) type ConsumedTable =
    TableDefinition<'static, &'static [u8; CONSUMED_KEY_LEN], &'static [u8; CONSUMED_LEN]>;
pub(crate) type CancelFenceTable = TableDefinition<
    'static,
    &'static [u8; CANCEL_FENCE_KEY_LEN],
    &'static [u8; CANCEL_FENCE_VAL_LEN],
>;
pub(crate) type SlotBarrierTable = TableDefinition<
    'static,
    &'static [u8; SLOT_BARRIER_KEY_LEN],
    &'static [u8; SLOT_BARRIER_VAL_LEN],
>;
pub(crate) type EffectCursorTable = TableDefinition<
    'static,
    &'static [u8; EFFECT_CURSOR_KEY_LEN],
    &'static [u8; EFFECT_CURSOR_VAL_LEN],
>;

pub(crate) const APPLIED: AppliedTable = TableDefinition::new("applied");
pub(crate) const RECEIPTS: ReceiptTable = TableDefinition::new("receipts");
pub(crate) const TOMBSTONES: TombstoneTable = TableDefinition::new("tombstones");
pub(crate) const DENY: DenyTable = TableDefinition::new("deny");
pub(crate) const ORG_EPOCHS: OrgEpochTable = TableDefinition::new("org_epochs");
pub(crate) const OUTCOMES: OutcomeTable = TableDefinition::new("outcomes");
pub(crate) const CONSUMED_RESERVATIONS: ConsumedTable =
    TableDefinition::new("consumed_reservations");
pub(crate) const CANCEL_FENCES: CancelFenceTable = TableDefinition::new("cancel_fences");
pub(crate) const SLOT_BARRIERS: SlotBarrierTable = TableDefinition::new("slot_barriers");
pub(crate) const EFFECT_CURSORS: EffectCursorTable = TableDefinition::new("effect_cursors");

fn id_at(bytes: &[u8], at: usize, what: &'static str) -> Result<Id, Corrupt> {
    let mut raw = [0u8; ID_LEN];
    raw.copy_from_slice(&bytes[at..at + ID_LEN]);
    Id::from_bytes(raw).map_err(|_| Corrupt(what))
}

fn u64_le(bytes: &[u8], at: usize) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(raw)
}

fn put_id(out: &mut [u8], at: usize, id: &Id) {
    out[at..at + ID_LEN].copy_from_slice(id.as_bytes());
}

fn put_u64(out: &mut [u8], at: usize, value: u64) {
    out[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// The applied position of a group: the last entry whose effects the metadata store holds, and the file generation of
/// the log it belongs to. Key: the group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Applied {
    pub index: u64,
    pub term: u64,
    pub generation: u64,
}

impl Applied {
    pub(crate) fn encode(&self) -> [u8; APPLIED_LEN] {
        let mut out = [0u8; APPLIED_LEN];
        put_u64(&mut out, 0, self.index);
        put_u64(&mut out, 8, self.term);
        put_u64(&mut out, 16, self.generation);
        out
    }

    pub(crate) fn decode(bytes: &[u8; APPLIED_LEN]) -> Applied {
        Applied {
            index: u64_le(bytes, 0),
            term: u64_le(bytes, 8),
            generation: u64_le(bytes, 16),
        }
    }
}

/// The dedup identity of a batch: `(org, project, source, producer, slot, batch)` (design §6, ingestion protocol).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ReceiptKey {
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub producer: Id,
    slot: u8,
    pub batch: Id,
}

impl ReceiptKey {
    /// `slot` is one of the project's 64 route slots; anything else is refused as `invalid`.
    pub fn new(
        org: Id,
        project: Id,
        source: Id,
        producer: Id,
        slot: u8,
        batch: Id,
    ) -> Result<ReceiptKey, Fault> {
        if slot >= SLOTS {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Id)));
        }
        Ok(ReceiptKey {
            org,
            project,
            source,
            producer,
            slot,
            batch,
        })
    }

    pub const fn slot(&self) -> u8 {
        self.slot
    }

    pub(crate) fn encode(&self) -> [u8; RECEIPT_KEY_LEN] {
        let mut out = [0u8; RECEIPT_KEY_LEN];
        put_id(&mut out, 0, &self.org);
        put_id(&mut out, 16, &self.project);
        put_id(&mut out, 32, &self.source);
        put_id(&mut out, 48, &self.producer);
        out[64] = self.slot;
        put_id(&mut out, 65, &self.batch);
        out
    }

    /// The identity a stored key names (a snapshot restores the receipts table from its keys).
    pub(crate) fn decode(bytes: &[u8; RECEIPT_KEY_LEN]) -> Result<ReceiptKey, Corrupt> {
        if bytes[64] >= SLOTS {
            return Err(Corrupt("a receipt key names a route slot above 63"));
        }
        Ok(ReceiptKey {
            org: id_at(bytes, 0, "a receipt key holds a zero organization")?,
            project: id_at(bytes, 16, "a receipt key holds a zero project")?,
            source: id_at(bytes, 32, "a receipt key holds a zero source")?,
            producer: id_at(bytes, 48, "a receipt key holds a zero producer")?,
            slot: bytes[64],
            batch: id_at(bytes, 65, "a receipt key holds a zero batch")?,
        })
    }
}

/// What a successful ingest receipt persists (ingestion protocol, "Receipts"): the canonical hash of the received
/// batch, the commit cursor, the minimum `retain_until_ns`, the per-signal deadlines (`0`: the batch held no record of
/// that signal) and `dedup_until_ns`. The batch ID is in the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub hash: [u8; 32],
    pub cursor: Cursor,
    pub retain_until_ns: u64,
    pub signal_deadlines: [u64; SIGNALS],
    pub dedup_until_ns: u64,
}

impl Receipt {
    /// The deadline of `signal` (`0`: none).
    pub fn deadline(&self, signal: Signal) -> u64 {
        self.signal_deadlines[usize::from(signal.code())]
    }

    pub(crate) fn encode(&self) -> [u8; RECEIPT_LEN] {
        let mut out = [0u8; RECEIPT_LEN];
        out[0] = RECEIPT_VERSION;
        out[1..33].copy_from_slice(&self.hash);
        put_id(&mut out, 33, &self.cursor.group);
        put_u64(&mut out, 49, self.cursor.index);
        put_u64(&mut out, 57, self.retain_until_ns);
        for (i, deadline) in self.signal_deadlines.iter().enumerate() {
            put_u64(&mut out, 65 + 8 * i, *deadline);
        }
        put_u64(&mut out, 65 + 8 * SIGNALS, self.dedup_until_ns);
        out
    }

    pub(crate) fn decode(bytes: &[u8; RECEIPT_LEN]) -> Result<Receipt, Corrupt> {
        if bytes[0] != RECEIPT_VERSION {
            return Err(Corrupt("a receipt has a version this build does not write"));
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes[1..33]);
        let mut signal_deadlines = [0u64; SIGNALS];
        for (i, deadline) in signal_deadlines.iter_mut().enumerate() {
            *deadline = u64_le(bytes, 65 + 8 * i);
        }
        Ok(Receipt {
            hash,
            cursor: Cursor {
                group: id_at(bytes, 33, "a receipt cursor holds a zero group")?,
                index: u64_le(bytes, 49),
            },
            retain_until_ns: u64_le(bytes, 57),
            signal_deadlines,
            dedup_until_ns: u64_le(bytes, 65 + 8 * SIGNALS),
        })
    }
}

/// The key of a tombstone fence: the project, the signal, the start of the deleted `[start, end)` range and the
/// operation that deleted it (an ID, so two operations over one start do not collide).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TombstoneKey {
    pub org: Id,
    pub project: Id,
    pub signal: u8,
    pub start_ns: u64,
    pub operation: Id,
}

impl TombstoneKey {
    pub fn new(org: Id, project: Id, signal: Signal, start_ns: u64, operation: Id) -> TombstoneKey {
        TombstoneKey {
            org,
            project,
            signal: signal.code(),
            start_ns,
            operation,
        }
    }

    pub fn signal(&self) -> Option<Signal> {
        Signal::from_code(self.signal)
    }

    pub(crate) fn encode(&self) -> [u8; TOMBSTONE_KEY_LEN] {
        let mut out = [0u8; TOMBSTONE_KEY_LEN];
        put_id(&mut out, 0, &self.org);
        put_id(&mut out, 16, &self.project);
        out[32] = self.signal;
        out[33..41].copy_from_slice(&self.start_ns.to_be_bytes());
        put_id(&mut out, 41, &self.operation);
        out
    }

    pub(crate) fn decode(bytes: &[u8; TOMBSTONE_KEY_LEN]) -> Result<TombstoneKey, Corrupt> {
        if Signal::from_code(bytes[32]).is_none() {
            return Err(Corrupt(
                "a tombstone key holds a signal code this build does not write",
            ));
        }
        Ok(TombstoneKey {
            org: id_at(bytes, 0, "a tombstone key holds a zero organization")?,
            project: id_at(bytes, 16, "a tombstone key holds a zero project")?,
            signal: bytes[32],
            start_ns: u64::from_be_bytes(bytes[33..41].try_into().expect("eight bytes")),
            operation: id_at(bytes, 41, "a tombstone key holds a zero operation")?,
        })
    }
}

/// A tombstone fence: the end of the deleted range, the epoch of the deletion and the cursor index at which the data
/// slot committed the fence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tombstone {
    pub end_ns: u64,
    pub epoch: u64,
    pub fence_index: u64,
}

impl Tombstone {
    pub(crate) fn encode(&self) -> [u8; TOMBSTONE_LEN] {
        let mut out = [0u8; TOMBSTONE_LEN];
        put_u64(&mut out, 0, self.end_ns);
        put_u64(&mut out, 8, self.epoch);
        put_u64(&mut out, 16, self.fence_index);
        out
    }

    pub(crate) fn decode(bytes: &[u8; TOMBSTONE_LEN]) -> Tombstone {
        Tombstone {
            end_ns: u64_le(bytes, 0),
            epoch: u64_le(bytes, 8),
            fence_index: u64_le(bytes, 16),
        }
    }
}

/// The key of a read-deny fence: the project (the C12 barrier saga denies a scope).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DenyKey {
    pub org: Id,
    pub project: Id,
}

impl DenyKey {
    pub(crate) fn encode(&self) -> [u8; DENY_KEY_LEN] {
        let mut out = [0u8; DENY_KEY_LEN];
        put_id(&mut out, 0, &self.org);
        put_id(&mut out, 16, &self.project);
        out
    }

    pub(crate) fn decode(bytes: &[u8; DENY_KEY_LEN]) -> Result<DenyKey, Corrupt> {
        Ok(DenyKey {
            org: id_at(bytes, 0, "a deny key holds a zero organization")?,
            project: id_at(bytes, 16, "a deny key holds a zero project")?,
        })
    }
}

/// A read-deny fence: the deny generation and the cursor index at which it was committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deny {
    pub generation: u64,
    pub fence_index: u64,
}

impl Deny {
    pub(crate) fn encode(&self) -> [u8; DENY_LEN] {
        let mut out = [0u8; DENY_LEN];
        put_u64(&mut out, 0, self.generation);
        put_u64(&mut out, 8, self.fence_index);
        out
    }

    pub(crate) fn decode(bytes: &[u8; DENY_LEN]) -> Deny {
        Deny {
            generation: u64_le(bytes, 0),
            fence_index: u64_le(bytes, 8),
        }
    }
}

/// The newest policy epoch a fence of an organization carried (row `D4-6`), and the cursor index of the fence that
/// raised it. It lives in a table of its own, keyed by the organization alone, so that no project or retirement key can
/// ever be mistaken for it (a project may have the same identifier as its organization).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrgEpoch {
    pub epoch: u64,
    pub fence_index: u64,
}

impl OrgEpoch {
    pub(crate) fn encode(&self) -> [u8; ORG_EPOCH_LEN] {
        let mut out = [0u8; ORG_EPOCH_LEN];
        put_u64(&mut out, 0, self.epoch);
        put_u64(&mut out, 8, self.fence_index);
        out
    }

    pub(crate) fn decode(bytes: &[u8; ORG_EPOCH_LEN]) -> OrgEpoch {
        OrgEpoch {
            epoch: u64_le(bytes, 0),
            fence_index: u64_le(bytes, 8),
        }
    }
}

/// The organization a key of `org_epochs` names.
pub(crate) fn org_epoch_org(bytes: &[u8; ORG_EPOCH_KEY_LEN]) -> Result<Id, Corrupt> {
    id_at(
        bytes,
        0,
        "an organization epoch key holds a zero organization",
    )
}

/// How an entry of the log was decided (what [`Outcome`] records).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutcomeKind {
    /// A new admission: its rows are those of the bitmap and its receipt is stored under the identity.
    Admitted,
    /// A replay of an applied batch: answered with the original receipt, nothing stored.
    Replayed,
    /// An ordered rejection: the same identity with changed content, or a metric sample that conflicts with a stored
    /// one.
    Conflict,
    /// A rejection: the batch breaks the routing the store requires.
    InvalidRoute,
    /// A rejection: the batch breaks its shape.
    InvalidBatch,
    /// A deny fence (`crate::deny`): answered with a receipt whose cursor is the fence entry, nothing stored in the
    /// receipt table, no row.
    Fenced,
    /// An ordered rejection: the batch holds a record that a fence ordered before it denies.
    Denied,
    /// A Raft-internal log entry (empty leader no-op or ConfChangeV2): advances applied cut with no rows or receipt.
    NoOp,
}

impl OutcomeKind {
    fn code(self) -> u8 {
        match self {
            OutcomeKind::Admitted => 1,
            OutcomeKind::Replayed => 2,
            OutcomeKind::Conflict => 3,
            OutcomeKind::InvalidRoute => 4,
            OutcomeKind::InvalidBatch => 5,
            OutcomeKind::Fenced => 6,
            OutcomeKind::Denied => 7,
            OutcomeKind::NoOp => 8,
        }
    }

    fn from_code(code: u8) -> Option<OutcomeKind> {
        Some(match code {
            1 => OutcomeKind::Admitted,
            2 => OutcomeKind::Replayed,
            3 => OutcomeKind::Conflict,
            4 => OutcomeKind::InvalidRoute,
            5 => OutcomeKind::InvalidBatch,
            6 => OutcomeKind::Fenced,
            7 => OutcomeKind::Denied,
            8 => OutcomeKind::NoOp,
            _ => return None,
        })
    }

    /// Whether an entry decided this way was answered with a receipt.
    pub fn answers_with_receipt(self) -> bool {
        matches!(
            self,
            OutcomeKind::Admitted | OutcomeKind::Replayed | OutcomeKind::Fenced
        )
    }
}

/// The terminal outcome of one entry of the log, committed in the transaction that applies it (design section 7.1, the
/// `ApplyCommitted` milestone): how the entry was decided, the WAL frame that holds it, which of its records are rows of
/// the window (a sample equal to a stored one collapses into it and is not), and the receipt it was answered with, which
/// is its own for an admission and the original for a replay. An open serves the entries above the cut of the live
/// generation from these records and decides none of them again. Key: the group and the entry index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub kind: OutcomeKind,
    /// The WAL frame of the entry (its group, generation and index are the key's and the log's).
    pub segment: u64,
    pub offset: u64,
    pub term: u64,
    rows: [u8; OUTCOME_ROW_BYTES],
    pub receipt: Option<Receipt>,
}

impl Outcome {
    /// An outcome with no row; `receipt` is required exactly for the kinds that answer with one.
    pub fn new(
        kind: OutcomeKind,
        segment: u64,
        offset: u64,
        term: u64,
        receipt: Option<Receipt>,
    ) -> Result<Outcome, Fault> {
        if kind.answers_with_receipt() != receipt.is_some() {
            return Err(Fault::from(Cause::Untyped));
        }
        Ok(Outcome {
            kind,
            segment,
            offset,
            term,
            rows: [0u8; OUTCOME_ROW_BYTES],
            receipt,
        })
    }

    /// Records that record `ordinal` of the batch is a row of the window (an ordinal beyond the batch limit is
    /// ignored: no batch has one).
    pub fn mark_row(&mut self, ordinal: usize) {
        if let Some(byte) = self.rows.get_mut(ordinal / 8) {
            *byte |= 1 << (ordinal % 8);
        }
    }

    /// Whether record `ordinal` of the batch is a row of the window.
    pub fn has_row(&self, ordinal: usize) -> bool {
        self.rows
            .get(ordinal / 8)
            .is_some_and(|byte| byte & (1 << (ordinal % 8)) != 0)
    }

    /// Whether any record at or beyond `ordinal` is a row.
    pub fn has_row_from(&self, ordinal: usize) -> bool {
        (ordinal..OUTCOME_ROW_BYTES * 8).any(|at| self.has_row(at))
    }

    pub(crate) fn encode(&self) -> [u8; OUTCOME_LEN] {
        let mut out = [0u8; OUTCOME_LEN];
        out[0] = OUTCOME_VERSION;
        out[1] = self.kind.code();
        put_u64(&mut out, 2, self.segment);
        put_u64(&mut out, 10, self.offset);
        put_u64(&mut out, 18, self.term);
        out[OUTCOME_ROWS_AT..OUTCOME_RECEIPT_AT].copy_from_slice(&self.rows);
        if let Some(receipt) = &self.receipt {
            out[OUTCOME_RECEIPT_AT..].copy_from_slice(&receipt.encode());
        }
        out
    }

    pub(crate) fn decode(bytes: &[u8; OUTCOME_LEN]) -> Result<Outcome, Corrupt> {
        if bytes[0] != OUTCOME_VERSION {
            return Err(Corrupt(
                "an outcome has a version this build does not write",
            ));
        }
        let Some(kind) = OutcomeKind::from_code(bytes[1]) else {
            return Err(Corrupt("an outcome has a kind this build does not write"));
        };
        let mut rows = [0u8; OUTCOME_ROW_BYTES];
        rows.copy_from_slice(&bytes[OUTCOME_ROWS_AT..OUTCOME_RECEIPT_AT]);
        let Ok(tail) = <&[u8; RECEIPT_LEN]>::try_from(&bytes[OUTCOME_RECEIPT_AT..]) else {
            return Err(Corrupt("an outcome has no room for its receipt"));
        };
        let receipt = if kind.answers_with_receipt() {
            Some(Receipt::decode(tail)?)
        } else {
            if tail.iter().any(|byte| *byte != 0) {
                return Err(Corrupt("a rejection holds a receipt"));
            }
            None
        };
        if kind != OutcomeKind::Admitted && rows.iter().any(|byte| *byte != 0) {
            return Err(Corrupt("an outcome that admitted nothing holds rows"));
        }
        Ok(Outcome {
            kind,
            segment: u64_le(bytes, 2),
            offset: u64_le(bytes, 10),
            term: u64_le(bytes, 18),
            rows,
            receipt,
        })
    }
}

/// The key of the outcome of entry `index` of `group`.
pub(crate) fn outcome_key(group: &Id, index: u64) -> [u8; OUTCOME_KEY_LEN] {
    let mut out = [0u8; OUTCOME_KEY_LEN];
    put_id(&mut out, 0, group);
    out[ID_LEN..].copy_from_slice(&index.to_be_bytes());
    out
}

/// The group of an `applied` key.
pub(crate) fn applied_key(group: &Id) -> [u8; APPLIED_KEY_LEN] {
    *group.as_bytes()
}

/// Fixed-width encoding of [`crate::reservation::ConsumedRecord`] for `consumed_reservations`.
pub(crate) fn encode_consumed(rec: &crate::reservation::ConsumedRecord) -> [u8; CONSUMED_LEN] {
    let mut out = [0u8; CONSUMED_LEN];
    put_id(&mut out, 0, &rec.batch_id);
    put_u64(&mut out, 16, rec.index);
    put_u64(&mut out, 24, rec.term);
    put_u64(&mut out, 32, rec.admitted_bytes);
    put_u64(&mut out, 40, rec.new_series_count);
    out
}

pub(crate) fn decode_consumed(
    key: &[u8; CONSUMED_KEY_LEN],
    val: &[u8; CONSUMED_LEN],
) -> Result<crate::reservation::ConsumedRecord, Corrupt> {
    Ok(crate::reservation::ConsumedRecord {
        reservation_id: id_at(key, 0, "consumed key holds zero reservation id")?,
        batch_id: id_at(val, 0, "consumed value holds zero batch id")?,
        index: u64_le(val, 16),
        term: u64_le(val, 24),
        admitted_bytes: u64_le(val, 32),
        new_series_count: u64_le(val, 40),
    })
}

/// Fixed-width encoding of [`crate::reservation::CancelFenceRecord`] for `cancel_fences`.
pub(crate) fn encode_cancel_fence_val(
    rec: &crate::reservation::CancelFenceRecord,
) -> [u8; CANCEL_FENCE_VAL_LEN] {
    let mut out = [0u8; CANCEL_FENCE_VAL_LEN];
    put_u64(&mut out, 0, rec.fence_index);
    put_u64(&mut out, 8, rec.term);
    out
}

pub(crate) fn decode_cancel_fence_val(
    key: &[u8; CANCEL_FENCE_KEY_LEN],
    val: &[u8; CANCEL_FENCE_VAL_LEN],
) -> Result<crate::reservation::CancelFenceRecord, Corrupt> {
    Ok(crate::reservation::CancelFenceRecord {
        reservation_id: id_at(key, 0, "cancel fence key holds zero reservation id")?,
        fence_index: u64_le(val, 0),
        term: u64_le(val, 8),
    })
}

/// Fixed-width key/value encoding of [`crate::fence_entry::SlotBarrierRecord`] for `slot_barriers`.
pub(crate) fn encode_slot_barrier_key(
    scope: &crate::fence_entry::BarrierScopeKey,
) -> [u8; SLOT_BARRIER_KEY_LEN] {
    let mut out = [0u8; SLOT_BARRIER_KEY_LEN];
    put_id(&mut out, 0, &scope.org);
    if let Some(p) = &scope.project {
        out[16] = 1;
        put_id(&mut out, 17, p);
    }
    if let Some(s) = &scope.source {
        out[33] = 1;
        put_id(&mut out, 34, s);
    }
    out
}

pub(crate) fn encode_slot_barrier_val(
    rec: &crate::fence_entry::SlotBarrierRecord,
) -> [u8; SLOT_BARRIER_VAL_LEN] {
    let mut out = [0u8; SLOT_BARRIER_VAL_LEN];
    put_u64(&mut out, 0, rec.closing_epoch);
    put_u64(&mut out, 8, rec.barrier_index);
    out[16] = rec.kind.code();
    put_id(&mut out, 17, &rec.operation);
    out
}

pub(crate) fn decode_slot_barrier(
    key: &[u8; SLOT_BARRIER_KEY_LEN],
    val: &[u8; SLOT_BARRIER_VAL_LEN],
) -> Result<crate::fence_entry::SlotBarrierRecord, Corrupt> {
    let org = id_at(key, 0, "slot barrier key holds zero org")?;
    let project = match key[16] {
        0 => None,
        1 => Some(id_at(key, 17, "slot barrier key holds zero project")?),
        _ => return Err(Corrupt("slot barrier key has invalid project flag")),
    };
    let source = match key[33] {
        0 => None,
        1 => Some(id_at(key, 34, "slot barrier key holds zero source")?),
        _ => return Err(Corrupt("slot barrier key has invalid source flag")),
    };
    let kind = crate::fence_entry::BarrierKind::from_code(val[16])
        .ok_or(Corrupt("slot barrier value has unknown kind"))?;
    Ok(crate::fence_entry::SlotBarrierRecord {
        scope: crate::fence_entry::BarrierScopeKey {
            org,
            project,
            source,
        },
        closing_epoch: u64_le(val, 0),
        barrier_index: u64_le(val, 8),
        kind,
        operation: id_at(val, 17, "slot barrier value holds zero operation")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tombstone_key_decode_rejects_unknown_signal_code() {
        let mut bytes = [0u8; TOMBSTONE_KEY_LEN];
        bytes[0..16].fill(1);
        bytes[16..32].fill(2);
        bytes[32] = 99; // invalid signal code
        bytes[41..57].fill(3);
        assert!(
            TombstoneKey::decode(&bytes).is_err(),
            "TombstoneKey::decode must reject unknown signal codes"
        );
    }
}
