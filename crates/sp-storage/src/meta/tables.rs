//! The four typed tables of the metadata store and their key and value encodings (`docs/storage/format-v1.md`).
//!
//! Every key and every value is a **fixed-width byte array** built from identifiers, hashes and integers: there is no
//! variable-length field, no string and no byte string in any of them. A record payload, an index body or a
//! deletable string cannot be stored by construction (a constructor takes no such value, and `redb` is given
//! `&[u8; N]` keys and values, so it keeps no length arrays either). That is the D89 lesson: the B-tree holds small
//! bounded metadata only, and its commit cost is one root-to-leaf path per written table (D83).
//!
//! Values are little-endian. The one integer inside a key that must sort (a tombstone's start time) is big-endian, so
//! the keys of a project's tombstones sort by time.

use redb::TableDefinition;
use sp_model::{Cause, Cursor, Fault, Id, InvalidReason};

/// The route slots of a project (ingestion protocol: 64 fixed slots).
pub const SLOTS: u8 = 64;

/// The kinds of signal a receipt carries a deadline for.
pub const SIGNALS: usize = 10;

/// The kinds of the ingestion protocol, in the order of a receipt's deadline array.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Signal {
    Metric,
    Log,
    Span,
    Error,
    JobAttempt,
    ReplayChunk,
    ProfileChunk,
    Capability,
    Loss,
    Condition,
}

impl Signal {
    /// Every kind, in the order of [`Signal::code`].
    pub const ALL: [Signal; SIGNALS] = [
        Signal::Metric,
        Signal::Log,
        Signal::Span,
        Signal::Error,
        Signal::JobAttempt,
        Signal::ReplayChunk,
        Signal::ProfileChunk,
        Signal::Capability,
        Signal::Loss,
        Signal::Condition,
    ];

    /// The one-byte code: the position in [`Signal::ALL`].
    pub const fn code(self) -> u8 {
        match self {
            Signal::Metric => 0,
            Signal::Log => 1,
            Signal::Span => 2,
            Signal::Error => 3,
            Signal::JobAttempt => 4,
            Signal::ReplayChunk => 5,
            Signal::ProfileChunk => 6,
            Signal::Capability => 7,
            Signal::Loss => 8,
            Signal::Condition => 9,
        }
    }

    fn from_code(code: u8) -> Option<Signal> {
        Signal::ALL.get(usize::from(code)).copied()
    }
}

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

/// The version byte of a receipt value.
const RECEIPT_VERSION: u8 = 1;

pub(crate) type AppliedTable =
    TableDefinition<'static, &'static [u8; APPLIED_KEY_LEN], &'static [u8; APPLIED_LEN]>;
pub(crate) type ReceiptTable =
    TableDefinition<'static, &'static [u8; RECEIPT_KEY_LEN], &'static [u8; RECEIPT_LEN]>;
pub(crate) type TombstoneTable =
    TableDefinition<'static, &'static [u8; TOMBSTONE_KEY_LEN], &'static [u8; TOMBSTONE_LEN]>;
pub(crate) type DenyTable =
    TableDefinition<'static, &'static [u8; DENY_KEY_LEN], &'static [u8; DENY_LEN]>;

pub(crate) const APPLIED: AppliedTable = TableDefinition::new("applied");
pub(crate) const RECEIPTS: ReceiptTable = TableDefinition::new("receipts");
pub(crate) const TOMBSTONES: TombstoneTable = TableDefinition::new("tombstones");
pub(crate) const DENY: DenyTable = TableDefinition::new("deny");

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

/// The group of an `applied` key.
pub(crate) fn applied_key(group: &Id) -> [u8; APPLIED_KEY_LEN] {
    *group.as_bytes()
}
