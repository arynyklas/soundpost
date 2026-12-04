//! The metadata store (design §7.1): the small typed database of a write domain, on `redb`.
//!
//! It holds exactly six tables of fixed-width keys and values (`docs/storage/format-v1.md`, "The metadata store"):
//!
//! * `applied`: the applied position of each group;
//! * `receipts`: the idempotency receipts, by the dedup identity of the batch;
//! * `outcomes`: the terminal outcome of each entry applied since the last cut, by group and entry index (how it was
//!   decided, the WAL frame, the records that became rows, the receipt it was answered with): committed in the
//!   transaction that applies the entry and removed once a cut sealed it;
//! * `tombstones`: the tombstone fences of the deletion saga (C12);
//! * `deny`: the read-deny fences of the same saga;
//! * `org_epochs`: the newest policy epoch a fence of each organization carried (a table of its own: never a row of
//!   `deny`, whose keys are projects).
//!
//! No record payload, no per-record index body and no deletable string is in it, by construction ([`tables`]: every
//! type is made of identifiers, hashes and integers, and no constructor takes anything else), so a commit writes one
//! root-to-leaf path per written table plus a constant, whatever the history (D83, D89). Generation roots stay in
//! `sp_durablefs::GenerationRoot`.
//!
//! * [`MetaStore`] is the owner object: opened once on a handle of the write domain and a child name, it serves
//!   [`MetaStore::commit`] (durable on return) and [`MetaStore::snapshot`] (a pinned reader), and latches the whole
//!   domain on a failed write or sync (controller rulings R-13 to R-19).
//! * [`backend`] is the `redb::StorageBackend` over the synchronous `sp_sim::Disk` primitives of a domain member.
//!
//! In production each write domain has one ordered logical metadata worker on a bounded shared metadata pool that owns
//! the database and executes the commits; in simulation the executor runs them inline on the simulated disk, so no
//! cross-thread wait exists. Only the inline form is implemented here.

mod backend;
mod store;
mod tables;

pub use store::{META_POINTS, MetaError, MetaStore, Snapshot, TableShape, Tx};
pub use tables::{
    APPLIED_KEY_LEN, APPLIED_LEN, Applied, Corrupt, DENY_KEY_LEN, DENY_LEN, Deny, DenyKey,
    ORG_EPOCH_KEY_LEN, ORG_EPOCH_LEN, OUTCOME_KEY_LEN, OUTCOME_LEN, OUTCOME_ROW_BYTES, OrgEpoch,
    Outcome, OutcomeKind, RECEIPT_KEY_LEN, RECEIPT_LEN, Receipt, ReceiptKey, SIGNALS, SLOTS,
    Signal, TOMBSTONE_KEY_LEN, TOMBSTONE_LEN, Tombstone, TombstoneKey,
};
