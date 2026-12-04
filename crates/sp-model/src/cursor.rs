//! A position in a group's ordered log.

use crate::id::Id;

/// The cursor of a durable apply: the group that owns the log and the index of its last applied entry. The wire form
/// of `index` is a decimal string (controller ruling R-5, the ingestion-v1 uint64 rule); that wire form, and its check
/// against the SDKs' parsing, belong to the protocol layer of Phase 3 (obligation `C01-5`), not to this value type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Cursor {
    pub group: Id,
    pub index: u64,
}
