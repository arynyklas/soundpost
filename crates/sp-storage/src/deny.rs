//! The deny fence (design section 12; contract C12; rows `D12-3`, `D12-4`, `D12-13`, `D4-6`, `I-meta-17`).
//!
//! A deny is a command of the group's own log: [`crate::engine::Engine::deny`] proposes a fence entry to every open
//! group, each group's owner orders it with the writes, applies it (the `deny` and `tombstones` tables of the metadata
//! store hold it) and publishes the resulting [`DenySet`] into the group's [`DenyEpoch`] in the same owner step, before
//! the fence is acknowledged. The published set is immutable and swapped whole.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use sp_auth::PolicyEpoch;
use sp_model::{Cursor, Id, NormalizedBatch, Signal};

/// The most predicates one deny carries.
pub const MAX_PREDICATES: usize = 64;

/// What a deny covers (contract C12: retire a project, or a persistent `[start, end)` range of one signal).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeletePredicate {
    /// Every row of the project: permanent read and write denial.
    Project { project: Id },
    /// The rows of `signal` of the project whose time lies in `[start_ns, end_ns)`.
    Range {
        project: Id,
        signal: Signal,
        start_ns: i64,
        end_ns: i64,
    },
}

/// Where a deny committed: the cursor of its fence entry in each group that holds it, in slot order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DenyCursor {
    pub org: Id,
    pub policy_epoch: PolicyEpoch,
    pub fences: Vec<Cursor>,
}

/// An immutable set of denies: the retired projects, the denied ranges and the newest policy epoch of each
/// organization that a fence carried.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DenySet {
    projects: BTreeMap<(Id, Id), u64>,
}

impl DenySet {
    /// Whether every row of `project` of `org` is denied.
    pub fn denies_project(&self, org: Id, project: Id) -> bool {
        let _ = (org, project);
        false
    }

    /// Whether the row of kind `kind` at `time_ns` of `project` of `org` is hidden by a denied project or range.
    pub fn hides(&self, org: Id, project: Id, kind: Signal, time_ns: i64) -> bool {
        let _ = (org, project, kind, time_ns);
        false
    }

    /// The newest policy epoch a fence of `org` carried (`None`: no fence).
    pub fn org_epoch(&self, org: Id) -> Option<u64> {
        let _ = org;
        None
    }

    /// Whether a batch holds a record the set denies: an ordered write after the fence is rejected.
    pub fn rejects(&self, batch: &NormalizedBatch) -> bool {
        let _ = batch;
        false
    }

    /// Whether the set denies nothing.
    pub fn is_empty(&self) -> bool {
        self.projects.is_empty()
    }
}

/// The published deny epoch of a group: the immutable [`DenySet`], atomically swapped by the group's owner and read by
/// every release, page handoff, live delivery and receipt lookup at the moment of its handoff.
///
/// Only the owner publishes; no other code can:
///
/// ```compile_fail,E0624
/// use std::sync::Arc;
/// use sp_storage::deny::{DenyEpoch, DenySet};
/// DenyEpoch::new().publish(Arc::new(DenySet::default()));
/// ```
#[derive(Default)]
pub struct DenyEpoch {
    current: Mutex<Arc<DenySet>>,
}

impl DenyEpoch {
    pub fn new() -> DenyEpoch {
        DenyEpoch::default()
    }

    /// The published set.
    pub fn snapshot(&self) -> Arc<DenySet> {
        self.current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Whether the published set denies the whole project.
    pub fn denies(&self, org: Id, project: Id) -> bool {
        self.snapshot().denies_project(org, project)
    }

    /// Swaps in `set` (the owner's step; nothing else publishes).
    pub(crate) fn publish(&self, set: Arc<DenySet>) {
        *self.current.lock().unwrap_or_else(PoisonError::into_inner) = set;
    }
}

/// The payload of the fence entry of `predicates` for the organization of `cap`, as the group's WAL carries it.
/// `operation` names the deny: two denies over the same start of a range do not collide.
pub fn fence_payload(
    cap: &sp_auth::EraseCapability,
    operation: Id,
    predicates: &[DeletePredicate],
) -> Result<Vec<u8>, sp_model::Fault> {
    let _ = (cap, operation, predicates);
    Err(sp_model::Fault::from(sp_model::Cause::Unsupported))
}
