//! PR-5 control applied-watermark authority view (`D4-8`).
//!
//! Published as an immutable cell from deterministic control apply with its applied watermark
//! `(control_group, term, applied_index)` and **zero** wall-clock or heartbeat contact time:
//! * Starts empty (`None`) on creation, after a restart ([`AuthorityPublisher::on_restart`]), and
//!   after a snapshot install ([`AuthorityPublisher::on_snapshot_install`]), refusing release
//!   checks with retryable `stale` ([`Cause::ReadBehind`]) until published.
//! * Fresh heartbeats ([`AuthorityPublisher::on_heartbeat`]) NEVER publish an empty cell and
//!   NEVER advance or refresh a stale policy image.
//! * Closing orgs, closing projects, raised policy epochs, and barriers hide affected reads
//!   immediately on publication without touching disk or taking a writer lock.
//! * Mirrors every publication into a shared [`sp_storage::view::AuthorityCell`] consumed directly
//!   by `sp-storage` and `sp-replica` release checks.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use sp_auth::Scope;
use sp_model::{Cause, Fault, Id, Stage};
pub use sp_storage::view::{AuthorityCell, AuthorityView, AuthorityWatermark};

use crate::state::ControlState;
use crate::table::AuthorityBarrierRecord;

/// Immutable published authority snapshot held in [`AuthorityPublisher`] (PR-5, `D4-8`).
/// Contains NO wall-clock timestamp and NO heartbeat contact time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedAuthority {
    pub view: AuthorityView,
    pub barriers: BTreeMap<(Id, Option<Id>), AuthorityBarrierRecord>,
}

/// Parameters checked against the published authority view on a data-group release check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseCheck {
    /// Minimum control `applied_index` required by the operation's scope or read fence.
    pub required_control_index: u64,
    /// Minimum control `term` required (pass `0` when only `applied_index` is constrained).
    pub required_term: u64,
    pub org: Id,
    pub project: Id,
    pub scope_policy_epoch: u64,
}

/// Shared immutable-cell publisher bridging control apply to `sp-storage` release checks (PR-5).
#[derive(Debug)]
pub struct AuthorityPublisher {
    published: Mutex<Option<Arc<PublishedAuthority>>>,
    storage_cell: Arc<AuthorityCell>,
}

impl Default for AuthorityPublisher {
    fn default() -> AuthorityPublisher {
        AuthorityPublisher::new()
    }
}

impl AuthorityPublisher {
    /// Creates an empty (unpublished) authority publisher (required initial state, PR-5).
    pub fn new() -> AuthorityPublisher {
        AuthorityPublisher {
            published: Mutex::new(None),
            storage_cell: Arc::new(AuthorityCell::empty()),
        }
    }

    /// Creates a publisher bound to an existing shared [`AuthorityCell`], clearing it to empty
    /// until the first control publication.
    pub fn with_storage_cell(storage_cell: Arc<AuthorityCell>) -> AuthorityPublisher {
        storage_cell.clear();
        AuthorityPublisher {
            published: Mutex::new(None),
            storage_cell,
        }
    }

    /// Returns the linked [`sp_storage::view::AuthorityCell`] for data-group release checks.
    pub fn storage_cell(&self) -> Arc<AuthorityCell> {
        self.storage_cell.clone()
    }

    /// Returns the currently published immutable [`PublishedAuthority`] without touching disk.
    pub fn current(&self) -> Option<Arc<PublishedAuthority>> {
        self.published
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Publishes an immutable [`PublishedAuthority`] snapshot derived strictly from applied
    /// [`ControlState`] (PR-5).
    pub fn publish_from_state(&self, state: &ControlState) -> Arc<PublishedAuthority> {
        let mut org_epochs = BTreeMap::new();
        let mut closing_orgs = BTreeSet::new();
        for (&org, rec) in state.authority().orgs() {
            org_epochs.insert(org, rec.policy_epoch);
            if rec.closing {
                closing_orgs.insert(org);
            }
        }
        let mut closing_projects = BTreeSet::new();
        for (&(org, project), rec) in state.authority().projects() {
            if rec.closing {
                closing_projects.insert((org, project));
            }
        }
        // Mirror committed tombstones and org-wide barrier epochs into AuthorityView so
        // `sp_storage::view::AuthorityCell::check_release` enforces them identically (D4-8).
        for (&(org, project), barrier) in state.authority().barriers() {
            if barrier.tombstone {
                match project {
                    None => {
                        closing_orgs.insert(org);
                    }
                    Some(proj) => {
                        closing_projects.insert((org, proj));
                    }
                }
            }
            if project.is_none() {
                let entry = org_epochs.entry(org).or_insert(0);
                if barrier.barrier_epoch > *entry {
                    *entry = barrier.barrier_epoch;
                }
            }
        }
        let view = AuthorityView {
            watermark: AuthorityWatermark {
                control_group: state.control_group(),
                term: state.applied_term(),
                applied_index: state.applied_index(),
            },
            org_epochs,
            closing_orgs,
            closing_projects,
        };
        let snap = Arc::new(PublishedAuthority {
            view: view.clone(),
            barriers: state.authority().barriers().clone(),
        });
        *self
            .published
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(snap.clone());
        self.storage_cell.publish(view);
        snap
    }

    /// Clears the published view back to empty on node restart (`D4-8`, PR-5).
    pub fn on_restart(&self) {
        *self
            .published
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.storage_cell.clear();
    }

    /// Clears the published view back to empty on snapshot install (`D4-8`, PR-5).
    pub fn on_snapshot_install(&self) {
        *self
            .published
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.storage_cell.clear();
    }

    /// Explicit PR-5 guard: a Raft heartbeat from the control leader carries NO applied state and
    /// NEVER publishes an empty cell or refreshes a stale policy image or watermark (`D4-8`).
    pub fn on_heartbeat(&self, _leader_id: u64, _term: u64, _contact_time_ns: i64) {
        // Intentionally a strict no-op: freshness comes ONLY from applied control state.
    }

    /// Evaluates a PR-5 release check against the current immutable cell without disk I/O or
    /// blocking on writers:
    /// * Unpublished or behind `required_control_index` / `required_term` -> retryable `stale`
    ///   (`Fault::at(Stage::NotCommitted, Cause::ReadBehind)`).
    /// * Closing org/project, stale `scope_policy_epoch`, or active barrier/tombstone ->
    ///   `Fault::at(Stage::NotCommitted, Cause::Forbidden)`.
    pub fn check_release(&self, req: &ReleaseCheck) -> Result<(), Fault> {
        let Some(snap) = self.current() else {
            return Err(Fault::at(Stage::NotCommitted, Cause::ReadBehind));
        };
        let wm = snap.view.watermark;
        if wm.applied_index < req.required_control_index
            || (req.required_term > 0 && wm.term < req.required_term)
        {
            return Err(Fault::at(Stage::NotCommitted, Cause::ReadBehind));
        }
        if snap.view.closing_orgs.contains(&req.org)
            || snap.view.closing_projects.contains(&(req.org, req.project))
        {
            return Err(Fault::at(Stage::NotCommitted, Cause::Forbidden));
        }
        if snap
            .view
            .org_epochs
            .get(&req.org)
            .is_some_and(|&epoch| req.scope_policy_epoch < epoch)
        {
            return Err(Fault::at(Stage::NotCommitted, Cause::Forbidden));
        }
        // Check org-wide and project-specific barriers/tombstones.
        for key in [(req.org, None), (req.org, Some(req.project))] {
            if let Some(barrier) = snap.barriers.get(&key)
                && (barrier.tombstone || req.scope_policy_epoch < barrier.barrier_epoch)
            {
                return Err(Fault::at(Stage::NotCommitted, Cause::Forbidden));
            }
        }
        Ok(())
    }

    /// Evaluates a PR-5 release check directly from an opaque `sp-auth` [`Scope`] (`D4-8`).
    pub fn check_scope_release(
        &self,
        scope: &Scope,
        project: Id,
        required_control_index: u64,
        required_term: u64,
    ) -> Result<(), Fault> {
        self.check_release(&ReleaseCheck {
            required_control_index,
            required_term,
            org: scope.org(),
            project,
            scope_policy_epoch: scope.policy_epoch().get(),
        })
    }
}
