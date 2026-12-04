//! The deny fence (design section 12; contract C12; rows `D12-3`, `D12-4`, `D12-13`, `D4-6`, `I-meta-17`).
//!
//! A deny is a command of the group's own log: [`crate::engine::Engine::deny`] proposes a fence entry to every open
//! group, each group's owner orders it with the writes, applies it (the `deny` and `tombstones` tables of the metadata
//! store hold it) and publishes the resulting [`DenySet`] into the group's [`DenyEpoch`] in the same owner step, before
//! the fence is acknowledged. The published set is immutable and swapped whole. Everything that hands data over (a scan
//! page, a live delivery, a receipt lookup, a release) reads the published set at the moment of the handoff, after the
//! data was built.
//!
//! # Fence entry (format version 1)
//!
//! A WAL entry payload that begins with the magic `SPDN` instead of `SPBE` (a batch), all integers little-endian:
//!
//! ```text
//!  0  4 magic "SPDN"      4  2 version, 1       6  2 number of predicates (1 to 64)
//!  8 16 organization     24 16 principal (the audit record)      40 16 operation
//! 56  8 policy epoch of the capability
//! 64 .. predicates, each: tag (1: project, 2: range), project (16) and, for a range, the signal (1), the start (8) and
//!       the end (8) of `[start, end)` (signed times with the sign bit flipped, so that they sort as unsigned)
//! ```
//!
//! # Ordering
//!
//! Apply decides every batch against the state at its position in the log (row `D12-4`): a batch ordered after a fence
//! that holds a record the fence denies is rejected, durably, with nothing stored; a batch ordered before the fence is
//! admitted under the old policy. A fence also advances the newest policy epoch the organization has (row `D4-6`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sp_auth::{EraseCapability, PolicyEpoch};
use sp_model::{Cause, Cursor, Fault, Id, InvalidReason, NormalizedBatch, Signal};

use crate::entry::{ErasureModePredicate, FenceProbe, Reader, Writer};

/// The most predicates one deny carries.
pub const MAX_PREDICATES: usize = 64;

/// Fixed header size of a deny fence (`SPDN` version 1) before its predicates.
pub const FENCE_HEADER_LEN: usize = 64;

const MAGIC: [u8; 4] = *b"SPDN";
const VERSION: u16 = 1;
const TAG_PROJECT: u8 = 1;
const TAG_RANGE: u8 = 2;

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

impl DeletePredicate {
    fn check(&self) -> Result<(), Fault> {
        match self {
            DeletePredicate::Project { .. } => Ok(()),
            DeletePredicate::Range {
                start_ns, end_ns, ..
            } if start_ns < end_ns => Ok(()),
            DeletePredicate::Range { .. } => Err(Fault::from(Cause::Invalid(InvalidReason::Batch))),
        }
    }
}

/// Where a deny committed: the cursor of its fence entry in each group that holds it, in slot order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DenyCursor {
    pub org: Id,
    pub policy_epoch: PolicyEpoch,
    pub fences: Vec<Cursor>,
}

/// A time as it sorts as an unsigned number.
pub(crate) fn bias(time_ns: i64) -> u64 {
    (time_ns as u64) ^ (1 << 63)
}

/// A time of a stored range, back as a signed number.
pub(crate) fn unbias(biased: u64) -> i64 {
    (biased ^ (1 << 63)) as i64
}

/// A denied range of one signal of one project, in biased times, with the policy epoch and the entry of the fence that
/// denied it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RangeDeny {
    start: u64,
    end: u64,
    epoch: u64,
    fence: u64,
}

/// An immutable set of denies: the retired projects, the denied ranges and the newest policy epoch of each
/// organization that a fence carried, with the entry of the fence that put each project and range in force (the cursor a
/// repeated deny is answered with, row `D12-14`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DenySet {
    retired_orgs: BTreeSet<Id>,
    projects: BTreeMap<(Id, Id), u64>,
    project_fences: BTreeMap<(Id, Id), u64>,
    ranges: BTreeMap<(Id, Id, u8), Vec<RangeDeny>>,
    orgs: BTreeMap<Id, u64>,
}

impl DenySet {
    /// The set the stored fences make: the rows of the `deny`, `tombstones` and `org_epochs` tables. The organization's
    /// epoch comes from its own table only, so a project whose identifier equals its organization's is a retirement.
    pub(crate) fn from_stored(
        denies: &[(crate::meta::DenyKey, crate::meta::Deny)],
        tombstones: &[(crate::meta::TombstoneKey, crate::meta::Tombstone)],
        org_epochs: &[(Id, crate::meta::OrgEpoch)],
    ) -> DenySet {
        let mut set = DenySet::default();
        for (org, held) in org_epochs {
            set.add_org_epoch(*org, held.epoch);
        }
        for (key, deny) in denies {
            set.add_project(key.org, key.project, deny.generation, deny.fence_index);
        }
        for (key, tombstone) in tombstones {
            set.add_range(
                (key.org, key.project, key.signal),
                (key.start_ns, tombstone.end_ns),
                tombstone.epoch,
                tombstone.fence_index,
            );
        }
        set
    }

    fn add_org_epoch(&mut self, org: Id, epoch: u64) {
        let newest = self.orgs.entry(org).or_insert(epoch);
        *newest = (*newest).max(epoch);
    }

    /// Returns a cloned [`DenySet`] with `org`'s monotonic policy epoch advanced to at least
    /// `epoch`, keeping live `ApplyState::deny` identical to reopened `DenySet::from_stored`.
    #[must_use]
    pub(crate) fn with_org_epoch(&self, org: Id, epoch: u64) -> DenySet {
        let mut set = self.clone();
        set.add_org_epoch(org, epoch);
        set
    }

    fn add_project(&mut self, org: Id, project: Id, epoch: u64, fence: u64) {
        // an epoch never moves backwards: a fence of an older capability keeps the newer epoch of the project, and the
        // fence that put the project at its epoch stays the one that did
        let before = self.projects.get(&(org, project)).copied();
        let newest = self.projects.entry((org, project)).or_insert(epoch);
        *newest = (*newest).max(epoch);
        if before.is_none_or(|held| epoch > held) {
            self.project_fences.insert((org, project), fence);
        }
        self.add_org_epoch(org, epoch);
    }

    fn add_range(&mut self, key: (Id, Id, u8), span: (u64, u64), epoch: u64, fence: u64) {
        let (start, end) = span;
        let ranges = self.ranges.entry(key).or_default();
        // every range a fence wrote is kept with its own epoch and fence: a retry of that fence finds its own entry
        if !ranges
            .iter()
            .any(|r| r.start == start && r.end == end && r.epoch == epoch)
        {
            ranges.push(RangeDeny {
                start,
                end,
                epoch,
                fence,
            });
        }
        self.add_org_epoch(key.0, epoch);
    }

    /// This set with the predicates of a fence of `org` at `epoch` added, the fence being the entry `index` of the log; this
    /// set is unchanged. A predicate that was in force before the fence is not added again: the fence writes no deny
    /// state for it (exactly what apply stores, so that a reopen makes the same set).
    #[must_use]
    pub(crate) fn with_fence(&self, fence: &Fence, index: u64) -> DenySet {
        let mut set = self.clone();
        set.add_org_epoch(fence.org, fence.epoch);
        for predicate in &fence.predicates {
            if self
                .predicate_in_force(fence.org, fence.epoch, predicate)
                .is_some()
            {
                continue;
            }
            match *predicate {
                DeletePredicate::Project { project } => {
                    set.add_project(fence.org, project, fence.epoch, index);
                }
                DeletePredicate::Range {
                    project,
                    signal,
                    start_ns,
                    end_ns,
                } => set.add_range(
                    (fence.org, project, signal.code()),
                    (bias(start_ns), bias(end_ns)),
                    fence.epoch,
                    index,
                ),
            }
        }
        set
    }

    /// The entry index of the fence that put `predicate` in force at `epoch` of `org`, when it already is (row `D12-14`):
    ///
    /// * a project: it is retired at an epoch that is not behind `epoch`; the answer is the fence that put it at its
    ///   current epoch (the stored row of the project keeps only that one);
    /// * a range: the project is retired at such an epoch, or ranges of the same signal with an epoch not behind `epoch`
    ///   cover it, alone or together. The answer is the earliest fence among the single ranges that contain it (so a retry
    ///   of a range that a wider one covers later still gets its own, original cursor), else the earliest among the ranges
    ///   that jointly cover it.
    pub(crate) fn predicate_in_force(
        &self,
        org: Id,
        epoch: u64,
        predicate: &DeletePredicate,
    ) -> Option<u64> {
        let retired = |project: Id| {
            self.projects
                .get(&(org, project))
                .filter(|held| **held >= epoch)
                .and_then(|_| self.project_fences.get(&(org, project)).copied())
        };
        match *predicate {
            DeletePredicate::Project { project } => retired(project),
            DeletePredicate::Range {
                project,
                signal,
                start_ns,
                end_ns,
            } => {
                let project_fence = retired(project);
                let (start, end) = (bias(start_ns), bias(end_ns));
                let mut near: Vec<&RangeDeny> = self
                    .ranges
                    .get(&(org, project, signal.code()))
                    .map(|ranges| {
                        ranges
                            .iter()
                            .filter(|r| r.epoch >= epoch && r.start < end && start < r.end)
                            .collect()
                    })
                    .unwrap_or_default();
                // the earliest fence that covers it: a later retirement of the project covers the range too, but the
                // range's own, earlier fence stays its original cursor
                let earliest = |own: Option<u64>| match (own, project_fence) {
                    (Some(own), Some(project)) => Some(own.min(project)),
                    (own, project) => own.or(project),
                };
                if let Some(single) = near
                    .iter()
                    .filter(|r| r.start <= start && end <= r.end)
                    .map(|r| r.fence)
                    .min()
                {
                    return earliest(Some(single));
                }
                near.sort_by_key(|r| r.start);
                let (mut reached, mut first) = (start, u64::MAX);
                for r in near {
                    if r.start > reached {
                        break;
                    }
                    reached = reached.max(r.end);
                    first = first.min(r.fence);
                    if reached >= end {
                        return earliest(Some(first));
                    }
                }
                earliest(None)
            }
        }
    }

    /// The entry index of the fence that put `fence` in force, when it already is (row `D12-14`): the organization's
    /// newest policy epoch is not behind the fence's and every predicate of it is in force. The answer is the latest of the
    /// per-predicate original cursors (the fence that completed it); `None` when something of it is not in force yet.
    pub(crate) fn in_force(&self, fence: &Fence) -> Option<u64> {
        let org = fence.org;
        if self.orgs.get(&org).is_none_or(|epoch| *epoch < fence.epoch) {
            return None;
        }
        let mut original = 0u64;
        for predicate in &fence.predicates {
            original = original.max(self.predicate_in_force(org, fence.epoch, predicate)?);
        }
        Some(original)
    }

    /// Builds a [`DenySet`] representing a Phase 2 deletion mode (`retire_org`, `retire_project`,
    /// or `historical_range`); refuses entity mode with typed non-retryable [`Cause::Unsupported`].
    pub(crate) fn from_phase2_mode(mode: &ErasureModePredicate) -> Result<DenySet, Fault> {
        mode.validate_phase2()?;
        let mut set = DenySet::default();
        match *mode {
            ErasureModePredicate::RetireOrg { org } => {
                set.retired_orgs.insert(org);
            }
            ErasureModePredicate::RetireProject { org, project } => {
                set.add_project(org, project, 1, 1);
            }
            ErasureModePredicate::HistoricalRange {
                org,
                project,
                signal,
                start_ns,
                end_ns,
            } => {
                set.add_range(
                    (org, project, signal.code()),
                    (bias(start_ns), bias(end_ns)),
                    1,
                    1,
                );
            }
            ErasureModePredicate::Entity { .. } => unreachable!("validated above"),
        }
        Ok(set)
    }

    /// Whether every row of `org` is denied (`retire_org`).
    pub fn denies_org(&self, org: Id) -> bool {
        self.retired_orgs.contains(&org)
    }

    /// Whether every row of `project` of `org` is denied.
    pub fn denies_project(&self, org: Id, project: Id) -> bool {
        self.denies_org(org) || self.projects.contains_key(&(org, project))
    }

    /// Whether a row of kind `kind` of `project` of `org` with a time in `[min_ns, max_ns]` may be hidden: the project
    /// is retired, or a denied range of the kind overlaps the interval. A file whose rows all lie outside it holds
    /// nothing an erasure removes.
    pub fn may_hide(&self, org: Id, project: Id, kind: Signal, min_ns: i64, max_ns: i64) -> bool {
        if self.denies_project(org, project) {
            return true;
        }
        let (low, high) = (bias(min_ns), bias(max_ns));
        self.ranges
            .get(&(org, project, kind.code()))
            .is_some_and(|ranges| ranges.iter().any(|r| r.start <= high && low < r.end))
    }

    /// Whether the row of kind `kind` at `time_ns` of `project` of `org` is hidden by a denied project or range.
    pub fn hides(&self, org: Id, project: Id, kind: Signal, time_ns: i64) -> bool {
        if self.denies_project(org, project) {
            return true;
        }
        let biased = bias(time_ns);
        self.ranges
            .get(&(org, project, kind.code()))
            .is_some_and(|ranges| ranges.iter().any(|r| r.start <= biased && biased < r.end))
    }

    /// The newest policy epoch a fence of `org` carried (`None`: no fence).
    pub fn org_epoch(&self, org: Id) -> Option<u64> {
        self.orgs.get(&org).copied()
    }

    /// Whether this set and `other` agree on everything that can hide a row of one of `projects` of `org`: the retirement
    /// of each project and its denied ranges of every signal. The policy epoch of the organization is judged separately.
    pub(crate) fn same_for(&self, other: &DenySet, org: Id, projects: &BTreeSet<Id>) -> bool {
        self.denies_org(org) == other.denies_org(org)
            && projects.iter().all(|project| {
                let key = (org, *project);
                self.projects.get(&key) == other.projects.get(&key)
                    && self.ranges_of(org, *project) == other.ranges_of(org, *project)
            })
    }

    /// The denied ranges of `project` of `org`, by signal.
    fn ranges_of(&self, org: Id, project: Id) -> Vec<(u8, &Vec<RangeDeny>)> {
        self.ranges
            .range((org, project, 0)..=(org, project, u8::MAX))
            .map(|((_, _, signal), ranges)| (*signal, ranges))
            .collect()
    }

    /// Whether a batch holds a record the set denies: an ordered write after the fence is rejected.
    pub fn rejects(&self, batch: &NormalizedBatch) -> bool {
        // a batch admitted under a policy epoch older than the organization's newest fence is an old-epoch write
        self.org_epoch(batch.org)
            .is_some_and(|epoch| batch.policy_epoch < epoch)
            || self.denies_project(batch.org, batch.project)
            || batch
                .records
                .iter()
                .any(|r| self.hides(batch.org, batch.project, r.kind, r.time_ns))
    }

    /// Whether the set denies nothing.
    pub fn is_empty(&self) -> bool {
        self.retired_orgs.is_empty()
            && self.projects.is_empty()
            && self.ranges.is_empty()
            && self.orgs.is_empty()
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
    current: Mutex<(Arc<DenySet>, u64)>,
}

impl DenyEpoch {
    pub fn new() -> DenyEpoch {
        DenyEpoch::default()
    }

    fn published(&self) -> MutexGuard<'_, (Arc<DenySet>, u64)> {
        self.current.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The published set.
    pub fn snapshot(&self) -> Arc<DenySet> {
        self.published().0.clone()
    }

    /// The published set and its version: the version changes with every publication, so a reader that filtered with a
    /// set verifies at its handoff that the set is still the published one ([`DenyEpoch::version`]).
    pub fn versioned(&self) -> (Arc<DenySet>, u64) {
        let guard = self.published();
        (guard.0.clone(), guard.1)
    }

    /// The version of the published set.
    pub fn version(&self) -> u64 {
        self.published().1
    }

    /// Whether the published set denies the whole project.
    pub fn denies(&self, org: Id, project: Id) -> bool {
        self.snapshot().denies_project(org, project)
    }

    /// Swaps in `set` (the owner's step; nothing else publishes).
    pub(crate) fn publish(&self, set: Arc<DenySet>) {
        let mut guard = self.published();
        guard.0 = set;
        guard.1 += 1;
    }
}

/// A decoded fence entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fence {
    pub org: Id,
    pub principal: Id,
    pub operation: Id,
    pub epoch: u64,
    pub predicates: Vec<DeletePredicate>,
}

/// Decodes only the 64-byte fixed header of a deny fence (`SPDN` version 1) without decoding its
/// predicates (used by [`crate::entry::decode_probe`]).
pub(crate) fn decode_fence_header(bytes: &[u8]) -> Result<FenceProbe, Fault> {
    let corrupt = || Fault::from(Cause::Corrupt);
    if bytes.len() < FENCE_HEADER_LEN {
        return Err(corrupt());
    }
    let mut r = Reader::new(&bytes[..FENCE_HEADER_LEN]);
    if r.array::<4>()? != MAGIC || r.u16()? != VERSION {
        return Err(corrupt());
    }
    let predicate_count = r.u16()?;
    if predicate_count == 0 || usize::from(predicate_count) > MAX_PREDICATES {
        return Err(corrupt());
    }
    let org = r.id()?;
    let principal = r.id()?;
    let operation = r.id()?;
    let policy_epoch = r.u64()?;
    Ok(FenceProbe {
        org,
        principal,
        operation,
        policy_epoch,
        predicate_count,
    })
}

/// Whether a WAL entry payload is a fence (a batch begins with another magic).
pub(crate) fn is_fence(payload: &[u8]) -> bool {
    payload.starts_with(&MAGIC)
}

/// The payload of the fence entry of `predicates` for the organization of `cap`, as the group's WAL carries it.
/// `operation` names the deny: two denies over the same start of a range do not collide.
pub fn fence_payload(
    cap: &EraseCapability,
    operation: Id,
    predicates: &[DeletePredicate],
) -> Result<Vec<u8>, Fault> {
    if predicates.is_empty() || predicates.len() > MAX_PREDICATES {
        return Err(Fault::from(Cause::TooLarge));
    }
    for predicate in predicates {
        predicate.check()?;
    }
    let mut w = Writer::default();
    w.raw(&MAGIC);
    w.u16(VERSION);
    w.u16(u16::try_from(predicates.len()).unwrap_or(u16::MAX));
    w.id(&cap.org());
    w.id(&cap.principal());
    w.id(&operation);
    w.u64(cap.policy_epoch().get());
    for predicate in predicates {
        match *predicate {
            DeletePredicate::Project { project } => {
                w.u8(TAG_PROJECT);
                w.id(&project);
            }
            DeletePredicate::Range {
                project,
                signal,
                start_ns,
                end_ns,
            } => {
                w.u8(TAG_RANGE);
                w.id(&project);
                w.u8(signal.code());
                w.u64(bias(start_ns));
                w.u64(bias(end_ns));
            }
        }
    }
    Ok(w.0)
}

/// The fence an entry payload holds; refuses payloads above [`crate::entry::MAX_ENTRY`] as
/// non-retryable [`Cause::TooLarge`], and any malformed bytes as `corrupt`.
pub(crate) fn decode_fence(bytes: &[u8]) -> Result<Fence, Fault> {
    crate::entry::check_entry_bound(bytes.len())?;
    let corrupt = || Fault::from(Cause::Corrupt);
    let mut r = Reader::new(bytes);
    if r.array::<4>()? != MAGIC || r.u16()? != VERSION {
        return Err(corrupt());
    }
    let count = usize::from(r.u16()?);
    if count == 0 || count > MAX_PREDICATES {
        return Err(corrupt());
    }
    let org = r.id()?;
    let principal = r.id()?;
    let operation = r.id()?;
    let epoch = r.u64()?;
    let mut predicates = Vec::with_capacity(count);
    for _ in 0..count {
        let predicate = match r.u8()? {
            TAG_PROJECT => DeletePredicate::Project { project: r.id()? },
            TAG_RANGE => {
                let project = r.id()?;
                let signal = Signal::from_code(r.u8()?).ok_or_else(corrupt)?;
                let start_ns = unbias(r.u64()?);
                let end_ns = unbias(r.u64()?);
                DeletePredicate::Range {
                    project,
                    signal,
                    start_ns,
                    end_ns,
                }
            }
            _ => return Err(corrupt()),
        };
        predicate.check().map_err(|_| corrupt())?;
        predicates.push(predicate);
    }
    if r.left() != 0 {
        return Err(corrupt());
    }
    Ok(Fence {
        org,
        principal,
        operation,
        epoch,
        predicates,
    })
}
