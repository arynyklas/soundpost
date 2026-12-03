//! The single-voter group: the five durability milestones as events of a sans-IO core, and the owner step that releases
//! a reply (plan, Global Constraints, "Durability"; Task 1.6).
//!
//! # The milestones
//!
//! An ACK is released only after five distinct milestones, each with its own event, in this order for every entry:
//!
//! 1. `Proposed`: the entry was handed to the WAL ([`Event::Proposed`]).
//! 2. `LocalPersisted{upto}`: the WAL certified it: its frames are synced **and** a frontier naming them is synced
//!    ([`Event::Wal`] carrying the completion that certified).
//! 3. `CommitAdvanced{term, cursor}`: a single voter derives the commit from certified persistence; Phase 2 replaces
//!    the source of this event.
//! 4. `ApplyCommitted{cut}`: the metadata transaction holding the applied cut, the terminal outcome and the receipt
//!    with its original deadlines committed ([`Event::ApplyCommitted`]).
//! 5. `ViewPublished{cut}`: the applied view covering it was published ([`Event::ViewPublished`]).
//!
//! and then `Released{op}`: the release check (scope and published deny epoch) and the reply are **one step** of the
//! owner, so the check and the handoff are one event in the owner's order. A fault before proposal, or a latch, replies
//! at once with `NotCommitted` or `Ambiguous`; after a latch nothing is released.
//!
//! # Sans-IO
//!
//! [`GroupCore`] never touches a disk: it consumes [`Event`]s and emits [`Action`]s (`WriteWal`, `SyncWal`, ... as the
//! WAL core's own actions, `CommitMeta`, `PublishView`, `Reply`). The driver executes them: the simulator inline with
//! injected faults, production on bounded worker pools, and feeds each completion back as an event carrying a
//! completion identity; a stale or duplicate one is dropped.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use sp_auth::{Permission, Scope};
use sp_model::{Cause, Fault, Id, Outcome, Receipt, Refusal};
use sp_sim::{Completion, CompletionId};

use crate::apply::{EntryOutcome, EntryRef, Staged};
use crate::cut::CutDone;
use crate::deny::{DenyEpoch, DenySet};
use crate::entry::MAX_ENTRY;
use crate::segment::{Segment, SegmentSet};
use crate::view::{AuthorityCell, View, ViewCell};
use crate::wal::core::{Action as WalAction, AppendError, CoreConfig, Input, IoResult, WalCore};
use crate::wal::{HardState, Locator, LogIndex, MAX_PAYLOAD, Proven, WalEvent, WalSegmentSummary};
use crate::window::{Row, Window};

/// The milestones of an entry, in their order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Milestone {
    Proposed,
    LocalPersisted,
    CommitAdvanced,
    ApplyCommitted,
    ViewPublished,
    Released,
}

/// One Raft-replicated entry handed from `ReplicaCore` to `GroupCore`'s single WAL owner (Task 2.16).
#[derive(Clone, Debug)]
pub struct ReplicatedEntry {
    pub index: u64,
    pub term: u64,
    /// Client operation token on the leader that proposed this entry (`None` on followers or Raft no-ops).
    pub token: Option<u64>,
    pub payload: Vec<u8>,
}

/// An asynchronous leader release gate request emitted after `ViewPublished` in replicated mode:
/// the driver must schedule an explicit Safe ReadIndex round bound to `(term, token, applied)` and
/// feed [`Event::ReleaseDecision`] back while the same owner still holds `term` (`plan2` Task 2.16).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseRequest {
    pub token: u64,
    pub term: u64,
    pub index: u64,
    pub applied: u64,
}

/// What a driver feeds the core.
#[derive(Debug)]
pub enum Event {
    /// A client operation proposes `payload` (an encoded batch); `token` names it in the replies.
    Proposed { token: u64, payload: Vec<u8> },
    /// Replicated persistence batch from `ReplicaCore` into the single WAL owner (`WalCore`):
    /// optionally truncates an uncommitted conflicting suffix starting at `truncate_from`, appends
    /// `entries` once, and orders `hard_state` in the same group commit.
    PersistReplicated {
        ready_number: u64,
        truncate_from: Option<u64>,
        entries: Vec<ReplicatedEntry>,
        hard_state: Option<HardState>,
    },
    /// Explicit quorum + locally-persisted commit advancement from `ReplicaCore` (PR-6: the
    /// single-voter `certified -> commit` derivation is deleted).
    CommitAdvanced { term: u64, index: u64 },
    /// The completion of a WAL action.
    Wal(Completion<IoResult>),
    /// The metadata transaction of cohort `id` committed: every entry up to `cut` is applied with these outcomes.
    ApplyCommitted {
        id: CompletionId,
        cut: u64,
        results: Vec<(u64, EntryOutcome)>,
    },
    /// The metadata transaction of cohort `id` failed: its outcome is unknown and the group latches.
    ApplyFailed { id: CompletionId },
    /// The applied view covering every entry up to `cut` was published.
    ViewPublished { cut: u64 },
    /// Result of the leader's explicit Safe ReadIndex release round bound to `(term, token, applied)`.
    /// In the same owner step as `Ok(())`, [`ReleaseGate::check`] validates domain serving, scope,
    /// published deny epoch, and the PR-5 [`AuthorityCell`] applied watermark before releasing the reply.
    ReleaseDecision {
        token: u64,
        term: u64,
        applied: u64,
        result: Result<(), Cause>,
    },
    /// The hard state of the log changes (a term, a vote): made durable in order with the entries around it.
    HardState(HardState),
}

/// What the core asks a driver to do.
#[derive(Debug)]
pub enum Action {
    /// A step of the WAL: write, sync, write the frontier, sync the frontier, rotate.
    Wal(WalAction),
    /// Apply these committed entries and commit the metadata transaction (applied cut, outcomes, receipts).
    CommitMeta {
        id: CompletionId,
        entries: Vec<EntryRef>,
    },
    /// Publish the applied view covering every entry up to `cut`.
    PublishView { cut: u64 },
    /// Answer the client operation `token`.
    Reply {
        token: u64,
        outcome: Outcome<Receipt>,
    },
}

/// The release check of the owner step: whether the reply of an operation may be released now.
pub trait ReleaseGate {
    /// `Ok` when the operation `token` may be released; the cause when it may not (its scope lost the grant, or the
    /// published deny epoch denies it).
    fn check(&mut self, token: u64) -> Result<(), Cause>;
}

/// What a core is made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupCoreConfig {
    pub group: Id,
    /// The life of the owner; a completion of another is dropped.
    pub incarnation: u64,
    /// See `wal::core::CoreConfig::segment_bytes`.
    pub segment_bytes: u64,
}

/// An entry the core has not finished with.
struct Entry {
    /// Raft term of this entry.
    term: u64,
    /// The client operation behind it (`None` for an entry no client of this life proposed).
    token: Option<u64>,
    payload: Arc<Vec<u8>>,
    locator: Option<Locator>,
    result: Option<EntryOutcome>,
}

/// An applied and view-published leader entry awaiting its explicit Safe ReadIndex release decision.
struct PendingRelease {
    index: u64,
    term: u64,
    result: Option<EntryOutcome>,
}

/// The default term for legacy non-replicated `Event::Proposed` calls.
const TERM: u64 = 1;

/// The sans-IO core of a group: owns the single [`WalCore`], advances commit ONLY on explicit
/// [`Event::CommitAdvanced`] (PR-6), drives metadata apply and view publication, and enforces
/// the owner-step release gate.
pub struct GroupCore {
    config: GroupCoreConfig,
    wal: WalCore,
    wal_group: u64,
    generation: u64,
    next_index: u64,
    entries: BTreeMap<u64, Entry>,
    persisted: u64,
    commit: u64,
    commit_term: u64,
    applied: u64,
    published: u64,
    meta_inflight: Option<(CompletionId, u64)>,
    meta_seq: u64,
    latched: bool,
    async_release: bool,
    pending_readies: VecDeque<(u64, u64)>,
    certified_readies: VecDeque<u64>,
    awaiting_release: BTreeMap<u64, PendingRelease>,
    release_requests: VecDeque<ReleaseRequest>,
    trace: Vec<(u64, Milestone)>,
    dropped: u64,
}

impl GroupCore {
    /// A core over the WAL whose proven prefix is `proven`, with every entry up to `applied` already applied.
    pub fn new(config: GroupCoreConfig, proven: &Proven, applied: u64) -> GroupCore {
        GroupCore::with_wal_state(
            config,
            proven,
            LogIndex::empty(proven.last_index, proven.last_term),
            Vec::new(),
            applied,
        )
    }

    /// [`GroupCore::new`] seeded with the recovered [`LogIndex`] and live WAL segment summaries (for PR-7 cuts).
    pub(crate) fn with_wal_state(
        config: GroupCoreConfig,
        proven: &Proven,
        index: LogIndex,
        summaries: Vec<WalSegmentSummary>,
        applied: u64,
    ) -> GroupCore {
        debug_assert_eq!(
            applied, proven.last_index,
            "an open replays every committed entry before the core starts"
        );
        GroupCore {
            wal: WalCore::with_index(
                CoreConfig {
                    incarnation: config.incarnation,
                    segment_bytes: config.segment_bytes,
                },
                proven,
                index,
                summaries,
            ),
            wal_group: proven.group,
            generation: proven.generation,
            config,
            next_index: proven.last_index.saturating_add(1),
            entries: BTreeMap::new(),
            persisted: proven.last_index,
            commit: applied,
            commit_term: proven.hard_state.term,
            applied,
            published: applied,
            meta_inflight: None,
            meta_seq: 1,
            latched: false,
            async_release: false,
            pending_readies: VecDeque::new(),
            certified_readies: VecDeque::new(),
            awaiting_release: BTreeMap::new(),
            release_requests: VecDeque::new(),
            trace: Vec::new(),
            dropped: 0,
        }
    }

    /// Creates a replicated [`GroupCore`] over a recovered WAL whose committed/applied cut is
    /// `applied <= proven.last_index`, pre-loading any certified uncommitted suffix entries
    /// `(index, term, locator, payload)` above `applied` so they can be applied cleanly once Raft
    /// commits them, with asynchronous Safe ReadIndex release gating enabled (Task 2.16).
    pub fn with_wal_state_replicated(
        config: GroupCoreConfig,
        proven: &Proven,
        index: LogIndex,
        summaries: Vec<WalSegmentSummary>,
        applied: u64,
        uncommitted: Vec<(u64, u64, Locator, Vec<u8>)>,
    ) -> GroupCore {
        assert!(
            applied <= proven.last_index,
            "recovered applied cut {applied} exceeds certified WAL last index {}",
            proven.last_index
        );
        let mut entries = BTreeMap::new();
        for (idx, term, locator, payload) in uncommitted {
            if idx > applied {
                entries.insert(
                    idx,
                    Entry {
                        term,
                        token: None,
                        payload: Arc::new(payload),
                        locator: Some(locator),
                        result: None,
                    },
                );
            }
        }
        GroupCore {
            wal: WalCore::with_index(
                CoreConfig {
                    incarnation: config.incarnation,
                    segment_bytes: config.segment_bytes,
                },
                proven,
                index,
                summaries,
            ),
            wal_group: proven.group,
            generation: proven.generation,
            config,
            next_index: proven.last_index.saturating_add(1),
            entries,
            persisted: proven.last_index,
            commit: applied,
            commit_term: proven.hard_state.term,
            applied,
            published: applied,
            meta_inflight: None,
            meta_seq: 1,
            latched: false,
            async_release: true,
            pending_readies: VecDeque::new(),
            certified_readies: VecDeque::new(),
            awaiting_release: BTreeMap::new(),
            release_requests: VecDeque::new(),
            trace: Vec::new(),
            dropped: 0,
        }
    }

    /// Enables or disables the asynchronous leader Safe ReadIndex release gate.
    pub fn with_async_release(mut self, enabled: bool) -> GroupCore {
        self.async_release = enabled;
        self
    }

    pub(crate) fn wal(&self) -> &WalCore {
        &self.wal
    }

    /// Canonical in-memory log index owned by this group's single WAL.
    pub fn wal_log_index(&self) -> &LogIndex {
        self.wal.log_index()
    }

    /// Drains `ready_number` values whose WAL persistence batch has been certified (strict PR-2).
    pub fn take_certified_readies(&mut self) -> Vec<u64> {
        self.certified_readies.drain(..).collect()
    }

    /// Drains asynchronous leader release requests awaiting a Safe ReadIndex round.
    pub fn take_release_requests(&mut self) -> Vec<ReleaseRequest> {
        self.release_requests.drain(..).collect()
    }

    /// Detaches an already-resolved client operation token from in-flight entries, pending
    /// asynchronous release state, and queued release requests so a deposed or timed-out token
    /// can never produce a duplicate reply.
    pub fn cancel_token(&mut self, token: u64) {
        for entry in self.entries.values_mut() {
            if entry.token == Some(token) {
                entry.token = None;
            }
        }
        self.awaiting_release.remove(&token);
        self.release_requests.retain(|req| req.token != token);
    }

    /// Certified WAL locator for `index` from this core's single [`WalCore`].
    pub fn locator_of(&self, index: u64) -> Option<Locator> {
        self.wal.log_index().locator_of(index)
    }

    pub(crate) fn reinstall_retained(&mut self, proven: &Proven, log_index: LogIndex) {
        self.wal.reinstall_after_cut(proven, log_index);
        self.generation = proven.generation;
    }

    /// Consumes one event and returns the actions it causes, in order. `gate` is asked, in this same call, for every
    /// entry the event releases.
    pub fn handle(&mut self, event: Event, gate: &mut dyn ReleaseGate) -> Vec<Action> {
        let mut out = Vec::new();
        match event {
            Event::Proposed { token, payload } => self.propose(token, payload, &mut out),
            Event::PersistReplicated {
                ready_number,
                truncate_from,
                entries,
                hard_state,
            } => {
                self.persist_replicated(ready_number, truncate_from, entries, hard_state, &mut out)
            }
            Event::CommitAdvanced { term, index } => self.on_commit_advanced(term, index, &mut out),
            Event::Wal(completion) => self.on_wal(completion, &mut out),
            Event::ApplyCommitted { id, cut, results } => {
                self.on_applied(id, cut, results, &mut out);
            }
            Event::ApplyFailed { id } => {
                if self.latched || self.meta_inflight.map(|(i, _)| i) != Some(id) {
                    self.dropped += 1;
                } else {
                    self.latch(&mut out);
                }
            }
            Event::ViewPublished { cut } => self.on_published(cut, gate, &mut out),
            Event::ReleaseDecision {
                token,
                term,
                applied,
                result,
            } => self.on_release_decision(token, term, applied, result, gate, &mut out),
            Event::HardState(hard_state) => self.propose_hard_state(hard_state, &mut out),
        }
        out
    }

    fn mark(&mut self, index: u64, milestone: Milestone) {
        #[cfg(any(test, feature = "testing"))]
        self.trace.push((index, milestone));
        #[cfg(not(any(test, feature = "testing")))]
        let _ = (index, milestone);
    }

    fn propose(&mut self, token: u64, payload: Vec<u8>, out: &mut Vec<Action>) {
        let refuse = |cause: Cause, out: &mut Vec<Action>| {
            out.push(Action::Reply {
                token,
                outcome: Outcome::not_committed(cause),
            });
        };
        if self.latched {
            return refuse(Cause::Latched, out);
        }
        if payload.len() > MAX_PAYLOAD as usize {
            return refuse(Cause::TooLarge, out);
        }
        let index = self.next_index;
        let shared = Arc::new(payload);
        let input = Input::Entry {
            index,
            term: TERM,
            payload: shared.as_ref().clone(),
        };
        match self.wal.append(vec![input]) {
            Ok((_, actions)) => {
                self.next_index += 1;
                self.entries.insert(
                    index,
                    Entry {
                        term: TERM,
                        token: Some(token),
                        payload: shared,
                        locator: None,
                        result: None,
                    },
                );
                self.mark(index, Milestone::Proposed);
                out.extend(actions.actions.into_iter().map(Action::Wal));
            }
            Err(AppendError::Latched(_)) => refuse(Cause::Latched, out),
            Err(AppendError::TooLarge { .. }) => refuse(Cause::TooLarge, out),
            // the index space or the frontier sequence is used up: refused before any I/O, for good (row `C01-9`)
            Err(AppendError::IndexExhausted | AppendError::SequenceExhausted) => {
                refuse(Cause::FailedClosed, out);
            }
            Err(_) => refuse(Cause::Untyped, out),
        }
    }

    fn persist_replicated(
        &mut self,
        ready_number: u64,
        truncate_from: Option<u64>,
        entries: Vec<ReplicatedEntry>,
        hard_state: Option<HardState>,
        out: &mut Vec<Action>,
    ) {
        if self.latched {
            self.dropped += 1;
            return;
        }
        let mut inputs = Vec::with_capacity(entries.len() + usize::from(hard_state.is_some()));
        let mut staged_entries = Vec::with_capacity(entries.len());
        for e in entries {
            let shared = Arc::new(e.payload);
            inputs.push(Input::Entry {
                index: e.index,
                term: e.term,
                payload: shared.as_ref().clone(),
            });
            staged_entries.push((e.index, e.term, e.token, shared));
        }
        if let Some(hs) = hard_state {
            inputs.push(Input::HardState(hs));
        }
        if truncate_from.is_none() && inputs.is_empty() {
            if let Some(&(last_batch, _)) = self.pending_readies.back() {
                self.pending_readies.push_back((last_batch, ready_number));
            } else {
                self.certified_readies.push_back(ready_number);
            }
            return;
        }
        let res = match truncate_from {
            Some(from) => {
                if from <= self.commit {
                    self.latch(out);
                    return;
                }
                self.wal.truncate_and_append(from, inputs)
            }
            None => self.wal.append(inputs),
        };
        match res {
            Ok((batch_id, actions)) => {
                if let Some(from) = truncate_from {
                    let _ = self.entries.split_off(&from);
                    self.next_index = from;
                    self.persisted = self.persisted.min(from.saturating_sub(1));
                }
                for (index, term, token, payload) in staged_entries {
                    self.next_index = index.saturating_add(1);
                    self.entries.insert(
                        index,
                        Entry {
                            term,
                            token,
                            payload,
                            locator: None,
                            result: None,
                        },
                    );
                    self.mark(index, Milestone::Proposed);
                }
                self.pending_readies.push_back((batch_id, ready_number));
                out.extend(actions.actions.into_iter().map(Action::Wal));
            }
            Err(_) => self.latch(out),
        }
    }

    fn on_commit_advanced(&mut self, term: u64, index: u64, out: &mut Vec<Action>) {
        if self.latched || index <= self.commit || index > self.persisted {
            self.dropped += 1;
            return;
        }
        for i in (self.commit + 1)..=index {
            self.mark(i, Milestone::CommitAdvanced);
        }
        self.commit = index;
        self.commit_term = term;
        self.start_apply(out);
    }

    fn on_wal(&mut self, completion: Completion<IoResult>, out: &mut Vec<Action>) {
        if self.latched {
            self.dropped += 1;
            return;
        }
        let actions = self.wal.on_completion(completion);
        out.extend(actions.actions.into_iter().map(Action::Wal));
        for event in actions.events {
            match event {
                WalEvent::Latched(_) => {
                    self.latch(out);
                    return;
                }
                WalEvent::Certified {
                    through_batch,
                    frames,
                    ..
                } => {
                    for frame in frames {
                        if frame.kind != crate::wal::Kind::Entry {
                            continue;
                        }
                        if let Some(entry) = self.entries.get_mut(&frame.locator.index)
                            && entry.term == frame.locator.term
                        {
                            entry.locator = Some(frame.locator);
                            self.mark(frame.locator.index, Milestone::LocalPersisted);
                        }
                    }
                    // PR-6: WAL certification updates local persistence ONLY; commit advances
                    // strictly on explicit `Event::CommitAdvanced { term, index }` from ReplicaCore.
                    // Never advance `persisted` past an entry whose replacement (e.g. conflicting
                    // truncation) is still in flight without a term-matched locator.
                    let wal_last = self.wal.certified_last_index();
                    let first_uncertified = self
                        .entries
                        .iter()
                        .find_map(|(&idx, e)| e.locator.is_none().then_some(idx));
                    self.persisted = match first_uncertified {
                        Some(u) => wal_last.min(u.saturating_sub(1)),
                        None => wal_last,
                    };
                    while let Some(&(batch_id, ready_number)) = self.pending_readies.front() {
                        if batch_id <= through_batch {
                            self.pending_readies.pop_front();
                            self.certified_readies.push_back(ready_number);
                        } else {
                            break;
                        }
                    }
                }
                WalEvent::Refused => {
                    if !self.pending_readies.is_empty() {
                        // In replicated mode `ReplicaCore` already called `advance_append_async`
                        // and cannot roll back an in-flight Ready; latch fail-closed so the
                        // driver delivers `PersistError::Latched` instead of stalling forever.
                        self.latch(out);
                        return;
                    }
                    self.refuse_uncertified(out);
                }
            }
        }
    }

    /// The WAL gave back every batch it had not certified (a segment could not be created for want of a resource,
    /// ruling R-39): those entries are not in the log. Each client is told it was not committed and may repeat the
    /// operation, and the next entry goes where the log ends.
    fn refuse_uncertified(&mut self, out: &mut Vec<Action>) {
        let refused = self.entries.split_off(&(self.persisted + 1));
        self.next_index = self.persisted + 1;
        for (_, entry) in refused {
            if let Some(token) = entry.token {
                out.push(Action::Reply {
                    token,
                    outcome: Outcome::not_committed(Cause::RetryableRefusal(Refusal::Overloaded)),
                });
            }
        }
    }

    /// Hands the committed, unapplied entries to apply, one cohort at a time: the cohort is whatever is committed when
    /// the previous transaction has completed, so a transaction commits once per cohort, not per entry.
    fn start_apply(&mut self, out: &mut Vec<Action>) {
        if self.latched || self.meta_inflight.is_some() || self.commit <= self.applied {
            return;
        }
        let mut cohort = Vec::new();
        for index in self.applied + 1..=self.commit {
            let Some(entry) = self.entries.get(&index) else {
                // An entry that is committed but unknown to the owner: nothing can apply it.
                self.latch(out);
                return;
            };
            let Some(locator) = entry.locator else {
                self.latch(out);
                return;
            };
            cohort.push(EntryRef {
                index,
                term: entry.term,
                locator,
                payload: entry.payload.clone(),
            });
        }
        let id = CompletionId {
            incarnation: self.config.incarnation,
            group: self.wal_group,
            generation: self.generation,
            seq: self.meta_seq,
            op: 1,
        };
        self.meta_seq += 1;
        self.meta_inflight = Some((id, self.commit));
        out.push(Action::CommitMeta {
            id,
            entries: cohort,
        });
    }

    fn on_applied(
        &mut self,
        id: CompletionId,
        cut: u64,
        results: Vec<(u64, EntryOutcome)>,
        out: &mut Vec<Action>,
    ) {
        let expected = self.meta_inflight;
        if self.latched || expected.map(|(i, _)| i) != Some(id) {
            self.dropped += 1;
            return;
        }
        if expected.map(|(_, to)| to) != Some(cut) {
            // The transaction applied another range than the one asked for: nothing can be trusted.
            self.latch(out);
            return;
        }
        self.meta_inflight = None;
        let before = self.applied;
        self.applied = cut;
        for (index, outcome) in results {
            if let Some(entry) = self.entries.get_mut(&index) {
                entry.result = Some(outcome);
            }
        }
        for index in before + 1..=cut {
            self.mark(index, Milestone::ApplyCommitted);
        }
        out.push(Action::PublishView { cut });
        self.start_apply(out);
    }

    fn on_published(&mut self, cut: u64, gate: &mut dyn ReleaseGate, out: &mut Vec<Action>) {
        if self.latched || cut > self.applied || cut <= self.published {
            self.dropped += 1;
            return;
        }
        let before = self.published;
        self.published = cut;
        for index in before + 1..=cut {
            self.mark(index, Milestone::ViewPublished);
            let Some(entry) = self.entries.remove(&index) else {
                continue;
            };
            let Some(token) = entry.token else { continue };
            if self.async_release {
                self.awaiting_release.insert(
                    token,
                    PendingRelease {
                        index,
                        term: entry.term,
                        result: entry.result,
                    },
                );
                self.release_requests.push_back(ReleaseRequest {
                    token,
                    term: entry.term,
                    index,
                    applied: cut,
                });
                continue;
            }
            // the release check and the handoff of the reply are one step
            let outcome = match (gate.check(token), entry.result) {
                (Ok(()), Some(EntryOutcome::Admitted(receipt))) => Outcome::Applied(receipt),
                (Ok(()), Some(EntryOutcome::Rejected(cause))) => Outcome::applied_rejected(cause),
                // a result the apply did not record (or a Raft internal no-op) cannot be released as an admission
                (Ok(()), Some(EntryOutcome::NoOp) | None) => Outcome::ambiguous(Cause::Untyped),
                // committed and applied, but the scope/authority may not have it any more
                (Err(cause), _) => Outcome::ambiguous(cause),
            };
            self.mark(index, Milestone::Released);
            out.push(Action::Reply { token, outcome });
        }
    }

    fn on_release_decision(
        &mut self,
        token: u64,
        term: u64,
        applied: u64,
        result: Result<(), Cause>,
        gate: &mut dyn ReleaseGate,
        out: &mut Vec<Action>,
    ) {
        if self.latched {
            self.dropped += 1;
            return;
        }
        let Some(pending) = self.awaiting_release.remove(&token) else {
            self.dropped += 1;
            return;
        };
        let outcome = match result {
            Ok(()) if pending.term == term && applied >= pending.index => {
                // Same owner step: domain serving, scope, published deny epoch, and PR-5 authority watermark.
                match (gate.check(token), pending.result) {
                    (Ok(()), Some(EntryOutcome::Admitted(receipt))) => Outcome::Applied(receipt),
                    (Ok(()), Some(EntryOutcome::Rejected(cause))) => {
                        Outcome::applied_rejected(cause)
                    }
                    (Ok(()), Some(EntryOutcome::NoOp) | None) => Outcome::ambiguous(Cause::Untyped),
                    (Err(cause), _) => Outcome::ambiguous(cause),
                }
            }
            Ok(()) => Outcome::ambiguous(Cause::NoLeader),
            Err(cause) => Outcome::ambiguous(cause),
        };
        self.mark(pending.index, Milestone::Released);
        out.push(Action::Reply { token, outcome });
    }

    /// The group latched: nothing is proposed, applied or released any more. Every operation that has not been answered
    /// is answered `Ambiguous`, with the latch: it may have committed, and the caller must not retry it as new.
    fn latch(&mut self, out: &mut Vec<Action>) {
        if self.latched {
            return;
        }
        self.latched = true;
        self.meta_inflight = None;
        self.pending_readies.clear();
        self.certified_readies.clear();
        self.release_requests.clear();
        for (_, entry) in std::mem::take(&mut self.entries) {
            if let Some(token) = entry.token {
                out.push(Action::Reply {
                    token,
                    outcome: Outcome::ambiguous(Cause::Latched),
                });
            }
        }
        for (token, _) in std::mem::take(&mut self.awaiting_release) {
            out.push(Action::Reply {
                token,
                outcome: Outcome::ambiguous(Cause::Latched),
            });
        }
    }

    /// Latches the group from an external fatal failure (such as a corrupt cut): stops all future work and answers
    /// every pending operation `Ambiguous(Latched)`.
    pub fn fail_closed(&mut self) -> Vec<Action> {
        let mut out = Vec::new();
        self.latch(&mut out);
        out
    }

    /// The milestones reached so far, as `(entry index, milestone)` in the order they were reached.
    pub fn trace(&self) -> &[(u64, Milestone)] {
        &self.trace
    }

    /// The last entry the WAL certified.
    pub fn persisted(&self) -> u64 {
        self.persisted
    }

    /// The commit index (advanced explicitly by `Event::CommitAdvanced`).
    pub fn commit(&self) -> u64 {
        self.commit
    }

    /// The last entry whose metadata transaction committed.
    pub fn applied(&self) -> u64 {
        self.applied
    }

    /// The last entry the published view covers.
    pub fn published(&self) -> u64 {
        self.published
    }

    /// Whether the group latched: nothing is proposed, applied or released any more.
    pub fn is_latched(&self) -> bool {
        self.latched
    }

    /// The hard state the WAL certified (the seed at its base when none was written): what an erasure carries into the
    /// next WAL.
    pub fn hard_state(&self) -> HardState {
        self.wal.certified_hard_state()
    }

    fn propose_hard_state(&mut self, hard_state: HardState, out: &mut Vec<Action>) {
        if self.latched {
            return;
        }
        match self.wal.append(vec![Input::HardState(hard_state)]) {
            Ok((_, actions)) => out.extend(actions.actions.into_iter().map(Action::Wal)),
            Err(_) => self.latch(out),
        }
    }

    /// The last committed term fed via [`Event::CommitAdvanced`].
    pub fn commit_term(&self) -> u64 {
        self.commit_term
    }

    /// Whether nothing is in flight: every entry proposed is released, no cohort is being applied and the WAL has
    /// nothing queued or being written.
    pub fn is_idle(&self) -> bool {
        self.entries.is_empty()
            && self.awaiting_release.is_empty()
            && self.meta_inflight.is_none()
            && self.wal.is_idle()
    }

    /// The client operation behind the entry `index`, while the entry is not released yet.
    pub fn token_of(&self, index: u64) -> Option<u64> {
        self.entries.get(&index).and_then(|entry| entry.token)
    }

    /// How many completions the core dropped as stale, duplicate or unexpected.
    pub fn dropped_completions(&self) -> u64 {
        self.dropped + self.wal.dropped_completions()
    }
}

/// What the owner step knows of a client operation to check its release.
#[derive(Clone, Debug)]
pub struct OpMeta {
    pub scope: Scope,
    pub org: Id,
    pub project: Id,
    pub source: Id,
}

/// The effects the owner step has outside itself; the driver implements them (the simulator inline, production by
/// handing work to its pools).
pub trait Dispatch {
    /// Executes a WAL action; its completion is fed back with [`GroupRt::on_wal`].
    fn wal(&mut self, action: WalAction);
    /// Applies and commits a cohort; its result is fed back with [`GroupRt::on_applied`].
    fn meta(&mut self, id: CompletionId, entries: Vec<EntryRef>);
    /// Seals the rows of the entries up to `limit` into a new generation; its result is fed back with
    /// [`GroupRt::on_cut`].
    fn cut(&mut self, limit: u64);
    /// Delivers the answer of an operation.
    fn reply(&mut self, token: u64, outcome: Outcome<Receipt>);
    /// Reports a crash point (`wal_synced`, `view_published`).
    fn point(&mut self, name: &'static str);
    /// The group failed closed: latches its write domain (ruling R-14), so that the node is unready from this instant.
    /// The simulator, which has no node, ignores it.
    fn latch_domain(&mut self) {}
}

/// How often a group seals its window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CutSchedule {
    /// The cut of the live generation: every entry up to it is sealed.
    pub sealed_cut: u64,
    /// A cut is due when the applied index reaches this; the next is `every` entries after that cut. `u64::MAX`: never.
    pub next: u64,
    pub every: u64,
}

impl CutSchedule {
    /// The schedule of the group of `slot`: a cut every `every` entries (`u64::MAX`: never on its own), the first one
    /// staggered by the slot, so the 64 groups do not cut at the same moment: slot `s` is first due `every * s / 64`
    /// entries earlier than slot 0 is, and never less than one entry after `sealed_cut`.
    pub fn staggered(slot: sp_model::RouteSlot, sealed_cut: u64, every: u64) -> CutSchedule {
        let next = if every == u64::MAX {
            u64::MAX
        } else {
            let early = u64::try_from(u128::from(every) * u128::from(slot.get()) / 64).unwrap_or(0);
            sealed_cut.saturating_add(every.saturating_sub(early).max(1))
        };
        CutSchedule {
            sealed_cut,
            next,
            every,
        }
    }
}

/// Whether the write domain still serves: not latched, not acknowledged since the owner was opened. Read in the owner
/// step that releases a reply, as the WAL's final certification gate is read before it reports certified state.
pub type DomainGate = Arc<dyn Fn() -> bool + Send + Sync>;

/// The release check of the owner step: the domain, the PR-5 authority cell, the scope of the
/// operation, and the published deny epoch.
struct RtGate<'a> {
    ops: &'a BTreeMap<u64, OpMeta>,
    op_watermarks: &'a BTreeMap<u64, u64>,
    fences: &'a BTreeSet<u64>,
    deny: &'a DenyEpoch,
    serving: &'a DomainGate,
    authority: Option<&'a AuthorityCell>,
}

impl ReleaseGate for RtGate<'_> {
    fn check(&mut self, token: u64) -> Result<(), Cause> {
        // a latch that came in after the metadata commit (a newer WAL failure) means nothing is released as applied
        if !(self.serving)() {
            return Err(Cause::Latched);
        }
        // a fence is released when it is applied and published: nothing of a scope is checked
        if self.fences.contains(&token) {
            return Ok(());
        }
        let Some(op) = self.ops.get(&token) else {
            return Err(Cause::Untyped);
        };
        if let Some(cell) = self.authority {
            let required = self.op_watermarks.get(&token).copied().unwrap_or(0);
            cell.check_release(required, op.org, op.project, op.scope.policy_epoch().get())?;
        }
        let scope = &op.scope;
        if scope.org() != op.org
            || scope.principal() != op.source
            || !scope.allows(op.project, Permission::TelemetryIngest)
            || self.deny.denies(op.org, op.project)
        {
            return Err(Cause::Forbidden);
        }
        Ok(())
    }
}

/// The owner of one group on its event loop: the core, the published view, the table of operations and the cut
/// schedule. Every method is one owner step: it feeds the core, executes the actions it returns through the
/// [`Dispatch`], and does the release check and the handoff of a reply in the same step.
pub struct GroupRt {
    core: GroupCore,
    group: Id,
    cell: Arc<ViewCell>,
    window: Window,
    segments: Arc<SegmentSet>,
    ops: BTreeMap<u64, OpMeta>,
    /// Required PR-5 control-group applied watermark per client token (default 0).
    op_watermarks: BTreeMap<u64, u64>,
    /// The operations that are deny fences.
    fences: BTreeSet<u64>,
    /// The rows of applied cohorts whose view is not published yet, by the cut of the cohort.
    stash: BTreeMap<u64, Vec<Row>>,
    deny: Arc<DenyEpoch>,
    serving: DomainGate,
    /// Optional PR-5 control-group applied authority cell checked in the release step.
    authority: Option<Arc<AuthorityCell>>,
    schedule: CutSchedule,
    cut_inflight: bool,
    cut_limit: u64,
    /// The domain was told the group failed closed.
    domain_latched: bool,
    /// The file generation the published views are of.
    era: u64,
}

impl GroupRt {
    /// The owner of a group whose view the open already published into `cell` (`window` and `segments` are that
    /// view's).
    pub fn new(
        core: GroupCore,
        cell: Arc<ViewCell>,
        window: Window,
        segments: Arc<SegmentSet>,
        deny: Arc<DenyEpoch>,
        serving: DomainGate,
        schedule: CutSchedule,
    ) -> GroupRt {
        let era = cell.current().era;
        GroupRt {
            group: core.config.group,
            core,
            cell,
            window,
            segments,
            ops: BTreeMap::new(),
            op_watermarks: BTreeMap::new(),
            fences: BTreeSet::new(),
            stash: BTreeMap::new(),
            deny,
            serving,
            authority: None,
            schedule,
            cut_inflight: false,
            cut_limit: 0,
            domain_latched: false,
            era,
        }
    }

    /// Attaches a PR-5 [`AuthorityCell`] consulted in the same owner step as reply release.
    pub fn set_authority(&mut self, cell: Option<Arc<AuthorityCell>>) {
        self.authority = cell;
    }

    /// Registers client operation metadata for a Raft-replicated proposal token (`required_control_index`
    /// is checked against the PR-5 [`AuthorityCell`] on release).
    pub fn register_op(&mut self, token: u64, meta: OpMeta, required_control_index: u64) {
        self.ops.insert(token, meta);
        if required_control_index > 0 {
            self.op_watermarks.insert(token, required_control_index);
        }
    }

    /// Registers a deny-fence proposal token.
    pub fn register_fence(&mut self, token: u64) {
        self.fences.insert(token);
    }

    /// Removes registered metadata for a proposal token that failed before commit/release.
    pub fn unregister_op(&mut self, token: u64) {
        self.ops.remove(&token);
        self.op_watermarks.remove(&token);
        self.fences.remove(&token);
    }

    /// Cancels an already-resolved proposal token across both `GroupCore` and `GroupRt` metadata
    /// so it can never produce a duplicate reply after step-down or deadline expiry.
    pub fn cancel_op(&mut self, token: u64) {
        self.core.cancel_token(token);
        self.unregister_op(token);
    }

    /// Persists a Raft `Ready` batch into `GroupCore`'s single WAL owner (`WalCore`), writing each
    /// entry payload once and tracking `ready_number` for strict PR-2 certification.
    pub fn persist_replicated(
        &mut self,
        d: &mut dyn Dispatch,
        ready_number: u64,
        truncate_from: Option<u64>,
        entries: Vec<ReplicatedEntry>,
        hard_state: Option<HardState>,
    ) {
        let mut gate = RtGate {
            ops: &self.ops,
            op_watermarks: &self.op_watermarks,
            fences: &self.fences,
            deny: &self.deny,
            serving: &self.serving,
            authority: self.authority.as_deref(),
        };
        let actions = self.core.handle(
            Event::PersistReplicated {
                ready_number,
                truncate_from,
                entries,
                hard_state,
            },
            &mut gate,
        );
        self.run(d, actions);
    }

    /// Advances the group's commit index explicitly (PR-6: called after quorum + local certification).
    pub fn on_commit_advanced(&mut self, d: &mut dyn Dispatch, term: u64, index: u64) {
        let mut gate = RtGate {
            ops: &self.ops,
            op_watermarks: &self.op_watermarks,
            fences: &self.fences,
            deny: &self.deny,
            serving: &self.serving,
            authority: self.authority.as_deref(),
        };
        let actions = self
            .core
            .handle(Event::CommitAdvanced { term, index }, &mut gate);
        self.run(d, actions);
    }

    /// Delivers the outcome of the leader's explicit Safe ReadIndex release round in the same owner
    /// step as checking scope, published deny epoch, domain latch, and PR-5 authority watermark.
    pub fn on_release_decision(
        &mut self,
        d: &mut dyn Dispatch,
        token: u64,
        term: u64,
        applied: u64,
        result: Result<(), Cause>,
    ) {
        let mut gate = RtGate {
            ops: &self.ops,
            op_watermarks: &self.op_watermarks,
            fences: &self.fences,
            deny: &self.deny,
            serving: &self.serving,
            authority: self.authority.as_deref(),
        };
        let actions = self.core.handle(
            Event::ReleaseDecision {
                token,
                term,
                applied,
                result,
            },
            &mut gate,
        );
        self.run(d, actions);
    }

    /// Drains certified Raft `ready_number`s from `GroupCore`'s single WAL owner.
    pub fn take_certified_readies(&mut self) -> Vec<u64> {
        self.core.take_certified_readies()
    }

    /// Drains pending asynchronous Safe ReadIndex release requests emitted after `ViewPublished`.
    pub fn take_release_requests(&mut self) -> Vec<ReleaseRequest> {
        self.core.take_release_requests()
    }

    /// Latches the group from an external fatal failure (e.g. Raft core latch or corrupt snapshot).
    pub fn fail_closed(&mut self, d: &mut dyn Dispatch) {
        let actions = self.core.fail_closed();
        self.run(d, actions);
    }

    /// The hard state of the log changes (a term, a vote): the owner orders it with the entries around it. A single
    /// voter never does this by itself; the multi-voter phase will, and the log of a group must carry it across an
    /// erasure (the next WAL's frontier is seeded with the hard state the old one certified).
    pub fn propose_hard_state(&mut self, d: &mut dyn Dispatch, hard_state: HardState) {
        let mut gate = RtGate {
            ops: &self.ops,
            op_watermarks: &self.op_watermarks,
            fences: &self.fences,
            deny: &self.deny,
            serving: &self.serving,
            authority: self.authority.as_deref(),
        };
        let actions = self.core.handle(Event::HardState(hard_state), &mut gate);
        self.run(d, actions);
    }

    /// A client operation proposes a batch (already validated and encoded).
    pub fn propose(&mut self, d: &mut dyn Dispatch, token: u64, meta: OpMeta, payload: Vec<u8>) {
        self.ops.insert(token, meta);
        self.propose_entry(d, token, payload);
    }

    /// A client operation proposes a deny fence (an encoded fence entry, [`crate::deny::fence_payload`]): the owner
    /// orders it with the writes, and its release checks the domain only (the capability was checked at the seam).
    pub fn propose_fence(&mut self, d: &mut dyn Dispatch, token: u64, payload: Vec<u8>) {
        self.fences.insert(token);
        self.propose_entry(d, token, payload);
    }

    fn propose_entry(&mut self, d: &mut dyn Dispatch, token: u64, payload: Vec<u8>) {
        // Refuse replicated data-group entries above MAX_ENTRY before proposing to the WAL core
        // (non-retryable TooLarge; D6-18). A latched group still reports Latched via GroupCore.
        if !self.core.is_latched() && payload.len() > MAX_ENTRY {
            self.ops.remove(&token);
            self.op_watermarks.remove(&token);
            self.fences.remove(&token);
            d.reply(token, Outcome::not_committed(Cause::TooLarge));
            return;
        }
        let mut gate = RtGate {
            ops: &self.ops,
            op_watermarks: &self.op_watermarks,
            fences: &self.fences,
            deny: &self.deny,
            serving: &self.serving,
            authority: self.authority.as_deref(),
        };
        let actions = self
            .core
            .handle(Event::Proposed { token, payload }, &mut gate);
        self.run(d, actions);
    }

    /// The completion of a WAL action.
    pub fn on_wal(&mut self, d: &mut dyn Dispatch, completion: Completion<IoResult>) {
        let before = self.core.persisted();
        let mut gate = RtGate {
            ops: &self.ops,
            op_watermarks: &self.op_watermarks,
            fences: &self.fences,
            deny: &self.deny,
            serving: &self.serving,
            authority: self.authority.as_deref(),
        };
        let actions = self.core.handle(Event::Wal(completion), &mut gate);
        if self.core.persisted() > before {
            // the frames and the frontier are synced: the milestone the kill tests stop at
            d.point("wal_synced");
        }
        self.run(d, actions);
    }

    /// The result of a cohort the metadata worker applied.
    pub fn on_applied(
        &mut self,
        d: &mut dyn Dispatch,
        id: CompletionId,
        result: Result<Staged, Fault>,
    ) {
        let event = match result {
            Ok(staged) => {
                // the fence this cohort holds is published in this owner step, before any of its entries is released:
                // no release check of this cohort sees the old epoch after another has seen the new one, and a
                // publisher cannot run between a release check and its reply (row `I-meta-17`)
                if let Some(set) = staged.deny {
                    self.deny.publish(set);
                }
                self.stash.insert(staged.cut, staged.rows);
                Event::ApplyCommitted {
                    id,
                    cut: staged.cut,
                    results: staged.results,
                }
            }
            Err(_) => Event::ApplyFailed { id },
        };
        let mut gate = RtGate {
            ops: &self.ops,
            op_watermarks: &self.op_watermarks,
            fences: &self.fences,
            deny: &self.deny,
            serving: &self.serving,
            authority: self.authority.as_deref(),
        };
        let actions = self.core.handle(event, &mut gate);
        self.run(d, actions);
    }

    /// The result of a cut: the new view moves readers to the sealed segments atomically. `None`: there was nothing to
    /// seal up to the limit; a retryable error leaves the old generation live and the next attempt `every` entries
    /// later; a non-retryable failure (such as corruption or a failed-closed root) latches the group and its domain.
    pub fn on_cut(&mut self, d: &mut dyn Dispatch, result: Result<Option<CutDone>, Fault>) {
        self.cut_inflight = false;
        let done = match result {
            Ok(Some(done)) => done,
            Ok(None) => {
                self.schedule.next = self.cut_limit.saturating_add(self.schedule.every);
                return;
            }
            Err(fault) if fault.retryable() => {
                self.schedule.next = self.cut_limit.saturating_add(self.schedule.every);
                return;
            }
            Err(fault)
                if fault.code() == sp_model::Code::Unavailable && fault.detail() == "closing" =>
            {
                return;
            }
            Err(_) => {
                let actions = self.core.fail_closed();
                self.run(d, actions);
                return;
            }
        };
        self.segments = Arc::new(self.segments.with(&done.segments));
        self.window = self.window.after(done.report.cut);
        self.schedule.sealed_cut = done.report.cut;
        self.schedule.next = done.report.cut.saturating_add(self.schedule.every);
        self.publish(self.core.published());
        self.maybe_cut(d);
    }

    /// Atomically swaps compacted segments into the published [`View`] without changing `era` or
    /// interrupting active scans pinned to prior views (`D7.3-10`). A stale completion from an
    /// older file generation (`era != self.era`, e.g. after an erasure) is ignored.
    pub fn on_compact(&mut self, era: u64, removed: &BTreeSet<String>, added: &[Arc<Segment>]) {
        if self.era != era {
            return;
        }
        self.segments = Arc::new(self.segments.replace(removed, added));
        self.publish(self.core.published());
    }

    /// Asks for a cut now, if none is running and something is applied beyond the last one. `false` when no cut was
    /// started.
    pub fn request_cut(&mut self, d: &mut dyn Dispatch) -> bool {
        if self.cut_inflight
            || self.core.is_latched()
            || self.core.published() <= self.schedule.sealed_cut
        {
            return false;
        }
        self.cut_inflight = true;
        self.cut_limit = self.core.published();
        d.cut(self.cut_limit);
        true
    }

    fn maybe_cut(&mut self, d: &mut dyn Dispatch) {
        if self.core.published() >= self.schedule.next {
            self.request_cut(d);
        }
    }

    /// Publishes the view of the current window and segments at `cut`.
    fn publish(&self, cut: u64) {
        self.cell.publish(View {
            group: self.group,
            cut,
            window: self.window.clone(),
            segments: self.segments.clone(),
            era: self.era,
        });
    }

    /// Executes the actions of the core, and the ones its answers cause, in order.
    fn run(&mut self, d: &mut dyn Dispatch, actions: Vec<Action>) {
        // a group that failed closed latches its write domain in this same step, before any reply that says so is
        // released: the node's readiness is the domain's own latch, read under its mutex (ruling R-27)
        if self.core.is_latched() && !self.domain_latched {
            self.domain_latched = true;
            d.latch_domain();
        }
        let mut queue: VecDeque<Action> = actions.into();
        while let Some(action) = queue.pop_front() {
            match action {
                Action::Wal(w) => d.wal(w),
                Action::CommitMeta { id, entries } => d.meta(id, entries),
                Action::PublishView { cut } => {
                    let mut rows = Vec::new();
                    let ready: Vec<u64> = self.stash.range(..=cut).map(|(k, _)| *k).collect();
                    for key in ready {
                        if let Some(mut chunk) = self.stash.remove(&key) {
                            rows.append(&mut chunk);
                        }
                    }
                    // rows a cut has sealed meanwhile are not window rows any more
                    let sealed = self.schedule.sealed_cut;
                    rows.retain(|row| row.index > sealed);
                    self.window = self.window.push(rows);
                    self.publish(cut);
                    d.point("view_published");
                    let mut gate = RtGate {
                        ops: &self.ops,
                        op_watermarks: &self.op_watermarks,
                        fences: &self.fences,
                        deny: &self.deny,
                        serving: &self.serving,
                        authority: self.authority.as_deref(),
                    };
                    queue.extend(self.core.handle(Event::ViewPublished { cut }, &mut gate));
                    self.maybe_cut(d);
                }
                Action::Reply { token, outcome } => {
                    self.ops.remove(&token);
                    self.op_watermarks.remove(&token);
                    self.fences.remove(&token);
                    d.reply(token, outcome);
                }
            }
        }
    }

    pub fn core(&self) -> &GroupCore {
        &self.core
    }

    /// Whether a cut is running.
    pub fn cut_inflight(&self) -> bool {
        self.cut_inflight
    }

    /// Whether the owner has nothing in flight: the core is idle, no cut is running, no applied cohort waits for its
    /// view and no operation is open. What an erasure waits for once it has stopped admission.
    pub fn is_quiet(&self) -> bool {
        self.core.is_idle()
            && !self.cut_inflight
            && self.stash.is_empty()
            && self.ops.is_empty()
            && self.fences.is_empty()
    }

    /// Like [`GroupRt::new`], constructing and seeding a fresh [`DenyEpoch`] from the deny set
    /// recovered at open so external crates never call `DenyEpoch::publish` directly.
    #[allow(clippy::too_many_arguments)]
    pub fn new_seeded(
        core: GroupCore,
        cell: Arc<ViewCell>,
        window: Window,
        segments: Arc<SegmentSet>,
        initial_deny: Arc<DenySet>,
        serving: DomainGate,
        schedule: CutSchedule,
    ) -> (GroupRt, Arc<DenyEpoch>) {
        let deny = Arc::new(DenyEpoch::new());
        deny.publish(initial_deny);
        let rt = GroupRt::new(
            core,
            cell,
            window,
            segments,
            deny.clone(),
            serving,
            schedule,
        );
        (rt, deny)
    }

    /// Installs what an erasure or snapshot install made, publishing the snapshot's [`DenySet`]
    /// in the same owner step.
    pub fn reinstall_with_deny(
        &mut self,
        proven: &Proven,
        segments: Arc<SegmentSet>,
        era: u64,
        deny_set: Arc<DenySet>,
    ) {
        self.deny.publish(deny_set);
        self.reinstall(proven, segments, era);
    }

    /// Installs what an erasure or snapshot install made: a core over the new WAL (every entry up
    /// to its base applied and published), an empty window, the segments of the new generation and
    /// its era; the new view is published.
    pub fn reinstall(&mut self, proven: &Proven, segments: Arc<SegmentSet>, era: u64) {
        let cut = proven.last_index;
        let async_release = self.core.async_release;
        self.core = GroupCore::new(self.core.config, proven, cut).with_async_release(async_release);
        self.window = Window::empty();
        self.segments = segments;
        self.era = era;
        self.stash.clear();
        self.cut_inflight = false;
        self.schedule.sealed_cut = cut;
        self.schedule.next = if self.schedule.every == u64::MAX {
            u64::MAX
        } else {
            cut.saturating_add(self.schedule.every.max(1))
        };
        self.publish(cut);
    }

    /// Installs what a coordinated multi-voter erasure made: replaces the WAL core with the new
    /// generation's `proven` + `log_index` + `segment_summaries`, re-binding every carried
    /// proven-free suffix entry `(cut, last]` to its new locator while preserving any pending
    /// client tokens and release state so admission never stops (`O110-8`, `O110-21`).
    #[allow(clippy::too_many_arguments)]
    pub fn reinstall_erased_with_suffix(
        &mut self,
        proven: &Proven,
        log_index: LogIndex,
        summaries: Vec<WalSegmentSummary>,
        carried_suffix: Vec<(u64, u64, Locator, Vec<u8>)>,
        cut: u64,
        segments: Arc<SegmentSet>,
        era: u64,
    ) {
        let old_tokens: BTreeMap<u64, Option<u64>> = self
            .core
            .entries
            .iter()
            .map(|(&idx, entry)| (idx, entry.token))
            .collect();
        let async_release = self.core.async_release;
        let old_commit = self.core.commit.max(cut);
        let old_commit_term = self.core.commit_term;
        let old_awaiting = std::mem::take(&mut self.core.awaiting_release);
        let old_release_reqs = std::mem::take(&mut self.core.release_requests);
        let old_trace = std::mem::take(&mut self.core.trace);

        let mut new_core = GroupCore::with_wal_state_replicated(
            self.core.config,
            proven,
            log_index,
            summaries,
            cut,
            carried_suffix,
        )
        .with_async_release(async_release);
        for (idx, entry) in &mut new_core.entries {
            if let Some(tok) = old_tokens.get(idx).copied().flatten() {
                entry.token = Some(tok);
            }
        }
        new_core.commit = old_commit.min(proven.last_index);
        new_core.commit_term = old_commit_term.max(proven.hard_state.term);
        new_core.awaiting_release = old_awaiting;
        new_core.release_requests = old_release_reqs;
        new_core.trace = old_trace;

        self.core = new_core;
        self.window = self.window.after(cut);
        self.segments = segments;
        self.era = era;
        self.stash.retain(|&k, _| k > cut);
        self.cut_inflight = false;
        self.schedule.sealed_cut = cut;
        self.schedule.next = if self.schedule.every == u64::MAX {
            u64::MAX
        } else {
            cut.saturating_add(self.schedule.every.max(1))
        };
        self.publish(cut);
    }

    /// Installs what a PR-7 retained-tail cut made: rotates the WAL core to the new empty generation while preserving
    /// the clamped [`LogIndex`], appends the newly sealed segments, trims the window, updates the era, and publishes
    /// the new view. Only on a quiet owner.
    pub(crate) fn reinstall_retained(
        &mut self,
        proven: &Proven,
        log_index: LogIndex,
        new_segments: &[Arc<Segment>],
        cut: u64,
        era: u64,
    ) {
        self.core.reinstall_retained(proven, log_index);
        self.segments = Arc::new(self.segments.with(new_segments));
        self.window = self.window.after(cut);
        self.era = era;
        self.cut_inflight = false;
        self.schedule.sealed_cut = cut;
        self.schedule.next = if self.schedule.every == u64::MAX {
            u64::MAX
        } else {
            cut.saturating_add(self.schedule.every.max(1))
        };
        self.publish(self.core.published());
    }
}
