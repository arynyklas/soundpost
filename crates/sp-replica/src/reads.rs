//! Safe ReadIndex fences, applied-cursor waits, PR-10 non-voter refusal, and ReadIndex
//! coalescing (Task 2.15).
//!
//! Covers obligations `D7.2-4`, `D7.2-13`, `C05-15`, and `O104-4`.
//!
//! * **PR-10 (`D7.2-4`):** A node hosting no voter of a requested data slot answers a typed
//!   non-retryable [`ReadError::UnsupportedSlot`] naming the slot, never an empty or partial
//!   result.
//! * **Applied-cursor wait (`D7.2-4`):** Default latest reads wait at most
//!   [`DEFAULT_LATEST_READ_TIMEOUT`] (5 seconds) for the voter's durable applied cursor to reach
//!   the quorum-confirmed commit index and then answer retryable `stale` ([`Cause::ReadBehind`]),
//!   never false absence.
//! * **Coalescing (`D7.2-13`, R-42 `G-P2-1`):** Callers queued before a Safe ReadIndex round is
//!   dispatched coalesce into one quorum round, each retaining its own `min_cursor`
//!   (`effective_min_cursor = max(confirmed_index, caller.min_cursor)` — NEVER lowered). Any
//!   caller or proposal validation arriving AFTER a round started waits in `next_batch` for a
//!   subsequent Safe ReadIndex round — NEVER piggybacking on an already-started round.
//! * **No lease reuse (`C05-15`, Global Constraint 5):** Completed `ReadState`s are single-use and
//!   never cached as a leadership lease.
//!
//! This module is a pure sans-IO core scanned by `cargo xtask lint-seams`.

use core::fmt;
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};

use sp_model::{Cause, Ctx, Fault, ROUTE_SLOTS, Refusal, Stage};
use sp_sim::{Clock, Mono};

use crate::node::{Action, Event, ReplicaCore};

/// Maximum default wait duration for a latest read waiting on the applied cursor (`D7.2-4`:
/// "default latest reads wait at most 5 seconds").
pub const DEFAULT_LATEST_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Set of data slots (`0..64`) and group IDs for which this node hosts an active voter (`D7.2-4`,
/// PR-10).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostedGroups {
    voter_slots: BTreeSet<u16>,
    voter_groups: BTreeSet<u64>,
}

impl HostedGroups {
    pub fn new() -> HostedGroups {
        HostedGroups::default()
    }

    /// Registers `slot` (`0..64`) as hosted by a voter on this node.
    pub fn add_voter_slot(&mut self, slot: u16) {
        if slot < ROUTE_SLOTS {
            self.voter_slots.insert(slot);
        }
    }

    /// Registers `group` as hosted by a voter on this node.
    pub fn add_voter_group(&mut self, group: u64) {
        self.voter_groups.insert(group);
    }

    pub fn remove_voter_slot(&mut self, slot: u16) {
        self.voter_slots.remove(&slot);
    }

    pub fn hosts_voter_for_slot(&self, slot: u16) -> bool {
        self.voter_slots.contains(&slot)
    }

    pub fn hosts_voter_for_group(&self, group: u64) -> bool {
        self.voter_groups.contains(&group)
    }

    /// PR-10 check: returns `Err(ReadError::UnsupportedSlot { slot, .. })` if this node hosts no
    /// voter for `slot`.
    pub fn check_slot_hosted(&self, slot: u16) -> Result<(), ReadError> {
        if !self.hosts_voter_for_slot(slot) {
            return Err(ReadError::unsupported_slot_error(slot));
        }
        Ok(())
    }
}

/// Typed error returned by voter-local read fencing and applied-cursor waits (`D7.2-4`, `D7.2-13`,
/// `O104-4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// PR-10 (`D7.2-4`): this node hosts no voter for `slot`. Always non-retryable
    /// `Cause::Unsupported`, explicitly naming the slot.
    UnsupportedSlot { slot: u16, fault: Fault },
    /// Typed replica/read fault (`ReadBehind` -> retryable `Stale`, `QuorumLostOnReadFence` ->
    /// retryable `Unavailable`, `Cancelled` -> non-retryable `Cancelled`, `NoLeader`, `Latched`,
    /// etc.).
    Fault(Fault),
}

impl ReadError {
    pub fn unsupported_slot_error(slot: u16) -> ReadError {
        ReadError::UnsupportedSlot {
            slot,
            fault: Fault::at(Stage::NotCommitted, Cause::Unsupported),
        }
    }

    pub const fn fault(&self) -> Fault {
        match self {
            ReadError::UnsupportedSlot { fault, .. } | ReadError::Fault(fault) => *fault,
        }
    }

    pub const fn retryable(&self) -> bool {
        self.fault().retryable()
    }

    pub const fn unsupported_slot(&self) -> Option<u16> {
        match self {
            ReadError::UnsupportedSlot { slot, .. } => Some(*slot),
            ReadError::Fault(_) => None,
        }
    }
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::UnsupportedSlot { slot, .. } => {
                write!(
                    f,
                    "unsupported: node hosts no voter for slot {slot} (PR-10)"
                )
            }
            ReadError::Fault(fault) => write!(f, "{fault}"),
        }
    }
}

impl std::error::Error for ReadError {}

/// Quorum-confirmed read fence returned once both Safe ReadIndex confirmation and local durable
/// apply up to `effective_min_cursor` have been observed (`D7.2-4`, `D7.2-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadFence {
    pub group: u64,
    pub term: u64,
    pub commit_index: u64,
    pub effective_min_cursor: u64,
}

/// Computes the effective deadline for a latest read: capped at `now + DEFAULT_LATEST_READ_TIMEOUT`
/// (5 seconds) or the caller's earlier [`Ctx`] deadline (`D7.2-4`).
pub fn effective_latest_deadline(ctx: &Ctx, clock: &dyn Clock) -> Mono {
    let cap = clock.now_mono().plus(DEFAULT_LATEST_READ_TIMEOUT);
    match ctx.deadline() {
        Some(caller) => caller.min(cap),
        None => cap,
    }
}

/// Verifies that this node hosts an active voter for `slot` (when `slot.is_some()`) or for
/// `core.group()` (when `slot.is_none()`, e.g. control group) and that `core.id()` is an active
/// voting member in `core.conf_state()` (`D7.2-4`, PR-10).
///
/// A learner or absent node is refused with non-retryable [`ReadError::UnsupportedSlot`] naming
/// the slot (or non-retryable `Cause::Unsupported` for group-only reads).
pub fn check_voter_for_read(
    hosted: &HostedGroups,
    core: &ReplicaCore,
    slot: Option<u16>,
) -> Result<(), ReadError> {
    let cs = core.conf_state();
    let is_voter = cs.voters.contains(&core.id()) || cs.voters_outgoing.contains(&core.id());
    if let Some(s) = slot {
        hosted.check_slot_hosted(s)?;
        if !is_voter {
            return Err(ReadError::unsupported_slot_error(s));
        }
    } else if !hosted.hosts_voter_for_group(core.group()) || !is_voter {
        return Err(ReadError::Fault(Fault::at(
            Stage::NotCommitted,
            Cause::Unsupported,
        )));
    }
    Ok(())
}

/// Single-step poll status for [`wait_applied_step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitAppliedStatus {
    /// Durable applied index has reached `target_cursor`.
    Ready(u64),
    /// Still waiting for durable apply within the caller's deadline.
    Waiting,
    /// Caller cancelled (`Cancelled`) or deadline expired (`ReadBehind` -> retryable `Stale`).
    Failed(ReadError),
}

/// Evaluates whether local durable `applied_index` satisfies `target_cursor` under `ctx` and
/// `effective_deadline` (`D7.2-4`, `O104-4`).
///
/// Cancellation ALWAYS answers `Cause::Cancelled` (non-retryable). An elapsed deadline while
/// `applied_index < target_cursor` ALWAYS answers retryable `stale` (`Cause::ReadBehind`), NEVER
/// false absence.
pub fn wait_applied_step(
    target_cursor: u64,
    applied_index: u64,
    ctx: &Ctx,
    effective_deadline: Mono,
    clock: &dyn Clock,
) -> WaitAppliedStatus {
    if ctx.token().is_cancelled() {
        return WaitAppliedStatus::Failed(ReadError::Fault(Fault::at(
            Stage::NotCommitted,
            Cause::Cancelled,
        )));
    }
    if applied_index >= target_cursor {
        return WaitAppliedStatus::Ready(applied_index);
    }
    if clock.now_mono() >= effective_deadline {
        return WaitAppliedStatus::Failed(ReadError::Fault(Fault::at(
            Stage::NotCommitted,
            Cause::ReadBehind,
        )));
    }
    WaitAppliedStatus::Waiting
}

#[derive(Clone, Debug)]
struct QueuedWaiter {
    read_id: u64,
    min_cursor: u64,
    is_latest: bool,
    caller_deadline: Option<Mono>,
    ctx: Ctx,
    effective_deadline: Mono,
}

#[derive(Clone, Debug)]
struct AwaitingApply {
    read_id: u64,
    term: u64,
    commit_index: u64,
    effective_min_cursor: u64,
    ctx: Ctx,
    effective_deadline: Mono,
}

#[derive(Clone, Debug)]
struct InFlightRound {
    round_token: u64,
    waiters: Vec<QueuedWaiter>,
}

/// Resolved result for one coalesced read caller (`(read_id, Result<ReadFence, ReadError>)`).
pub type ResolvedRead = (u64, Result<ReadFence, ReadError>);

/// Sans-IO coalescing Safe ReadIndex coordinator (`D7.2-4`, `D7.2-13`, `C05-15`, `O104-4`).
///
/// Guarantees:
/// 1. Multiple callers queued before a round dispatches share ONE Safe ReadIndex round, and each
///    caller's `effective_min_cursor = max(confirmed_index, caller.min_cursor)` is NEVER lowered.
/// 2. Any caller arriving AFTER a round is dispatched is placed into `next_batch` and waits for a
///    subsequent Safe ReadIndex round — never piggybacking on an already-started round.
/// 3. Completed ReadIndex observations are never cached or reused as a leadership lease.
#[derive(Debug)]
pub struct ReadIndexCoalescer {
    group: u64,
    slot: Option<u16>,
    next_read_id: u64,
    next_round_token: u64,
    /// Callers waiting to be dispatched in the next Safe ReadIndex round.
    next_batch: Vec<QueuedWaiter>,
    /// At most one Safe ReadIndex round currently in flight against `ReplicaCore`.
    in_flight: Option<InFlightRound>,
    /// Callers whose quorum round confirmed `commit_index`, now waiting for durable apply to reach
    /// `max(commit_index, caller.min_cursor)`.
    awaiting_apply: BTreeMap<u64, AwaitingApply>,
    rounds_started: u64,
}

impl ReadIndexCoalescer {
    pub fn new(group: u64, slot: Option<u16>) -> ReadIndexCoalescer {
        ReadIndexCoalescer {
            group,
            slot,
            next_read_id: 0,
            next_round_token: 70_000,
            next_batch: Vec::new(),
            in_flight: None,
            awaiting_apply: BTreeMap::new(),
            rounds_started: 0,
        }
    }

    pub fn rounds_started(&self) -> u64 {
        self.rounds_started
    }

    pub fn in_flight_round(&self) -> Option<u64> {
        self.in_flight.as_ref().map(|r| r.round_token)
    }

    pub fn queued_next_batch_len(&self) -> usize {
        self.next_batch.len()
    }

    /// Enqueues a voter-local read request after enforcing PR-10 voter hosting (`D7.2-4`) and
    /// caller `Ctx` validity (`O104-4`).
    ///
    /// If a Safe ReadIndex round is already in flight, this caller is placed into `next_batch` and
    /// will wait for a subsequent round (`D7.2-13`).
    pub fn enqueue_read(
        &mut self,
        hosted: &HostedGroups,
        core: &ReplicaCore,
        min_cursor: u64,
        is_latest: bool,
        ctx: Ctx,
        clock: &dyn Clock,
    ) -> Result<u64, ReadError> {
        check_voter_for_read(hosted, core, self.slot)?;
        if core.is_latched() {
            return Err(ReadError::Fault(Fault::at(
                Stage::NotCommitted,
                Cause::Latched,
            )));
        }
        if core.is_disk_hung() {
            return Err(ReadError::Fault(Fault::at(
                Stage::NotCommitted,
                Cause::RetryableRefusal(Refusal::Overloaded),
            )));
        }
        if ctx.token().is_cancelled() {
            return Err(ReadError::Fault(Fault::at(
                Stage::NotCommitted,
                Cause::Cancelled,
            )));
        }
        let caller_deadline = ctx.deadline();
        let effective_deadline = if is_latest {
            effective_latest_deadline(&ctx, clock)
        } else {
            caller_deadline.unwrap_or_else(|| clock.now_mono().plus(DEFAULT_LATEST_READ_TIMEOUT))
        };
        if clock.now_mono() >= effective_deadline {
            let cause = if is_latest && caller_deadline.is_none_or(|d| clock.now_mono() < d) {
                Cause::ReadBehind
            } else {
                Cause::DeadlineExceeded
            };
            return Err(ReadError::Fault(Fault::at(Stage::NotCommitted, cause)));
        }
        self.next_read_id = self.next_read_id.saturating_add(1);
        let read_id = self.next_read_id;
        self.next_batch.push(QueuedWaiter {
            read_id,
            min_cursor,
            is_latest,
            caller_deadline,
            ctx,
            effective_deadline,
        });
        Ok(read_id)
    }

    /// Dispatches all callers currently queued in `next_batch` as ONE coalesced Safe ReadIndex
    /// round if no round is currently in flight.
    pub fn dispatch_if_idle(&mut self, core: &mut ReplicaCore) -> Option<(u64, Vec<Action>)> {
        if self.in_flight.is_some() || self.next_batch.is_empty() {
            return None;
        }
        self.next_round_token = self.next_round_token.saturating_add(1);
        let round_token = self.next_round_token;
        let waiters = core::mem::take(&mut self.next_batch);
        self.in_flight = Some(InFlightRound {
            round_token,
            waiters,
        });
        self.rounds_started = self.rounds_started.saturating_add(1);
        let actions = core.on_event(Event::ReadIndex { token: round_token });
        Some((round_token, actions))
    }

    /// Handles `Action::ReadReady { token, index, term }` from `ReplicaCore`:
    /// - Resolves every coalesced waiter whose `max(index, min_cursor) <= applied_index`;
    /// - Moves waiters whose `min_cursor > applied_index` into `awaiting_apply` (NEVER lowering
    ///   their `min_cursor`, `D7.2-13`);
    /// - Dispatches `next_batch` as a subsequent Safe ReadIndex round if any callers arrived after
    ///   this round started (`D7.2-13`).
    pub fn on_read_ready(
        &mut self,
        round_token: u64,
        commit_index: u64,
        term: u64,
        applied_index: u64,
        core: &mut ReplicaCore,
        clock: &dyn Clock,
    ) -> (Vec<ResolvedRead>, Vec<Action>) {
        let Some(round) = self.in_flight.take() else {
            return (Vec::new(), Vec::new());
        };
        if round.round_token != round_token {
            self.in_flight = Some(round);
            return (Vec::new(), Vec::new());
        }
        let mut resolved = Vec::new();
        for w in round.waiters {
            let effective_min_cursor = commit_index.max(w.min_cursor);
            match wait_applied_step(
                effective_min_cursor,
                applied_index,
                &w.ctx,
                w.effective_deadline,
                clock,
            ) {
                WaitAppliedStatus::Ready(_) => {
                    resolved.push((
                        w.read_id,
                        Ok(ReadFence {
                            group: self.group,
                            term,
                            commit_index,
                            effective_min_cursor,
                        }),
                    ));
                }
                WaitAppliedStatus::Failed(err) => {
                    resolved.push((w.read_id, Err(err)));
                }
                WaitAppliedStatus::Waiting => {
                    self.awaiting_apply.insert(
                        w.read_id,
                        AwaitingApply {
                            read_id: w.read_id,
                            term,
                            commit_index,
                            effective_min_cursor,
                            ctx: w.ctx,
                            effective_deadline: w.effective_deadline,
                        },
                    );
                }
            }
        }
        let next_actions = self
            .dispatch_if_idle(core)
            .map(|(_, acts)| acts)
            .unwrap_or_default();
        (resolved, next_actions)
    }

    /// Handles `Action::ReadFailed { token, fault }` from `ReplicaCore`, failing all callers in
    /// that round with `fault` and dispatching `next_batch` if queued. If `core` latched, drains
    /// `awaiting_apply` and `next_batch` fail-closed with `Cause::Latched` without dispatching.
    pub fn on_read_failed(
        &mut self,
        round_token: u64,
        fault: Fault,
        core: &mut ReplicaCore,
    ) -> (Vec<ResolvedRead>, Vec<Action>) {
        let Some(round) = self.in_flight.take() else {
            return (Vec::new(), Vec::new());
        };
        if round.round_token != round_token {
            self.in_flight = Some(round);
            return (Vec::new(), Vec::new());
        }
        let latched = fault.latched() || core.is_latched();
        let mut resolved = Vec::with_capacity(round.waiters.len());
        for w in round.waiters {
            let err = if latched {
                ReadError::Fault(Fault::at(Stage::NotCommitted, Cause::Latched))
            } else if w.ctx.token().is_cancelled() {
                ReadError::Fault(Fault::at(Stage::NotCommitted, Cause::Cancelled))
            } else {
                ReadError::Fault(fault)
            };
            resolved.push((w.read_id, Err(err)));
        }
        if latched {
            let latched_err = ReadError::Fault(Fault::at(Stage::NotCommitted, Cause::Latched));
            for (_, a) in core::mem::take(&mut self.awaiting_apply) {
                resolved.push((a.read_id, Err(latched_err)));
            }
            for w in core::mem::take(&mut self.next_batch) {
                resolved.push((w.read_id, Err(latched_err)));
            }
            return (resolved, Vec::new());
        }
        let next_actions = self
            .dispatch_if_idle(core)
            .map(|(_, acts)| acts)
            .unwrap_or_default();
        (resolved, next_actions)
    }

    /// Resolves any `awaiting_apply` callers whose `effective_min_cursor <= applied_index`.
    pub fn on_applied(&mut self, applied_index: u64, clock: &dyn Clock) -> Vec<ResolvedRead> {
        self.drain_awaiting(applied_index, clock)
    }

    /// Fails all in-flight, awaiting-apply, and queued read waiters retryably (`Overloaded`,
    /// never `Latched`) when this voter's write domain is marked hung by the watchdog (`D7.1-16`).
    pub fn on_disk_hung(&mut self) -> Vec<ResolvedRead> {
        let overloaded = ReadError::Fault(Fault::at(
            Stage::NotCommitted,
            Cause::RetryableRefusal(Refusal::Overloaded),
        ));
        let mut resolved = Vec::new();
        if let Some(round) = self.in_flight.take() {
            for w in round.waiters {
                resolved.push((w.read_id, Err(overloaded)));
            }
        }
        for (_, a) in core::mem::take(&mut self.awaiting_apply) {
            resolved.push((a.read_id, Err(overloaded)));
        }
        for w in core::mem::take(&mut self.next_batch) {
            resolved.push((w.read_id, Err(overloaded)));
        }
        resolved
    }

    /// Polls caller deadlines and cancellations across `awaiting_apply`, `in_flight`, and
    /// `next_batch` (with optional quorum-confirmation visibility from `ReplicaCore` via
    /// [`Self::poll_deadlines_with_core`]).
    pub fn poll_deadlines(&mut self, applied_index: u64, clock: &dyn Clock) -> Vec<ResolvedRead> {
        self.poll_deadlines_inner(applied_index, None, clock)
    }

    /// Polls caller deadlines using `core` to distinguish:
    /// - latched core -> non-retryable `Cause::Latched`;
    /// - quorum-confirmed reads or default latest freshness cap -> retryable freshness
    ///   `Cause::ReadBehind` (`Code::Stale`, `D7.2-4`);
    /// - explicit caller deadline expired before quorum confirmation -> `Cause::DeadlineExceeded`
    ///   (`Code::Timeout`), NEVER collapsing an elapsed deadline into no-quorum (`O104-4`).
    pub fn poll_deadlines_with_core(
        &mut self,
        core: &mut ReplicaCore,
        clock: &dyn Clock,
    ) -> (Vec<ResolvedRead>, Vec<Action>) {
        if core.is_latched() {
            let latched_err = ReadError::Fault(Fault::at(Stage::NotCommitted, Cause::Latched));
            let mut resolved = Vec::new();
            for (_, a) in core::mem::take(&mut self.awaiting_apply) {
                resolved.push((a.read_id, Err(latched_err)));
            }
            if let Some(round) = self.in_flight.take() {
                for w in round.waiters {
                    resolved.push((w.read_id, Err(latched_err)));
                }
            }
            for w in core::mem::take(&mut self.next_batch) {
                resolved.push((w.read_id, Err(latched_err)));
            }
            return (resolved, Vec::new());
        }
        let applied_index = core.applied_index();
        let confirmed = self
            .in_flight
            .as_ref()
            .and_then(|r| core.confirmed_read_index(r.round_token));
        let resolved = self.poll_deadlines_inner(applied_index, confirmed, clock);
        let mut actions = Vec::new();
        if let Some(ref r) = self.in_flight
            && r.waiters.is_empty()
        {
            let tok = r.round_token;
            self.in_flight = None;
            actions.extend(core.on_event(Event::ReadDeadline { token: tok }));
            if let Some((_, more)) = self.dispatch_if_idle(core) {
                actions.extend(more);
            }
        }
        (resolved, actions)
    }

    fn poll_deadlines_inner(
        &mut self,
        applied_index: u64,
        in_flight_confirmed: Option<u64>,
        clock: &dyn Clock,
    ) -> Vec<ResolvedRead> {
        let mut resolved = self.drain_awaiting(applied_index, clock);
        let now = clock.now_mono();

        // Check callers in `in_flight` whose ctx cancelled or deadline expired.
        if let Some(round) = self.in_flight.as_mut() {
            let mut kept = Vec::with_capacity(round.waiters.len());
            for w in round.waiters.drain(..) {
                if w.ctx.token().is_cancelled() {
                    resolved.push((
                        w.read_id,
                        Err(ReadError::Fault(Fault::at(
                            Stage::NotCommitted,
                            Cause::Cancelled,
                        ))),
                    ));
                } else if now >= w.effective_deadline {
                    let cause = if in_flight_confirmed.is_some()
                        || (w.is_latest && w.caller_deadline.is_none_or(|d| now < d))
                    {
                        Cause::ReadBehind
                    } else {
                        Cause::DeadlineExceeded
                    };
                    resolved.push((
                        w.read_id,
                        Err(ReadError::Fault(Fault::at(Stage::NotCommitted, cause))),
                    ));
                } else {
                    kept.push(w);
                }
            }
            round.waiters = kept;
        }

        // Check callers queued in `next_batch`.
        let mut kept_next = Vec::with_capacity(self.next_batch.len());
        for w in self.next_batch.drain(..) {
            if w.ctx.token().is_cancelled() {
                resolved.push((
                    w.read_id,
                    Err(ReadError::Fault(Fault::at(
                        Stage::NotCommitted,
                        Cause::Cancelled,
                    ))),
                ));
            } else if now >= w.effective_deadline {
                let cause = if w.is_latest && w.caller_deadline.is_none_or(|d| now < d) {
                    Cause::ReadBehind
                } else {
                    Cause::DeadlineExceeded
                };
                resolved.push((
                    w.read_id,
                    Err(ReadError::Fault(Fault::at(Stage::NotCommitted, cause))),
                ));
            } else {
                kept_next.push(w);
            }
        }
        self.next_batch = kept_next;
        resolved
    }

    fn drain_awaiting(&mut self, applied_index: u64, clock: &dyn Clock) -> Vec<ResolvedRead> {
        let mut resolved = Vec::new();
        let ids: Vec<u64> = self.awaiting_apply.keys().copied().collect();
        for id in ids {
            let status = {
                let a = &self.awaiting_apply[&id];
                wait_applied_step(
                    a.effective_min_cursor,
                    applied_index,
                    &a.ctx,
                    a.effective_deadline,
                    clock,
                )
            };
            match status {
                WaitAppliedStatus::Ready(_) => {
                    let a = self.awaiting_apply.remove(&id).expect("present");
                    resolved.push((
                        a.read_id,
                        Ok(ReadFence {
                            group: self.group,
                            term: a.term,
                            commit_index: a.commit_index,
                            effective_min_cursor: a.effective_min_cursor,
                        }),
                    ));
                }
                WaitAppliedStatus::Failed(err) => {
                    let a = self.awaiting_apply.remove(&id).expect("present");
                    resolved.push((a.read_id, Err(err)));
                }
                WaitAppliedStatus::Waiting => {}
            }
        }
        resolved
    }
}
