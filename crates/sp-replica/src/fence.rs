//! Proposal token tracking, Safe ReadIndex binding, and leadership fence tokens (Task 2.11).
//!
//! * Proposal tokens bind to `(term, index)`:
//!   - A committed entry at `index` with `entry.term != proposed_term` is a definite
//!     [`Outcome::NotCommitted`] (`Cause::NoLeader`, retryable).
//!   - A committed entry at `index` with `entry.term == proposed_term` resolves as
//!     [`Outcome::Applied`] only after durable apply AND only while this node still holds leadership
//!     in `proposed_term` (Global Constraint 5).
//!   - A deposed leader with an undecided proposal never acknowledges it as `Applied`; it resolves
//!     as definite `NotCommitted` if a conflicting term commits at `index`, or as `Ambiguous` on
//!     deadline (or if the original term committed after step-down).
//! * Safe ReadIndex rounds bind to `(req_id, issued_term, issued_as_leader)` and never reuse a
//!   `ReadState` from a prior term or after a leader step-down (Global Constraint 5).

use core::fmt;
use std::collections::BTreeMap;

use raft::StateRole;
use sp_model::{Cause, Fault, Outcome, Refusal, Stage};

use crate::errors::CommittedPosition;
use crate::node::{Action, Event, ReplicaCore};

/// Leadership fence token `{group, term, revision}` (PR-8, row `D7.2-11`).
/// `revision` is the group's durable applied configuration revision; it advances with every applied
/// membership change so a token dies with its term or with a membership change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FenceToken {
    pub group: u64,
    pub term: u64,
    pub revision: u64,
}

/// One in-flight proposal tracked by `(term, index)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingProposal {
    pub token: u64,
    pub term: u64,
    pub index: u64,
    pub committed: bool,
    pub deposed: bool,
}

/// Tracks in-flight proposal tokens bound to `(term, index)`.
#[derive(Debug, Default)]
pub struct ProposalTracker {
    /// Keyed by log `index` -> pending proposal(s) (normally one per index; `Vec` handles the
    /// rare case where an old deposed proposal at `index` coexists before conflict resolution).
    by_index: BTreeMap<u64, Vec<PendingProposal>>,
    /// Reverse index from `token` -> `index` for O(log N) deadline lookups.
    token_to_index: BTreeMap<u64, u64>,
}

impl ProposalTracker {
    pub fn new() -> ProposalTracker {
        ProposalTracker::default()
    }

    pub fn len(&self) -> usize {
        self.token_to_index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.token_to_index.is_empty()
    }

    pub fn contains_token(&self, token: u64) -> bool {
        self.token_to_index.contains_key(&token)
    }

    /// Registers `token` bound to `(term, index)`.
    pub fn track(&mut self, token: u64, term: u64, index: u64) {
        self.token_to_index.insert(token, index);
        self.by_index
            .entry(index)
            .or_default()
            .push(PendingProposal {
                token,
                term,
                index,
                committed: false,
                deposed: false,
            });
    }

    /// Marks any tracked proposal whose term or leadership no longer matches as `deposed`.
    pub fn on_role_or_term_change(&mut self, role: StateRole, current_term: u64) {
        for entries in self.by_index.values_mut() {
            for p in entries.iter_mut() {
                if role != StateRole::Leader || p.term != current_term {
                    p.deposed = true;
                }
            }
        }
    }

    /// Observes a committed (and locally persisted) entry `(index, entry_term)`.
    /// Any pending proposal at `index` with a different term is resolved immediately as definite
    /// `NotCommitted(NoLeader)` (retryable); a matching term is marked `committed = true` and
    /// waits for durable apply.
    pub fn on_committed_entry(
        &mut self,
        index: u64,
        entry_term: u64,
    ) -> Vec<(u64, Outcome<CommittedPosition>)> {
        let mut resolved = Vec::new();
        let Some(entries) = self.by_index.get_mut(&index) else {
            return resolved;
        };
        let mut kept = Vec::with_capacity(entries.len());
        for mut p in entries.drain(..) {
            if p.term != entry_term {
                self.token_to_index.remove(&p.token);
                resolved.push((p.token, Outcome::not_committed(Cause::NoLeader)));
            } else {
                p.committed = true;
                kept.push(p);
            }
        }
        if kept.is_empty() {
            self.by_index.remove(&index);
        } else {
            *entries = kept;
        }
        resolved
    }

    /// Resolves committed proposals up to durable apply cut `upto`.
    /// Only a proposal whose owner is STILL leader in the same term (never deposed) resolves as
    /// `Outcome::Applied`; a deposed owner resolves as `Outcome::Ambiguous(NoLeader)` (never
    /// releasing an ACK after losing leadership, Global Constraint 5).
    pub fn on_applied(
        &mut self,
        upto: u64,
        role: StateRole,
        current_term: u64,
    ) -> Vec<(u64, Outcome<CommittedPosition>)> {
        let mut resolved = Vec::new();
        let ready_indices: Vec<u64> = self.by_index.range(..=upto).map(|(&k, _)| k).collect();
        for idx in ready_indices {
            if let Some(entries) = self.by_index.remove(&idx) {
                for p in entries {
                    if !p.committed {
                        // Entry at `idx` was applied without matching `p.term` (e.g. a snapshot or
                        // recovered committed entry of another term); cannot have been `p`.
                        self.token_to_index.remove(&p.token);
                        resolved.push((p.token, Outcome::not_committed(Cause::NoLeader)));
                    } else if role == StateRole::Leader && current_term == p.term && !p.deposed {
                        self.token_to_index.remove(&p.token);
                        resolved.push((
                            p.token,
                            Outcome::Applied(CommittedPosition {
                                term: p.term,
                                index: p.index,
                            }),
                        ));
                    } else {
                        self.token_to_index.remove(&p.token);
                        resolved.push((p.token, Outcome::ambiguous(Cause::NoLeader)));
                    }
                }
            }
        }
        resolved
    }

    /// Resolves an undecided proposal when its caller deadline expires: reports `Ambiguous`.
    pub fn on_deadline(&mut self, token: u64) -> Option<Outcome<CommittedPosition>> {
        let index = self.token_to_index.remove(&token)?;
        if let Some(entries) = self.by_index.get_mut(&index) {
            entries.retain(|p| p.token != token);
            if entries.is_empty() {
                self.by_index.remove(&index);
            }
        }
        Some(Outcome::ambiguous(Cause::DeadlineExceeded))
    }

    /// Drains every pending proposal on core latch as `Ambiguous(Latched)`.
    pub fn on_latch(&mut self) -> Vec<(u64, Outcome<CommittedPosition>)> {
        let mut out = Vec::with_capacity(self.token_to_index.len());
        let all = std::mem::take(&mut self.by_index);
        self.token_to_index.clear();
        for (_, entries) in all {
            for p in entries {
                out.push((p.token, Outcome::ambiguous(Cause::Latched)));
            }
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingRead {
    token: u64,
    req_id: u64,
    origin_node: u64,
    issued_term: u64,
    issued_as_leader: bool,
    confirmed_index: Option<u64>,
}

/// Encodes `(req_id, term, origin_node, issued_as_leader)` into the 25-byte `ReadIndex` context
/// passed to `raft-rs` so a `ReadState` produced earlier, forwarded from another node/follower,
/// or delivered after step-down can NEVER be reused as a leadership lease (`C05-15`, Global
/// Constraint 5).
fn encode_read_ctx(req_id: u64, term: u64, origin_node: u64, issued_as_leader: bool) -> Vec<u8> {
    let mut buf = Vec::with_capacity(25);
    buf.extend_from_slice(&req_id.to_le_bytes());
    buf.extend_from_slice(&term.to_le_bytes());
    buf.extend_from_slice(&origin_node.to_le_bytes());
    buf.push(u8::from(issued_as_leader));
    buf
}

/// Decodes a 25-byte `ReadIndex` context into `(req_id, term, origin_node, issued_as_leader)`.
fn decode_read_ctx(ctx: &[u8]) -> Option<(u64, u64, u64, bool)> {
    if ctx.len() != 25 {
        return None;
    }
    let req_id = u64::from_le_bytes(ctx[0..8].try_into().ok()?);
    let term = u64::from_le_bytes(ctx[8..16].try_into().ok()?);
    let origin_node = u64::from_le_bytes(ctx[16..24].try_into().ok()?);
    let issued_as_leader = match ctx[24] {
        0 => false,
        1 => true,
        _ => return None,
    };
    Some((req_id, term, origin_node, issued_as_leader))
}

/// Tracks Safe ReadIndex rounds bound to `(req_id, origin_node, issued_term, issued_as_leader)`
/// and applied cut.
#[derive(Debug, Default)]
pub struct ReadIndexTracker {
    next_req_id: u64,
    /// Pending reads keyed by `req_id`.
    by_req: BTreeMap<u64, PendingRead>,
    /// Reverse index `token -> req_id`.
    token_to_req: BTreeMap<u64, u64>,
}

impl ReadIndexTracker {
    pub fn new() -> ReadIndexTracker {
        ReadIndexTracker::default()
    }

    pub fn pending_count(&self) -> usize {
        self.by_req.len()
    }

    /// Returns the quorum-confirmed commit index for `token` if quorum confirmation arrived and
    /// the read is currently waiting for local durable apply (`D7.2-4`).
    pub fn confirmed_index(&self, token: u64) -> Option<u64> {
        let req_id = self.token_to_req.get(&token)?;
        self.by_req.get(req_id)?.confirmed_index
    }

    /// Starts a Safe ReadIndex round for `token` in `current_term` without explicit node binding
    /// (compat helper; prefer [`ReadIndexTracker::begin_for_node`]).
    pub fn begin(&mut self, token: u64, current_term: u64, issued_as_leader: bool) -> Vec<u8> {
        self.begin_for_node(token, 0, current_term, issued_as_leader)
    }

    /// Starts a Safe ReadIndex round for `token` bound to `(origin_node, current_term,
    /// issued_as_leader)` and returns the 25-byte context to pass to `SeamedNode::read_index`
    /// (`C05-15`, Global Constraint 5).
    pub fn begin_for_node(
        &mut self,
        token: u64,
        origin_node: u64,
        current_term: u64,
        issued_as_leader: bool,
    ) -> Vec<u8> {
        if let Some(prev_req_id) = self.token_to_req.remove(&token) {
            self.by_req.remove(&prev_req_id);
        }
        self.next_req_id = self.next_req_id.saturating_add(1);
        let req_id = self.next_req_id;
        self.token_to_req.insert(token, req_id);
        self.by_req.insert(
            req_id,
            PendingRead {
                token,
                req_id,
                origin_node,
                issued_term: current_term,
                issued_as_leader,
                confirmed_index: None,
            },
        );
        encode_read_ctx(req_id, current_term, origin_node, issued_as_leader)
    }

    /// Cancels a pending read request immediately (e.g. when `SeamedNode::read_index` returns an
    /// error before starting a quorum round).
    pub fn cancel(&mut self, token: u64) -> bool {
        if let Some(req_id) = self.token_to_req.remove(&token) {
            self.by_req.remove(&req_id);
            true
        } else {
            false
        }
    }

    /// Processes a `ReadState` returned by `raft-rs` (compatibility wrapper with `local_node = 0`).
    pub fn on_read_state(
        &mut self,
        ctx: &[u8],
        index: u64,
        current_role: StateRole,
        current_term: u64,
        applied: u64,
    ) -> Option<(u64, u64, u64)> {
        self.on_read_state_checked(ctx, index, 0, current_role, current_term, applied)
    }

    /// Processes a `ReadState` returned by `raft-rs` with strict Global Constraint 5 checks:
    /// discards any `ReadState` produced earlier (already consumed), forwarded from another node
    /// or follower (`origin_node != local_node`), carrying a mismatched term, or delivered after
    /// leader step-down (`C05-15`).
    pub fn on_read_state_checked(
        &mut self,
        ctx: &[u8],
        index: u64,
        local_node: u64,
        current_role: StateRole,
        current_term: u64,
        applied: u64,
    ) -> Option<(u64, u64, u64)> {
        let (req_id, ctx_term, ctx_origin, ctx_as_leader) = decode_read_ctx(ctx)?;
        if ctx_origin != local_node {
            return None;
        }
        let pending = self.by_req.get_mut(&req_id)?;
        if pending.origin_node != local_node
            || pending.issued_term != ctx_term
            || pending.issued_term != current_term
            || pending.issued_as_leader != ctx_as_leader
        {
            return None;
        }
        if pending.issued_as_leader && current_role != StateRole::Leader {
            return None;
        }
        if applied >= index {
            let p = self.by_req.remove(&req_id)?;
            self.token_to_req.remove(&p.token);
            Some((p.token, index, current_term))
        } else {
            pending.confirmed_index = Some(index);
            None
        }
    }

    /// Invalidates all leader-issued pending ReadIndex rounds (e.g. when a leader removes itself
    /// from the active voter set upon leaving joint consensus).
    pub fn invalidate_leader_reads(&mut self) -> Vec<(u64, Fault)> {
        let dead_ids: Vec<u64> = self
            .by_req
            .iter()
            .filter_map(|(&id, p)| if p.issued_as_leader { Some(id) } else { None })
            .collect();
        let mut out = Vec::with_capacity(dead_ids.len());
        for id in dead_ids {
            if let Some(p) = self.by_req.remove(&id) {
                self.token_to_req.remove(&p.token);
                out.push((
                    p.token,
                    Fault::at(Stage::NotCommitted, Cause::QuorumLostOnReadFence),
                ));
            }
        }
        out
    }

    /// Resolves any confirmed Safe ReadIndex rounds whose `confirmed_index <= applied` while the
    /// term (and leadership for leader reads) still holds.
    pub fn on_applied(
        &mut self,
        applied: u64,
        current_role: StateRole,
        current_term: u64,
    ) -> Vec<(u64, u64, u64)> {
        let ready_ids: Vec<u64> = self
            .by_req
            .iter()
            .filter_map(|(&id, p)| {
                let idx = p.confirmed_index?;
                if idx <= applied
                    && p.issued_term == current_term
                    && (!p.issued_as_leader || current_role == StateRole::Leader)
                {
                    Some(id)
                } else {
                    None
                }
            })
            .collect();
        let mut out = Vec::with_capacity(ready_ids.len());
        for id in ready_ids {
            if let Some(p) = self.by_req.remove(&id) {
                self.token_to_req.remove(&p.token);
                if let Some(idx) = p.confirmed_index {
                    out.push((p.token, idx, current_term));
                }
            }
        }
        out
    }

    /// Invalidates pending ReadIndex rounds whose term changed or whose leader stepped down
    /// (Global Constraint 5: a ReadState delivered after step-down is never reused).
    pub fn on_role_or_term_change(
        &mut self,
        role: StateRole,
        current_term: u64,
    ) -> Vec<(u64, Fault)> {
        let dead_ids: Vec<u64> = self
            .by_req
            .iter()
            .filter_map(|(&id, p)| {
                if p.issued_term != current_term
                    || (p.issued_as_leader && role != StateRole::Leader)
                {
                    Some(id)
                } else {
                    None
                }
            })
            .collect();
        let mut out = Vec::with_capacity(dead_ids.len());
        for id in dead_ids {
            if let Some(p) = self.by_req.remove(&id) {
                self.token_to_req.remove(&p.token);
                out.push((
                    p.token,
                    Fault::at(Stage::NotCommitted, Cause::QuorumLostOnReadFence),
                ));
            }
        }
        out
    }

    /// Expires a pending read on caller deadline (`ReadBehind` retryable freshness `Stale` if
    /// quorum-confirmed waiting for apply; `DeadlineExceeded` `Timeout` if caller deadline elapsed
    /// before quorum confirmation, never recasting a deadline as no-quorum, `O104-4`).
    pub fn on_deadline(&mut self, token: u64) -> Option<Fault> {
        let req_id = self.token_to_req.remove(&token)?;
        let p = self.by_req.remove(&req_id)?;
        let cause = if p.confirmed_index.is_some() {
            Cause::ReadBehind
        } else {
            Cause::DeadlineExceeded
        };
        Some(Fault::at(Stage::NotCommitted, cause))
    }

    /// Fails all pending reads on core latch.
    pub fn on_latch(&mut self) -> Vec<(u64, Fault)> {
        let all = std::mem::take(&mut self.by_req);
        self.token_to_req.clear();
        all.into_values()
            .map(|p| (p.token, Fault::at(Stage::NotCommitted, Cause::Latched)))
            .collect()
    }

    /// Fails all pending reads retryably (`Overloaded`, never `Latched`) when this voter's write
    /// domain is marked hung by the watchdog (`D7.1-16`, R-31), ensuring no pre-hang `ReadState`
    /// survives across a disk stall.
    pub fn on_disk_hung(&mut self) -> Vec<(u64, Fault)> {
        let all = std::mem::take(&mut self.by_req);
        self.token_to_req.clear();
        all.into_values()
            .map(|p| {
                (
                    p.token,
                    Fault::at(
                        Stage::NotCommitted,
                        Cause::RetryableRefusal(Refusal::Overloaded),
                    ),
                )
            })
            .collect()
    }
}

// ------------------------------------------------------------------------------------------------
// PR-8 Leadership Fence Coordinator (`D7.2-11`, `C05-15`)
// ------------------------------------------------------------------------------------------------

/// Typed failure returned by [`FenceCoordinator::begin_leadership`] or
/// [`FenceCoordinator::begin_validate_fence`] (`D7.2-11`, `C05-15`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FenceError {
    /// Node is not currently the live active-voter leader of `group`.
    NotLeader {
        group: u64,
        role: StateRole,
        fault: Fault,
    },
    /// Fence token died because term, leadership role, group, or durable applied `conf_revision`
    /// changed (joint enter/leave, snapshot, or restart). Non-retryable `Code::Stale`.
    Stale {
        expected: FenceToken,
        observed_term: u64,
        observed_revision: u64,
        observed_role: StateRole,
        fault: Fault,
    },
    /// Quorum could not be observed during the fresh Safe ReadIndex round (`C05-15`).
    QuorumLost(Fault),
    /// Replica latched or still catching up.
    Fault(Fault),
}

impl FenceError {
    pub const fn fault(&self) -> Fault {
        match self {
            FenceError::NotLeader { fault, .. }
            | FenceError::Stale { fault, .. }
            | FenceError::QuorumLost(fault)
            | FenceError::Fault(fault) => *fault,
        }
    }

    pub const fn is_stale(&self) -> bool {
        matches!(self, FenceError::Stale { .. })
    }
}

impl fmt::Display for FenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FenceError::NotLeader { group, role, .. } => {
                write!(f, "group {group} is not live leader (role={role:?})")
            }
            FenceError::Stale {
                expected,
                observed_term,
                observed_revision,
                observed_role,
                ..
            } => write!(
                f,
                "stale fence token {expected:?}: observed term={observed_term} revision={observed_revision} role={observed_role:?}"
            ),
            FenceError::QuorumLost(fault) => write!(f, "fence quorum lost: {fault}"),
            FenceError::Fault(fault) => write!(f, "fence error: {fault}"),
        }
    }
}

impl std::error::Error for FenceError {}

/// Successful quorum-confirmed validation of a [`FenceToken`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedFence {
    pub token: FenceToken,
    pub read_index: u64,
}

/// Asynchronous outcome produced by [`FenceCoordinator`] once its fresh Safe ReadIndex round
/// completes or fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FenceOutcome {
    LeadershipIssued(Result<FenceToken, FenceError>),
    Validated(Result<ValidatedFence, FenceError>),
}

#[derive(Clone, Copy, Debug)]
enum PendingFenceOp {
    Acquire {
        expected_term: u64,
        expected_revision: u64,
    },
    Validate {
        token: FenceToken,
    },
}

fn stale_fence_fault() -> Fault {
    // A dead fence token can never become valid again: Code::Stale, non-retryable.
    Fault::at(Stage::AppliedRejected, Cause::ReadBehind)
}

fn core_is_active_voter_leader(core: &ReplicaCore) -> bool {
    if !core.is_serving() || core.role() != StateRole::Leader {
        return false;
    }
    let cs = core.conf_state();
    cs.voters.contains(&core.id()) || cs.voters_outgoing.contains(&core.id())
}

/// Sans-IO PR-8 leadership fence coordinator (`D7.2-11`, `C05-15`).
///
/// * `begin_leadership` issues a [`FenceToken`] ONLY to the live active-voter leader AFTER a fresh
///   Safe ReadIndex quorum observation completes in the same term and durable `conf_revision`.
/// * `begin_validate_fence` ALWAYS initiates a brand-new Safe ReadIndex round — never reusing any
///   earlier or follower-forwarded `ReadState` as a leadership lease — and answers `Stale` on any
///   change in term, role, or `conf_revision` (joint enter/leave, snapshot, or restart).
#[derive(Debug)]
pub struct FenceCoordinator {
    group: u64,
    next_token: u64,
    pending: BTreeMap<u64, PendingFenceOp>,
}

impl FenceCoordinator {
    pub fn new(group: u64) -> FenceCoordinator {
        FenceCoordinator {
            group,
            next_token: 90_000,
            pending: BTreeMap::new(),
        }
    }

    /// Begins acquiring a leadership [`FenceToken`] for `self.group` on `core`.
    pub fn begin_leadership(
        &mut self,
        core: &mut ReplicaCore,
    ) -> Result<(u64, Vec<Action>), FenceError> {
        if core.is_latched() {
            return Err(FenceError::Fault(Fault::at(
                Stage::NotCommitted,
                Cause::Latched,
            )));
        }
        if !core.is_serving() {
            return Err(FenceError::Fault(Fault::at(
                Stage::NotCommitted,
                Cause::RetryableRefusal(Refusal::CatchingUp),
            )));
        }
        if core.group() != self.group || !core_is_active_voter_leader(core) {
            return Err(FenceError::NotLeader {
                group: self.group,
                role: core.role(),
                fault: Fault::at(Stage::NotCommitted, Cause::NoLeader),
            });
        }
        let expected_term = core.term();
        let expected_revision = core.conf_revision();
        self.next_token = self.next_token.saturating_add(1);
        let read_token = self.next_token;
        let actions = core.on_event(Event::ReadIndex { token: read_token });
        // If `ReplicaCore` synchronously refused the ReadIndex (e.g., before committing in term,
        // or latched), surface that refusal directly instead of leaving a dead pending entry.
        for act in &actions {
            if let Action::ReadFailed { token, fault } = act
                && *token == read_token
            {
                return if fault.latched() || core.is_latched() {
                    Err(FenceError::Fault(Fault::at(
                        Stage::NotCommitted,
                        Cause::Latched,
                    )))
                } else {
                    Err(FenceError::QuorumLost(*fault))
                };
            }
        }
        self.pending.insert(
            read_token,
            PendingFenceOp::Acquire {
                expected_term,
                expected_revision,
            },
        );
        Ok((read_token, actions))
    }

    /// Begins validating `token` by starting a fresh Safe ReadIndex round (`D7.2-11`, `C05-15`).
    pub fn begin_validate_fence(
        &mut self,
        core: &mut ReplicaCore,
        token: FenceToken,
    ) -> Result<(u64, Vec<Action>), FenceError> {
        if core.is_latched() {
            return Err(FenceError::Fault(Fault::at(
                Stage::NotCommitted,
                Cause::Latched,
            )));
        }
        if !core.is_serving() {
            return Err(FenceError::Fault(Fault::at(
                Stage::NotCommitted,
                Cause::RetryableRefusal(Refusal::CatchingUp),
            )));
        }
        if token.group != self.group
            || core.group() != self.group
            || !core_is_active_voter_leader(core)
            || core.term() != token.term
            || core.conf_revision() != token.revision
        {
            return Err(FenceError::Stale {
                expected: token,
                observed_term: core.term(),
                observed_revision: core.conf_revision(),
                observed_role: core.role(),
                fault: stale_fence_fault(),
            });
        }
        self.next_token = self.next_token.saturating_add(1);
        let read_token = self.next_token;
        let actions = core.on_event(Event::ReadIndex { token: read_token });
        for act in &actions {
            if let Action::ReadFailed { token: t, fault } = act
                && *t == read_token
            {
                return if fault.latched() || core.is_latched() {
                    Err(FenceError::Fault(Fault::at(
                        Stage::NotCommitted,
                        Cause::Latched,
                    )))
                } else {
                    Err(FenceError::QuorumLost(*fault))
                };
            }
        }
        self.pending
            .insert(read_token, PendingFenceOp::Validate { token });
        Ok((read_token, actions))
    }

    /// Completes a pending leadership acquisition or validation when `Action::ReadReady` arrives.
    pub fn on_read_ready(
        &mut self,
        read_token: u64,
        index: u64,
        read_term: u64,
        core: &ReplicaCore,
    ) -> Option<FenceOutcome> {
        let op = self.pending.remove(&read_token)?;
        if core.is_latched() {
            let err = FenceError::Fault(Fault::at(Stage::NotCommitted, Cause::Latched));
            return Some(match op {
                PendingFenceOp::Acquire { .. } => FenceOutcome::LeadershipIssued(Err(err)),
                PendingFenceOp::Validate { .. } => FenceOutcome::Validated(Err(err)),
            });
        }
        match op {
            PendingFenceOp::Acquire {
                expected_term,
                expected_revision,
            } => {
                if core_is_active_voter_leader(core)
                    && core.term() == expected_term
                    && read_term == expected_term
                    && core.conf_revision() == expected_revision
                {
                    Some(FenceOutcome::LeadershipIssued(Ok(FenceToken {
                        group: self.group,
                        term: expected_term,
                        revision: expected_revision,
                    })))
                } else {
                    Some(FenceOutcome::LeadershipIssued(Err(FenceError::Stale {
                        expected: FenceToken {
                            group: self.group,
                            term: expected_term,
                            revision: expected_revision,
                        },
                        observed_term: core.term(),
                        observed_revision: core.conf_revision(),
                        observed_role: core.role(),
                        fault: stale_fence_fault(),
                    })))
                }
            }
            PendingFenceOp::Validate { token } => {
                if core_is_active_voter_leader(core)
                    && core.term() == token.term
                    && read_term == token.term
                    && core.conf_revision() == token.revision
                {
                    Some(FenceOutcome::Validated(Ok(ValidatedFence {
                        token,
                        read_index: index,
                    })))
                } else {
                    Some(FenceOutcome::Validated(Err(FenceError::Stale {
                        expected: token,
                        observed_term: core.term(),
                        observed_revision: core.conf_revision(),
                        observed_role: core.role(),
                        fault: stale_fence_fault(),
                    })))
                }
            }
        }
    }

    /// Fails a pending fence operation when `Action::ReadFailed` arrives.
    pub fn on_read_failed(
        &mut self,
        read_token: u64,
        fault: Fault,
        core: &ReplicaCore,
    ) -> Option<FenceOutcome> {
        let op = self.pending.remove(&read_token)?;
        if fault.latched() || core.is_latched() {
            let err = FenceError::Fault(Fault::at(Stage::NotCommitted, Cause::Latched));
            return Some(match op {
                PendingFenceOp::Acquire { .. } => FenceOutcome::LeadershipIssued(Err(err)),
                PendingFenceOp::Validate { .. } => FenceOutcome::Validated(Err(err)),
            });
        }
        match op {
            PendingFenceOp::Acquire {
                expected_term,
                expected_revision,
            } => {
                if !core_is_active_voter_leader(core)
                    || core.term() != expected_term
                    || core.conf_revision() != expected_revision
                {
                    Some(FenceOutcome::LeadershipIssued(Err(FenceError::NotLeader {
                        group: self.group,
                        role: core.role(),
                        fault: Fault::at(Stage::NotCommitted, Cause::NoLeader),
                    })))
                } else {
                    Some(FenceOutcome::LeadershipIssued(Err(FenceError::QuorumLost(
                        fault,
                    ))))
                }
            }
            PendingFenceOp::Validate { token } => {
                if !core_is_active_voter_leader(core)
                    || core.term() != token.term
                    || core.conf_revision() != token.revision
                {
                    Some(FenceOutcome::Validated(Err(FenceError::Stale {
                        expected: token,
                        observed_term: core.term(),
                        observed_revision: core.conf_revision(),
                        observed_role: core.role(),
                        fault: stale_fence_fault(),
                    })))
                } else {
                    Some(FenceOutcome::Validated(Err(FenceError::QuorumLost(fault))))
                }
            }
        }
    }

    /// Immediately fails any pending fence operation invalidated by a role, term, latch, or
    /// `conf_revision` transition.
    pub fn on_state_change(&mut self, core: &ReplicaCore) -> Vec<FenceOutcome> {
        if core.is_latched() {
            let err = FenceError::Fault(Fault::at(Stage::NotCommitted, Cause::Latched));
            return core::mem::take(&mut self.pending)
                .into_values()
                .map(|op| match op {
                    PendingFenceOp::Acquire { .. } => {
                        FenceOutcome::LeadershipIssued(Err(err.clone()))
                    }
                    PendingFenceOp::Validate { .. } => FenceOutcome::Validated(Err(err.clone())),
                })
                .collect();
        }
        let mut out = Vec::new();
        let dead: Vec<u64> = self
            .pending
            .iter()
            .filter_map(|(&tok, op)| match op {
                PendingFenceOp::Acquire {
                    expected_term,
                    expected_revision,
                } => {
                    if !core_is_active_voter_leader(core)
                        || core.term() != *expected_term
                        || core.conf_revision() != *expected_revision
                    {
                        Some(tok)
                    } else {
                        None
                    }
                }
                PendingFenceOp::Validate { token } => {
                    if !core_is_active_voter_leader(core)
                        || core.term() != token.term
                        || core.conf_revision() != token.revision
                    {
                        Some(tok)
                    } else {
                        None
                    }
                }
            })
            .collect();
        for tok in dead {
            if let Some(op) = self.pending.remove(&tok) {
                match op {
                    PendingFenceOp::Acquire { .. } => {
                        out.push(FenceOutcome::LeadershipIssued(Err(FenceError::NotLeader {
                            group: self.group,
                            role: core.role(),
                            fault: Fault::at(Stage::NotCommitted, Cause::NoLeader),
                        })));
                    }
                    PendingFenceOp::Validate { token } => {
                        out.push(FenceOutcome::Validated(Err(FenceError::Stale {
                            expected: token,
                            observed_term: core.term(),
                            observed_revision: core.conf_revision(),
                            observed_role: core.role(),
                            fault: stale_fence_fault(),
                        })));
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proposal_applied_after_step_down_or_term_change_never_acknowledges_as_applied() {
        // Global Constraint 5: a committed proposal whose owner was deposed or whose term advanced
        // before durable apply completes MUST resolve as Ambiguous(NoLeader), NEVER Applied!
        let mut tracker = ProposalTracker::new();
        tracker.track(1, 5, 10);
        tracker.track(2, 5, 11);
        tracker.track(3, 5, 12);

        // All three entries commit in their original term 5.
        assert!(tracker.on_committed_entry(10, 5).is_empty());
        assert!(tracker.on_committed_entry(11, 5).is_empty());
        assert!(tracker.on_committed_entry(12, 5).is_empty());

        // Entry 10 applies while still leader in term 5 -> Applied.
        let r1 = tracker.on_applied(10, StateRole::Leader, 5);
        let expected = Outcome::Applied(CommittedPosition { term: 5, index: 10 });
        assert_eq!(r1, vec![(1, expected)]);

        // Leader is deposed (steps down to Follower in term 6) before entries 11 and 12 apply.
        tracker.on_role_or_term_change(StateRole::Follower, 6);

        // Entry 11 applies while Follower in term 6 -> MUST be Ambiguous(NoLeader), never Applied.
        let r2 = tracker.on_applied(11, StateRole::Follower, 6);
        assert_eq!(r2, vec![(2, Outcome::ambiguous(Cause::NoLeader))]);

        // Even if the node later becomes Leader again in term 7, entry 12 (from term 5, deposed)
        // MUST resolve as Ambiguous(NoLeader), never Applied.
        let r3 = tracker.on_applied(12, StateRole::Leader, 7);
        assert_eq!(r3, vec![(3, Outcome::ambiguous(Cause::NoLeader))]);
    }
}
