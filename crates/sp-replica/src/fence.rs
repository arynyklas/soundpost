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

use std::collections::BTreeMap;

use raft::StateRole;
use sp_model::{Cause, Fault, Outcome, Stage};

use crate::errors::CommittedPosition;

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
    issued_term: u64,
    issued_as_leader: bool,
    confirmed_index: Option<u64>,
}

/// Encodes `(req_id, term)` into the 16-byte `ReadIndex` context passed to `raft-rs`.
fn encode_read_ctx(req_id: u64, term: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16);
    buf.extend_from_slice(&req_id.to_le_bytes());
    buf.extend_from_slice(&term.to_le_bytes());
    buf
}

/// Decodes a 16-byte `ReadIndex` context into `(req_id, term)`.
fn decode_read_ctx(ctx: &[u8]) -> Option<(u64, u64)> {
    if ctx.len() != 16 {
        return None;
    }
    let req_id = u64::from_le_bytes(ctx[0..8].try_into().ok()?);
    let term = u64::from_le_bytes(ctx[8..16].try_into().ok()?);
    Some((req_id, term))
}

/// Tracks Safe ReadIndex rounds bound to `(req_id, issued_term, issued_as_leader)` and applied cut.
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

    /// Starts a Safe ReadIndex round for `token` in `current_term` and returns the 16-byte context
    /// to pass to `SeamedNode::read_index`.
    pub fn begin(&mut self, token: u64, current_term: u64, issued_as_leader: bool) -> Vec<u8> {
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
                issued_term: current_term,
                issued_as_leader,
                confirmed_index: None,
            },
        );
        encode_read_ctx(req_id, current_term)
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

    /// Processes a `ReadState` returned by `raft-rs`.
    /// Discards any stale `ReadState` (unknown key, mismatched term, or leader stepped down).
    /// If valid and `applied >= index`, resolves immediately and returns `Some((token, index, term))`.
    /// Otherwise records `confirmed_index` to resolve once durable apply reaches `index`.
    pub fn on_read_state(
        &mut self,
        ctx: &[u8],
        index: u64,
        current_role: StateRole,
        current_term: u64,
        applied: u64,
    ) -> Option<(u64, u64, u64)> {
        let (req_id, ctx_term) = decode_read_ctx(ctx)?;
        let pending = self.by_req.get_mut(&req_id)?;
        if pending.issued_term != ctx_term || pending.issued_term != current_term {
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

    /// Expires a pending read on caller deadline (`ReadBehind` if quorum-confirmed waiting for
    /// apply; `QuorumLostOnReadFence` if quorum confirmation never arrived).
    pub fn on_deadline(&mut self, token: u64) -> Option<Fault> {
        let req_id = self.token_to_req.remove(&token)?;
        let p = self.by_req.remove(&req_id)?;
        let cause = if p.confirmed_index.is_some() {
            Cause::ReadBehind
        } else {
            Cause::QuorumLostOnReadFence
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
}
