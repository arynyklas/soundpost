//! Histories of client-visible operations and the checkers that judge them.
//!
//! A simulator run records a [`History`]: an ordered log of [`Event`]s. The client side is the invocation of a [`Call`]
//! and the response the client observed ([`Event::Observed`]); the system side is the lifecycle of the operation (no
//! proposal, proposed and still ambiguous, a durable terminal [`Outcome`], the release of the ACK, the response sent),
//! the crashes and supported recoveries, a [`Snapshot`] of what a recovery made visible, and the authorized deletions
//! and expiries that may remove data. The position of an event in the log is its time: the log is the real-time order.
//!
//! Two checkers judge a history against models written from the specification:
//!
//! * [`check_linearizable`] decides whether the client-visible operations (invocations, responses, reads and receipt
//!   lookups) have a linearization in a [`Model`]: a memoized Wing–Gong search in which a write that never got a
//!   response (it is *pending*) may take effect at any time after it was invoked, or never.
//! * [`check_durable`] judges the system-side evidence: the state of every supported recovery is the state its durable
//!   outcomes imply (a committed write's row and original receipt are present, with or without an ACK, unless
//!   superseded, erased or expired, and a removed row never comes back), nothing becomes visible without commit
//!   evidence, an ACK needs a commit, a release and a send before its observation, and a receipt is never recomputed.
//!
//! A violation is a [`Counterexample`]: the violation and the history, which carries the seed of the run that produced
//! it. [`Counterexample::shrink`] reduces it deterministically to a history that still shows the same violation and
//! from which no single piece can be removed.
//!
//! # Crash semantics
//!
//! [`Event::Crash`] is a *fenced whole-system restart*, the only cutoff the checkers know. Its conditions: old work is
//! fenced, every surviving effect is reconstructed before anything is served, and no operation invoked before the
//! restart executes for the first time after it. Under them a write that was in flight at the restart and has no
//! durable outcome takes effect before the restart or never; it cannot appear after the operations that started after
//! the restart. A harness records `Crash` only when it knows those conditions hold. An individual voter failure is
//! [`Event::NodeFailure`]: it cuts nothing off, a pending write may still be committed by the others and appear
//! later; a replicated group's own cut (commit and apply evidence, serving boundaries) is the model of Phase 2.
//! [`Event::Recovery`] is a complete post-replay serving cut (a harness must not record a lagging replica's local
//! image as one): it is no cutoff for a write with no durable outcome, but every `Applied` outcome recorded before it
//! is visible to every operation invoked after it, so a read invoked after it that returns an older value, or
//! nothing, is stale.
//!
//! Evidence beats the cutoff. A write with a durable outcome is not optional: `Applied` means it took effect, so it
//! must be linearized whatever the client saw, in the order of the apply indexes of the `Applied` outcomes (possibly
//! after the outcome record: the effect may not be published yet; the first recovery or fenced restart after the
//! record ends it); `AppliedRejected` and `NoProposal` mean it had no effect on rows. A pending write with only
//! `Proposed` or no server-side record may or may not have taken effect. A harness records `Applied` when it
//! witnesses the durable apply transaction and its original receipt, not a proposal, a log append or an ACK.
//! A replay of a batch with other content than the batch committed is answered by a durable rejection, never an ACK.

use std::collections::BTreeMap;
use std::fmt;

use crate::net::NodeId;
use crate::seed::Seed;

mod durable;
mod linearizable;

pub use durable::{check_durable, durable_violations};
pub use linearizable::{
    DEFAULT_BUDGET, KvModel, KvState, Model, check_linearizable, check_linearizable_bounded,
};

/// A key of the modelled store.
pub type Key = u32;

/// The value of a row.
pub type Value = u64;

/// The identity of one operation of a history.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpId(pub u32);

/// The identity of a batch: a retry of a write carries the batch of the original.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BatchId(pub u64);

/// The receipt the system stored for a committed batch; it is returned unchanged by every replay and lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Receipt(pub u64);

/// What a client (or, for the last two, the system acting on its own authority) asks of the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Call {
    /// Writes one row. A replay of an applied batch changes nothing and returns the original receipt.
    Write {
        batch: BatchId,
        key: Key,
        value: Value,
    },
    /// Deletes a row on request: an ordered, acknowledged mutation.
    Delete { batch: BatchId, key: Key },
    /// Reads a row.
    Read { key: Key },
    /// Looks a receipt up by batch; it neither reserves nor appends anything.
    Lookup { batch: BatchId },
    /// An authorized erasure or expiry of a key's row (see [`Authorization::EraseKey`]).
    Erase { key: Key },
    /// The expiry of a receipt at its `dedup_until` (see [`Authorization::ExpireReceipt`]).
    ExpireReceipt { batch: BatchId },
}

impl Call {
    /// Whether the call may change the store (a pending read or lookup has no effect and is dropped by the checkers).
    pub fn is_mutation(&self) -> bool {
        !matches!(self, Call::Read { .. } | Call::Lookup { .. })
    }

    /// The batch of a write or a deletion.
    pub fn batch(&self) -> Option<BatchId> {
        match self {
            Call::Write { batch, .. } | Call::Delete { batch, .. } => Some(*batch),
            _ => None,
        }
    }
}

/// A response, as the system sent it and as the client observed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// The write or deletion is committed; the receipt is the original one.
    Ack { receipt: Receipt },
    /// An ordered durable rejection (applied-rejected, such as a conflict): the rows are untouched.
    Rejected,
    /// The operation was definitely not committed and has no effect.
    Failed,
    /// The client does not know the outcome (a timeout): the operation stays pending.
    Ambiguous,
    /// The result of a read.
    Value(Option<Value>),
    /// The result of a receipt lookup.
    Lookup(Option<Receipt>),
}

impl Reply {
    /// Whether the reply is an answer to `call`.
    pub fn fits(&self, call: &Call) -> bool {
        matches!(
            (self, call),
            (Reply::Failed | Reply::Ambiguous, _)
                | (
                    Reply::Ack { .. } | Reply::Rejected,
                    Call::Write { .. } | Call::Delete { .. }
                )
                | (Reply::Value(_), Call::Read { .. })
                | (Reply::Lookup(_), Call::Lookup { .. })
        )
    }
}

/// The durable terminal outcome of a proposed operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Committed and applied at position `index` of the apply order, with its original receipt.
    Applied { index: u64, receipt: Receipt },
    /// Committed as an ordered durable rejection: the rows are untouched.
    AppliedRejected { index: u64 },
}

/// One row of a recovered store: its value and the batch that wrote it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub value: Value,
    pub batch: BatchId,
}

/// The whole visible state after a supported recovery: every row and every receipt.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub rows: BTreeMap<Key, Row>,
    pub receipts: BTreeMap<BatchId, Receipt>,
}

/// An authorized removal of data: absence after it is not loss.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Authorization {
    /// A deletion or expiry removed the row of a key.
    EraseKey(Key),
    /// A receipt reached its `dedup_until`.
    ExpireReceipt(BatchId),
}

impl Authorization {
    fn call(&self) -> Call {
        match self {
            Authorization::EraseKey(key) => Call::Erase { key: *key },
            Authorization::ExpireReceipt(batch) => Call::ExpireReceipt { batch: *batch },
        }
    }
}

/// One entry of a history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A client invoked an operation.
    Invoke { op: OpId, call: Call },
    /// The client observed the response of an operation.
    Observed { op: OpId, reply: Reply },
    /// The system never made a proposal for the operation.
    NoProposal { op: OpId },
    /// The system proposed the operation; its outcome is ambiguous until a terminal outcome is recorded.
    Proposed { op: OpId },
    /// The durable terminal outcome of the operation (the commit evidence).
    Outcome { op: OpId, outcome: Outcome },
    /// A specific cluster node durably applied the operation with `outcome` (per-node commit evidence).
    /// All nodes that record a durable outcome for the same operation must agree on it.
    NodeOutcome {
        node: NodeId,
        op: OpId,
        outcome: Outcome,
    },
    /// The system released the ACK of the operation.
    Release { op: OpId },
    /// The system sent the response of the operation.
    Sent { op: OpId, reply: Reply },
    /// A fenced whole-system restart: the old work is fenced, every effect that survives is reconstructed before
    /// anything is served, and no work invoked before it executes for the first time after it. It is the cutoff of
    /// pending writes (see the module documentation).
    Crash,
    /// An individual voter or node failed or restarted while the service went on. It is no cutoff: the group may
    /// still commit what the failed node had proposed (the replicated model is Phase 2's).
    NodeFailure { node: NodeId },
    /// A supported recovery completed: a complete post-replay serving cut. The snapshot is the whole state, and every
    /// durable `Applied` outcome recorded before this event is visible to every operation invoked after it.
    Recovery { snapshot: Snapshot },
    /// An individual cluster node recovered and made its local `snapshot` visible. Every row and receipt in it must
    /// have commit evidence, and every durable `NodeOutcome` previously recorded on this node must survive (unless
    /// superseded by a newer commit, erased or expired). Unlike [`Event::Recovery`], a lagging node's local recovery
    /// is not a cluster-wide serving cut.
    NodeRecovery { node: NodeId, snapshot: Snapshot },
    /// Data was removed on authority (deletion or expiry).
    Authorized(Authorization),
}

impl Event {
    fn op(&self) -> Option<OpId> {
        match self {
            Event::Invoke { op, .. }
            | Event::Observed { op, .. }
            | Event::NoProposal { op }
            | Event::Proposed { op }
            | Event::Outcome { op, .. }
            | Event::NodeOutcome { op, .. }
            | Event::Release { op }
            | Event::Sent { op, .. } => Some(*op),
            Event::Crash
            | Event::NodeFailure { .. }
            | Event::Recovery { .. }
            | Event::NodeRecovery { .. }
            | Event::Authorized(_) => None,
        }
    }
}

/// An ordered log of events, optionally tagged with the seed of the simulator run that produced it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct History {
    seed: Option<Seed>,
    events: Vec<Event>,
    next_op: u32,
}

impl History {
    pub fn new() -> History {
        History::default()
    }

    /// An empty history of the run of `seed`; a counterexample made from it names the seed.
    pub fn with_seed(seed: Seed) -> History {
        History {
            seed: Some(seed),
            ..History::default()
        }
    }

    /// A history of exactly these events.
    pub fn from_events(seed: Option<Seed>, events: Vec<Event>) -> History {
        let next_op = events
            .iter()
            .filter_map(|event| match event {
                Event::Invoke { op, .. } => Some(op.0.saturating_add(1)),
                _ => None,
            })
            .max()
            .unwrap_or(0);
        History {
            seed,
            events,
            next_op,
        }
    }

    pub fn seed(&self) -> Option<Seed> {
        self.seed
    }

    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// Appends any event.
    pub fn push(&mut self, event: Event) {
        self.events.push(event);
    }

    /// A client invokes `call`; returns the identity of the operation.
    pub fn invoke(&mut self, call: Call) -> OpId {
        let op = OpId(self.next_op);
        self.next_op += 1;
        self.events.push(Event::Invoke { op, call });
        op
    }

    /// The client observes the response of `op`.
    pub fn observed(&mut self, op: OpId, reply: Reply) {
        self.events.push(Event::Observed { op, reply });
    }

    /// The system made no proposal for `op`.
    pub fn no_proposal(&mut self, op: OpId) {
        self.events.push(Event::NoProposal { op });
    }

    /// The system proposed `op`; the outcome is ambiguous until [`History::outcome`].
    pub fn proposed(&mut self, op: OpId) {
        self.events.push(Event::Proposed { op });
    }

    /// The durable terminal outcome of `op`.
    pub fn outcome(&mut self, op: OpId, outcome: Outcome) {
        self.events.push(Event::Outcome { op, outcome });
    }

    /// A cluster node's durable terminal outcome for `op`.
    pub fn node_outcome(&mut self, node: NodeId, op: OpId, outcome: Outcome) {
        self.events.push(Event::NodeOutcome { node, op, outcome });
    }

    /// The system released the ACK of `op`.
    pub fn release(&mut self, op: OpId) {
        self.events.push(Event::Release { op });
    }

    /// The system sent `reply` as the response of `op`.
    pub fn sent(&mut self, op: OpId, reply: Reply) {
        self.events.push(Event::Sent { op, reply });
    }

    /// A fenced whole-system restart (see the module documentation).
    pub fn crash(&mut self) {
        self.events.push(Event::Crash);
    }

    /// An individual voter failed or restarted; no cutoff.
    pub fn node_failure(&mut self, node: NodeId) {
        self.events.push(Event::NodeFailure { node });
    }

    /// A supported recovery completed and made `snapshot` visible.
    pub fn recovery(&mut self, snapshot: Snapshot) {
        self.events.push(Event::Recovery { snapshot });
    }

    /// An individual cluster node recovered and made its local `snapshot` visible.
    pub fn node_recovery(&mut self, node: NodeId, snapshot: Snapshot) {
        self.events.push(Event::NodeRecovery { node, snapshot });
    }

    /// Data was removed on authority.
    pub fn authorized(&mut self, authorization: Authorization) {
        self.events.push(Event::Authorized(authorization));
    }

    /// The history without the events at the (ascending) positions in `cut`.
    fn without(&self, cut: &[usize]) -> History {
        let events = self
            .events
            .iter()
            .enumerate()
            .filter(|(at, _)| cut.binary_search(at).is_err())
            .map(|(_, event)| event.clone())
            .collect();
        History {
            seed: self.seed,
            events,
            next_op: self.next_op,
        }
    }

    /// What shrinking tries to remove, largest first: every operation with all its events (in invocation order), then
    /// every crash, recovery and authorization, then every single non-invocation event of an operation.
    fn removal_candidates(&self) -> Vec<Vec<usize>> {
        let mut ops: Vec<OpId> = Vec::new();
        for event in &self.events {
            if let Event::Invoke { op, .. } = event {
                ops.push(*op);
            }
        }
        let mut out: Vec<Vec<usize>> = Vec::new();
        for id in &ops {
            let cut: Vec<usize> = self
                .events
                .iter()
                .enumerate()
                .filter(|(_, event)| event.op() == Some(*id))
                .map(|(at, _)| at)
                .collect();
            out.push(cut);
        }
        for (at, event) in self.events.iter().enumerate() {
            if event.op().is_none() {
                out.push(vec![at]);
            }
        }
        for (at, event) in self.events.iter().enumerate() {
            if event.op().is_some() && !matches!(event, Event::Invoke { .. }) {
                out.push(vec![at]);
            }
        }
        out
    }

    /// Per-operation views of the log, in invocation order.
    pub(crate) fn views(&self) -> Result<Vec<OpView>, Violation> {
        let epochs: Vec<usize> = self
            .events
            .iter()
            .enumerate()
            .filter(|(_, event)| matches!(event, Event::Crash))
            .map(|(at, _)| at)
            .collect();
        let mut views: Vec<OpView> = Vec::new();
        let mut index: BTreeMap<OpId, usize> = BTreeMap::new();
        for (at, event) in self.events.iter().enumerate() {
            match event {
                Event::Invoke { op, call } => {
                    if index.contains_key(op) {
                        return Err(malformed(format!("operation {} is invoked twice", op.0)));
                    }
                    index.insert(*op, views.len());
                    views.push(OpView {
                        id: *op,
                        call: call.clone(),
                        invoke: at,
                        observed: None,
                        proposed: None,
                        no_proposal: None,
                        outcome: None,
                        node_outcomes: BTreeMap::new(),
                        release: None,
                        sent: None,
                        deadline: epochs.iter().copied().find(|epoch| *epoch > at),
                    });
                }
                Event::Observed { op, reply } => {
                    let Some(slot) = index.get(op) else {
                        return Err(malformed(format!(
                            "operation {} is observed before it is invoked",
                            op.0
                        )));
                    };
                    let view = &mut views[*slot];
                    if view.observed.is_some() {
                        return Err(malformed(format!("operation {} is observed twice", op.0)));
                    }
                    if !reply.fits(&view.call) {
                        return Err(malformed(format!(
                            "the response observed for operation {} does not answer its call",
                            op.0
                        )));
                    }
                    view.observed = Some((at, reply.clone()));
                }
                Event::NoProposal { op }
                | Event::Proposed { op }
                | Event::Outcome { op, .. }
                | Event::NodeOutcome { op, .. }
                | Event::Release { op }
                | Event::Sent { op, .. } => {
                    let Some(slot) = index.get(op) else {
                        return Err(Violation::UnknownOp { op: *op, at });
                    };
                    let view = &mut views[*slot];
                    match event {
                        Event::NoProposal { .. } => {
                            view.no_proposal.get_or_insert(at);
                        }
                        Event::Proposed { .. } => {
                            view.proposed.get_or_insert(at);
                        }
                        Event::Outcome { outcome, .. } => match &view.outcome {
                            None => view.outcome = Some((at, outcome.clone())),
                            Some((_, first)) if first == outcome => {}
                            Some(_) => return Err(Violation::ConflictingEvidence { op: *op }),
                        },
                        Event::NodeOutcome { node, outcome, .. } => {
                            if let Some((_, existing)) = view.node_outcomes.get(node) {
                                if existing != outcome {
                                    return Err(Violation::ConflictingEvidence { op: *op });
                                }
                            } else {
                                if let Some((&other_node, (_, other_outcome))) = view
                                    .node_outcomes
                                    .iter()
                                    .find(|(_, (_, existing))| existing != outcome)
                                {
                                    return Err(Violation::NodeOutcomeDivergence {
                                        op: *op,
                                        node_a: other_node,
                                        outcome_a: other_outcome.clone(),
                                        node_b: *node,
                                        outcome_b: outcome.clone(),
                                    });
                                }
                                view.node_outcomes.insert(*node, (at, outcome.clone()));
                            }
                            match &view.outcome {
                                None => view.outcome = Some((at, outcome.clone())),
                                Some((_, first)) if first == outcome => {}
                                Some(_) => return Err(Violation::ConflictingEvidence { op: *op }),
                            }
                        }
                        Event::Release { .. } => {
                            view.release.get_or_insert(at);
                        }
                        Event::Sent { reply, .. } => {
                            if !reply.fits(&view.call) {
                                return Err(malformed(format!(
                                    "the response sent for operation {} does not answer its call",
                                    op.0
                                )));
                            }
                            match &view.sent {
                                None => view.sent = Some((at, reply.clone())),
                                Some((_, first)) if first == reply => {}
                                Some(_) => return Err(Violation::ConflictingEvidence { op: *op }),
                            }
                        }
                        _ => {}
                    }
                }
                Event::Crash
                | Event::NodeFailure { .. }
                | Event::Recovery { .. }
                | Event::NodeRecovery { .. }
                | Event::Authorized(_) => {}
            }
        }
        Ok(views)
    }

    /// A counterexample that carries this history.
    pub(crate) fn counterexample(&self, violation: Violation) -> Counterexample {
        Counterexample {
            violation,
            history: self.clone(),
            unshrunk: None,
        }
    }
}

fn malformed(detail: String) -> Violation {
    Violation::Malformed { detail }
}

/// What the log says about one operation. Positions are indices into the event log.
#[derive(Clone, Debug)]
pub(crate) struct OpView {
    pub id: OpId,
    pub call: Call,
    pub invoke: usize,
    pub observed: Option<(usize, Reply)>,
    pub proposed: Option<usize>,
    pub no_proposal: Option<usize>,
    pub outcome: Option<(usize, Outcome)>,
    pub node_outcomes: BTreeMap<NodeId, (usize, Outcome)>,
    pub release: Option<usize>,
    pub sent: Option<(usize, Reply)>,
    /// The first fenced restart ([`Event::Crash`]) after the invocation: a pending operation is resolved by then.
    pub deadline: Option<usize>,
}

/// A step of a linearization attempt: an operation of the history, or an authorization it recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Op(OpId),
    /// The authorization recorded at this position of the log.
    Authorized {
        at: usize,
    },
}

/// What a visible thing was, when it had no commit evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Visible {
    /// A value a read returned.
    Value { key: Key, value: Value },
    /// A row of a recovered snapshot.
    Row { key: Key, batch: BatchId },
    /// A receipt a lookup returned or a recovered snapshot held.
    Receipt { batch: BatchId },
}

/// A defect found in a history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Violation {
    /// The log itself is not a history (a duplicate invocation, a response before its invocation, a mismatched reply).
    Malformed { detail: String },
    /// The bounded search gave up: the history is neither proven linearizable nor refuted.
    SearchBudgetExceeded { budget: u64 },
    /// No linearization exists. `linearized` is the longest prefix the search reached; `blocked` the operations that
    /// had to take effect and could not; `offending` the first of them. `unbacked` says the offending operation
    /// observed a value or receipt that no write of the history produced (a different failure from a stale answer).
    NotLinearizable {
        offending: Step,
        unbacked: bool,
        linearized: Box<[Step]>,
        blocked: Box<[Step]>,
    },
    /// The system recorded an event for an operation no client invoked.
    UnknownOp { op: OpId, at: usize },
    /// Contradicting lifecycle evidence for one operation (no proposal and a proposal or outcome; two different
    /// outcomes; a commit on a call that is not a write).
    ConflictingEvidence { op: OpId },
    /// Two nodes recorded different durable outcomes for the same operation (state-machine safety violation).
    NodeOutcomeDivergence {
        op: OpId,
        node_a: NodeId,
        outcome_a: Outcome,
        node_b: NodeId,
        outcome_b: Outcome,
    },
    /// Proposal, outcome, release, send and observation are not in that order.
    ResponseOutOfOrder { op: OpId },
    /// A response of the operation was sent or observed and its own release is not in the log.
    AckWithoutRelease { op: OpId },
    /// The client observed a response of the operation and the system's send of it is not in the log.
    ObservedWithoutSend { op: OpId },
    /// What the client observed is not what the system sent.
    ResponseChanged { op: OpId },
    /// An ACK (released, sent or observed) with no commit evidence before it.
    InventedAck { op: OpId },
    /// A rejection (sent or observed) with no durable rejection before it.
    InventedRejection { op: OpId },
    /// A read invoked after a supported recovery returned a value other than the one the recovered state implies
    /// (the latest durable write, or a write committed after the recovery) or nothing where a durable write is live.
    StaleRead {
        key: Key,
        found: Option<Value>,
        at: usize,
        by: OpId,
    },
    /// A replay of a batch (same identity) with other content was acknowledged: the system must answer a changed
    /// replay with a durable rejection (a conflict), never with the original receipt.
    ReplayAcked { op: OpId, batch: BatchId },
    /// Something became visible with no commit evidence before it; `by` is the operation that saw it (none for a
    /// recovered snapshot).
    VisibleWithoutCommit {
        at: usize,
        what: Visible,
        by: Option<OpId>,
    },
    /// A receipt differs from the original one stored at commit: it was recomputed; `by` is the operation that saw
    /// or sent it, if one did.
    ReceiptChanged {
        batch: BatchId,
        expected: Receipt,
        found: Receipt,
        at: usize,
        by: Option<OpId>,
    },
    /// A durable (committed) write is missing or replaced by an older one after the recovery at `snapshot`.
    CommittedRowLost {
        batch: BatchId,
        key: Key,
        snapshot: usize,
    },
    /// The original receipt of a committed batch is missing (from a recovery, or from a lookup once published or
    /// recovered) before its expiry.
    CommittedReceiptLost { batch: BatchId, at: usize },
    /// The recovery at `snapshot` holds a row that an authorized erasure or a committed deletion had removed.
    RowResurrected {
        batch: BatchId,
        key: Key,
        snapshot: usize,
    },
    /// A recovered row whose batch wrote another key or value.
    RowCorrupt { at: usize, key: Key, batch: BatchId },
}

impl Violation {
    /// The violation without where in the log it was found (and, for [`Violation::NotLinearizable`], without the
    /// steps the search reached): the kind and the offending operation, key, value, batch or receipt, which stay the
    /// same when events that do not concern the violation are removed.
    pub fn signature(&self) -> Violation {
        match self.clone() {
            Violation::NotLinearizable {
                offending,
                unbacked,
                ..
            } => Violation::NotLinearizable {
                offending,
                unbacked,
                linearized: Box::default(),
                blocked: Box::default(),
            },
            Violation::UnknownOp { op, .. } => Violation::UnknownOp { op, at: 0 },
            Violation::StaleRead { key, found, by, .. } => Violation::StaleRead {
                key,
                found,
                at: 0,
                by,
            },
            Violation::VisibleWithoutCommit { what, by, .. } => {
                Violation::VisibleWithoutCommit { at: 0, what, by }
            }
            Violation::ReceiptChanged {
                batch,
                expected,
                found,
                by,
                ..
            } => Violation::ReceiptChanged {
                batch,
                expected,
                found,
                at: 0,
                by,
            },
            Violation::CommittedRowLost { batch, key, .. } => Violation::CommittedRowLost {
                batch,
                key,
                snapshot: 0,
            },
            Violation::CommittedReceiptLost { batch, .. } => {
                Violation::CommittedReceiptLost { batch, at: 0 }
            }
            Violation::RowResurrected { batch, key, .. } => Violation::RowResurrected {
                batch,
                key,
                snapshot: 0,
            },
            Violation::RowCorrupt { key, batch, .. } => Violation::RowCorrupt { at: 0, key, batch },
            other => other,
        }
    }
}

/// A violation with the history that shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Counterexample {
    pub violation: Violation,
    pub history: History,
    /// For a shrunk counterexample, the history it was reduced from: the full replay trace.
    pub unshrunk: Option<Box<History>>,
}

impl Counterexample {
    /// The seed of the run that produced the history: replay that run to reproduce the counterexample.
    pub fn seed(&self) -> Option<Seed> {
        self.history.seed()
    }

    /// Reduces the history deterministically. `check` is the checker that found the violation. The result shows a
    /// violation with the same [`Violation::signature`] (the same kind and the same offending operation, key, value,
    /// batch or receipt, not where in the log it was found) and no single operation, crash, node failure, recovery,
    /// authorization or event can be removed from it without losing that: it is 1-minimal for those removals, not
    /// the globally smallest history. The same counterexample always shrinks to the same history. The seed is kept
    /// and the unreduced history is kept in [`Counterexample::unshrunk`]: the shrunk history preserves the failure
    /// class and the offending operation, it is not a diagnosis. If the reduced history no longer fails, the
    /// unshrunk counterexample is returned as it is.
    pub fn shrink<F>(&self, mut check: F) -> Counterexample
    where
        F: FnMut(&History) -> Result<(), Counterexample>,
    {
        let wanted = self.violation.signature();
        let shrunk = shrink(
            &self.history,
            |candidate| matches!(check(candidate), Err(found) if found.violation.signature() == wanted),
        );
        match check(&shrunk) {
            Err(mut found) if found.violation.signature() == wanted => {
                found.unshrunk = Some(Box::new(self.history.clone()));
                found
            }
            _ => self.clone(),
        }
    }
}

impl fmt::Display for Counterexample {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "violation: {:?}", self.violation)?;
        if let Some(seed) = self.seed() {
            writeln!(f, "reproduce: SP_SIM_SEED={}", seed.0)?;
        }
        if let Some(unshrunk) = &self.unshrunk {
            writeln!(
                f,
                "shrunk from {} events (the failure class and the offending operation are kept; this is not a diagnosis)",
                unshrunk.events().len()
            )?;
        }
        for (at, event) in self.history.events().iter().enumerate() {
            writeln!(f, "  {at:>3}: {event:?}")?;
        }
        Ok(())
    }
}

/// Shrinks `history`, which `fails`, to a history that still fails and from which no single operation (with all its
/// events), crash, recovery, authorization or non-invocation event can be removed without making `fails` false.
/// Candidates are tried in a fixed order, and the search restarts after each removal, so the result is deterministic.
pub fn shrink<F>(history: &History, mut fails: F) -> History
where
    F: FnMut(&History) -> bool,
{
    let mut current = history.clone();
    'again: loop {
        for cut in current.removal_candidates() {
            let candidate = current.without(&cut);
            if fails(&candidate) {
                current = candidate;
                continue 'again;
            }
        }
        return current;
    }
}
