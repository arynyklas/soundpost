//! The linearizability checker: a memoized Wing–Gong search.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    BatchId, Call, Event, History, Key, OpId, OpView, Outcome, Receipt, Reply, Step, Value,
    Violation,
};

/// The default bound on the number of distinct (linearized set, model state) pairs one check may explore.
pub const DEFAULT_BUDGET: u64 = 5_000_000;

/// A sequential specification: the legal behaviour of the store when its operations take effect one at a time.
pub trait Model {
    type State: Clone + Ord;

    fn init(&self) -> Self::State;

    /// Applies `call` to `state`. `reply` is the response the client observed, or `None` for a pending operation
    /// whose response is unknown: then the call takes effect and any legal response is fine. Returns the next state,
    /// or `None` when no behaviour of the model matches the call and the reply.
    fn step(&self, state: &Self::State, call: &Call, reply: Option<&Reply>) -> Option<Self::State>;
}

/// What the model remembers of an applied batch: its original receipt (`None` while the history does not know it,
/// because the write that created it is pending) and the mutation that created it, for the replay check.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Applied {
    receipt: Option<Receipt>,
    key: Key,
    put: Option<Value>,
}

/// The state of [`KvModel`]: the rows and the applied batches.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct KvState {
    rows: BTreeMap<Key, Value>,
    batches: BTreeMap<BatchId, Applied>,
}

/// The specification of the store: one row per key; a write or deletion applies a batch once; a later replay of the
/// batch (the same mutation) changes nothing and returns the original receipt, while the same identity with other
/// content is a conflict that only a rejection may answer; a rejected operation leaves the rows untouched; a receipt
/// lookup returns the stored original receipt, never anything else, until the receipt expires; an erasure removes a
/// row, an expiry removes a receipt.
#[derive(Clone, Copy, Debug, Default)]
pub struct KvModel;

impl KvModel {
    fn mutate(
        state: &KvState,
        batch: BatchId,
        key: Key,
        put: Option<Value>,
        reply: Option<&Reply>,
    ) -> Option<KvState> {
        let mut next = state.clone();
        if let Some(stored) = state.batches.get(&batch) {
            // A replay of an applied batch: nothing changes. The same mutation gets the original receipt back; a
            // changed one is a conflict and may not be acknowledged.
            let same = stored.key == key && stored.put == put;
            match reply {
                None => {}
                Some(Reply::Rejected) if !same => {}
                Some(Reply::Ack { receipt }) if same => match stored.receipt {
                    None => {
                        next.batches.insert(
                            batch,
                            Applied {
                                receipt: Some(*receipt),
                                ..stored.clone()
                            },
                        );
                    }
                    Some(original) if original == *receipt => {}
                    Some(_) => return None,
                },
                Some(_) => return None,
            }
            return Some(next);
        }
        let receipt = match reply {
            Some(Reply::Rejected) => return Some(next),
            Some(Reply::Ack { receipt }) => Some(*receipt),
            None => None,
            Some(_) => return None,
        };
        next.batches.insert(batch, Applied { receipt, key, put });
        match put {
            Some(value) => {
                next.rows.insert(key, value);
            }
            None => {
                next.rows.remove(&key);
            }
        }
        Some(next)
    }
}

impl Model for KvModel {
    type State = KvState;

    fn init(&self) -> KvState {
        KvState::default()
    }

    fn step(&self, state: &KvState, call: &Call, reply: Option<&Reply>) -> Option<KvState> {
        match call {
            Call::Write { batch, key, value } => {
                KvModel::mutate(state, *batch, *key, Some(*value), reply)
            }
            Call::Delete { batch, key } => KvModel::mutate(state, *batch, *key, None, reply),
            Call::Read { key } => match reply {
                Some(Reply::Value(seen)) if *seen == state.rows.get(key).copied() => {
                    Some(state.clone())
                }
                _ => None,
            },
            Call::Lookup { batch } => match reply {
                Some(Reply::Lookup(None)) if !state.batches.contains_key(batch) => {
                    Some(state.clone())
                }
                Some(Reply::Lookup(Some(receipt))) => match state.batches.get(batch) {
                    Some(stored) => match stored.receipt {
                        None => {
                            let mut next = state.clone();
                            next.batches.insert(
                                *batch,
                                Applied {
                                    receipt: Some(*receipt),
                                    ..stored.clone()
                                },
                            );
                            Some(next)
                        }
                        Some(original) if original == *receipt => Some(state.clone()),
                        Some(_) => None,
                    },
                    None => None,
                },
                _ => None,
            },
            Call::Erase { key } => {
                let mut next = state.clone();
                next.rows.remove(key);
                Some(next)
            }
            Call::ExpireReceipt { batch } => {
                let mut next = state.clone();
                next.batches.remove(batch);
                Some(next)
            }
        }
    }
}

/// One thing that may take effect: an operation, or an authorization.
struct Entry {
    step: Step,
    call: Call,
    reply: Option<Reply>,
    /// It must take effect (it has a response, or it is an authorization), as opposed to a pending write.
    required: bool,
    start: usize,
    /// The last moment it may take effect: its response, the restart that resolves it, or never.
    end: usize,
    /// The apply index of its durable `Applied` outcome: indexed entries take effect in index order.
    index: Option<u64>,
}

impl Entry {
    /// Whether `self` is entirely before `other` in real time.
    fn precedes(&self, other: &Entry) -> bool {
        self.end < other.start
    }
}

fn entries(history: &History, views: &[OpView]) -> Result<Vec<Entry>, Violation> {
    let mut by_index: BTreeMap<u64, (Option<BatchId>, OpId)> = BTreeMap::new();
    for view in views {
        if view.no_proposal.is_some() && (view.proposed.is_some() || view.outcome.is_some()) {
            return Err(Violation::ConflictingEvidence { op: view.id });
        }
        if let Some((_, outcome)) = &view.outcome {
            let Some(batch) = view.call.batch() else {
                return Err(Violation::ConflictingEvidence { op: view.id });
            };
            match outcome {
                Outcome::Applied { index, receipt } => {
                    match by_index.get(index) {
                        Some((Some(prev_batch), _)) if *prev_batch != batch => {
                            return Err(Violation::ConflictingEvidence { op: view.id });
                        }
                        Some((None, prev_op)) if *prev_op != view.id => {
                            return Err(Violation::ConflictingEvidence { op: view.id });
                        }
                        _ => {
                            by_index.entry(*index).or_insert((Some(batch), view.id));
                        }
                    }
                    if matches!(view.observed, Some((_, Reply::Failed | Reply::Rejected)))
                        || matches!(view.sent, Some((_, Reply::Failed | Reply::Rejected)))
                    {
                        return Err(Violation::ConflictingEvidence { op: view.id });
                    }
                    if let Some((at, Reply::Ack { receipt: seen })) = &view.observed
                        && seen != receipt
                    {
                        return Err(Violation::ReceiptChanged {
                            batch,
                            expected: *receipt,
                            found: *seen,
                            at: *at,
                            by: Some(view.id),
                        });
                    }
                }
                Outcome::AppliedRejected { index } => match by_index.get(index) {
                    Some((_, prev_op)) if *prev_op != view.id => {
                        return Err(Violation::ConflictingEvidence { op: view.id });
                    }
                    _ => {
                        by_index.entry(*index).or_insert((None, view.id));
                    }
                },
            }
        }
    }

    let mut out: Vec<Entry> = Vec::new();
    let recoveries: Vec<usize> = history
        .events()
        .iter()
        .enumerate()
        .filter(|(_, event)| matches!(event, Event::Recovery { .. }))
        .map(|(at, _)| at)
        .collect();
    for view in views {
        let (reply, required, end) = match &view.observed {
            // Definitely not committed: no effect, nothing to place.
            Some((_, Reply::Failed)) => continue,
            Some((at, reply)) if !matches!(reply, Reply::Ambiguous) => {
                (Some(reply.clone()), true, *at)
            }
            // No response, or a response that says the outcome is unknown. A read or a lookup has no effect and
            // constrains nothing. A write follows its evidence: never proposed or durably rejected means no effect on
            // rows, durably applied means it must take effect with its recorded receipt, otherwise it may take effect
            // at any time until the fenced restart that resolves it, or never.
            _ => {
                if !view.call.is_mutation() {
                    continue;
                }
                let end = view.deadline.unwrap_or(usize::MAX);
                match &view.outcome {
                    Some((_, Outcome::AppliedRejected { .. })) => continue,
                    Some((_, Outcome::Applied { receipt, .. })) => {
                        (Some(Reply::Ack { receipt: *receipt }), true, end)
                    }
                    None if view.no_proposal.is_some() => continue,
                    None => (None, false, end),
                }
            }
        };
        // A durable apply is visible to everything invoked after the first recovery that follows its record, and
        // takes effect in the order of the apply indexes.
        let (index, end) = match &view.outcome {
            Some((at, Outcome::Applied { index, .. })) => (
                Some(*index),
                recoveries
                    .iter()
                    .copied()
                    .find(|recovery| recovery > at)
                    .map_or(end, |recovery| end.min(recovery)),
            ),
            _ => (None, end),
        };
        out.push(Entry {
            step: Step::Op(view.id),
            call: view.call.clone(),
            reply,
            required,
            start: view.invoke,
            end,
            index,
        });
    }
    for (at, event) in history.events().iter().enumerate() {
        if let Event::Authorized(authorization) = event {
            out.push(Entry {
                step: Step::Authorized { at },
                call: authorization.call(),
                reply: None,
                required: true,
                start: at,
                end: at,
                index: None,
            });
        }
    }
    out.sort_by_key(|entry| entry.start);
    Ok(out)
}

struct Search<'a, M: Model> {
    model: &'a M,
    entries: Vec<Entry>,
    failed: BTreeSet<(Vec<u64>, M::State)>,
    explored: u64,
    budget: u64,
    best: Vec<usize>,
}

fn is_set(done: &[u64], i: usize) -> bool {
    done[i / 64] & (1 << (i % 64)) != 0
}

fn flip(done: &mut [u64], i: usize) {
    done[i / 64] ^= 1 << (i % 64);
}

impl<M: Model> Search<'_, M> {
    /// Tries to extend the linearization `path` (the set `done`, the model in `state`) until every required entry has
    /// taken effect. `Err` means the budget ran out.
    fn extend(
        &mut self,
        done: &mut [u64],
        state: &M::State,
        path: &mut Vec<usize>,
        remaining: usize,
    ) -> Result<bool, ()> {
        if path.len() > self.best.len() {
            self.best = path.clone();
        }
        if remaining == 0 {
            return Ok(true);
        }
        let key = (done.to_vec(), state.clone());
        if self.failed.contains(&key) {
            return Ok(false);
        }
        self.explored += 1;
        if self.explored > self.budget {
            return Err(());
        }
        // Nothing that starts after the earliest end of an unplaced required entry may be placed before it.
        let earliest_end = (0..self.entries.len())
            .filter(|i| !is_set(done, *i) && self.entries[*i].required)
            .map(|i| self.entries[i].end)
            .min()
            .unwrap_or(usize::MAX);
        let earliest_index = (0..self.entries.len())
            .filter(|i| !is_set(done, *i))
            .filter_map(|i| self.entries[i].index)
            .min()
            .unwrap_or(u64::MAX);
        for c in 0..self.entries.len() {
            if is_set(done, c) {
                continue;
            }
            let entry = &self.entries[c];
            if earliest_end < entry.start {
                continue;
            }
            // Durable applies take effect in the order of their apply indexes.
            if entry.index.is_some_and(|index| index > earliest_index) {
                continue;
            }
            // An entry that must precede one already placed can no longer take effect.
            if (0..self.entries.len()).any(|o| is_set(done, o) && entry.precedes(&self.entries[o]))
            {
                continue;
            }
            let Some(next) = self.model.step(state, &entry.call, entry.reply.as_ref()) else {
                continue;
            };
            let was_required = entry.required;
            flip(done, c);
            path.push(c);
            let found = self.extend(done, &next, path, remaining - usize::from(was_required))?;
            if found {
                return Ok(true);
            }
            path.pop();
            flip(done, c);
        }
        self.failed.insert(key);
        Ok(false)
    }
}

/// Checks that the client-visible part of `history` has a linearization in `model`, exploring at most
/// [`DEFAULT_BUDGET`] states. Every operation with a response takes effect between its invocation and its response, in
/// a way the model allows. A write with a durable `Applied` outcome takes effect whatever the client saw: it is
/// required, with no response constraint (its effect may still be unpublished when the outcome is recorded, so
/// nothing bounds it but the next fenced restart, which reconstructs it before anything is served); a write with
/// `NoProposal` or a
/// durable rejection has no effect on rows; any other write with no response, or a response that says the outcome is
/// unknown, may take effect at any time after its invocation until the next fenced restart ([`Event::Crash`])
/// resolves it, or never; reads and lookups that never got a response and writes that definitely failed are ignored;
/// an authorization takes effect at its position. The search is over the whole history: nothing is partitioned by key.
pub fn check_linearizable<M: Model>(
    history: &History,
    model: &M,
) -> Result<(), super::Counterexample> {
    check_linearizable_bounded(history, model, DEFAULT_BUDGET)
}

/// [`check_linearizable`] with an explicit bound on the explored states; running out of it is reported as
/// [`Violation::SearchBudgetExceeded`], never as a pass.
pub fn check_linearizable_bounded<M: Model>(
    history: &History,
    model: &M,
    budget: u64,
) -> Result<(), super::Counterexample> {
    let views = history
        .views()
        .map_err(|violation| history.counterexample(violation))?;
    let entries =
        entries(history, &views).map_err(|violation| history.counterexample(violation))?;
    let required = entries.iter().filter(|entry| entry.required).count();
    let words = entries.len().div_ceil(64);
    let mut search = Search {
        model,
        entries,
        failed: BTreeSet::new(),
        explored: 0,
        budget,
        best: Vec::new(),
    };
    let mut done = vec![0u64; words];
    let mut path = Vec::new();
    match search.extend(&mut done, &model.init(), &mut path, required) {
        Ok(true) => Ok(()),
        Ok(false) => {
            let mut taken = vec![false; search.entries.len()];
            for i in &search.best {
                taken[*i] = true;
            }
            let linearized: Vec<Step> = search
                .best
                .iter()
                .map(|i| search.entries[*i].step)
                .collect();
            let stuck: Vec<&Entry> = search
                .entries
                .iter()
                .enumerate()
                .filter(|(i, entry)| entry.required && !taken[*i])
                .map(|(_, entry)| entry)
                .collect();
            let blocked: Vec<Step> = stuck.iter().map(|entry| entry.step).collect();
            let unbacked = stuck.first().is_some_and(|entry| {
                views.iter().all(|view| match (&entry.call, &entry.reply) {
                    (Call::Read { key }, Some(Reply::Value(Some(seen)))) => !matches!(
                        &view.call,
                        Call::Write { key: k, value, .. } if k == key && value == seen
                    ),
                    (Call::Lookup { batch }, Some(Reply::Lookup(Some(_)))) => {
                        view.call.batch() != Some(*batch)
                    }
                    _ => true,
                }) && matches!(
                    (&entry.call, &entry.reply),
                    (Call::Read { .. }, Some(Reply::Value(Some(_))))
                        | (Call::Lookup { .. }, Some(Reply::Lookup(Some(_))))
                )
            });
            let offending = blocked[0];
            Err(history.counterexample(Violation::NotLinearizable {
                offending,
                unbacked,
                linearized: linearized.into_boxed_slice(),
                blocked: blocked.into_boxed_slice(),
            }))
        }
        Err(()) => Err(history.counterexample(Violation::SearchBudgetExceeded { budget })),
    }
}
