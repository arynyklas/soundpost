//! The durability checker: what the system committed and promised, and what it later made visible.

use std::collections::{BTreeMap, BTreeSet};

use crate::net::NodeId;

use super::{
    Authorization, BatchId, Call, Counterexample, Event, History, Key, OpId, OpView, Outcome,
    Receipt, Reply, Value, Violation, Visible,
};

/// The commit evidence of a batch: its first `Applied` outcome in the log.
struct Commit {
    batch: BatchId,
    call: Call,
    index: u64,
    receipt: Receipt,
    at: usize,
}

impl Commit {
    /// The key a committed write or deletion changed.
    fn key(&self) -> Option<Key> {
        match &self.call {
            Call::Write { key, .. } | Call::Delete { key, .. } => Some(*key),
            _ => None,
        }
    }
}

/// Checks `history` for durability violations and returns the first one found; see [`durable_violations`].
pub fn check_durable(history: &History) -> Result<(), Counterexample> {
    match durable_violations(history).into_iter().next() {
        None => Ok(()),
        Some(violation) => Err(history.counterexample(violation)),
    }
}

/// Every durability violation of `history`, in a fixed order: lifecycle evidence per operation in invocation order,
/// then the visible things and recoveries in log order.
///
/// * **Recovery.** A [`Event::Recovery`] snapshot is the whole state after replay. For every key it must hold the
///   write with the greatest apply index among the commits before it that no authorized erasure removed (a later
///   committed deletion leaves the key absent), and no row when nothing live remains; every committed batch's
///   original receipt must be present unless its authorized expiry came first. This holds for every durable
///   `Applied` outcome, acknowledged or not: a lost ACK does not undo a commit. A row that an erasure or a deletion
///   removed and a recovery restored is a resurrection.
/// * **Visibility.** Nothing is visible without commit evidence before it: a value a read returned (and no erasure
///   of its key between the commit and the invocation of the read), a row or receipt a recovery restored, a receipt
///   a lookup returned. A committed write whose ACK was lost may be visible and found by a receipt lookup. A lookup
///   that finds nothing for a committed batch is a violation once the batch was released, sent or observed before
///   the lookup was invoked, or a recovery completed in between; a lookup before either is not.
/// * **Responses.** An ACK (released, sent or observed) needs commit evidence before it; a response that is sent or
///   observed needs the operation's own release before it, and an observed one its own send, in the order proposal,
///   outcome, release, send, observation (a replay of an applied batch has no proposal or outcome of its own, its
///   commit evidence is the batch's). A rejection needs a durable rejection before it, what the client observed is
///   what the system sent, and every receipt is the original one stored at commit, never a recomputed one.
///
/// A log that records only part of this lifecycle is judged strictly: missing release or send evidence is a
/// violation, not a pass.
pub fn durable_violations(history: &History) -> Vec<Violation> {
    let views = match history.views() {
        Ok(views) => views,
        Err(violation) => return vec![violation],
    };
    let mut out: Vec<Violation> = Vec::new();

    let mut commits: BTreeMap<BatchId, Commit> = BTreeMap::new();
    let mut by_index: BTreeMap<u64, (Option<BatchId>, OpId)> = BTreeMap::new();
    for view in &views {
        if view.no_proposal.is_some() && (view.proposed.is_some() || view.outcome.is_some()) {
            out.push(Violation::ConflictingEvidence { op: view.id });
        }
        let Some((at, outcome)) = &view.outcome else {
            continue;
        };
        let Some(batch) = view.call.batch() else {
            out.push(Violation::ConflictingEvidence { op: view.id });
            continue;
        };
        match outcome {
            Outcome::AppliedRejected { index } => {
                match by_index.get(index) {
                    Some((_, prev_op)) if *prev_op != view.id => {
                        out.push(Violation::ConflictingEvidence { op: view.id });
                    }
                    _ => {
                        by_index.entry(*index).or_insert((None, view.id));
                    }
                }
                continue;
            }
            Outcome::Applied { index, receipt } => {
                match by_index.get(index) {
                    Some((Some(prev_batch), _)) if *prev_batch != batch => {
                        out.push(Violation::ConflictingEvidence { op: view.id });
                    }
                    Some((None, prev_op)) if *prev_op != view.id => {
                        out.push(Violation::ConflictingEvidence { op: view.id });
                    }
                    _ => {
                        by_index.entry(*index).or_insert((Some(batch), view.id));
                    }
                }
                let commit = Commit {
                    batch,
                    call: view.call.clone(),
                    index: *index,
                    receipt: *receipt,
                    at: *at,
                };
                match commits.get(&batch) {
                    None => {
                        commits.insert(batch, commit);
                    }
                    Some(first) => {
                        let mut consistent = true;
                        if first.receipt != commit.receipt {
                            out.push(Violation::ReceiptChanged {
                                batch,
                                expected: first.receipt,
                                found: commit.receipt,
                                at: commit.at,
                                by: Some(view.id),
                            });
                            consistent = false;
                        }
                        if first.index != commit.index || first.call != commit.call {
                            out.push(Violation::ConflictingEvidence { op: view.id });
                            consistent = false;
                        }
                        if consistent && commit.at < first.at {
                            commits.insert(batch, commit);
                        }
                    }
                }
            }
        }
    }
    let mut by_key: BTreeMap<Key, Vec<&Commit>> = BTreeMap::new();
    for commit in commits.values() {
        if let Some(key) = commit.key() {
            by_key.entry(key).or_default().push(commit);
        }
    }
    // Per-node durable applies: for each node and batch, the earliest log position at which that node durably applied
    // an `Outcome::Applied` for that batch.
    let mut per_node_applied: BTreeMap<NodeId, BTreeMap<BatchId, usize>> = BTreeMap::new();
    for view in &views {
        let Some(batch) = view.call.batch() else {
            continue;
        };
        for (&node, (at, outcome)) in &view.node_outcomes {
            if matches!(outcome, Outcome::Applied { .. }) {
                let entry = per_node_applied
                    .entry(node)
                    .or_default()
                    .entry(batch)
                    .or_insert(*at);
                *entry = (*entry).min(*at);
            }
        }
    }

    // The earliest ACK-class event of each batch: the promise the system made.
    let mut acked: BTreeMap<BatchId, usize> = BTreeMap::new();
    for view in &views {
        if let (Some(batch), Some(at)) = (view.call.batch(), ack_at(view)) {
            let slot = acked.entry(batch).or_insert(at);
            *slot = (*slot).min(at);
        }
    }

    for view in &views {
        lifecycle(view, &commits, &mut out);
    }

    let by_op: BTreeMap<OpId, &OpView> = views.iter().map(|view| (view.id, view)).collect();
    let mut expiries: BTreeMap<BatchId, Vec<usize>> = BTreeMap::new();
    let mut erasures: BTreeMap<Key, Vec<usize>> = BTreeMap::new();
    let mut recoveries: Vec<usize> = Vec::new();
    for (at, event) in history.events().iter().enumerate() {
        match event {
            Event::Authorized(Authorization::ExpireReceipt(batch)) => {
                expiries.entry(*batch).or_default().push(at);
            }
            Event::Authorized(Authorization::EraseKey(key)) => {
                erasures.entry(*key).or_default().push(at);
            }
            Event::Recovery { .. } => recoveries.push(at),
            _ => {}
        }
    }
    let between = |positions: Option<&Vec<usize>>, from: usize, to: usize| {
        positions.is_some_and(|all| all.iter().any(|at| from < *at && *at < to))
    };

    for (at, event) in history.events().iter().enumerate() {
        match event {
            Event::Observed {
                op,
                reply: Reply::Value(found),
            } => {
                let Some(view) = by_op.get(op) else {
                    continue;
                };
                let Call::Read { key } = &view.call else {
                    continue;
                };
                let explained = found.is_none_or(|value| {
                    commits.values().any(|commit| {
                        commit.at < at
                            && matches!(&commit.call, Call::Write { key: k, value: v, .. }
                                if k == key && *v == value)
                            && !between(erasures.get(key), commit.at, view.invoke)
                    })
                });
                if !explained {
                    out.push(Violation::VisibleWithoutCommit {
                        at,
                        what: Visible::Value {
                            key: *key,
                            value: found.unwrap_or_default(),
                        },
                        by: Some(*op),
                    });
                    continue;
                }
                // A read invoked after a recovery sees the recovered state: the latest live durable write (unless
                // an erasure removed it since), or a mutation committed or erased after the recovery.
                let Some(cut) = recoveries
                    .iter()
                    .copied()
                    .filter(|p| *p < view.invoke)
                    .max()
                else {
                    continue;
                };
                let live = by_key.get(key).and_then(|list| {
                    list.iter()
                        .copied()
                        .filter(|commit| {
                            commit.at < cut && !between(erasures.get(key), commit.at, cut)
                        })
                        .max_by_key(|commit| (commit.index, commit.at))
                });
                let value_of = |commit: &Commit| match &commit.call {
                    Call::Write { value, .. } => Some(*value),
                    _ => None,
                };
                let mut allowed: Vec<Option<Value>> = Vec::new();
                match live {
                    Some(commit) if !between(erasures.get(key), cut, view.invoke) => {
                        allowed.push(value_of(commit));
                    }
                    _ => allowed.push(None),
                }
                if let Some(list) = by_key.get(key) {
                    for commit in list
                        .iter()
                        .filter(|commit| cut < commit.at && commit.at < at)
                    {
                        allowed.push(value_of(commit));
                    }
                }
                if between(erasures.get(key), cut, at) {
                    allowed.push(None);
                }
                if !allowed.contains(found) {
                    out.push(Violation::StaleRead {
                        key: *key,
                        found: *found,
                        at,
                        by: *op,
                    });
                }
            }
            Event::Observed {
                op,
                reply: Reply::Lookup(found),
            } => {
                let Some(view) = by_op.get(op) else {
                    continue;
                };
                let Call::Lookup { batch } = &view.call else {
                    continue;
                };
                match found {
                    Some(receipt) => match commits.get(batch) {
                        Some(commit)
                            if commit.at < at
                                && !between(expiries.get(batch), commit.at, view.invoke) =>
                        {
                            if commit.receipt != *receipt {
                                out.push(Violation::ReceiptChanged {
                                    batch: *batch,
                                    expected: commit.receipt,
                                    found: *receipt,
                                    at,
                                    by: Some(*op),
                                });
                            }
                        }
                        _ => out.push(Violation::VisibleWithoutCommit {
                            at,
                            what: Visible::Receipt { batch: *batch },
                            by: Some(*op),
                        }),
                    },
                    None => {
                        if let Some(commit) = commits.get(batch) {
                            let published = acked.get(batch).is_some_and(|ack| *ack < view.invoke)
                                || recoveries
                                    .iter()
                                    .any(|p| commit.at < *p && *p < view.invoke);
                            if published && !between(expiries.get(batch), commit.at, at) {
                                out.push(Violation::CommittedReceiptLost { batch: *batch, at });
                            }
                        }
                    }
                }
            }
            Event::Recovery { snapshot } => {
                let s = at;
                for (key, row) in &snapshot.rows {
                    match commits.get(&row.batch) {
                        Some(commit) if commit.at < s => match &commit.call {
                            Call::Write { key: k, value, .. }
                                if k == key && *value == row.value => {}
                            _ => out.push(Violation::RowCorrupt {
                                at: s,
                                key: *key,
                                batch: row.batch,
                            }),
                        },
                        _ => out.push(Violation::VisibleWithoutCommit {
                            at: s,
                            what: Visible::Row {
                                key: *key,
                                batch: row.batch,
                            },
                            by: None,
                        }),
                    }
                }
                for (batch, receipt) in &snapshot.receipts {
                    match commits.get(batch) {
                        Some(commit)
                            if commit.at < s && !between(expiries.get(batch), commit.at, s) =>
                        {
                            if commit.receipt != *receipt {
                                out.push(Violation::ReceiptChanged {
                                    batch: *batch,
                                    expected: commit.receipt,
                                    found: *receipt,
                                    at: s,
                                    by: None,
                                });
                            }
                        }
                        _ => out.push(Violation::VisibleWithoutCommit {
                            at: s,
                            what: Visible::Receipt { batch: *batch },
                            by: None,
                        }),
                    }
                }

                // What the durable outcomes imply must be what the recovery restored.
                for commit in commits.values().filter(|commit| commit.at < s) {
                    if !between(expiries.get(&commit.batch), commit.at, s)
                        && !snapshot.receipts.contains_key(&commit.batch)
                    {
                        out.push(Violation::CommittedReceiptLost {
                            batch: commit.batch,
                            at: s,
                        });
                    }
                }
                let mut keys: BTreeSet<Key> = by_key.keys().copied().collect();
                keys.extend(snapshot.rows.keys().copied());
                for key in keys {
                    let erased = |commit: &Commit| between(erasures.get(&key), commit.at, s);
                    let latest = by_key.get(&key).and_then(|list| {
                        list.iter()
                            .copied()
                            .filter(|commit| commit.at < s && !erased(commit))
                            .max_by_key(|commit| (commit.index, commit.at))
                    });
                    let row = snapshot.rows.get(&key);
                    // Why a recovered row is not the latest live write: it came back from an erasure or a
                    // deletion, or it is an older version.
                    let stale =
                        |row_batch: BatchId, latest_batch: BatchId| match commits.get(&row_batch) {
                            Some(commit) if erased(commit) => Violation::RowResurrected {
                                batch: row_batch,
                                key,
                                snapshot: s,
                            },
                            _ => Violation::CommittedRowLost {
                                batch: latest_batch,
                                key,
                                snapshot: s,
                            },
                        };
                    match (latest, row) {
                        (Some(commit), Some(row)) if matches!(commit.call, Call::Write { .. }) => {
                            if row.batch != commit.batch {
                                out.push(stale(row.batch, commit.batch));
                            }
                        }
                        (Some(commit), None) if matches!(commit.call, Call::Write { .. }) => {
                            out.push(Violation::CommittedRowLost {
                                batch: commit.batch,
                                key,
                                snapshot: s,
                            });
                        }
                        // The latest live mutation is a deletion, or nothing is live: no row may remain.
                        (_, Some(row)) if commits.contains_key(&row.batch) => {
                            out.push(Violation::RowResurrected {
                                batch: row.batch,
                                key,
                                snapshot: s,
                            });
                        }
                        _ => {}
                    }
                }
            }
            Event::NodeRecovery { node, snapshot } => {
                let s = at;
                // Every row and receipt in a node's recovered snapshot must have commit evidence and match it.
                for (key, row) in &snapshot.rows {
                    match commits.get(&row.batch) {
                        Some(commit) if commit.at < s => match &commit.call {
                            Call::Write { key: k, value, .. }
                                if k == key && *value == row.value => {}
                            _ => out.push(Violation::RowCorrupt {
                                at: s,
                                key: *key,
                                batch: row.batch,
                            }),
                        },
                        _ => out.push(Violation::VisibleWithoutCommit {
                            at: s,
                            what: Visible::Row {
                                key: *key,
                                batch: row.batch,
                            },
                            by: None,
                        }),
                    }
                }
                for (batch, receipt) in &snapshot.receipts {
                    match commits.get(batch) {
                        Some(commit)
                            if commit.at < s && !between(expiries.get(batch), commit.at, s) =>
                        {
                            if commit.receipt != *receipt {
                                out.push(Violation::ReceiptChanged {
                                    batch: *batch,
                                    expected: commit.receipt,
                                    found: *receipt,
                                    at: s,
                                    by: None,
                                });
                            }
                        }
                        _ => out.push(Violation::VisibleWithoutCommit {
                            at: s,
                            what: Visible::Receipt { batch: *batch },
                            by: None,
                        }),
                    }
                }
                // Every durable apply recorded on this node before recovery, plus every batch whose row or receipt is
                // present in the recovered snapshot, defines what this node has absorbed.
                let mut reported_missing_receipts: BTreeSet<BatchId> = BTreeSet::new();
                let mut node_known_by_key: BTreeMap<Key, Vec<&Commit>> = BTreeMap::new();
                if let Some(batches) = per_node_applied.get(node) {
                    for (&batch, &node_at) in batches {
                        if node_at >= s {
                            continue;
                        }
                        let Some(commit) = commits.get(&batch) else {
                            continue;
                        };
                        if !between(expiries.get(&batch), commit.at, s)
                            && !snapshot.receipts.contains_key(&batch)
                            && reported_missing_receipts.insert(batch)
                        {
                            out.push(Violation::CommittedReceiptLost { batch, at: s });
                        }
                        if let Some(key) = commit.key() {
                            node_known_by_key.entry(key).or_default().push(commit);
                        }
                    }
                }
                for row in snapshot.rows.values() {
                    if let Some(commit) = commits.get(&row.batch)
                        && commit.at < s
                    {
                        if !between(expiries.get(&row.batch), commit.at, s)
                            && !snapshot.receipts.contains_key(&row.batch)
                            && reported_missing_receipts.insert(row.batch)
                        {
                            out.push(Violation::CommittedReceiptLost {
                                batch: row.batch,
                                at: s,
                            });
                        }
                        if let Some(key) = commit.key() {
                            node_known_by_key.entry(key).or_default().push(commit);
                        }
                    }
                }
                for batch in snapshot.receipts.keys() {
                    if let Some(commit) = commits.get(batch)
                        && commit.at < s
                        && let Some(key) = commit.key()
                    {
                        node_known_by_key.entry(key).or_default().push(commit);
                    }
                }
                let mut keys: BTreeSet<Key> = node_known_by_key.keys().copied().collect();
                keys.extend(snapshot.rows.keys().copied());
                for key in keys {
                    let erased = |commit: &Commit| between(erasures.get(&key), commit.at, s);
                    let known_latest = node_known_by_key.get(&key).and_then(|list| {
                        list.iter()
                            .copied()
                            .filter(|commit| !erased(commit))
                            .max_by_key(|commit| (commit.index, commit.at))
                    });
                    let row = snapshot.rows.get(&key);
                    match (known_latest, row) {
                        (Some(kl), Some(row)) => {
                            if let Some(rc) = commits.get(&row.batch) {
                                if erased(rc) {
                                    out.push(Violation::RowResurrected {
                                        batch: row.batch,
                                        key,
                                        snapshot: s,
                                    });
                                } else if rc.index < kl.index {
                                    if matches!(kl.call, Call::Delete { .. }) {
                                        out.push(Violation::RowResurrected {
                                            batch: row.batch,
                                            key,
                                            snapshot: s,
                                        });
                                    } else {
                                        out.push(Violation::CommittedRowLost {
                                            batch: kl.batch,
                                            key,
                                            snapshot: s,
                                        });
                                    }
                                } else if matches!(kl.call, Call::Delete { .. })
                                    && rc.index == kl.index
                                {
                                    out.push(Violation::RowResurrected {
                                        batch: row.batch,
                                        key,
                                        snapshot: s,
                                    });
                                }
                            }
                        }
                        (Some(kl), None) if matches!(kl.call, Call::Write { .. }) => {
                            // If a newer global Delete was absorbed by this snapshot and its receipt had not expired,
                            // its receipt would already be in `snapshot.receipts` (making `known_latest` that Delete or
                            // newer). So a missing row is excused only when a newer global Delete committed before `s`
                            // AND its receipt already expired before `s`.
                            let superseded_by_expired_delete =
                                by_key.get(&key).is_some_and(|list| {
                                    list.iter().any(|c| {
                                        c.at < s
                                            && c.index > kl.index
                                            && matches!(c.call, Call::Delete { .. })
                                            && between(expiries.get(&c.batch), c.at, s)
                                    })
                                });
                            if !superseded_by_expired_delete {
                                out.push(Violation::CommittedRowLost {
                                    batch: kl.batch,
                                    key,
                                    snapshot: s,
                                });
                            }
                        }
                        (None, Some(row)) => {
                            if let Some(rc) = commits.get(&row.batch)
                                && erased(rc)
                            {
                                out.push(Violation::RowResurrected {
                                    batch: row.batch,
                                    key,
                                    snapshot: s,
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// The position of the earliest ACK-class event of a write or deletion: a sent ACK, an observed ACK, or the release of
/// its response unless the operation committed as a rejection (then the released response is the rejection).
fn ack_at(view: &OpView) -> Option<usize> {
    view.call.batch()?;
    let sent = match &view.sent {
        Some((at, Reply::Ack { .. })) => Some(*at),
        _ => None,
    };
    let observed = match &view.observed {
        Some((at, Reply::Ack { .. })) => Some(*at),
        _ => None,
    };
    let release = match &view.outcome {
        Some((_, Outcome::AppliedRejected { .. })) => None,
        _ => view.release,
    };
    [release, sent, observed].into_iter().flatten().min()
}

/// The lifecycle of one operation: commit evidence before an ACK, a durable rejection before a rejection, its own
/// release before a response is sent or observed and its own send before an observation, the events in order, the
/// client seeing what was sent, and the original receipt in every ACK.
fn lifecycle(view: &OpView, commits: &BTreeMap<BatchId, Commit>, out: &mut Vec<Violation>) {
    let op = view.id;
    if matches!(view.outcome, Some((_, Outcome::Applied { .. })))
        && (matches!(view.sent, Some((_, Reply::Failed)))
            || matches!(view.observed, Some((_, Reply::Failed))))
    {
        out.push(Violation::ConflictingEvidence { op });
    }
    if let (Some(batch), Some(ack)) = (view.call.batch(), ack_at(view)) {
        match commits.get(&batch) {
            Some(commit) if commit.at < ack => {
                if view.call != commit.call {
                    out.push(Violation::ReplayAcked { op, batch });
                }
                for (at, reply) in [&view.sent, &view.observed].into_iter().flatten() {
                    if let Reply::Ack { receipt } = reply
                        && *receipt != commit.receipt
                    {
                        out.push(Violation::ReceiptChanged {
                            batch,
                            expected: commit.receipt,
                            found: *receipt,
                            at: *at,
                            by: Some(op),
                        });
                    }
                }
            }
            _ => out.push(Violation::InventedAck { op }),
        }
    }

    let rejected = |response: &Option<(usize, Reply)>| match response {
        Some((at, Reply::Rejected)) => Some(*at),
        _ => None,
    };
    let rejection_at = [rejected(&view.sent), rejected(&view.observed)]
        .into_iter()
        .flatten()
        .min();
    if let Some(at) = rejection_at {
        match &view.outcome {
            Some((committed, Outcome::AppliedRejected { .. })) if *committed < at => {}
            _ => out.push(Violation::InventedRejection { op }),
        }
    }

    let success = |response: &Option<(usize, Reply)>| match response {
        Some((at, Reply::Ack { .. } | Reply::Rejected)) => Some(*at),
        _ => None,
    };
    if view.call.batch().is_some() {
        let responded = success(&view.sent).is_some() || success(&view.observed).is_some();
        if responded && view.release.is_none() {
            out.push(Violation::AckWithoutRelease { op });
        }
        if success(&view.observed).is_some() && success(&view.sent).is_none() {
            out.push(Violation::ObservedWithoutSend { op });
        }
    }
    let chain: Vec<usize> = [
        view.proposed,
        view.outcome.as_ref().map(|(at, _)| *at),
        view.release,
        success(&view.sent),
        success(&view.observed),
    ]
    .into_iter()
    .flatten()
    .collect();
    if chain.windows(2).any(|pair| pair[0] >= pair[1]) {
        out.push(Violation::ResponseOutOfOrder { op });
    }

    if let (Some((_, sent)), Some((_, seen))) = (&view.sent, &view.observed)
        && sent != seen
    {
        match (sent, seen) {
            (Reply::Ack { receipt: a }, Reply::Ack { receipt: b }) => {
                if let Some(batch) = view.call.batch() {
                    out.push(Violation::ReceiptChanged {
                        batch,
                        expected: *a,
                        found: *b,
                        at: view.observed.as_ref().map_or(0, |(at, _)| *at),
                        by: Some(op),
                    });
                }
            }
            _ => out.push(Violation::ResponseChanged { op }),
        }
    }
}
