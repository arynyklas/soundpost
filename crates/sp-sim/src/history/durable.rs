//! The durability checker: what the system promised and what it later made visible.

use std::collections::BTreeMap;

use super::{
    Authorization, BatchId, Call, Counterexample, Event, History, Key, OpId, OpView, Outcome,
    Receipt, Reply, Violation, Visible,
};

/// The commit evidence of a batch: its first `Applied` outcome in the log.
struct Commit {
    batch: BatchId,
    call: Call,
    index: u64,
    receipt: Receipt,
    at: usize,
}

/// Checks `history` for durability violations and returns the first one found.
///
/// * An acknowledged write (its ACK released, sent or observed) has commit evidence before the ACK, and its rows and
///   original receipt are present in every supported recovery after the ACK. The rows may be replaced by a write that
///   committed later, or removed by an authorized erasure; the receipt may be removed by its authorized expiry.
/// * Nothing is visible without commit evidence before it: a value a read returned, a row or receipt a recovery
///   restored, a receipt a lookup returned. A committed write whose ACK was lost may be visible and may be found by a
///   receipt lookup: only the missing evidence is a violation, not the missing ACK.
/// * A receipt (in an ACK, a lookup or a recovery) is the original receipt stored at commit, never a recomputed one.
/// * A rejection needs a durable rejection before it, the lifecycle events come in order, and what the client
///   observed is what the system sent.
pub fn check_durable(history: &History) -> Result<(), Counterexample> {
    match durable_violations(history).into_iter().next() {
        None => Ok(()),
        Some(violation) => Err(history.counterexample(violation)),
    }
}

/// Every durability violation of `history`, in a fixed order: lifecycle evidence per operation in invocation order,
/// then the visible things and recoveries in log order.
pub fn durable_violations(history: &History) -> Vec<Violation> {
    let views = match history.views() {
        Ok(views) => views,
        Err(violation) => return vec![violation],
    };
    let mut out: Vec<Violation> = Vec::new();

    let mut commits: BTreeMap<BatchId, Commit> = BTreeMap::new();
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
        let Outcome::Applied { index, receipt } = outcome else {
            continue;
        };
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
                if first.receipt != commit.receipt {
                    out.push(Violation::ReceiptChanged {
                        batch,
                        expected: first.receipt,
                        found: commit.receipt,
                        at: commit.at,
                    });
                } else if first.index != commit.index {
                    out.push(Violation::ConflictingEvidence { op: view.id });
                }
                if commit.at < first.at {
                    commits.insert(batch, commit);
                }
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
    for (at, event) in history.events().iter().enumerate() {
        match event {
            Event::Authorized(Authorization::ExpireReceipt(batch)) => {
                expiries.entry(*batch).or_default().push(at);
            }
            Event::Authorized(Authorization::EraseKey(key)) => {
                erasures.entry(*key).or_default().push(at);
            }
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
                reply: Reply::Value(Some(value)),
            } => {
                let Some(Call::Read { key }) = by_op.get(op).map(|view| &view.call) else {
                    continue;
                };
                let explained = commits.values().any(|commit| {
                    commit.at < at
                        && matches!(&commit.call, Call::Write { key: k, value: v, .. }
                            if k == key && v == value)
                });
                if !explained {
                    out.push(Violation::VisibleWithoutCommit {
                        at,
                        what: Visible::Value {
                            key: *key,
                            value: *value,
                        },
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
                        Some(commit) if commit.at < at => {
                            if commit.receipt != *receipt {
                                out.push(Violation::ReceiptChanged {
                                    batch: *batch,
                                    expected: commit.receipt,
                                    found: *receipt,
                                    at,
                                });
                            }
                        }
                        _ => out.push(Violation::VisibleWithoutCommit {
                            at,
                            what: Visible::Receipt { batch: *batch },
                        }),
                    },
                    None => {
                        let promised = acked.get(batch).is_some_and(|ack| *ack < view.invoke);
                        if let (true, Some(commit)) = (promised, commits.get(batch))
                            && !between(expiries.get(batch), commit.at, at)
                        {
                            out.push(Violation::AckedReceiptLost { batch: *batch, at });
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
                        }),
                    }
                }
                for (batch, receipt) in &snapshot.receipts {
                    match commits.get(batch) {
                        Some(commit) if commit.at < s => {
                            if commit.receipt != *receipt {
                                out.push(Violation::ReceiptChanged {
                                    batch: *batch,
                                    expected: commit.receipt,
                                    found: *receipt,
                                    at: s,
                                });
                            }
                        }
                        _ => out.push(Violation::VisibleWithoutCommit {
                            at: s,
                            what: Visible::Receipt { batch: *batch },
                        }),
                    }
                }

                // What the system promised before this recovery must have survived it.
                let promised: Vec<&Commit> = commits
                    .values()
                    .filter(|commit| acked.get(&commit.batch).is_some_and(|ack| *ack < s))
                    .collect();
                for commit in &promised {
                    if between(expiries.get(&commit.batch), commit.at, s) {
                        continue;
                    }
                    match snapshot.receipts.get(&commit.batch) {
                        None => out.push(Violation::AckedReceiptLost {
                            batch: commit.batch,
                            at: s,
                        }),
                        Some(found) if *found != commit.receipt => {
                            // A different receipt was reported when the snapshot's receipts were checked above.
                        }
                        Some(_) => {}
                    }
                }
                // Per key, the latest acknowledged mutation that no authorized erasure removed is the floor: the
                // recovered row is that write or one committed after it (or, above a deletion, absent).
                let mut floors: BTreeMap<Key, &Commit> = BTreeMap::new();
                for commit in &promised {
                    let key = match &commit.call {
                        Call::Write { key, .. } | Call::Delete { key, .. } => *key,
                        _ => continue,
                    };
                    if between(erasures.get(&key), commit.at, s) {
                        continue;
                    }
                    match floors.get(&key) {
                        Some(floor) if floor.index >= commit.index => {}
                        _ => {
                            floors.insert(key, commit);
                        }
                    }
                }
                for (key, floor) in floors {
                    let row_index = snapshot
                        .rows
                        .get(&key)
                        .and_then(|row| commits.get(&row.batch))
                        .map(|commit| commit.index);
                    let kept = match (&floor.call, row_index) {
                        (Call::Write { .. }, Some(index)) => index >= floor.index,
                        (Call::Delete { .. }, None) => true,
                        (Call::Delete { .. }, Some(index)) => index > floor.index,
                        _ => false,
                    };
                    if !kept {
                        out.push(Violation::AckedRowLost {
                            batch: floor.batch,
                            key,
                            snapshot: s,
                        });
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

/// The lifecycle of one operation: commit evidence before an ACK, a durable rejection before a rejection, the events
/// in order, the client seeing what was sent, and the original receipt in every ACK.
fn lifecycle(view: &OpView, commits: &BTreeMap<BatchId, Commit>, out: &mut Vec<Violation>) {
    let op = view.id;
    if let (Some(batch), Some(ack)) = (view.call.batch(), ack_at(view)) {
        match commits.get(&batch) {
            Some(commit) if commit.at < ack => {
                for (at, reply) in [&view.sent, &view.observed].into_iter().flatten() {
                    if let Reply::Ack { receipt } = reply
                        && *receipt != commit.receipt
                    {
                        out.push(Violation::ReceiptChanged {
                            batch,
                            expected: commit.receipt,
                            found: *receipt,
                            at: *at,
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
        && matches!(seen, Reply::Ack { .. } | Reply::Rejected)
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
                    });
                }
            }
            _ => out.push(Violation::ResponseChanged { op }),
        }
    }
}
