//! The history checker: linearizability against a model written from the spec, durability against the evidence the
//! system recorded, and counterexamples that replay from their seed and shrink.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use sp_sim::history::{
    Authorization, BatchId, Call, Counterexample, Event, History, Key, KvModel, OpId, Outcome,
    Receipt, Reply, Row, Snapshot, Step, Value, Violation, Visible, check_durable,
    check_linearizable, durable_violations, shrink,
};
use sp_sim::{Rng, Seed};

fn write(batch: u64, key: Key, value: Value) -> Call {
    Call::Write {
        batch: BatchId(batch),
        key,
        value,
    }
}

fn read(key: Key) -> Call {
    Call::Read { key }
}

fn lookup(batch: u64) -> Call {
    Call::Lookup {
        batch: BatchId(batch),
    }
}

fn ack(receipt: u64) -> Reply {
    Reply::Ack {
        receipt: Receipt(receipt),
    }
}

fn seen(value: Option<Value>) -> Reply {
    Reply::Value(value)
}

fn applied(index: u64, receipt: u64) -> Outcome {
    Outcome::Applied {
        index,
        receipt: Receipt(receipt),
    }
}

fn snapshot(rows: &[(Key, Value, u64)], receipts: &[(u64, u64)]) -> Snapshot {
    Snapshot {
        rows: rows
            .iter()
            .map(|(key, value, batch)| {
                (
                    *key,
                    Row {
                        value: *value,
                        batch: BatchId(*batch),
                    },
                )
            })
            .collect(),
        receipts: receipts
            .iter()
            .map(|(batch, receipt)| (BatchId(*batch), Receipt(*receipt)))
            .collect(),
    }
}

fn lin(history: &History) -> Result<(), Counterexample> {
    check_linearizable(history, &KvModel)
}

/// The position the last pushed event has.
fn last(history: &History) -> usize {
    history.events().len() - 1
}

/// Invokes a write, records its proposal and its committed outcome; returns the operation.
fn committed(
    history: &mut History,
    batch: u64,
    key: Key,
    value: Value,
    index: u64,
    receipt: u64,
) -> OpId {
    let op = history.invoke(write(batch, key, value));
    history.proposed(op);
    history.outcome(op, applied(index, receipt));
    op
}

/// A write whose ACK went the whole way: released, sent and observed.
fn acknowledged(
    history: &mut History,
    batch: u64,
    key: Key,
    value: Value,
    index: u64,
    receipt: u64,
) -> OpId {
    let op = committed(history, batch, key, value, index, receipt);
    history.release(op);
    history.sent(op, ack(receipt));
    history.observed(op, ack(receipt));
    op
}

// ---------------------------------------------------------------------------------------------------------------
// The brute-force reference. It reads the raw events only (no views, no model, no memo, no search order): it
// enumerates every subset of the pending writes and every permutation of the operations that take effect, and
// accepts a history when some permutation respects real time and is a legal run of a register per key.

const NEVER: usize = usize::MAX;

struct Item {
    /// A write sets `key` to `value`; a read expects `key` to hold `value`.
    is_write: bool,
    key: u32,
    value: Option<u64>,
    start: usize,
    end: usize,
}

fn legal(items: &[Item], order: &[usize]) -> bool {
    // Real time: an operation that ended before another started comes first.
    for (a, &x) in order.iter().enumerate() {
        for &y in &order[a + 1..] {
            if items[y].end < items[x].start {
                return false;
            }
        }
    }
    // The registers: three keys, empty at first.
    let mut registers: [Option<u64>; 3] = [None; 3];
    for &i in order {
        let item = &items[i];
        let register = &mut registers[item.key as usize];
        if item.is_write {
            *register = item.value;
        } else if *register != item.value {
            return false;
        }
    }
    true
}

fn some_order(items: &[Item], chosen: &mut Vec<usize>, rest: &mut Vec<usize>) -> bool {
    if rest.is_empty() {
        return legal(items, chosen);
    }
    for k in 0..rest.len() {
        let x = rest.remove(k);
        chosen.push(x);
        if some_order(items, chosen, rest) {
            return true;
        }
        chosen.pop();
        rest.insert(k, x);
    }
    false
}

fn brute_force(events: &[Event]) -> bool {
    let mut ids: Vec<OpId> = Vec::new();
    let mut items: Vec<Item> = Vec::new();
    let mut observed: Vec<bool> = Vec::new();
    let mut crashes: Vec<usize> = Vec::new();
    for (at, event) in events.iter().enumerate() {
        match event {
            Event::Invoke { op, call } => {
                ids.push(*op);
                observed.push(false);
                items.push(match call {
                    Call::Write { key, value, .. } => Item {
                        is_write: true,
                        key: *key,
                        value: Some(*value),
                        start: at,
                        end: NEVER,
                    },
                    Call::Read { key } => Item {
                        is_write: false,
                        key: *key,
                        value: None,
                        start: at,
                        end: NEVER,
                    },
                    other => panic!("not in the tiny domain: {other:?}"),
                });
            }
            Event::Observed { op, reply } => {
                let i = ids.iter().position(|id| id == op).unwrap();
                items[i].end = at;
                observed[i] = true;
                if let Reply::Value(result) = reply {
                    items[i].value = *result;
                }
            }
            Event::Crash => crashes.push(at),
            other => panic!("not in the tiny domain: {other:?}"),
        }
    }
    let mut required: Vec<usize> = Vec::new();
    let mut optional: Vec<usize> = Vec::new();
    for i in 0..items.len() {
        if observed[i] {
            required.push(i);
        } else if items[i].is_write {
            // A pending write may take effect until the restart that follows it, or never.
            if let Some(crash) = crashes.iter().find(|crash| **crash > items[i].start) {
                items[i].end = *crash;
            }
            optional.push(i);
        }
        // A pending read has no result and no effect.
    }
    for mask in 0..(1u32 << optional.len()) {
        let mut rest = required.clone();
        for (bit, &i) in optional.iter().enumerate() {
            if mask & (1 << bit) != 0 {
                rest.push(i);
            }
        }
        if some_order(&items, &mut Vec::new(), &mut rest) {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------------------------------------------
// The tiny-history domain: at most 4 operations, on at most 3 keys, with values 1 and 2, each operation pending or
// completed, at most 1 crash, every interleaving of the invoke and return events.

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Invoke,
    Return(usize),
    Crash,
}

#[derive(Clone, Copy)]
enum Shape {
    Write { key: u8, value: u8 },
    Read { key: u8, seen: Option<u8> },
}

/// Every sequence of invoke, return and crash events of `ops` operations, the operations numbered by invocation
/// order; an operation with no return is pending.
fn skeletons(ops: usize) -> Vec<Vec<Slot>> {
    fn go(
        ops: usize,
        seq: &mut Vec<Slot>,
        invoked: usize,
        open: &mut Vec<usize>,
        crashed: bool,
        out: &mut Vec<Vec<Slot>>,
    ) {
        if invoked == ops {
            out.push(seq.clone());
        }
        if invoked < ops {
            seq.push(Slot::Invoke);
            open.push(invoked);
            go(ops, seq, invoked + 1, open, crashed, out);
            open.pop();
            seq.pop();
        }
        for i in 0..open.len() {
            let op = open.remove(i);
            seq.push(Slot::Return(op));
            go(ops, seq, invoked, open, crashed, out);
            seq.pop();
            open.insert(i, op);
        }
        if !crashed {
            seq.push(Slot::Crash);
            go(ops, seq, invoked, open, true, out);
            seq.pop();
        }
    }
    let mut out = Vec::new();
    go(ops, &mut Vec::new(), 0, &mut Vec::new(), false, &mut out);
    out
}

/// Every assignment of a write (key, value) or a read (key, result if completed) to each operation.
fn assign(completed: &[bool], shapes: &mut Vec<Shape>, visit: &mut dyn FnMut(&[Shape])) {
    let i = shapes.len();
    if i == completed.len() {
        visit(shapes);
        return;
    }
    for key in 0..3u8 {
        for value in 1..=2u8 {
            shapes.push(Shape::Write { key, value });
            assign(completed, shapes, visit);
            shapes.pop();
        }
        shapes.push(Shape::Read { key, seen: None });
        assign(completed, shapes, visit);
        shapes.pop();
        if completed[i] {
            for value in 1..=2u8 {
                shapes.push(Shape::Read {
                    key,
                    seen: Some(value),
                });
                assign(completed, shapes, visit);
                shapes.pop();
            }
        }
    }
}

fn history_of(skeleton: &[Slot], shapes: &[Shape]) -> History {
    let mut events = Vec::new();
    let mut next = 0usize;
    for slot in skeleton {
        match slot {
            Slot::Invoke => {
                let call = match shapes[next] {
                    Shape::Write { key, value } => write(next as u64, key.into(), value.into()),
                    Shape::Read { key, .. } => read(key.into()),
                };
                events.push(Event::Invoke {
                    op: OpId(next as u32),
                    call,
                });
                next += 1;
            }
            Slot::Return(i) => {
                let reply = match shapes[*i] {
                    Shape::Write { .. } => ack(*i as u64 + 1),
                    Shape::Read { seen: result, .. } => seen(result.map(Value::from)),
                };
                events.push(Event::Observed {
                    op: OpId(*i as u32),
                    reply,
                });
            }
            Slot::Crash => events.push(Event::Crash),
        }
    }
    History::from_events(None, events)
}

/// Runs the checker and the reference over the domain of up to `max_ops` operations on every core; returns how many
/// histories there were and how many of them are linearizable.
fn run_domain(max_ops: usize) -> (u64, u64) {
    let mut skeleton_list: Vec<Vec<Slot>> = Vec::new();
    for ops in 0..=max_ops {
        skeleton_list.extend(skeletons(ops));
    }
    let next = AtomicUsize::new(0);
    let total = AtomicU64::new(0);
    let accepted = AtomicU64::new(0);
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get());
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let Some(skeleton) = skeleton_list.get(next.fetch_add(1, Ordering::SeqCst))
                    else {
                        return;
                    };
                    let ops = skeleton.iter().filter(|s| **s == Slot::Invoke).count();
                    let mut completed = vec![false; ops];
                    for slot in skeleton {
                        if let Slot::Return(i) = slot {
                            completed[*i] = true;
                        }
                    }
                    let mut count = 0u64;
                    let mut ok = 0u64;
                    assign(
                        &completed,
                        &mut Vec::new(),
                        &mut |shapes| {
                            let history = history_of(skeleton, shapes);
                            let checked = lin(&history).is_ok();
                            let reference = brute_force(history.events());
                            assert_eq!(
                                checked, reference,
                                "the checker says {checked} and brute force says {reference} for\n{:#?}",
                                history.events()
                            );
                            count += 1;
                            ok += u64::from(reference);
                        },
                    );
                    total.fetch_add(count, Ordering::SeqCst);
                    accepted.fetch_add(ok, Ordering::SeqCst);
                }
            });
        }
    });
    (total.into_inner(), accepted.into_inner())
}

// obligation: I-hist-1
#[test]
fn agrees_with_brute_force_on_the_whole_tiny_domain() {
    // Every history of up to 4 operations on up to 3 keys with values 1 and 2, each operation pending or completed,
    // up to one crash, every interleaving of the invoke and return events: 2 + 87 + 6,399 + 665,010 + 89,226,441.
    let (total, accepted) = run_domain(4);
    assert_eq!(total, 89_897_939);
    assert!(0 < accepted && accepted < total);
}

// ---------------------------------------------------------------------------------------------------------------
// Hand-written histories.

// obligation: I-hist-2
#[test]
fn a_pending_write_may_or_may_not_take_effect() {
    // The write never gets a response. A later read may see it, or not.
    for result in [Some(1), None] {
        let mut h = History::new();
        h.invoke(write(1, 1, 1));
        let r = h.invoke(read(1));
        h.observed(r, seen(result));
        assert_eq!(
            lin(&h),
            Ok(()),
            "a read of {result:?} after a pending write"
        );
        assert!(brute_force(h.events()));
    }

    // It is free to take effect late: absent for one read, present for the next.
    let mut h = History::new();
    h.invoke(write(1, 1, 1));
    for result in [None, Some(1)] {
        let r = h.invoke(read(1));
        h.observed(r, seen(result));
    }
    assert_eq!(lin(&h), Ok(()));
    assert!(brute_force(h.events()));

    // Once seen it stays: present then absent has no explanation (nothing else wrote the key).
    let mut h = History::new();
    h.invoke(write(1, 1, 1));
    for result in [Some(1), None] {
        let r = h.invoke(read(1));
        h.observed(r, seen(result));
    }
    assert!(matches!(
        lin(&h).unwrap_err().violation,
        Violation::NotLinearizable { .. }
    ));
    assert!(!brute_force(h.events()));

    // A response that says the outcome is unknown leaves the write pending too.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 1));
    h.observed(w, Reply::Ambiguous);
    let r = h.invoke(read(1));
    h.observed(r, seen(Some(1)));
    assert_eq!(lin(&h), Ok(()));

    // A write that definitely failed took no effect.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 1));
    h.observed(w, Reply::Failed);
    let r = h.invoke(read(1));
    h.observed(r, seen(Some(1)));
    assert!(lin(&h).is_err());

    // A completed write must take effect: a read that starts after its response sees it or a later write.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 1));
    h.observed(w, ack(1));
    let r = h.invoke(read(1));
    h.observed(r, seen(None));
    assert!(lin(&h).is_err());

    // A pending write is optional but not unconstrained: it may follow a completed write and win.
    let mut h = History::new();
    h.invoke(write(1, 1, 1));
    let w = h.invoke(write(2, 1, 2));
    h.observed(w, ack(2));
    let r = h.invoke(read(1));
    h.observed(r, seen(Some(1)));
    assert_eq!(lin(&h), Ok(()));
}

// obligation: I-hist-10
#[test]
fn a_crash_resolves_a_pending_write() {
    // The pending write took effect before the crash or never: the first read after the restart settles it.
    for (first, second, linearizable) in [
        (Some(1), Some(1), true),
        (None, None, true),
        (None, Some(1), false),
    ] {
        let mut h = History::new();
        h.invoke(write(1, 1, 1));
        h.crash();
        for result in [first, second] {
            let r = h.invoke(read(1));
            h.observed(r, seen(result));
        }
        assert_eq!(
            lin(&h).is_ok(),
            linearizable,
            "reads {first:?} then {second:?}"
        );
        assert_eq!(brute_force(h.events()), linearizable);
    }

    // Without the restart the same reads are fine: the write may take effect at any time.
    let mut h = History::new();
    h.invoke(write(1, 1, 1));
    for result in [None, Some(1)] {
        let r = h.invoke(read(1));
        h.observed(r, seen(result));
    }
    assert_eq!(lin(&h), Ok(()));

    // A recovery resolves it as a crash does.
    let mut h = History::new();
    h.invoke(write(1, 1, 1));
    h.recovery(Snapshot::default());
    for result in [None, Some(1)] {
        let r = h.invoke(read(1));
        h.observed(r, seen(result));
    }
    assert!(lin(&h).is_err());
}

// obligation: I-hist-11
#[test]
fn a_replayed_batch_is_applied_once_and_answers_with_the_original_receipt() {
    // The first attempt timed out; the retry carries the same batch and is acknowledged.
    let mut h = History::new();
    let first = h.invoke(write(1, 1, 7));
    h.observed(first, Reply::Ambiguous);
    let retry = h.invoke(write(1, 1, 7));
    h.observed(retry, ack(11));
    let overwrite = h.invoke(write(2, 1, 8));
    h.observed(overwrite, ack(12));
    // The replay of an applied batch must not write the row again.
    let r = h.invoke(read(1));
    h.observed(r, seen(Some(8)));
    assert_eq!(lin(&h), Ok(()));

    let mut h = History::new();
    let first = h.invoke(write(1, 1, 7));
    h.observed(first, ack(11));
    let overwrite = h.invoke(write(2, 1, 8));
    h.observed(overwrite, ack(12));
    let retry = h.invoke(write(1, 1, 7));
    h.observed(retry, ack(11));
    let r = h.invoke(read(1));
    h.observed(r, seen(Some(7)));
    assert!(lin(&h).is_err(), "a replay must not rewrite the row");

    // The replay answers with the original receipt only.
    let mut h = History::new();
    let first = h.invoke(write(1, 1, 7));
    h.observed(first, ack(11));
    let retry = h.invoke(write(1, 1, 7));
    h.observed(retry, ack(99));
    assert!(lin(&h).is_err());
}

// obligation: I-hist-3
#[test]
fn a_committed_write_with_a_lost_ack_may_be_visible_and_found_by_lookup() {
    for released in [false, true] {
        let mut h = History::new();
        let w = committed(&mut h, 1, 1, 7, 1, 11);
        if released {
            h.release(w);
        }
        // The ACK never reached the client, which gave up.
        h.observed(w, Reply::Ambiguous);
        h.crash();
        h.recovery(snapshot(&[(1, 7, 1)], &[(1, 11)]));
        let r = h.invoke(read(1));
        h.observed(r, seen(Some(7)));
        let l = h.invoke(lookup(1));
        h.observed(l, Reply::Lookup(Some(Receipt(11))));
        assert_eq!(durable_violations(&h), vec![], "released: {released}");
        assert_eq!(check_durable(&h), Ok(()));
        assert_eq!(lin(&h), Ok(()), "released: {released}");
    }

    // The ACK was sent and lost on the way: the client never observed it.
    let mut h = History::new();
    let w = committed(&mut h, 1, 1, 7, 1, 11);
    h.release(w);
    h.sent(w, ack(11));
    let l = h.invoke(lookup(1));
    h.observed(l, Reply::Lookup(Some(Receipt(11))));
    assert_eq!(check_durable(&h), Ok(()));
    assert_eq!(lin(&h), Ok(()));
}

// obligation: I-hist-4
#[test]
fn a_visible_write_without_commit_evidence_is_reported() {
    // A read returns a value whose write was never proposed. The client's view alone cannot tell: it is a pending
    // write that may have taken effect.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.no_proposal(w);
    let r = h.invoke(read(1));
    h.observed(r, seen(Some(7)));
    assert_eq!(lin(&h), Ok(()));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::VisibleWithoutCommit {
            at: last(&h),
            what: Visible::Value { key: 1, value: 7 },
        }]
    );
    assert!(matches!(
        check_durable(&h).unwrap_err().violation,
        Violation::VisibleWithoutCommit { .. }
    ));

    // A proposal still ambiguous (no outcome) is no commit evidence either: a recovery restored its row.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.proposed(w);
    h.crash();
    h.recovery(snapshot(&[(1, 7, 1)], &[]));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::VisibleWithoutCommit {
            at: last(&h),
            what: Visible::Row {
                key: 1,
                batch: BatchId(1)
            },
        }]
    );

    // So is a value no write produced, and a receipt no commit stored.
    let mut h = History::new();
    let r = h.invoke(read(2));
    h.observed(r, seen(Some(5)));
    let l = h.invoke(lookup(9));
    h.observed(l, Reply::Lookup(Some(Receipt(1))));
    assert_eq!(
        durable_violations(&h),
        vec![
            Violation::VisibleWithoutCommit {
                at: 1,
                what: Visible::Value { key: 2, value: 5 },
            },
            Violation::VisibleWithoutCommit {
                at: 3,
                what: Visible::Receipt { batch: BatchId(9) },
            },
        ]
    );

    // Commit evidence that comes after the read does not explain it.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    let r = h.invoke(read(1));
    h.observed(r, seen(Some(7)));
    h.proposed(w);
    h.outcome(w, applied(1, 11));
    assert!(matches!(
        check_durable(&h).unwrap_err().violation,
        Violation::VisibleWithoutCommit { .. }
    ));

    // A row whose batch wrote something else is corrupt, not merely unexplained.
    let mut h = History::new();
    committed(&mut h, 1, 1, 7, 1, 11);
    h.crash();
    h.recovery(snapshot(&[(1, 8, 1)], &[(1, 11)]));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::RowCorrupt {
            at: last(&h),
            key: 1,
            batch: BatchId(1)
        }]
    );

    // With the evidence in place it is fine.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.proposed(w);
    h.outcome(w, applied(1, 11));
    let r = h.invoke(read(1));
    h.observed(r, seen(Some(7)));
    assert_eq!(check_durable(&h), Ok(()));
}

// obligation: I-hist-5
#[test]
fn an_observed_ack_missing_after_recovery_is_reported() {
    let build = |recovered: Snapshot| {
        let mut h = History::new();
        acknowledged(&mut h, 1, 1, 7, 1, 11);
        h.crash();
        h.recovery(recovered);
        h
    };

    // Whole: nothing is wrong.
    let h = build(snapshot(&[(1, 7, 1)], &[(1, 11)]));
    assert_eq!(check_durable(&h), Ok(()));

    // Rows and receipt are both gone.
    let h = build(Snapshot::default());
    assert_eq!(
        durable_violations(&h),
        vec![
            Violation::AckedReceiptLost {
                batch: BatchId(1),
                at: last(&h)
            },
            Violation::AckedRowLost {
                batch: BatchId(1),
                key: 1,
                snapshot: last(&h)
            },
        ]
    );

    // The row survived, the original receipt did not.
    let h = build(snapshot(&[(1, 7, 1)], &[]));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::AckedReceiptLost {
            batch: BatchId(1),
            at: last(&h)
        }]
    );

    // The receipt survived, the row did not.
    let h = build(snapshot(&[], &[(1, 11)]));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::AckedRowLost {
            batch: BatchId(1),
            key: 1,
            snapshot: last(&h)
        }]
    );

    // The recovery restored an older write in place of the acknowledged one.
    let mut h = History::new();
    committed(&mut h, 1, 1, 6, 1, 10);
    acknowledged(&mut h, 2, 1, 7, 2, 11);
    h.crash();
    h.recovery(snapshot(&[(1, 6, 1)], &[(1, 10), (2, 11)]));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::AckedRowLost {
            batch: BatchId(2),
            key: 1,
            snapshot: last(&h)
        }]
    );

    // A write committed after the acknowledged one may have replaced its row.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    committed(&mut h, 2, 1, 8, 2, 12);
    h.crash();
    h.recovery(snapshot(&[(1, 8, 2)], &[(1, 11), (2, 12)]));
    assert_eq!(check_durable(&h), Ok(()));

    // Every later recovery must still have them, not only the first.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    h.crash();
    h.recovery(snapshot(&[(1, 7, 1)], &[(1, 11)]));
    h.crash();
    h.recovery(Snapshot::default());
    assert_eq!(
        durable_violations(&h)
            .iter()
            .filter(
                |v| matches!(v, Violation::AckedRowLost { snapshot, .. } if *snapshot == last(&h))
            )
            .count(),
        1
    );

    // A recovery before the ACK promises nothing about it.
    let mut h = History::new();
    h.recovery(Snapshot::default());
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    assert_eq!(check_durable(&h), Ok(()));

    // A lookup after the ACK that finds nothing lost the receipt, whether or not a recovery was recorded.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    let l = h.invoke(lookup(1));
    h.observed(l, Reply::Lookup(None));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::AckedReceiptLost {
            batch: BatchId(1),
            at: last(&h)
        }]
    );
    assert!(matches!(
        lin(&h).unwrap_err().violation,
        Violation::NotLinearizable { .. }
    ));

    // A write released but never observed is promised too: the system decided to ACK it.
    let mut h = History::new();
    let w = committed(&mut h, 1, 1, 7, 1, 11);
    h.release(w);
    h.crash();
    h.recovery(Snapshot::default());
    assert!(!durable_violations(&h).is_empty());
}

// obligation: I-hist-9
#[test]
fn absence_after_an_authorized_deletion_or_expiry_is_not_loss() {
    // The row of an acknowledged write was erased on authority; the receipt stays.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    h.authorized(Authorization::EraseKey(1));
    h.crash();
    h.recovery(snapshot(&[], &[(1, 11)]));
    assert_eq!(check_durable(&h), Ok(()));
    let r = h.invoke(read(1));
    h.observed(r, seen(None));
    assert_eq!(lin(&h), Ok(()));

    // Without the authorization the same recovery lost the row.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    h.crash();
    h.recovery(snapshot(&[], &[(1, 11)]));
    assert!(check_durable(&h).is_err());

    // An erasure before the write does not excuse it.
    let mut h = History::new();
    h.authorized(Authorization::EraseKey(1));
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    h.crash();
    h.recovery(snapshot(&[], &[(1, 11)]));
    assert!(check_durable(&h).is_err());

    // The receipt reached its expiry: absent from a recovery and from a lookup, while the row may stay.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    h.authorized(Authorization::ExpireReceipt(BatchId(1)));
    h.crash();
    h.recovery(snapshot(&[(1, 7, 1)], &[]));
    let l = h.invoke(lookup(1));
    h.observed(l, Reply::Lookup(None));
    assert_eq!(check_durable(&h), Ok(()));
    assert_eq!(lin(&h), Ok(()));

    // A lookup that still finds it before the expiry is fine too, and one that misses it before is not.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    let l = h.invoke(lookup(1));
    h.observed(l, Reply::Lookup(Some(Receipt(11))));
    h.authorized(Authorization::ExpireReceipt(BatchId(1)));
    let l = h.invoke(lookup(1));
    h.observed(l, Reply::Lookup(None));
    assert_eq!(check_durable(&h), Ok(()));
    assert_eq!(lin(&h), Ok(()));

    // A deletion the client asked for and was acknowledged: the row stays absent, and a later write brings it back.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    let d = h.invoke(Call::Delete {
        batch: BatchId(2),
        key: 1,
    });
    h.proposed(d);
    h.outcome(d, applied(2, 12));
    h.release(d);
    h.observed(d, ack(12));
    h.crash();
    h.recovery(snapshot(&[], &[(1, 11), (2, 12)]));
    assert_eq!(check_durable(&h), Ok(()));
    let r = h.invoke(read(1));
    h.observed(r, seen(None));
    assert_eq!(lin(&h), Ok(()));

    // The old row coming back after an acknowledged deletion is not absence: it is the deleted write again.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    let d = h.invoke(Call::Delete {
        batch: BatchId(2),
        key: 1,
    });
    h.proposed(d);
    h.outcome(d, applied(2, 12));
    h.release(d);
    h.crash();
    h.recovery(snapshot(&[(1, 7, 1)], &[(1, 11), (2, 12)]));
    assert!(check_durable(&h).is_err());
}

// obligation: I-hist-7
#[test]
fn an_invented_ack_is_reported() {
    // Observed with no commit at all.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.observed(w, ack(11));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::InventedAck { op: w }]
    );

    // Released before the commit.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.proposed(w);
    h.release(w);
    h.outcome(w, applied(1, 11));
    let found = durable_violations(&h);
    assert!(found.contains(&Violation::InventedAck { op: w }));
    assert!(found.contains(&Violation::ResponseOutOfOrder { op: w }));

    // Never proposed.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.no_proposal(w);
    h.sent(w, ack(11));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::InventedAck { op: w }]
    );

    // The commit was a rejection.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.proposed(w);
    h.outcome(w, Outcome::AppliedRejected { index: 1 });
    h.observed(w, ack(11));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::InventedAck { op: w }]
    );

    // A rejection nothing rejected.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.proposed(w);
    h.outcome(w, applied(1, 11));
    h.observed(w, Reply::Rejected);
    assert_eq!(
        durable_violations(&h),
        vec![Violation::InventedRejection { op: w }]
    );

    // The client saw something other than what was sent.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.proposed(w);
    h.outcome(w, Outcome::AppliedRejected { index: 1 });
    h.sent(w, Reply::Rejected);
    h.observed(w, ack(11));
    let found = durable_violations(&h);
    assert!(found.contains(&Violation::ResponseChanged { op: w }));

    // A response for an operation no client invoked.
    let mut h = History::new();
    h.sent(OpId(9), ack(1));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::UnknownOp { op: OpId(9), at: 0 }]
    );

    // The whole chain in order is fine, and so is a durable rejection answered with a rejection.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    let w = h.invoke(write(2, 1, 8));
    h.proposed(w);
    h.outcome(w, Outcome::AppliedRejected { index: 2 });
    h.release(w);
    h.sent(w, Reply::Rejected);
    h.observed(w, Reply::Rejected);
    assert_eq!(check_durable(&h), Ok(()));
}

// obligation: I-hist-8
#[test]
fn a_recomputed_receipt_is_reported() {
    // The ACK carries a receipt other than the one stored at commit.
    let mut h = History::new();
    let w = committed(&mut h, 1, 1, 7, 1, 11);
    h.observed(w, ack(12));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::ReceiptChanged {
            batch: BatchId(1),
            expected: Receipt(11),
            found: Receipt(12),
            at: last(&h)
        }]
    );

    // A lookup returns another receipt.
    let mut h = History::new();
    committed(&mut h, 1, 1, 7, 1, 11);
    let l = h.invoke(lookup(1));
    h.observed(l, Reply::Lookup(Some(Receipt(12))));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::ReceiptChanged {
            batch: BatchId(1),
            expected: Receipt(11),
            found: Receipt(12),
            at: last(&h)
        }]
    );

    // A recovery restores another receipt.
    let mut h = History::new();
    committed(&mut h, 1, 1, 7, 1, 11);
    h.crash();
    h.recovery(snapshot(&[(1, 7, 1)], &[(1, 12)]));
    assert!(matches!(
        check_durable(&h).unwrap_err().violation,
        Violation::ReceiptChanged { .. }
    ));

    // The commit evidence itself disagrees about the receipt.
    let mut h = History::new();
    committed(&mut h, 1, 1, 7, 1, 11);
    let retry = h.invoke(write(1, 1, 7));
    h.proposed(retry);
    h.outcome(retry, applied(1, 13));
    assert!(matches!(
        check_durable(&h).unwrap_err().violation,
        Violation::ReceiptChanged { .. }
    ));

    // The system sent one receipt and the client saw another.
    let mut h = History::new();
    let w = committed(&mut h, 1, 1, 7, 1, 11);
    h.sent(w, ack(11));
    h.observed(w, ack(12));
    assert!(matches!(
        check_durable(&h).unwrap_err().violation,
        Violation::ReceiptChanged { .. }
    ));

    // Linearizability sees it too: two lookups of one batch must return one receipt.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.observed(w, ack(11));
    for receipt in [11, 12] {
        let l = h.invoke(lookup(1));
        h.observed(l, Reply::Lookup(Some(Receipt(receipt))));
    }
    assert!(matches!(
        lin(&h).unwrap_err().violation,
        Violation::NotLinearizable { .. }
    ));

    // A replay answered from the stored receipt is the original: nothing to report.
    let mut h = History::new();
    let w = committed(&mut h, 1, 1, 7, 1, 11);
    h.release(w);
    h.observed(w, ack(11));
    let retry = h.invoke(write(1, 1, 7));
    h.observed(retry, ack(11));
    let l = h.invoke(lookup(1));
    h.observed(l, Reply::Lookup(Some(Receipt(11))));
    assert_eq!(check_durable(&h), Ok(()));
    assert_eq!(lin(&h), Ok(()));
}

// ---------------------------------------------------------------------------------------------------------------
// Counterexamples: reproducible from the seed, then shrunk.

/// A register store run by a seeded simulator: three clients share it, an operation takes effect at a random moment
/// between its invocation and its response. With `lossy`, a quarter of the writes are acknowledged and never stored.
fn simulate(seed: Seed, lossy: bool) -> History {
    #[derive(Clone)]
    struct Flight {
        op: OpId,
        call: Call,
        reply: Option<Reply>,
    }
    const OPERATIONS: u64 = 12;
    let mut rng = seed.fork("history-test").rng();
    let mut h = History::with_seed(seed);
    let mut store: BTreeMap<Key, Value> = BTreeMap::new();
    let mut flights: Vec<Flight> = Vec::new();
    let mut issued = 0u64;
    while issued < OPERATIONS || !flights.is_empty() {
        let can_invoke = issued < OPERATIONS && flights.len() < 3;
        let unapplied: Vec<usize> = (0..flights.len())
            .filter(|i| flights[*i].reply.is_none())
            .collect();
        let applied_flights: Vec<usize> = (0..flights.len())
            .filter(|i| flights[*i].reply.is_some())
            .collect();
        let mut actions: Vec<u8> = Vec::new();
        if can_invoke {
            actions.push(0);
        }
        if !unapplied.is_empty() {
            actions.push(1);
        }
        if !applied_flights.is_empty() {
            actions.push(2);
        }
        match actions[rng.below(actions.len() as u64) as usize] {
            0 => {
                issued += 1;
                let key = rng.below(2) as Key;
                let call = if rng.below(2) == 0 {
                    write(issued, key, issued)
                } else {
                    read(key)
                };
                let op = h.invoke(call.clone());
                flights.push(Flight {
                    op,
                    call,
                    reply: None,
                });
            }
            1 => {
                let i = unapplied[rng.below(unapplied.len() as u64) as usize];
                let reply = match &flights[i].call {
                    Call::Write { batch, key, value } => {
                        if !(lossy && rng.below(4) == 0) {
                            store.insert(*key, *value);
                        }
                        ack(batch.0)
                    }
                    Call::Read { key } => seen(store.get(key).copied()),
                    other => panic!("not generated: {other:?}"),
                };
                flights[i].reply = Some(reply);
            }
            _ => {
                let i = applied_flights[rng.below(applied_flights.len() as u64) as usize];
                let flight = flights.remove(i);
                h.observed(flight.op, flight.reply.unwrap());
            }
        }
    }
    h
}

// obligation: I-hist-6
#[test]
fn a_counterexample_is_reproducible_and_then_shrunk() {
    // The honest store passes on every seed: the failures below come from the injected loss.
    for seed in 0..300 {
        assert_eq!(lin(&simulate(Seed(seed), false)), Ok(()), "seed {seed}");
    }

    // A campaign over seeds of the lossy store finds a failing one.
    let seed = (0..1_000)
        .map(Seed)
        .find(|seed| lin(&simulate(*seed, true)).is_err())
        .expect("some seed shows the loss");
    let counterexample = lin(&simulate(seed, true)).unwrap_err();
    assert!(matches!(
        counterexample.violation,
        Violation::NotLinearizable { .. }
    ));

    // It names the seed, and the seed alone reproduces the same history and the same counterexample.
    assert_eq!(counterexample.seed(), Some(seed));
    assert!(
        counterexample
            .to_string()
            .contains(&format!("SP_SIM_SEED={}", seed.0))
    );
    let replayed = simulate(counterexample.seed().unwrap(), true);
    assert_eq!(replayed, counterexample.history);
    assert_eq!(lin(&replayed).unwrap_err(), counterexample);

    // Shrinking keeps the violation and the seed, makes the history smaller, and is deterministic.
    let shrunk = counterexample.shrink(lin);
    assert!(matches!(
        shrunk.violation,
        Violation::NotLinearizable { .. }
    ));
    assert_eq!(shrunk.seed(), Some(seed));
    let before = counterexample.history.events().len();
    let after = shrunk.history.events().len();
    assert!(after < before, "{after} events after shrinking {before}");
    assert!(after <= 8, "shrunk to {after} events:\n{shrunk}");
    assert_eq!(counterexample.shrink(lin), shrunk);

    // Nothing more can be removed: shrinking the shrunk history changes nothing, and it still fails.
    assert!(lin(&shrunk.history).is_err());
    assert_eq!(shrink(&shrunk.history, |h| lin(h).is_err()), shrunk.history);
}

// obligation: I-hist-6
#[test]
fn a_durability_counterexample_shrinks_to_the_evidence_it_needs() {
    let mut h = History::with_seed(Seed(7));
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    acknowledged(&mut h, 2, 2, 8, 2, 12);
    let r = h.invoke(read(1));
    h.observed(r, seen(Some(7)));
    // The violation: a value nothing wrote.
    let bad = h.invoke(read(3));
    h.observed(bad, seen(Some(9)));
    h.crash();
    h.recovery(snapshot(&[(1, 7, 1), (2, 8, 2)], &[(1, 11), (2, 12)]));
    let counterexample = check_durable(&h).unwrap_err();
    assert!(matches!(
        counterexample.violation,
        Violation::VisibleWithoutCommit { .. }
    ));
    assert_eq!(counterexample.seed(), Some(Seed(7)));

    let shrunk = counterexample.shrink(check_durable);
    // One read and its response are all that is needed.
    assert_eq!(shrunk.history.events().len(), 2, "{shrunk}");
    assert_eq!(shrunk.seed(), Some(Seed(7)));
    assert_eq!(counterexample.shrink(check_durable), shrunk);
}

// obligation: I-hist-12
#[test]
fn a_search_that_runs_out_of_budget_is_not_a_pass() {
    let mut h = History::new();
    for i in 0..6 {
        h.invoke(write(i, i as Key % 3, i + 1));
    }
    let r = h.invoke(read(0));
    h.observed(r, seen(Some(99)));
    let found = sp_sim::history::check_linearizable_bounded(&h, &KvModel, 3).unwrap_err();
    assert_eq!(
        found.violation,
        Violation::SearchBudgetExceeded { budget: 3 }
    );
    assert!(matches!(
        lin(&h).unwrap_err().violation,
        Violation::NotLinearizable { .. }
    ));
}

// obligation: I-hist-12
#[test]
fn a_malformed_log_is_reported_not_passed() {
    let mut h = History::new();
    h.push(Event::Observed {
        op: OpId(0),
        reply: Reply::Failed,
    });
    assert!(matches!(
        lin(&h).unwrap_err().violation,
        Violation::Malformed { .. }
    ));
    assert!(matches!(
        check_durable(&h).unwrap_err().violation,
        Violation::Malformed { .. }
    ));

    let mut h = History::new();
    let r = h.invoke(read(1));
    h.observed(r, ack(1));
    assert!(matches!(
        lin(&h).unwrap_err().violation,
        Violation::Malformed { .. }
    ));

    // A counterexample lists the steps it could and could not place.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 1));
    h.observed(w, ack(1));
    let r = h.invoke(read(1));
    h.observed(r, seen(None));
    match lin(&h).unwrap_err().violation {
        Violation::NotLinearizable {
            linearized,
            blocked,
        } => {
            assert_eq!(linearized, vec![Step::Op(w)]);
            assert_eq!(blocked, vec![Step::Op(r)]);
        }
        other => panic!("{other:?}"),
    }
}
