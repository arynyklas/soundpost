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
// The brute-force reference. It reads the raw events only (no views, no model, no memo, no search order, no code of
// the checker): it enumerates every subset of the optional writes and every permutation of the operations that take
// effect, and accepts a history when some permutation respects real time and is a legal run of the specification:
// a register per key, and a table of applied batches with their receipts.

const NEVER: usize = usize::MAX;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    Ack(u64),
    Rejected,
    /// A write that took effect and whose response nobody saw.
    Free,
    Value(Option<u64>),
    Found(Option<u64>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Write,
    Delete,
    Read,
    Lookup,
}

struct Item {
    kind: Kind,
    key: u32,
    value: u64,
    batch: u64,
    expect: Expect,
    start: usize,
    end: usize,
    /// The apply index of a durable `Applied` outcome, if the history records one.
    index: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stored {
    Absent,
    Unknown,
    Known(u64),
}

fn legal(items: &[Item], order: &[usize]) -> bool {
    // Real time: an operation that ended before another started comes first.
    for (a, &x) in order.iter().enumerate() {
        for &y in &order[a + 1..] {
            if items[y].end < items[x].start {
                return false;
            }
            // Durable applies take effect in the order of their apply indexes.
            if let (Some(later), Some(earlier)) = (items[y].index, items[x].index)
                && later < earlier
            {
                return false;
            }
        }
    }
    let mut rows: [Option<u64>; 3] = [None; 3];
    let mut stored = [Stored::Absent; 8];
    let mut made = [(Kind::Read, 0u32, 0u64); 8];
    for &i in order {
        let item = &items[i];
        match item.kind {
            Kind::Write | Kind::Delete => {
                let batch = item.batch as usize;
                let identity = (item.kind, item.key, item.value);
                let first = stored[batch] == Stored::Absent;
                // A replay is the same mutation of the same batch; other content is a conflict.
                let same = first || made[batch] == identity;
                let slot = &mut stored[batch];
                match (*slot, item.expect) {
                    (Stored::Absent, Expect::Rejected) => {}
                    (Stored::Absent, Expect::Ack(r)) => *slot = Stored::Known(r),
                    (Stored::Absent, Expect::Free) => *slot = Stored::Unknown,
                    (Stored::Absent, _) => return false,
                    // A replay of an applied batch changes nothing; an identical replay cannot be rejected.
                    (_, Expect::Free) => {}
                    (_, Expect::Rejected) if !same => {}
                    (Stored::Known(x), Expect::Ack(r)) if same && x == r => {}
                    (Stored::Unknown, Expect::Ack(r)) if same => *slot = Stored::Known(r),
                    _ => return false,
                }
                if first && item.expect != Expect::Rejected {
                    made[batch] = identity;
                    rows[item.key as usize] = if item.kind == Kind::Write {
                        Some(item.value)
                    } else {
                        None
                    };
                }
            }
            Kind::Read => {
                if item.expect != Expect::Value(rows[item.key as usize]) {
                    return false;
                }
            }
            Kind::Lookup => {
                let slot = &mut stored[item.batch as usize];
                match (*slot, item.expect) {
                    (Stored::Absent, Expect::Found(None)) => {}
                    (Stored::Known(x), Expect::Found(Some(r))) if x == r => {}
                    (Stored::Unknown, Expect::Found(Some(r))) => *slot = Stored::Known(r),
                    _ => return false,
                }
            }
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
    struct Raw {
        id: OpId,
        call: Call,
        start: usize,
        reply: Option<(usize, Reply)>,
        no_proposal: bool,
        applied: Option<(usize, u64, u64)>,
    }
    let mut raws: Vec<Raw> = Vec::new();
    let mut crashes: Vec<usize> = Vec::new();
    let mut recoveries: Vec<usize> = Vec::new();
    for (at, event) in events.iter().enumerate() {
        match event {
            Event::Invoke { op, call } => raws.push(Raw {
                id: *op,
                call: call.clone(),
                start: at,
                reply: None,
                no_proposal: false,
                applied: None,
            }),
            Event::Observed { op, reply } => {
                raws.iter_mut().find(|r| r.id == *op).unwrap().reply = Some((at, reply.clone()));
            }
            Event::NoProposal { op } => {
                raws.iter_mut().find(|r| r.id == *op).unwrap().no_proposal = true;
            }
            Event::Outcome {
                op,
                outcome: Outcome::Applied { index, receipt },
            } => {
                raws.iter_mut().find(|r| r.id == *op).unwrap().applied =
                    Some((at, *index, receipt.0))
            }
            Event::Proposed { .. } | Event::NodeFailure { .. } => {}
            Event::Crash => crashes.push(at),
            Event::Recovery { .. } => recoveries.push(at),
            other => panic!("not in the tiny domain: {other:?}"),
        }
    }
    let mut required: Vec<Item> = Vec::new();
    let mut optional: Vec<Item> = Vec::new();
    for raw in &raws {
        let (kind, key, value, batch) = match &raw.call {
            Call::Write { batch, key, value } => (Kind::Write, *key, *value, batch.0),
            Call::Delete { batch, key } => (Kind::Delete, *key, 0, batch.0),
            Call::Read { key } => (Kind::Read, *key, 0, 0),
            Call::Lookup { batch } => (Kind::Lookup, 0, 0, batch.0),
            other => panic!("not in the tiny domain: {other:?}"),
        };
        // A fenced restart ends what was in flight before it; a node failure ends nothing.
        let cutoff = crashes
            .iter()
            .copied()
            .find(|crash| *crash > raw.start)
            .unwrap_or(NEVER);
        // A durable apply is visible to everything invoked after the first recovery that follows its record.
        let bound = raw
            .applied
            .and_then(|(outcome_at, _, _)| recoveries.iter().copied().find(|r| *r > outcome_at))
            .unwrap_or(NEVER);
        let mut item = Item {
            kind,
            key,
            value,
            batch,
            expect: Expect::Free,
            start: raw.start,
            end: cutoff,
            index: raw.applied.map(|(_, index, _)| index),
        };
        match &raw.reply {
            Some((_, Reply::Failed)) => {}
            Some((at, reply)) if *reply != Reply::Ambiguous => {
                item.expect = match reply {
                    Reply::Ack { receipt } => Expect::Ack(receipt.0),
                    Reply::Rejected => Expect::Rejected,
                    Reply::Value(seen) => Expect::Value(*seen),
                    Reply::Lookup(found) => Expect::Found(found.map(|receipt| receipt.0)),
                    other => panic!("not in the tiny domain: {other:?}"),
                };
                item.end = (*at).min(bound);
                required.push(item);
            }
            // No response, or one that says the outcome is unknown.
            _ => {
                if matches!(kind, Kind::Read | Kind::Lookup) || raw.no_proposal {
                    // Nothing took effect.
                } else if let Some((_, _, receipt)) = raw.applied {
                    item.expect = Expect::Ack(receipt);
                    item.end = item.end.min(bound);
                    required.push(item);
                } else {
                    optional.push(item);
                }
            }
        }
    }
    let must = required.len();
    let mut items = required;
    items.extend(optional);
    for mask in 0..(1u32 << (items.len() - must)) {
        let mut rest: Vec<usize> = (0..must).collect();
        for bit in 0..items.len() - must {
            if mask & (1 << bit) != 0 {
                rest.push(must + bit);
            }
        }
        if some_order(&items, &mut Vec::new(), &mut rest) {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------------------------------------------
// The domains. The brief's tiny domain: at most 4 operations on at most 3 keys with values 1 and 2, each operation
// pending or completed, at most 1 crash, every interleaving of the invoke and return events; its operations are
// writes and reads. The extended domain adds what a history also records: deletions, receipt lookups, replays of a
// batch, responses that are rejections, definite failures and unknowns, durable evidence on a pending write, and a
// node failure as the other kind of crash; it is bounded at 3 operations on 2 keys to stay exhaustive.

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Invoke,
    Return(usize),
    Crash,
    NodeFailure,
    Recovery,
}

/// Every sequence of invoke, return and crash events of `ops` operations, the operations numbered by invocation
/// order; an operation with no return is pending; at most one of the events in `crash_kinds` occurs.
fn skeletons(ops: usize, crash_kinds: &[Slot]) -> Vec<Vec<Slot>> {
    struct Walk<'a> {
        ops: usize,
        crash_kinds: &'a [Slot],
        out: Vec<Vec<Slot>>,
    }
    fn go(
        walk: &mut Walk,
        seq: &mut Vec<Slot>,
        invoked: usize,
        open: &mut Vec<usize>,
        crashed: bool,
    ) {
        if invoked == walk.ops {
            walk.out.push(seq.clone());
        }
        if invoked < walk.ops {
            seq.push(Slot::Invoke);
            open.push(invoked);
            go(walk, seq, invoked + 1, open, crashed);
            open.pop();
            seq.pop();
        }
        for i in 0..open.len() {
            let op = open.remove(i);
            seq.push(Slot::Return(op));
            go(walk, seq, invoked, open, crashed);
            seq.pop();
            open.insert(i, op);
        }
        if !crashed {
            for kind in walk.crash_kinds {
                seq.push(*kind);
                go(walk, seq, invoked, open, true);
                seq.pop();
            }
        }
    }
    let mut walk = Walk {
        ops,
        crash_kinds,
        out: Vec::new(),
    };
    go(&mut walk, &mut Vec::new(), 0, &mut Vec::new(), false);
    walk.out
}

fn completed_flags(skeleton: &[Slot]) -> Vec<bool> {
    let ops = skeleton.iter().filter(|s| **s == Slot::Invoke).count();
    let mut completed = vec![false; ops];
    for slot in skeleton {
        if let Slot::Return(i) = slot {
            completed[*i] = true;
        }
    }
    completed
}

#[derive(Clone, Copy)]
enum Shape {
    Write { key: u8, value: u8 },
    Read { key: u8, seen: Option<u8> },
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

fn crash_event(slot: Slot) -> Event {
    match slot {
        Slot::Crash => Event::Crash,
        Slot::Recovery => Event::Recovery {
            snapshot: Snapshot::default(),
        },
        _ => Event::NodeFailure { node: 1 },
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
            crash => events.push(crash_event(*crash)),
        }
    }
    History::from_events(None, events)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Evidence {
    Nothing,
    Applied,
    NoProposal,
}

#[derive(Clone, Copy)]
enum Answer {
    Ack(u64),
    Rejected,
    Failed,
    Ambiguous,
    Value(Option<u8>),
    Found(Option<u64>),
    /// No response; for a write or a deletion, what the system recorded.
    Pending(Evidence),
}

#[derive(Clone, Copy)]
enum XCall {
    Write {
        key: u8,
        value: u8,
        batch: u8,
        fresh: bool,
    },
    Delete {
        key: u8,
        batch: u8,
    },
    Read {
        key: u8,
    },
    Lookup {
        batch: u8,
    },
}

#[derive(Clone, Copy)]
struct XOp {
    call: XCall,
    answer: Answer,
}

fn mutation_answers(done: bool, receipt: u64, fresh: bool) -> Vec<Answer> {
    match (done, fresh) {
        (true, true) => vec![
            Answer::Ack(receipt),
            Answer::Rejected,
            Answer::Failed,
            Answer::Ambiguous,
        ],
        (true, false) => vec![
            Answer::Ack(receipt),
            Answer::Ack(99),
            Answer::Rejected,
            Answer::Failed,
            Answer::Ambiguous,
        ],
        (false, true) => vec![
            Answer::Pending(Evidence::Nothing),
            Answer::Pending(Evidence::Applied),
            Answer::Pending(Evidence::NoProposal),
        ],
        (false, false) => vec![Answer::Pending(Evidence::Nothing)],
    }
}

fn options(i: usize, ops: &[XOp], total: usize, done: bool) -> Vec<XOp> {
    let mut out = Vec::new();
    for key in 0..2u8 {
        for value in 1..=2u8 {
            let call = XCall::Write {
                key,
                value,
                batch: i as u8,
                fresh: true,
            };
            for answer in mutation_answers(done, i as u64 + 1, true) {
                out.push(XOp { call, answer });
            }
        }
    }
    // A replay of an earlier fresh write: same batch, with the same row, or with another value, or with another key
    // (changed content under the same identity).
    for op in ops {
        if let XCall::Write {
            key,
            value,
            batch,
            fresh: true,
        } = op.call
        {
            for (key, value) in [(key, value), (key, 3 - value), (1 - key, value)] {
                let call = XCall::Write {
                    key,
                    value,
                    batch,
                    fresh: false,
                };
                for answer in mutation_answers(done, u64::from(batch) + 1, false) {
                    out.push(XOp { call, answer });
                }
            }
        }
    }
    for key in 0..2u8 {
        let call = XCall::Delete {
            key,
            batch: i as u8,
        };
        for answer in mutation_answers(done, i as u64 + 1, true) {
            out.push(XOp { call, answer });
        }
    }
    for key in 0..2u8 {
        let call = XCall::Read { key };
        if done {
            for answer in [
                Answer::Value(None),
                Answer::Value(Some(1)),
                Answer::Value(Some(2)),
            ] {
                out.push(XOp { call, answer });
            }
        } else {
            out.push(XOp {
                call,
                answer: Answer::Pending(Evidence::Nothing),
            });
        }
    }
    for batch in (0..total as u8).chain([7]) {
        let call = XCall::Lookup { batch };
        if done {
            for found in [None, Some(u64::from(batch) + 1), Some(99)] {
                out.push(XOp {
                    call,
                    answer: Answer::Found(found),
                });
            }
        } else {
            out.push(XOp {
                call,
                answer: Answer::Pending(Evidence::Nothing),
            });
        }
    }
    out
}

fn assign_x(completed: &[bool], ops: &mut Vec<XOp>, visit: &mut dyn FnMut(&[XOp])) {
    let i = ops.len();
    if i == completed.len() {
        visit(ops);
        return;
    }
    for option in options(i, ops, completed.len(), completed[i]) {
        ops.push(option);
        assign_x(completed, ops, visit);
        ops.pop();
    }
}

fn history_of_x(skeleton: &[Slot], ops: &[XOp]) -> History {
    let mut events = Vec::new();
    let mut next = 0usize;
    for slot in skeleton {
        match slot {
            Slot::Invoke => {
                let op = OpId(next as u32);
                let XOp { call, answer } = ops[next];
                let (call, batch) = match call {
                    XCall::Write {
                        key, value, batch, ..
                    } => (write(batch.into(), key.into(), value.into()), Some(batch)),
                    XCall::Delete { key, batch } => (
                        Call::Delete {
                            batch: BatchId(batch.into()),
                            key: key.into(),
                        },
                        Some(batch),
                    ),
                    XCall::Read { key } => (read(key.into()), None),
                    XCall::Lookup { batch } => (lookup(batch.into()), None),
                };
                events.push(Event::Invoke { op, call });
                if let (Answer::Pending(evidence), Some(batch)) = (answer, batch) {
                    match evidence {
                        Evidence::Nothing => {}
                        Evidence::Applied => {
                            events.push(Event::Proposed { op });
                            events.push(Event::Outcome {
                                op,
                                outcome: applied(next as u64 + 1, u64::from(batch) + 1),
                            });
                        }
                        Evidence::NoProposal => events.push(Event::NoProposal { op }),
                    }
                }
                next += 1;
            }
            Slot::Return(i) => {
                let reply = match ops[*i].answer {
                    Answer::Ack(receipt) => ack(receipt),
                    Answer::Rejected => Reply::Rejected,
                    Answer::Failed => Reply::Failed,
                    Answer::Ambiguous => Reply::Ambiguous,
                    Answer::Value(value) => seen(value.map(Value::from)),
                    Answer::Found(found) => Reply::Lookup(found.map(Receipt)),
                    Answer::Pending(_) => unreachable!("a completed operation is not pending"),
                };
                events.push(Event::Observed {
                    op: OpId(*i as u32),
                    reply,
                });
            }
            crash => events.push(crash_event(*crash)),
        }
    }
    History::from_events(None, events)
}

/// Runs the checker and the reference over every history `generate` yields for the skeletons of up to `max_ops`
/// operations, on every core; returns how many histories there were and how many of them are linearizable.
fn run_domain<G>(max_ops: usize, crash_kinds: &[Slot], generate: G) -> (u64, u64)
where
    G: Fn(&[Slot], &mut dyn FnMut(History)) + Sync,
{
    let mut skeleton_list: Vec<Vec<Slot>> = Vec::new();
    for ops in 0..=max_ops {
        skeleton_list.extend(skeletons(ops, crash_kinds));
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
                    let mut count = 0u64;
                    let mut ok = 0u64;
                    generate(skeleton, &mut |history| {
                        // Only a missing linearization counts as a rejection: a malformed log or an exhausted
                        // budget is a failure of the test.
                        let checked = match lin(&history) {
                            Ok(()) => true,
                            Err(found) => match found.violation {
                                Violation::NotLinearizable { .. } => false,
                                other => panic!("{other:?} for\n{:#?}", history.events()),
                            },
                        };
                        let reference = brute_force(history.events());
                        assert_eq!(
                            checked, reference,
                            "the checker says {checked} and brute force says {reference} for\n{:#?}",
                            history.events()
                        );
                        count += 1;
                        ok += u64::from(reference);
                    });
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
    let (total, accepted) = run_domain(4, &[Slot::Crash], |skeleton, visit| {
        assign(&completed_flags(skeleton), &mut Vec::new(), &mut |shapes| {
            visit(history_of(skeleton, shapes));
        });
    });
    assert_eq!(total, 89_897_939);
    assert!(0 < accepted && accepted < total);
}

// obligation: I-hist-17
#[test]
fn agrees_with_brute_force_on_the_extended_domain() {
    // Up to 3 operations on 2 keys with values 1 and 2: writes, replays of a batch (exact, or with a changed value
    // or key: a conflict), deletions, reads and receipt lookups, each pending or completed (acknowledged with the
    // right or a wrong receipt, rejected, failed, unknown), a pending write or deletion with no record, a durable
    // commit (applied in the order of the invocations) or no proposal, and up to one crash that is a fenced
    // restart, a node failure or a recovery (a serving cut), every interleaving.
    let kinds = [Slot::Crash, Slot::NodeFailure, Slot::Recovery];
    let (total, accepted) = run_domain(3, &kinds, |skeleton, visit| {
        assign_x(&completed_flags(skeleton), &mut Vec::new(), &mut |ops| {
            visit(history_of_x(skeleton, ops));
        });
    });
    assert_eq!(total, 55_112_571);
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

    // A recovery only records what was made visible; it is no cutoff.
    let mut h = History::new();
    h.invoke(write(1, 1, 1));
    h.recovery(Snapshot::default());
    for result in [None, Some(1)] {
        let r = h.invoke(read(1));
        h.observed(r, seen(result));
    }
    assert_eq!(lin(&h), Ok(()));
    assert!(brute_force_without_recovery(&h));

    // An individual voter failure is no cutoff either: the others may still commit what it had proposed, so the
    // write may be absent for one read and present for the next.
    let mut h = History::new();
    h.invoke(write(1, 1, 1));
    h.node_failure(2);
    for result in [None, Some(1)] {
        let r = h.invoke(read(1));
        h.observed(r, seen(result));
    }
    assert_eq!(lin(&h), Ok(()));
    assert!(brute_force(h.events()));

    // The fenced restart before the same reads is the cutoff.
    let mut h = History::new();
    h.invoke(write(1, 1, 1));
    h.crash();
    for result in [None, Some(1)] {
        let r = h.invoke(read(1));
        h.observed(r, seen(result));
    }
    assert!(lin(&h).is_err());
    assert!(!brute_force(h.events()));
}

/// The reference on a history without its recovery snapshots (the reference knows none).
fn brute_force_without_recovery(h: &History) -> bool {
    let events: Vec<Event> = h
        .events()
        .iter()
        .filter(|event| !matches!(event, Event::Recovery { .. }))
        .cloned()
        .collect();
    brute_force(&events)
}

// obligation: I-hist-16
#[test]
fn durable_evidence_decides_whether_a_pending_write_took_effect() {
    let pending_write = |evidence: fn(&mut History, OpId)| {
        let mut h = History::new();
        let w = h.invoke(write(1, 1, 1));
        evidence(&mut h, w);
        h
    };
    let then_read = |mut h: History, result: Option<Value>| {
        let r = h.invoke(read(1));
        h.observed(r, seen(result));
        h
    };
    let applied_evidence: fn(&mut History, OpId) = |h, w| {
        h.proposed(w);
        h.outcome(w, applied(1, 11));
    };
    let rejected_evidence: fn(&mut History, OpId) = |h, w| {
        h.proposed(w);
        h.outcome(w, Outcome::AppliedRejected { index: 1 });
    };
    let proposed_only: fn(&mut History, OpId) = |h, w| h.proposed(w);
    let never_proposed: fn(&mut History, OpId) = |h, w| h.no_proposal(w);

    // Applied: the write took effect whatever the client saw, so it is not optional. Its effect may still be
    // unpublished when the outcome is recorded, so a read right after it may miss it; a fenced restart
    // reconstructs it before anything is served, so a read after the restart may not. A node failure is no
    // restart.
    assert_eq!(
        lin(&then_read(pending_write(applied_evidence), None)),
        Ok(())
    );
    assert_eq!(
        lin(&then_read(pending_write(applied_evidence), Some(1))),
        Ok(())
    );
    let mut h = pending_write(applied_evidence);
    h.crash();
    assert!(lin(&then_read(h, None)).is_err());
    let mut h = pending_write(applied_evidence);
    h.node_failure(2);
    assert_eq!(lin(&then_read(h, None)), Ok(()));
    // It must still take effect, so it cannot be left out to explain a later read of another value: after a
    // restart a read of nothing, and with a second read in order, the value cannot come back late.
    let mut h = pending_write(applied_evidence);
    h.crash();
    let h = then_read(then_read(h, None), Some(1));
    assert!(lin(&h).is_err());
    // A read that was already running when the outcome was recorded may still miss it.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 1));
    let r = h.invoke(read(1));
    applied_evidence(&mut h, w);
    h.observed(r, seen(None));
    assert_eq!(lin(&h), Ok(()));

    // Never proposed and durably rejected: no effect on rows, so a value nobody else wrote is unbacked.
    for evidence in [never_proposed, rejected_evidence] {
        assert!(lin(&then_read(pending_write(evidence), Some(1))).is_err());
        assert_eq!(lin(&then_read(pending_write(evidence), None)), Ok(()));
    }

    // Proposed with no outcome is ambiguous: either answer is fine.
    for result in [Some(1), None] {
        assert_eq!(
            lin(&then_read(pending_write(proposed_only), result)),
            Ok(())
        );
    }

    // The same through a lost response: the client saw an unknown, the evidence still decides after a fenced
    // restart; the pending write still has to take effect, so it cannot be dropped to explain a stale value.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 1));
    applied_evidence(&mut h, w);
    h.observed(w, Reply::Ambiguous);
    h.crash();
    assert!(lin(&then_read(h, None)).is_err());
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 1));
    applied_evidence(&mut h, w);
    h.observed(w, Reply::Ambiguous);
    let h = then_read(h, Some(2));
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
    // A read returns a value whose write was never proposed. With the system's record the linearizer refuses it too
    // (a write that was never proposed has no effect); without the record the client's view alone cannot tell: it
    // is a pending write that may have taken effect, and only the durability check has the evidence.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.no_proposal(w);
    let r = h.invoke(read(1));
    h.observed(r, seen(Some(7)));
    assert!(lin(&h).is_err());
    let mut unrecorded = History::new();
    unrecorded.invoke(write(1, 1, 7));
    let r = unrecorded.invoke(read(1));
    unrecorded.observed(r, seen(Some(7)));
    assert_eq!(lin(&unrecorded), Ok(()));
    assert!(matches!(
        durable_violations(&unrecorded)[0],
        Violation::VisibleWithoutCommit { .. }
    ));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::VisibleWithoutCommit {
            at: last(&h),
            what: Visible::Value { key: 1, value: 7 },
            by: Some(r),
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
            by: None,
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
                by: Some(r),
            },
            Violation::VisibleWithoutCommit {
                at: 3,
                what: Visible::Receipt { batch: BatchId(9) },
                by: Some(l),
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
            Violation::CommittedReceiptLost {
                batch: BatchId(1),
                at: last(&h)
            },
            Violation::CommittedRowLost {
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
        vec![Violation::CommittedReceiptLost {
            batch: BatchId(1),
            at: last(&h)
        }]
    );

    // The receipt survived, the row did not.
    let h = build(snapshot(&[], &[(1, 11)]));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::CommittedRowLost {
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
        vec![Violation::CommittedRowLost {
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
                |v| matches!(v, Violation::CommittedRowLost { snapshot, .. } if *snapshot == last(&h))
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
        vec![Violation::CommittedReceiptLost {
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
    h.sent(d, ack(12));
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

// obligation: I-hist-13
#[test]
fn a_durable_write_absent_after_recovery_is_reported_even_without_an_ack() {
    // The write committed durably and the system crashed before it released anything: no ACK, but a known
    // durable outcome. What recovery restores is what the outcomes imply.
    let build = |recovered: Snapshot| {
        let mut h = History::new();
        committed(&mut h, 1, 1, 7, 1, 11);
        h.crash();
        h.recovery(recovered);
        h
    };
    assert_eq!(
        check_durable(&build(snapshot(&[(1, 7, 1)], &[(1, 11)]))),
        Ok(())
    );

    // Empty, row only, receipt only.
    let h = build(Snapshot::default());
    assert_eq!(
        durable_violations(&h),
        vec![
            Violation::CommittedReceiptLost {
                batch: BatchId(1),
                at: last(&h)
            },
            Violation::CommittedRowLost {
                batch: BatchId(1),
                key: 1,
                snapshot: last(&h)
            },
        ]
    );
    let h = build(snapshot(&[(1, 7, 1)], &[]));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::CommittedReceiptLost {
            batch: BatchId(1),
            at: last(&h)
        }]
    );
    let h = build(snapshot(&[], &[(1, 11)]));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::CommittedRowLost {
            batch: BatchId(1),
            key: 1,
            snapshot: last(&h)
        }]
    );

    // Once recovered, a lookup that finds nothing lost the receipt; the same lookup before any release or
    // recovery is not a violation (the receipt may not be published yet).
    let mut h = build(snapshot(&[(1, 7, 1)], &[(1, 11)]));
    let l = h.invoke(lookup(1));
    h.observed(l, Reply::Lookup(None));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::CommittedReceiptLost {
            batch: BatchId(1),
            at: last(&h)
        }]
    );
    let mut h = History::new();
    committed(&mut h, 1, 1, 7, 1, 11);
    let l = h.invoke(lookup(1));
    h.observed(l, Reply::Lookup(None));
    assert_eq!(check_durable(&h), Ok(()));

    // A client-pending write with a durable outcome must be there after the restart; leaving it out of the
    // linearization to explain a missing row is exactly what the evidence forbids.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.proposed(w);
    h.outcome(w, applied(1, 11));
    h.crash();
    h.recovery(Snapshot::default());
    let r = h.invoke(read(1));
    h.observed(r, seen(None));
    assert!(lin(&h).is_err());
    assert!(check_durable(&h).is_err());

    // A durable deletion that nobody acknowledged follows an acknowledged write: the recovery has no row, which is
    // what the outcomes imply. The intermediate version must not be accepted when a later durable write was lost.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    let d = h.invoke(Call::Delete {
        batch: BatchId(2),
        key: 1,
    });
    h.proposed(d);
    h.outcome(d, applied(2, 12));
    h.crash();
    h.recovery(snapshot(&[], &[(1, 11), (2, 12)]));
    assert_eq!(check_durable(&h), Ok(()));

    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    committed(&mut h, 2, 1, 8, 2, 12);
    h.crash();
    h.recovery(snapshot(&[(1, 7, 1)], &[(1, 11), (2, 12)]));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::CommittedRowLost {
            batch: BatchId(2),
            key: 1,
            snapshot: last(&h)
        }]
    );

    // A rejection leaves no row and no obligation.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.proposed(w);
    h.outcome(w, Outcome::AppliedRejected { index: 1 });
    h.crash();
    h.recovery(Snapshot::default());
    assert_eq!(check_durable(&h), Ok(()));
}

// obligation: I-hist-14
#[test]
fn an_observed_ack_needs_its_own_release_and_send() {
    // A valid earlier batch, and a retry that only has an observed response: nothing of this attempt was released
    // or sent, however well the receipt matches.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    let retry = h.invoke(write(1, 1, 7));
    h.observed(retry, ack(11));
    let found = durable_violations(&h);
    assert_eq!(
        found,
        vec![
            Violation::AckWithoutRelease { op: retry },
            Violation::ObservedWithoutSend { op: retry },
        ]
    );
    assert!(check_durable(&h).is_err());

    // Released but never sent, and sent but never released.
    let mut h = History::new();
    let w = committed(&mut h, 1, 1, 7, 1, 11);
    h.release(w);
    h.observed(w, ack(11));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::ObservedWithoutSend { op: w }]
    );
    let mut h = History::new();
    let w = committed(&mut h, 1, 1, 7, 1, 11);
    h.sent(w, ack(11));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::AckWithoutRelease { op: w }]
    );

    // A rejection needs the same chain.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.proposed(w);
    h.outcome(w, Outcome::AppliedRejected { index: 1 });
    h.observed(w, Reply::Rejected);
    assert_eq!(
        durable_violations(&h),
        vec![
            Violation::AckWithoutRelease { op: w },
            Violation::ObservedWithoutSend { op: w },
        ]
    );

    // A genuine replay has its own release and send and needs no proposal or outcome of its own; a release or
    // send that comes late is out of order.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    let retry = h.invoke(write(1, 1, 7));
    h.release(retry);
    h.sent(retry, ack(11));
    h.observed(retry, ack(11));
    assert_eq!(check_durable(&h), Ok(()));
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    let retry = h.invoke(write(1, 1, 7));
    h.sent(retry, ack(11));
    h.release(retry);
    h.observed(retry, ack(11));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::ResponseOutOfOrder { op: retry }]
    );
}

// obligation: I-hist-15
#[test]
fn a_removed_row_does_not_come_back() {
    // An acknowledged write, an authorized erasure, and a recovery that restores the old row and its receipt.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    h.authorized(Authorization::EraseKey(1));
    h.crash();
    h.recovery(snapshot(&[(1, 7, 1)], &[(1, 11)]));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::RowResurrected {
            batch: BatchId(1),
            key: 1,
            snapshot: last(&h)
        }]
    );

    // A client that then reads the erased value was served the old generation.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    h.authorized(Authorization::EraseKey(1));
    let r = h.invoke(read(1));
    h.observed(r, seen(Some(7)));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::VisibleWithoutCommit {
            at: last(&h),
            what: Visible::Value { key: 1, value: 7 },
            by: Some(r),
        }]
    );
    assert!(lin(&h).is_err());
    // A read that was already running when the erasure took effect may have seen it before.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    let r = h.invoke(read(1));
    h.authorized(Authorization::EraseKey(1));
    h.observed(r, seen(Some(7)));
    assert_eq!(check_durable(&h), Ok(()));
    assert_eq!(lin(&h), Ok(()));

    // A genuinely later write is not a resurrection, and neither is the historical receipt of the erased one.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    h.authorized(Authorization::EraseKey(1));
    acknowledged(&mut h, 2, 1, 8, 2, 12);
    h.crash();
    h.recovery(snapshot(&[(1, 8, 2)], &[(1, 11), (2, 12)]));
    assert_eq!(check_durable(&h), Ok(()));

    // The old row back after an acknowledged deletion, and an older version back after a newer deletion.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    let d = h.invoke(Call::Delete {
        batch: BatchId(2),
        key: 1,
    });
    h.proposed(d);
    h.outcome(d, applied(2, 12));
    h.release(d);
    h.sent(d, ack(12));
    h.observed(d, ack(12));
    h.crash();
    h.recovery(snapshot(&[(1, 7, 1)], &[(1, 11), (2, 12)]));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::RowResurrected {
            batch: BatchId(1),
            key: 1,
            snapshot: last(&h)
        }]
    );

    // An erasure of one key leaves another key's rows obligatory.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    acknowledged(&mut h, 2, 2, 8, 2, 12);
    h.authorized(Authorization::EraseKey(1));
    h.crash();
    h.recovery(snapshot(&[], &[(1, 11), (2, 12)]));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::CommittedRowLost {
            batch: BatchId(2),
            key: 2,
            snapshot: last(&h)
        }]
    );
}
// obligation: I-hist-18
#[test]
fn a_stale_read_after_a_correct_recovery_is_reported_by_both_checkers() {
    // Two concurrent pending writes of one key, applied in the order 1 then 2, a fenced restart, a correct
    // recovery showing 2: a read that starts after it must see 2, not 1. The linearizer may not reorder durable
    // applies; the durability check may not accept the old commit as an explanation.
    let build = |result: Option<Value>| {
        let mut h = History::new();
        let first = h.invoke(write(1, 1, 1));
        let second = h.invoke(write(2, 1, 2));
        h.proposed(first);
        h.outcome(first, applied(1, 11));
        h.proposed(second);
        h.outcome(second, applied(2, 12));
        h.crash();
        h.recovery(snapshot(&[(1, 2, 2)], &[(1, 11), (2, 12)]));
        let r = h.invoke(read(1));
        h.observed(r, seen(result));
        (h, r)
    };
    let (h, r) = build(Some(2));
    assert_eq!(lin(&h), Ok(()));
    assert_eq!(check_durable(&h), Ok(()));
    let (h, r_stale) = build(Some(1));
    assert!(matches!(
        lin(&h).unwrap_err().violation,
        Violation::NotLinearizable { .. }
    ));
    assert_eq!(
        durable_violations(&h),
        vec![Violation::StaleRead {
            key: 1,
            found: Some(1),
            at: last(&h),
            by: r_stale,
        }]
    );
    assert_eq!(r, r_stale);

    // One applied write, a recovery and no restart event: a read of nothing after it is stale too.
    let build = |result: Option<Value>| {
        let mut h = History::new();
        let w = h.invoke(write(1, 1, 7));
        h.proposed(w);
        h.outcome(w, applied(1, 11));
        h.recovery(snapshot(&[(1, 7, 1)], &[(1, 11)]));
        let r = h.invoke(read(1));
        h.observed(r, seen(result));
        (h, r)
    };
    let (h, _) = build(Some(7));
    assert_eq!(lin(&h), Ok(()));
    assert_eq!(check_durable(&h), Ok(()));
    let (h, r) = build(None);
    assert!(lin(&h).is_err());
    assert_eq!(
        durable_violations(&h),
        vec![Violation::StaleRead {
            key: 1,
            found: None,
            at: last(&h),
            by: r,
        }]
    );

    // A node failure without a recovery is no serving cut: the same read of nothing is fine.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.proposed(w);
    h.outcome(w, applied(1, 11));
    h.node_failure(2);
    let r = h.invoke(read(1));
    h.observed(r, seen(None));
    assert_eq!(lin(&h), Ok(()));
    assert_eq!(check_durable(&h), Ok(()));

    // A read that started before the recovery is not bound by it.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.proposed(w);
    h.outcome(w, applied(1, 11));
    let r = h.invoke(read(1));
    h.recovery(snapshot(&[(1, 7, 1)], &[(1, 11)]));
    h.observed(r, seen(None));
    assert_eq!(lin(&h), Ok(()));
    assert_eq!(check_durable(&h), Ok(()));

    // Later legal mutations account for a different answer: a write committed after the recovery, an erasure, a
    // committed deletion.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    h.recovery(snapshot(&[(1, 7, 1)], &[(1, 11)]));
    acknowledged(&mut h, 2, 1, 8, 2, 12);
    let r = h.invoke(read(1));
    h.observed(r, seen(Some(8)));
    assert_eq!(lin(&h), Ok(()));
    assert_eq!(check_durable(&h), Ok(()));
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    h.recovery(snapshot(&[(1, 7, 1)], &[(1, 11)]));
    h.authorized(Authorization::EraseKey(1));
    let r = h.invoke(read(1));
    h.observed(r, seen(None));
    assert_eq!(lin(&h), Ok(()));
    assert_eq!(check_durable(&h), Ok(()));
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    let d = h.invoke(Call::Delete {
        batch: BatchId(2),
        key: 1,
    });
    h.proposed(d);
    h.outcome(d, applied(2, 12));
    h.recovery(snapshot(&[], &[(1, 11), (2, 12)]));
    let r = h.invoke(read(1));
    h.observed(r, seen(None));
    assert_eq!(lin(&h), Ok(()));
    assert_eq!(check_durable(&h), Ok(()));
    // After the deletion the old value is stale.
    let r = h.invoke(read(1));
    h.observed(r, seen(Some(7)));
    assert!(lin(&h).is_err());
    assert!(matches!(
        durable_violations(&h).as_slice(),
        [Violation::StaleRead { found: Some(7), .. }]
    ));
}

// obligation: I-hist-19
#[test]
fn a_replay_with_changed_content_is_never_acked() {
    // The batch committed (1, 1 -> 7). A retry of the same identity with another value, another key, or as a
    // deletion is answered with the original receipt: a violation for both checkers.
    let changed: [(Call, &str); 3] = [
        (write(1, 1, 8), "another value"),
        (write(1, 2, 7), "another key"),
        (
            Call::Delete {
                batch: BatchId(1),
                key: 1,
            },
            "a deletion",
        ),
    ];
    for (call, what) in changed {
        let mut h = History::new();
        acknowledged(&mut h, 1, 1, 7, 1, 11);
        let retry = h.invoke(call);
        h.release(retry);
        h.sent(retry, ack(11));
        h.observed(retry, ack(11));
        assert_eq!(
            durable_violations(&h),
            vec![Violation::ReplayAcked {
                op: retry,
                batch: BatchId(1)
            }],
            "{what}"
        );
        assert!(
            matches!(
                lin(&h).unwrap_err().violation,
                Violation::NotLinearizable { .. }
            ),
            "{what}"
        );
    }

    // A durable rejection (a conflict) is the right answer, and a retry whose answer is unknown is fine.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    let retry = h.invoke(write(1, 1, 8));
    h.proposed(retry);
    h.outcome(retry, Outcome::AppliedRejected { index: 2 });
    h.release(retry);
    h.sent(retry, Reply::Rejected);
    h.observed(retry, Reply::Rejected);
    assert_eq!(check_durable(&h), Ok(()));
    assert_eq!(lin(&h), Ok(()));
    let r = h.invoke(read(1));
    h.observed(r, seen(Some(7)));
    assert_eq!(lin(&h), Ok(()));
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    let retry = h.invoke(write(1, 1, 8));
    h.observed(retry, Reply::Ambiguous);
    assert_eq!(check_durable(&h), Ok(()));
    assert_eq!(lin(&h), Ok(()));

    // The exact replay is still legal and the read afterwards sees the original row.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    let retry = h.invoke(write(1, 1, 7));
    h.release(retry);
    h.sent(retry, ack(11));
    h.observed(retry, ack(11));
    assert_eq!(check_durable(&h), Ok(()));
    assert_eq!(lin(&h), Ok(()));
}
// obligation: I-hist-7
#[test]
fn an_invented_ack_is_reported() {
    // Observed with no commit at all.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.observed(w, ack(11));
    let found = durable_violations(&h);
    assert!(found.contains(&Violation::InventedAck { op: w }));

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
    let found = durable_violations(&h);
    assert!(found.contains(&Violation::InventedAck { op: w }));

    // The commit was a rejection.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.proposed(w);
    h.outcome(w, Outcome::AppliedRejected { index: 1 });
    h.observed(w, ack(11));
    let found = durable_violations(&h);
    assert!(found.contains(&Violation::InventedAck { op: w }));

    // A rejection nothing rejected.
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.proposed(w);
    h.outcome(w, applied(1, 11));
    h.observed(w, Reply::Rejected);
    let found = durable_violations(&h);
    assert!(found.contains(&Violation::InventedRejection { op: w }));
    assert!(!found.contains(&Violation::InventedAck { op: w }));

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
    h.release(w);
    h.sent(w, ack(12));
    h.observed(w, ack(12));
    let found = durable_violations(&h);
    assert!(found.contains(&Violation::ReceiptChanged {
        batch: BatchId(1),
        expected: Receipt(11),
        found: Receipt(12),
        at: last(&h),
        by: Some(w),
    }));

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
            at: last(&h),
            by: Some(l),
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
    h.release(w);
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
    h.sent(w, ack(11));
    h.observed(w, ack(11));
    let retry = h.invoke(write(1, 1, 7));
    h.release(retry);
    h.sent(retry, ack(11));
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
    assert_eq!(
        shrunk.violation.signature(),
        counterexample.violation.signature()
    );
    assert_eq!(shrunk.unshrunk.as_deref(), Some(&counterexample.history));

    // Nothing more can be removed: shrinking the shrunk history changes nothing, and it still fails.
    assert!(lin(&shrunk.history).is_err());
    let wanted = shrunk.violation.signature();
    assert_eq!(
        shrink(
            &shrunk.history,
            |h| matches!(lin(h), Err(found) if found.violation.signature() == wanted)
        ),
        shrunk.history
    );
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
    // It is the same violation of the same operation, and the full trace is kept next to the reduced one.
    assert_eq!(
        shrunk.violation.signature(),
        counterexample.violation.signature()
    );
    assert_eq!(shrunk.unshrunk.as_deref(), Some(&counterexample.history));
    assert!(shrunk.to_string().contains("not a diagnosis"));
}

// obligation: I-hist-6
#[test]
fn shrinking_keeps_the_root_cause_of_the_original_violation() {
    // A stale read: the second write replaced the first, and the read still returns the first value. Dropping
    // the second write would leave a read of a value that is current; dropping the first would leave a read of a
    // value nobody wrote, which is a different failure. Neither may be accepted as the shrunk history.
    let mut h = History::with_seed(Seed(3));
    let noise = h.invoke(write(9, 2, 5));
    h.observed(noise, ack(9));
    let first = h.invoke(write(1, 1, 1));
    h.observed(first, ack(1));
    let second = h.invoke(write(2, 1, 2));
    h.observed(second, ack(2));
    let stale = h.invoke(read(1));
    h.observed(stale, seen(Some(1)));
    let counterexample = lin(&h).unwrap_err();
    match &counterexample.violation {
        Violation::NotLinearizable {
            offending,
            unbacked,
            ..
        } => {
            assert_eq!(*offending, Step::Op(stale));
            assert!(!unbacked);
        }
        other => panic!("{other:?}"),
    }

    let shrunk = counterexample.shrink(lin);
    // The unrelated write is gone; the two writes that make the read stale stay, and so does the read.
    let calls: Vec<Call> = shrunk
        .history
        .events()
        .iter()
        .filter_map(|event| match event {
            Event::Invoke { call, .. } => Some(call.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(calls, vec![write(1, 1, 1), write(2, 1, 2), read(1)]);
    match &shrunk.violation {
        Violation::NotLinearizable {
            offending,
            unbacked,
            ..
        } => {
            assert_eq!(*offending, Step::Op(stale));
            assert!(!unbacked);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(shrunk.unshrunk.as_deref(), Some(&counterexample.history));

    // A reduction that would lose the root cause is refused: if the check no longer fails the same way on the
    // reduced history, the unshrunk counterexample comes back as it is.
    let unchanged = counterexample.shrink(|_| Ok(()));
    assert_eq!(unchanged, counterexample);

    // The same value observed by two reads is two occurrences: the shrunk history keeps the one that was reported.
    let mut h = History::new();
    let first = h.invoke(read(3));
    h.observed(first, seen(Some(9)));
    let second = h.invoke(read(3));
    h.observed(second, seen(Some(9)));
    let counterexample = check_durable(&h).unwrap_err();
    let shrunk = counterexample.shrink(check_durable);
    assert_eq!(
        shrunk.violation.signature(),
        counterexample.violation.signature()
    );
    assert_eq!(shrunk.history.events().len(), 2);
    match shrunk.violation {
        Violation::VisibleWithoutCommit { by, .. } => assert_eq!(by, Some(first)),
        other => panic!("{other:?}"),
    }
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
            offending,
            unbacked,
            linearized,
            blocked,
        } => {
            assert_eq!(offending, Step::Op(r));
            assert!(!unbacked);
            assert_eq!(linearized.to_vec(), vec![Step::Op(w)]);
            assert_eq!(blocked.to_vec(), vec![Step::Op(r)]);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn pkg2_failed_reply_with_applied_outcome_is_rejected_by_both_checkers() {
    let mut h = History::new();
    let w = committed(&mut h, 1, 1, 7, 1, 11);
    h.observed(w, Reply::Failed);
    assert!(
        check_durable(&h).is_err(),
        "durable checker must reject Reply::Failed with Outcome::Applied"
    );
    assert!(
        lin(&h).is_err(),
        "linearizability checker must reject Reply::Failed with Outcome::Applied"
    );

    let mut h2 = History::new();
    let w2 = committed(&mut h2, 1, 1, 7, 1, 11);
    h2.sent(w2, Reply::Failed);
    assert!(
        check_durable(&h2).is_err(),
        "durable checker must reject Sent(Failed) with Outcome::Applied"
    );
}

#[test]
fn pkg2_sent_ack_with_failed_or_ambiguous_observed_is_rejected() {
    for seen_reply in [Reply::Failed, Reply::Ambiguous] {
        let mut h = History::new();
        let w = committed(&mut h, 1, 1, 7, 1, 11);
        h.release(w);
        h.sent(w, ack(11));
        h.observed(w, seen_reply.clone());
        let violations = durable_violations(&h);
        assert!(
            violations.contains(&Violation::ResponseChanged { op: w }),
            "Sent(Ack) + Observed({seen_reply:?}) must report ResponseChanged, got {violations:?}"
        );
    }
}

#[test]
fn pkg2_duplicate_apply_index_for_different_batches_is_rejected_by_both_checkers() {
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 5, 11);
    acknowledged(&mut h, 2, 2, 8, 5, 12);
    assert!(
        check_durable(&h).is_err(),
        "durable checker must reject duplicate apply index for distinct batches"
    );
    assert!(
        lin(&h).is_err(),
        "linearizability checker must reject duplicate apply index for distinct batches"
    );
}

#[test]
fn pkg2_identical_replay_of_applied_batch_cannot_be_rejected() {
    let mut h = History::new();
    let w = h.invoke(write(1, 1, 7));
    h.observed(w, ack(11));
    let replay = h.invoke(write(1, 1, 7));
    h.observed(replay, Reply::Rejected);
    assert!(
        lin(&h).is_err(),
        "an identical replay of an already applied batch must not be answered with Rejected"
    );
}

#[test]
fn pkg2_expired_receipt_cannot_be_returned_by_lookup_or_recovery() {
    // Lookup invoked after ExpireReceipt must not return the expired receipt.
    let mut h = History::new();
    acknowledged(&mut h, 1, 1, 7, 1, 11);
    h.authorized(Authorization::ExpireReceipt(BatchId(1)));
    let l = h.invoke(lookup(1));
    h.observed(l, Reply::Lookup(Some(Receipt(11))));
    assert!(
        check_durable(&h).is_err(),
        "durable checker must reject Lookup(Some) invoked after ExpireReceipt"
    );

    // Recovery after ExpireReceipt must not restore the expired receipt.
    let mut h2 = History::new();
    acknowledged(&mut h2, 1, 1, 7, 1, 11);
    h2.authorized(Authorization::ExpireReceipt(BatchId(1)));
    h2.crash();
    h2.recovery(snapshot(&[(1, 7, 1)], &[(1, 11)]));
    assert!(
        check_durable(&h2).is_err(),
        "durable checker must reject Recovery holding an expired receipt"
    );
}

#[test]
fn pkg2_conflicting_commit_call_and_earlier_commit_overwrite_are_rejected() {
    // Two Applied outcomes for the same batch with same index and receipt, but different content.
    let mut h = History::new();
    let w1 = h.invoke(write(1, 1, 7));
    let w2 = h.invoke(write(1, 1, 8));
    // w2 commits first in log order (commit.at < first.at), w1 commits second.
    h.proposed(w2);
    h.outcome(w2, applied(1, 11));
    h.proposed(w1);
    h.outcome(w1, applied(1, 11));
    assert!(
        check_durable(&h).is_err(),
        "conflicting calls for the same committed batch must fail check_durable"
    );
    // Also ensure an earlier conflicting commit does not overwrite `first` when receipts differ.
    let mut h2 = History::new();
    let a = h2.invoke(write(1, 1, 7));
    let b = h2.invoke(write(1, 1, 7));
    h2.proposed(b);
    h2.outcome(b, applied(1, 99));
    h2.proposed(a);
    h2.outcome(a, applied(1, 11));
    // Recovery has receipt 11 (first in invocation order), not 99; either way check_durable fails,
    // and receipt 99 must not silently replace 11 as the expected commit.
    let violations = durable_violations(&h2);
    assert!(
        violations.iter().any(|v| matches!(
            v,
            Violation::ReceiptChanged {
                expected: Receipt(11),
                found: Receipt(99),
                ..
            }
        )),
        "expected ReceiptChanged(11 -> 99), got {violations:?}"
    );
}

#[test]
fn pkg2_pending_applied_outcome_enforces_its_receipt() {
    // Write is pending (no Observed), durably Applied with receipt 11.
    // A subsequent Lookup returns receipt 99: linearizability checker must reject it.
    let mut h = History::new();
    committed(&mut h, 1, 1, 7, 1, 11);
    let l = h.invoke(lookup(1));
    h.observed(l, Reply::Lookup(Some(Receipt(99))));
    assert!(
        lin(&h).is_err(),
        "linearizability checker must enforce the receipt recorded in pending Outcome::Applied"
    );
}

#[test]
fn pkg2_conflicting_repeated_sent_events_are_rejected() {
    let mut h = History::new();
    let w = committed(&mut h, 1, 1, 7, 1, 11);
    h.release(w);
    h.sent(w, ack(11));
    h.sent(w, ack(99));
    h.observed(w, ack(11));
    assert!(
        matches!(
            check_durable(&h).unwrap_err().violation,
            Violation::ConflictingEvidence { op } if op == w
        ),
        "conflicting repeated Event::Sent must fail check_durable"
    );
    assert!(
        matches!(
            lin(&h).unwrap_err().violation,
            Violation::ConflictingEvidence { op } if op == w
        ),
        "conflicting repeated Event::Sent must fail check_linearizable"
    );
}

#[test]
fn pkg2_review_linearizable_rejects_applied_with_sent_rejected_and_no_proposal() {
    let mut h1 = History::new();
    let w1 = committed(&mut h1, 1, 1, 7, 1, 11);
    h1.sent(w1, Reply::Rejected);
    assert!(
        lin(&h1).is_err(),
        "Outcome::Applied paired with Sent(Rejected) must fail check_linearizable"
    );

    let mut h2 = History::new();
    let w2 = h2.invoke(write(1, 1, 7));
    h2.no_proposal(w2);
    h2.outcome(w2, applied(1, 11));
    assert!(
        lin(&h2).is_err(),
        "NoProposal paired with Outcome::Applied must fail check_linearizable"
    );
}
