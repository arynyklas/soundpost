//! Audit claim 5 of Task 2.1: the `Storage` contract the library relies on. Every method is called from inside
//! `new`, `tick`, `step` and `ready` (so each must answer from memory, with no I/O: the root cause of the Go tick
//! starvation), `term` is asked for `first_index - 1`, `entries` may answer `LogTemporarilyUnavailable` to an
//! async-capable caller and `on_entries_fetched` resumes, and `snapshot` may answer `SnapshotTemporarilyUnavailable`.
//!
//! Evidence kind: production test.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::*;
use raft::GetEntriesContext;
use raft::eraftpb::{ConfState, MessageType, Snapshot};
use sp_replica::audit_storage::Method;

// obligation: I-rep-2
#[test]
fn every_storage_method_is_called_from_inside_new_tick_step_and_ready() {
    let mut net = Net::new(&[1, 2, 3], 11);
    net.elect(1);
    for i in 0..5u8 {
        net.propose(1, &[i]).expect("propose");
    }
    net.tick_all(15);

    let mut scopes: BTreeMap<Method, BTreeSet<&'static str>> = BTreeMap::new();
    for id in [1u64, 2, 3] {
        for call in net.node(id).store.calls() {
            scopes.entry(call.method).or_default().insert(call.scope);
        }
    }
    let allowed: BTreeSet<&str> = ["new", "tick", "step", "ready", "advance"].into();
    for (method, seen) in &scopes {
        assert!(
            seen.is_subset(&allowed),
            "{method:?} was called outside the library's entry points: {seen:?}"
        );
    }
    for needed in [Method::InitialState, Method::Term, Method::Entries] {
        assert!(
            scopes.contains_key(&needed),
            "{needed:?} was never called: {scopes:?}"
        );
    }
    assert_eq!(
        scopes[&Method::InitialState],
        BTreeSet::from(["new"]),
        "initial_state is called when the node is built, nowhere else"
    );
    // The two the hot path must serve at once: the log is consulted from `step` (a send, a conflict check) and from
    // `ready` (committed entries) and the owner must not do I/O in either.
    assert!(
        scopes[&Method::Term].contains("step"),
        "term is consulted from step: {:?}",
        scopes[&Method::Term]
    );
}

// obligation: I-rep-2
#[test]
fn term_is_asked_for_first_index_minus_one_and_a_compacted_log_still_serves_a_follower_from_there()
{
    let mut net = Net::new(&[1, 2, 3], 12);
    net.elect(1);
    net.propose(1, b"a").expect("propose");
    net.propose(1, b"b").expect("propose");
    // Node 3 holds entries up to `have` and then falls away; 1 and 2 commit more.
    let have = net.node(3).last_index();
    net.isolate(3);
    for tag in [b"c", b"d", b"e"] {
        net.propose(1, tag).expect("propose");
    }
    // The leader compacts exactly after what node 3 has: its first index is `have + 1`.
    let applied = net.node(1).applied.last().expect("applied").index;
    net.node(1).store.compact(have + 1);
    assert_eq!(net.node(1).store.first_index_now(), have + 1);
    assert!(applied > have);
    net.node(1).store.take_calls();
    net.heal();
    net.tick_all(12);

    let leader = net.node(1);
    let asked: Vec<u64> = leader
        .store
        .calls()
        .iter()
        .filter(|c| c.method == Method::Term)
        .map(|c| c.arg)
        .collect();
    assert!(
        asked.contains(&have),
        "term(first_index - 1 = {have}) was asked: {asked:?}"
    );
    assert!(
        leader.store.snapshot_requests().is_empty(),
        "no snapshot was needed: the compacted log still serves from first_index"
    );
    assert_eq!(
        net.node(3).last_index(),
        net.node(1).last_index(),
        "node 3 caught up from first_index"
    );
}

// obligation: I-rep-2
#[test]
fn entries_may_answer_log_temporarily_unavailable_and_on_entries_fetched_resumes() {
    assert!(GetEntriesContext::empty(true).can_async());
    assert!(!GetEntriesContext::empty(false).can_async());

    let mut net = Net::new(&[1, 2, 3], 13);
    net.elect(1);
    net.propose(1, b"a").expect("propose");
    net.isolate(3);
    net.propose(1, b"b").expect("propose");
    net.propose(1, b"c").expect("propose");
    net.heal();
    // The entries node 3 lacks are stable on the leader: sending them reads the store, which is not ready.
    net.node(1).store.set_log_unavailable(true);
    net.tick_all(6);
    let fetches = net.node(1).store.take_fetches();
    assert!(
        !fetches.is_empty(),
        "a send asked the store and was told to come back"
    );
    assert!(fetches.iter().all(GetEntriesContext::can_async));
    assert!(
        net.node(3).last_index() < net.node(1).last_index(),
        "nothing was sent to node 3 meanwhile, and nothing broke"
    );

    net.node(1).store.set_log_unavailable(false);
    for ctx in fetches {
        net.node(1).raw.on_entries_fetched(ctx);
    }
    net.settle();
    assert_eq!(
        net.node(3).last_index(),
        net.node(1).last_index(),
        "on_entries_fetched re-ran the send"
    );
}

// obligation: I-rep-2
#[test]
fn snapshot_may_answer_temporarily_unavailable_and_the_leader_asks_again() {
    let mut net = Net::new(&[1, 2, 3], 14);
    net.elect(1);
    net.isolate(3);
    for tag in [b"a", b"b", b"c"] {
        net.propose(1, tag).expect("propose");
    }
    // Everything node 3 is missing is compacted away on the leader.
    let first_missing = net.node(3).last_index() + 1;
    let upto = net.node(1).applied.last().expect("applied").index;
    net.node(1).store.compact(upto + 1);
    assert!(net.node(1).store.first_index_now() > first_missing);
    net.heal();

    // No snapshot is prepared yet: the store says so and the leader sends nothing.
    net.tick_all(6);
    let requests = net.node(1).store.snapshot_requests();
    assert!(
        !requests.is_empty(),
        "the leader asked for a snapshot of node 3"
    );
    assert!(requests.iter().all(|&(_, to)| to == 3));
    assert!(net.snapshot_msgs.is_empty());
    assert!(net.node(3).snapshots.is_empty());

    // Now it is ready: a token and the metadata, nothing else.
    let mut snap = Snapshot {
        data: b"token".to_vec(),
        ..Snapshot::default()
    };
    snap.mut_metadata().index = upto;
    // Every entry of this run is of the first leader's term.
    snap.mut_metadata().term = net.node(1).term();
    snap.mut_metadata().set_conf_state(ConfState {
        voters: vec![1, 2, 3],
        ..ConfState::default()
    });
    net.node(1).store.prepare_snapshot(snap);
    net.tick_all(12);
    assert_eq!(net.snapshot_msgs.len(), 1, "one MsgSnapshot");
    assert_eq!(net.node(3).snapshots.len(), 1);
    assert_eq!(net.node(3).snapshots[0].data, b"token");
    assert_eq!(
        net.node(3).last_index(),
        net.node(1).last_index(),
        "caught up after the snapshot"
    );
    let _ = MessageType::MsgSnapshot;
}
