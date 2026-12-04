//! Audit claim 6 of Task 2.1: ReadIndex. With `ReadOnlyOption::Safe` a leader emits a `ReadState` only after a
//! heartbeat round acknowledged by a quorum in its term and after it committed an entry in its term; a partitioned
//! or deposed leader emits none; a follower forwards the request to the leader; `LeaseBased` answers without any
//! quorum and so is never configurable by the adapter.
//!
//! Evidence kind: production test.

mod common;

use common::*;
use raft::{ReadOnlyOption, StateRole};

fn ctx_of(n: &Node) -> Vec<Vec<u8>> {
    n.read_states
        .iter()
        .map(|r| r.request_ctx.clone())
        .collect()
}

// obligation: I-rep-2
#[test]
fn safe_read_index_answers_only_after_a_quorum_heartbeat_round_in_its_term() {
    let mut net = Net::with_config(&[1, 2, 3], 21, |c| {
        c.read_only_option = ReadOnlyOption::Safe
    });
    net.elect(1);
    let committed = net.node(1).committed();
    assert!(
        net.node(1).raw.raft.commit_to_current_term(),
        "it committed an entry in its term"
    );

    // Nobody hears the leader: the request waits.
    net.cut(1, 2);
    net.cut(1, 3);
    net.node(1).raw.read_index(b"r1".to_vec());
    net.settle();
    assert!(
        net.node(1).read_states.is_empty(),
        "no quorum has acknowledged"
    );
    assert_eq!(net.node(1).raw.raft.pending_read_count(), 1);

    // The next heartbeat round carries the request's context and reaches follower 2 only: leader plus one is a quorum.
    net.heal();
    net.cut(1, 3);
    net.tick_node(1, 2);
    assert_eq!(
        ctx_of(net.node(1)),
        [b"r1".to_vec()],
        "answered after a quorum acknowledged a heartbeat carrying the context"
    );
    assert_eq!(
        net.node(1).read_states[0].index,
        committed,
        "at the commit index of the request"
    );
    assert_eq!(net.node(1).raw.raft.pending_read_count(), 0);
}

// obligation: I-rep-2
#[test]
fn a_leader_that_has_not_committed_in_its_term_drops_the_request_for_good() {
    let mut net = Net::new(&[1, 2, 3], 22);
    net.elect(1);
    // Node 1 hands leadership to node 2 (a transfer ignores leases); node 2 is driven by the test, so its first entry of
    // the new term is not sent until the test runs its ready loop.
    net.node(2).manual = true;
    net.node(1).raw.transfer_leader(2);
    for _ in 0..20 {
        let out = net.node(2).run();
        net.send(out);
        net.settle();
        if net.node(2).role() == StateRole::Leader {
            break;
        }
    }
    assert_eq!(net.node(2).role(), StateRole::Leader);
    assert!(
        !net.node(2).raw.raft.commit_to_current_term(),
        "its empty entry is not committed"
    );

    net.node(2).raw.read_index(b"early".to_vec());
    assert_eq!(
        net.node(2).raw.raft.pending_read_count(),
        0,
        "dropped, not queued"
    );

    // The cluster carries on and commits; the early request never comes back, a new one is answered.
    for _ in 0..10 {
        let out = net.node(2).run();
        net.send(out);
        net.settle();
    }
    assert!(net.node(2).raw.raft.commit_to_current_term());
    net.node(2).raw.read_index(b"late".to_vec());
    for _ in 0..10 {
        let out = net.node(2).run();
        net.send(out);
        net.settle();
    }
    assert_eq!(ctx_of(net.node(2)), [b"late".to_vec()]);
}

// obligation: I-rep-2
#[test]
fn a_partitioned_leader_emits_nothing_and_a_deposed_leader_forgets_its_requests() {
    let mut net = Net::new(&[1, 2, 3], 23);
    net.elect(1);
    net.isolate(1);
    net.node(1).raw.read_index(b"c1".to_vec());
    net.settle();
    assert!(
        net.node(1).read_states.is_empty(),
        "partitioned: no heartbeat was acknowledged"
    );

    // check_quorum: after an election timeout without a quorum the leader steps down; the others elect a new leader.
    net.tick_all(40);
    assert_ne!(
        net.node(1).role(),
        StateRole::Leader,
        "the minority leader stepped down"
    );
    assert_eq!(
        net.node(1).raw.raft.pending_read_count(),
        0,
        "its pending requests are gone with the term"
    );
    net.heal();
    net.tick_all(30);
    for id in [1u64, 2, 3] {
        assert!(
            net.node(id).read_states.is_empty(),
            "node {id} emitted a ReadState for a request a deposed leader held"
        );
    }
    assert!(net.leader().is_some(), "the cluster recovered");
}

// obligation: I-rep-2
#[test]
fn a_follower_forwards_the_request_to_the_leader() {
    let mut net = Net::new(&[1, 2, 3], 24);
    net.elect(1);
    let committed = net.node(1).committed();
    net.node(2).raw.read_index(b"f1".to_vec());
    net.settle();
    assert!(
        net.node(1).read_states.is_empty(),
        "the leader serves it to the follower, not to itself"
    );
    assert_eq!(ctx_of(net.node(2)), [b"f1".to_vec()]);
    assert_eq!(net.node(2).read_states[0].index, committed);
    assert!(
        net.log
            .iter()
            .any(|l| l.0 == 2 && l.1 == 1 && l.2 == raft::eraftpb::MessageType::MsgReadIndex)
    );
    assert!(
        net.log
            .iter()
            .any(|l| l.0 == 1 && l.1 == 2 && l.2 == raft::eraftpb::MessageType::MsgReadIndexResp)
    );
}

// obligation: I-rep-2
#[test]
fn lease_based_reads_answer_without_any_quorum_so_the_adapter_never_configures_them() {
    // The demonstration goes around the adapter: a library node configured LeaseBased answers a read at once, even
    // when it cannot reach anyone, because the answer rests on a clock lease.
    let mut net = Net::with_config(&[1, 2, 3], 25, |c| {
        c.read_only_option = ReadOnlyOption::LeaseBased
    });
    net.elect(1);
    net.isolate(1);
    net.node(1).raw.read_index(b"lease".to_vec());
    net.settle();
    assert_eq!(
        ctx_of(net.node(1)),
        [b"lease".to_vec()],
        "answered with nobody reachable"
    );
}
