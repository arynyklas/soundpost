//! Audit claim 7 of Task 2.1: membership. `ConfChangeV2` joint consensus, learners, `auto_leave`, one pending change
//! at a time (a second proposal is replaced by an empty entry, not dropped), `apply_conf_change` takes effect at the
//! applier, an explicit joint state is left only by an empty change, and the library does not check that a promoted
//! learner caught up.
//!
//! Evidence kind: production test.

mod common;

use common::*;
use raft::StateRole;
use raft::eraftpb::{ConfChangeTransition, ConfChangeType, ConfChangeV2, ConfState, EntryType};

fn sorted(v: &[u64]) -> Vec<u64> {
    let mut v = v.to_vec();
    v.sort_unstable();
    v
}

struct Conf {
    voters: Vec<u64>,
    outgoing: Vec<u64>,
    learners: Vec<u64>,
    auto_leave: bool,
}

fn conf(cs: &ConfState) -> Conf {
    Conf {
        voters: sorted(&cs.voters),
        outgoing: sorted(&cs.voters_outgoing),
        learners: sorted(&cs.learners),
        auto_leave: cs.auto_leave,
    }
}

fn explicit(changes: Vec<raft::eraftpb::ConfChangeSingle>) -> ConfChangeV2 {
    let mut c = cc(changes);
    c.set_transition(ConfChangeTransition::Explicit);
    c
}

fn conf_entries(n: &Node) -> usize {
    n.store
        .all_entries()
        .iter()
        .filter(|e| e.get_entry_type() != EntryType::EntryNormal)
        .count()
}

// obligation: I-rep-2
#[test]
fn a_joint_change_takes_effect_at_the_applier_and_auto_leave_leaves_it() {
    let mut net = Net::new(&[1, 2, 3], 31);
    net.elect(1);
    let change = cc(vec![
        single(ConfChangeType::AddNode, 4),
        single(ConfChangeType::AddLearnerNode, 5),
    ]);
    net.node(1).hold_apply = true;
    net.node(1)
        .raw
        .propose_conf_change(vec![], change)
        .expect("leader accepts");
    net.settle();

    // Committed everywhere; the followers applied it; the leader holds it back and has not changed.
    for id in [2u64, 3] {
        let c = conf(&net.node(id).conf_state());
        assert_eq!(
            c.voters,
            [1, 2, 3, 4],
            "node {id} entered the joint state at its applier"
        );
        assert_eq!(c.outgoing, [1, 2, 3]);
        assert_eq!(c.learners, [5]);
        assert!(c.auto_leave);
    }
    let held = conf(&net.node(1).conf_state());
    assert_eq!(
        held.voters,
        [1, 2, 3],
        "not applied yet: the library has not switched"
    );
    assert!(held.outgoing.is_empty());

    // The applier applies it: the leader enters the joint state and, auto_leave being set, appends the leave itself.
    net.node(1).hold_apply = false;
    net.node(1).release_apply();
    net.settle();
    // The library appends the leave entry on the leader but does not broadcast it: it travels with the next heartbeat
    // round (a finding of the audit; the controller must not wait on it synchronously).
    assert_eq!(
        net.node(1).last_index(),
        net.node(2).last_index() + 1,
        "appended on the leader only"
    );
    net.tick_all(6);
    let diag: Vec<String> = [1u64, 2, 3]
        .iter()
        .map(|&id| {
            let n = net.node(id);
            let types: Vec<_> = n.store.all_entries().iter().rev().take(3).map(|e| (e.index, e.get_entry_type())).collect();
            format!(
                "node {id}: {:?} role={:?} last={} committed={} persisted={} applied={} tail={types:?}",
                n.conf_state(),
                n.role(),
                n.last_index(),
                n.committed(),
                n.persisted(),
                n.raw.raft.raft_log.applied
            )
        })
        .collect();
    for id in [1u64, 2, 3] {
        let c = conf(&net.node(id).conf_state());
        assert_eq!(c.voters, [1, 2, 3, 4], "node {id} left the joint state");
        assert!(c.outgoing.is_empty(), "node {id}: {diag:#?}");
        assert_eq!(c.learners, [5]);
        assert!(!c.auto_leave);
    }
    // One enter and one leave (an empty V2 entry).
    let confs: Vec<_> = net
        .node(1)
        .store
        .all_entries()
        .into_iter()
        .filter(|e| e.get_entry_type() == EntryType::EntryConfChangeV2)
        .collect();
    assert_eq!(confs.len(), 2);
    assert!(
        confs[1].data.is_empty(),
        "the leave is an empty ConfChangeV2"
    );
}

// obligation: I-rep-2
#[test]
fn learners_are_added_by_a_simple_change_and_promotion_is_not_checked_for_catch_up() {
    let mut net = Net::new(&[1, 2, 3], 32);
    net.elect(1);
    net.node(1)
        .raw
        .propose_conf_change(vec![], cc(vec![single(ConfChangeType::AddLearnerNode, 4)]))
        .expect("add learner");
    net.settle();
    let c = conf(&net.node(1).conf_state());
    assert_eq!(c.voters, [1, 2, 3]);
    assert_eq!(c.learners, [4]);
    assert!(c.outgoing.is_empty(), "one change is not a joint change");
    assert!(
        net.node(1).raw.raft.prs().get(4).is_some(),
        "the leader tracks the learner"
    );

    // Node 4 is not running: it has received nothing. The promotion is accepted all the same.
    assert_eq!(
        net.node(1).raw.raft.prs().get(4).expect("progress").matched,
        0
    );
    net.node(1)
        .raw
        .propose_conf_change(vec![], cc(vec![single(ConfChangeType::AddNode, 4)]))
        .expect("promote");
    net.settle();
    let c = conf(&net.node(1).conf_state());
    assert_eq!(
        c.voters,
        [1, 2, 3, 4],
        "a learner that never caught up is a voter now"
    );
    assert!(c.learners.is_empty());
    assert_eq!(
        net.node(1).raw.raft.prs().get(4).expect("progress").matched,
        0,
        "the library did not check; the adapter must (Task 2.14)"
    );
}

// obligation: I-rep-2
#[test]
fn one_change_at_a_time_a_second_is_replaced_by_an_empty_entry_and_not_dropped() {
    let mut net = Net::new(&[1, 2, 3], 33);
    net.elect(1);
    net.node(1).hold_apply = true;
    net.node(1)
        .raw
        .propose_conf_change(vec![], cc(vec![single(ConfChangeType::AddLearnerNode, 4)]))
        .expect("first");
    net.settle();
    let first_index = net.node(1).last_index();
    assert_eq!(conf_entries(net.node(1)), 1);

    // The first change is committed but not applied: another conf change is pending. The second proposal is *accepted*
    // (`Ok`, not `ProposalDropped`) and appended as an empty normal entry.
    let second = net
        .node(1)
        .raw
        .propose_conf_change(vec![], cc(vec![single(ConfChangeType::AddLearnerNode, 5)]));
    assert!(second.is_ok(), "{second:?}");
    net.settle();
    let replaced = net
        .node(1)
        .store
        .entry(first_index + 1)
        .expect("the second entry exists");
    assert_eq!(replaced.get_entry_type(), EntryType::EntryNormal);
    assert!(replaced.data.is_empty());
    assert_eq!(
        conf_entries(net.node(1)),
        1,
        "still one conf change in the log"
    );

    net.node(1).hold_apply = false;
    net.node(1).release_apply();
    net.settle();
    assert_eq!(
        conf(&net.node(1).conf_state()).learners,
        [4],
        "only the first took effect"
    );

    // With the first applied, the same change is accepted.
    net.node(1)
        .raw
        .propose_conf_change(vec![], cc(vec![single(ConfChangeType::AddLearnerNode, 5)]))
        .expect("again");
    net.settle();
    assert_eq!(conf(&net.node(1).conf_state()).learners, [4, 5]);
}

// obligation: I-rep-2
#[test]
fn an_explicit_joint_state_stays_until_the_controller_proposes_the_leave() {
    let mut net = Net::new(&[1, 2, 3], 34);
    net.elect(1);
    let change = explicit(vec![
        single(ConfChangeType::AddLearnerNode, 4),
        single(ConfChangeType::AddLearnerNode, 5),
    ]);
    net.node(1)
        .raw
        .propose_conf_change(vec![], change)
        .expect("enter");
    net.settle();
    net.tick_all(60);
    for id in [1u64, 2, 3] {
        let c = conf(&net.node(id).conf_state());
        assert_eq!(
            c.outgoing,
            [1, 2, 3],
            "node {id} is still joint: explicit means the controller leaves"
        );
        assert!(!c.auto_leave);
    }
    assert_eq!(
        conf_entries(net.node(1)),
        1,
        "no leave was appended by the library"
    );

    // The controller's leave: an empty change.
    net.node(1)
        .raw
        .propose_conf_change(vec![], cc(vec![]))
        .expect("leave");
    net.settle();
    for id in [1u64, 2, 3] {
        let c = conf(&net.node(id).conf_state());
        assert!(c.outgoing.is_empty(), "node {id} left");
        assert_eq!(c.learners, [4, 5]);
    }
}

/// One run of the `TODO` case of `raft.rs` (`commit_apply_internal`: "it may never auto_leave if leader steps down
/// before enter joint is applied"): the leader commits an auto-leave joint change but steps down before it applies it
/// (`apply_first`: it applies it and is cut off before the leave replicates). Returns the nodes still in the joint state
/// once the cluster has healed and run for a long time.
fn deposed_around_a_joint_change(seed: u64, apply_first: bool) -> Vec<u64> {
    let mut net = Net::new(&[1, 2, 3], seed);
    net.elect(1);
    let change = cc(vec![
        single(ConfChangeType::AddLearnerNode, 4),
        single(ConfChangeType::AddLearnerNode, 5),
    ]);
    net.node(1).hold_apply = true;
    net.node(1)
        .raw
        .propose_conf_change(vec![], change)
        .expect("propose");
    net.settle();
    if apply_first {
        net.isolate(1);
        net.node(1).hold_apply = false;
        net.node(1).release_apply();
        net.settle();
    } else {
        net.isolate(1);
    }
    net.tick_all(35);
    net.heal();
    net.node(1).hold_apply = false;
    net.node(1).release_apply();
    net.tick_all(80);
    net.nodes
        .values()
        .filter(|n| !conf(&n.conf_state()).outgoing.is_empty())
        .map(|n| n.id)
        .collect()
}

/// A seeded random schedule: partitions, heals, leader transfers, campaigns, ticks, proposals, one auto-leave joint change
/// proposed on whoever leads, node 1 holding its apply for a while. Returns the nodes still in the joint state after a
/// long, fully connected run.
fn chaos(seed: u64) -> Vec<u64> {
    use sp_sim::Rng;
    let mut rng = sp_sim::Seed(seed).fork("chaos").rng();
    let mut net = Net::new(&[1, 2, 3], seed);
    net.tick_all(25);
    let mut proposed = false;
    for _ in 0..40 {
        match rng.below(8) {
            0 => {
                let id = 1 + rng.below(3);
                net.isolate(id);
            }
            1 => net.heal(),
            2 => {
                let id = 1 + rng.below(3);
                net.node(id).raw.transfer_leader(1 + rng.below(3));
                net.settle();
            }
            3 => {
                let id = 1 + rng.below(3);
                let _ = net.node(id).raw.campaign();
                net.settle();
            }
            4 => {
                if let Some(l) = net.leader() {
                    let _ = net.propose(l, b"n");
                }
            }
            5 if !proposed => {
                if let Some(l) = net.leader() {
                    let change = cc(vec![
                        single(ConfChangeType::AddLearnerNode, 4),
                        single(ConfChangeType::AddLearnerNode, 5),
                    ]);
                    proposed = net.node(l).raw.propose_conf_change(vec![], change).is_ok();
                    net.settle();
                }
            }
            6 => {
                let id = 1 + rng.below(3);
                net.node(id).hold_apply = !net.node(id).hold_apply;
                if !net.node(id).hold_apply {
                    net.node(id).release_apply();
                }
            }
            _ => net.tick_all(1 + rng.below(12) as usize),
        }
    }
    net.heal();
    for id in [1u64, 2, 3] {
        net.node(id).hold_apply = false;
        net.node(id).release_apply();
    }
    net.tick_all(120);
    net.nodes
        .values()
        .filter(|n| !conf(&n.conf_state()).outgoing.is_empty())
        .map(|n| n.id)
        .collect()
}

// obligation: I-rep-2
#[test]
fn a_leader_deposed_around_an_auto_leave_change_and_the_controller_leave_that_covers_it() {
    let mut stuck = Vec::new();
    for seed in 0..60u64 {
        for apply_first in [false, true] {
            let still_joint = deposed_around_a_joint_change(seed, apply_first);
            if !still_joint.is_empty() {
                stuck.push((seed, apply_first, still_joint));
            }
        }
    }
    println!("stuck joint states over 120 runs: {stuck:?}");
    let mut chaos_stuck = Vec::new();
    for seed in 0..400u64 {
        let still_joint = chaos(seed);
        if !still_joint.is_empty() {
            chaos_stuck.push((seed, still_joint));
        }
    }
    println!("stuck joint states over 400 chaos runs: {chaos_stuck:?}");

    // Whatever the library did, the controller's rule closes it: a leader that is in a joint state with auto_leave and
    // sees no leave in its log proposes the empty change itself. Drive one run that is left in the joint state by
    // construction (explicit) and show the controller's rule leaves it on the leader the cluster has now.
    let mut net = Net::new(&[1, 2, 3], 35);
    net.elect(1);
    net.node(1)
        .raw
        .propose_conf_change(
            vec![],
            explicit(vec![
                single(ConfChangeType::AddLearnerNode, 4),
                single(ConfChangeType::AddLearnerNode, 5),
            ]),
        )
        .expect("enter");
    net.settle();
    net.isolate(1);
    net.tick_all(35);
    net.heal();
    net.tick_all(60);
    let leader = net.leader().expect("a leader");
    assert_ne!(leader, 0);
    assert_eq!(net.node(leader).role(), StateRole::Leader);
    assert!(
        !conf(&net.node(leader).conf_state()).outgoing.is_empty(),
        "still joint after the change of leader"
    );
    net.node(leader)
        .raw
        .propose_conf_change(vec![], cc(vec![]))
        .expect("controller leave");
    net.settle();
    net.tick_all(10);
    for id in [1u64, 2, 3] {
        assert!(
            conf(&net.node(id).conf_state()).outgoing.is_empty(),
            "node {id}"
        );
    }
}
