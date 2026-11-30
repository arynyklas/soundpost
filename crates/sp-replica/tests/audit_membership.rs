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

/// The empty `ConfChangeV2` entries of a node's log: the leave entries.
fn leave_entries(n: &Node) -> Vec<raft::eraftpb::Entry> {
    n.store
        .all_entries()
        .into_iter()
        .filter(|e| e.get_entry_type() == EntryType::EntryConfChangeV2 && e.data.is_empty())
        .collect()
}

/// The nodes in a joint configuration.
fn joint_nodes(net: &Net) -> Vec<u64> {
    net.nodes
        .values()
        .filter(|n| !conf(&n.conf_state()).outgoing.is_empty())
        .map(|n| n.id)
        .collect()
}

/// The state the `TODO` of `Raft::commit_apply_internal` ("it may never auto_leave if leader steps down before enter joint
/// is applied") would leave a cluster in: a node that leads, is in a joint configuration with `auto_leave` set, has applied
/// an entry of its own term and has no configuration change in flight, so that nothing will ever append the leave.
fn stuck_leaders(net: &Net) -> Vec<u64> {
    net.nodes
        .values()
        .filter(|n| {
            let raft = &n.raw.raft;
            let c = conf(&n.conf_state());
            raft.state == StateRole::Leader
                && !c.outgoing.is_empty()
                && c.auto_leave
                && raft.apply_to_current_term()
                && !raft.has_pending_conf()
        })
        .map(|n| n.id)
        .collect()
}

/// The documented case, constructed: leader 1 commits an auto-leave joint change and steps down before the leave can
/// leave its log. With `apply_first` it applies the change first (so it enters the joint state as the leader and appends
/// the leave locally, where nothing replicates it before it is cut off); without, it is cut off before its applier has
/// run, so the change reaches it as a follower's apply, which appends nothing. The majority elects another leader.
///
/// Asserted: while the old leader is cut off the new leader's own first applied entry makes the library append the leave
/// (an empty entry of a later term), the followers leave the joint state without any caller proposing anything, and after
/// the heal the old leader leaves it too, by the new leader's leave and not its own.
fn documented_case(seed: u64, apply_first: bool) {
    let at = format!("seed {seed}, apply_first {apply_first}");
    let mut net = Net::new(&[1, 2, 3], seed);
    net.elect(1);
    let enter_term = net.node(1).term();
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
    let enter_index = net.node(1).last_index();
    for id in [2u64, 3] {
        let c = conf(&net.node(id).conf_state());
        assert!(
            !c.outgoing.is_empty() && c.auto_leave,
            "{at}: node {id} applied the change and is joint with auto_leave"
        );
    }
    assert!(
        conf(&net.node(1).conf_state()).outgoing.is_empty(),
        "{at}: the leader's applier has not run"
    );

    net.isolate(1);
    if apply_first {
        net.node(1).hold_apply = false;
        net.node(1).release_apply();
        net.settle();
        let c = conf(&net.node(1).conf_state());
        assert!(
            !c.outgoing.is_empty() && c.auto_leave,
            "{at}: the leader entered the joint state"
        );
        assert_eq!(
            net.node(1).last_index(),
            enter_index + 1,
            "{at}: the leave is appended on the cut-off leader only"
        );
        let own = leave_entries(net.node(1));
        assert_eq!(own.len(), 1, "{at}");
        assert_eq!((own[0].index, own[0].term), (enter_index + 1, enter_term));
    }

    // The majority elects a leader; the cut-off one steps down (check_quorum).
    net.tick_all(40);
    let x = net
        .leader()
        .unwrap_or_else(|| panic!("{at}: exactly one leader among the connected nodes"));
    assert_ne!(x, 1, "{at}");
    assert_ne!(net.node(1).role(), StateRole::Leader, "{at}");
    for id in [2u64, 3] {
        let c = conf(&net.node(id).conf_state());
        assert!(
            c.outgoing.is_empty(),
            "{at}: node {id} is still joint although node {x} leads: the leave never came"
        );
        assert_eq!(c.learners, [4, 5], "{at}");
    }
    let leaves = leave_entries(net.node(x));
    assert_eq!(leaves.len(), 1, "{at}: one leave in the new leader's log");
    assert!(
        leaves[0].term > enter_term,
        "{at}: the leave was appended by the new leader, in its own term"
    );
    assert!(
        stuck_leaders(&net).is_empty(),
        "{at}: {:?}",
        stuck_leaders(&net)
    );

    net.heal();
    net.node(1).hold_apply = false;
    net.node(1).release_apply();
    net.tick_all(80);
    for id in [1u64, 2, 3] {
        let c = conf(&net.node(id).conf_state());
        assert!(
            c.outgoing.is_empty(),
            "{at}: node {id} left the joint state"
        );
        assert_eq!(c.voters, [1, 2, 3], "{at}");
        assert_eq!(c.learners, [4, 5], "{at}");
    }
    let leaves = leave_entries(net.node(1));
    assert_eq!(
        leaves.len(),
        1,
        "{at}: the old leader's own leave was replaced by the new leader's"
    );
    assert!(leaves[0].term > enter_term, "{at}");
}

/// What a random schedule showed: the nodes still joint after a long, fully connected run, the quiescent points at which
/// a leader was in the stuck state, and whether any node was ever joint.
struct Observed {
    still_joint: Vec<u64>,
    stuck: Vec<(usize, u64)>,
    joint_seen: bool,
}

impl Observed {
    fn record(&mut self, net: &Net, step: usize) {
        self.stuck
            .extend(stuck_leaders(net).into_iter().map(|id| (step, id)));
        self.joint_seen |= !joint_nodes(net).is_empty();
    }
}

/// A seeded random schedule: partitions, heals, leader transfers, campaigns, ticks, proposals, one auto-leave joint change
/// proposed on whoever leads, node 1 holding its apply for a while. The stuck-leader predicate is checked at every
/// quiescent point (after every tick and every action).
fn chaos(seed: u64) -> Observed {
    use sp_sim::Rng;
    let mut rng = sp_sim::Seed(seed).fork("chaos").rng();
    let mut net = Net::new(&[1, 2, 3], seed);
    let mut seen = Observed {
        still_joint: Vec::new(),
        stuck: Vec::new(),
        joint_seen: false,
    };
    for _ in 0..25 {
        net.tick_all(1);
        seen.record(&net, 0);
    }
    let mut proposed = false;
    for step in 1..=40 {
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
            _ => {
                for _ in 0..1 + rng.below(12) {
                    net.tick_all(1);
                    seen.record(&net, step);
                }
            }
        }
        seen.record(&net, step);
    }
    net.heal();
    for id in [1u64, 2, 3] {
        net.node(id).hold_apply = false;
        net.node(id).release_apply();
    }
    for _ in 0..120 {
        net.tick_all(1);
        seen.record(&net, 99);
    }
    seen.still_joint = joint_nodes(&net);
    seen
}

// obligation: I-rep-2
#[test]
fn a_leader_stepping_down_around_an_auto_leave_change_never_leaves_the_joint_state_stuck() {
    // The documented case, constructed (finding F4): the library recovers it by itself, 120 times.
    for seed in 0..60u64 {
        for apply_first in [false, true] {
            documented_case(seed, apply_first);
        }
    }
    // And no schedule of partitions, transfers, campaigns and held applies reaches the stuck state at any quiescent
    // point, or ends joint.
    let mut joint_runs = 0;
    for seed in 0..400u64 {
        let seen = chaos(seed);
        assert!(
            seen.stuck.is_empty(),
            "seed {seed}: a leader was left in the joint state with nothing to leave it: {:?}",
            seen.stuck
        );
        assert!(
            seen.still_joint.is_empty(),
            "seed {seed}: nodes {:?} ended joint",
            seen.still_joint
        );
        joint_runs += usize::from(seen.joint_seen);
    }
    println!("chaos runs that reached a joint state: {joint_runs} of 400");
    assert!(
        joint_runs > 200,
        "the schedules reach the joint state (not vacuous)"
    );
}
