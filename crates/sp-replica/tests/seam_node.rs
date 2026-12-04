//! The seam's public API driven end to end (Task 2.1 fix round, finding F1): a cluster of `SeamedNode`s that runs the
//! documented ready loop through the seam's methods only, and checks after every call that the apply-before-persist limit
//! is still 0 and the profile still holds. The tests: every public method is driven (and the list is compared with the
//! source), a `Ready` outstanding refuses the calls the library forbids, the controller's joint-leave helper, and the
//! library node is not reachable from outside (the compile-fail doctests of `SeamedNode`).
//!
//! Evidence kind: production test (the real library over `AuditStorage`, no simulator).

#![cfg(not(raft070))]
#![allow(unexpected_cfgs)]

mod common;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::PathBuf;

use common::{cc, single};
use raft::eraftpb::{
    ConfChangeTransition, ConfChangeType, ConfChangeV2, ConfState, Entry, EntryType, Message,
};
use raft::protocompat::PbMessageExt;
use raft::{SnapshotStatus, StateRole};
use sp_replica::audit_storage::AuditStorage;
use sp_replica::seam::{CallError, JointLeave, RngTimeouts, SeamedNode, audited_config};
use sp_sim::Seed;

type Node = SeamedNode<AuditStorage>;

/// The profile as a running node shows it, after the call named `after`.
fn check(node: &Node, after: &str) {
    assert_eq!(
        node.raw().raft.raft_log.max_apply_unpersisted_log_limit,
        0,
        "the apply-before-persist limit after {after}"
    );
    assert_eq!(node.verify_profile(), Ok(()), "the profile after {after}");
}

/// Calls a method of the seam, records its name as driven and checks the profile after it.
macro_rules! call {
    ($cov:expr, $node:expr, $name:literal, $method:ident($($arg:expr),*)) => {{
        $cov.insert($name);
        let out = $node.$method($($arg),*);
        check(&*$node, $name);
        out
    }};
}

/// Applies committed entries at the applier: a membership change reaches the library here and only here.
fn apply(
    cov: &mut BTreeSet<&'static str>,
    n: &mut Node,
    store: &AuditStorage,
    confs: &mut Vec<ConfState>,
    ents: Vec<Entry>,
) {
    for e in ents {
        if e.get_entry_type() == EntryType::EntryConfChangeV2 {
            let mut c = ConfChangeV2::default();
            c.merge_from_bytes(&e.data).expect("decode");
            let cs = call!(cov, n, "apply_conf_change", apply_conf_change(&c)).expect("apply");
            store.set_conf_state(cs.clone());
            confs.push(cs);
        }
        store.note_committed(e.index);
    }
}

struct Cl {
    nodes: BTreeMap<u64, Node>,
    stores: BTreeMap<u64, AuditStorage>,
    confs: BTreeMap<u64, Vec<ConfState>>,
    inflight: VecDeque<Message>,
    /// Nodes cut off from everybody: nothing they send or are sent is delivered.
    cut: BTreeSet<u64>,
    /// Nodes whose ready loop completes through `advance_append_async` and `on_persist_ready`.
    asynchronous: BTreeSet<u64>,
    /// The methods of the seam that were called.
    cov: BTreeSet<&'static str>,
}

impl Cl {
    fn new(ids: &[u64], seed: u64) -> Cl {
        let mut cl = Cl {
            nodes: BTreeMap::new(),
            stores: BTreeMap::new(),
            confs: BTreeMap::new(),
            inflight: VecDeque::new(),
            cut: BTreeSet::new(),
            asynchronous: BTreeSet::new(),
            cov: BTreeSet::new(),
        };
        for &id in ids {
            let store = AuditStorage::new(ids);
            let source = RngTimeouts::new(Seed(seed).fork(&format!("node{id}")).rng());
            let node = SeamedNode::new(&audited_config(id), store.clone(), 1, Box::new(source))
                .expect("node");
            cl.cov.insert("new");
            check(&node, "new");
            cl.nodes.insert(id, node);
            cl.stores.insert(id, store);
            cl.confs.insert(id, Vec::new());
        }
        cl
    }

    fn node(&mut self, id: u64) -> &mut Node {
        self.nodes.get_mut(&id).expect("node")
    }

    /// The documented ready loop of a node, synchronous (`advance`), through the seam only. Returns what it sends.
    fn drive(&mut self, id: u64) -> Vec<Message> {
        let n = self.nodes.get_mut(&id).expect("node");
        let store = &self.stores[&id];
        let confs = self.confs.get_mut(&id).expect("confs");
        let cov = &mut self.cov;
        let mut out = Vec::new();
        while call!(cov, n, "has_ready", has_ready()) {
            let mut rd = call!(cov, n, "ready", ready()).expect("ready");
            out.extend(rd.take_messages());
            let ents = rd.take_entries();
            if !ents.is_empty() {
                store.append(&ents).expect("append");
            }
            if let Some(h) = rd.hs() {
                store.set_hard_state(h.clone());
            }
            out.extend(rd.take_persisted_messages());
            apply(cov, n, store, confs, rd.take_committed_entries());
            let mut light = call!(cov, n, "advance", advance(rd));
            out.extend(light.take_messages());
            apply(cov, n, store, confs, light.take_committed_entries());
            call!(cov, n, "advance_apply", advance_apply()).expect("advance_apply");
        }
        out
    }

    /// The same loop through the asynchronous lifecycle: `advance_append_async`, `on_persist_ready` once the write is
    /// done, `advance_apply_to` for what was applied.
    fn drive_async(&mut self, id: u64) -> Vec<Message> {
        let n = self.nodes.get_mut(&id).expect("node");
        let store = &self.stores[&id];
        let confs = self.confs.get_mut(&id).expect("confs");
        let cov = &mut self.cov;
        let mut out = Vec::new();
        while call!(cov, n, "has_ready", has_ready()) {
            let mut rd = call!(cov, n, "ready", ready()).expect("ready");
            let number = rd.number();
            out.extend(rd.take_messages());
            let ents = rd.take_entries();
            if !ents.is_empty() {
                store.append(&ents).expect("append");
            }
            if let Some(h) = rd.hs() {
                store.set_hard_state(h.clone());
            }
            let held = rd.take_persisted_messages();
            let committed = rd.take_committed_entries();
            let last = committed.last().map(|e| e.index);
            apply(cov, n, store, confs, committed);
            call!(cov, n, "advance_append_async", advance_append_async(rd));
            call!(cov, n, "on_persist_ready", on_persist_ready(number)).expect("on_persist_ready");
            out.extend(held);
            if let Some(i) = last {
                call!(cov, n, "advance_apply_to", advance_apply_to(i)).expect("advance_apply_to");
            }
        }
        out
    }

    /// Runs every node's ready loop and delivers messages until nothing moves.
    fn settle(&mut self) {
        for _ in 0..100_000 {
            let mut moved = false;
            let ids: Vec<u64> = self.nodes.keys().copied().collect();
            for id in ids {
                let out = if self.asynchronous.contains(&id) {
                    self.drive_async(id)
                } else {
                    self.drive(id)
                };
                if !out.is_empty() {
                    moved = true;
                    self.inflight.extend(out);
                }
            }
            while let Some(m) = self.inflight.pop_front() {
                moved = true;
                if self.cut.contains(&m.from)
                    || self.cut.contains(&m.to)
                    || !self.nodes.contains_key(&m.to)
                {
                    continue;
                }
                let n = self.nodes.get_mut(&m.to).expect("node");
                let _ = call!(self.cov, n, "step", step(m));
            }
            if !moved {
                return;
            }
        }
        panic!("the cluster does not settle");
    }

    fn tick_all(&mut self, count: usize) {
        for _ in 0..count {
            let ids: Vec<u64> = self.nodes.keys().copied().collect();
            for id in ids {
                let n = self.nodes.get_mut(&id).expect("node");
                call!(self.cov, n, "tick", tick()).expect("tick");
            }
            self.settle();
        }
    }

    fn leader(&self) -> Option<u64> {
        let mut leaders = self
            .nodes
            .iter()
            .filter(|(_, n)| n.raw().raft.state == StateRole::Leader)
            .map(|(&id, _)| id);
        let first = leaders.next()?;
        leaders.next().is_none().then_some(first)
    }

    fn campaign(&mut self, id: u64) {
        let n = self.nodes.get_mut(&id).expect("node");
        call!(self.cov, n, "campaign", campaign()).expect("campaign");
        self.settle();
    }

    fn propose(&mut self, id: u64, data: &[u8]) -> Result<(), CallError> {
        let n = self.nodes.get_mut(&id).expect("node");
        let r = call!(self.cov, n, "propose", propose(Vec::new(), data.to_vec()));
        self.settle();
        r
    }

    /// A membership proposal, without settling.
    fn propose_conf(&mut self, id: u64, change: ConfChangeV2) -> Result<(), CallError> {
        let n = self.nodes.get_mut(&id).expect("node");
        call!(
            self.cov,
            n,
            "propose_conf_change",
            propose_conf_change(Vec::new(), change)
        )
    }

    fn leave(&mut self, id: u64) -> JointLeave {
        let n = self.nodes.get_mut(&id).expect("node");
        call!(self.cov, n, "leave_joint_if_stuck", leave_joint_if_stuck()).expect("leave")
    }

    fn voters_outgoing(&self, id: u64) -> Vec<u64> {
        let mut v = self.nodes[&id]
            .raw()
            .raft
            .prs()
            .conf()
            .to_conf_state()
            .voters_outgoing;
        v.sort_unstable();
        v
    }
}

fn explicit(changes: Vec<raft::eraftpb::ConfChangeSingle>) -> ConfChangeV2 {
    let mut c = cc(changes);
    c.set_transition(ConfChangeTransition::Explicit);
    c
}

/// The names of the `pub fn`s of `impl<S: Storage> SeamedNode<S>` in the source of the seam.
fn public_methods() -> BTreeSet<String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/seam.rs");
    let text = fs::read_to_string(path).expect("read seam.rs");
    let start = text
        .find("impl<S: Storage> SeamedNode<S> {")
        .expect("the impl block");
    text[start..]
        .lines()
        .filter_map(|l| l.strip_prefix("    pub fn "))
        .filter_map(|l| l.split(['(', '<']).next())
        .map(str::to_owned)
        .collect()
}

// obligation: I-rep-2
#[test]
fn every_public_method_of_the_seam_keeps_the_profile_and_the_apply_limit_at_zero() {
    let mut cl = Cl::new(&[1, 2, 3], 7);

    // Reads on an idle node.
    {
        let n = cl.nodes.get(&1).expect("node");
        cl.cov.insert("group");
        assert_eq!(n.group(), 1);
        cl.cov.insert("raw");
        assert_eq!(n.raw().raft.state, StateRole::Follower);
        cl.cov.insert("store");
        assert_eq!(n.store().last_index_now(), 0);
        cl.cov.insert("verify_profile");
        assert_eq!(n.verify_profile(), Ok(()));
        cl.cov.insert("snap");
        assert!(n.snap().is_none());
        cl.cov.insert("status");
        assert_eq!(n.status().id, 1);
    }

    // An election, with the role changes that reset the library's state on the way (a campaign, a vote, a win).
    cl.campaign(1);
    assert_eq!(cl.leader(), Some(1));
    cl.propose(1, b"a").expect("leader accepts");
    // A follower drops a proposal (forwarding is off): the call still returns and the profile still holds.
    let _ = cl.propose(2, b"x");

    // The asynchronous lifecycle on the leader from here on.
    cl.asynchronous.insert(1);
    let n = cl.nodes.get_mut(&1).expect("node");
    call!(cl.cov, n, "propose", propose(Vec::new(), b"b".to_vec())).expect("propose");
    cl.settle();

    // Membership: a change that is not applied yet is not a joint state; then an explicit joint change, and the helper.
    let n = cl.nodes.get_mut(&1).expect("node");
    call!(cl.cov, n, "ping", ping()).expect("ping");
    cl.propose_conf(
        1,
        explicit(vec![
            single(ConfChangeType::AddLearnerNode, 4),
            single(ConfChangeType::AddLearnerNode, 5),
        ]),
    )
    .expect("enter");
    assert_eq!(cl.leave(1), JointLeave::NotJoint, "not applied yet");
    cl.settle();
    assert_eq!(cl.voters_outgoing(1), [1, 2, 3], "joint, explicit");
    assert_eq!(cl.leave(2), JointLeave::NotLeader);
    assert_eq!(cl.leave(1), JointLeave::Proposed);
    assert_eq!(cl.leave(1), JointLeave::ChangePending, "not twice");
    cl.settle();
    assert!(cl.voters_outgoing(1).is_empty(), "left");
    assert_eq!(cl.leave(1), JointLeave::NotJoint);

    // Reads, transfers, reports, snapshot requests.
    let n = cl.nodes.get_mut(&1).expect("node");
    call!(cl.cov, n, "read_index", read_index(b"r".to_vec())).expect("read index");
    cl.settle();
    let n = cl.nodes.get_mut(&1).expect("node");
    call!(cl.cov, n, "report_unreachable", report_unreachable(3)).expect("report");
    call!(
        cl.cov,
        n,
        "report_snapshot",
        report_snapshot(3, SnapshotStatus::Failure)
    )
    .expect("report");
    cl.settle();

    // A fetch the store answered `LogTemporarilyUnavailable`, resumed by `on_entries_fetched`.
    cl.cut.insert(3);
    cl.propose(1, b"c").expect("propose");
    cl.propose(1, b"d").expect("propose");
    cl.cut.clear();
    cl.stores[&1].set_log_unavailable(true);
    cl.tick_all(6);
    let fetches = cl.stores[&1].take_fetches();
    assert!(
        !fetches.is_empty(),
        "the store asked the leader to come back"
    );
    cl.stores[&1].set_log_unavailable(false);
    for ctx in fetches {
        let n = cl.nodes.get_mut(&1).expect("node");
        call!(cl.cov, n, "on_entries_fetched", on_entries_fetched(ctx))
            .expect("on_entries_fetched");
    }
    cl.settle();

    // A leader transfer: the old leader steps down and the new one leads (several resets on both).
    let n = cl.nodes.get_mut(&1).expect("node");
    call!(cl.cov, n, "transfer_leader", transfer_leader(2)).expect("transfer");
    cl.settle();
    assert_eq!(cl.leader(), Some(2));
    cl.tick_all(12);

    // A follower asks for a snapshot (the leader's store has none ready and says so).
    let n = cl.nodes.get_mut(&3).expect("node");
    let _ = call!(cl.cov, n, "request_snapshot", request_snapshot());
    cl.settle();

    // The profile holds on every node after all of it.
    for (id, n) in &cl.nodes {
        check(n, &format!("the run (node {id})"));
    }

    // Every public method of the seam was driven.
    let public = public_methods();
    let driven: BTreeSet<String> = cl.cov.iter().map(|s| (*s).to_owned()).collect();
    let missing: Vec<&String> = public.difference(&driven).collect();
    assert!(
        missing.is_empty(),
        "public methods of the seam this test never called: {missing:?}"
    );
    assert!(
        public.len() >= 25,
        "the source scan found the methods: {public:?}"
    );
}

// obligation: I-rep-2
#[test]
fn a_ready_outstanding_refuses_every_call_the_library_forbids_until_it_is_advanced() {
    let mut cl = Cl::new(&[1, 2, 3], 3);
    cl.campaign(1);
    let store = cl.stores[&1].clone();
    let n = cl.node(1);
    n.propose(Vec::new(), b"x".to_vec()).expect("propose");
    let mut rd = n.ready().expect("ready");
    store
        .append(&rd.take_entries())
        .expect("the entries are written");
    assert!(matches!(n.ready(), Err(CallError::ReadyOutstanding)));
    assert!(matches!(n.tick(), Err(CallError::ReadyOutstanding)));
    assert!(matches!(n.campaign(), Err(CallError::ReadyOutstanding)));
    assert!(matches!(
        n.propose(Vec::new(), b"y".to_vec()),
        Err(CallError::ReadyOutstanding)
    ));
    assert!(matches!(
        n.propose_conf_change(Vec::new(), cc(vec![])),
        Err(CallError::ReadyOutstanding)
    ));
    assert!(matches!(
        n.step(Message::default()),
        Err(CallError::ReadyOutstanding)
    ));
    assert!(matches!(n.ping(), Err(CallError::ReadyOutstanding)));
    assert!(matches!(
        n.read_index(Vec::new()),
        Err(CallError::ReadyOutstanding)
    ));
    assert!(matches!(
        n.transfer_leader(2),
        Err(CallError::ReadyOutstanding)
    ));
    assert!(matches!(
        n.report_unreachable(2),
        Err(CallError::ReadyOutstanding)
    ));
    assert!(matches!(
        n.report_snapshot(2, SnapshotStatus::Finish),
        Err(CallError::ReadyOutstanding)
    ));
    assert!(matches!(
        n.request_snapshot(),
        Err(CallError::ReadyOutstanding)
    ));
    assert!(matches!(
        n.leave_joint_if_stuck(),
        Err(CallError::ReadyOutstanding)
    ));
    check(n, "refused calls");

    // Completing the Ready (here asynchronously) frees the node, and a message the library refuses is the library's
    // answer, not the seam's.
    n.advance_append_async(rd);
    assert!(n.tick().is_ok());
    check(n, "advance_append_async and a tick");
    assert!(matches!(
        n.step(Message::default()),
        Err(CallError::Raft(_))
    ));
}

// obligation: I-rep-2
#[test]
fn an_explicit_joint_state_survives_a_change_of_leader_and_the_seam_helper_leaves_it() {
    let mut cl = Cl::new(&[1, 2, 3], 11);
    cl.campaign(1);
    assert_eq!(cl.leader(), Some(1));
    cl.propose_conf(
        1,
        explicit(vec![
            single(ConfChangeType::AddLearnerNode, 4),
            single(ConfChangeType::AddLearnerNode, 5),
        ]),
    )
    .expect("enter");
    cl.settle();
    cl.tick_all(80);
    for id in [1u64, 2, 3] {
        assert_eq!(
            cl.voters_outgoing(id),
            [1, 2, 3],
            "node {id}: explicit means the controller leaves, and without it the cluster stays joint"
        );
    }

    // The leader is cut off and another is elected; the joint state stays, nothing leaves it.
    cl.cut.insert(1);
    cl.tick_all(40);
    let x = cl.leader().expect("a leader among the connected nodes");
    assert_ne!(x, 1);
    assert_eq!(
        cl.voters_outgoing(x),
        [1, 2, 3],
        "still joint under the new leader"
    );

    // The controller's helper: only the leader proposes, once, and the change then applies.
    let follower = if x == 2 { 3 } else { 2 };
    assert_eq!(cl.leave(follower), JointLeave::NotLeader);
    assert_eq!(cl.leave(x), JointLeave::Proposed);
    assert_eq!(cl.leave(x), JointLeave::ChangePending);
    cl.settle();
    cl.tick_all(5);
    assert!(cl.voters_outgoing(x).is_empty());
    assert!(cl.voters_outgoing(follower).is_empty());
    cl.cut.clear();
    cl.tick_all(40);
    for id in [1u64, 2, 3] {
        assert!(cl.voters_outgoing(id).is_empty(), "node {id} left");
    }
    assert_eq!(cl.leave(x), JointLeave::NotJoint);
}

// obligation: I-rep-2
#[test]
fn an_automatic_leave_in_flight_is_not_proposed_twice_by_the_seam_helper() {
    let mut cl = Cl::new(&[1, 2, 3], 12);
    cl.campaign(1);
    cl.propose_conf(
        1,
        cc(vec![
            single(ConfChangeType::AddLearnerNode, 4),
            single(ConfChangeType::AddLearnerNode, 5),
        ]),
    )
    .expect("enter with auto_leave");
    cl.settle();
    // The leader applied the change and, with auto_leave, appended the leave itself; it is not broadcast until the next
    // heartbeat round.
    assert_eq!(cl.voters_outgoing(1), [1, 2, 3]);
    assert_eq!(cl.leave(1), JointLeave::ChangePending);
    cl.tick_all(6);
    for id in [1u64, 2, 3] {
        assert!(cl.voters_outgoing(id).is_empty(), "node {id} left");
    }
    assert_eq!(cl.leave(1), JointLeave::NotJoint);
    assert_eq!(cl.leave(2), JointLeave::NotJoint);
}

// obligation: I-rep-2
#[test]
fn an_injected_auto_leave_joint_state_stays_until_the_seam_helper_proposes_the_leave() {
    // The state the `TODO` of `Raft::commit_apply_internal` describes, injected because the pinned library never
    // produces it (finding F4): every node applied an `auto_leave` enter-joint change, no leave is in any log and no
    // change is in flight, and the leader's applied index is already past the `pending_conf_index` that would make it
    // append the leave on its next apply.
    let mut cl = Cl::new(&[1, 2, 3], 13);
    cl.campaign(1);
    assert_eq!(cl.leader(), Some(1));
    let enter = cc(vec![
        single(ConfChangeType::AddLearnerNode, 4),
        single(ConfChangeType::AddLearnerNode, 5),
    ]);
    for id in [1u64, 2, 3] {
        let n = cl.nodes.get_mut(&id).expect("node");
        call!(cl.cov, n, "apply_conf_change", apply_conf_change(&enter)).expect("apply");
        assert!(n.raw().raft.prs().conf().to_conf_state().auto_leave);
        assert_eq!(cl.voters_outgoing(id), [1, 2, 3]);
    }

    // Without the controller nothing leaves it, however long the cluster runs.
    cl.tick_all(80);
    for id in [1u64, 2, 3] {
        assert_eq!(
            cl.voters_outgoing(id),
            [1, 2, 3],
            "node {id} is still joint"
        );
    }

    // The seam's helper detects it on the leader (and only there) and the leave closes it, once.
    assert_eq!(cl.leave(2), JointLeave::NotLeader);
    assert_eq!(cl.leave(1), JointLeave::Proposed);
    assert_eq!(cl.leave(1), JointLeave::ChangePending);
    cl.settle();
    cl.tick_all(6);
    for id in [1u64, 2, 3] {
        assert!(cl.voters_outgoing(id).is_empty(), "node {id} left");
    }
    assert_eq!(cl.leave(1), JointLeave::NotJoint);
}
