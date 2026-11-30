//! The audit's cluster harness: raft-rs nodes over `AuditStorage`, a message queue with directed drops, and a
//! synchronous ready loop that follows the documented order (send `messages`, persist, send `persisted_messages`,
//! apply, advance). Every test of `audit_*.rs` and `seam.rs` builds on it; none of it is product code.

#![allow(dead_code)]
#![allow(unexpected_cfgs)]

pub mod construct;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use raft::eraftpb::{
    ConfChangeSingle, ConfChangeType, ConfChangeV2, ConfState, Entry, EntryType, HardState,
    Message, MessageType, Snapshot,
};
use raft::protocompat::PbMessageExt;
use raft::{Config, RawNode, ReadOnlyOption, ReadState, StateRole};
use sp_replica::audit_storage::AuditStorage;

pub use construct::new_node;

/// A message filter of a `Net`: it may change the message, and `false` drops it.
pub type Filter = Box<dyn FnMut(&mut Message) -> bool>;

/// The restart state of one node: its id, its log as `(index, term)` pairs and its hard state.
pub type NodeState<'a> = (u64, &'a [(u64, u64)], HardState);

/// The audited profile of the adapter (`docs/support/raft-audit.md`, claim 10).
pub fn cfg(id: u64) -> Config {
    Config {
        id,
        election_tick: 10,
        heartbeat_tick: 2,
        max_size_per_msg: 1 << 20,
        max_inflight_msgs: 256,
        check_quorum: true,
        pre_vote: true,
        read_only_option: ReadOnlyOption::Safe,
        skip_bcast_commit: false,
        batch_append: false,
        max_uncommitted_size: 64 << 20,
        max_committed_size_per_ready: 1 << 20,
        #[cfg(not(raft070))]
        max_apply_unpersisted_log_limit: 0,
        #[cfg(not(raft070))]
        disable_proposal_forwarding: true,
        ..Config::default()
    }
}

pub fn ent(index: u64, term: u64) -> Entry {
    Entry {
        index,
        term,
        ..Entry::default()
    }
}

pub fn ent_data(index: u64, term: u64, data: &[u8]) -> Entry {
    Entry {
        index,
        term,
        data: data.to_vec(),
        ..Entry::default()
    }
}

pub fn msg(ty: MessageType, from: u64, to: u64, term: u64) -> Message {
    let mut m = Message {
        from,
        to,
        term,
        ..Message::default()
    };
    m.set_msg_type(ty);
    m
}

pub fn single(ty: ConfChangeType, node_id: u64) -> ConfChangeSingle {
    let mut s = ConfChangeSingle {
        node_id,
        ..ConfChangeSingle::default()
    };
    s.set_change_type(ty);
    s
}

pub fn cc(changes: Vec<ConfChangeSingle>) -> ConfChangeV2 {
    ConfChangeV2 {
        changes,
        ..ConfChangeV2::default()
    }
}

/// One node of the harness.
pub struct Node {
    pub id: u64,
    pub raw: RawNode<AuditStorage>,
    pub store: AuditStorage,
    pub draws: sp_replica_draws::DrawLog,
    /// Every entry handed to the applier and applied, in order.
    pub applied: Vec<Entry>,
    pub read_states: Vec<ReadState>,
    /// The configuration after each applied conf change.
    pub conf_states: Vec<ConfState>,
    pub snapshots: Vec<Snapshot>,
    /// With `hold_apply` set, committed entries wait in `unapplied` and `advance_append` is used.
    pub hold_apply: bool,
    /// A manual node is skipped by `Net::settle`: the test drives its ready loop itself.
    pub manual: bool,
    pub unapplied: Vec<Entry>,
}

/// The type of a node's draw log: the pinned crate's, or a unit stand-in for the baseline run against 0.7.0.
pub mod sp_replica_draws {
    #[cfg(not(raft070))]
    pub use sp_replica::seam::DrawLog;

    #[cfg(raft070)]
    #[derive(Clone, Default)]
    pub struct DrawLog;
}

impl Node {
    pub fn role(&self) -> StateRole {
        self.raw.raft.state
    }

    pub fn term(&self) -> u64 {
        self.raw.raft.term
    }

    pub fn committed(&self) -> u64 {
        self.raw.raft.raft_log.committed
    }

    pub fn persisted(&self) -> u64 {
        self.raw.raft.raft_log.persisted
    }

    pub fn last_index(&self) -> u64 {
        self.raw.raft.raft_log.last_index()
    }

    pub fn conf_state(&self) -> ConfState {
        self.raw.raft.prs().conf().to_conf_state()
    }

    /// Applies committed entries at the applier: conf changes reach the library here and only here.
    pub fn apply(&mut self, ents: Vec<Entry>) {
        for e in ents {
            match e.get_entry_type() {
                EntryType::EntryConfChange => {
                    let mut c = raft::eraftpb::ConfChange::default();
                    c.merge_from_bytes(&e.data).expect("decode conf change");
                    let cs = self.raw.apply_conf_change(&c).expect("apply conf change");
                    self.store.set_conf_state(cs.clone());
                    self.conf_states.push(cs);
                }
                EntryType::EntryConfChangeV2 => {
                    let mut c = ConfChangeV2::default();
                    c.merge_from_bytes(&e.data).expect("decode conf change v2");
                    let cs = self
                        .raw
                        .apply_conf_change(&c)
                        .expect("apply conf change v2");
                    self.store.set_conf_state(cs.clone());
                    self.conf_states.push(cs);
                }
                EntryType::EntryNormal => {}
            }
            self.store.note_committed(e.index);
            self.applied.push(e);
        }
    }

    /// Applies what `hold_apply` kept back and tells the library.
    pub fn release_apply(&mut self) {
        let held = std::mem::take(&mut self.unapplied);
        if let Some(last) = held.last().map(|e| e.index) {
            self.apply(held);
            self.raw.advance_apply_to(last);
        }
    }

    /// One tick; storage calls it makes are logged under the scope `tick`.
    pub fn tick(&mut self) -> bool {
        self.store.set_scope("tick");
        let r = self.raw.tick();
        self.store.set_scope("other");
        r
    }

    /// One step of a peer message; storage calls are logged under `step`.
    pub fn step(&mut self, m: Message) -> raft::Result<()> {
        self.store.set_scope("step");
        let r = self.raw.step(m);
        self.store.set_scope("other");
        r
    }

    /// A proposal; storage calls are logged under `step` (a proposal is a step of `MsgPropose`).
    pub fn propose(&mut self, data: &[u8]) -> raft::Result<()> {
        self.store.set_scope("step");
        let r = self.raw.propose(vec![], data.to_vec());
        self.store.set_scope("other");
        r
    }

    /// `has_ready` with its storage calls logged under `ready`.
    pub fn has_ready(&mut self) -> bool {
        self.store.set_scope("ready");
        let r = self.raw.has_ready();
        self.store.set_scope("other");
        r
    }

    /// The whole ready loop, synchronously: the order of the documented contract. Returns the messages to send.
    pub fn process(&mut self) -> Vec<Message> {
        if self.manual {
            return Vec::new();
        }
        self.run()
    }

    /// `process`, whether or not the node is manual: the test chooses when the node's ready loop runs.
    pub fn run(&mut self) -> Vec<Message> {
        let mut out = Vec::new();
        while self.has_ready() {
            self.store.set_scope("ready");
            let mut rd = self.raw.ready();
            self.store.set_scope("other");
            out.extend(rd.take_messages());
            self.read_states.extend(rd.take_read_states());
            if !rd.snapshot().is_empty() {
                let snap = rd.snapshot().clone();
                self.store.apply_snapshot(&snap).expect("install snapshot");
                self.snapshots.push(snap);
            }
            let ents = rd.take_entries();
            if !ents.is_empty() {
                self.store.append(&ents).expect("append");
            }
            if let Some(hs) = rd.hs() {
                self.store.set_hard_state(hs.clone());
            }
            out.extend(rd.take_persisted_messages());
            let committed = rd.take_committed_entries();
            if self.hold_apply {
                self.unapplied.extend(committed);
                self.store.set_scope("advance");
                let mut light = self.raw.advance_append(rd);
                self.store.set_scope("other");
                out.extend(light.take_messages());
                self.unapplied.extend(light.take_committed_entries());
            } else {
                self.apply(committed);
                self.store.set_scope("advance");
                let mut light = self.raw.advance(rd);
                self.store.set_scope("other");
                out.extend(light.take_messages());
                let more = light.take_committed_entries();
                self.apply(more);
                self.store.set_scope("advance");
                self.raw.advance_apply();
                self.store.set_scope("other");
            }
        }
        out
    }
}

/// A set of nodes and the messages between them.
pub struct Net {
    pub nodes: BTreeMap<u64, Node>,
    pub inflight: VecDeque<Message>,
    /// Directed links that drop everything: `(from, to)`.
    pub dropped: BTreeSet<(u64, u64)>,
    /// Message types that are dropped on every link.
    pub drop_types: BTreeSet<MessageType>,
    /// Called on every message about to be delivered, after the drop rules: it may change the message, and a `false`
    /// drops it.
    pub filter: Option<Filter>,
    pub trace: Vec<String>,
    /// `(from, to, type, entry count)` of every delivered message, in order.
    pub log: Vec<(u64, u64, MessageType, usize)>,
    /// Every `MsgSnapshot` delivered.
    pub snapshot_msgs: Vec<Message>,
    pub ticks: u64,
}

impl Net {
    /// Voters `ids`, every node seeded from `seed`.
    pub fn new(ids: &[u64], seed: u64) -> Net {
        Net::with_config(ids, seed, |_| {})
    }

    pub fn with_config(ids: &[u64], seed: u64, tweak: impl Fn(&mut Config)) -> Net {
        let mut nodes = BTreeMap::new();
        for &id in ids {
            let mut c = cfg(id);
            tweak(&mut c);
            let store = AuditStorage::new(ids);
            let (raw, draws) = new_node(&c, store.clone(), 1, seed);
            nodes.insert(
                id,
                Node {
                    id,
                    raw,
                    store,
                    draws,
                    applied: Vec::new(),
                    read_states: Vec::new(),
                    conf_states: Vec::new(),
                    snapshots: Vec::new(),
                    hold_apply: false,
                    manual: false,
                    unapplied: Vec::new(),
                },
            );
        }
        Net {
            nodes,
            inflight: VecDeque::new(),
            dropped: BTreeSet::new(),
            drop_types: BTreeSet::new(),
            filter: None,
            trace: Vec::new(),
            log: Vec::new(),
            snapshot_msgs: Vec::new(),
            ticks: 0,
        }
    }

    /// Nodes that restarted on stores holding `states` (`(id, log as (index, term) pairs, hard state)`), over the voters
    /// `ids`: everything committed was applied before the stop.
    pub fn from_states(ids: &[u64], states: &[NodeState<'_>], seed: u64) -> Net {
        let mut net = Net::new(ids, seed);
        net.nodes.clear();
        for (id, log, hard) in states {
            let store = AuditStorage::new(ids);
            let ents: Vec<Entry> = log.iter().map(|&(i, t)| ent(i, t)).collect();
            store.append(&ents).expect("preload");
            store.set_hard_state(hard.clone());
            store.note_committed(hard.commit);
            let mut config = cfg(*id);
            config.applied = hard.commit;
            let (raw, draws) = new_node(&config, store.clone(), 1, seed);
            net.nodes.insert(
                *id,
                Node {
                    id: *id,
                    raw,
                    store,
                    draws,
                    applied: Vec::new(),
                    read_states: Vec::new(),
                    conf_states: Vec::new(),
                    snapshots: Vec::new(),
                    hold_apply: false,
                    manual: false,
                    unapplied: Vec::new(),
                },
            );
        }
        net
    }

    pub fn node(&mut self, id: u64) -> &mut Node {
        self.nodes.get_mut(&id).expect("node")
    }

    pub fn isolate(&mut self, id: u64) {
        let ids: Vec<u64> = self.nodes.keys().copied().collect();
        for other in ids {
            if other != id {
                self.dropped.insert((id, other));
                self.dropped.insert((other, id));
            }
        }
    }

    pub fn heal(&mut self) {
        self.dropped.clear();
    }

    pub fn cut(&mut self, from: u64, to: u64) {
        self.dropped.insert((from, to));
    }

    pub fn send(&mut self, msgs: Vec<Message>) {
        self.inflight.extend(msgs);
    }

    /// Runs the ready loop of every node and delivers messages until nothing moves.
    pub fn settle(&mut self) {
        for _ in 0..100_000 {
            let mut moved = false;
            let ids: Vec<u64> = self.nodes.keys().copied().collect();
            for id in ids {
                let out = self.node(id).process();
                if !out.is_empty() {
                    moved = true;
                    self.send(out);
                }
            }
            while let Some(m) = self.inflight.pop_front() {
                moved = true;
                self.deliver(m);
            }
            if !moved {
                return;
            }
        }
        panic!("the cluster does not settle");
    }

    fn deliver(&mut self, mut m: Message) {
        let line = format!(
            "t{} {}->{} {:?} term={} idx={} lt={} commit={} rej={} n={}",
            self.ticks,
            m.from,
            m.to,
            m.get_msg_type(),
            m.term,
            m.index,
            m.log_term,
            m.commit,
            m.reject,
            m.entries.len()
        );
        if self.dropped.contains(&(m.from, m.to))
            || self.drop_types.contains(&m.get_msg_type())
            || !self.nodes.contains_key(&m.to)
            || self.filter.as_mut().is_some_and(|f| !f(&mut m))
        {
            self.trace.push(format!("{line} DROPPED"));
            return;
        }
        self.trace.push(line);
        self.log
            .push((m.from, m.to, m.get_msg_type(), m.entries.len()));
        if m.get_msg_type() == MessageType::MsgSnapshot {
            self.snapshot_msgs.push(m.clone());
        }
        let to = m.to;
        let _ = self.node(to).step(m);
    }

    /// One tick of every node, then settle.
    pub fn tick_all(&mut self, n: usize) {
        for _ in 0..n {
            self.ticks += 1;
            let ids: Vec<u64> = self.nodes.keys().copied().collect();
            for id in ids {
                self.node(id).tick();
            }
            self.settle();
        }
    }

    /// One tick of the named node only, then settle.
    pub fn tick_node(&mut self, id: u64, n: usize) {
        for _ in 0..n {
            self.ticks += 1;
            self.node(id).tick();
            self.settle();
        }
    }

    /// `id` campaigns now (a `MsgHup`), and the cluster settles.
    pub fn campaign(&mut self, id: u64) {
        self.node(id).raw.campaign().expect("campaign");
        self.settle();
    }

    /// The node that currently believes itself leader, if exactly one does.
    pub fn leader(&self) -> Option<u64> {
        let mut leaders = self
            .nodes
            .values()
            .filter(|n| n.raw.raft.state == StateRole::Leader)
            .map(|n| n.id);
        let first = leaders.next()?;
        leaders.next().is_none().then_some(first)
    }

    pub fn propose(&mut self, id: u64, data: &[u8]) -> raft::Result<()> {
        let r = self.node(id).propose(data);
        self.settle();
        r
    }

    /// Elects `id` by campaigning (pre-vote and vote rounds) and returns its term.
    pub fn elect(&mut self, id: u64) -> u64 {
        self.campaign(id);
        assert_eq!(self.node(id).role(), StateRole::Leader, "{id} must win");
        self.node(id).term()
    }
}

/// The messages of a `Ready` by bucket: `(messages, persisted_messages)` types.
pub fn types(msgs: &[Message]) -> Vec<MessageType> {
    msgs.iter().map(Message::get_msg_type).collect()
}

pub fn hs(term: u64, vote: u64, commit: u64) -> HardState {
    HardState { term, vote, commit }
}

/// A node on a store that already holds `log` (`(index, term)` pairs) and `hard`, outside any `Net`.
pub fn standalone(
    id: u64,
    voters: &[u64],
    log: &[(u64, u64)],
    hard: HardState,
) -> (
    RawNode<AuditStorage>,
    AuditStorage,
    sp_replica_draws::DrawLog,
) {
    standalone_with(cfg(id), voters, log, hard)
}

pub fn standalone_with(
    mut config: Config,
    voters: &[u64],
    log: &[(u64, u64)],
    hard: HardState,
) -> (
    RawNode<AuditStorage>,
    AuditStorage,
    sp_replica_draws::DrawLog,
) {
    let store = AuditStorage::new(voters);
    let ents: Vec<Entry> = log.iter().map(|&(i, t)| ent(i, t)).collect();
    store.append(&ents).expect("preload");
    store.set_hard_state(hard.clone());
    store.note_committed(hard.commit);
    // A restart: everything committed was applied before the stop, so it is not delivered again.
    config.applied = hard.commit;
    let (raw, draws) = new_node(&config, store.clone(), 1, config.id);
    (raw, store, draws)
}

/// Runs the documented ready loop of a node that is not in a `Net`; returns every message it produced.
pub fn flush(raw: &mut RawNode<AuditStorage>, store: &AuditStorage) -> Vec<Message> {
    let mut out = Vec::new();
    while raw.has_ready() {
        out.extend(flush_one(raw, store).1);
    }
    out
}

/// Takes one `Ready`, records its shape, completes it in the documented order and returns the messages it produced.
pub fn flush_one(
    raw: &mut RawNode<AuditStorage>,
    store: &AuditStorage,
) -> (ReadyShape, Vec<Message>) {
    let before = store.hard_state_now();
    let mut out = Vec::new();
    let mut rd = raw.ready();
    let s = shape(&rd, &before);
    out.extend(rd.take_messages());
    let ents = rd.take_entries();
    if !ents.is_empty() {
        store.append(&ents).expect("append");
    }
    if let Some(h) = rd.hs() {
        store.set_hard_state(h.clone());
    }
    out.extend(rd.take_persisted_messages());
    if let Some(last) = rd.take_committed_entries().last() {
        store.note_committed(last.index);
    }
    let mut light = raw.advance(rd);
    out.extend(light.take_messages());
    if let Some(last) = light.take_committed_entries().last() {
        store.note_committed(last.index);
    }
    raw.advance_apply();
    (s, out)
}

/// A message from a peer, in the shape the library expects (entries and the fields of a leader's append).
pub fn append(
    from: u64,
    to: u64,
    term: u64,
    prev: (u64, u64),
    entries: Vec<Entry>,
    commit: u64,
) -> Message {
    let mut m = msg(MessageType::MsgAppend, from, to, term);
    m.index = prev.0;
    m.log_term = prev.1;
    m.entries = entries;
    m.commit = commit;
    m
}

/// The shape of a `Ready`: what the truth table of the audit records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadyShape {
    pub number: u64,
    pub hs: HsDelta,
    pub must_sync: bool,
    pub entries: usize,
    pub committed: usize,
    pub messages: Vec<MessageType>,
    pub persisted: Vec<MessageType>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HsDelta {
    None,
    CommitOnly,
    TermOrVote,
}

pub fn shape(rd: &raft::Ready, before: &HardState) -> ReadyShape {
    let hs = match rd.hs() {
        None => HsDelta::None,
        Some(h) if h.term != before.term || h.vote != before.vote => HsDelta::TermOrVote,
        Some(_) => HsDelta::CommitOnly,
    };
    ReadyShape {
        number: rd.number(),
        hs,
        must_sync: rd.must_sync(),
        entries: rd.entries().len(),
        committed: rd.committed_entries().len(),
        messages: types(rd.messages()),
        persisted: types(rd.persisted_messages()),
    }
}
