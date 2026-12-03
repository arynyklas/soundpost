//! Multi-voter hung-disk watchdog and latched-domain readiness simulation suite
//! (`plan2` Task 2.22; `D7.1-16`, `D7.1-29`, R-27, R-31, R-42).
//!
//! Suite: `readiness-sim` (registered in `docs/obligations/suites.md`).

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;

use raft::StateRole;
use raft::eraftpb::{Entry, Message, MessageType};
use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch, Scope};
use sp_model::{
    Id, NormalizedBatch, Outcome, Payload, QuotaConsumption, Receipt, Record, RouteSlot, Signal,
    Value, hash_canonical,
};
use sp_replica::engine::{
    DiskOpKind, DomainName, GroupIoWork, GroupOutEvent, Readiness, ReplicatedGroup,
    ReplicatedGroupConfig, ReplicatedNode, StepOutput, UnreadyReason, WatchdogConfig, WatchdogOpId,
};
use sp_replica::node::TICK_INTERVAL;
use sp_replica::seam::RngTimeouts;
use sp_sim::{Clock, DiskConfig, Seed, SimClock, SimDisk, Suite, Wall, World, sim};
use sp_storage::receipt::ReceiptRequest;
use sp_storage::sim_suite::{Probe, ProbeState, SharedDisk, SimDiskHandle};
use sp_storage::store::SharedCrash;
use sp_storage::view::{AuthorityCell, AuthorityView, AuthorityWatermark};
use sp_storage::wal::WalAction;

const READINESS_SIM_SUITE: &str = "readiness-sim";
const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;

fn id(tag: u8, n: u64) -> Id {
    let mut b = [0u8; 16];
    b[0] = tag;
    b[8..16].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(b).expect("nonzero id")
}

fn slot(n: u16) -> RouteSlot {
    RouteSlot::new(n).expect("valid slot")
}

fn shared_disk(seed: u64) -> SharedDisk<SimDisk> {
    SharedDisk::new(SimDisk::standalone(
        DiskConfig {
            sector_size: 512,
            ..DiskConfig::default()
        },
        Seed(seed),
    ))
}

fn scope_for(org: Id, project: Id, source: Id) -> Scope {
    issue_scope(
        org,
        source,
        PolicyEpoch::new(1),
        &[
            (project, Permission::TelemetryIngest),
            (project, Permission::TelemetryRead),
        ],
        &[],
    )
}

fn make_batch(
    org: Id,
    project: Id,
    source: Id,
    producer: Id,
    s: RouteSlot,
    batch_no: u64,
) -> NormalizedBatch {
    let mut owner_key = Vec::new();
    for nonce in 0u64..100_000 {
        owner_key = format!("rd-{}-{batch_no}-{nonce}", s.get()).into_bytes();
        if RouteSlot::owner(&org, &project, Signal::Metric, &owner_key) == s {
            break;
        }
    }
    let rec = Record {
        kind: Signal::Metric,
        owner_key,
        time_ns: (batch_no as i64) * 1000,
        admitted_ns: ADMITTED_NS,
        retain_until_ns: RETAIN_NS,
        payload: Payload::Sample(Value::Count(batch_no)),
    };
    let records = vec![rec];
    let res_id = id(0xA2, batch_no);
    let batch_id = id(0xB2, batch_no);
    let consumption = QuotaConsumption::for_records(res_id, &records);
    let hash = hash_canonical(format!("{{\"rd\":{batch_no},\"s\":{}}}", s.get()).as_bytes())
        .expect("canonical hash");
    NormalizedBatch {
        org,
        project,
        source,
        producer,
        slot: s,
        batch: batch_id,
        hash,
        policy_epoch: 1,
        policy_hash: [0x44; 32],
        source_class: 1,
        consumption,
        admitted_ns: ADMITTED_NS,
        dedup_until_ns: ADMITTED_NS + DEDUP_NS,
        records,
    }
}

fn io_kind(work: &GroupIoWork) -> DiskOpKind {
    match work {
        GroupIoWork::Wal(WalAction::Write { .. } | WalAction::WriteFrontier { .. }) => {
            DiskOpKind::Write
        }
        GroupIoWork::Wal(
            WalAction::Sync { .. } | WalAction::SyncFrontier { .. } | WalAction::Rotate { .. },
        )
        | GroupIoWork::Meta { .. }
        | GroupIoWork::Cut(_) => DiskOpKind::Sync,
    }
}

struct PendingDiskOp {
    op_id: WatchdogOpId,
    work: GroupIoWork,
}

struct NodeRig {
    node: ReplicatedNode<SimDiskHandle>,
    disks: BTreeMap<RouteSlot, SharedDisk<SimDisk>>,
    dirs: BTreeMap<RouteSlot, String>,
    pending_io: BTreeMap<RouteSlot, VecDeque<PendingDiskOp>>,
    stalled: BTreeMap<RouteSlot, bool>,
    replies: BTreeMap<RouteSlot, Vec<(u64, Outcome<Receipt>)>>,
    sent_log: BTreeMap<RouteSlot, Vec<MessageType>>,
}

struct MultiSlotCluster {
    slots: Vec<RouteSlot>,
    voters: Vec<u64>,
    nodes: BTreeMap<u64, NodeRig>,
    clock: Arc<SimClock>,
    net: VecDeque<(RouteSlot, u64, u64, Message)>,
    next_token: u64,
}

impl MultiSlotCluster {
    fn new(
        seed: u64,
        slots: &[RouteSlot],
        watchdog_timeout: Duration,
    ) -> Result<MultiSlotCluster, String> {
        let voters = vec![1, 2, 3];
        let clock = Arc::new(SimClock::new(Wall::from_nanos(ADMITTED_NS)));
        let authority = Arc::new(AuthorityCell::with_view(AuthorityView {
            watermark: AuthorityWatermark {
                control_group: id(0xC0, 1),
                term: 1,
                applied_index: 1,
            },
            org_epochs: BTreeMap::new(),
            closing_orgs: BTreeSet::new(),
            closing_projects: BTreeSet::new(),
        }));

        let mut nodes = BTreeMap::new();
        let mut net = VecDeque::new();
        for &vid in &voters {
            let mut rnode = ReplicatedNode::with_watchdog(
                vid,
                authority.clone(),
                WatchdogConfig::new(watchdog_timeout),
            );
            let mut disks = BTreeMap::new();
            let mut dirs = BTreeMap::new();
            let mut pending_io = BTreeMap::new();
            let mut stalled = BTreeMap::new();
            let mut replies = BTreeMap::new();
            let mut sent_log = BTreeMap::new();

            for &s in slots {
                let dseed = seed ^ (vid * 0x9E37_79B9) ^ ((u64::from(s.get()) + 1) * 0x517C_C1B7);
                let disk = shared_disk(dseed);
                let dir = format!("n{vid}/g{:02}", s.get());
                let cfg = ReplicatedGroupConfig {
                    slot: s,
                    raft_id: vid,
                    voters: voters.clone(),
                    incarnation: 1,
                    owner_generation: 1,
                    segment_bytes: 16 * 512,
                    cut_every: u64::MAX,
                    domain_name: dir.clone(),
                    acknowledge: false,
                };
                let timeouts = Box::new(RngTimeouts::new(
                    Seed(dseed).fork(&format!("rd-n{vid}-s{}", s.get())).rng(),
                ));
                let (rg, init_out) = ReplicatedGroup::open(
                    Probe::new(disk.clone(), ProbeState::new()),
                    &dir,
                    &cfg,
                    Some(authority.clone()),
                    timeouts,
                    SharedCrash::none(),
                )
                .map_err(|e| format!("open voter {vid} slot {}: {e:?}", s.get()))?;

                rnode.insert_group(rg);
                disks.insert(s, disk);
                dirs.insert(s, dir);
                let mut q = VecDeque::new();
                let now_ns = clock.now_mono().as_nanos();
                for work in init_out.io {
                    let op_id = rnode.begin_disk_op(DomainName::slot(s), io_kind(&work), now_ns);
                    q.push_back(PendingDiskOp { op_id, work });
                }
                for ev in init_out.events {
                    if let GroupOutEvent::Send { to, message } = ev {
                        net.push_back((s, vid, to, message));
                    }
                }
                pending_io.insert(s, q);
                stalled.insert(s, false);
                replies.insert(s, Vec::new());
                sent_log.insert(s, Vec::new());
            }

            nodes.insert(
                vid,
                NodeRig {
                    node: rnode,
                    disks,
                    dirs,
                    pending_io,
                    stalled,
                    replies,
                    sent_log,
                },
            );
        }

        Ok(MultiSlotCluster {
            slots: slots.to_vec(),
            voters,
            nodes,
            clock,
            net,
            next_token: 1,
        })
    }

    fn record_step(&mut self, vid: u64, s: RouteSlot, step: StepOutput) {
        let now_ns = self.clock.now_mono().as_nanos();
        let nr = self.nodes.get_mut(&vid).expect("node");
        for work in step.io {
            let op_id = nr
                .node
                .begin_disk_op(DomainName::slot(s), io_kind(&work), now_ns);
            nr.pending_io
                .get_mut(&s)
                .expect("slot io")
                .push_back(PendingDiskOp { op_id, work });
        }
        for ev in step.events {
            match ev {
                GroupOutEvent::Send { to, message } => {
                    nr.sent_log
                        .get_mut(&s)
                        .expect("sent log")
                        .push(message.get_msg_type());
                    self.net.push_back((s, vid, to, message));
                }
                GroupOutEvent::Reply { token, outcome } => {
                    nr.replies
                        .get_mut(&s)
                        .expect("replies")
                        .push((token, outcome));
                }
                _ => {}
            }
        }
    }

    fn set_stalled(&mut self, vid: u64, s: RouteSlot, on: bool) {
        *self
            .nodes
            .get_mut(&vid)
            .expect("node")
            .stalled
            .get_mut(&s)
            .expect("slot") = on;
    }

    fn poll_all_watchdogs(&mut self) {
        let now_ns = self.clock.now_mono().as_nanos();
        let vids: Vec<u64> = self.voters.clone();
        for vid in vids {
            let (_, outputs) = self
                .nodes
                .get_mut(&vid)
                .expect("node")
                .node
                .poll_watchdog_steps(now_ns);
            for (slot, step) in outputs {
                self.record_step(vid, slot, step);
            }
        }
    }

    fn drain_io_and_net(&mut self, max_rounds: usize) {
        for _ in 0..max_rounds {
            let mut progress = false;
            // 1. Execute non-stalled disk I/O, complete ONLY its matching WatchdogOpId BEFORE
            //    delivering the completion to the owner (matching production `Engine` order where
            //    `WatchdogGuard` drops right after disk I/O returns and before `LoopMsg` delivery).
            let vids: Vec<u64> = self.voters.clone();
            let slots: Vec<RouteSlot> = self.slots.clone();
            for vid in vids {
                for s in &slots {
                    let is_stalled = self.nodes[&vid].stalled[s];
                    if is_stalled {
                        continue;
                    }
                    let next = self
                        .nodes
                        .get_mut(&vid)
                        .expect("node")
                        .pending_io
                        .get_mut(s)
                        .expect("io")
                        .pop_front();
                    if let Some(op) = next {
                        progress = true;
                        let clk = self.clock.clone();
                        let now_ns = clk.now_mono().as_nanos();
                        let (wd_outputs, step) = {
                            let nr = self.nodes.get_mut(&vid).expect("node");
                            match op.work {
                                GroupIoWork::Wal(action) => {
                                    let completion = nr
                                        .node
                                        .group_mut(*s)
                                        .expect("group")
                                        .wal_mut()
                                        .execute(&action)
                                        .unwrap_or(sp_sim::Completion {
                                            id: action.id(),
                                            result: Err(sp_sim::DiskError::Latched),
                                        });
                                    let (_, wd_out) =
                                        nr.node.complete_disk_op_steps(op.op_id, now_ns);
                                    let step = nr
                                        .node
                                        .group_mut(*s)
                                        .expect("group")
                                        .on_wal_done(completion, Some(&*clk));
                                    (wd_out, step)
                                }
                                GroupIoWork::Meta { id, entries } => {
                                    let result = nr
                                        .node
                                        .group_mut(*s)
                                        .expect("group")
                                        .meta_mut()
                                        .apply(&entries);
                                    let (_, wd_out) =
                                        nr.node.complete_disk_op_steps(op.op_id, now_ns);
                                    let step = nr.node.group_mut(*s).expect("group").on_meta_done(
                                        id,
                                        result,
                                        Some(&*clk),
                                    );
                                    (wd_out, step)
                                }
                                GroupIoWork::Cut(limit) => {
                                    let result =
                                        nr.node.group_mut(*s).expect("group").meta_mut().cut(limit);
                                    let (_, wd_out) =
                                        nr.node.complete_disk_op_steps(op.op_id, now_ns);
                                    let step =
                                        nr.node.group_mut(*s).expect("group").on_cut_done(result);
                                    (wd_out, step)
                                }
                            }
                        };
                        for (wd_slot, wd_step) in wd_outputs {
                            self.record_step(vid, wd_slot, wd_step);
                        }
                        self.record_step(vid, *s, step);
                    }
                }
            }
            // 2. Deliver one round of peer messages.
            let mut delivered = 0usize;
            while delivered < 64 {
                let Some((s, _from, to, msg)) = self.net.pop_front() else {
                    break;
                };
                progress = true;
                delivered += 1;
                let clk = self.clock.clone();
                let step = self
                    .nodes
                    .get_mut(&to)
                    .expect("target")
                    .node
                    .group_mut(s)
                    .expect("group")
                    .on_message(msg, Some(&*clk));
                self.record_step(to, s, step);
            }
            if !progress {
                break;
            }
        }
    }

    fn step_tick(&mut self) {
        self.clock
            .advance_to(self.clock.now_mono().plus(TICK_INTERVAL));
        self.poll_all_watchdogs();
        let vids: Vec<u64> = self.voters.clone();
        let slots: Vec<RouteSlot> = self.slots.clone();
        for vid in vids {
            for &s in &slots {
                let clk = self.clock.clone();
                let step = self
                    .nodes
                    .get_mut(&vid)
                    .expect("node")
                    .node
                    .group_mut(s)
                    .expect("group")
                    .tick(Some(&*clk));
                self.record_step(vid, s, step);
            }
        }
        self.drain_io_and_net(128);
    }

    fn leader_of(&self, s: RouteSlot) -> Option<u64> {
        let mut best: Option<(u64, u64)> = None;
        for (&vid, nr) in &self.nodes {
            let g = nr.node.group(s).expect("group");
            if g.role() == StateRole::Leader && !g.is_latched() && !g.is_disk_hung() {
                let term = g.term();
                if best.is_none_or(|(_, t)| term > t) {
                    best = Some((vid, term));
                }
            }
        }
        best.map(|(v, _)| v)
    }

    fn elect_leader(&mut self, s: RouteSlot, max_ticks: usize) -> Result<u64, String> {
        for _ in 0..max_ticks {
            self.step_tick();
            if let Some(l) = self.leader_of(s) {
                let term = self.nodes[&l].node.group(s).expect("g").term();
                let committed = self.nodes[&l].node.group(s).expect("g").committed_index();
                if committed > 0 && term > 0 {
                    return Ok(l);
                }
            }
        }
        Err(format!(
            "no healthy leader elected for slot {} in {max_ticks} ticks",
            s.get()
        ))
    }

    fn propose_and_drive(
        &mut self,
        vid: u64,
        s: RouteSlot,
        scope: &Scope,
        batch: &NormalizedBatch,
        max_ticks: usize,
    ) -> Result<(u64, Outcome<Receipt>), String> {
        let token = self.next_token;
        self.next_token += 1;
        let clk = self.clock.clone();
        let step = self.nodes.get_mut(&vid).expect("node").node.propose_batch(
            s,
            token,
            scope,
            batch,
            0,
            Some(&*clk),
        );
        self.record_step(vid, s, step);
        self.drain_io_and_net(128);
        for _ in 0..max_ticks {
            if let Some((_, outcome)) = self.nodes[&vid].replies[&s]
                .iter()
                .find(|(t, _)| *t == token)
                .cloned()
            {
                return Ok((token, outcome));
            }
            self.step_tick();
        }
        Err(format!(
            "proposal token {token} on node {vid} slot {} did not settle within {max_ticks} ticks",
            s.get()
        ))
    }

    fn start_propose(
        &mut self,
        vid: u64,
        s: RouteSlot,
        scope: &Scope,
        batch: &NormalizedBatch,
    ) -> u64 {
        let token = self.next_token;
        self.next_token += 1;
        let clk = self.clock.clone();
        let step = self.nodes.get_mut(&vid).expect("node").node.propose_batch(
            s,
            token,
            scope,
            batch,
            0,
            Some(&*clk),
        );
        self.record_step(vid, s, step);
        token
    }

    fn take_reply(&self, vid: u64, s: RouteSlot, token: u64) -> Option<Outcome<Receipt>> {
        self.nodes[&vid].replies[&s]
            .iter()
            .find(|(t, _)| *t == token)
            .map(|(_, o)| o.clone())
    }

    fn any_applied_for(&self, vid: u64, s: RouteSlot, token: u64) -> bool {
        self.nodes[&vid].replies[&s]
            .iter()
            .any(|(t, o)| *t == token && matches!(o, Outcome::Applied(_)))
    }
}

fn sim_stalled_leader_disk(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed().0;
    let org = id(0x11, 1);
    let project = id(0x12, 1);
    let source = id(0x13, 1);
    let producer = id(0x14, 1);
    let scope = scope_for(org, project, source);
    let s_stall = slot(10);
    let s_healthy = slot(11);

    let mut cluster =
        MultiSlotCluster::new(seed, &[s_stall, s_healthy], Duration::from_millis(500))?;
    let old_leader = cluster.elect_leader(s_stall, 60)?;
    let healthy_leader = cluster.elect_leader(s_healthy, 60)?;
    let old_term = cluster.nodes[&old_leader]
        .node
        .group(s_stall)
        .expect("g")
        .term();

    // Baseline commits on both slots succeed and all nodes are Ready.
    let b1 = make_batch(org, project, source, producer, s_stall, 1);
    let (_, o1) = cluster.propose_and_drive(old_leader, s_stall, &scope, &b1, 30)?;
    if !matches!(o1, Outcome::Applied(_)) {
        return Err(format!("baseline s_stall batch failed: {o1:?}"));
    }
    let bh1 = make_batch(org, project, source, producer, s_healthy, 101);
    let (_, oh1) = cluster.propose_and_drive(healthy_leader, s_healthy, &scope, &bh1, 30)?;
    if !matches!(oh1, Outcome::Applied(_)) {
        return Err(format!("baseline s_healthy batch failed: {oh1:?}"));
    }
    for &v in &cluster.voters {
        if cluster.nodes[&v].node.readiness() != Readiness::Ready {
            return Err(format!(
                "voter {v} not Ready before stall: {:?}",
                cluster.nodes[&v].node.readiness()
            ));
        }
    }

    // Stall the leader's disk for `s_stall` and propose a batch whose WAL write/sync will hang.
    cluster.set_stalled(old_leader, s_stall, true);
    let b_stalled = make_batch(org, project, source, producer, s_stall, 2);
    let tok_stalled = cluster.start_propose(old_leader, s_stall, &scope, &b_stalled);
    if cluster.nodes[&old_leader].pending_io[&s_stall].is_empty() {
        return Err("stalled leader produced no pending disk I/O for proposal".to_owned());
    }

    // Step 5 ticks (500ms) to trip the watchdog bound.
    for _ in 0..5 {
        cluster.step_tick();
    }
    if cluster.nodes[&old_leader].node.readiness()
        != (Readiness::Unready {
            domains: vec![DomainName::slot(s_stall)],
            reason: UnreadyReason::Hung,
        })
    {
        return Err(format!(
            "stalled leader readiness expected Unready([slot-10], Hung), got {:?}",
            cluster.nodes[&old_leader].node.readiness()
        ));
    }
    if !cluster.nodes[&old_leader]
        .node
        .node_readiness()
        .latched_domains
        .is_empty()
    {
        return Err("stalled leader latched a domain on hung disk".to_owned());
    }
    if cluster.nodes[&old_leader]
        .node
        .group(s_stall)
        .expect("g")
        .is_latched()
    {
        return Err("stalled group latched on hung disk".to_owned());
    }

    // Matching-op-only clearing & control-domain naming check on ReplicatedNode:
    // completing an unrelated op on the same domain must NOT clear the hung op, and a hung
    // control op is named `"control"` alongside `"slot-10"`.
    {
        let now_ns = cluster.clock.now_mono().as_nanos();
        let nr = cluster.nodes.get_mut(&old_leader).expect("old leader");
        let decoy = nr
            .node
            .begin_disk_op(DomainName::slot(s_stall), DiskOpKind::Write, now_ns);
        if !nr.node.complete_disk_op(decoy, now_ns) {
            return Err("decoy op completion failed".to_owned());
        }
        if nr.node.readiness()
            != (Readiness::Unready {
                domains: vec![DomainName::slot(s_stall)],
                reason: UnreadyReason::Hung,
            })
        {
            return Err("decoy op cleared still-hung slot-10".to_owned());
        }
        let ctl_op = nr.node.begin_disk_op(
            DomainName::control(),
            DiskOpKind::Sync,
            now_ns.saturating_sub(600_000_000),
        );
        let _ = nr.node.poll_watchdog(now_ns);
        if nr.node.readiness()
            != (Readiness::Unready {
                domains: vec![DomainName::control(), DomainName::slot(s_stall)],
                reason: UnreadyReason::Hung,
            })
        {
            return Err(format!(
                "expected [control, slot-10] Hung, got {:?}",
                nr.node.readiness()
            ));
        }
        let _ = nr.node.complete_disk_op(ctl_op, now_ns);
    }

    // A new proposal sent to the hung leader MUST be refused retryably (never ACKed, never latched).
    let b_refused = make_batch(org, project, source, producer, s_stall, 99);
    let tok_refused = cluster.start_propose(old_leader, s_stall, &scope, &b_refused);
    match cluster.take_reply(old_leader, s_stall, tok_refused) {
        Some(Outcome::NotCommitted(f)) if f.retryable() && !f.latched() => {}
        other => {
            return Err(format!(
                "expected retryable non-latched refusal from hung leader, got {other:?}"
            ));
        }
    }

    // Clear sent_log on the hung leader to prove it emits ZERO messages while hung.
    cluster
        .nodes
        .get_mut(&old_leader)
        .expect("old leader")
        .sent_log
        .get_mut(&s_stall)
        .expect("log")
        .clear();

    // Healthy voters detect the silent stalled leader and elect a new leader on a healthy voter!
    let mut new_leader = None;
    for _ in 0..400 {
        cluster.step_tick();
        if let Some(l) = cluster.leader_of(s_stall)
            && l != old_leader
        {
            let term = cluster.nodes[&l].node.group(s_stall).expect("g").term();
            if term > old_term {
                new_leader = Some((l, term));
                break;
            }
        }
    }
    let Some((new_leader, new_term)) = new_leader else {
        return Err("leadership did not migrate away from stalled leader".to_owned());
    };
    if !cluster.nodes[&old_leader].sent_log[&s_stall].is_empty() {
        return Err(format!(
            "hung leader emitted peer messages while unready: {:?}",
            cluster.nodes[&old_leader].sent_log[&s_stall]
        ));
    }

    // New healthy leader commits and ACKs a new batch on 2-of-3 quorum while old_leader stays hung!
    let b_after = make_batch(org, project, source, producer, s_stall, 3);
    let (_, o_after) = cluster.propose_and_drive(new_leader, s_stall, &scope, &b_after, 40)?;
    let r_after = match o_after {
        Outcome::Applied(r) => r,
        other => {
            return Err(format!(
                "new healthy leader {new_leader} (term {new_term}) failed to commit: {other:?}"
            ));
        }
    };

    // Stalled node MUST NEVER have released an ACK for its stalled proposal!
    if cluster.any_applied_for(old_leader, s_stall, tok_stalled) {
        return Err("stalled leader released an ACK for its stalled proposal".to_owned());
    }

    // Independent healthy domain `s_healthy` keeps serving throughout!
    let hl = cluster.elect_leader(s_healthy, 40)?;
    let bh2 = make_batch(org, project, source, producer, s_healthy, 102);
    let (_, oh2) = cluster.propose_and_drive(hl, s_healthy, &scope, &bh2, 40)?;
    if !matches!(oh2, Outcome::Applied(_)) {
        return Err(format!(
            "healthy domain s_healthy failed during stall: {oh2:?}"
        ));
    }

    // Disk answers on old_leader: stalled op completes, watchdog clears, nothing latched, old_leader
    // steps down cleanly to Follower and catches up on `b_after`!
    cluster.set_stalled(old_leader, s_stall, false);
    cluster.drain_io_and_net(256);
    for _ in 0..40 {
        cluster.step_tick();
        if cluster.nodes[&old_leader]
            .node
            .group(s_stall)
            .expect("g")
            .published_index()
            >= r_after.cursor.index
        {
            break;
        }
    }
    if cluster.nodes[&old_leader].node.readiness() != Readiness::Ready {
        return Err(format!(
            "former stalled leader did not return to Ready after disk answered: {:?}",
            cluster.nodes[&old_leader].node.readiness()
        ));
    }
    let recovered = cluster.nodes[&old_leader].node.group(s_stall).expect("g");
    if recovered.is_latched() {
        return Err("former stalled leader became latched after disk answered".to_owned());
    }
    if recovered.role() != StateRole::Follower || recovered.term() < new_term {
        return Err(format!(
            "former stalled leader did not rejoin cleanly as Follower in term >= {new_term}: role={:?} term={}",
            recovered.role(),
            recovered.term()
        ));
    }
    if recovered.published_index() < r_after.cursor.index {
        return Err(format!(
            "former stalled leader did not catch up to committed index {} (at {})",
            r_after.cursor.index,
            recovered.published_index()
        ));
    }
    if cluster.any_applied_for(old_leader, s_stall, tok_stalled) {
        return Err("former stalled leader released a stale ACK after stepping down".to_owned());
    }
    // Verify the recovered voter serves `b_after` cleanly via fenced scan.
    let (rows, _) = cluster.nodes[&old_leader]
        .node
        .scan_slot_fenced(
            s_stall,
            r_after.cursor.index,
            &scope,
            &[project],
            Signal::Metric,
            i64::MIN,
            i64::MAX,
            ADMITTED_NS,
        )
        .map_err(|e| format!("fenced scan on recovered voter: {e:?}"))?;
    if !rows.iter().any(|r| r.batch == b_after.batch) {
        return Err("recovered voter is missing batch committed during its disk stall".to_owned());
    }
    Ok(())
}

fn sim_latched_voter_domain(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed().0;
    let org = id(0x21, 1);
    let project = id(0x22, 1);
    let source = id(0x23, 1);
    let producer = id(0x24, 1);
    let scope = scope_for(org, project, source);
    let s_fail = slot(20);
    let s_healthy = slot(21);

    let mut cluster = MultiSlotCluster::new(seed, &[s_fail, s_healthy], Duration::from_secs(5))?;
    let leader_fail = cluster.elect_leader(s_fail, 60)?;
    let leader_healthy = cluster.elect_leader(s_healthy, 60)?;

    // Baseline commits on both domains succeed and all nodes are Ready.
    let b1 = make_batch(org, project, source, producer, s_fail, 1);
    let (_, o1) = cluster.propose_and_drive(leader_fail, s_fail, &scope, &b1, 30)?;
    if !matches!(o1, Outcome::Applied(_)) {
        return Err(format!("baseline s_fail failed: {o1:?}"));
    }
    let bh1 = make_batch(org, project, source, producer, s_healthy, 201);
    let (_, oh1) = cluster.propose_and_drive(leader_healthy, s_healthy, &scope, &bh1, 30)?;
    if !matches!(oh1, Outcome::Applied(_)) {
        return Err(format!("baseline s_healthy failed: {oh1:?}"));
    }

    // Cover all 4 persistence-failure modes across seeds:
    // {leader, follower} x {WAL sync failure, metadata commit sync failure}.
    let latch_leader = seed.is_multiple_of(2);
    let fail_meta = (seed / 2).is_multiple_of(2);
    let target_voter = if latch_leader {
        leader_fail
    } else {
        cluster
            .voters
            .iter()
            .copied()
            .find(|&v| v != leader_fail)
            .expect("follower")
    };

    // Arm a real WAL or metadata fsync failure on `target_voter`'s `s_fail` write domain!
    let target_dir = cluster.nodes[&target_voter].dirs[&s_fail].clone();
    let fail_member = if fail_meta {
        format!("{target_dir}/meta/meta.redb")
    } else {
        format!("{target_dir}/wal/seg-00000000000000000000")
    };
    cluster.nodes[&target_voter].disks[&s_fail]
        .with(|d| d.fail_next_sync_data(Path::new(&fail_member)))
        .map_err(|e| format!("arm fail_next_sync_data on {fail_member}: {e:?}"))?;

    // Propose a write to `s_fail`: hits the armed sync failure on `target_voter`, latching its
    // `s_fail` write domain! (For a leader latch, no ACK may be returned; for a follower latch,
    // the leader + other healthy follower may still commit 2-of-3 while `target_voter` latches.)
    let b_trigger = make_batch(org, project, source, producer, s_fail, 2);
    let tok_trigger = cluster.start_propose(leader_fail, s_fail, &scope, &b_trigger);
    for _ in 0..30 {
        cluster.step_tick();
        if cluster.nodes[&target_voter]
            .node
            .group(s_fail)
            .expect("g")
            .is_latched()
        {
            break;
        }
    }
    if !cluster.nodes[&target_voter]
        .node
        .group(s_fail)
        .expect("g")
        .is_latched()
    {
        return Err(format!(
            "target voter {target_voter} (latch_leader={latch_leader}, fail_meta={fail_meta}) did not latch after fsync failure on {fail_member}"
        ));
    }
    if latch_leader && cluster.any_applied_for(target_voter, s_fail, tok_trigger) {
        return Err("latched leader released an ACK despite failed persistence".to_owned());
    }

    // Node readiness MUST name the failed domain (`slot-20`) with `UnreadyReason::Latched`!
    if cluster.nodes[&target_voter].node.readiness()
        != (Readiness::Unready {
            domains: vec![DomainName::slot(s_fail)],
            reason: UnreadyReason::Latched,
        })
    {
        return Err(format!(
            "target voter {target_voter} readiness expected Unready([slot-20], Latched), got {:?}",
            cluster.nodes[&target_voter].node.readiness()
        ));
    }

    // Now clear `sent_log` on `(target_voter, s_fail)` and bombard it with ticks, explicit
    // `campaign()`, and inbound heartbeats, pre-vote requests, vote requests, and appends:
    // under D7.1-29 it MUST emit ZERO campaigning or persistence-dependent responses!
    cluster
        .nodes
        .get_mut(&target_voter)
        .expect("target")
        .sent_log
        .get_mut(&s_fail)
        .expect("log")
        .clear();
    let healthy_peer = cluster
        .voters
        .iter()
        .copied()
        .find(|&v| v != target_voter)
        .expect("healthy peer");
    let high_term = cluster.nodes[&target_voter]
        .node
        .group(s_fail)
        .expect("g")
        .term()
        + 5;

    let probes = [
        Message {
            msg_type: MessageType::MsgHeartbeat as i32,
            from: healthy_peer,
            to: target_voter,
            term: high_term,
            commit: 1,
            ..Message::default()
        },
        Message {
            msg_type: MessageType::MsgRequestPreVote as i32,
            from: healthy_peer,
            to: target_voter,
            term: high_term + 1,
            index: 10,
            log_term: high_term,
            ..Message::default()
        },
        Message {
            msg_type: MessageType::MsgRequestVote as i32,
            from: healthy_peer,
            to: target_voter,
            term: high_term + 1,
            index: 10,
            log_term: high_term,
            ..Message::default()
        },
        Message {
            msg_type: MessageType::MsgAppend as i32,
            from: healthy_peer,
            to: target_voter,
            term: high_term + 1,
            index: 1,
            log_term: 1,
            entries: vec![Entry {
                term: high_term + 1,
                index: 2,
                data: vec![1, 2, 3],
                ..Entry::default()
            }],
            ..Message::default()
        },
    ];
    {
        let clk = cluster.clock.clone();
        let step = cluster
            .nodes
            .get_mut(&target_voter)
            .expect("target")
            .node
            .group_mut(s_fail)
            .expect("g")
            .campaign(Some(&*clk));
        cluster.record_step(target_voter, s_fail, step);
    }
    for msg in probes {
        let clk = cluster.clock.clone();
        let step = cluster
            .nodes
            .get_mut(&target_voter)
            .expect("target")
            .node
            .group_mut(s_fail)
            .expect("g")
            .on_message(msg, Some(&*clk));
        cluster.record_step(target_voter, s_fail, step);
    }
    // Also drive 30 cluster ticks so healthy voters elect elsewhere and resume on `s_fail`.
    let mut surviving_leader = None;
    for _ in 0..80 {
        cluster.step_tick();
        if let Some(l) = cluster.leader_of(s_fail)
            && l != target_voter
        {
            surviving_leader = Some(l);
            break;
        }
    }
    let Some(surviving_leader) = surviving_leader else {
        return Err(format!(
            "healthy voters failed to elect a surviving leader on s_fail after voter {target_voter} latched"
        ));
    };

    // Assert the latched voter emitted ZERO messages across all ticks, campaign, and probe messages!
    if !cluster.nodes[&target_voter].sent_log[&s_fail].is_empty() {
        return Err(format!(
            "D7.1-29 violation: latched voter {target_voter} emitted peer messages: {:?}",
            cluster.nodes[&target_voter].sent_log[&s_fail]
        ));
    }

    // Surviving healthy voters commit and ACK new writes on `s_fail` cleanly!
    let b_resume = make_batch(org, project, source, producer, s_fail, 3);
    let (_, o_resume) =
        cluster.propose_and_drive(surviving_leader, s_fail, &scope, &b_resume, 40)?;
    let r_resume = match o_resume {
        Outcome::Applied(r) => r,
        other => {
            return Err(format!(
                "surviving healthy leader {surviving_leader} failed to resume commits: {other:?}"
            ));
        }
    };
    let (rows_fail, _) = cluster.nodes[&surviving_leader]
        .node
        .scan_slot_fenced(
            s_fail,
            r_resume.cursor.index,
            &scope,
            &[project],
            Signal::Metric,
            i64::MIN,
            i64::MAX,
            ADMITTED_NS,
        )
        .map_err(|e| format!("scan s_fail on surviving leader: {e:?}"))?;
    if !rows_fail.iter().any(|r| r.batch == b_resume.batch) {
        return Err("surviving leader missing resumed batch on s_fail".to_owned());
    }

    // R-27: Meanwhile, independent healthy domain `s_healthy` on the SAME node (`target_voter`)
    // is NOT latched and keeps serving consensus, appends, receipt lookups, and fenced scans!
    if cluster.nodes[&target_voter]
        .node
        .group(s_healthy)
        .expect("g")
        .is_latched()
    {
        return Err("latch on s_fail leaked into independent domain s_healthy".to_owned());
    }
    let hl = cluster.elect_leader(s_healthy, 40)?;
    let bh2 = make_batch(org, project, source, producer, s_healthy, 202);
    let (_, oh2) = cluster.propose_and_drive(hl, s_healthy, &scope, &bh2, 40)?;
    let rh2 = match oh2 {
        Outcome::Applied(r) => r,
        other => {
            return Err(format!(
                "healthy independent domain s_healthy failed to commit: {other:?}"
            ));
        }
    };
    // Drive replication so `target_voter` applies `bh2` on `s_healthy` and serves both fenced scan
    // and receipt lookup locally!
    for _ in 0..30 {
        cluster.step_tick();
        if cluster.nodes[&target_voter]
            .node
            .group(s_healthy)
            .expect("g")
            .published_index()
            >= rh2.cursor.index
        {
            break;
        }
    }
    let (rows_ok, _) = cluster.nodes[&target_voter]
        .node
        .scan_slot_fenced(
            s_healthy,
            rh2.cursor.index,
            &scope,
            &[project],
            Signal::Metric,
            i64::MIN,
            i64::MAX,
            ADMITTED_NS,
        )
        .map_err(|e| format!("fenced scan of s_healthy on target_voter: {e:?}"))?;
    if !rows_ok.iter().any(|r| r.batch == bh2.batch) {
        return Err("target_voter failed to serve independent healthy domain s_healthy".to_owned());
    }
    let rec_req = ReceiptRequest {
        project,
        source,
        producer,
        slot: s_healthy,
        batch: bh2.batch,
        original_hash: bh2.hash,
    };
    let looked = cluster
        .nodes
        .get_mut(&target_voter)
        .expect("target")
        .node
        .group_mut(s_healthy)
        .expect("g")
        .lookup_receipt_fenced(rh2.cursor.index, &scope, &rec_req, ADMITTED_NS)
        .map_err(|e| format!("receipt lookup on healthy domain s_healthy: {e:?}"))?;
    if looked.cursor != rh2.cursor {
        return Err(format!(
            "receipt mismatch on s_healthy: got {:?}, want {:?}",
            looked.cursor, rh2.cursor
        ));
    }

    // Confirm `target_voter`'s latched domain remained silent throughout AND readiness still names
    // `slot-20`, and that a control-domain latch aggregates cleanly by name (`"control"`).
    if !cluster.nodes[&target_voter].sent_log[&s_fail].is_empty() {
        return Err(format!(
            "latched voter {target_voter} emitted peer messages during healthy-domain traffic: {:?}",
            cluster.nodes[&target_voter].sent_log[&s_fail]
        ));
    }
    if cluster.nodes[&target_voter].node.readiness()
        != (Readiness::Unready {
            domains: vec![DomainName::slot(s_fail)],
            reason: UnreadyReason::Latched,
        })
    {
        return Err("latched readiness silently cleared".to_owned());
    }
    cluster
        .nodes
        .get_mut(&target_voter)
        .expect("target")
        .node
        .set_control_latched(true);
    if cluster.nodes[&target_voter].node.readiness()
        != (Readiness::Unready {
            domains: vec![DomainName::control(), DomainName::slot(s_fail)],
            reason: UnreadyReason::Latched,
        })
    {
        return Err(format!(
            "control+data latched readiness mismatch: {:?}",
            cluster.nodes[&target_voter].node.readiness()
        ));
    }
    Ok(())
}

// obligation: D7.1-16 kind=sim suite=readiness-sim
#[test]
fn a_stalled_leader_disk_moves_leadership_to_a_healthy_voter_and_no_ack_is_released_by_the_stalled_node()
 {
    let suite = Suite::new(READINESS_SIM_SUITE, sim_stalled_leader_disk);
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// obligation: D7.1-29 kind=sim suite=readiness-sim
#[test]
fn a_latched_voter_domain_ceases_campaigning_and_persistence_responses_while_healthy_domains_keep_serving()
 {
    let suite = Suite::new(READINESS_SIM_SUITE, sim_latched_voter_domain);
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// obligation: D7.1-16 kind=production
#[test]
fn hung_replica_core_suppresses_async_sends_invalidates_inflight_reads_and_blocks_partial_completion_acks()
 {
    use raft::eraftpb::{ConfState, Snapshot, SnapshotMetadata};
    use sp_replica::node::{Action, Event, ReplicaConfig, ReplicaCore};
    use sp_replica::storage::{CacheLimits, ReplicaStorage};

    let storage = ReplicaStorage::with_cache_limits(&[1, 2, 3], CacheLimits::default());
    let timeouts = Box::new(RngTimeouts::new(Seed(22210).rng()));
    let (mut core, _) =
        ReplicaCore::open(ReplicaConfig::new(1, 100), storage, timeouts).expect("open ReplicaCore");

    // Elect node 1 as leader in term 1 by driving campaign + peer votes.
    let acts = core.on_event(Event::Campaign);
    let mut vote_term = 0u64;
    for a in acts {
        match a {
            Action::Persist {
                generation, number, ..
            } => {
                let _ = core.on_event(Event::Persisted {
                    generation,
                    number,
                    result: Ok(()),
                });
            }
            Action::Send { message, .. }
                if message.get_msg_type() == MessageType::MsgRequestPreVote =>
            {
                let resp = Message {
                    msg_type: MessageType::MsgRequestPreVoteResponse as i32,
                    from: message.to,
                    to: 1,
                    term: message.term,
                    reject: false,
                    ..Message::default()
                };
                for a2 in core.on_event(Event::Message(resp)) {
                    if let Action::Persist {
                        generation, number, ..
                    } = a2
                    {
                        for a3 in core.on_event(Event::Persisted {
                            generation,
                            number,
                            result: Ok(()),
                        }) {
                            if let Action::Send { message: m3, .. } = a3
                                && m3.get_msg_type() == MessageType::MsgRequestVote
                            {
                                vote_term = m3.term;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if core.role() != StateRole::Leader {
        let vote_resp = Message {
            msg_type: MessageType::MsgRequestVoteResponse as i32,
            from: 2,
            to: 1,
            term: vote_term.max(core.term()),
            reject: false,
            ..Message::default()
        };
        for a in core.on_event(Event::Message(vote_resp)) {
            if let Action::Persist {
                generation, number, ..
            } = a
            {
                let _ = core.on_event(Event::Persisted {
                    generation,
                    number,
                    result: Ok(()),
                });
            }
        }
    }
    assert_eq!(core.role(), StateRole::Leader);
    let term = core.term();

    // Commit and apply the leader's no-op entry (index 1) so commit_to_current_term() is true.
    let ack1 = Message {
        msg_type: MessageType::MsgAppendResponse as i32,
        from: 2,
        to: 1,
        term,
        index: core.last_index(),
        ..Message::default()
    };
    for a in core.on_event(Event::Message(ack1)) {
        match a {
            Action::Persist {
                generation, number, ..
            } => {
                for a2 in core.on_event(Event::Persisted {
                    generation,
                    number,
                    result: Ok(()),
                }) {
                    if let Action::Apply {
                        generation: ag,
                        entries,
                    } = a2
                        && let Some(last) = entries.last()
                    {
                        let _ = core.on_event(Event::Applied {
                            generation: ag,
                            upto: last.index,
                            result: Ok(()),
                        });
                    }
                }
            }
            Action::Apply {
                generation,
                entries,
            } => {
                if let Some(last) = entries.last() {
                    let _ = core.on_event(Event::Applied {
                        generation,
                        upto: last.index,
                        result: Ok(()),
                    });
                }
            }
            _ => {}
        }
    }
    assert!(core.applied_index() >= 1);

    // Propose entry token=77 and persist + commit it, holding its Event::Applied!
    let mut apply_upto = 0u64;
    let prop_acts = core.on_event(Event::Propose {
        token: 77,
        payload: b"payload-77".to_vec(),
    });
    for a in prop_acts {
        if let Action::Persist {
            generation, number, ..
        } = a
        {
            let _ = core.on_event(Event::Persisted {
                generation,
                number,
                result: Ok(()),
            });
        }
    }
    let committed_idx = core.last_index();
    let ack2 = Message {
        msg_type: MessageType::MsgAppendResponse as i32,
        from: 2,
        to: 1,
        term,
        index: committed_idx,
        ..Message::default()
    };
    for a in core.on_event(Event::Message(ack2)) {
        match a {
            Action::Persist {
                generation, number, ..
            } => {
                for a2 in core.on_event(Event::Persisted {
                    generation,
                    number,
                    result: Ok(()),
                }) {
                    if let Action::Apply { entries, .. } = a2
                        && let Some(last) = entries.last()
                    {
                        apply_upto = last.index;
                    }
                }
            }
            Action::Apply { entries, .. } => {
                if let Some(last) = entries.last() {
                    apply_upto = last.index;
                }
            }
            _ => {}
        }
    }
    assert_eq!(apply_upto, committed_idx);

    // Start a Safe ReadIndex round BEFORE disk hangs!
    let _ = core.on_event(Event::ReadIndex { token: 88 });

    // Now mark the disk HUNG (e.g. a concurrent op on the same domain crossed op_timeout).
    let hung_acts = core.on_event(Event::SetDiskHung { hung: true });
    assert!(
        hung_acts.iter().any(|a| matches!(
            a,
            Action::ReadFailed { token: 88, fault } if fault.retryable() && !fault.latched()
        )),
        "SetDiskHung(true) must fail pre-hang in-flight ReadIndex retryably (never leaving stale reads alive), got {hung_acts:?}"
    );

    // Partial completion while STILL hung: Event::Applied arrives for token=77 while disk_hung == true.
    // Must advance applied cleanly without latching, emit ZERO Action::Send, ZERO Action::ReadReady,
    // and ZERO Action::Reply(Outcome::Applied(_))!
    let applied_acts = core.on_event(Event::Applied {
        generation: core.owner_generation(),
        upto: apply_upto,
        result: Ok(()),
    });
    assert!(
        !applied_acts
            .iter()
            .any(|a| matches!(a, Action::Send { .. })),
        "hung core emitted Action::Send during handle_applied: {applied_acts:?}"
    );
    assert!(
        !applied_acts
            .iter()
            .any(|a| matches!(a, Action::ReadReady { .. })),
        "hung core emitted Action::ReadReady during handle_applied: {applied_acts:?}"
    );
    assert!(
        !applied_acts.iter().any(|a| matches!(
            a,
            Action::Reply {
                outcome: Outcome::Applied(_),
                ..
            }
        )),
        "hung core released Outcome::Applied ACK while disk_hung == true: {applied_acts:?}"
    );
    assert!(!core.is_latched());
    assert_eq!(core.applied_index(), apply_upto);

    // Async SnapshotPlanReady arriving while hung must emit ZERO Action::Send!
    let snap = Snapshot {
        data: vec![1, 2, 3],
        metadata: Some(SnapshotMetadata {
            conf_state: Some(ConfState {
                voters: vec![1, 2, 3],
                ..ConfState::default()
            }),
            index: apply_upto,
            term,
        }),
    };
    let snap_acts = core.on_event(Event::SnapshotPlanReady {
        generation: core.owner_generation(),
        to: 3,
        snapshot: snap,
    });
    assert!(
        !snap_acts.iter().any(|a| matches!(a, Action::Send { .. })),
        "hung core emitted Action::Send on SnapshotPlanReady: {snap_acts:?}"
    );
    let fetch_acts = core.on_event(Event::EntriesFetched {
        generation: core.owner_generation(),
        term,
        ctx: raft::GetEntriesContext::empty(true),
        entries: Vec::new(),
    });
    assert!(
        !fetch_acts
            .iter()
            .any(|a| matches!(a, Action::Send { .. } | Action::ReadReady { .. })),
        "hung core emitted Action::Send/ReadReady on EntriesFetched: {fetch_acts:?}"
    );

    // Unhang disk: core is NOT latched and resumes normal operation cleanly.
    let unhung_acts = core.on_event(Event::SetDiskHung { hung: false });
    assert!(unhung_acts.is_empty());
    assert!(!core.is_latched());
    assert!(core.is_voter_ready());

    // Also verify ReplicatedNode::poll_watchdog_steps surfaces in-flight ReadFailed events
    // (never silently dropping StepOutput) and refuses new begin_read_fence retryably while hung!
    let s0 = slot(30);
    let mut cluster =
        MultiSlotCluster::new(22211, &[s0], Duration::from_millis(500)).expect("cluster");
    let leader = cluster.elect_leader(s0, 60).expect("leader");
    let now = cluster.clock.now_mono();
    let clk = cluster.clock.clone();
    let hosted = cluster.nodes[&leader].node.hosted().clone();
    let ctx = sp_model::Ctx::background();
    let (read_id, step) = cluster
        .nodes
        .get_mut(&leader)
        .expect("leader")
        .node
        .group_mut(s0)
        .expect("g")
        .begin_read_fence(&hosted, 0, true, ctx.clone(), &*clk)
        .expect("begin read fence");
    cluster.record_step(leader, s0, step);

    // Hang the leader's disk and poll via `poll_watchdog_steps`: the in-flight read MUST surface
    // as a retryable non-latched `GroupOutEvent::ReadFailed` (not dropped on the floor!).
    let op_id = cluster
        .nodes
        .get_mut(&leader)
        .expect("leader")
        .node
        .begin_disk_op(DomainName::slot(s0), DiskOpKind::Sync, now.as_nanos());
    let later = now.plus(Duration::from_millis(600));
    cluster.clock.advance_to(later);
    let (status, outputs) = cluster
        .nodes
        .get_mut(&leader)
        .expect("leader")
        .node
        .poll_watchdog_steps(later.as_nanos());
    assert!(status.is_domain_hung(&DomainName::slot(s0)));
    assert!(
        outputs.iter().any(|(sl, st)| {
            *sl == s0
                && st.events.iter().any(|ev| {
                    matches!(
                        ev,
                        GroupOutEvent::ReadFailed { read_id: rid, error }
                            if *rid == read_id && error.retryable() && !error.fault().latched()
                    )
                })
        }),
        "poll_watchdog_steps must surface ReadFailed for pre-hang in-flight reads, got {outputs:?}"
    );

    // New read fence while hung is refused retryably (Overloaded, never Latched).
    let err = cluster
        .nodes
        .get_mut(&leader)
        .expect("leader")
        .node
        .group_mut(s0)
        .expect("g")
        .begin_read_fence(&hosted, 0, true, ctx, &*clk)
        .expect_err("hung group must refuse new read fence retryably");
    assert!(
        err.retryable() && !err.fault().latched(),
        "unexpected error: {err:?}"
    );

    // Complete matching op: watchdog clears cleanly and node returns to Ready with nothing latched.
    let (done, _) = cluster
        .nodes
        .get_mut(&leader)
        .expect("leader")
        .node
        .complete_disk_op_steps(op_id, later.as_nanos());
    assert!(done);
    assert_eq!(cluster.nodes[&leader].node.readiness(), Readiness::Ready);
}
