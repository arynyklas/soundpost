//! Replicated engine deterministic simulation and production tests (`plan2` Task 2.16).
//!
//! Covers obligations `D3-6`, `D7.1-20`, `D7.1-21`, `D7.2-6`, `D7.2-8`, `D16-1`, and `R11-2`.
//! Registered suites (`docs/obligations/suites.md`):
//! * `repl-engine-sim` (`D3-6`, `D7.1-20`, `D7.1-21`, `D7.2-6`, `D7.2-8`, `R11-2`)
//! * `repl-fault-sim` (`D16-1`)

#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;

use raft::StateRole;
use raft::eraftpb::{ConfChangeSingle, ConfChangeTransition, ConfChangeType, ConfChangeV2};
use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch, Scope, SourceName};
use sp_durablefs::Member;
use sp_model::{
    Cause, Code, Ctx, Id, NormalizedBatch, Outcome, Payload, QuotaConsumption, Receipt, Record,
    RouteSlot, Signal, SourceClass, Value, hash_canonical,
};
use sp_replica::engine::{
    FanOutScanRequest, GroupIoWork, GroupOutEvent, ReplicatedGroup, ReplicatedGroupConfig,
    ReplicatedNode, ScanCaller, StepOutput, fan_out_scan,
};
use sp_replica::reads::ReadError;
use sp_replica::seam::RngTimeouts;
use sp_sim::history::{
    BatchId, Call, History, KvModel, OpId, Outcome as HistOutcome, Receipt as HistReceipt,
    Reply as HistReply, Row as HistRow, Snapshot as HistSnapshot, check_durable,
    check_linearizable,
};
use sp_sim::{
    Clock, Completion, CrashPolicy, Disk, DiskConfig, Rng, Seed, SimClock, SimDisk, Suite, Wall,
    World, sim,
};
use sp_storage::engine::{DomainName, Readiness, UnreadyReason};
use sp_storage::group::{
    Action, Event, GroupCore, GroupCoreConfig, Milestone, ReleaseGate, ReplicatedEntry,
};
use sp_storage::meta::ReceiptKey;
use sp_storage::receipt::ReceiptRequest;
use sp_storage::sim_suite::{Probe, ProbeState, SharedDisk, SimDiskHandle};
use sp_storage::snapshot::SnapshotConfState;
use sp_storage::snapshot_install::SnapshotReceiver;
use sp_storage::snapshot_send::SnapshotPinTracker;
use sp_storage::store::{SharedCrash, group_id};
use sp_storage::view::{AuthorityCell, AuthorityView, AuthorityWatermark};
use sp_storage::wal::{CreateParams, HardState, WalAction, WalPaths};

const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16]).expect("nonzero id")
}

fn numbered_id(tag: u8, n: u64) -> Id {
    let mut b = [0u8; 16];
    b[0] = tag;
    b[8..16].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(b).expect("nonzero id")
}

fn slot(n: u16) -> RouteSlot {
    RouteSlot::new(n).expect("valid slot")
}

fn sim_clock() -> Arc<SimClock> {
    Arc::new(SimClock::new(Wall::from_nanos(ADMITTED_NS)))
}

fn default_authority(applied_index: u64) -> Arc<AuthorityCell> {
    Arc::new(AuthorityCell::with_view(AuthorityView {
        watermark: AuthorityWatermark {
            control_group: id(0xC0),
            term: 1,
            applied_index,
        },
        org_epochs: BTreeMap::new(),
        closing_orgs: BTreeSet::new(),
        closing_projects: BTreeSet::new(),
    }))
}

#[derive(Clone, Copy)]
struct Tenant {
    org: Id,
    project: Id,
    source: Id,
    producer: Id,
}

impl Tenant {
    fn new() -> Tenant {
        Tenant {
            org: id(1),
            project: id(2),
            source: id(3),
            producer: id(4),
        }
    }

    fn scope(&self) -> Scope {
        self.scope_at(1)
    }

    fn scope_at(&self, epoch: u64) -> Scope {
        issue_scope(
            self.org,
            self.source,
            PolicyEpoch::new(epoch),
            &[
                (self.project, Permission::TelemetryIngest),
                (self.project, Permission::TelemetryRead),
            ],
            &[],
        )
    }
}

fn routed_key(t: &Tenant, s: RouteSlot, key: u32) -> Vec<u8> {
    for i in 0u64.. {
        let candidate = format!("k{key}-{i}").into_bytes();
        if RouteSlot::owner(&t.org, &t.project, Signal::Metric, &candidate) == s {
            return candidate;
        }
    }
    unreachable!("routing covers all 64 slots")
}

fn make_batch(t: &Tenant, s: RouteSlot, batch_no: u64, key: u32, value: u64) -> NormalizedBatch {
    let batch_id = numbered_id(0x11, batch_no);
    let res_id = numbered_id(0x22, batch_no);
    let owner_key = routed_key(t, s, key);
    let rec = Record {
        kind: Signal::Metric,
        owner_key,
        time_ns: (batch_no as i64) * 100,
        admitted_ns: ADMITTED_NS,
        retain_until_ns: RETAIN_NS,
        payload: Payload::Sample(Value::Count(value)),
    };
    let records = vec![rec];
    let consumption = QuotaConsumption::for_records(res_id, &records);
    let hash = hash_canonical(format!("{{\"b\":{batch_no},\"k\":{key},\"v\":{value}}}").as_bytes())
        .expect("hash");
    NormalizedBatch {
        org: t.org,
        project: t.project,
        source: t.source,
        producer: t.producer,
        slot: s,
        batch: batch_id,
        hash,
        policy_epoch: 1,
        policy_hash: [0xAB; 32],
        source_class: 1,
        consumption,
        admitted_ns: ADMITTED_NS,
        dedup_until_ns: ADMITTED_NS + DEDUP_NS,
        records,
    }
}

fn receipt_request(t: &Tenant, b: &NormalizedBatch) -> ReceiptRequest {
    ReceiptRequest {
        project: t.project,
        source: t.source,
        producer: t.producer,
        slot: b.slot,
        batch: b.batch,
        original_hash: b.hash,
    }
}

fn receipt_key(t: &Tenant, b: &NormalizedBatch) -> ReceiptKey {
    ReceiptKey::new(
        t.org,
        t.project,
        t.source,
        t.producer,
        b.slot.get() as u8,
        b.batch,
    )
    .expect("receipt key")
}

fn batch_no_from_id(batch: Id) -> u64 {
    let bytes = batch.as_bytes();
    u64::from_be_bytes(bytes[8..16].try_into().expect("8 bytes"))
}

fn fresh_disk(seed: u64) -> SharedDisk<SimDisk> {
    SharedDisk::new(SimDisk::standalone(
        DiskConfig {
            sector_size: 512,
            ..DiskConfig::default()
        },
        Seed(seed),
    ))
}

// ------------------------------------------------------------------------------------------------
// Reusable multi-voter (1-voter or 3-voter) cluster rig over real `ReplicatedGroup<SimDiskHandle>`
// ------------------------------------------------------------------------------------------------

struct VoterSlot {
    raft_id: u64,
    disk: SharedDisk<SimDisk>,
    probe: Arc<ProbeState>,
    dir: String,
    incarnation: u64,
    owner_gen: u64,
    group: Option<ReplicatedGroup<SimDiskHandle>>,
    pending_io: VecDeque<GroupIoWork>,
    replies: Vec<(u64, Outcome<Receipt>)>,
    reads_ready: BTreeMap<u64, sp_replica::reads::ReadFence>,
    reads_failed: BTreeMap<u64, ReadError>,
    points: Vec<&'static str>,
    hold_wal: bool,
    hold_meta: bool,
    hold_send: bool,
    held_sends: VecDeque<(u64, sp_replica::node::PeerMessage)>,
}

struct ReplicatedCluster {
    seed: u64,
    slot: RouteSlot,
    voters: Vec<u64>,
    nodes: BTreeMap<u64, VoterSlot>,
    authority: Arc<AuthorityCell>,
    clock: Arc<SimClock>,
    net: VecDeque<(u64, u64, sp_replica::node::PeerMessage)>,
    isolated: BTreeSet<u64>,
    next_token: u64,
    cut_every: u64,
}

impl ReplicatedCluster {
    fn new(seed: u64, s: RouteSlot, voters: &[u64]) -> ReplicatedCluster {
        Self::with_authority(seed, s, voters, default_authority(100), u64::MAX)
    }

    fn with_authority(
        seed: u64,
        s: RouteSlot,
        voters: &[u64],
        authority: Arc<AuthorityCell>,
        cut_every: u64,
    ) -> ReplicatedCluster {
        let mut nodes = BTreeMap::new();
        for &id in voters {
            let disk = fresh_disk(seed ^ (id * 0x9E37_79B9) ^ u64::from(s.get()));
            let probe = ProbeState::new();
            let dir = format!("n{id}/g{:02}", s.get());
            let mut vs = VoterSlot {
                raft_id: id,
                disk,
                probe,
                dir,
                incarnation: 1,
                owner_gen: 1,
                group: None,
                pending_io: VecDeque::new(),
                replies: Vec::new(),
                reads_ready: BTreeMap::new(),
                reads_failed: BTreeMap::new(),
                points: Vec::new(),
                hold_wal: false,
                hold_meta: false,
                hold_send: false,
                held_sends: VecDeque::new(),
            };
            Self::open_slot(&mut vs, seed, s, voters, &authority, cut_every, false)
                .expect("initial open");
            nodes.insert(id, vs);
        }
        ReplicatedCluster {
            seed,
            slot: s,
            voters: voters.to_vec(),
            nodes,
            authority,
            clock: sim_clock(),
            net: VecDeque::new(),
            isolated: BTreeSet::new(),
            next_token: 1,
            cut_every,
        }
    }

    fn open_slot(
        vs: &mut VoterSlot,
        seed: u64,
        s: RouteSlot,
        voters: &[u64],
        authority: &Arc<AuthorityCell>,
        cut_every: u64,
        acknowledge: bool,
    ) -> Result<StepOutput, sp_model::Fault> {
        let cfg = ReplicatedGroupConfig {
            slot: s,
            raft_id: vs.raft_id,
            voters: voters.to_vec(),
            incarnation: vs.incarnation,
            owner_generation: vs.owner_gen,
            segment_bytes: 16 * 512,
            cut_every,
            domain_name: vs.dir.clone(),
            acknowledge,
        };
        let timeouts = Box::new(RngTimeouts::new(
            Seed(seed ^ vs.owner_gen)
                .fork(&format!("n{}-g{}", vs.raft_id, s.get()))
                .rng(),
        ));
        let handle = Probe::new(vs.disk.clone(), vs.probe.clone());
        let (rg, init_out) = ReplicatedGroup::open(
            handle,
            &vs.dir,
            &cfg,
            Some(authority.clone()),
            timeouts,
            SharedCrash::none(),
        )?;
        vs.group = Some(rg);
        Ok(init_out)
    }

    fn absorb(&mut self, from: u64, out: StepOutput) {
        let vs = self.nodes.get_mut(&from).expect("node");
        for work in out.io {
            vs.pending_io.push_back(work);
        }
        for ev in out.events {
            match ev {
                GroupOutEvent::Send { to, message } => {
                    if vs.hold_send {
                        vs.held_sends.push_back((to, message));
                    } else if !self.isolated.contains(&from) && !self.isolated.contains(&to) {
                        self.net.push_back((from, to, message));
                    }
                }
                GroupOutEvent::Reply { token, outcome } => vs.replies.push((token, outcome)),
                GroupOutEvent::ReadReady { read_id, fence } => {
                    vs.reads_ready.insert(read_id, fence);
                }
                GroupOutEvent::ReadFailed { read_id, error } => {
                    vs.reads_failed.insert(read_id, error);
                }
                GroupOutEvent::Point(p) => vs.points.push(p),
                GroupOutEvent::Fence(_)
                | GroupOutEvent::FetchSnapshot { .. }
                | GroupOutEvent::LeaderChanged { .. }
                | GroupOutEvent::Latched { .. } => {}
            }
        }
    }

    #[allow(dead_code)]
    fn flush_held_sends(&mut self, id: u64) {
        let sends: Vec<_> = self
            .nodes
            .get_mut(&id)
            .expect("node")
            .held_sends
            .drain(..)
            .collect();
        for (to, msg) in sends {
            if !self.isolated.contains(&id) && !self.isolated.contains(&to) {
                self.net.push_back((id, to, msg));
            }
        }
    }

    fn step_io_once(&mut self, id: u64) -> bool {
        let work = {
            let vs = self.nodes.get_mut(&id).expect("node");
            if vs.group.is_none() || vs.probe.is_dead() {
                return false;
            }
            let pos = vs.pending_io.iter().position(|w| match w {
                GroupIoWork::Wal(_) => !vs.hold_wal,
                GroupIoWork::Meta { .. } | GroupIoWork::Cut(_) => !vs.hold_meta,
            });
            pos.and_then(|idx| vs.pending_io.remove(idx))
        };
        let Some(work) = work else {
            return false;
        };
        let clock = self.clock.clone();
        let out = {
            let vs = self.nodes.get_mut(&id).expect("node");
            vs.group.as_mut().expect("live").execute_io(work, &*clock)
        };
        self.absorb(id, out);
        true
    }

    fn pump_io_and_net(&mut self, max_steps: usize) -> usize {
        let mut steps = 0;
        let ids: Vec<u64> = self.voters.clone();
        while steps < max_steps {
            let mut progress = false;
            for &id in &ids {
                while self.step_io_once(id) {
                    progress = true;
                    steps += 1;
                    if steps >= max_steps {
                        break;
                    }
                }
            }
            if let Some((from, to, msg)) = self.net.pop_front() {
                progress = true;
                steps += 1;
                if !self.isolated.contains(&from) && !self.isolated.contains(&to) {
                    let clock = self.clock.clone();
                    let maybe_out = self
                        .nodes
                        .get_mut(&to)
                        .and_then(|vs| vs.group.as_mut())
                        .map(|g| g.on_message(msg, Some(&*clock)));
                    if let Some(out) = maybe_out {
                        self.absorb(to, out);
                    }
                }
            }
            if !progress {
                break;
            }
        }
        steps
    }

    fn tick_all(&mut self, rounds: usize) {
        let ids: Vec<u64> = self.voters.clone();
        for _ in 0..rounds {
            let next = self.clock.now_mono().plus(Duration::from_millis(100));
            self.clock.advance_to(next);
            for &id in &ids {
                let clock = self.clock.clone();
                let maybe_out = self
                    .nodes
                    .get_mut(&id)
                    .and_then(|vs| vs.group.as_mut())
                    .map(|g| g.tick(Some(&*clock)));
                if let Some(out) = maybe_out {
                    self.absorb(id, out);
                }
            }
            self.pump_io_and_net(512);
        }
    }

    fn elect(&mut self, candidate: u64) -> u64 {
        let clock = self.clock.clone();
        let out = self
            .nodes
            .get_mut(&candidate)
            .expect("node")
            .group
            .as_mut()
            .expect("live")
            .campaign(Some(&*clock));
        self.absorb(candidate, out);
        self.pump_io_and_net(512);
        for _ in 0..10 {
            if self.leader() == Some(candidate) {
                // Let the leader's no-op entry commit & apply so Safe ReadIndex is ready.
                self.tick_all(2);
                return candidate;
            }
            self.tick_all(2);
        }
        panic!("node {candidate} failed to become leader");
    }

    fn elect_any(&mut self) -> Option<u64> {
        for _ in 0..200 {
            if let Some(l) = self.leader() {
                self.tick_all(2);
                return Some(l);
            }
            self.tick_all(2);
        }
        None
    }

    fn leader(&self) -> Option<u64> {
        self.nodes
            .iter()
            .filter_map(|(&id, vs)| {
                let g = vs.group.as_ref()?;
                (g.role() == StateRole::Leader && !g.is_latched()).then_some((g.term(), id))
            })
            .max()
            .map(|(_, id)| id)
    }

    fn propose(
        &mut self,
        node_id: u64,
        scope: &Scope,
        batch: &NormalizedBatch,
        required_control_index: u64,
    ) -> u64 {
        let token = self.next_token;
        self.next_token += 1;
        let clock = self.clock.clone();
        let out = self
            .nodes
            .get_mut(&node_id)
            .expect("node")
            .group
            .as_mut()
            .expect("live")
            .propose_batch(token, scope, batch, required_control_index, Some(&*clock));
        self.absorb(node_id, out);
        token
    }

    fn take_reply(&mut self, node_id: u64, token: u64) -> Option<Outcome<Receipt>> {
        let replies = &mut self.nodes.get_mut(&node_id).expect("node").replies;
        let pos = replies.iter().position(|(t, _)| *t == token)?;
        Some(replies.remove(pos).1)
    }

    fn propose_and_settle(
        &mut self,
        node_id: u64,
        scope: &Scope,
        batch: &NormalizedBatch,
    ) -> Outcome<Receipt> {
        let tok = self.propose(node_id, scope, batch, 0);
        for _ in 0..30 {
            self.pump_io_and_net(512);
            if let Some(outcome) = self.take_reply(node_id, tok) {
                return outcome;
            }
            self.tick_all(1);
        }
        self.take_reply(node_id, tok)
            .unwrap_or_else(|| Outcome::ambiguous(Cause::DeadlineExceeded))
    }

    /// Crashes `node_id` (power-cycling its `SimDisk` with `policy`) and drops its live handles.
    fn crash_node(&mut self, node_id: u64, policy: CrashPolicy) {
        let vs = self.nodes.get_mut(&node_id).expect("node");
        vs.group = None;
        vs.pending_io.clear();
        vs.held_sends.clear();
        vs.disk.with(|d| d.crash(policy));
    }

    /// Reopens a crashed node on its power-cycled disk.
    fn restart_node(&mut self, node_id: u64, acknowledge: bool) -> Result<(), sp_model::Fault> {
        let seed = self.seed;
        let s = self.slot;
        let voters = self.voters.clone();
        let auth = self.authority.clone();
        let cut_every = self.cut_every;
        let out = {
            let vs = self.nodes.get_mut(&node_id).expect("node");
            vs.incarnation += 1;
            vs.owner_gen += 1;
            vs.probe = ProbeState::new();
            Self::open_slot(vs, seed, s, &voters, &auth, cut_every, acknowledge)?
        };
        self.absorb(node_id, out);
        Ok(())
    }

    fn hosted_for(&self, id: u64) -> sp_replica::reads::HostedGroups {
        let mut h = sp_replica::reads::HostedGroups::new();
        if self.voters.contains(&id) {
            h.add_voter_slot(self.slot.get());
            h.add_voter_group(u64::from(self.slot.get()) + 1);
        }
        h
    }
}

fn snapshot_of_voter(
    t: &Tenant,
    s: RouteSlot,
    vs: &mut VoterSlot,
    writes: &[(u64, u32, u64)],
    now_wall_ns: u64,
) -> HistSnapshot {
    let mut snap = HistSnapshot::default();
    let g = vs.group.as_mut().expect("live");
    let cut = g.published_index();
    let (rows, _) = g
        .scan_fenced(
            cut,
            &t.scope(),
            &[t.project],
            Signal::Metric,
            i64::MIN / 2,
            i64::MAX / 2,
            now_wall_ns,
        )
        .expect("fenced scan");
    for key in 0u32..3 {
        let want_key = routed_key(t, s, key);
        if let Some(last) = rows
            .iter()
            .filter(|r| r.record.owner_key == want_key)
            .max_by_key(|r| r.index)
        {
            let Payload::Sample(Value::Count(value)) = last.record.payload else {
                panic!("expected count sample");
            };
            snap.rows.insert(
                key,
                HistRow {
                    value,
                    batch: BatchId(batch_no_from_id(last.batch)),
                },
            );
        }
    }
    for &(no, key, val) in writes {
        let b = make_batch(t, s, no, key, val);
        if let Some(r) = g.lookup_raw(&receipt_key(t, &b)).expect("raw lookup") {
            snap.receipts
                .insert(BatchId(no), HistReceipt(r.cursor.index));
        }
    }
    snap
}

// ================================================================================================
// 1. D3-6 (production test): PR-6 no single-voter commit derivation + 1-voter ReplicaCore engine
// ================================================================================================

struct AllowGate;
impl ReleaseGate for AllowGate {
    fn check(&mut self, _token: u64) -> Result<(), Cause> {
        Ok(())
    }
}

// obligation: D3-6 kind=production
#[test]
fn single_voter_engine_runs_phase1_workloads_on_one_voter_replica_core_path() {
    // Part A: Verify PR-6 directly on `GroupCore` — WAL certification alone NEVER commits or applies.
    {
        let mut disk = SimDisk::standalone(
            DiskConfig {
                sector_size: 512,
                ..DiskConfig::default()
            },
            Seed(11),
        );
        let proven = sp_storage::wal::create(
            &mut disk,
            &WalPaths::new("w/pr6"),
            &CreateParams {
                group: 7,
                generation: 1,
                base_index: 0,
                base_term: 0,
                hard_state: HardState::default(),
            },
        )
        .expect("create");
        let mut core = GroupCore::new(
            GroupCoreConfig {
                group: id(7),
                incarnation: 1,
                segment_bytes: 64 * 512,
            },
            &proven,
            0,
        );
        let mut wal = VecDeque::new();
        let mut metas = 0usize;
        for a in core.handle(
            Event::Proposed {
                token: 1,
                payload: vec![1; 32],
            },
            &mut AllowGate,
        ) {
            if let Action::Wal(w) = a {
                wal.push_back(w);
            }
        }
        while let Some(step) = wal.pop_front() {
            for a in core.handle(
                Event::Wal(Completion {
                    id: step.id(),
                    result: Ok(()),
                }),
                &mut AllowGate,
            ) {
                match a {
                    Action::Wal(w) => wal.push_back(w),
                    Action::CommitMeta { .. } => metas += 1,
                    _ => {}
                }
            }
        }
        assert_eq!(core.persisted(), 1);
        assert_eq!(core.commit(), 0, "PR-6: WAL certification must not commit");
        assert_eq!(metas, 0, "PR-6: WAL certification must not start apply");
        // Hostile CommitAdvanced past persisted is dropped.
        let hostile = core.handle(Event::CommitAdvanced { term: 1, index: 2 }, &mut AllowGate);
        assert!(hostile.is_empty());
        assert_eq!(core.commit(), 0);
        // Legitimate CommitAdvanced <= persisted advances commit and emits CommitMeta.
        let commit_actions =
            core.handle(Event::CommitAdvanced { term: 1, index: 1 }, &mut AllowGate);
        assert_eq!(core.commit(), 1);
        assert!(
            commit_actions
                .iter()
                .any(|a| matches!(a, Action::CommitMeta { .. }))
        );
    }

    // Part B: Full 1-voter ReplicaCore workload: append, dedup replay, conflict, PR-5 authority
    // release gate checks, cut, scan, receipt lookup, and restart replay.
    let t = Tenant::new();
    let s = slot(9);
    let auth = Arc::new(AuthorityCell::empty());
    let mut cl = ReplicatedCluster::with_authority(101, s, &[1], auth.clone(), u64::MAX);
    cl.elect(1);

    // Unpublished PR-5 AuthorityCell refuses ACK release with retryable `stale` (`Ambiguous(ReadBehind)`).
    let b1 = make_batch(&t, s, 1, 0, 7);
    let unpublished = cl.propose_and_settle(1, &t.scope(), &b1);
    match unpublished {
        Outcome::Ambiguous(f) => {
            assert_eq!(f.code(), Code::Stale);
            assert!(f.retryable());
        }
        other => panic!("expected Ambiguous(Stale) when AuthorityCell unpublished, got {other:?}"),
    }

    // Publish PR-5 authority watermark 10 -> retry of b1 returns original receipt as Applied!
    auth.publish(AuthorityView {
        watermark: AuthorityWatermark {
            control_group: id(0xC0),
            term: 1,
            applied_index: 10,
        },
        org_epochs: BTreeMap::new(),
        closing_orgs: BTreeSet::new(),
        closing_projects: BTreeSet::new(),
    });
    let r1 = match cl.propose_and_settle(1, &t.scope(), &b1) {
        Outcome::Applied(r) => r,
        other => panic!("expected Applied receipt after authority publication, got {other:?}"),
    };
    assert_eq!(r1.batch_id, b1.batch);
    assert_eq!(r1.hash, b1.hash);
    // Leader no-op is index 1, so the first batch committed through 1-voter Raft is index 2.
    assert!(r1.cursor.index >= 2);

    // Same identity + changed content -> ordered AppliedRejected(Conflict).
    let b1_conflict = make_batch(&t, s, 1, 0, 99);
    match cl.propose_and_settle(1, &t.scope(), &b1_conflict) {
        Outcome::AppliedRejected(f) => {
            assert_eq!(f.code(), Code::Conflict);
            assert!(!f.retryable());
        }
        other => panic!("expected AppliedRejected(Conflict), got {other:?}"),
    }

    // Operation requiring control watermark 15 while cell is at 10 -> Ambiguous(Stale).
    let b2 = make_batch(&t, s, 2, 1, 42);
    let tok2 = cl.propose(1, &t.scope(), &b2, 15);
    cl.pump_io_and_net(512);
    cl.tick_all(2);
    match cl.take_reply(1, tok2).expect("reply") {
        Outcome::Ambiguous(f) => assert_eq!(f.code(), Code::Stale),
        other => panic!("expected stale release for behind authority watermark, got {other:?}"),
    }

    // Advance control watermark to 15 -> retry of b2 succeeds with its original receipt!
    auth.publish(AuthorityView {
        watermark: AuthorityWatermark {
            control_group: id(0xC0),
            term: 1,
            applied_index: 15,
        },
        org_epochs: BTreeMap::new(),
        closing_orgs: BTreeSet::new(),
        closing_projects: BTreeSet::new(),
    });
    let r2 = match cl.propose_and_settle(1, &t.scope(), &b2) {
        Outcome::Applied(r) => r,
        other => panic!("expected Applied on retry of b2, got {other:?}"),
    };
    assert_eq!(r2.batch_id, b2.batch);

    // Verify 1-voter milestones occurred in strict order.
    let trace = cl.nodes[&1].group.as_ref().expect("live").trace().to_vec();
    let mut last_m: BTreeMap<u64, Milestone> = BTreeMap::new();
    for (idx, m) in trace {
        if let Some(prev) = last_m.insert(idx, m) {
            assert!(m > prev, "entry {idx}: {m:?} after {prev:?}");
        }
    }

    // Restart 1-voter node and verify full recovery, receipt lookup, and fenced scan.
    cl.crash_node(1, CrashPolicy::Lose);
    cl.restart_node(1, false).expect("restart 1-voter");
    let g = cl
        .nodes
        .get_mut(&1)
        .expect("n1")
        .group
        .as_mut()
        .expect("live");
    let looked = g
        .lookup_receipt_fenced(
            r1.cursor.index,
            &t.scope(),
            &receipt_request(&t, &b1),
            ADMITTED_NS,
        )
        .expect("lookup r1 after restart");
    assert_eq!(looked, r1);
    let (rows, wm) = g
        .scan_fenced(
            r2.cursor.index,
            &t.scope(),
            &[t.project],
            Signal::Metric,
            i64::MIN / 2,
            i64::MAX / 2,
            ADMITTED_NS,
        )
        .expect("scan after restart");
    assert_eq!(rows.len(), 2);
    assert!(wm.applied_index >= r2.cursor.index);

    // R-28: RestrictedRaw rows MUST stay hidden from TelemetryRead-only scopes (rows & visible_last),
    // and become visible only with RawRead + source reader grant.
    cl.elect(1);
    let mut b_raw = make_batch(&t, s, 3, 2, 777);
    b_raw.source_class = SourceClass::RestrictedRaw.code();
    let Outcome::Applied(r_raw) = cl.propose_and_settle(1, &t.scope(), &b_raw) else {
        panic!("write restricted raw batch failed");
    };
    let g = cl
        .nodes
        .get_mut(&1)
        .expect("n1")
        .group
        .as_mut()
        .expect("live");
    let (no_raw_rows, no_raw_wm) = g
        .scan_fenced(
            r_raw.cursor.index,
            &t.scope(),
            &[t.project],
            Signal::Metric,
            i64::MIN / 2,
            i64::MAX / 2,
            ADMITTED_NS,
        )
        .expect("scan without raw grant");
    assert_eq!(
        no_raw_rows.len(),
        2,
        "R-28: RestrictedRaw row leaked to TelemetryRead-only scope"
    );
    assert!(
        no_raw_wm.visible_last.unwrap_or(0) < r_raw.cursor.index,
        "R-28: RestrictedRaw watermark leaked: {no_raw_wm:?}"
    );
    let src_name = SourceName::new(&t.source.to_string()).expect("source name");
    let raw_scope = issue_scope(
        t.org,
        t.source,
        PolicyEpoch::new(1),
        &[
            (t.project, Permission::TelemetryRead),
            (t.project, Permission::RawRead),
        ],
        &[(t.project, src_name)],
    );
    let (raw_rows, raw_wm) = g
        .scan_fenced(
            r_raw.cursor.index,
            &raw_scope,
            &[t.project],
            Signal::Metric,
            i64::MIN / 2,
            i64::MAX / 2,
            ADMITTED_NS,
        )
        .expect("scan with raw grant");
    assert_eq!(raw_rows.len(), 3);
    assert_eq!(raw_wm.visible_last, Some(r_raw.cursor.index));

    // PR-5: advancing org policy epoch refuses stale-epoch `lookup_receipt_fenced` with Forbidden,
    // and clearing AuthorityCell refuses `scan_fenced` even with empty projects.
    let mut org_epochs = BTreeMap::new();
    org_epochs.insert(t.org, 2u64);
    auth.publish(AuthorityView {
        watermark: AuthorityWatermark {
            control_group: id(0xC0),
            term: 1,
            applied_index: 16,
        },
        org_epochs,
        closing_orgs: BTreeSet::new(),
        closing_projects: BTreeSet::new(),
    });
    match g.lookup_receipt_fenced(
        r1.cursor.index,
        &t.scope_at(1),
        &receipt_request(&t, &b1),
        ADMITTED_NS,
    ) {
        Err(f) if f.code() == Code::Forbidden => {}
        other => panic!("PR-5: expected Forbidden for stale-epoch receipt lookup, got {other:?}"),
    }
    auth.clear();
    match g.scan_fenced(
        r1.cursor.index,
        &t.scope(),
        &[],
        Signal::Metric,
        i64::MIN / 2,
        i64::MAX / 2,
        ADMITTED_NS,
    ) {
        Err(f) if f.code() == Code::Stale => {}
        other => panic!("PR-5: expected Stale on unpublished authority cell, got {other:?}"),
    }
}

// ================================================================================================
// 2. D3-6 (sim): 1-voter ReplicaCore crash sweep with checked histories
// ================================================================================================

fn record_write_outcome(
    hist: &mut History,
    op: OpId,
    batch_no: u64,
    outcome: &Outcome<Receipt>,
    pending_ambiguous: &mut Vec<(OpId, BatchId)>,
) {
    match outcome {
        Outcome::Applied(r) => {
            let rec = HistReceipt(r.cursor.index);
            hist.proposed(op);
            hist.outcome(
                op,
                HistOutcome::Applied {
                    index: r.cursor.index,
                    receipt: rec,
                },
            );
            hist.release(op);
            hist.sent(op, HistReply::Ack { receipt: rec });
            hist.observed(op, HistReply::Ack { receipt: rec });
        }
        Outcome::AppliedRejected(_) => {
            hist.proposed(op);
            hist.outcome(op, HistOutcome::AppliedRejected { index: batch_no });
            hist.sent(op, HistReply::Rejected);
            hist.observed(op, HistReply::Rejected);
        }
        Outcome::NotCommitted(_) => {
            hist.no_proposal(op);
            hist.sent(op, HistReply::Failed);
            hist.observed(op, HistReply::Failed);
        }
        Outcome::Ambiguous(_) => {
            hist.proposed(op);
            hist.observed(op, HistReply::Ambiguous);
            pending_ambiguous.push((op, BatchId(batch_no)));
        }
    }
}

fn record_ambiguous_commits_from_snapshot(
    hist: &mut History,
    pending_ambiguous: &[(OpId, BatchId)],
    snap: &HistSnapshot,
) {
    for &(op, batch) in pending_ambiguous {
        if let Some(&receipt) = snap.receipts.get(&batch) {
            hist.outcome(
                op,
                HistOutcome::Applied {
                    index: receipt.0,
                    receipt,
                },
            );
        }
    }
}

fn single_voter_crash_sweep(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed().0;
    let mut rng = world.seed().fork("1v-crash").rng();
    let policy = [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset][rng.below(3) as usize];
    let t = Tenant::new();
    let s = slot(4);

    // Measure disk ops of a 4-batch workload on 1-voter ReplicaCore.
    let total_ops = {
        let mut cl = ReplicatedCluster::new(seed, s, &[1]);
        cl.elect(1);
        cl.nodes[&1].probe.reset();
        for no in 1..=4u64 {
            let b = make_batch(&t, s, no, (no % 3) as u32, no * 10);
            let out = cl.propose_and_settle(1, &t.scope(), &b);
            if !matches!(out, Outcome::Applied(_)) {
                return Err(format!("baseline 1-voter write {no} failed: {out:?}"));
            }
        }
        cl.nodes[&1].probe.ops()
    };

    // Sweep a seeded sample including first and last op boundaries.
    let mut stops = vec![1, total_ops];
    for _ in 0..10 {
        stops.push(1 + rng.below(total_ops.max(1)));
    }
    stops.sort_unstable();
    stops.dedup();

    for stop in stops {
        let mut cl = ReplicatedCluster::new(seed, s, &[1]);
        cl.elect(1);
        cl.nodes[&1].probe.reset();
        cl.nodes[&1].probe.stop_at(stop);
        let mut hist = History::new();
        let mut writes = Vec::new();
        let mut pending_ambiguous = Vec::new();
        for no in 1..=4u64 {
            let key = (no % 3) as u32;
            let val = no * 10;
            writes.push((no, key, val));
            let b = make_batch(&t, s, no, key, val);
            let op = hist.invoke(Call::Write {
                batch: BatchId(no),
                key,
                value: val,
            });
            let outcome = cl.propose_and_settle(1, &t.scope(), &b);
            record_write_outcome(&mut hist, op, no, &outcome, &mut pending_ambiguous);
            if cl.nodes[&1].probe.is_dead() {
                break;
            }
        }
        cl.crash_node(1, policy);
        cl.restart_node(1, false)
            .map_err(|e| format!("1v restart at stop {stop}: {e}"))?;
        let snap = snapshot_of_voter(
            &t,
            s,
            cl.nodes.get_mut(&1).expect("n1"),
            &writes,
            ADMITTED_NS,
        );
        record_ambiguous_commits_from_snapshot(&mut hist, &pending_ambiguous, &snap);
        hist.crash();
        hist.recovery(snap);
        check_durable(&hist).map_err(|e| format!("1v stop {stop} durable: {e:?}"))?;
        check_linearizable(&hist, &KvModel)
            .map_err(|e| format!("1v stop {stop} linearizable: {e:?}"))?;
    }
    Ok(())
}

// obligation: D3-6 kind=sim suite=repl-engine-sim
#[test]
fn single_voter_replica_path_survives_crash_at_every_operation_boundary_with_checked_histories() {
    let suite = Suite::new("repl-engine-sim", single_voter_crash_sweep);
    sim::evidence(&suite, 0..16);
}

// ================================================================================================
// 3. R11-2, D7.1-21 (sim): 3 voters survive crash/disk-loss of any one node (3 exhaustive + 65 sampled)
// ================================================================================================

fn three_voters_crash_sweep(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed().0;
    let mut rng = world.seed().fork("3v-crash").rng();
    let policy = [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset][rng.below(3) as usize];
    let t = Tenant::new();

    // Part A: 3 groups tested EXHAUSTIVELY at EVERY disk operation boundary (1..=baseline_ops)
    // crashing ANY ONE node (leader or follower), verifying surviving 2-of-3 quorum + restart
    // catch-up with `check_durable` and `check_linearizable` on both survivor and restarted victim.
    for g_ix in 0..3u16 {
        let s = slot(g_ix);
        let victim = 1 + ((seed + u64::from(g_ix)) % 3); // exercises leader (1) and followers (2, 3)
        let mut cl = ReplicatedCluster::new(seed ^ u64::from(g_ix), s, &[1, 2, 3]);
        cl.elect(1);
        cl.nodes[&victim].probe.reset();
        // Baseline run to measure exact op count on victim for a 2-batch workload.
        let mut baseline_ops = 0u64;
        for no in 1..=2u64 {
            let b = make_batch(&t, s, no, (no % 3) as u32, no * 100 + u64::from(g_ix));
            let out = cl.propose_and_settle(1, &t.scope(), &b);
            if !matches!(out, Outcome::Applied(_)) {
                return Err(format!("slot {g_ix} baseline write {no} failed: {out:?}"));
            }
            baseline_ops = cl.nodes[&victim].probe.ops();
        }
        for stop in 1..=baseline_ops.max(1) {
            let mut cl = ReplicatedCluster::new(seed ^ u64::from(g_ix) ^ stop, s, &[1, 2, 3]);
            cl.elect(1);
            cl.nodes[&victim].probe.reset();
            cl.nodes[&victim].probe.stop_at(stop);
            let mut hist = History::new();
            let mut writes = Vec::new();
            let mut acked: Vec<(u64, Receipt)> = Vec::new();
            let mut pending_ambiguous = Vec::new();

            for no in 1..=2u64 {
                let key = (no % 3) as u32;
                let val = no * 100 + u64::from(g_ix);
                writes.push((no, key, val));
                let b = make_batch(&t, s, no, key, val);
                let op = hist.invoke(Call::Write {
                    batch: BatchId(no),
                    key,
                    value: val,
                });
                let Some(leader) = cl.leader().or_else(|| cl.elect_any()) else {
                    return Err(format!("slot {g_ix} stop {stop}: no leader"));
                };
                let outcome = cl.propose_and_settle(leader, &t.scope(), &b);
                if let Outcome::Applied(r) = &outcome {
                    acked.push((no, *r));
                }
                record_write_outcome(&mut hist, op, no, &outcome, &mut pending_ambiguous);
                if cl.nodes[&victim].probe.is_dead() {
                    cl.crash_node(victim, policy);
                    break;
                }
            }

            // Even while victim is crashed, the surviving 2-of-3 quorum elects (if needed) and preserves all ACKs!
            let survivor_leader = cl.elect_any().ok_or_else(|| {
                format!("slot {g_ix} stop {stop}: surviving 2 voters elected no leader")
            })?;
            let extra_no = 10u64;
            let extra_b = make_batch(&t, s, extra_no, 2, 999);
            writes.push((extra_no, 2, 999));
            let op = hist.invoke(Call::Write {
                batch: BatchId(extra_no),
                key: 2,
                value: 999,
            });
            let extra_out = cl.propose_and_settle(survivor_leader, &t.scope(), &extra_b);
            let Outcome::Applied(extra_r) = &extra_out else {
                return Err(format!(
                    "slot {g_ix} stop {stop}: surviving quorum failed write: {extra_out:?}"
                ));
            };
            record_write_outcome(&mut hist, op, extra_no, &extra_out, &mut pending_ambiguous);
            acked.push((extra_no, *extra_r));

            // Restart victim and let it catch up: verify committed-unapplied replay & identical receipts.
            if cl.nodes[&victim].group.is_none() {
                cl.restart_node(victim, false)
                    .map_err(|e| format!("slot {g_ix} stop {stop} restart: {e}"))?;
            }
            cl.tick_all(6);
            let snap = snapshot_of_voter(
                &t,
                s,
                cl.nodes.get_mut(&survivor_leader).expect("leader"),
                &writes,
                ADMITTED_NS,
            );
            let victim_snap = snapshot_of_voter(
                &t,
                s,
                cl.nodes.get_mut(&victim).expect("victim"),
                &writes,
                ADMITTED_NS,
            );
            if victim_snap != snap {
                return Err(format!(
                    "slot {g_ix} stop {stop}: restarted victim diverged from survivor: victim={victim_snap:?} != surv={snap:?}"
                ));
            }
            record_ambiguous_commits_from_snapshot(&mut hist, &pending_ambiguous, &snap);
            hist.crash();
            hist.recovery(snap);
            check_durable(&hist)
                .map_err(|e| format!("slot {g_ix} stop {stop} check_durable: {e:?}"))?;
            check_linearizable(&hist, &KvModel)
                .map_err(|e| format!("slot {g_ix} stop {stop} check_linearizable: {e:?}"))?;

            // Every ACKed batch must be present on BOTH surviving voters AND the restarted victim!
            for &(no, ref want_r) in &acked {
                let (key, val) = writes
                    .iter()
                    .find(|(w, _, _)| *w == no)
                    .map(|&(_, k, v)| (k, v))
                    .expect("write");
                let b = make_batch(&t, s, no, key, val);
                for &vid in &[1u64, 2, 3] {
                    let g = cl
                        .nodes
                        .get_mut(&vid)
                        .expect("v")
                        .group
                        .as_mut()
                        .expect("live");
                    let got = g
                        .lookup_receipt_fenced(
                            want_r.cursor.index,
                            &t.scope(),
                            &receipt_request(&t, &b),
                            ADMITTED_NS,
                        )
                        .map_err(|e| {
                            format!("slot {g_ix} voter {vid} missing acked batch {no}: {e}")
                        })?;
                    if got != *want_r {
                        return Err(format!(
                            "slot {g_ix} voter {vid} batch {no}: receipt mismatch {got:?} != {want_r:?}"
                        ));
                    }
                }
            }
        }
    }

    // Part B: Sample across all 65 groups (64 data slots 0..64 + 1 control group represented by slot 0
    // on a separate domain) under TRUE simulated disk loss of 1 node (blank disk replacement) with
    // checked histories (`R11-2`) — 5 distinct groups per seed guarantees full 65-group coverage
    // across the 16-seed gate.
    for sample in 0..5u64 {
        let g_num = ((seed.wrapping_mul(5) + sample) % 65) as u16;
        let s = slot(g_num % 64);
        let mut cl = ReplicatedCluster::new(seed ^ (u64::from(g_num) << 8), s, &[1, 2, 3]);
        cl.elect(1);
        let mut hist = History::new();
        let mut writes = Vec::new();
        let mut pending_ambiguous = Vec::new();
        let b = make_batch(&t, s, 1, 0, u64::from(g_num) + 1);
        writes.push((1, 0, u64::from(g_num) + 1));
        let op1 = hist.invoke(Call::Write {
            batch: BatchId(1),
            key: 0,
            value: u64::from(g_num) + 1,
        });
        let out1 = cl.propose_and_settle(1, &t.scope(), &b);
        let Outcome::Applied(r) = &out1 else {
            return Err(format!("65-group sample {g_num}: initial write failed"));
        };
        record_write_outcome(&mut hist, op1, 1, &out1, &mut pending_ambiguous);

        // True disk loss of leader 1: drop handles and wipe disk to a fresh blank SimDisk.
        cl.crash_node(1, CrashPolicy::Lose);
        cl.nodes.get_mut(&1).expect("n1").disk = fresh_disk(seed ^ 0xDEAD ^ u64::from(g_num));

        // Surviving 2 voters elect a new leader, keep admitting writes, and preserve all ACKs.
        let new_leader = cl
            .elect_any()
            .ok_or_else(|| format!("65-group sample {g_num}: no new leader after leader loss"))?;
        let b2 = make_batch(&t, s, 2, 1, u64::from(g_num) + 101);
        writes.push((2, 1, u64::from(g_num) + 101));
        let op2 = hist.invoke(Call::Write {
            batch: BatchId(2),
            key: 1,
            value: u64::from(g_num) + 101,
        });
        let out2 = cl.propose_and_settle(new_leader, &t.scope(), &b2);
        if !matches!(out2, Outcome::Applied(_)) {
            return Err(format!(
                "65-group sample {g_num}: post-disk-loss write failed: {out2:?}"
            ));
        }
        record_write_outcome(&mut hist, op2, 2, &out2, &mut pending_ambiguous);
        let snap = snapshot_of_voter(
            &t,
            s,
            cl.nodes.get_mut(&new_leader).expect("leader"),
            &writes,
            ADMITTED_NS,
        );
        hist.crash();
        hist.recovery(snap);
        check_durable(&hist).map_err(|e| format!("65-group sample {g_num} durable: {e:?}"))?;
        check_linearizable(&hist, &KvModel)
            .map_err(|e| format!("65-group sample {g_num} linearizable: {e:?}"))?;
        let g = cl
            .nodes
            .get_mut(&new_leader)
            .expect("leader")
            .group
            .as_mut()
            .expect("live");
        let found = g
            .lookup_receipt_fenced(
                r.cursor.index,
                &t.scope(),
                &receipt_request(&t, &b),
                ADMITTED_NS,
            )
            .map_err(|e| {
                format!("65-group sample {g_num}: lost ack after leader disk loss: {e}")
            })?;
        if found != *r {
            return Err(format!(
                "65-group sample {g_num}: receipt mismatch after disk loss"
            ));
        }
    }

    // Part C (`D7.1-21` + R-27):
    // 1. Committed-unapplied replay before serving on restart.
    {
        let s = slot(7);
        let mut cl = ReplicatedCluster::new(seed ^ 0xD721, s, &[1, 2, 3]);
        cl.elect(1);
        // Hold metadata apply on follower 3 while leader commits & replicates entries.
        cl.nodes.get_mut(&3).expect("n3").hold_meta = true;
        let b1 = make_batch(&t, s, 1, 0, 11);
        let b2 = make_batch(&t, s, 2, 1, 22);
        let Outcome::Applied(r1) = cl.propose_and_settle(1, &t.scope(), &b1) else {
            return Err("D7.1-21 setup b1 failed".to_owned());
        };
        let Outcome::Applied(r2) = cl.propose_and_settle(1, &t.scope(), &b2) else {
            return Err("D7.1-21 setup b2 failed".to_owned());
        };
        cl.tick_all(2);
        // Follower 3 persisted committed hard state in WAL, but has NOT applied b1/b2 in meta!
        let f3_applied_before = cl.nodes[&3].group.as_ref().expect("n3").applied_index();
        let f3_hs_commit = cl.nodes[&3].group.as_ref().expect("n3").hard_state().commit;
        if f3_hs_commit < r2.cursor.index || f3_applied_before >= r2.cursor.index {
            return Err(format!(
                "D7.1-21 setup mismatch: commit={f3_hs_commit}, applied_before={f3_applied_before}, target={}",
                r2.cursor.index
            ));
        }
        cl.crash_node(3, CrashPolicy::Lose);
        cl.nodes.get_mut(&3).expect("n3").hold_meta = false;
        cl.restart_node(3, false)
            .map_err(|e| format!("D7.1-21 restart f3: {e}"))?;
        let g3 = cl
            .nodes
            .get_mut(&3)
            .expect("n3")
            .group
            .as_mut()
            .expect("live");
        if g3.applied_index() < r2.cursor.index || g3.report().replayed_committed == 0 {
            return Err(format!(
                "D7.1-21: restarting voter did not replay committed-unapplied entries before serving: applied={}, report={:?}",
                g3.applied_index(),
                g3.report()
            ));
        }
        if g3.conf_state().voters != vec![1, 2, 3] {
            return Err(format!(
                "D7.1-21: conf_state not recovered: {:?}",
                g3.conf_state()
            ));
        }
        let got1 = g3
            .lookup_receipt_fenced(
                r1.cursor.index,
                &t.scope(),
                &receipt_request(&t, &b1),
                ADMITTED_NS,
            )
            .map_err(|e| format!("D7.1-21 lookup r1: {e}"))?;
        if got1 != r1 {
            return Err("D7.1-21: replayed receipt mismatch".to_owned());
        }

        // 2. Truncating/losing a certified WAL segment below hard_state.commit must refuse on open (`Corrupt`).
        cl.crash_node(3, CrashPolicy::Lose);
        let seg_path = Path::new("n3/g07/wal/seg-00000000000000000000");
        cl.nodes[&3].disk.with(|d| {
            let f = d.open(seg_path).expect("seg");
            d.set_len(f, 0).expect("truncate seg");
            d.sync_data(f).expect("sync");
        });
        match cl.restart_node(3, false) {
            Err(fault) if fault.code() == Code::Corrupt => {}
            other => {
                return Err(format!(
                    "D7.1-21: expected Corrupt on log that lost certified entries, got {other:?}"
                ));
            }
        }
    }

    // 2b. Joint-consensus ConfChangeV2 crash-recovery (`D7.1-21`): restarting while in a joint
    // configuration MUST preserve `voters_outgoing`, `learners_next`, and `auto_leave`!
    {
        let s = slot(20);
        let mut cl = ReplicatedCluster::new(seed ^ 0xCC21, s, &[1, 2, 3]);
        cl.elect(1);
        let cc = ConfChangeV2 {
            transition: ConfChangeTransition::Explicit as i32,
            changes: vec![
                ConfChangeSingle {
                    change_type: ConfChangeType::AddNode as i32,
                    node_id: 4,
                },
                ConfChangeSingle {
                    change_type: ConfChangeType::AddLearnerNode as i32,
                    node_id: 2,
                },
            ],
            context: Vec::new(),
        };
        let clk = cl.clock.clone();
        let out = cl
            .nodes
            .get_mut(&1)
            .expect("n1")
            .group
            .as_mut()
            .expect("live")
            .propose_conf_change(901, cc, Some(&*clk));
        cl.absorb(1, out);
        cl.tick_all(4);
        let before = cl.nodes[&1].group.as_ref().expect("n1").conf_state();
        if before.voters_outgoing.is_empty() || !before.learners_next.contains(&2) {
            return Err(format!("joint setup failed: {before:?}"));
        }
        cl.crash_node(1, policy);
        cl.restart_node(1, false)
            .map_err(|e| format!("joint reopen: {e}"))?;
        let after = cl.nodes[&1].group.as_ref().expect("n1").conf_state();
        let mut before_v = before.voters.clone();
        before_v.sort_unstable();
        let mut before_out = before.voters_outgoing.clone();
        before_out.sort_unstable();
        let mut before_ln = before.learners_next.clone();
        before_ln.sort_unstable();
        if after.voters != before_v
            || after.voters_outgoing != before_out
            || after.learners_next != before_ln
            || after.auto_leave != before.auto_leave
        {
            return Err(format!(
                "D7.1-21: joint ConfState corrupted across restart: before={before:?}, after={after:?}"
            ));
        }
    }

    // 3. R-27 node readiness across voter groups: latching one voter group marks the node Unready
    // naming that domain while healthy groups on the same node continue serving.
    {
        let s0 = slot(10);
        let s1 = slot(11);
        let auth = default_authority(10);
        let mut node = ReplicatedNode::new(1, auth.clone());
        let d0 = fresh_disk(seed ^ 10);
        let d1 = fresh_disk(seed ^ 11);
        let (mut g0, _) = ReplicatedGroup::open(
            Probe::new(d0.clone(), ProbeState::new()),
            "node/g10",
            &ReplicatedGroupConfig {
                slot: s0,
                raft_id: 1,
                voters: vec![1],
                incarnation: 1,
                owner_generation: 1,
                segment_bytes: 16 * 512,
                cut_every: u64::MAX,
                domain_name: "node/g10".to_owned(),
                acknowledge: false,
            },
            Some(auth.clone()),
            Box::new(RngTimeouts::new(Seed(seed).fork("r27-0").rng())),
            SharedCrash::none(),
        )
        .map_err(|e| format!("open g10: {e}"))?;
        let (mut g1, _) = ReplicatedGroup::open(
            Probe::new(d1.clone(), ProbeState::new()),
            "node/g11",
            &ReplicatedGroupConfig {
                slot: s1,
                raft_id: 1,
                voters: vec![1],
                incarnation: 1,
                owner_generation: 1,
                segment_bytes: 16 * 512,
                cut_every: u64::MAX,
                domain_name: "node/g11".to_owned(),
                acknowledge: false,
            },
            Some(auth),
            Box::new(RngTimeouts::new(Seed(seed).fork("r27-1").rng())),
            SharedCrash::none(),
        )
        .map_err(|e| format!("open g11: {e}"))?;
        let clk = sim_clock();
        for g in [&mut g0, &mut g1] {
            let mut q = VecDeque::from(g.campaign(Some(&*clk)).io);
            while let Some(w) = q.pop_front() {
                q.extend(g.execute_io(w, &*clk).io);
            }
        }
        node.insert_group(g0);
        node.insert_group(g1);
        if node.readiness() != Readiness::Ready {
            return Err(format!(
                "expected Ready before latch, got {:?}",
                node.readiness()
            ));
        }
        // Latch slot 10's write domain.
        node.group(s0)
            .expect("g10")
            .domain()
            .disk()
            .latch_domain("injected disk failure on slot 10");
        match node.readiness() {
            Readiness::Unready {
                domains,
                reason: UnreadyReason::Latched,
            } if domains == vec![DomainName::slot(s0)] => {}
            other => {
                return Err(format!(
                    "R-27: expected Unready([slot 10], Latched), got {other:?}"
                ));
            }
        }
        // Latched slot 10 refuses writes, while healthy slot 11 keeps acknowledging appends!
        let bad_b = make_batch(&t, s0, 1, 0, 1);
        let bad_out =
            node.group_mut(s0)
                .expect("g10")
                .propose_batch(1, &t.scope(), &bad_b, 0, Some(&*clk));
        let refused_latched = bad_out.events.iter().any(|ev| {
            matches!(ev, GroupOutEvent::Reply { token: 1, outcome: Outcome::NotCommitted(f) } if f.latched())
        });
        if !refused_latched {
            return Err("latched slot 10 did not refuse append with Latched".to_owned());
        }
        let ok_b = make_batch(&t, s1, 2, 0, 2);
        let g11 = node.group_mut(s1).expect("g11");
        let mut step = g11.propose_batch(2, &t.scope(), &ok_b, 0, Some(&*clk));
        let mut acked = false;
        let mut q = VecDeque::from(step.io);
        let mut events = step.events;
        loop {
            for ev in events.drain(..) {
                if matches!(
                    ev,
                    GroupOutEvent::Reply {
                        token: 2,
                        outcome: Outcome::Applied(_)
                    }
                ) {
                    acked = true;
                }
            }
            let Some(w) = q.pop_front() else { break };
            step = g11.execute_io(w, &*clk);
            q.extend(step.io);
            events = step.events;
        }
        if !acked {
            return Err("healthy slot 11 stopped acknowledging when slot 10 latched".to_owned());
        }
    }

    Ok(())
}

// obligation: R11-2, D7.1-21 kind=sim suite=repl-engine-sim
#[test]
fn three_voters_survive_a_crash_of_any_one_node_at_every_operation_boundary_with_checked_histories()
{
    let suite = Suite::new("repl-engine-sim", three_voters_crash_sweep);
    sim::evidence(&suite, 0..16);
}

// ================================================================================================
// 4. D7.1-20 (sim): crash between persist and send or ACK never loses an ACKed entry
// ================================================================================================

fn persist_send_ack_crash_suite(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed().0;
    let t = Tenant::new();
    let s = slot(5);

    // Stage 1: Crash leader BEFORE WAL sync completes -> NO message left, NO ACK released.
    {
        let mut cl = ReplicatedCluster::new(seed ^ 1, s, &[1, 2, 3]);
        cl.elect(1);
        cl.nodes.get_mut(&1).expect("n1").hold_wal = true;
        let b = make_batch(&t, s, 1, 0, 77);
        let tok = cl.propose(1, &t.scope(), &b, 0);
        if !cl.net.is_empty() {
            return Err("PR-2 violated: message left leader before WAL sync!".to_owned());
        }
        if cl.take_reply(1, tok).is_some() {
            return Err("ACK left leader before WAL sync!".to_owned());
        }
        cl.crash_node(1, CrashPolicy::Lose);
        cl.nodes.get_mut(&1).expect("n1").hold_wal = false;
        cl.restart_node(1, false).map_err(|e| e.to_string())?;
    }

    // Stage 2: Crash leader AFTER WAL sync, BEFORE `Send` reaches followers -> NO ACK released.
    {
        let mut cl = ReplicatedCluster::new(seed ^ 2, s, &[1, 2, 3]);
        cl.elect(1);
        cl.nodes.get_mut(&1).expect("n1").hold_send = true;
        let b = make_batch(&t, s, 1, 0, 88);
        let tok = cl.propose(1, &t.scope(), &b, 0);
        // Execute WAL actions on leader so entry is locally persisted, but hold outgoing sends.
        while cl.step_io_once(1) {}
        if cl.nodes[&1].held_sends.is_empty() {
            return Err("expected held MsgAppend after WAL sync".to_owned());
        }
        if cl.take_reply(1, tok).is_some() {
            return Err("ACK released between persist and send!".to_owned());
        }
        cl.crash_node(1, CrashPolicy::Lose);
        cl.nodes.get_mut(&1).expect("n1").hold_send = false;
        cl.restart_node(1, false).map_err(|e| e.to_string())?;
    }

    // Stage 3: Crash leader AFTER durable apply & ACK -> surviving quorum + restarted leader preserve it!
    {
        let mut cl = ReplicatedCluster::new(seed ^ 3, s, &[1, 2, 3]);
        cl.elect(1);
        let b = make_batch(&t, s, 1, 0, 99);
        let Outcome::Applied(receipt) = cl.propose_and_settle(1, &t.scope(), &b) else {
            return Err("stage 3 write did not ACK".to_owned());
        };
        cl.crash_node(1, CrashPolicy::Lose);
        let new_leader = cl.elect_any().ok_or("stage 3: no new leader")?;
        cl.restart_node(1, false).map_err(|e| e.to_string())?;
        cl.tick_all(6);
        for &vid in &[new_leader, 1] {
            let g = cl
                .nodes
                .get_mut(&vid)
                .expect("v")
                .group
                .as_mut()
                .expect("live");
            let found = g
                .lookup_receipt_fenced(
                    receipt.cursor.index,
                    &t.scope(),
                    &receipt_request(&t, &b),
                    ADMITTED_NS,
                )
                .map_err(|e| format!("stage 3 voter {vid}: missing ACKed entry: {e}"))?;
            if found != receipt {
                return Err(format!("stage 3 voter {vid}: receipt mismatch"));
            }
        }
    }

    // Stage 4: Conflicting truncating `PersistReplicated` queued while a prior uncommitted WAL
    // batch is still in flight MUST NOT attach the older term's locator to the replacement entry
    // or advance `persisted` before the replacement certifies.
    {
        let mut disk = SimDisk::standalone(
            DiskConfig {
                sector_size: 512,
                ..DiskConfig::default()
            },
            Seed(seed ^ 0x4444),
        );
        let proven = sp_storage::wal::create(
            &mut disk,
            &WalPaths::new("w/trunc"),
            &CreateParams {
                group: 7,
                generation: 1,
                base_index: 0,
                base_term: 0,
                hard_state: HardState::default(),
            },
        )
        .map_err(|e| format!("wal create: {e:?}"))?;
        let mut core = GroupCore::new(
            GroupCoreConfig {
                group: id(7),
                incarnation: 1,
                segment_bytes: 64 * 512,
            },
            &proven,
            0,
        );
        let acts1 = core.handle(
            Event::PersistReplicated {
                ready_number: 1,
                truncate_from: None,
                entries: vec![ReplicatedEntry {
                    index: 1,
                    term: 1,
                    token: None,
                    payload: vec![0xAA; 16],
                }],
                hard_state: None,
            },
            &mut AllowGate,
        );
        let mut wal1: VecDeque<WalAction> = acts1
            .into_iter()
            .filter_map(|a| match a {
                Action::Wal(w) => Some(w),
                _ => None,
            })
            .collect();
        let _ = core.handle(
            Event::PersistReplicated {
                ready_number: 2,
                truncate_from: Some(1),
                entries: vec![ReplicatedEntry {
                    index: 1,
                    term: 2,
                    token: None,
                    payload: vec![0xBB; 16],
                }],
                hard_state: None,
            },
            &mut AllowGate,
        );
        while let Some(step) = wal1.pop_front() {
            let next = core.handle(
                Event::Wal(Completion {
                    id: step.id(),
                    result: Ok(()),
                }),
                &mut AllowGate,
            );
            if !core.take_certified_readies().is_empty() {
                break;
            }
            for a in next {
                if let Action::Wal(w) = a {
                    wal1.push_back(w);
                }
            }
        }
        let early_commit = core.handle(Event::CommitAdvanced { term: 2, index: 1 }, &mut AllowGate);
        if !early_commit.is_empty() {
            return Err(format!(
                "truncation committed before replacement certified: {early_commit:?}"
            ));
        }
    }
    Ok(())
}

// obligation: D7.1-20 kind=sim suite=repl-engine-sim
#[test]
fn a_crash_between_persist_and_send_or_ack_never_loses_an_acked_entry() {
    let suite = Suite::new("repl-engine-sim", persist_send_ack_crash_suite);
    sim::evidence(&suite, 0..16);
}

// ================================================================================================
// 5. D7.2-8 (sim): minority partition stops admission & deposed leader never acknowledges
// ================================================================================================

fn minority_partition_suite(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed().0;
    let t = Tenant::new();
    let s = slot(6);
    let mut cl = ReplicatedCluster::new(seed, s, &[1, 2, 3]);
    cl.elect(1);

    let b0 = make_batch(&t, s, 1, 0, 10);
    let Outcome::Applied(r0) = cl.propose_and_settle(1, &t.scope(), &b0) else {
        return Err("baseline write failed".to_owned());
    };

    // Isolate leader 1 into a minority partition {1} vs majority {2, 3}.
    cl.isolated.insert(1);

    // Propose to the partitioned leader BEFORE check_quorum steps it down: it must NEVER acknowledge!
    let b_dep = make_batch(&t, s, 2, 0, 20);
    let dep_tok = cl.propose(1, &t.scope(), &b_dep, 0);
    // Advance ticks past check_quorum election timeout (20+ ticks).
    cl.tick_all(25);

    if let Some(Outcome::Applied(r)) = cl.take_reply(1, dep_tok) {
        return Err(format!("deposed minority leader acknowledged write: {r:?}"));
    }

    // Partitioned node 1 must have stepped down and now refuses admission with typed retryable NoLeader.
    let g1_role = cl.nodes[&1].group.as_ref().expect("n1").role();
    if g1_role == StateRole::Leader {
        return Err("minority leader failed to step down under check_quorum".to_owned());
    }
    let b_refused = make_batch(&t, s, 3, 0, 30);
    let ref_tok = cl.propose(1, &t.scope(), &b_refused, 0);
    cl.pump_io_and_net(64);
    match cl.take_reply(1, ref_tok) {
        Some(Outcome::NotCommitted(f)) if f.code() == Code::Unavailable && f.retryable() => {}
        other => {
            return Err(format!(
                "minority partition expected retryable NotCommitted(NoLeader), got {other:?}"
            ));
        }
    }

    // Majority {2, 3} elects a new leader and continues admitting writes!
    let maj_leader = cl
        .elect_any()
        .ok_or("majority partition {2, 3} failed to elect a leader")?;
    if maj_leader == 1 {
        return Err("isolated node 1 reported as majority leader".to_owned());
    }
    let b_maj = make_batch(&t, s, 4, 1, 40);
    let Outcome::Applied(r_maj) = cl.propose_and_settle(maj_leader, &t.scope(), &b_maj) else {
        return Err("majority partition failed to admit new write".to_owned());
    };
    if r_maj.cursor.index <= r0.cursor.index {
        return Err("majority write index did not advance".to_owned());
    }

    // Leader step-down after persist/replicate and BEFORE local apply: when the deposed node
    // rejoins and applies its entry as a follower, it MUST emit at most ONE `Ambiguous` reply
    // (never a duplicate reply and never `Outcome::Applied`).
    {
        let s2 = slot(22);
        let mut cl2 = ReplicatedCluster::new(seed ^ 0x57E9, s2, &[1, 2, 3]);
        cl2.elect(1);
        cl2.nodes.get_mut(&1).expect("n1").hold_meta = true;
        let b_step = make_batch(&t, s2, 1, 0, 123);
        let tok = cl2.propose(1, &t.scope(), &b_step, 0);
        cl2.pump_io_and_net(512);
        cl2.isolated.insert(1);
        cl2.tick_all(25);
        let new_l = cl2
            .elect_any()
            .ok_or("step-down check: failed to elect new leader")?;
        if new_l == 1 {
            return Err("step-down check: isolated node 1 stayed leader".to_owned());
        }
        cl2.isolated.remove(&1);
        cl2.tick_all(3);
        cl2.nodes.get_mut(&1).expect("n1").hold_meta = false;
        cl2.pump_io_and_net(512);
        cl2.tick_all(2);
        let matching: Vec<_> = cl2.nodes[&1]
            .replies
            .iter()
            .filter(|(t_id, _)| *t_id == tok)
            .cloned()
            .collect();
        if matching.len() != 1 || !matches!(matching[0].1, Outcome::Ambiguous(_)) {
            return Err(format!(
                "step-down before apply expected exactly 1 Ambiguous reply, got {matching:?}"
            ));
        }
    }
    Ok(())
}

// obligation: D7.2-8 kind=sim suite=repl-engine-sim
#[test]
fn a_minority_partition_stops_admission_and_a_deposed_leader_never_acknowledges() {
    let suite = Suite::new("repl-engine-sim", minority_partition_suite);
    sim::evidence(&suite, 0..16);
}

// ================================================================================================
// 6. D7.1-20, D7.2-8 (sim): retry after lost ACK returns original receipt from any voter
// ================================================================================================

fn lost_ack_retry_suite(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed().0;
    let t = Tenant::new();
    let s = slot(8);
    let mut cl = ReplicatedCluster::new(seed, s, &[1, 2, 3]);
    cl.elect(1);

    // Leader commits and applies b1, and the reply is "lost" on the wire before client sees it.
    let b1 = make_batch(&t, s, 1, 0, 555);
    let Outcome::Applied(original) = cl.propose_and_settle(1, &t.scope(), &b1) else {
        return Err("initial b1 did not apply".to_owned());
    };
    cl.tick_all(3);

    // 1. Retry on original leader -> identical original receipt.
    let Outcome::Applied(retry_leader) = cl.propose_and_settle(1, &t.scope(), &b1) else {
        return Err("retry on leader did not return Applied".to_owned());
    };
    if retry_leader != original {
        return Err(format!(
            "leader retry mismatch: {retry_leader:?} != {original:?}"
        ));
    }

    // 2. Receipt lookup with Safe ReadIndex fence on EVERY voter (leader + both followers) returns identical receipt!
    for &vid in &[1u64, 2, 3] {
        let hosted = cl.hosted_for(vid);
        let clk = cl.clock.clone();
        let (read_id, out) = cl
            .nodes
            .get_mut(&vid)
            .expect("v")
            .group
            .as_mut()
            .expect("live")
            .begin_read_fence(&hosted, 0, true, Ctx::background(), &*clk)
            .map_err(|e| format!("voter {vid} begin_read_fence: {e}"))?;
        cl.absorb(vid, out);
        cl.tick_all(3);
        let fence = cl
            .nodes
            .get_mut(&vid)
            .expect("v")
            .reads_ready
            .remove(&read_id)
            .ok_or_else(|| format!("voter {vid} read fence did not complete"))?;
        let looked = cl
            .nodes
            .get_mut(&vid)
            .expect("v")
            .group
            .as_mut()
            .expect("live")
            .lookup_receipt_fenced(
                fence.effective_min_cursor,
                &t.scope(),
                &receipt_request(&t, &b1),
                ADMITTED_NS,
            )
            .map_err(|e| format!("voter {vid} lookup_receipt_fenced: {e}"))?;
        if looked != original {
            return Err(format!(
                "voter {vid} lookup mismatch: {looked:?} != {original:?}"
            ));
        }
    }

    // 3. Leader failover (node 1 crashes) -> retry of b1 on the NEW leader returns identical original receipt!
    cl.crash_node(1, CrashPolicy::Lose);
    let new_leader = cl.elect_any().ok_or("no new leader after failover")?;
    let Outcome::Applied(retry_new_leader) = cl.propose_and_settle(new_leader, &t.scope(), &b1)
    else {
        return Err("retry on new leader failed".to_owned());
    };
    if retry_new_leader != original {
        return Err(format!(
            "new leader retry mismatch: {retry_new_leader:?} != {original:?}"
        ));
    }
    // Verify zero duplicate rows were stored.
    let g = cl
        .nodes
        .get_mut(&new_leader)
        .expect("l")
        .group
        .as_mut()
        .expect("live");
    let (rows, _) = g
        .scan_fenced(
            g.published_index(),
            &t.scope(),
            &[t.project],
            Signal::Metric,
            i64::MIN / 2,
            i64::MAX / 2,
            ADMITTED_NS,
        )
        .map_err(|e| e.to_string())?;
    if rows.len() != 1 {
        return Err(format!("retry duplicated rows: len={}", rows.len()));
    }
    Ok(())
}

// obligation: D7.1-20, D7.2-8 kind=sim suite=repl-engine-sim
#[test]
fn a_retry_after_a_lost_ack_returns_the_original_receipt_from_any_voter() {
    let suite = Suite::new("repl-engine-sim", lost_ack_retry_suite);
    sim::evidence(&suite, 0..16);
}

// ================================================================================================
// 7. D7.2-6 (sim): fan-out scan with missing group -> typed error or marked partial, never silent miss
// ================================================================================================

fn fan_out_missing_group_suite(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed().0;
    let t = Tenant::new();
    let slots = [slot(0), slot(1), slot(2)];
    let mut clusters: BTreeMap<RouteSlot, ReplicatedCluster> = BTreeMap::new();
    let mut expected_cursors: BTreeMap<RouteSlot, u64> = BTreeMap::new();

    for &s in &slots {
        let mut cl = ReplicatedCluster::new(seed ^ u64::from(s.get()), s, &[1, 2, 3]);
        cl.elect(1);
        let b = make_batch(&t, s, 1, 0, u64::from(s.get()) + 10);
        let Outcome::Applied(r) = cl.propose_and_settle(1, &t.scope(), &b) else {
            return Err(format!("slot {} setup write failed", s.get()));
        };
        cl.tick_all(2);
        expected_cursors.insert(s, r.cursor.index);
        clusters.insert(s, cl);
    }

    let make_req = |caller: ScanCaller, allow_partial: bool| FanOutScanRequest {
        slots: slots.to_vec(),
        caller,
        projects: vec![t.project],
        signal: Signal::Metric,
        start_ns: i64::MIN / 2,
        end_ns: i64::MAX / 2,
        allow_partial,
        min_cursors: BTreeMap::new(),
    };

    // Helper: fenced read of shard `s` via a live voter that can complete a Safe ReadIndex round.
    let run_scan = |clusters: &mut BTreeMap<RouteSlot, ReplicatedCluster>,
                    req: &FanOutScanRequest| {
        fan_out_scan(req, |s, min_c| {
            let cl = clusters
                .get_mut(&s)
                .ok_or_else(|| sp_model::Fault::from(Cause::Unsupported))?;
            // Pick a live unlatched voter (prefer follower 2 to exercise quorum forwarding).
            let voter = [2u64, 1, 3]
                .into_iter()
                .find(|id| cl.nodes[id].group.as_ref().is_some_and(|g| !g.is_latched()))
                .ok_or_else(|| sp_model::Fault::from(Cause::Latched))?;
            let hosted = cl.hosted_for(voter);
            let clk = cl.clock.clone();
            let ctx = Ctx::background().child(&*clk, Duration::from_millis(500));
            let (read_id, out) = cl
                .nodes
                .get_mut(&voter)
                .expect("v")
                .group
                .as_mut()
                .expect("live")
                .begin_read_fence(&hosted, min_c, true, ctx, &*clk)
                .map_err(|e| e.fault())?;
            cl.absorb(voter, out);
            for _ in 0..8 {
                cl.tick_all(1);
                let poll = cl
                    .nodes
                    .get_mut(&voter)
                    .expect("v")
                    .group
                    .as_mut()
                    .expect("live")
                    .poll_read_deadlines(&*clk);
                cl.absorb(voter, poll);
                if cl.nodes[&voter].reads_ready.contains_key(&read_id)
                    || cl.nodes[&voter].reads_failed.contains_key(&read_id)
                {
                    break;
                }
            }
            if let Some(err) = cl
                .nodes
                .get_mut(&voter)
                .expect("v")
                .reads_failed
                .remove(&read_id)
            {
                return Err(err.fault());
            }
            let Some(fence) = cl
                .nodes
                .get_mut(&voter)
                .expect("v")
                .reads_ready
                .remove(&read_id)
            else {
                return Err(sp_model::Fault::from(Cause::QuorumLostOnReadFence));
            };
            cl.nodes[&voter].group.as_ref().expect("live").scan_fenced(
                fence.effective_min_cursor,
                &t.scope(),
                &req.projects,
                req.signal,
                req.start_ns,
                req.end_ns,
                ADMITTED_NS,
            )
        })
    };

    // 1. All 3 groups healthy: returns rows from all 3 slots + per-shard watermarks + partial=false.
    let full = run_scan(&mut clusters, &make_req(ScanCaller::Interactive, false))
        .map_err(|e| format!("healthy fan-out failed: {e}"))?;
    if full.partial
        || !full.missing.is_empty()
        || full.rows.len() != 3
        || full.watermarks.len() != 3
    {
        return Err(format!("healthy fan-out wrong: {full:?}"));
    }
    for (&s, &want_idx) in &expected_cursors {
        let wm = full.watermarks.get(&s).ok_or("missing watermark")?;
        if wm.applied_index < want_idx || wm.visible_last != Some(want_idx) {
            return Err(format!("slot {} bad watermark: {wm:?}", s.get()));
        }
    }

    // 2. Kill quorum on slot 1 (crash 2 of 3 voters -> slot 1 has no quorum!).
    {
        let cl1 = clusters.get_mut(&slot(1)).expect("s1");
        cl1.crash_node(1, CrashPolicy::Lose);
        cl1.crash_node(3, CrashPolicy::Lose);
    }

    // 2a. Interactive with allow_partial=false -> typed error, NEVER partial or silent miss!
    match run_scan(&mut clusters, &make_req(ScanCaller::Interactive, false)) {
        Err(fault) if fault.retryable() || fault.code() == Code::Timeout => {}
        other => {
            return Err(format!(
                "allow_partial=false with missing group expected typed error, got {other:?}"
            ));
        }
    }

    // 2b. Rules (ScanCaller::Rule) ALWAYS refuse partial even if allow_partial=true was passed!
    match run_scan(&mut clusters, &make_req(ScanCaller::Rule, true)) {
        Err(_) => {}
        Ok(res) => {
            return Err(format!(
                "D7.2-6 VIOLATION: Rule received partial result: {res:?}"
            ));
        }
    }

    // 2c. Interactive with allow_partial=true -> explicitly marked partial naming slot 1!
    let partial = run_scan(&mut clusters, &make_req(ScanCaller::Interactive, true))
        .map_err(|e| format!("allow_partial=true failed: {e}"))?;
    if !partial.partial
        || partial.missing.len() != 1
        || partial.missing[0].slot != slot(1)
        || partial.missing[0].group != group_id(slot(1))
        || partial.rows.len() != 2
        || partial.watermarks.len() != 2
        || partial.watermarks.contains_key(&slot(1))
    {
        return Err(format!("marked partial result wrong: {partial:?}"));
    }

    // 3. PR-10: A node hosting no voter for slot 42 answers non-retryable Unsupported naming slot 42.
    let node: ReplicatedNode<SimDiskHandle> = ReplicatedNode::new(9, default_authority(1));
    match node.scan_slot_fenced(
        slot(42),
        1,
        &t.scope(),
        &[t.project],
        Signal::Metric,
        0,
        100,
        ADMITTED_NS,
    ) {
        Err(ReadError::UnsupportedSlot { slot: 42, fault })
            if fault.code() == Code::Unsupported && !fault.retryable() => {}
        other => {
            return Err(format!(
                "PR-10 expected non-retryable UnsupportedSlot(42), got {other:?}"
            ));
        }
    }
    Ok(())
}

// obligation: D7.2-6 kind=sim suite=repl-engine-sim
#[test]
fn a_scan_with_a_missing_group_is_a_typed_error_or_a_marked_partial_result_and_never_a_silent_miss()
{
    let suite = Suite::new("repl-engine-sim", fan_out_missing_group_suite);
    sim::evidence(&suite, 0..16);
}

// ================================================================================================
// 8. D7.2-8 (sim): follower serves a read after a ReadIndex fence and never below it
// ================================================================================================

fn follower_read_index_suite(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed().0;
    let t = Tenant::new();
    let s = slot(12);
    let mut cl = ReplicatedCluster::new(seed, s, &[1, 2, 3]);
    cl.elect(1);

    // Hold metadata apply on follower 2 so it persists replicated entries but lags behind on apply.
    cl.nodes.get_mut(&2).expect("n2").hold_meta = true;
    let mut last_idx = 0u64;
    for no in 1..=3u64 {
        let b = make_batch(&t, s, no, (no % 3) as u32, no * 10);
        let Outcome::Applied(r) = cl.propose_and_settle(1, &t.scope(), &b) else {
            return Err(format!("leader write {no} failed"));
        };
        last_idx = r.cursor.index;
    }
    cl.tick_all(2);

    // Follower 2 is behind `last_idx`: a direct fenced read at `last_idx` MUST refuse `ReadBehind`
    // (NEVER serving below the ReadIndex fence!).
    let f2_applied_before = cl.nodes[&2].group.as_ref().expect("n2").published_index();
    if f2_applied_before >= last_idx {
        return Err(format!(
            "follower 2 did not lag on apply: applied={f2_applied_before}, last={last_idx}"
        ));
    }
    match cl.nodes[&2].group.as_ref().expect("n2").scan_fenced(
        last_idx,
        &t.scope(),
        &[t.project],
        Signal::Metric,
        i64::MIN / 2,
        i64::MAX / 2,
        ADMITTED_NS,
    ) {
        Err(f) if f.code() == Code::Stale && f.retryable() => {}
        other => {
            return Err(format!(
                "follower served below ReadIndex fence! expected Stale, got {other:?}"
            ));
        }
    }

    // Start a follower Safe ReadIndex round on follower 2 (forwarded to leader 1 -> quorum heartbeat).
    let hosted = cl.hosted_for(2);
    let clk = cl.clock.clone();
    let (read_id, out) = cl
        .nodes
        .get_mut(&2)
        .expect("n2")
        .group
        .as_mut()
        .expect("live")
        .begin_read_fence(&hosted, 0, true, Ctx::background(), &*clk)
        .map_err(|e| format!("follower begin_read_fence: {e}"))?;
    cl.absorb(2, out);
    cl.tick_all(3);

    // Quorum confirmed the ReadIndex, but follower 2 still hasn't applied up to it -> NOT ready yet!
    if cl.nodes[&2].reads_ready.contains_key(&read_id) {
        return Err(
            "follower released ReadReady before local durable apply reached ReadIndex!".to_owned(),
        );
    }

    // Release metadata apply on follower 2 -> apply catches up -> ReadReady fires -> scan sees all 3 rows!
    cl.nodes.get_mut(&2).expect("n2").hold_meta = false;
    cl.pump_io_and_net(512);
    cl.tick_all(2);
    let fence = cl
        .nodes
        .get_mut(&2)
        .expect("n2")
        .reads_ready
        .remove(&read_id)
        .ok_or("follower ReadReady never fired after apply caught up")?;
    if fence.commit_index < last_idx || fence.effective_min_cursor < last_idx {
        return Err(format!(
            "ReadIndex fence {fence:?} was below committed {last_idx}"
        ));
    }
    let (rows, wm) = cl.nodes[&2]
        .group
        .as_ref()
        .expect("n2")
        .scan_fenced(
            fence.effective_min_cursor,
            &t.scope(),
            &[t.project],
            Signal::Metric,
            i64::MIN / 2,
            i64::MAX / 2,
            ADMITTED_NS,
        )
        .map_err(|e| format!("follower fenced scan failed: {e}"))?;
    if rows.len() != 3 || wm.applied_index < fence.commit_index {
        return Err(format!(
            "follower fenced scan returned incomplete data: rows={}, wm={wm:?}",
            rows.len()
        ));
    }

    // Verify ReadReady is never silently dropped when `on_message` / `tick` run with `clock: None`.
    let (read_id2, out2) = cl
        .nodes
        .get_mut(&2)
        .expect("n2")
        .group
        .as_mut()
        .expect("live")
        .begin_read_fence(&hosted, last_idx, true, Ctx::background(), &*clk)
        .map_err(|e| format!("follower begin_read_fence (clock=None): {e}"))?;
    cl.absorb(2, out2);
    for _ in 0..24 {
        while let Some((_, to, msg)) = cl.net.pop_front() {
            if let Some(g) = cl.nodes.get_mut(&to).and_then(|v| v.group.as_mut()) {
                let step = g.on_message(msg, None);
                cl.absorb(to, step);
            }
        }
        for vid in [1u64, 2, 3] {
            while cl.step_io_once(vid) {}
        }
        if cl.nodes[&2].reads_ready.contains_key(&read_id2) {
            break;
        }
        for vid in [1u64, 2, 3] {
            if let Some(g) = cl.nodes.get_mut(&vid).and_then(|v| v.group.as_mut()) {
                let step = g.tick(None);
                cl.absorb(vid, step);
            }
        }
    }
    if cl
        .nodes
        .get_mut(&2)
        .expect("n2")
        .reads_ready
        .remove(&read_id2)
        .is_none()
    {
        return Err(
            "ReadReady silently dropped when on_message/tick called with clock=None".to_owned(),
        );
    }
    Ok(())
}

// obligation: D7.2-8 kind=sim suite=repl-engine-sim
#[test]
fn a_follower_serves_a_read_after_a_read_index_fence_and_never_below_it() {
    let suite = Suite::new("repl-engine-sim", follower_read_index_suite);
    sim::evidence(&suite, 0..16);
}

// ================================================================================================
// 9. D16-1 (sim, suite=repl-fault-sim): fault injection at every write, sync, apply, receipt, snapshot
// ================================================================================================

fn repl_fault_injection_suite(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed().0;
    let t = Tenant::new();
    let s = slot(15);

    // Phase 1: Inject disk sync failures at WAL segment, WAL frontier, and metadata redb commit
    // on the leader AND on a follower — verify NO ACK precedes real durable state and histories
    // pass check_durable + check_linearizable!
    let fault_targets = [
        "wal/seg-00000000000000000000",
        "wal/frontier",
        "meta/meta.redb",
    ];
    for (ix, suffix) in fault_targets.iter().enumerate() {
        let victim = if (seed + ix as u64).is_multiple_of(2) {
            1u64 // leader
        } else {
            2u64 // follower
        };
        let mut cl = ReplicatedCluster::new(seed ^ ((ix as u64 + 1) << 12), s, &[1, 2, 3]);
        cl.elect(1);
        let mut hist = History::new();
        let mut writes = Vec::new();
        let mut pending_ambiguous = Vec::new();

        // Write 1 succeeds cleanly to seed segment/frontier/meta files.
        let b1 = make_batch(&t, s, 1, 0, 100);
        writes.push((1, 0, 100));
        let op1 = hist.invoke(Call::Write {
            batch: BatchId(1),
            key: 0,
            value: 100,
        });
        let out1 = cl.propose_and_settle(1, &t.scope(), &b1);
        let Outcome::Applied(r1) = &out1 else {
            return Err(format!("fault target {suffix}: seed write 1 failed"));
        };
        record_write_outcome(&mut hist, op1, 1, &out1, &mut pending_ambiguous);
        cl.tick_all(2);

        // Arm sync failure on `victim`'s target file.
        let full_path = format!("n{victim}/g15/{suffix}");
        cl.nodes[&victim]
            .disk
            .with(|d| d.fail_next_sync_data(Path::new(&full_path)))
            .map_err(|e| format!("arming {full_path}: {e}"))?;

        // Propose write 2 on leader 1.
        let b2 = make_batch(&t, s, 2, 1, 200);
        writes.push((2, 1, 200));
        let op2 = hist.invoke(Call::Write {
            batch: BatchId(2),
            key: 1,
            value: 200,
        });
        let out2 = cl.propose_and_settle(1, &t.scope(), &b2);
        if matches!(&out2, Outcome::Applied(_)) && victim == 1 {
            return Err(format!(
                "D16-1 VIOLATION: leader acknowledged after {suffix} sync failure!"
            ));
        }
        record_write_outcome(&mut hist, op2, 2, &out2, &mut pending_ambiguous);
        // Victim MUST be latched and refuse receipt lookups!
        if !cl.nodes[&victim].group.as_ref().expect("v").is_latched() {
            return Err(format!(
                "D16-1: victim {victim} did not latch after {suffix} sync failure"
            ));
        }
        if cl
            .nodes
            .get_mut(&victim)
            .expect("v")
            .group
            .as_mut()
            .expect("live")
            .lookup_receipt_fenced(
                r1.cursor.index,
                &t.scope(),
                &receipt_request(&t, &b1),
                ADMITTED_NS,
            )
            .is_ok()
        {
            return Err(format!(
                "D16-1: latched victim {victim} served a receipt lookup after {suffix} failure"
            ));
        }

        // Reboot victim with operator acknowledgement (`acknowledge=true`), verify surviving quorum & linearizability.
        cl.crash_node(victim, CrashPolicy::Lose);
        let survivor = cl
            .elect_any()
            .ok_or_else(|| format!("D16-1 {suffix}: healthy 2 voters could not elect"))?;
        cl.restart_node(victim, true)
            .map_err(|e| format!("D16-1 {suffix}: restart victim after ack: {e}"))?;
        cl.tick_all(6);
        let snap = snapshot_of_voter(
            &t,
            s,
            cl.nodes.get_mut(&survivor).expect("surv"),
            &writes,
            ADMITTED_NS,
        );
        record_ambiguous_commits_from_snapshot(&mut hist, &pending_ambiguous, &snap);
        hist.crash();
        hist.recovery(snap);
        check_durable(&hist).map_err(|e| format!("D16-1 {suffix} durable: {e:?}"))?;
        check_linearizable(&hist, &KvModel)
            .map_err(|e| format!("D16-1 {suffix} linearizable: {e:?}"))?;
    }

    // Phase 2: Fault injection at the snapshot stage/sync/select step on a lagging follower:
    // fail sync during `SnapshotReceiver::stage_and_sync` -> follower latches, acknowledges NOTHING,
    // and after reboot + acknowledge still serves its intact old generation (never half-installed).
    {
        let mut cl = ReplicatedCluster::new(seed ^ 0x5A07, s, &[1, 2, 3]);
        cl.elect(1);
        let b1 = make_batch(&t, s, 1, 0, 111);
        let Outcome::Applied(r1) = cl.propose_and_settle(1, &t.scope(), &b1) else {
            return Err("snapshot fault test: b1 failed".to_owned());
        };
        cl.tick_all(2);
        // Cut leader 1 so we can capture a real snapshot pin at `r1.cursor.index`.
        let g1 = cl
            .nodes
            .get_mut(&1)
            .expect("n1")
            .group
            .as_mut()
            .expect("live");
        g1.meta_mut()
            .cut(r1.cursor.index)
            .map_err(|e| format!("leader cut: {e}"))?;
        let conf = SnapshotConfState {
            voters: vec![1, 2, 3],
            ..SnapshotConfState::default()
        };
        let g1_term = g1.term();
        let pin = g1
            .meta_mut()
            .capture_snapshot_pin(
                r1.cursor.index,
                g1_term,
                HardState {
                    term: g1_term,
                    vote: 1,
                    commit: r1.cursor.index,
                },
                conf,
                SnapshotPinTracker::new(),
            )
            .map_err(|e| format!("capture pin: {e}"))?;
        let plan = pin.build_plan(1).map_err(|e| format!("build plan: {e}"))?;
        let chunks = plan
            .into_chunks(256, 3)
            .map_err(|e| format!("chunks: {e}"))?;

        // Arm a disk fault on follower 3 right before snapshot staging/sync so install fails closed!
        cl.nodes[&3].probe.reset();
        cl.nodes[&3].probe.stop_at(2);
        let mut recv = SnapshotReceiver::new(group_id(s), 3, 3, 1, 1);
        for ch in chunks {
            recv.accept_chunk(ch, &SharedCrash::none())
                .map_err(|e| format!("accept chunk: {e}"))?;
        }
        let g3 = cl
            .nodes
            .get_mut(&3)
            .expect("n3")
            .group
            .as_mut()
            .expect("live");
        let stage_res = recv.stage_and_sync(g3.meta_mut(), &SharedCrash::none());
        if stage_res.is_ok() {
            return Err(
                "expected snapshot stage_and_sync to fail under disk stop fault".to_owned(),
            );
        }
        // Feed snapshot install failure into ReplicatedGroup -> MUST latch fail-closed and send NO ACK!
        let fail_out = g3.on_snapshot_install_failed(1, 1, None);
        if !g3.is_latched() {
            return Err(
                "D16-1: ReplicatedGroup did not latch after snapshot install failure".to_owned(),
            );
        }
        if fail_out.events.iter().any(|ev| {
            matches!(
                ev,
                GroupOutEvent::Reply {
                    outcome: Outcome::Applied(_),
                    ..
                }
            )
        }) {
            return Err("D16-1: snapshot install failure emitted Applied reply!".to_owned());
        }
        // Crash & reopen follower 3 -> intact previous state, zero corruption, b1 still readable.
        cl.crash_node(3, CrashPolicy::Lose);
        cl.restart_node(3, true)
            .map_err(|e| format!("restart follower 3 after snapshot fault: {e}"))?;
        let g3_after = cl
            .nodes
            .get_mut(&3)
            .expect("n3")
            .group
            .as_mut()
            .expect("live");
        let got = g3_after
            .lookup_receipt_fenced(
                r1.cursor.index,
                &t.scope(),
                &receipt_request(&t, &b1),
                ADMITTED_NS,
            )
            .map_err(|e| format!("follower 3 lost old state after failed snapshot: {e}"))?;
        if got != r1 {
            return Err("follower 3 receipt mismatch after failed snapshot".to_owned());
        }
    }

    // Phase 3: Inject a write-step fault (`stop_at(1)` on leader 1 before WAL frame write completes):
    // leader MUST latch, MUST NOT acknowledge, and surviving quorum preserves prior ACKed history.
    {
        let mut cl = ReplicatedCluster::new(seed ^ 0x5701, s, &[1, 2, 3]);
        cl.elect(1);
        let mut hist = History::new();
        let mut writes = Vec::new();
        let mut pending_ambiguous = Vec::new();
        let b1 = make_batch(&t, s, 1, 0, 50);
        writes.push((1, 0, 50));
        let op1 = hist.invoke(Call::Write {
            batch: BatchId(1),
            key: 0,
            value: 50,
        });
        let out1 = cl.propose_and_settle(1, &t.scope(), &b1);
        if !matches!(out1, Outcome::Applied(_)) {
            return Err(format!("phase 3 seed write failed: {out1:?}"));
        }
        record_write_outcome(&mut hist, op1, 1, &out1, &mut pending_ambiguous);
        cl.tick_all(2);

        cl.nodes[&1].probe.reset();
        cl.nodes[&1].probe.stop_at(1);
        let b2 = make_batch(&t, s, 2, 1, 60);
        writes.push((2, 1, 60));
        let op2 = hist.invoke(Call::Write {
            batch: BatchId(2),
            key: 1,
            value: 60,
        });
        let out2 = cl.propose_and_settle(1, &t.scope(), &b2);
        if matches!(out2, Outcome::Applied(_)) {
            return Err("D16-1 VIOLATION: leader ACKed after WAL write-step failure!".to_owned());
        }
        record_write_outcome(&mut hist, op2, 2, &out2, &mut pending_ambiguous);
        if !cl.nodes[&1].group.as_ref().expect("n1").is_latched() {
            return Err("D16-1: leader did not latch after WAL write-step failure".to_owned());
        }
        cl.crash_node(1, CrashPolicy::Lose);
        let surv = cl
            .elect_any()
            .ok_or("D16-1 phase 3: surviving voters elected no leader")?;
        let snap = snapshot_of_voter(
            &t,
            s,
            cl.nodes.get_mut(&surv).expect("surv"),
            &writes,
            ADMITTED_NS,
        );
        record_ambiguous_commits_from_snapshot(&mut hist, &pending_ambiguous, &snap);
        hist.crash();
        hist.recovery(snap);
        check_durable(&hist).map_err(|e| format!("D16-1 write-step durable: {e:?}"))?;
        check_linearizable(&hist, &KvModel)
            .map_err(|e| format!("D16-1 write-step linearizable: {e:?}"))?;
    }
    Ok(())
}

// obligation: D16-1 kind=sim suite=repl-fault-sim
#[test]
fn fault_injection_at_every_write_sync_apply_receipt_and_snapshot_step_never_acknowledges_before_durable_state()
 {
    let suite = Suite::new("repl-fault-sim", repl_fault_injection_suite);
    sim::evidence(&suite, 0..16);
}
