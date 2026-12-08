//! Three-voter replicated disk-pressure reserve and full-disk fsync latch tests
//! (`plan2` Task 2.19; D112 PR-11, obligations `D12-15`, `D7.1-13`).

use core::time::Duration;
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::sync::Arc;

use raft::StateRole;
use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch, Scope};
use sp_control::audit::AuditAction;
use sp_control::command::{Body, Command, CommandScope, Precondition};
use sp_control::layout::CONTROL_GROUP_ID;
use sp_control::retry::RetryConfig;
use sp_control::store::{
    ControlCutPolicy, ControlDomain, ControlDomainConfig, ControlIdentity, ControlStoreError,
};
use sp_model::{
    Code, Ctx, Id, NormalizedBatch, Outcome, Payload, QuotaConsumption, Receipt, Record, RouteSlot,
    Signal, Value, hash_canonical,
};
use sp_replica::engine::{
    GroupIoWork, GroupOutEvent, ReplicatedGroup, ReplicatedGroupConfig, ReplicatedNode, StepOutput,
};
use sp_replica::reads::{HostedGroups, ReadFence};
use sp_replica::seam::RngTimeouts;
use sp_sim::{
    Clock, DiskConfig, MeterError, Rng, Seed, SimClock, SimDisk, SimPressureMeter, Suite, Trace,
    Wall, World, sim,
};
use sp_storage::engine::{DomainName, Readiness, UnreadyReason};
use sp_storage::pressure::{AdmissionDecision, PressureClass, PressureRefusal, PressureTracker};
use sp_storage::receipt::ReceiptRequest;
use sp_storage::sim_suite::{Probe, ProbeState, SharedDisk, SimDiskHandle};
use sp_storage::store::SharedCrash;
use sp_storage::view::AuthorityCell;

const PRESSURE_SIM_SUITE: &str = "pressure-sim";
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

fn sim_disk(seed: u64) -> SimDisk {
    SimDisk::new(
        DiskConfig {
            sector_size: 512,
            ..DiskConfig::default()
        },
        Seed(seed),
        Trace::new(SimClock::new(Wall::from_nanos(ADMITTED_NS))),
    )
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
    kind: Signal,
) -> NormalizedBatch {
    let mut owner_key = Vec::new();
    for nonce in 0u64..100_000 {
        owner_key = format!("rep-{batch_no}-{nonce}").into_bytes();
        if RouteSlot::owner(&org, &project, kind, &owner_key) == s {
            break;
        }
    }
    let payload = match kind {
        Signal::Metric => Payload::Sample(Value::Count(batch_no)),
        _ => Payload::Body(format!("rep-body-{batch_no}").into_bytes()),
    };
    let rec = Record {
        kind,
        owner_key,
        time_ns: (batch_no as i64) * 1000,
        admitted_ns: ADMITTED_NS,
        retain_until_ns: RETAIN_NS,
        payload,
    };
    let records = vec![rec];
    let res_id = id(0xA1, batch_no);
    let batch_id = id(0xB1, batch_no);
    let consumption = QuotaConsumption::for_records(res_id, &records);
    let hash = hash_canonical(format!("{{\"rep\":{batch_no}}}").as_bytes()).expect("hash");
    NormalizedBatch {
        org,
        project,
        source,
        producer,
        slot: s,
        batch: batch_id,
        hash,
        policy_epoch: 1,
        policy_hash: [0x33; 32],
        source_class: 1,
        consumption,
        admitted_ns: ADMITTED_NS,
        dedup_until_ns: ADMITTED_NS + DEDUP_NS,
        records,
    }
}

struct VoterRig {
    raft_id: u64,
    dir: String,
    disk: SharedDisk<SimDisk>,
    node: ReplicatedNode<SimDiskHandle>,
    pending_io: VecDeque<GroupIoWork>,
    replies: Vec<(u64, Outcome<Receipt>)>,
    reads_ready: BTreeMap<u64, ReadFence>,
    latched_events: usize,
}

struct ThreeVoterRig {
    s: RouteSlot,
    voters: Vec<u64>,
    nodes: BTreeMap<u64, VoterRig>,
    clock: Arc<SimClock>,
    net: VecDeque<(u64, u64, sp_replica::node::PeerMessage)>,
    next_token: u64,
}

impl ThreeVoterRig {
    fn new(
        seed: u64,
        s: RouteSlot,
        authority: Arc<AuthorityCell>,
        meters: Option<&BTreeMap<u64, Arc<SimPressureMeter>>>,
    ) -> Result<Self, String> {
        let voters = vec![1, 2, 3];
        let clock = Arc::new(SimClock::new(Wall::from_nanos(ADMITTED_NS)));
        let mut nodes = BTreeMap::new();
        for &vid in &voters {
            let disk = shared_disk(seed ^ (vid * 0x9E37_79B9));
            let probe = ProbeState::new();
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
                Seed(seed ^ vid).fork(&format!("pres-n{vid}")).rng(),
            ));
            let (rg, init_out) = ReplicatedGroup::open(
                Probe::new(disk.clone(), probe),
                &dir,
                &cfg,
                Some(authority.clone()),
                timeouts,
                SharedCrash::none(),
            )
            .map_err(|e| format!("open voter {vid}: {e:?}"))?;

            let mut rnode = ReplicatedNode::new(vid, authority.clone());
            rnode.insert_group(rg);
            if let Some(m) = meters.and_then(|map| map.get(&vid)) {
                rnode.attach_pressure_tracker(PressureTracker::new(m.clone()));
            }
            let mut vr = VoterRig {
                raft_id: vid,
                dir,
                disk,
                node: rnode,
                pending_io: VecDeque::new(),
                replies: Vec::new(),
                reads_ready: BTreeMap::new(),
                latched_events: 0,
            };
            for w in init_out.io {
                vr.pending_io.push_back(w);
            }
            nodes.insert(vid, vr);
        }
        Ok(ThreeVoterRig {
            s,
            voters,
            nodes,
            clock,
            net: VecDeque::new(),
            next_token: 1,
        })
    }

    fn absorb(&mut self, from: u64, out: StepOutput) {
        let vr = self.nodes.get_mut(&from).expect("voter");
        for w in out.io {
            vr.pending_io.push_back(w);
        }
        for ev in out.events {
            match ev {
                GroupOutEvent::Send { to, message } => self.net.push_back((from, to, message)),
                GroupOutEvent::Reply { token, outcome } => vr.replies.push((token, outcome)),
                GroupOutEvent::ReadReady { read_id, fence } => {
                    vr.reads_ready.insert(read_id, fence);
                }
                GroupOutEvent::Latched { .. } => {
                    vr.latched_events += 1;
                }
                _ => {}
            }
        }
    }

    fn pump(&mut self, max_steps: usize) {
        let ids = self.voters.clone();
        let mut steps = 0usize;
        while steps < max_steps {
            let mut progress = false;
            for &vid in &ids {
                while let Some(work) = self
                    .nodes
                    .get_mut(&vid)
                    .and_then(|v| v.pending_io.pop_front())
                {
                    progress = true;
                    steps += 1;
                    let clk = self.clock.clone();
                    let s = self.s;
                    let out = self
                        .nodes
                        .get_mut(&vid)
                        .expect("v")
                        .node
                        .group_mut(s)
                        .expect("g")
                        .execute_io(work, &*clk);
                    self.absorb(vid, out);
                    if steps >= max_steps {
                        break;
                    }
                }
            }
            if let Some((_from, to, msg)) = self.net.pop_front() {
                progress = true;
                steps += 1;
                let clk = self.clock.clone();
                let s = self.s;
                let out = self
                    .nodes
                    .get_mut(&to)
                    .expect("to")
                    .node
                    .group_mut(s)
                    .expect("g")
                    .on_message(msg, Some(&*clk));
                self.absorb(to, out);
            }
            if !progress {
                break;
            }
        }
    }

    fn tick_all(&mut self, ticks: usize) {
        let ids = self.voters.clone();
        let s = self.s;
        for _ in 0..ticks {
            let next = self.clock.now_mono().plus(Duration::from_millis(100));
            self.clock.advance_to(next);
            for &vid in &ids {
                let clk = self.clock.clone();
                let out = self
                    .nodes
                    .get_mut(&vid)
                    .expect("v")
                    .node
                    .group_mut(s)
                    .expect("g")
                    .tick(Some(&*clk));
                self.absorb(vid, out);
            }
            self.pump(256);
        }
    }

    fn leader(&self) -> Option<u64> {
        let s = self.s;
        self.nodes
            .values()
            .filter(|v| {
                v.node
                    .group(s)
                    .is_some_and(|g| g.role() == StateRole::Leader)
            })
            .max_by_key(|v| v.node.group(s).map_or(0, |g| g.term()))
            .map(|v| v.raft_id)
    }

    fn elect_leader(&mut self, preferred: u64) -> Result<u64, String> {
        self.pump(128);
        let clk = self.clock.clone();
        let s = self.s;
        let out = self
            .nodes
            .get_mut(&preferred)
            .expect("pref")
            .node
            .group_mut(s)
            .expect("g")
            .campaign(Some(&*clk));
        self.absorb(preferred, out);
        self.pump(256);
        for _ in 0..30 {
            if let Some(lid) = self.leader() {
                return Ok(lid);
            }
            self.tick_all(1);
        }
        Err("failed to elect 3-voter leader".to_owned())
    }

    fn propose_wait(
        &mut self,
        leader: u64,
        scope: &Scope,
        batch: &NormalizedBatch,
    ) -> Result<Outcome<Receipt>, String> {
        let tok = self.next_token;
        self.next_token += 1;
        let clk = self.clock.clone();
        let s = self.s;
        let out = self
            .nodes
            .get_mut(&leader)
            .expect("leader")
            .node
            .group_mut(s)
            .expect("g")
            .propose_batch(tok, scope, batch, 0, Some(&*clk));
        self.absorb(leader, out);
        for _ in 0..40 {
            self.pump(256);
            if let Some(pos) = self.nodes[&leader]
                .replies
                .iter()
                .position(|(t, _)| *t == tok)
            {
                let (_, outcome) = self.nodes.get_mut(&leader).expect("l").replies.remove(pos);
                return Ok(outcome);
            }
            self.tick_all(1);
        }
        Err(format!("proposal {tok} timed out"))
    }

    fn read_fence_wait(&mut self, voter: u64, min_cursor: u64) -> Result<ReadFence, String> {
        let clk = self.clock.clone();
        let s = self.s;
        let mut hosted = HostedGroups::new();
        hosted.add_voter_slot(s.get());
        let (rid, out) = self
            .nodes
            .get_mut(&voter)
            .expect("v")
            .node
            .group_mut(s)
            .expect("g")
            .begin_read_fence(&hosted, min_cursor, true, Ctx::background(), &*clk)
            .map_err(|e| format!("begin_read_fence: {e:?}"))?;
        self.absorb(voter, out);
        for _ in 0..40 {
            self.pump(256);
            if let Some(fence) = self
                .nodes
                .get_mut(&voter)
                .expect("v")
                .reads_ready
                .remove(&rid)
            {
                return Ok(fence);
            }
            self.tick_all(1);
        }
        Err(format!("read fence {rid} timed out"))
    }
}

fn sim_replicated_pressure(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("replicated-pressure").rng();
    let seed_u64 = rng.next_u64();
    let org = id(0x21, 1);
    let project = id(0x22, 1);
    let source = id(0x23, 1);
    let producer = id(0x24, 1);
    let principal = id(0x25, 1);
    let s = slot((rng.next_u64() % 64) as u16);

    let ctl_cfg = ControlDomainConfig {
        identity: ControlIdentity::new(id(0xC1, 1), 1, 1, id(0xC0, CONTROL_GROUP_ID)),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 16 * 512,
        initial_layout: None,
    };
    let mut ctl = ControlDomain::create(sim_disk(seed_u64 ^ 0xA0), Path::new("ctl"), ctl_cfg)
        .map_err(|e| format!("create control: {e}"))?;
    let authority = ctl.authority().storage_cell();
    // Publish initial authority watermark so PR-5 release gate passes.
    let _ = ctl
        .commit_command(
            Command {
                id: id(0xC2, 1),
                issued_at_ns: ADMITTED_NS as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::AdvancePolicyEpoch { org, new_epoch: 1 },
            },
            ADMITTED_NS as i64,
            1,
        )
        .map_err(|e| format!("init authority: {e}"))?;

    let total_bytes = 100_000u64;
    let mut meters = BTreeMap::new();
    for vid in [1u64, 2, 3] {
        meters.insert(
            vid,
            Arc::new(SimPressureMeter::from_percent(total_bytes, 40)),
        );
    }
    let shared_ctl_meter = meters[&1].clone();
    ctl.attach_pressure_tracker(PressureTracker::new(shared_ctl_meter.clone()));

    let mut cluster = ThreeVoterRig::new(seed_u64, s, authority, Some(&meters))?;
    let leader = cluster.elect_leader(1)?;
    let scope = scope_for(org, project, source);

    // Admit a baseline telemetry batch across the 3-voter quorum while usage is 40%.
    let base_batch = make_batch(org, project, source, producer, s, 1, Signal::Metric);
    let base_receipt = match cluster.propose_wait(leader, &scope, &base_batch)? {
        Outcome::Applied(r) => r,
        other => return Err(format!("baseline 3-voter append failed: {other:?}")),
    };
    let lookup_req = ReceiptRequest {
        project,
        source,
        producer,
        slot: s,
        batch: base_batch.batch,
        original_hash: base_batch.hash,
    };

    // Raise all voters to 96% disk usage (DenyAll, 2_400..3_999 bytes reserved remaining).
    let reserve_rem = 2_400 + (rng.next_u64() % 1_600);
    for m in meters.values() {
        m.set_space(total_bytes, reserve_rem);
    }
    for vr in cluster.nodes.values_mut() {
        let st = vr.node.sample_pressure().ok_or("node pressure")?;
        if st.class != PressureClass::DenyAll {
            return Err(format!("expected DenyAll, got {:?}", st.class));
        }
    }
    let _ = ctl.sample_pressure();

    // Telemetry is hard-denied on the leader node at 95%+ via ReplicatedNode::propose_batch
    // (produces zero Raft/WAL I/O, immediate NotCommitted(Overloaded) reply, and typed refusal).
    let denied_batch = make_batch(org, project, source, producer, s, 2, Signal::Metric);
    let denied_out = {
        let clk = cluster.clock.clone();
        cluster
            .nodes
            .get_mut(&leader)
            .expect("l")
            .node
            .propose_batch(s, 7777, &scope, &denied_batch, 0, Some(&*clk))
    };
    if !denied_out.io.is_empty() {
        return Err("pressure-denied proposal must not emit any WAL/Raft I/O".to_owned());
    }
    if !matches!(
        denied_out.events.as_slice(),
        [GroupOutEvent::Reply {
            token: 7777,
            outcome: Outcome::NotCommitted(f),
        }] if f.fault().code() == Code::Unavailable && f.fault().retryable()
    ) {
        return Err(format!(
            "expected NotCommitted(Unavailable) reply on DenyAll, got {:?}",
            denied_out.events
        ));
    }
    if !matches!(
        cluster.nodes[&leader].node.last_pressure_refusal(),
        Some(PressureRefusal::AllTelemetryDenied {
            class: PressureClass::DenyAll,
            ..
        })
    ) {
        return Err(format!(
            "expected AllTelemetryDenied last_pressure_refusal, got {:?}",
            cluster.nodes[&leader].node.last_pressure_refusal()
        ));
    }

    // Consensus traffic (3-voter heartbeats + quorum Safe ReadIndex fence), historical receipt
    // lookups, and control/audit commits ALL continue while telemetry is denied until reserve exhaustion!
    let mut consensus_rounds = 0u64;
    let mut ctl_audit_commits = 0u64;
    for step in 1u64..=30 {
        // Check consensus reserved traffic allowance and drive real 3-voter heartbeats + Safe ReadIndex.
        let consensus_ok = cluster
            .nodes
            .get_mut(&leader)
            .expect("l")
            .node
            .check_reserved_traffic(128);
        match consensus_ok {
            AdmissionDecision::Allow {
                class: PressureClass::DenyAll,
                warning: true,
            } => {
                cluster.tick_all(1);
                let fence = cluster.read_fence_wait(leader, base_receipt.cursor.index)?;
                let got = cluster
                    .nodes
                    .get_mut(&leader)
                    .expect("l")
                    .node
                    .group_mut(s)
                    .expect("g")
                    .lookup_receipt_fenced(fence.commit_index, &scope, &lookup_req, ADMITTED_NS)
                    .map_err(|e| format!("fenced receipt lookup at 95%+: {e}"))?;
                if got != base_receipt {
                    return Err("3-voter receipt lookup mismatch under 95% pressure".to_owned());
                }
                consensus_rounds += 1;
            }
            AdmissionDecision::Deny(PressureRefusal::ReserveExhausted { .. }) => {
                break;
            }
            other => return Err(format!("unexpected consensus reserve decision: {other:?}")),
        }

        // Control + Audit commit under reserved capacity.
        let audit_cmd = Command {
            id: id(0xE8, step),
            issued_at_ns: ADMITTED_NS as i64 + step as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::Audit {
                audit_id: id(0xE9, step),
                principal,
                org,
                action: AuditAction::ElevatedRead,
                target_id: org,
                policy_epoch: 1,
                outcome_code: 0,
                request_id: id(0xEA, step),
                reason: "repl-pressure-audit".to_owned(),
            },
        };
        match ctl.commit_command(audit_cmd, ADMITTED_NS as i64 + step as i64, 1) {
            Ok((Outcome::Applied(_), _)) => {
                ctl_audit_commits += 1;
                for m in meters.values() {
                    m.consume_saturating(500);
                }
                for vr in cluster.nodes.values_mut() {
                    let _ = vr.node.sample_pressure();
                }
            }
            Err(ControlStoreError::Pressure(PressureRefusal::ReserveExhausted { .. })) => {
                break;
            }
            other => return Err(format!("unexpected audit commit result: {other:?}")),
        }
    }

    if consensus_rounds == 0 || ctl_audit_commits == 0 {
        return Err(format!(
            "expected consensus and audit progress before reserve exhaustion: consensus={consensus_rounds} audit={ctl_audit_commits}"
        ));
    }

    // Now verify full-disk fsync failure on the 3-voter leader returns NO ACK and latches!
    let leader_dir = cluster.nodes[&leader].dir.clone();
    let wal_seg = format!("{leader_dir}/wal/seg-00000000000000000000");
    cluster.nodes[&leader]
        .disk
        .with(|d| d.fail_next_sync_data(Path::new(&wal_seg)))
        .map_err(|e| format!("arm leader fsync fail: {e}"))?;

    let fail_batch = make_batch(org, project, source, producer, s, 99, Signal::Metric);
    match cluster.propose_wait(leader, &scope, &fail_batch)? {
        Outcome::Applied(_) => {
            return Err("3-voter leader ACKed despite full-disk fsync failure".to_owned());
        }
        Outcome::Ambiguous(f) => {
            if !f.latched() {
                return Err(format!(
                    "expected latched fault on 3-voter fsync fail, got {f:?}"
                ));
            }
        }
        Outcome::NotCommitted(f) => {
            if !f.latched() {
                return Err(format!(
                    "expected latched fault on 3-voter fsync fail, got {f:?}"
                ));
            }
        }
        other => {
            return Err(format!(
                "unexpected outcome on leader fsync fail: {other:?}"
            ));
        }
    }
    if cluster.nodes[&leader].node.readiness()
        != (Readiness::Unready {
            domains: vec![DomainName::slot(s)],
            reason: UnreadyReason::Latched,
        })
    {
        return Err(format!(
            "leader readiness was not Unready(Latched): {:?}",
            cluster.nodes[&leader].node.readiness()
        ));
    }

    Ok(())
}

// obligation: D12-15 kind=sim suite=pressure-sim
#[test]
fn replicated_three_voter_pressure_reserve_and_full_disk_fsync_latch_sim() {
    let suite = Suite::new(PRESSURE_SIM_SUITE, sim_replicated_pressure);
    sim::evidence(&suite, 0..16);
}

// obligation: D7.1-13 kind=production
#[test]
fn a_full_disk_fsync_failure_with_three_voters_returns_no_ack_and_latches() {
    let org = id(0x31, 1);
    let project = id(0x32, 1);
    let source = id(0x33, 1);
    let producer = id(0x34, 1);
    let s = slot(12);

    let ctl_cfg = ControlDomainConfig {
        identity: ControlIdentity::new(id(0xC1, 2), 1, 1, id(0xC0, CONTROL_GROUP_ID)),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 16 * 512,
        initial_layout: None,
    };
    let mut ctl =
        ControlDomain::create(sim_disk(21999), Path::new("ctl"), ctl_cfg).expect("create control");
    let authority = ctl.authority().storage_cell();
    let _ = ctl
        .commit_command(
            Command {
                id: id(0xC3, 1),
                issued_at_ns: ADMITTED_NS as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::AdvancePolicyEpoch { org, new_epoch: 1 },
            },
            ADMITTED_NS as i64,
            1,
        )
        .expect("init authority");

    // Meter failure marks ReplicatedNode unready before any latch occurs.
    let mut meters = BTreeMap::new();
    for vid in [1u64, 2, 3] {
        meters.insert(vid, Arc::new(SimPressureMeter::from_percent(100_000, 30)));
    }
    let mut cluster = ThreeVoterRig::new(21998, s, authority, Some(&meters)).expect("cluster");
    let leader = cluster.elect_leader(1).expect("leader");
    let scope = scope_for(org, project, source);

    assert_eq!(cluster.nodes[&leader].node.readiness(), Readiness::Ready);
    meters[&leader].set_failing(Some(MeterError::Io));
    let _ = cluster
        .nodes
        .get_mut(&leader)
        .unwrap()
        .node
        .sample_pressure();
    assert_eq!(
        cluster.nodes[&leader].node.readiness(),
        Readiness::Unready {
            domains: Vec::new(),
            reason: UnreadyReason::PressureMeterFailed,
        }
    );
    meters[&leader].set_failing(None);
    let _ = cluster
        .nodes
        .get_mut(&leader)
        .unwrap()
        .node
        .sample_pressure();
    assert_eq!(cluster.nodes[&leader].node.readiness(), Readiness::Ready);

    // Baseline quorum write succeeds across all 3 voters via ReplicatedNode::propose_batch.
    // Also verify 90% (DenyLow) rejects Span via ReplicatedNode::propose_batch without WAL I/O
    // while admitting Metric.
    meters[&leader].set_used_percent(90);
    let _ = cluster
        .nodes
        .get_mut(&leader)
        .unwrap()
        .node
        .sample_pressure();
    let span_90 = make_batch(org, project, source, producer, s, 10, Signal::Span);
    let span_out = {
        let clk = cluster.clock.clone();
        cluster.nodes.get_mut(&leader).unwrap().node.propose_batch(
            s,
            8888,
            &scope,
            &span_90,
            0,
            Some(&*clk),
        )
    };
    assert!(span_out.io.is_empty());
    assert!(matches!(
        span_out.events.as_slice(),
        [GroupOutEvent::Reply {
            token: 8888,
            outcome: Outcome::NotCommitted(f),
        }] if f.fault().code() == Code::Unavailable && f.fault().retryable()
    ));
    assert!(matches!(
        cluster.nodes[&leader].node.last_pressure_refusal(),
        Some(PressureRefusal::LowPriorityDenied {
            class: PressureClass::DenyLow,
            signal: Signal::Span,
            ..
        })
    ));

    // Metric is still admitted at 90% via ReplicatedNode::propose_batch!
    let b1 = make_batch(org, project, source, producer, s, 1, Signal::Metric);
    let b1_tok = cluster.next_token;
    cluster.next_token += 1;
    let b1_out = {
        let clk = cluster.clock.clone();
        cluster.nodes.get_mut(&leader).unwrap().node.propose_batch(
            s,
            b1_tok,
            &scope,
            &b1,
            0,
            Some(&*clk),
        )
    };
    cluster.absorb(leader, b1_out);
    let mut b1_outcome = None;
    for _ in 0..40 {
        cluster.pump(256);
        if let Some(pos) = cluster.nodes[&leader]
            .replies
            .iter()
            .position(|(t, _)| *t == b1_tok)
        {
            b1_outcome = Some(
                cluster
                    .nodes
                    .get_mut(&leader)
                    .unwrap()
                    .replies
                    .remove(pos)
                    .1,
            );
            break;
        }
        cluster.tick_all(1);
    }
    assert!(matches!(b1_outcome, Some(Outcome::Applied(_))));
    meters[&leader].set_used_percent(30);
    let _ = cluster
        .nodes
        .get_mut(&leader)
        .unwrap()
        .node
        .sample_pressure();

    // Full-disk ENOSPC (`set_capacity`) on the leader's disk during replicated WAL append returns
    // NO ACK and latches the leader's write domain, marking ReplicatedNode unready.
    let cur_used = cluster.nodes[&leader].disk.with(|d| d.used_bytes());
    cluster.nodes[&leader]
        .disk
        .with(|d| d.set_capacity(Some(cur_used + 16)));
    let b2 = make_batch(org, project, source, producer, s, 2, Signal::Log);
    match cluster.propose_wait(leader, &scope, &b2).expect("b2") {
        Outcome::Applied(_) => panic!("full disk on 3-voter leader must never ACK"),
        Outcome::Ambiguous(f) => assert!(f.latched(), "expected latched fault, got {f:?}"),
        Outcome::NotCommitted(f) => assert!(f.latched(), "expected latched fault, got {f:?}"),
        other => panic!("unexpected outcome: {other:?}"),
    }
    assert_eq!(
        cluster.nodes[&leader].node.readiness(),
        Readiness::Unready {
            domains: vec![DomainName::slot(s)],
            reason: UnreadyReason::Latched,
        }
    );

    // Subsequent proposals on the latched leader continue to be refused with latched fault.
    cluster.nodes[&leader].disk.with(|d| d.set_capacity(None));
    let b3 = make_batch(org, project, source, producer, s, 3, Signal::Metric);
    match cluster.propose_wait(leader, &scope, &b3).expect("b3") {
        Outcome::NotCommitted(f) => {
            assert!(
                f.latched(),
                "latched leader must refuse subsequent writes: {f:?}"
            );
        }
        Outcome::Ambiguous(f) => {
            assert!(
                f.latched(),
                "latched leader must refuse subsequent writes: {f:?}"
            );
        }
        other => panic!("latched leader answered {other:?}"),
    }
}
