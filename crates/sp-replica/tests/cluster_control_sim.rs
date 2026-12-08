//! Composed multi-group control + replicated data slot cluster simulations (`plan2` Task 2.18).
//!
//! Covers obligations `P-ingest-11`, `D6-11`, `C03-8`, `C12-1`, `C12-2`, `C12-13`, and `C12-14`
//! across real `ControlDomain` and 3-voter `ReplicatedGroup` data slots.

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;

use raft::StateRole;
use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch, Scope};
use sp_control::command::{Body, Command, CommandScope, Precondition, RecordKey};
use sp_control::fence::{SagaKind, SagaPhase};
use sp_control::pump::EffectPump;
use sp_control::reserve::{
    CancelPhase, QuotaTarget, ReleaseReason, ReservationState, validate_reservation_for_proposal,
};
use sp_control::retry::RetryConfig;
use sp_control::store::{ControlCutPolicy, ControlDomain, ControlDomainConfig, ControlIdentity};
use sp_control::table::LedgerTable;
use sp_model::{
    Code, Id, NormalizedBatch, Outcome, Payload, QuotaConsumption, Receipt, Record, RouteSlot,
    Signal, Value, hash_canonical,
};
use sp_replica::engine::{
    GroupIoWork, GroupOutEvent, ReplicatedGroup, ReplicatedGroupConfig, StepOutput,
};
use sp_replica::seam::RngTimeouts;
use sp_sim::{Clock, DiskConfig, Rng, Seed, SimClock, SimDisk, Suite, Trace, Wall, World, sim};
use sp_storage::entry::encode_cancel_fence;
use sp_storage::fence_entry::{BarrierKind, EpochBarrier, encode_epoch_barrier};
use sp_storage::group::OpMeta;
use sp_storage::reservation::{CancelEvidenceOutcome, evaluate_cancel_evidence};
use sp_storage::sim_suite::{Probe, ProbeState, SharedDisk, SimDiskHandle};
use sp_storage::store::{SharedCrash, group_id};
use sp_storage::view::AuthorityCell;

const CTL_CANCEL_SUITE: &str = "ctl-cancel-sim";
const CTL_SAGA_SUITE: &str = "ctl-saga-sim";

const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;

fn id(tag: u8, n: u64) -> Id {
    let mut b = [0u8; 16];
    b[0] = tag;
    b[8..16].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(b).expect("nonzero id")
}

fn sim_disk(seed: u64) -> SimDisk {
    SimDisk::new(
        DiskConfig::default(),
        Seed(seed),
        Trace::new(SimClock::new(Wall::from_nanos(ADMITTED_NS))),
    )
}

fn fresh_shared_disk(seed: u64) -> SharedDisk<SimDisk> {
    SharedDisk::new(SimDisk::standalone(
        DiskConfig {
            sector_size: 512,
            ..DiskConfig::default()
        },
        Seed(seed),
    ))
}

fn tenant_scope(org: Id, project: Id, source: Id, epoch: u64) -> Scope {
    issue_scope(
        org,
        source,
        PolicyEpoch::new(epoch),
        &[
            (project, Permission::TelemetryIngest),
            (project, Permission::TelemetryRead),
        ],
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
fn make_batch(
    org: Id,
    project: Id,
    source: Id,
    producer: Id,
    slot: RouteSlot,
    batch_id: Id,
    res_id: Id,
    policy_epoch: u64,
    key_no: u64,
) -> NormalizedBatch {
    let mut owner_key = Vec::new();
    for nonce in 0u64..100_000 {
        owner_key = format!("k{key_no}-{nonce}").into_bytes();
        if RouteSlot::owner(&org, &project, Signal::Metric, &owner_key) == slot {
            break;
        }
    }
    let rec = Record {
        kind: Signal::Metric,
        owner_key,
        time_ns: (key_no as i64) * 1_000,
        admitted_ns: ADMITTED_NS,
        retain_until_ns: RETAIN_NS,
        payload: Payload::Sample(Value::Count(key_no)),
    };
    let records = vec![rec];
    let consumption = QuotaConsumption::for_records(res_id, &records);
    let hash = hash_canonical(format!("{{\"b\":\"{batch_id}\",\"k\":{key_no}}}").as_bytes())
        .expect("hash");
    NormalizedBatch {
        org,
        project,
        source,
        producer,
        slot,
        batch: batch_id,
        hash,
        policy_epoch,
        policy_hash: [0xAB; 32],
        source_class: 1,
        consumption,
        admitted_ns: ADMITTED_NS,
        dedup_until_ns: ADMITTED_NS + DEDUP_NS,
        records,
    }
}

struct VoterSlot {
    raft_id: u64,
    group: ReplicatedGroup<SimDiskHandle>,
    pending_io: VecDeque<GroupIoWork>,
    replies: Vec<(u64, Outcome<Receipt>)>,
    reads_ready: BTreeMap<u64, sp_replica::reads::ReadFence>,
}

struct ThreeVoterSlot {
    slot: RouteSlot,
    group_id: Id,
    voters: Vec<u64>,
    nodes: BTreeMap<u64, VoterSlot>,
    clock: Arc<SimClock>,
    net: VecDeque<(u64, u64, sp_replica::node::PeerMessage)>,
    isolated: BTreeSet<u64>,
    next_token: u64,
}

impl ThreeVoterSlot {
    fn new(seed: u64, s: RouteSlot, authority: Arc<AuthorityCell>) -> Result<Self, String> {
        let voters = vec![1, 2, 3];
        let clock = Arc::new(SimClock::new(Wall::from_nanos(ADMITTED_NS)));
        let mut nodes = BTreeMap::new();
        for &vid in &voters {
            let disk = fresh_shared_disk(seed ^ (vid * 0x9E37_79B9) ^ u64::from(s.get()));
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
                Seed(seed ^ vid)
                    .fork(&format!("ctl-n{vid}-s{}", s.get()))
                    .rng(),
            ));
            let handle = Probe::new(disk, probe);
            let (mut rg, init_out) = ReplicatedGroup::open(
                handle,
                &dir,
                &cfg,
                Some(authority.clone()),
                timeouts,
                SharedCrash::none(),
            )
            .map_err(|e| format!("open voter {vid}: {e:?}"))?;
            rg.meta_mut()
                .apply_state_mut()
                .set_enforce_reservations(true);
            let mut vs = VoterSlot {
                raft_id: vid,
                group: rg,
                pending_io: VecDeque::new(),
                replies: Vec::new(),
                reads_ready: BTreeMap::new(),
            };
            for w in init_out.io {
                vs.pending_io.push_back(w);
            }
            nodes.insert(vid, vs);
        }
        Ok(ThreeVoterSlot {
            slot: s,
            group_id: group_id(s),
            voters,
            nodes,
            clock,
            net: VecDeque::new(),
            isolated: BTreeSet::new(),
            next_token: 1,
        })
    }

    fn absorb(&mut self, from: u64, out: StepOutput) {
        let vs = self.nodes.get_mut(&from).expect("node");
        for work in out.io {
            vs.pending_io.push_back(work);
        }
        for ev in out.events {
            match ev {
                GroupOutEvent::Send { to, message } => {
                    if !self.isolated.contains(&from) && !self.isolated.contains(&to) {
                        self.net.push_back((from, to, message));
                    }
                }
                GroupOutEvent::Reply { token, outcome } => vs.replies.push((token, outcome)),
                GroupOutEvent::ReadReady { read_id, fence } => {
                    vs.reads_ready.insert(read_id, fence);
                }
                _ => {}
            }
        }
    }

    fn pump(&mut self, max_steps: usize) {
        let ids = self.voters.clone();
        let mut steps = 0;
        while steps < max_steps {
            let mut progress = false;
            for &id in &ids {
                while let Some(work) = self
                    .nodes
                    .get_mut(&id)
                    .and_then(|v| v.pending_io.pop_front())
                {
                    progress = true;
                    steps += 1;
                    let clk = self.clock.clone();
                    let out = self
                        .nodes
                        .get_mut(&id)
                        .expect("n")
                        .group
                        .execute_io(work, &*clk);
                    self.absorb(id, out);
                    if steps >= max_steps {
                        break;
                    }
                }
            }
            if let Some((from, to, msg)) = self.net.pop_front() {
                progress = true;
                steps += 1;
                if !self.isolated.contains(&from) && !self.isolated.contains(&to) {
                    let clk = self.clock.clone();
                    let out = self
                        .nodes
                        .get_mut(&to)
                        .expect("to")
                        .group
                        .on_message(msg, Some(&*clk));
                    self.absorb(to, out);
                }
            }
            if !progress {
                break;
            }
        }
    }

    fn tick_all(&mut self, ticks: usize) {
        let ids = self.voters.clone();
        for _ in 0..ticks {
            let next = self.clock.now_mono().plus(Duration::from_millis(100));
            self.clock.advance_to(next);
            for &id in &ids {
                let clk = self.clock.clone();
                let out = self.nodes.get_mut(&id).expect("n").group.tick(Some(&*clk));
                self.absorb(id, out);
            }
            self.pump(256);
        }
    }

    fn leader(&self) -> Option<u64> {
        self.nodes
            .values()
            .filter(|v| !self.isolated.contains(&v.raft_id) && v.group.role() == StateRole::Leader)
            .max_by_key(|v| v.group.term())
            .map(|v| v.raft_id)
    }

    fn elect_leader(&mut self, preferred: u64) -> Result<u64, String> {
        self.pump(128);
        let clk = self.clock.clone();
        let out = self
            .nodes
            .get_mut(&preferred)
            .expect("pref")
            .group
            .campaign(Some(&*clk));
        self.absorb(preferred, out);
        self.pump(256);
        for _ in 0..30 {
            if let Some(lid) = self.leader() {
                return Ok(lid);
            }
            self.tick_all(1);
        }
        Err("failed to elect 3-voter slot leader".to_owned())
    }

    fn propose_batch_wait(
        &mut self,
        leader: u64,
        scope: &Scope,
        batch: &NormalizedBatch,
        required_ctl_idx: u64,
    ) -> Result<Outcome<Receipt>, String> {
        let tok = self.next_token;
        self.next_token += 1;
        let clk = self.clock.clone();
        let out = self
            .nodes
            .get_mut(&leader)
            .expect("leader")
            .group
            .propose_batch(tok, scope, batch, required_ctl_idx, Some(&*clk));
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
        Err(format!("proposal token {tok} timed out"))
    }

    #[allow(clippy::too_many_arguments)]
    fn propose_control_payload_wait(
        &mut self,
        leader: u64,
        scope: &Scope,
        org: Id,
        project: Id,
        source: Id,
        required_ctl_idx: u64,
        payload: Vec<u8>,
    ) -> Result<Outcome<Receipt>, String> {
        let tok = self.next_token;
        self.next_token += 1;
        let clk = self.clock.clone();
        let mut out = StepOutput::default();
        self.nodes
            .get_mut(&leader)
            .expect("leader")
            .group
            .propose_encoded(
                tok,
                OpMeta {
                    scope: scope.clone(),
                    org,
                    project,
                    source,
                },
                required_ctl_idx,
                payload,
                Some(&*clk),
                &mut out,
            );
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
        Err(format!("control payload token {tok} timed out"))
    }

    fn linearizable_read_index(&mut self, leader: u64) -> Result<u64, String> {
        let mut hosted = sp_replica::reads::HostedGroups::new();
        hosted.add_voter_slot(self.slot.get());
        hosted.add_voter_group(u64::from(self.slot.get()) + 1);
        let clk = self.clock.clone();
        let (read_id, out) = self
            .nodes
            .get_mut(&leader)
            .expect("leader")
            .group
            .begin_read_fence(&hosted, 0, true, sp_model::Ctx::background(), &*clk)
            .map_err(|e| format!("begin_read_fence: {e}"))?;
        self.absorb(leader, out);
        for _ in 0..40 {
            self.pump(256);
            if let Some(fence) = self
                .nodes
                .get_mut(&leader)
                .expect("l")
                .reads_ready
                .remove(&read_id)
            {
                return Ok(fence.commit_index);
            }
            self.tick_all(1);
        }
        Err(format!("ReadIndex {read_id} timed out"))
    }
}

// ------------------------------------------------------------------------------------------------
// 1. P-ingest-11, D6-11, C03-8: 503 after committed receipt retried without second charge
// ------------------------------------------------------------------------------------------------

fn sim_503_after_committed_receipt_retry(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("retry-503-receipt").rng();
    let seed_val = rng.next_u64();

    let cluster_id = id(0xAA, 71);
    let ctl_group = id(0xC0, 71);
    let org = id(0x01, 71);
    let project = id(0x02, 71);
    let source = id(0x03, 71);
    let producer = id(0x04, 71);
    let slot0 = RouteSlot::new(0).expect("slot 0");

    let ctl_cfg = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 1, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 1024 * 1024,
        initial_layout: None,
    };
    let mut ctl = ControlDomain::create(sim_disk(seed_val), Path::new("ctl"), ctl_cfg)
        .map_err(|e| format!("ctl create: {e}"))?;

    let mut data_slot =
        ThreeVoterSlot::new(seed_val ^ 0x1111, slot0, ctl.authority().storage_cell())?;
    let leader1 = data_slot.elect_leader(1)?;

    // 1. Client takes ONE reservation in control (charges quota ONCE).
    let res_id = id(0xA7, 1);
    let batch_id = id(0xB7, 1);
    let batch = make_batch(
        org, project, source, producer, slot0, batch_id, res_id, 1, 1,
    );
    let charged_bytes = batch.consumption.admitted_bytes;
    let (res_out, _) = ctl
        .commit_command(
            Command {
                id: id(0x10, 1),
                issued_at_ns: 1_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::ReserveAdmission {
                    reservation_id: res_id,
                    org,
                    project,
                    source,
                    batch_id,
                    batch_hash: *batch.hash.as_bytes(),
                    slot: slot0.get(),
                    policy_epoch: 1,
                    admitted_bytes: charged_bytes,
                    new_canonical_series_ids: Vec::new(),
                    new_fields_count: 0,
                },
            },
            1_000,
            1,
        )
        .map_err(|e| format!("reserve: {e}"))?;
    if !matches!(res_out, Outcome::Applied(_)) {
        return Err(format!("reserve rejected: {res_out:?}"));
    }
    let ctl_idx = ctl.state().applied_index();

    // Validate reservation token under control ReadIndex BEFORE proposing.
    validate_reservation_for_proposal(ctl.state(), ctl_idx, &batch, &[])
        .map_err(|f| format!("validate reservation: {f:?}"))?;

    // 2. First attempt commits & produces `orig_receipt` on 3-voter slot0, then router injects 503
    //    (client never receives the HTTP 200 and retries!).
    let scope = tenant_scope(org, project, source, 1);
    let first_out = data_slot.propose_batch_wait(leader1, &scope, &batch, ctl_idx)?;
    let orig_receipt = match first_out {
        Outcome::Applied(r) => r,
        other => return Err(format!("first commit failed: {other:?}")),
    };
    // Ensure followers have replicated & applied the receipt, then force a leader change to voter 2!
    data_slot.tick_all(4);
    data_slot.isolated.insert(leader1);
    let mut leader2 = None;
    for _ in 0..400 {
        data_slot.tick_all(1);
        if let Some(lid) = data_slot.leader() {
            leader2 = Some(lid);
            break;
        }
    }
    let leader2 =
        leader2.ok_or_else(|| "new leader failed to elect after 503/step-down".to_owned())?;

    // 3. Client retries the EXACT batch against the new leader WITHOUT taking a second reservation
    //    or second quota charge!
    let retry_out = data_slot.propose_batch_wait(leader2, &scope, &batch, ctl_idx)?;
    let retry_receipt = match retry_out {
        Outcome::Applied(r) => r,
        other => return Err(format!("retry after 503 failed: {other:?}")),
    };
    if retry_receipt != orig_receipt {
        return Err(format!(
            "retry after 503 returned different receipt: {retry_receipt:?} != {orig_receipt:?}"
        ));
    }

    // 4. Quota charge MUST STILL be strictly 1x `charged_bytes` (zero double charge!),
    //    and effect pump finalizes `res_id` in control ONCE!
    let org_used = ctl
        .state()
        .quotas()
        .get(QuotaTarget::Org { org })
        .expect("org quota")
        .bytes_used;
    if org_used != charged_bytes {
        return Err(format!(
            "second charge occurred on 503 retry: used {org_used} != {charged_bytes}"
        ));
    }

    let effects = data_slot.nodes[&leader1]
        .group
        .meta()
        .apply_state()
        .reservations()
        .effects_above(0);
    if effects.len() != 1 {
        return Err(format!(
            "expected exactly 1 data consumption effect across retry, got {}",
            effects.len()
        ));
    }
    let mut pump = EffectPump::recover_from_applied(data_slot.group_id, 0, 0, &effects);
    let (eff, fin_cmd) = pump
        .next_command(id(0x20, 1), 2_000)
        .ok_or_else(|| "missing finalize cmd".to_owned())?;
    let (fin_out, _) = ctl
        .commit_command(fin_cmd, 2_000, 1)
        .map_err(|e| format!("finalize: {e}"))?;
    if !matches!(fin_out, Outcome::Applied(_)) {
        return Err(format!("finalize rejected: {fin_out:?}"));
    }
    pump.on_control_acked(eff.index);
    let rec = ctl.state().reservations().get(res_id).expect("res");
    if rec.state != ReservationState::Consumed || rec.finalize_count != 1 {
        return Err(format!("expected Consumed(1), got {:?}", rec));
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// 2. Composed ControlDomain + two 3-voter data slots end-to-end (reserve, pump, cancel, barrier saga)
// ------------------------------------------------------------------------------------------------

fn sim_composed_control_and_two_slots(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().fork("composed-two-slots").rng();
    let seed_val = rng.next_u64();

    let cluster_id = id(0xAA, 72);
    let ctl_group = id(0xC0, 72);
    let org = id(0x01, 72);
    let project = id(0x02, 72);
    let source = id(0x03, 72);
    let producer = id(0x04, 72);
    let slot0 = RouteSlot::new(0).expect("slot 0");
    let slot1 = RouteSlot::new(1).expect("slot 1");

    let ctl_cfg = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 1, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 1024 * 1024,
        initial_layout: None,
    };
    let mut ctl = ControlDomain::create(sim_disk(seed_val), Path::new("ctl"), ctl_cfg)
        .map_err(|e| format!("ctl create: {e}"))?;
    let auth_cell = ctl.authority().storage_cell();

    let mut s0 = ThreeVoterSlot::new(seed_val ^ 0x1001, slot0, auth_cell.clone())?;
    let mut s1 = ThreeVoterSlot::new(seed_val ^ 0x2002, slot1, auth_cell)?;
    let l0 = s0.elect_leader(1)?;
    let l1 = s1.elect_leader(1)?;

    // Phase A: Reserve & commit one batch on slot 0 and one batch on slot 1, then pump effects!
    let scope1 = tenant_scope(org, project, source, 1);
    let r_s0 = id(0xA8, 1);
    let b_s0 = make_batch(
        org,
        project,
        source,
        producer,
        slot0,
        id(0xB8, 1),
        r_s0,
        1,
        1,
    );
    let r_s1 = id(0xA8, 2);
    let b_s1 = make_batch(
        org,
        project,
        source,
        producer,
        slot1,
        id(0xB8, 2),
        r_s1,
        1,
        2,
    );

    for (idx, (rid, b)) in [(r_s0, &b_s0), (r_s1, &b_s1)].into_iter().enumerate() {
        let (out, _) = ctl
            .commit_command(
                Command {
                    id: id(0x10, idx as u64 + 1),
                    issued_at_ns: 1_000 + idx as i64,
                    scope: CommandScope::OrgScoped { org },
                    precondition: Precondition::None,
                    body: Body::ReserveAdmission {
                        reservation_id: rid,
                        org,
                        project,
                        source,
                        batch_id: b.batch,
                        batch_hash: *b.hash.as_bytes(),
                        slot: b.slot.get(),
                        policy_epoch: 1,
                        admitted_bytes: b.consumption.admitted_bytes,
                        new_canonical_series_ids: Vec::new(),
                        new_fields_count: 0,
                    },
                },
                1_000 + idx as i64,
                1,
            )
            .map_err(|e| format!("reserve {idx}: {e}"))?;
        if !matches!(out, Outcome::Applied(_)) {
            return Err(format!("reserve {idx} failed: {out:?}"));
        }
    }
    let ctl_idx = ctl.state().applied_index();
    let o0 = s0.propose_batch_wait(l0, &scope1, &b_s0, ctl_idx)?;
    let o1 = s1.propose_batch_wait(l1, &scope1, &b_s1, ctl_idx)?;
    if !matches!(o0, Outcome::Applied(_)) || !matches!(o1, Outcome::Applied(_)) {
        return Err(format!("initial commits failed: o0={o0:?} o1={o1:?}"));
    }

    for (slot_idx, (sc, lid)) in [(&s0, l0), (&s1, l1)].into_iter().enumerate() {
        let effs = sc.nodes[&lid]
            .group
            .meta()
            .apply_state()
            .reservations()
            .effects_above(0);
        let mut pump = EffectPump::recover_from_applied(sc.group_id, slot_idx as u16, 0, &effs);
        while let Some((eff, cmd)) =
            pump.next_command(id(0x20, slot_idx as u64 * 10 + eff_seq(effs.len())), 2_000)
        {
            let (out, _) = ctl
                .commit_command(cmd, 2_000, 1)
                .map_err(|e| format!("pump finalize: {e}"))?;
            if !matches!(out, Outcome::Applied(_)) {
                return Err(format!("finalize failed: {out:?}"));
            }
            pump.on_control_acked(eff.index);
        }
    }
    if ctl.state().effect_hwms().record_count() != 2 {
        return Err("expected 1 effect HWM record per slot (2 total)".to_owned());
    }

    // Phase B: Reserve `r_cancel` on slot 0, cancel via REAL 3-voter CancelFence + ReadIndex!
    let r_cancel = id(0xA8, 3);
    let b_cancel = make_batch(
        org,
        project,
        source,
        producer,
        slot0,
        id(0xB8, 3),
        r_cancel,
        1,
        3,
    );
    let bytes_before_cancel = ctl
        .state()
        .quotas()
        .get(QuotaTarget::Org { org })
        .expect("q")
        .bytes_used;
    ctl.commit_command(
        Command {
            id: id(0x30, 1),
            issued_at_ns: 3_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id: r_cancel,
                org,
                project,
                source,
                batch_id: b_cancel.batch,
                batch_hash: *b_cancel.hash.as_bytes(),
                slot: 0,
                policy_epoch: 1,
                admitted_bytes: b_cancel.consumption.admitted_bytes,
                new_canonical_series_ids: Vec::new(),
                new_fields_count: 0,
            },
        },
        3_000,
        1,
    )
    .map_err(|e| format!("reserve cancel: {e}"))?;
    ctl.commit_command(
        Command {
            id: id(0x30, 2),
            issued_at_ns: 3_100,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(
                RecordKey::Admission {
                    reservation_id: r_cancel,
                },
                1,
            ),
            body: Body::CancelReservation {
                reservation_id: r_cancel,
                org,
                phase: CancelPhase::Begin,
            },
        },
        3_100,
        1,
    )
    .map_err(|e| format!("cancel begin: {e}"))?;

    // Commit CancelFence through 3-voter Raft on slot 0, then execute a REAL ReadIndex round!
    let ctl_idx = ctl.state().applied_index();
    let fence_payload = encode_cancel_fence(r_cancel);
    let fence_out =
        s0.propose_control_payload_wait(l0, &scope1, org, project, source, ctl_idx, fence_payload)?;
    if !matches!(fence_out, Outcome::Applied(_)) {
        return Err(format!("CancelFence commit failed: {fence_out:?}"));
    }
    let read_idx = s0.linearizable_read_index(l0)?;
    let leader_res = s0.nodes[&l0].group.meta().apply_state().reservations();
    let empty_snap = BTreeMap::new();
    let ev = evaluate_cancel_evidence(
        s0.group_id,
        0,
        r_cancel,
        read_idx,
        &empty_snap,
        leader_res.consumed_map(),
        leader_res.cancelled_map(),
        &[],
    )
    .map_err(|e| format!("evaluate_cancel_evidence: {e:?}"))?;
    if ev.outcome != CancelEvidenceOutcome::FenceWon {
        return Err(format!("expected FenceWon, got {:?}", ev.outcome));
    }

    let (rel_out, _) = ctl
        .commit_command(
            Command {
                id: id(0x30, 3),
                issued_at_ns: 3_200,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Admission {
                        reservation_id: r_cancel,
                    },
                    2,
                ),
                body: Body::CancelReservation {
                    reservation_id: r_cancel,
                    org,
                    phase: CancelPhase::Complete { evidence: ev },
                },
            },
            3_200,
            1,
        )
        .map_err(|e| format!("cancel complete: {e}"))?;
    if !matches!(rel_out, Outcome::Applied(_)) {
        return Err(format!("cancel complete rejected: {rel_out:?}"));
    }
    let r_rec = ctl.state().reservations().get(r_cancel).expect("rec");
    if r_rec.state != ReservationState::Released
        || r_rec.release_reason != ReleaseReason::FenceEvidence
    {
        return Err(format!("expected Released(FenceEvidence), got {r_rec:?}"));
    }
    if ctl
        .state()
        .quotas()
        .get(QuotaTarget::Org { org })
        .expect("q")
        .bytes_used
        != bytes_before_cancel
    {
        return Err("quota was not accurately refunded after fenced release".to_owned());
    }
    // Late batch using the fenced reservation MUST be rejected Forbidden on slot 0!
    let late_out = s0.propose_batch_wait(l0, &scope1, &b_cancel, ctl.state().applied_index())?;
    if late_out.fault().map(|f| f.code()) != Some(Code::Forbidden) {
        return Err(format!(
            "late batch after CancelFence must reject Forbidden, got {late_out:?}"
        ));
    }

    // Phase C: Two-slot SourcePolicyChange barrier saga across 3-voter slot 0 and slot 1!
    let op_id = id(0xF9, 1);
    ctl.commit_command(
        Command {
            id: id(0x40, 1),
            issued_at_ns: 4_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::BeginFence {
                operation_id: op_id,
                kind: SagaKind::SourcePolicyChange,
                org,
                project: Some(project),
                source: Some(source),
                target_slots: vec![0, 1],
            },
        },
        4_000,
        1,
    )
    .map_err(|e| format!("BeginFence: {e}"))?;
    if ctl.state().sagas().phase(op_id) != Some(SagaPhase::Fencing) {
        return Err("expected Fencing phase".to_owned());
    }

    let scope2 = tenant_scope(org, project, source, 2);
    let barrier_payload = encode_epoch_barrier(&EpochBarrier {
        operation: op_id,
        kind: BarrierKind::SourcePolicyChange,
        org,
        project: Some(project),
        source: Some(source),
        closing_epoch: 1,
    });
    let ctl_idx = ctl.state().applied_index();
    let b0_out = s0.propose_control_payload_wait(
        l0,
        &scope2,
        org,
        project,
        source,
        ctl_idx,
        barrier_payload.clone(),
    )?;
    let b1_out = s1.propose_control_payload_wait(
        l1,
        &scope2,
        org,
        project,
        source,
        ctl_idx,
        barrier_payload,
    )?;
    let (c0, c1) = match (b0_out, b1_out) {
        (Outcome::Applied(r0), Outcome::Applied(r1)) => (r0.cursor.index, r1.cursor.index),
        other => return Err(format!("barrier commits failed: {other:?}")),
    };

    for (i, (slot_no, cursor)) in [(0u16, c0), (1u16, c1)].into_iter().enumerate() {
        let ver = ctl.state().sagas().version(op_id);
        ctl.commit_command(
            Command {
                id: id(0x40, 10 + i as u64),
                issued_at_ns: 4_100 + i as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Saga {
                        operation_id: op_id,
                    },
                    ver,
                ),
                body: Body::RecordBarrier {
                    operation_id: op_id,
                    org,
                    slot: slot_no,
                    barrier_index: cursor,
                },
            },
            4_100 + i as i64,
            1,
        )
        .map_err(|e| format!("RecordBarrier {slot_no}: {e}"))?;
    }
    let ver = ctl.state().sagas().version(op_id);
    let (done_out, _) = ctl
        .commit_command(
            Command {
                id: id(0x40, 20),
                issued_at_ns: 4_200,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::Saga {
                        operation_id: op_id,
                    },
                    ver,
                ),
                body: Body::CompleteFence {
                    operation_id: op_id,
                    org,
                },
            },
            4_200,
            1,
        )
        .map_err(|e| format!("CompleteFence: {e}"))?;
    if !matches!(done_out, Outcome::Applied(_))
        || ctl.state().sagas().phase(op_id) != Some(SagaPhase::Complete)
    {
        return Err(format!("CompleteFence failed: {done_out:?}"));
    }

    // Old-epoch batch ordered after barrier on slot 1 MUST be rejected Forbidden!
    let old_b = make_batch(
        org,
        project,
        source,
        producer,
        slot1,
        id(0xB8, 9),
        id(0xA8, 9),
        1,
        9,
    );
    let old_out = s1.propose_batch_wait(l1, &scope1, &old_b, ctl.state().applied_index())?;
    if old_out.fault().map(|f| f.code()) != Some(Code::Forbidden) {
        return Err(format!(
            "old-epoch write after barrier must reject Forbidden, got {old_out:?}"
        ));
    }

    // New-epoch batch on slot 1 with valid epoch-2 reservation succeeds!
    let r_new = id(0xA8, 10);
    let new_b = make_batch(
        org,
        project,
        source,
        producer,
        slot1,
        id(0xB8, 10),
        r_new,
        2,
        10,
    );
    ctl.commit_command(
        Command {
            id: id(0x40, 30),
            issued_at_ns: 4_300,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id: r_new,
                org,
                project,
                source,
                batch_id: new_b.batch,
                batch_hash: *new_b.hash.as_bytes(),
                slot: 1,
                policy_epoch: 2,
                admitted_bytes: new_b.consumption.admitted_bytes,
                new_canonical_series_ids: Vec::new(),
                new_fields_count: 0,
            },
        },
        4_300,
        1,
    )
    .map_err(|e| format!("reserve epoch 2: {e}"))?;
    let new_out = s1.propose_batch_wait(l1, &scope2, &new_b, ctl.state().applied_index())?;
    if !matches!(new_out, Outcome::Applied(_)) {
        return Err(format!("new-epoch write after barrier failed: {new_out:?}"));
    }

    // Phase D (`D6-11`, `C12-14`): Failed reservation and minority/isolated leader NEVER return success!
    // 1. Set a tight org quota cap so a reservation fails with QuotaExceeded -> must refuse before proposal.
    let org_target = QuotaTarget::Org { org };
    let org_ver = ctl.state().quotas().version(org_target);
    let used_now = ctl
        .state()
        .quotas()
        .get(org_target)
        .map_or(0, |q| q.bytes_used);
    ctl.commit_command(
        Command {
            id: id(0x40, 40),
            issued_at_ns: 4_400,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(RecordKey::Quota { target: org_target }, org_ver),
            body: Body::SetQuota {
                target: org_target,
                byte_cap: used_now,
                series_cap: 100,
                field_cap: 100,
                principal: id(0x09, 72),
                audit_id: id(0x41, 40),
                request_id: id(0x42, 40),
                reason: "cap-at-current".to_owned(),
            },
        },
        4_400,
        1,
    )
    .map_err(|e| format!("set quota: {e}"))?;
    let r_fail = id(0xA8, 11);
    let b_fail = make_batch(
        org,
        project,
        source,
        producer,
        slot0,
        id(0xB8, 11),
        r_fail,
        2,
        11,
    );
    let (fail_res, _) = ctl
        .commit_command(
            Command {
                id: id(0x40, 41),
                issued_at_ns: 4_500,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::ReserveAdmission {
                    reservation_id: r_fail,
                    org,
                    project,
                    source,
                    batch_id: b_fail.batch,
                    batch_hash: *b_fail.hash.as_bytes(),
                    slot: 0,
                    policy_epoch: 2,
                    admitted_bytes: b_fail.consumption.admitted_bytes,
                    new_canonical_series_ids: Vec::new(),
                    new_fields_count: 0,
                },
            },
            4_500,
            1,
        )
        .map_err(|e| format!("failed reserve: {e}"))?;
    if fail_res.fault().map(|f| f.code()) != Some(Code::Quota) {
        return Err(format!("expected Quota refusal, got {fail_res:?}"));
    }
    if validate_reservation_for_proposal(ctl.state(), ctl.state().applied_index(), &b_fail, &[])
        .is_ok()
    {
        return Err("failed reservation unexpectedly validated for proposal".to_owned());
    }

    // 2. Partition/isolate slot 0's leader `l0` into a minority (1 of 3 voters):
    //    - A batch proposed to the isolated minority leader MUST NEVER return `Outcome::Applied`;
    //    - A linearizable `ReadIndex` round on the isolated minority leader MUST NOT succeed!
    let org_ver = ctl.state().quotas().version(org_target);
    ctl.commit_command(
        Command {
            id: id(0x40, 42),
            issued_at_ns: 4_600,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(RecordKey::Quota { target: org_target }, org_ver),
            body: Body::SetQuota {
                target: org_target,
                byte_cap: used_now + 100_000,
                series_cap: 100,
                field_cap: 100,
                principal: id(0x09, 72),
                audit_id: id(0x41, 42),
                request_id: id(0x42, 42),
                reason: "reopen-cap".to_owned(),
            },
        },
        4_600,
        1,
    )
    .map_err(|e| format!("raise quota: {e}"))?;
    let r_min = id(0xA8, 12);
    let b_min = make_batch(
        org,
        project,
        source,
        producer,
        slot0,
        id(0xB8, 12),
        r_min,
        2,
        12,
    );
    ctl.commit_command(
        Command {
            id: id(0x40, 43),
            issued_at_ns: 4_700,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id: r_min,
                org,
                project,
                source,
                batch_id: b_min.batch,
                batch_hash: *b_min.hash.as_bytes(),
                slot: 0,
                policy_epoch: 2,
                admitted_bytes: b_min.consumption.admitted_bytes,
                new_canonical_series_ids: Vec::new(),
                new_fields_count: 0,
            },
        },
        4_700,
        1,
    )
    .map_err(|e| format!("reserve minority: {e}"))?;

    s0.isolated.insert(l0);
    // Propose directly to isolated minority leader `l0`: must time out or return non-Applied refusal!
    if let Ok(Outcome::Applied(r)) =
        s0.propose_batch_wait(l0, &scope2, &b_min, ctl.state().applied_index())
    {
        return Err(format!(
            "isolated minority leader unexpectedly returned Applied({r:?})!"
        ));
    }
    if let Ok(idx) = s0.linearizable_read_index(l0) {
        return Err(format!(
            "isolated minority leader unexpectedly completed ReadIndex({idx})!"
        ));
    }
    Ok(())
}

fn eff_seq(n: usize) -> u64 {
    (n as u64).max(1)
}

// obligation: P-ingest-11, D6-11, C03-8 kind=sim suite=ctl-cancel-sim
#[test]
fn a_503_after_a_committed_receipt_is_retried_and_returns_the_original_receipt_without_a_second_charge()
 {
    let suite = Suite::new(CTL_CANCEL_SUITE, sim_503_after_committed_receipt_retry);
    sim::evidence(&suite, 0..16);
}

// obligation: D6-11, C12-1, C12-2, C12-13, C12-14 kind=sim suite=ctl-saga-sim
#[test]
fn composed_three_voter_control_and_two_data_slots_end_to_end_reservation_cancel_and_saga_sim() {
    let suite = Suite::new(CTL_SAGA_SUITE, sim_composed_control_and_two_slots);
    sim::evidence(&suite, 0..16);
}
