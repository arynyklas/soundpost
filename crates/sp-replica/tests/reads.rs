//! Safe ReadIndex, applied-cursor waits, PR-10 non-voter refusal, coalescing, and no-lease-reuse
//! tests (Task 2.15).
//!
//! Covers obligations:
//! * `D7.2-4` (`sim`, `call-sim`)
//! * `C05-15` (`sim`, `call-sim`)
//! * `D7.2-13` (`sim` in `call-sim` + `production test`)

use core::time::Duration;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use raft::StateRole;
use raft::eraftpb::{ConfState, HardState, Message, SnapshotMetadata};
use raft::protocompat::PbMessageExt;
use sp_model::{Code, Ctx};
use sp_replica::fence::ReadIndexTracker;
use sp_replica::node::{Action, Event, ReplicaConfig, ReplicaCore};
use sp_replica::reads::{
    DEFAULT_LATEST_READ_TIMEOUT, HostedGroups, ReadError, ReadIndexCoalescer, ResolvedRead,
    WaitAppliedStatus, check_voter_for_read, effective_latest_deadline, wait_applied_step,
};
use sp_replica::seam::RngTimeouts;
use sp_replica::sim_suite::{SimCompletion, replay_three_voter_schedule};
use sp_replica::storage::{CacheLimits, ReplicaStorage};
use sp_sim::cluster::{self, Cluster, ClusterEvent, ClusterSuite};
use sp_sim::schedule::Schedule;
use sp_sim::{Clock, DEFAULT_WALL_BASE, Seed, SimClock};

fn load_read_index_without_quorum_schedule() -> Result<Schedule, String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../models/schedules/replica/ReadIndexWithoutQuorum.json");
    let text = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Schedule::parse(&text).map_err(|e| format!("parse ReadIndexWithoutQuorum.json: {e}"))
}

#[derive(Clone, Debug)]
enum ReadSimComp {
    Persist {
        node: u64,
        generation: u64,
        number: u64,
    },
    Apply {
        node: u64,
        generation: u64,
        upto: u64,
    },
}

struct ThreeVoterReadRig {
    group: u64,
    cores: BTreeMap<u64, ReplicaCore>,
    hosted: BTreeMap<u64, HostedGroups>,
    coalescers: BTreeMap<u64, ReadIndexCoalescer>,
    resolved_reads: BTreeMap<u64, Vec<ResolvedRead>>,
    pause_apply_on: Option<u64>,
    held_applies: Vec<(u64, u64, u64)>,
}

impl ThreeVoterReadRig {
    fn new(c: &mut Cluster<ReadSimComp>, group: u64, slot: u16) -> Result<Self, String> {
        let mut cores = BTreeMap::new();
        let mut hosted = BTreeMap::new();
        let mut coalescers = BTreeMap::new();
        for id in [1u64, 2, 3] {
            let cs = ConfState {
                voters: vec![1, 2, 3],
                ..ConfState::default()
            };
            let storage = ReplicaStorage::from_recovered(
                SnapshotMetadata::default(),
                HardState::default(),
                cs,
                Vec::new(),
                0,
                CacheLimits::default(),
            )
            .map_err(|e| format!("storage {id}: {e:?}"))?;
            let rng = c.seed().fork(&format!("read-rig-{id}")).rng();
            let (core, _) = ReplicaCore::open(
                ReplicaConfig::new(id, group),
                storage,
                Box::new(RngTimeouts::new(rng)),
            )
            .map_err(|e| format!("open {id}: {e}"))?;
            cores.insert(id, core);
            let mut h = HostedGroups::new();
            h.add_voter_slot(slot);
            h.add_voter_group(group);
            hosted.insert(id, h);
            coalescers.insert(id, ReadIndexCoalescer::new(group, Some(slot)));
        }
        Ok(ThreeVoterReadRig {
            group,
            cores,
            hosted,
            coalescers,
            resolved_reads: BTreeMap::new(),
            pause_apply_on: None,
            held_applies: Vec::new(),
        })
    }

    fn leader(&self) -> Option<u64> {
        let mut best: Option<(u64, u64)> = None;
        for (&id, core) in &self.cores {
            if core.role() == StateRole::Leader {
                let cand = (core.term(), id);
                if best.is_none_or(|b| cand.0 > b.0) {
                    best = Some(cand);
                }
            }
        }
        best.map(|(_, id)| id)
    }

    fn follower(&self, leader: u64) -> u64 {
        [1u64, 2, 3]
            .into_iter()
            .find(|&n| n != leader)
            .expect("follower")
    }

    fn handle_actions(
        &mut self,
        c: &mut Cluster<ReadSimComp>,
        node: u64,
        actions: Vec<Action>,
        clock: &SimClock,
    ) {
        let mut followups = Vec::new();
        for act in actions {
            match act {
                Action::Persist {
                    generation, number, ..
                } => {
                    let cid = c.completion_id(node as u32, self.group, number, 1);
                    c.submit_disk_after(
                        node as u32,
                        Duration::from_millis(2),
                        cid,
                        ReadSimComp::Persist {
                            node,
                            generation,
                            number,
                        },
                    );
                }
                Action::Send { to, message } => {
                    let bytes = message.write_to_bytes().expect("encode msg");
                    c.net.send(node as u32, to as u32, bytes);
                }
                Action::Apply {
                    generation,
                    entries,
                } => {
                    let upto = entries.last().map_or(0, |e| e.index);
                    if self.pause_apply_on == Some(node) {
                        self.held_applies.push((node, generation, upto));
                    } else {
                        let cid = c.completion_id(node as u32, self.group, upto, 2);
                        c.submit_apply_after(
                            node as u32,
                            Duration::from_millis(2),
                            cid,
                            ReadSimComp::Apply {
                                node,
                                generation,
                                upto,
                            },
                        );
                    }
                }
                Action::ReadReady { token, index, term } => {
                    let applied = self.cores[&node].applied_index();
                    let core = self.cores.get_mut(&node).expect("core");
                    let coal = self.coalescers.get_mut(&node).expect("coalescer");
                    let (res, more) = coal.on_read_ready(token, index, term, applied, core, clock);
                    self.resolved_reads.entry(node).or_default().extend(res);
                    followups.extend(more);
                }
                Action::ReadFailed { token, fault } => {
                    let core = self.cores.get_mut(&node).expect("core");
                    let coal = self.coalescers.get_mut(&node).expect("coalescer");
                    let (res, more) = coal.on_read_failed(token, fault, core);
                    self.resolved_reads.entry(node).or_default().extend(res);
                    followups.extend(more);
                }
                _ => {}
            }
        }
        if !followups.is_empty() {
            self.handle_actions(c, node, followups, clock);
        }
    }

    fn step_ticks(&mut self, c: &mut Cluster<ReadSimComp>, ticks: usize, clock: &SimClock) {
        for _ in 0..ticks {
            let ids: Vec<u64> = self.cores.keys().copied().collect();
            for id in ids {
                let acts = self.cores.get_mut(&id).expect("core").on_event(Event::Tick);
                self.handle_actions(c, id, acts, clock);
            }
            let stop_timer = c.set_timer(1, Duration::from_millis(100));
            clock.advance_to(clock.now_mono().plus(Duration::from_millis(100)));
            while let Some(ev) = c.next_event() {
                match ev {
                    ClusterEvent::Timer { node: 1, timer } if timer == stop_timer => break,
                    ClusterEvent::Message(delivery) => {
                        let to = u64::from(delivery.to);
                        let mut msg = Message::default();
                        if msg.merge_from_bytes(&delivery.payload).is_ok() {
                            let acts = self
                                .cores
                                .get_mut(&to)
                                .expect("core")
                                .on_event(Event::Message(msg));
                            self.handle_actions(c, to, acts, clock);
                        }
                    }
                    ClusterEvent::Completion { completion, .. } => {
                        match completion.result {
                            ReadSimComp::Persist {
                                node,
                                generation,
                                number,
                            } => {
                                let acts = self.cores.get_mut(&node).expect("core").on_event(
                                    Event::Persisted {
                                        generation,
                                        number,
                                        result: Ok(()),
                                    },
                                );
                                self.handle_actions(c, node, acts, clock);
                            }
                            ReadSimComp::Apply {
                                node,
                                generation,
                                upto,
                            } => {
                                let acts = self.cores.get_mut(&node).expect("core").on_event(
                                    Event::Applied {
                                        generation,
                                        upto,
                                        result: Ok(()),
                                    },
                                );
                                self.handle_actions(c, node, acts, clock);
                                let applied = self.cores[&node].applied_index();
                                let done = self
                                    .coalescers
                                    .get_mut(&node)
                                    .expect("coal")
                                    .on_applied(applied, clock);
                                self.resolved_reads.entry(node).or_default().extend(done);
                            }
                        }
                    }
                    _ => {}
                }
            }
            // Poll deadlines on every node (distinguishing quorum-confirmed ReadBehind vs unconfirmed QuorumLost).
            for id in [1u64, 2, 3] {
                let (expired, more) = self
                    .coalescers
                    .get_mut(&id)
                    .expect("coal")
                    .poll_deadlines_with_core(self.cores.get_mut(&id).expect("core"), clock);
                self.resolved_reads.entry(id).or_default().extend(expired);
                if !more.is_empty() {
                    self.handle_actions(c, id, more, clock);
                }
            }
        }
    }

    fn elect_leader(
        &mut self,
        c: &mut Cluster<ReadSimComp>,
        clock: &SimClock,
    ) -> Result<u64, String> {
        for _ in 0..80 {
            self.step_ticks(c, 1, clock);
            if let Some(l) = self.leader()
                && self.cores[&l].applied_index() >= 1
            {
                return Ok(l);
            }
        }
        Err("failed to elect leader".to_owned())
    }
}

fn body_partitioned_leader_serves_no_read_index_and_acknowledges_no_lookup(
    c: &mut Cluster<SimCompletion>,
) -> Result<(), String> {
    // Part 1: Replay exported `ReadIndexWithoutQuorum.json` TLA+ schedule directly!
    let sched = load_read_index_without_quorum_schedule()?;
    let replay = replay_three_voter_schedule(c, &sched)?;
    if replay.report.skipped != 0 {
        return Err(format!(
            "ReadIndexWithoutQuorum unexpectedly skipped events: {:?}",
            replay.report.skipped_indices
        ));
    }
    if replay.node_roles.get(&1) != Some(&StateRole::Leader) {
        return Err("ReadIndexWithoutQuorum: v1 must be leader".to_owned());
    }
    if !replay.read_ready_events.is_empty() {
        return Err(format!(
            "ReadIndexWithoutQuorum served ReadReady without quorum: {:?}",
            replay.read_ready_events
        ));
    }

    // Part 2: 3-voter cluster partition where leader had a prior ReadReady (never reused as a lease!)
    // then gets partitioned and deposed.
    let mut c2: Cluster<ReadSimComp> = Cluster::new(c.seed().fork("part-read"), Default::default());
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let mut rig = ThreeVoterReadRig::new(&mut c2, 10, 10)?;
    let leader = rig.elect_leader(&mut c2, &clock)?;

    // Confirm one healthy ReadIndex first (this ReadState MUST NEVER act as a leadership lease!).
    let ctx_ok = Ctx::background().child(&clock, Duration::from_secs(5));
    let id_ok = rig
        .coalescers
        .get_mut(&leader)
        .expect("coal")
        .enqueue_read(
            &rig.hosted[&leader],
            &rig.cores[&leader],
            0,
            true,
            ctx_ok,
            &clock,
        )
        .map_err(|e| format!("enqueue ok: {e}"))?;
    if let Some((_, acts)) = rig
        .coalescers
        .get_mut(&leader)
        .expect("coal")
        .dispatch_if_idle(rig.cores.get_mut(&leader).expect("core"))
    {
        rig.handle_actions(&mut c2, leader, acts, &clock);
    }
    rig.step_ticks(&mut c2, 10, &clock);
    let first_res = rig.resolved_reads.remove(&leader).unwrap_or_default();
    if !first_res.iter().any(|(rid, r)| *rid == id_ok && r.is_ok()) {
        return Err(format!(
            "healthy ReadIndex should succeed, got {first_res:?}"
        ));
    }

    // Partition the leader from the remaining quorum.
    for other in [1u64, 2, 3].into_iter().filter(|&n| n != leader) {
        c2.net.cut(leader as u32, other as u32);
        c2.net.cut(other as u32, leader as u32);
    }

    // Issue a second ReadIndex on the partitioned leader: MUST NEVER succeed (no lease reuse)!
    let ctx_part = Ctx::background().child(&clock, Duration::from_secs(5));
    let id_part = rig
        .coalescers
        .get_mut(&leader)
        .expect("coal")
        .enqueue_read(
            &rig.hosted[&leader],
            &rig.cores[&leader],
            0,
            true,
            ctx_part,
            &clock,
        )
        .map_err(|e| format!("enqueue part: {e}"))?;
    if let Some((_, acts)) = rig
        .coalescers
        .get_mut(&leader)
        .expect("coal")
        .dispatch_if_idle(rig.cores.get_mut(&leader).expect("core"))
    {
        rig.handle_actions(&mut c2, leader, acts, &clock);
    }
    rig.step_ticks(&mut c2, 25, &clock);
    let part_res = rig.resolved_reads.remove(&leader).unwrap_or_default();
    for (rid, r) in &part_res {
        if *rid == id_part && r.is_ok() {
            return Err(format!(
                "partitioned/deposed leader served ReadIndex without quorum: {r:?}"
            ));
        }
    }

    // Part 3: Direct Global Constraint 5 check on ReadIndexTracker:
    // (a) A ReadState produced earlier cannot be replayed/reused.
    // (b) A ReadState forwarded from another node/follower is rejected.
    // (c) A ReadState delivered after step-down is rejected.
    let mut tracker = ReadIndexTracker::new();
    let ctx_leader = tracker.begin_for_node(1, 1, 2, true);
    let first_delivery = tracker.on_read_state_checked(&ctx_leader, 5, 1, StateRole::Leader, 2, 5);
    if first_delivery != Some((1, 5, 2)) {
        return Err(format!(
            "first delivery should succeed, got {first_delivery:?}"
        ));
    }
    // Replay of earlier ReadState MUST return None!
    if tracker
        .on_read_state_checked(&ctx_leader, 5, 1, StateRole::Leader, 2, 5)
        .is_some()
    {
        return Err("replayed earlier ReadState was erroneously accepted!".to_owned());
    }
    // Follower-originated ReadState (`origin_node = 2`, `issued_as_leader = false`) delivered to node 1 MUST return None!
    let ctx_from_follower = tracker.begin_for_node(2, 2, 2, false);
    if tracker
        .on_read_state_checked(&ctx_from_follower, 5, 1, StateRole::Leader, 2, 5)
        .is_some()
    {
        return Err(
            "follower-forwarded ReadState was erroneously accepted as leader lease!".to_owned(),
        );
    }
    // Post-step-down ReadState MUST return None!
    let ctx_stepdown = tracker.begin_for_node(3, 1, 2, true);
    if tracker
        .on_read_state_checked(&ctx_stepdown, 5, 1, StateRole::Follower, 2, 5)
        .is_some()
    {
        return Err("post-step-down ReadState was erroneously accepted!".to_owned());
    }
    Ok(())
}

// obligation: D7.2-4, C05-15 kind=sim suite=call-sim
#[test]
fn a_partitioned_leader_serves_no_read_index_and_acknowledges_no_lookup() {
    let suite = ClusterSuite::new(
        "call-sim",
        body_partitioned_leader_serves_no_read_index_and_acknowledges_no_lookup,
    );
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_read_waits_for_applied_cursor_then_answers_stale_never_absent(
    c: &mut Cluster<ReadSimComp>,
) -> Result<(), String> {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let mut rig = ThreeVoterReadRig::new(c, 4, 4)?;
    let leader = rig.elect_leader(c, &clock)?;
    let follower = rig.follower(leader);

    // Pause durable apply on the follower so its applied cursor lags behind commit!
    rig.pause_apply_on = Some(follower);

    // Propose an entry on the leader so commit advances past follower's applied index.
    let prop_acts = rig
        .cores
        .get_mut(&leader)
        .expect("leader")
        .on_event(Event::Propose {
            token: 1,
            payload: b"batch-1".to_vec(),
        });
    rig.handle_actions(c, leader, prop_acts, &clock);
    rig.step_ticks(c, 10, &clock);

    let committed = rig.cores[&leader].committed_index();
    let follower_applied = rig.cores[&follower].applied_index();
    if committed <= follower_applied {
        return Err(format!(
            "expected leader commit ({committed}) > paused follower applied ({follower_applied})"
        ));
    }

    // 1. Default latest read on the follower (background ctx, NO explicit caller deadline):
    //    `effective_latest_deadline` MUST cap wait at `<= 5 seconds` (`DEFAULT_LATEST_READ_TIMEOUT`)!
    let bg = Ctx::background();
    let eff = effective_latest_deadline(&bg, &clock);
    if eff.as_nanos()
        != clock
            .now_mono()
            .plus(DEFAULT_LATEST_READ_TIMEOUT)
            .as_nanos()
    {
        return Err("default latest read deadline must be capped at 5 seconds".to_owned());
    }
    let read_id = rig
        .coalescers
        .get_mut(&follower)
        .expect("coal")
        .enqueue_read(
            &rig.hosted[&follower],
            &rig.cores[&follower],
            0,
            true,
            bg,
            &clock,
        )
        .map_err(|e| format!("enqueue follower read: {e}"))?;
    if let Some((_, acts)) = rig
        .coalescers
        .get_mut(&follower)
        .expect("coal")
        .dispatch_if_idle(rig.cores.get_mut(&follower).expect("follower"))
    {
        rig.handle_actions(c, follower, acts, &clock);
    }

    // Step 40 ticks (4.0 s < 5.0 s): follower gets quorum ReadState from leader, waits for applied,
    // MUST NOT return early with false absence!
    rig.step_ticks(c, 40, &clock);
    if rig
        .resolved_reads
        .get(&follower)
        .is_some_and(|v| v.iter().any(|(id, _)| *id == read_id))
    {
        return Err(format!(
            "read resolved prematurely before 5 s deadline while applied lagged: {:?}",
            rig.resolved_reads.get(&follower)
        ));
    }

    // Step 15 more ticks (5.5 s > 5.0 s): MUST expire with retryable `stale` (`Code::Stale`), NEVER absent!
    rig.step_ticks(c, 15, &clock);
    let results = rig.resolved_reads.remove(&follower).unwrap_or_default();
    let err = results
        .into_iter()
        .find(|(id, _)| *id == read_id)
        .ok_or_else(|| "expected stale error after 5 s default latest-read deadline".to_owned())?
        .1
        .err()
        .ok_or_else(|| "expected Err(stale), got Ok".to_owned())?;
    if err.fault().code() != Code::Stale || !err.retryable() {
        return Err(format!(
            "expected retryable Code::Stale on applied-cursor timeout, got {err:?}"
        ));
    }

    // 2. Now enqueue another read with min_cursor = committed and unpause apply:
    //    MUST wait until applied reaches committed and then SUCCEED!
    let ctx2 = Ctx::background().child(&clock, Duration::from_secs(5));
    let read_id2 = rig
        .coalescers
        .get_mut(&follower)
        .expect("coal")
        .enqueue_read(
            &rig.hosted[&follower],
            &rig.cores[&follower],
            committed,
            true,
            ctx2,
            &clock,
        )
        .map_err(|e| format!("enqueue read2: {e}"))?;
    if let Some((_, acts)) = rig
        .coalescers
        .get_mut(&follower)
        .expect("coal")
        .dispatch_if_idle(rig.cores.get_mut(&follower).expect("follower"))
    {
        rig.handle_actions(c, follower, acts, &clock);
    }
    rig.step_ticks(c, 5, &clock);
    // Unpause and flush held applies!
    rig.pause_apply_on = None;
    for (n, generation, upto) in std::mem::take(&mut rig.held_applies) {
        let cid = c.completion_id(n as u32, rig.group, upto, 2);
        c.submit_apply_after(
            n as u32,
            Duration::from_millis(1),
            cid,
            ReadSimComp::Apply {
                node: n,
                generation,
                upto,
            },
        );
    }
    rig.step_ticks(c, 5, &clock);
    let res2 = rig.resolved_reads.remove(&follower).unwrap_or_default();
    match res2.into_iter().find(|(id, _)| *id == read_id2) {
        Some((_, Ok(fence))) if fence.effective_min_cursor >= committed => {}
        other => {
            return Err(format!(
                "expected Ok(ReadFence >= {committed}) once applied caught up, got {other:?}"
            ));
        }
    }
    Ok(())
}

// obligation: D7.2-4 kind=sim suite=call-sim
#[test]
fn a_read_waits_for_the_applied_cursor_then_answers_stale_never_absent() {
    let suite = ClusterSuite::new(
        "call-sim",
        body_read_waits_for_applied_cursor_then_answers_stale_never_absent,
    );
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_non_voter_node_answers_unsupported_naming_the_slot(
    c: &mut Cluster<ReadSimComp>,
) -> Result<(), String> {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let rig = ThreeVoterReadRig::new(c, 17, 17)?;

    // Case 1: Node 1 hosts slots {0, 1, 2}, NOT slot 17 -> MUST answer UnsupportedSlot { slot: 17 }!
    let mut hosted_other = HostedGroups::new();
    hosted_other.add_voter_slot(0);
    hosted_other.add_voter_slot(1);
    hosted_other.add_voter_slot(2);

    let mut coal = ReadIndexCoalescer::new(17, Some(17));
    let ctx = Ctx::background().child(&clock, Duration::from_secs(5));
    let err = coal
        .enqueue_read(&hosted_other, &rig.cores[&1], 0, true, ctx.clone(), &clock)
        .expect_err("non-hosting node must refuse slot 17");
    match err {
        ReadError::UnsupportedSlot { slot, fault } => {
            if slot != 17 {
                return Err(format!("expected slot 17, got {slot}"));
            }
            if fault.code() != Code::Unsupported || fault.retryable() {
                return Err(format!("expected non-retryable Unsupported, got {fault:?}"));
            }
            let rendered = err.to_string();
            if !rendered.contains("17") {
                return Err(format!("error display must name slot 17, got: {rendered}"));
            }
        }
        other => return Err(format!("expected UnsupportedSlot, got {other:?}")),
    }

    // Case 2: Node 4 is a LEARNER (not a voter!) in ConfState for slot 17 -> MUST ALSO answer UnsupportedSlot { slot: 17 }!
    let cs_learner = ConfState {
        voters: vec![1, 2, 3],
        learners: vec![4],
        ..ConfState::default()
    };
    let storage4 = ReplicaStorage::from_recovered(
        SnapshotMetadata::default(),
        HardState::default(),
        cs_learner,
        Vec::new(),
        0,
        CacheLimits::default(),
    )
    .map_err(|e| format!("storage4: {e:?}"))?;
    let (learner_core, _) = ReplicaCore::open(
        ReplicaConfig::new(4, 17),
        storage4,
        Box::new(RngTimeouts::new(c.seed().fork("learner4").rng())),
    )
    .map_err(|e| format!("open4: {e}"))?;
    let mut hosted_claims_17 = HostedGroups::new();
    hosted_claims_17.add_voter_slot(17);
    let err2 = check_voter_for_read(&hosted_claims_17, &learner_core, Some(17))
        .expect_err("learner node must be refused as non-voter");
    if err2.unsupported_slot() != Some(17)
        || err2.fault().code() != Code::Unsupported
        || err2.retryable()
    {
        return Err(format!(
            "learner must answer non-retryable Unsupported naming slot 17, got {err2:?}"
        ));
    }

    // Case 3: Group-only read (`slot: None`, e.g. control group) must also enforce
    // `hosts_voter_for_group` AND active voter membership in `ConfState`.
    let err_unhosted_group = check_voter_for_read(&hosted_other, &rig.cores[&1], None)
        .expect_err("unhosted group must refuse group-only read as Unsupported");
    if err_unhosted_group.fault().code() != Code::Unsupported || err_unhosted_group.retryable() {
        return Err(format!(
            "unhosted group must answer non-retryable Unsupported, got {err_unhosted_group:?}"
        ));
    }
    let mut hosted_group17 = HostedGroups::new();
    hosted_group17.add_voter_group(17);
    let err_learner_group = check_voter_for_read(&hosted_group17, &learner_core, None)
        .expect_err("learner must be refused on group-only read");
    if err_learner_group.fault().code() != Code::Unsupported || err_learner_group.retryable() {
        return Err(format!(
            "learner group-only read must answer non-retryable Unsupported, got {err_learner_group:?}"
        ));
    }
    check_voter_for_read(&hosted_group17, &rig.cores[&1], None)
        .map_err(|e| format!("hosted voter group-only read should succeed: {e}"))?;
    Ok(())
}

// obligation: D7.2-4 kind=sim suite=call-sim
#[test]
fn a_non_voter_node_answers_unsupported_naming_the_slot() {
    let suite = ClusterSuite::new(
        "call-sim",
        body_non_voter_node_answers_unsupported_naming_the_slot,
    );
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_coalesced_read_index_sim(c: &mut Cluster<ReadSimComp>) -> Result<(), String> {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let mut rig = ThreeVoterReadRig::new(c, 8, 8)?;
    let leader = rig.elect_leader(c, &clock)?;

    let base_applied = rig.cores[&leader].applied_index();
    let high_min = base_applied + 2;

    // Enqueue 3 callers into the SAME forming batch BEFORE dispatch:
    // - Caller A: latest (min_cursor = 0)
    // - Caller B: min_cursor = base_applied
    // - Caller C: min_cursor = high_min (ABOVE current commit/applied!)
    let ctx_a = Ctx::background().child(&clock, Duration::from_secs(5));
    let ctx_b = Ctx::background().child(&clock, Duration::from_secs(5));
    let ctx_c = Ctx::background().child(&clock, Duration::from_secs(5));

    let id_a = rig
        .coalescers
        .get_mut(&leader)
        .expect("coal")
        .enqueue_read(
            &rig.hosted[&leader],
            &rig.cores[&leader],
            0,
            true,
            ctx_a,
            &clock,
        )
        .map_err(|e| format!("a: {e}"))?;
    let id_b = rig
        .coalescers
        .get_mut(&leader)
        .expect("coal")
        .enqueue_read(
            &rig.hosted[&leader],
            &rig.cores[&leader],
            base_applied,
            false,
            ctx_b,
            &clock,
        )
        .map_err(|e| format!("b: {e}"))?;
    let id_c = rig
        .coalescers
        .get_mut(&leader)
        .expect("coal")
        .enqueue_read(
            &rig.hosted[&leader],
            &rig.cores[&leader],
            high_min,
            false,
            ctx_c,
            &clock,
        )
        .map_err(|e| format!("c: {e}"))?;

    // Dispatch ONE coalesced ReadIndex round (R1)!
    let (_, acts1) = rig
        .coalescers
        .get_mut(&leader)
        .expect("coal")
        .dispatch_if_idle(rig.cores.get_mut(&leader).expect("core"))
        .ok_or("expected round R1 to dispatch")?;
    if rig.coalescers[&leader].rounds_started() != 1 {
        return Err("all 3 callers must coalesce into 1 round".to_owned());
    }
    rig.handle_actions(c, leader, acts1, &clock);

    // While R1 is IN FLIGHT, submit a NEW proposal P AFTER R1 started AND enqueue Caller D
    // validating that post-R1 proposal!
    // D MUST NOT join R1; it MUST wait for a subsequent round R2 confirming commit_index >= P!
    let post_r1_prop_acts = rig
        .cores
        .get_mut(&leader)
        .expect("core")
        .on_event(Event::Propose {
            token: 99,
            payload: b"post-r1-proposal".to_vec(),
        });
    rig.handle_actions(c, leader, post_r1_prop_acts, &clock);
    let post_r1_expected_index = base_applied + 1;

    let ctx_d = Ctx::background().child(&clock, Duration::from_secs(5));
    let id_d = rig
        .coalescers
        .get_mut(&leader)
        .expect("coal")
        .enqueue_read(
            &rig.hosted[&leader],
            &rig.cores[&leader],
            post_r1_expected_index,
            false,
            ctx_d,
            &clock,
        )
        .map_err(|e| format!("d: {e}"))?;
    if rig.coalescers[&leader].queued_next_batch_len() != 1 {
        return Err("caller arriving after R1 started must wait in next_batch for R2".to_owned());
    }

    rig.step_ticks(c, 15, &clock);

    // A, B, and D should have resolved (D via round R2 with effective_min_cursor >= post_r1_expected_index!),
    // while C MUST STILL BE WAITING because applied < high_min (coalescing NEVER lowered C's min_cursor!).
    if rig.coalescers[&leader].rounds_started() < 2 {
        return Err(format!(
            "expected at least 2 ReadIndex rounds (R1 + subsequent R2 for D), got {}",
            rig.coalescers[&leader].rounds_started()
        ));
    }
    let resolved_now = rig.resolved_reads.remove(&leader).unwrap_or_default();
    let got_a = resolved_now.iter().find(|(id, _)| *id == id_a);
    let got_b = resolved_now.iter().find(|(id, _)| *id == id_b);
    let got_c = resolved_now.iter().find(|(id, _)| *id == id_c);
    let got_d = resolved_now.iter().find(|(id, _)| *id == id_d);
    if !matches!(got_a, Some((_, Ok(_)))) || !matches!(got_b, Some((_, Ok(_)))) {
        return Err(format!(
            "expected A and B to succeed: A={got_a:?} B={got_b:?}"
        ));
    }
    if !matches!(
        got_d,
        Some((_, Ok(fence))) if fence.effective_min_cursor >= post_r1_expected_index
    ) {
        return Err(format!(
            "expected D to succeed via R2 with effective_min_cursor >= {post_r1_expected_index}: D={got_d:?}"
        ));
    }
    if got_c.is_some() {
        return Err(format!(
            "caller C (min_cursor={high_min}) resolved before applied reached {high_min}: {got_c:?}"
        ));
    }

    // Now propose 1 more entry so applied reaches `high_min`: C resolves with effective_min_cursor >= high_min!
    let p2 = rig
        .cores
        .get_mut(&leader)
        .expect("core")
        .on_event(Event::Propose {
            token: 101,
            payload: b"e-high-min".to_vec(),
        });
    rig.handle_actions(c, leader, p2, &clock);
    rig.step_ticks(c, 15, &clock);
    let later = rig.resolved_reads.remove(&leader).unwrap_or_default();
    match later.into_iter().find(|(id, _)| *id == id_c) {
        Some((_, Ok(fence))) if fence.effective_min_cursor >= high_min => {}
        other => {
            return Err(format!(
                "expected C to resolve with effective_min_cursor >= {high_min}, got {other:?}"
            ));
        }
    }
    Ok(())
}

// obligation: D7.2-13 kind=sim suite=call-sim
#[test]
fn coalesced_read_index_never_lowers_caller_min_cursor_and_isolates_later_proposals_sim() {
    let suite = ClusterSuite::new("call-sim", body_coalesced_read_index_sim);
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

// obligation: D7.2-13
#[test]
fn coalesced_read_index_preserves_every_callers_min_cursor_and_waits_for_subsequent_round_after_start()
 {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let cs = ConfState {
        voters: vec![1],
        ..ConfState::default()
    };
    let storage = ReplicaStorage::from_recovered(
        SnapshotMetadata::default(),
        HardState::default(),
        cs,
        Vec::new(),
        0,
        CacheLimits::default(),
    )
    .expect("storage");
    let (mut core, _) = ReplicaCore::open(
        ReplicaConfig::new(1, 2),
        storage,
        Box::new(RngTimeouts::new(Seed(99).rng())),
    )
    .expect("open");
    // Elect single-voter leader and apply its term entry.
    let mut acts = core.on_event(Event::Campaign);
    while !acts.is_empty() {
        let mut next = Vec::new();
        for a in acts {
            match a {
                Action::Persist {
                    generation, number, ..
                } => next.extend(core.on_event(Event::Persisted {
                    generation,
                    number,
                    result: Ok(()),
                })),
                Action::Apply {
                    generation,
                    entries,
                } => next.extend(core.on_event(Event::Applied {
                    generation,
                    upto: entries.last().map_or(0, |e| e.index),
                    result: Ok(()),
                })),
                _ => {}
            }
        }
        acts = next;
    }
    assert_eq!(core.role(), StateRole::Leader);

    let mut hosted = HostedGroups::new();
    hosted.add_voter_slot(2);
    let mut coal = ReadIndexCoalescer::new(2, Some(2));

    // Coalesce 3 callers with min_cursors 0, 5, and 12 into ONE forming round R1.
    let ctx1 = Ctx::background().child(&clock, Duration::from_secs(5));
    let ctx2 = Ctx::background().child(&clock, Duration::from_secs(5));
    let ctx3 = Ctx::background().child(&clock, Duration::from_secs(5));
    let id1 = coal
        .enqueue_read(&hosted, &core, 0, true, ctx1, &clock)
        .expect("id1");
    let id2 = coal
        .enqueue_read(&hosted, &core, 5, false, ctx2.clone(), &clock)
        .expect("id2");
    let id3 = coal
        .enqueue_read(&hosted, &core, 12, false, ctx3, &clock)
        .expect("id3");

    let (r1_tok, _) = coal.dispatch_if_idle(&mut core).expect("dispatch R1");
    assert_eq!(coal.rounds_started(), 1);
    assert_eq!(coal.in_flight_round(), Some(r1_tok));

    // Caller 4 arrives AFTER R1 started -> MUST queue for R2, never piggyback on R1!
    let ctx4 = Ctx::background().child(&clock, Duration::from_secs(5));
    let id4 = coal
        .enqueue_read(&hosted, &core, 10, false, ctx4, &clock)
        .expect("id4");
    assert_eq!(coal.queued_next_batch_len(), 1);

    // Complete R1 at commit_index = 10, applied = 10:
    // - id1 (min=0) resolves at effective_min_cursor = 10.
    // - id2 (min=5) resolves at effective_min_cursor = 10.
    // - id3 (min=12) MUST NOT resolve yet (10 < 12)!
    // - id4 MUST NOT resolve from R1 (it automatically launches R2)!
    let (res_r1, _) = coal.on_read_ready(r1_tok, 10, core.term(), 10, &mut core, &clock);
    assert_eq!(coal.rounds_started(), 2, "R2 must start for post-R1 caller");
    let r2_tok = coal.in_flight_round().expect("R2 in flight");
    assert_ne!(r2_tok, r1_tok);

    assert!(
        res_r1
            .iter()
            .any(|(id, r)| *id == id1 && r.as_ref().is_ok_and(|f| f.effective_min_cursor == 10))
    );
    assert!(
        res_r1
            .iter()
            .any(|(id, r)| *id == id2 && r.as_ref().is_ok_and(|f| f.effective_min_cursor == 10))
    );
    assert!(
        !res_r1.iter().any(|(id, _)| *id == id3),
        "coalescing MUST NEVER lower id3's min_cursor=12 to 10"
    );
    assert!(
        !res_r1.iter().any(|(id, _)| *id == id4),
        "id4 arrived after R1 started and MUST wait for R2"
    );

    // Complete R2 at commit_index = 12, applied = 11: id4 (min=10, confirmed=12) waits for applied=12;
    // when applied reaches 12, BOTH id3 and id4 resolve with effective_min_cursor == 12!
    let (res_r2, _) = coal.on_read_ready(r2_tok, 12, core.term(), 11, &mut core, &clock);
    assert!(res_r2.is_empty(), "applied 11 < confirmed 12 must wait");
    let applied_res = coal.on_applied(12, &clock);
    assert!(
        applied_res
            .iter()
            .any(|(id, r)| *id == id3 && r.as_ref().is_ok_and(|f| f.effective_min_cursor == 12))
    );
    assert!(
        applied_res
            .iter()
            .any(|(id, r)| *id == id4 && r.as_ref().is_ok_and(|f| f.effective_min_cursor == 12))
    );

    // Verify wait_applied_step distinguishes Cancelled vs ReadBehind (Stale) vs Ready.
    let cancel_ctx = Ctx::background().child(&clock, Duration::from_secs(5));
    let dl = effective_latest_deadline(&cancel_ctx, &clock);
    assert_eq!(
        wait_applied_step(15, 12, &cancel_ctx, dl, &clock),
        WaitAppliedStatus::Waiting
    );
    cancel_ctx.cancel();
    match wait_applied_step(15, 12, &cancel_ctx, dl, &clock) {
        WaitAppliedStatus::Failed(ReadError::Fault(f)) => {
            assert_eq!(f.code(), Code::Cancelled);
            assert!(!f.retryable());
        }
        other => panic!("expected Cancelled, got {other:?}"),
    }

    // Verify fail-closed latch draining in `on_read_failed`: waiters in `awaiting_apply`,
    // `in_flight`, and `next_batch` ALL fail with non-retryable `Latched` and ZERO follow-up
    // actions are dispatched!
    let mut latch_coal = ReadIndexCoalescer::new(2, Some(2));
    let await_id = latch_coal
        .enqueue_read(
            &hosted,
            &core,
            50,
            false,
            Ctx::background().child(&clock, Duration::from_secs(5)),
            &clock,
        )
        .expect("enqueue await");
    let (r_await, _) = latch_coal
        .dispatch_if_idle(&mut core)
        .expect("dispatch await");
    let (res_await, _) = latch_coal.on_read_ready(r_await, 12, core.term(), 12, &mut core, &clock);
    assert!(
        res_await.is_empty(),
        "min_cursor=50 > 12 stays in awaiting_apply"
    );

    let inflight_id = latch_coal
        .enqueue_read(
            &hosted,
            &core,
            0,
            true,
            Ctx::background().child(&clock, Duration::from_secs(5)),
            &clock,
        )
        .expect("enqueue inflight");
    let (r_inflight, _) = latch_coal
        .dispatch_if_idle(&mut core)
        .expect("dispatch inflight");
    let next_id = latch_coal
        .enqueue_read(
            &hosted,
            &core,
            0,
            true,
            Ctx::background().child(&clock, Duration::from_secs(5)),
            &clock,
        )
        .expect("enqueue next");
    let latched_fault =
        sp_model::Fault::at(sp_model::Stage::NotCommitted, sp_model::Cause::Latched);
    let (drained, followups) = latch_coal.on_read_failed(r_inflight, latched_fault, &mut core);
    assert!(
        followups.is_empty(),
        "latched on_read_failed must dispatch zero follow-up actions"
    );
    for expected_id in [await_id, inflight_id, next_id] {
        let err = drained
            .iter()
            .find(|(id, _)| *id == expected_id)
            .expect("all waiters drained on latch")
            .1
            .as_ref()
            .expect_err("expected Latched");
        assert!(err.fault().latched());
        assert!(!err.retryable());
    }
}
