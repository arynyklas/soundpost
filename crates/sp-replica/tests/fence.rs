//! Leadership fence token (`FenceToken { group, term, revision }`, PR-8) lifecycle tests
//! (Task 2.15).
//!
//! Covers obligations `D7.2-11` and `C05-15` (`sim`, `call-sim`):
//! - Issued only to the live leader with a live quorum observation;
//! - Validated only by a fresh Safe ReadIndex round (never reusing a prior ReadState as a lease);
//! - Dies (`Stale`) on term change, step-down, joint-consensus enter, joint-consensus leave,
//!   snapshot install, and restart (with durable `AppliedConfMeta` `conf_revision` recovery).

use core::time::Duration;
use std::collections::BTreeMap;
use std::path::Path;

use raft::StateRole;
use raft::eraftpb::{
    ConfChangeSingle, ConfChangeTransition, ConfChangeType, ConfChangeV2, ConfState, HardState,
    Message, Snapshot, SnapshotMetadata,
};
use raft::protocompat::PbMessageExt;
use sp_model::Code;
use sp_replica::fence::{FenceCoordinator, FenceError, FenceOutcome, FenceToken};
use sp_replica::membership::AppliedConfMeta;
use sp_replica::node::{Action, Event, ReplicaConfig, ReplicaCore};
use sp_replica::seam::RngTimeouts;
use sp_replica::storage::{CacheLimits, ReplicaStorage};
use sp_sim::cluster::{self, Cluster, ClusterConfig, ClusterEvent, ClusterSuite};
use sp_sim::{DiskConfig, SimDisk};

#[derive(Clone, Debug)]
enum FenceSimComp {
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

struct FenceRig {
    group: u64,
    cores: BTreeMap<u64, ReplicaCore>,
    coordinators: BTreeMap<u64, FenceCoordinator>,
    outcomes: BTreeMap<u64, Vec<FenceOutcome>>,
    /// Durable per-node `AppliedConfMeta` persisted on each node's `SimDisk` alongside applied cut.
    applied_meta_dir: &'static str,
}

impl FenceRig {
    fn new(c: &mut Cluster<FenceSimComp>, group: u64, voters: Vec<u64>) -> Result<Self, String> {
        let mut cores = BTreeMap::new();
        let mut coordinators = BTreeMap::new();
        for &id in &voters {
            let cs = ConfState {
                voters: voters.clone(),
                ..ConfState::default()
            };
            let storage = ReplicaStorage::from_recovered(
                SnapshotMetadata::default(),
                HardState::default(),
                cs.clone(),
                Vec::new(),
                0,
                CacheLimits::default(),
            )
            .map_err(|e| format!("storage {id}: {e:?}"))?;
            let rng = c.seed().fork(&format!("fence-node-{id}")).rng();
            let (core, _) = ReplicaCore::open(
                ReplicaConfig::new(id, group),
                storage,
                Box::new(RngTimeouts::new(rng)),
            )
            .map_err(|e| format!("open {id}: {e}"))?;
            let meta = AppliedConfMeta {
                applied_index: 0,
                applied_term: 0,
                conf_revision: core.conf_revision(),
                conf_state: cs,
            };
            meta.persist_in_disk(&mut c.node_mut(id as u32).disk, Path::new("meta"))
                .map_err(|e| format!("persist initial conf meta {id}: {e}"))?;
            cores.insert(id, core);
            coordinators.insert(id, FenceCoordinator::new(group));
        }
        Ok(FenceRig {
            group,
            cores,
            coordinators,
            outcomes: BTreeMap::new(),
            applied_meta_dir: "meta",
        })
    }

    fn add_learner_node(
        &mut self,
        c: &mut Cluster<FenceSimComp>,
        id: u64,
        voters: Vec<u64>,
    ) -> Result<(), String> {
        let cs = ConfState {
            voters,
            learners: vec![id],
            ..ConfState::default()
        };
        let storage = ReplicaStorage::from_recovered(
            SnapshotMetadata::default(),
            HardState::default(),
            cs.clone(),
            Vec::new(),
            0,
            CacheLimits::default(),
        )
        .map_err(|e| format!("storage {id}: {e:?}"))?;
        let rng = c.seed().fork(&format!("fence-node-{id}")).rng();
        let (core, _) = ReplicaCore::open(
            ReplicaConfig::new(id, self.group),
            storage,
            Box::new(RngTimeouts::new(rng)),
        )
        .map_err(|e| format!("open {id}: {e}"))?;
        let meta = AppliedConfMeta {
            applied_index: 0,
            applied_term: 0,
            conf_revision: core.conf_revision(),
            conf_state: cs,
        };
        meta.persist_in_disk(
            &mut c.node_mut(id as u32).disk,
            Path::new(self.applied_meta_dir),
        )
        .map_err(|e| format!("persist conf meta {id}: {e}"))?;
        self.cores.insert(id, core);
        self.coordinators
            .insert(id, FenceCoordinator::new(self.group));
        Ok(())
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

    fn handle_actions(&mut self, c: &mut Cluster<FenceSimComp>, node: u64, actions: Vec<Action>) {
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
                        FenceSimComp::Persist {
                            node,
                            generation,
                            number,
                        },
                    );
                }
                Action::Send { to, message } => {
                    let bytes = message.write_to_bytes().expect("encode raft");
                    c.net.send(node as u32, to as u32, bytes);
                }
                Action::Apply {
                    generation,
                    entries,
                } => {
                    let upto = entries.last().map_or(0, |e| e.index);
                    let cid = c.completion_id(node as u32, self.group, upto, 2);
                    c.submit_apply_after(
                        node as u32,
                        Duration::from_millis(2),
                        cid,
                        FenceSimComp::Apply {
                            node,
                            generation,
                            upto,
                        },
                    );
                }
                Action::ReadReady { token, index, term } => {
                    let core = &self.cores[&node];
                    let coord = self.coordinators.get_mut(&node).expect("coord");
                    if let Some(o) = coord.on_read_ready(token, index, term, core) {
                        self.outcomes.entry(node).or_default().push(o);
                    }
                }
                Action::ReadFailed { token, fault } => {
                    let core = &self.cores[&node];
                    let coord = self.coordinators.get_mut(&node).expect("coord");
                    if let Some(o) = coord.on_read_failed(token, fault, core) {
                        self.outcomes.entry(node).or_default().push(o);
                    }
                }
                Action::LeaderChanged { .. } => {
                    let core = &self.cores[&node];
                    let coord = self.coordinators.get_mut(&node).expect("coord");
                    let more = coord.on_state_change(core);
                    self.outcomes.entry(node).or_default().extend(more);
                }
                _ => {}
            }
        }
    }

    fn persist_conf_meta(&self, c: &mut Cluster<FenceSimComp>, node: u64) -> Result<(), String> {
        let core = &self.cores[&node];
        let meta = AppliedConfMeta {
            applied_index: core.applied_index(),
            applied_term: core.term(),
            conf_revision: core.conf_revision(),
            conf_state: core.conf_state(),
        };
        meta.persist_in_disk(
            &mut c.node_mut(node as u32).disk,
            Path::new(self.applied_meta_dir),
        )
        .map_err(|e| format!("persist conf meta {node}: {e}"))
    }

    fn step_ticks(&mut self, c: &mut Cluster<FenceSimComp>, ticks: usize) -> Result<(), String> {
        for _ in 0..ticks {
            let ids: Vec<u64> = self.cores.keys().copied().collect();
            for id in ids {
                let acts = self.cores.get_mut(&id).expect("core").on_event(Event::Tick);
                self.handle_actions(c, id, acts);
            }
            let stop_timer = c.set_timer(1, Duration::from_millis(100));
            while let Some(ev) = c.next_event() {
                match ev {
                    ClusterEvent::Timer { node: 1, timer } if timer == stop_timer => break,
                    ClusterEvent::Message(delivery) => {
                        let to = u64::from(delivery.to);
                        let mut msg = Message::default();
                        if msg.merge_from_bytes(&delivery.payload).is_ok()
                            && let Some(core) = self.cores.get_mut(&to)
                        {
                            let acts = core.on_event(Event::Message(msg));
                            self.handle_actions(c, to, acts);
                        }
                    }
                    ClusterEvent::Completion { completion, .. } => match completion.result {
                        FenceSimComp::Persist {
                            node,
                            generation,
                            number,
                        } => {
                            if let Some(core) = self.cores.get_mut(&node) {
                                let acts = core.on_event(Event::Persisted {
                                    generation,
                                    number,
                                    result: Ok(()),
                                });
                                self.handle_actions(c, node, acts);
                            }
                        }
                        FenceSimComp::Apply {
                            node,
                            generation,
                            upto,
                        } => {
                            if let Some(core) = self.cores.get_mut(&node) {
                                let acts = core.on_event(Event::Applied {
                                    generation,
                                    upto,
                                    result: Ok(()),
                                });
                                self.handle_actions(c, node, acts);
                                self.persist_conf_meta(c, node)?;
                            }
                        }
                    },
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn elect_leader(&mut self, c: &mut Cluster<FenceSimComp>) -> Result<u64, String> {
        for _ in 0..80 {
            self.step_ticks(c, 1)?;
            if let Some(l) = self.leader()
                && self.cores[&l].applied_index() >= 1
            {
                return Ok(l);
            }
        }
        Err("failed to elect leader".to_owned())
    }

    fn acquire_leadership(
        &mut self,
        c: &mut Cluster<FenceSimComp>,
        node: u64,
    ) -> Result<FenceToken, FenceError> {
        let (_, acts) = self
            .coordinators
            .get_mut(&node)
            .expect("coord")
            .begin_leadership(self.cores.get_mut(&node).expect("core"))?;
        self.handle_actions(c, node, acts);
        self.step_ticks(c, 10).expect("ticks");
        let list = self.outcomes.remove(&node).unwrap_or_default();
        for o in list {
            if let FenceOutcome::LeadershipIssued(res) = o {
                return res;
            }
        }
        Err(FenceError::QuorumLost(sp_model::Fault::at(
            sp_model::Stage::NotCommitted,
            sp_model::Cause::QuorumLostOnReadFence,
        )))
    }

    fn validate_fence(
        &mut self,
        c: &mut Cluster<FenceSimComp>,
        node: u64,
        token: FenceToken,
    ) -> Result<u64, FenceError> {
        let (_, acts) = self
            .coordinators
            .get_mut(&node)
            .expect("coord")
            .begin_validate_fence(self.cores.get_mut(&node).expect("core"), token)?;
        self.handle_actions(c, node, acts);
        self.step_ticks(c, 10).expect("ticks");
        let list = self.outcomes.remove(&node).unwrap_or_default();
        for o in list {
            if let FenceOutcome::Validated(res) = o {
                return res.map(|v| v.read_index);
            }
        }
        Err(FenceError::QuorumLost(sp_model::Fault::at(
            sp_model::Stage::NotCommitted,
            sp_model::Cause::QuorumLostOnReadFence,
        )))
    }
}

fn body_fence_token_dies_with_term_or_membership_change(
    c: &mut Cluster<FenceSimComp>,
) -> Result<(), String> {
    let mut rig = FenceRig::new(c, 1, vec![1, 2, 3])?;
    let leader = rig.elect_leader(c)?;
    let follower = [1u64, 2, 3]
        .into_iter()
        .find(|&n| n != leader)
        .expect("follower");

    // 1. Follower CANNOT acquire a leadership fence token.
    match rig.acquire_leadership(c, follower) {
        Err(FenceError::NotLeader { .. }) => {}
        other => {
            return Err(format!(
                "follower must not obtain FenceToken, got {other:?}"
            ));
        }
    }

    // 2. Live leader acquires FenceToken { group, term, revision } after a live quorum observation,
    //    and `validate_fence` succeeds via a fresh Safe ReadIndex round.
    let tok1 = rig
        .acquire_leadership(c, leader)
        .map_err(|e| format!("acquire tok1: {e:?}"))?;
    if tok1.group != 1
        || tok1.term != rig.cores[&leader].term()
        || tok1.revision != rig.cores[&leader].conf_revision()
    {
        return Err(format!("tok1 fields mismatch: {tok1:?}"));
    }
    let idx1 = rig
        .validate_fence(c, leader, tok1)
        .map_err(|e| format!("validate tok1: {e:?}"))?;
    if idx1 < 1 {
        return Err("validate_fence must return quorum-confirmed index >= 1".to_owned());
    }

    // 3. Partition the leader: `validate_fence(tok1)` MUST NOT reuse the earlier ReadState as a lease!
    for other in [1u64, 2, 3].into_iter().filter(|&n| n != leader) {
        c.net.cut(leader as u32, other as u32);
        c.net.cut(other as u32, leader as u32);
    }
    let part_res = rig.validate_fence(c, leader, tok1);
    if part_res.is_ok() {
        return Err(
            "partitioned leader validated fence without live quorum (lease reuse!)".to_owned(),
        );
    }
    // Keep partition cut past max election timeout so the majority elects a new leader in term+1
    // and the partitioned leader steps down via check_quorum!
    rig.step_ticks(c, 35)?;
    // Heal partition and wait for the higher-term leader to settle.
    for other in [1u64, 2, 3].into_iter().filter(|&n| n != leader) {
        c.net.heal(leader as u32, other as u32);
        c.net.heal(other as u32, leader as u32);
    }
    let leader_after_term = rig.elect_leader(c)?;
    if rig.cores[&leader_after_term].term() <= tok1.term {
        return Err("expected term to advance after election".to_owned());
    }
    match rig.validate_fence(c, leader_after_term, tok1) {
        Err(ref e) if e.is_stale() && e.fault().code() == Code::Stale && !e.fault().retryable() => {
        }
        other => {
            return Err(format!(
                "tok1 from old term {} MUST fail Stale in new term {}, got {other:?}",
                tok1.term,
                rig.cores[&leader_after_term].term()
            ));
        }
    }

    // 5. Acquire a fresh token `tok_pre_joint` on `leader_after_term`.
    //    Add learner node 4, then enter joint consensus (AddNode 4 + RemoveNode victim) with
    //    `EnterJointImplicit` or explicit joint enter + leave, verifying BOTH joint enter AND
    //    joint leave advance `conf_revision` and kill the prior FenceToken!
    let tok_pre_joint = rig
        .acquire_leadership(c, leader_after_term)
        .map_err(|e| format!("acquire pre-joint: {e:?}"))?;
    let victim = [1u64, 2, 3]
        .into_iter()
        .find(|&n| n != leader_after_term)
        .expect("victim");
    rig.add_learner_node(c, 4, vec![1, 2, 3])?;

    // 5a. Add learner 4 first (conf change -> revision advances).
    let add_learner = ConfChangeV2 {
        transition: ConfChangeTransition::Auto as i32,
        changes: vec![ConfChangeSingle {
            change_type: ConfChangeType::AddLearnerNode as i32,
            node_id: 4,
        }],
        ..ConfChangeV2::default()
    };
    let acts = rig
        .cores
        .get_mut(&leader_after_term)
        .expect("leader")
        .on_event(Event::ProposeConfChange {
            token: 501,
            change: add_learner,
        });
    rig.handle_actions(c, leader_after_term, acts);
    rig.step_ticks(c, 20)?;

    // Acquire token after adding learner; verify `tok_pre_joint` is already Stale!
    match rig.validate_fence(c, leader_after_term, tok_pre_joint) {
        Err(ref e) if e.is_stale() => {}
        other => {
            return Err(format!(
                "tok_pre_joint must die after learner addition conf change, got {other:?}"
            ));
        }
    }
    let tok_before_enter_joint = rig
        .acquire_leadership(c, leader_after_term)
        .map_err(|e| format!("acquire before enter joint: {e:?}"))?;

    // 5b. Enter joint consensus EXPLICITLY (`EnterJointExplicit` -> stays in joint until we propose leave!).
    let enter_joint = ConfChangeV2 {
        transition: ConfChangeTransition::Explicit as i32,
        changes: vec![
            ConfChangeSingle {
                change_type: ConfChangeType::AddNode as i32,
                node_id: 4,
            },
            ConfChangeSingle {
                change_type: ConfChangeType::RemoveNode as i32,
                node_id: victim,
            },
        ],
        ..ConfChangeV2::default()
    };
    let acts = rig
        .cores
        .get_mut(&leader_after_term)
        .expect("leader")
        .on_event(Event::ProposeConfChange {
            token: 502,
            change: enter_joint,
        });
    rig.handle_actions(c, leader_after_term, acts);
    rig.step_ticks(c, 20)?;
    if !rig.cores[&leader_after_term].is_in_joint() {
        return Err("expected leader to be in explicit joint consensus".to_owned());
    }
    // Joint ENTER kills `tok_before_enter_joint`!
    match rig.validate_fence(c, leader_after_term, tok_before_enter_joint) {
        Err(ref e) if e.is_stale() && e.fault().code() == Code::Stale => {}
        other => {
            return Err(format!(
                "tok_before_enter_joint MUST die on joint ENTER, got {other:?}"
            ));
        }
    }
    let tok_in_joint = rig
        .acquire_leadership(c, leader_after_term)
        .map_err(|e| format!("acquire in-joint: {e:?}"))?;
    if tok_in_joint.revision <= tok_before_enter_joint.revision {
        return Err("joint enter must advance conf_revision".to_owned());
    }

    // 5c. Leave joint consensus (empty ConfChangeV2).
    let leave_joint = ConfChangeV2::default();
    let acts = rig
        .cores
        .get_mut(&leader_after_term)
        .expect("leader")
        .on_event(Event::ProposeConfChange {
            token: 503,
            change: leave_joint,
        });
    rig.handle_actions(c, leader_after_term, acts);
    rig.step_ticks(c, 20)?;
    if rig.cores[&leader_after_term].is_in_joint() {
        return Err("expected leader to have left joint consensus".to_owned());
    }
    // Joint LEAVE kills `tok_in_joint`!
    match rig.validate_fence(c, leader_after_term, tok_in_joint) {
        Err(ref e) if e.is_stale() && e.fault().code() == Code::Stale => {}
        other => {
            return Err(format!(
                "tok_in_joint MUST die on joint LEAVE, got {other:?}"
            ));
        }
    }

    // 6. Snapshot install and restart (durable `AppliedConfMeta` `conf_revision` recovery):
    //    Verify that installing a snapshot advances `conf_revision`, persisting `AppliedConfMeta`
    //    preserves that higher `conf_revision` across restart, and any pre-snapshot / pre-restart
    //    token dies with `Stale`!
    let mut disk = SimDisk::new(
        DiskConfig::default(),
        c.seed().fork("snap-restart-disk"),
        c.trace().clone(),
    );
    let snap_cs = ConfState {
        voters: vec![1],
        ..ConfState::default()
    };
    let snap = Snapshot {
        data: b"snap-token".to_vec(),
        metadata: Some(SnapshotMetadata {
            conf_state: Some(snap_cs.clone()),
            index: 10,
            term: 4,
        }),
    };
    let hs0 = HardState {
        term: 4,
        vote: 1,
        commit: 10,
    };
    let s1 = ReplicaStorage::from_recovered(
        SnapshotMetadata::default(),
        HardState::default(),
        snap_cs.clone(),
        Vec::new(),
        0,
        CacheLimits::default(),
    )
    .map_err(|e| format!("s1: {e:?}"))?;
    let (mut single, _) = ReplicaCore::open(
        ReplicaConfig::new(1, 99),
        s1,
        Box::new(RngTimeouts::new(c.seed().fork("snap-single").rng())),
    )
    .map_err(|e| format!("open single: {e}"))?;
    // Install snapshot via MsgSnapshot -> Persisted -> conf_revision increments from 1 to 2!
    let snap_msg = Message {
        msg_type: raft::eraftpb::MessageType::MsgSnapshot as i32,
        from: 2,
        to: 1,
        term: 4,
        snapshot: Some(snap),
        ..Message::default()
    };
    let pre_snap_rev = single.conf_revision();
    let acts = single.on_event(Event::Message(snap_msg));
    for a in acts {
        if let Action::Persist {
            generation, number, ..
        } = a
        {
            let _ = single.on_event(Event::Persisted {
                generation,
                number,
                result: Ok(()),
            });
        }
    }
    let post_snap_rev = single.conf_revision();
    if post_snap_rev <= pre_snap_rev {
        return Err(format!(
            "snapshot install MUST advance conf_revision: before={pre_snap_rev} after={post_snap_rev}"
        ));
    }
    // Persist durable AppliedConfMeta and reopen (simulating restart)!
    let persisted_meta = AppliedConfMeta {
        applied_index: single.applied_index(),
        applied_term: 4,
        conf_revision: post_snap_rev,
        conf_state: snap_cs.clone(),
    };
    persisted_meta
        .persist_in_disk(&mut disk, Path::new("meta"))
        .map_err(|e| format!("persist snap meta: {e}"))?;
    let recovered_meta = AppliedConfMeta::load_from_disk(&mut disk, Path::new("meta"))
        .map_err(|e| format!("load snap meta: {e}"))?
        .ok_or("missing recovered AppliedConfMeta")?;
    if recovered_meta.conf_revision != post_snap_rev {
        return Err("restarted node lost durable conf_revision".to_owned());
    }
    let s2 = ReplicaStorage::from_recovered(
        SnapshotMetadata {
            conf_state: Some(recovered_meta.conf_state.clone()),
            index: 10,
            term: 4,
        },
        hs0,
        recovered_meta.conf_state.clone(),
        Vec::new(),
        10,
        CacheLimits::default(),
    )
    .map_err(|e| format!("s2: {e:?}"))?;
    let (mut restarted, _) = ReplicaCore::open(
        ReplicaConfig::new(1, 99)
            .with_owner_generation(2)
            .with_applied(10)
            .with_conf_revision(recovered_meta.conf_revision),
        s2,
        Box::new(RngTimeouts::new(c.seed().fork("snap-restarted").rng())),
    )
    .map_err(|e| format!("reopen: {e}"))?;
    // Elect restarted single voter so it becomes leader (term advances to 5, revision = post_snap_rev).
    let mut acts = restarted.on_event(Event::Campaign);
    while !acts.is_empty() {
        let mut next = Vec::new();
        for a in acts {
            match a {
                Action::Persist {
                    generation, number, ..
                } => next.extend(restarted.on_event(Event::Persisted {
                    generation,
                    number,
                    result: Ok(()),
                })),
                Action::Apply {
                    generation,
                    entries,
                } => next.extend(restarted.on_event(Event::Applied {
                    generation,
                    upto: entries.last().map_or(0, |e| e.index),
                    result: Ok(()),
                })),
                _ => {}
            }
        }
        acts = next;
    }
    let mut coord = FenceCoordinator::new(99);
    // Pre-snapshot token (old revision) and pre-restart token (old term) BOTH fail Stale!
    let pre_snap_tok = FenceToken {
        group: 99,
        term: restarted.term(),
        revision: pre_snap_rev,
    };
    let pre_restart_tok = FenceToken {
        group: 99,
        term: 4,
        revision: post_snap_rev,
    };
    for dead_tok in [pre_snap_tok, pre_restart_tok] {
        match coord.begin_validate_fence(&mut restarted, dead_tok) {
            Err(ref e) if e.is_stale() && e.fault().code() == Code::Stale => {}
            other => {
                return Err(format!(
                    "token {dead_tok:?} must die across snapshot/restart, got {other:?}"
                ));
            }
        }
    }

    // 7. Latching a leader while `Acquire` and `Validate` fence operations are in flight MUST
    //    return non-retryable `FenceError::Fault(Latched)`, NEVER retryable `NotLeader` or `Stale`!
    let live_tok = FenceToken {
        group: 99,
        term: restarted.term(),
        revision: restarted.conf_revision(),
    };
    let (acq_tok, _) = coord
        .begin_leadership(&mut restarted)
        .map_err(|e| format!("begin_leadership before latch: {e}"))?;
    let (val_tok, _) = coord
        .begin_validate_fence(&mut restarted, live_tok)
        .map_err(|e| format!("begin_validate_fence before latch: {e}"))?;
    // Force a persist failure to latch `restarted`.
    let prop_acts = restarted.on_event(Event::Propose {
        token: 909,
        payload: b"trigger-persist".to_vec(),
    });
    let mut latch_failed = Vec::new();
    for a in prop_acts {
        if let Action::Persist {
            generation, number, ..
        } = a
        {
            latch_failed.extend(restarted.on_event(Event::Persisted {
                generation,
                number,
                result: Err(sp_replica::errors::PersistError::Latched),
            }));
        }
    }
    if !restarted.is_latched() {
        return Err("expected restarted core to latch after persist error".to_owned());
    }
    let latched_fault =
        sp_model::Fault::at(sp_model::Stage::NotCommitted, sp_model::Cause::Latched);
    match coord.on_read_failed(acq_tok, latched_fault, &restarted) {
        Some(FenceOutcome::LeadershipIssued(Err(FenceError::Fault(f))))
            if f.latched() && !f.retryable() && f.code() == Code::Unavailable => {}
        other => {
            return Err(format!(
                "in-flight Acquire on latched core must return non-retryable Latched, got {other:?}"
            ));
        }
    }
    match coord.on_read_failed(val_tok, latched_fault, &restarted) {
        Some(FenceOutcome::Validated(Err(FenceError::Fault(f))))
            if f.latched() && !f.retryable() && f.code() == Code::Unavailable => {}
        other => {
            return Err(format!(
                "in-flight Validate on latched core must return non-retryable Latched, got {other:?}"
            ));
        }
    }
    Ok(())
}

// obligation: D7.2-11, C05-15 kind=sim suite=call-sim
#[test]
fn a_fence_token_dies_with_its_term_or_with_a_membership_change() {
    let suite = ClusterSuite::new(
        "call-sim",
        body_fence_token_dies_with_term_or_membership_change,
    )
    .with_config(ClusterConfig::with_nodes(4));
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}
