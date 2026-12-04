//! Leader calls, follower forwarding, idempotency, cert-bound caller identity, and refusal
//! preservation tests (Task 2.15).
//!
//! Covers obligations:
//! * `O104-1` (`sim`, `call-sim`)
//! * `O104-2` (`sim` in `call-sim` + `production test` over real mTLS 1.3 loopback)
//! * `C05-15` (`sim`, `call-sim`)
//! * `C05-19` (`sim` in `call-sim` + `production test`)
//! * `D3-7` (`production test`)
//! * `O104-4` (`production test`)

mod pki_support;

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use pki_support::TestCa;
use raft::StateRole;
use raft::eraftpb::{ConfState, HardState, Message, SnapshotMetadata};
use raft::protocompat::PbMessageExt;
use sp_model::{Cause, Code, Ctx, Id, InvalidReason, Outcome, Stage};
use sp_replica::call::{
    AcceptAllPolicy, AuthenticatedPeer, AuthorityClaim, AuthorityContext, CallId, CallOutcomeWire,
    CallerAuthError, ForwardAction, ForwardStage, IdempotencyKey, LeaderCallAction,
    LeaderCallClient, LeaderCallKind, LeaderCallPolicy, LeaderCallReply, LeaderCallRequest,
    LeaderCallServer, decode_leader_call, decode_leader_reply, encode_leader_call,
    encode_leader_call_frame, encode_leader_reply, encode_leader_reply_frame,
    validate_forwarded_caller,
};
use sp_replica::net::{
    FrameKind, PeerRole, PeerTransport, PeerTransportConfig, SendStatus, UnreachableReason,
};
use sp_replica::node::{Action, Event, ReplicaConfig, ReplicaCore};
use sp_replica::seam::RngTimeouts;
use sp_replica::storage::{CacheLimits, ReplicaStorage};
use sp_sim::cluster::{self, Cluster, ClusterEvent, ClusterSuite};
use sp_sim::{Clock, DEFAULT_WALL_BASE, Seed, SimClock};

const TEST_INST: &str = "inst-calls";

fn make_id(tag: u8) -> Id {
    let mut b = [0u8; 16];
    b[0] = tag.max(1);
    b[15] = tag.max(1);
    Id::from_bytes(b).expect("nonzero id")
}

fn sample_key_for(kind: LeaderCallKind, seed: u8) -> IdempotencyKey {
    let org = make_id(10);
    let project = make_id(11);
    let source = make_id(12);
    let producer = make_id(13);
    match kind {
        LeaderCallKind::Admission => IdempotencyKey::CommandId(make_id(20 + seed)),
        LeaderCallKind::Finalization => IdempotencyKey::ReservationBatch {
            reservation_id: make_id(30 + seed),
            batch_id: make_id(40 + seed),
        },
        LeaderCallKind::Settlement => IdempotencyKey::WindowId {
            org,
            window_id: 100 + u64::from(seed),
        },
        LeaderCallKind::SlotAppend => IdempotencyKey::BatchIdentity {
            org,
            project,
            source,
            producer,
            slot: u16::from(seed % 64),
            batch_id: make_id(50 + seed),
        },
    }
}

fn default_authority(members: &[u64]) -> AuthorityContext {
    let mut authorized_members = BTreeMap::new();
    for &m in members {
        authorized_members.insert(m, 1);
    }
    let mut org_policy_epochs = BTreeMap::new();
    org_policy_epochs.insert(make_id(10), 1);
    AuthorityContext {
        local_installation: TEST_INST.to_owned(),
        required_caller_role: PeerRole::Peer,
        authorized_members,
        org_policy_epochs,
        member_allowed_orgs: None,
    }
}

#[derive(Clone, Debug)]
enum CallSimComp {
    Persist {
        node: u64,
        generation: u64,
        number: u64,
        entry_indices: Vec<u64>,
    },
    Apply {
        node: u64,
        generation: u64,
        upto: u64,
        entries: Vec<(u64, u64, Vec<u8>)>,
    },
}

struct ThreeVoterCallRig {
    group: u64,
    cores: BTreeMap<u64, ReplicaCore>,
    servers: BTreeMap<u64, LeaderCallServer>,
    persisted_count: BTreeMap<u64, u64>,
    applied_count: BTreeMap<u64, u64>,
    delivered_replies: Vec<(u64, LeaderCallReply)>,
    drop_next_reply_to: Option<u64>,
    dropped_replies: u64,
    quorum_persist_before_ack_ok: bool,
    applied_before_ack_ok: bool,
    /// Per-entry durable persistence witness across voters: index -> set of voter IDs that persisted it.
    persisted_indices: BTreeMap<u64, BTreeSet<u64>>,
    /// Per-voter durable applied index witness.
    applied_witness: BTreeMap<u64, u64>,
}

impl ThreeVoterCallRig {
    fn new(c: &mut Cluster<CallSimComp>, group: u64) -> Result<Self, String> {
        let ids = [1u64, 2, 3];
        let mut cores = BTreeMap::new();
        let mut servers = BTreeMap::new();
        for id in ids {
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
            let rng = c.seed().fork(&format!("call-rig-node-{id}")).rng();
            let (core, _) = ReplicaCore::open(
                ReplicaConfig::new(id, group),
                storage,
                Box::new(RngTimeouts::new(rng)),
            )
            .map_err(|e| format!("open {id}: {e}"))?;
            cores.insert(id, core);
            servers.insert(
                id,
                LeaderCallServer::new(id, group, default_authority(&ids)),
            );
        }
        Ok(ThreeVoterCallRig {
            group,
            cores,
            servers,
            persisted_count: BTreeMap::new(),
            applied_count: BTreeMap::new(),
            delivered_replies: Vec::new(),
            drop_next_reply_to: None,
            dropped_replies: 0,
            quorum_persist_before_ack_ok: true,
            applied_before_ack_ok: true,
            persisted_indices: BTreeMap::new(),
            applied_witness: BTreeMap::new(),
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

    fn handle_core_actions(
        &mut self,
        c: &mut Cluster<CallSimComp>,
        node: u64,
        actions: Vec<Action>,
        policy: &dyn LeaderCallPolicy,
    ) {
        let mut followups: Vec<LeaderCallAction> = Vec::new();
        for act in actions {
            match act {
                Action::Persist {
                    generation,
                    number,
                    entries,
                    ..
                } => {
                    let entry_indices: Vec<u64> = entries.iter().map(|e| e.index).collect();
                    let cid = c.completion_id(node as u32, self.group, number, 1);
                    c.submit_disk_after(
                        node as u32,
                        Duration::from_millis(2),
                        cid,
                        CallSimComp::Persist {
                            node,
                            generation,
                            number,
                            entry_indices,
                        },
                    );
                }
                Action::Send { to, message } => {
                    let bytes = message.write_to_bytes().expect("encode raft msg");
                    c.net.send(node as u32, to as u32, bytes);
                }
                Action::Apply {
                    generation,
                    entries,
                } => {
                    let upto = entries.last().map_or(0, |e| e.index);
                    let raw: Vec<(u64, u64, Vec<u8>)> = entries
                        .into_iter()
                        .map(|e| (e.term, e.index, e.data))
                        .collect();
                    let cid = c.completion_id(node as u32, self.group, upto, 2);
                    c.submit_apply_after(
                        node as u32,
                        Duration::from_millis(2),
                        cid,
                        CallSimComp::Apply {
                            node,
                            generation,
                            upto,
                            entries: raw,
                        },
                    );
                }
                Action::Reply { token, outcome } => {
                    let term = self.cores[&node].term();
                    if let Outcome::Applied(pos) = &outcome {
                        let quorum_persisted = self
                            .persisted_indices
                            .get(&pos.index)
                            .is_some_and(|s| s.len() >= 2);
                        if !quorum_persisted {
                            self.quorum_persist_before_ack_ok = false;
                        }
                        let applied_here = self.applied_witness.get(&node).copied().unwrap_or(0);
                        if applied_here < pos.index {
                            self.applied_before_ack_ok = false;
                        }
                    }
                    let srv = self.servers.get_mut(&node).expect("server");
                    followups.extend(srv.on_proposal_reply(token, outcome, term, policy));
                }
                Action::ReadReady { token, index, term } => {
                    let srv = self.servers.get_mut(&node).expect("server");
                    followups.extend(srv.on_read_ready(token, index, term));
                }
                Action::ReadFailed { token, fault } => {
                    let srv = self.servers.get_mut(&node).expect("server");
                    followups.extend(srv.on_read_failed(token, fault));
                }
                _ => {}
            }
        }
        self.handle_call_actions(c, node, followups, policy);
    }

    fn handle_call_actions(
        &mut self,
        c: &mut Cluster<CallSimComp>,
        node: u64,
        actions: Vec<LeaderCallAction>,
        policy: &dyn LeaderCallPolicy,
    ) {
        for act in actions {
            match act {
                LeaderCallAction::Propose { token, payload } => {
                    let out = self
                        .cores
                        .get_mut(&node)
                        .expect("core")
                        .on_event(Event::Propose { token, payload });
                    self.handle_core_actions(c, node, out, policy);
                }
                LeaderCallAction::ReadIndexForLookup { token } => {
                    let out = self
                        .cores
                        .get_mut(&node)
                        .expect("core")
                        .on_event(Event::ReadIndex { token });
                    self.handle_core_actions(c, node, out, policy);
                }
                LeaderCallAction::Reply { to, reply } => {
                    if self.drop_next_reply_to == Some(to) {
                        self.drop_next_reply_to = None;
                        self.dropped_replies += 1;
                    } else {
                        self.delivered_replies.push((to, reply));
                    }
                }
            }
        }
    }

    fn step_ticks(
        &mut self,
        c: &mut Cluster<CallSimComp>,
        ticks: usize,
        policy: &dyn LeaderCallPolicy,
    ) {
        for _ in 0..ticks {
            let ids: Vec<u64> = self.cores.keys().copied().collect();
            for id in ids {
                let acts = self.cores.get_mut(&id).expect("core").on_event(Event::Tick);
                self.handle_core_actions(c, id, acts, policy);
            }
            let stop_timer = c.set_timer(1, Duration::from_millis(100));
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
                            self.handle_core_actions(c, to, acts, policy);
                        }
                    }
                    ClusterEvent::Completion { completion, .. } => {
                        match completion.result {
                            CallSimComp::Persist {
                                node,
                                generation,
                                number,
                                entry_indices,
                            } => {
                                // Record durable persistence strictly AFTER disk completion!
                                for idx in entry_indices {
                                    self.persisted_indices.entry(idx).or_default().insert(node);
                                }
                                *self.persisted_count.entry(node).or_default() += 1;
                                let acts = self.cores.get_mut(&node).expect("core").on_event(
                                    Event::Persisted {
                                        generation,
                                        number,
                                        result: Ok(()),
                                    },
                                );
                                self.handle_core_actions(c, node, acts, policy);
                            }
                            CallSimComp::Apply {
                                node,
                                generation,
                                upto,
                                entries,
                            } => {
                                for (term, index, data) in entries {
                                    if !data.is_empty() {
                                        let srv = self.servers.get_mut(&node).expect("server");
                                        let _ = srv.on_applied_entry(&data, term, index, policy);
                                    }
                                }
                                self.applied_witness.insert(node, upto);
                                *self.applied_count.entry(node).or_default() += 1;
                                let acts = self.cores.get_mut(&node).expect("core").on_event(
                                    Event::Applied {
                                        generation,
                                        upto,
                                        result: Ok(()),
                                    },
                                );
                                self.handle_core_actions(c, node, acts, policy);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    fn elect_leader(
        &mut self,
        c: &mut Cluster<CallSimComp>,
        policy: &dyn LeaderCallPolicy,
    ) -> Result<u64, String> {
        for _ in 0..80 {
            self.step_ticks(c, 1, policy);
            if let Some(l) = self.leader()
                && self.cores[&l].applied_index() >= 1
            {
                return Ok(l);
            }
        }
        Err("failed to elect leader with committed term entry".to_owned())
    }

    fn submit_forwarded_call(
        &mut self,
        c: &mut Cluster<CallSimComp>,
        leader: u64,
        peer: &AuthenticatedPeer,
        req: LeaderCallRequest,
        policy: &dyn LeaderCallPolicy,
    ) {
        let actions = {
            let core = &self.cores[&leader];
            let srv = self.servers.get_mut(&leader).expect("server");
            srv.on_request(peer, req, core, policy)
        };
        self.handle_call_actions(c, leader, actions, policy);
    }
}

fn body_connection_dropped_after_leader_applied_retried_counts_once(
    c: &mut Cluster<CallSimComp>,
) -> Result<(), String> {
    let policy = AcceptAllPolicy;
    let mut rig = ThreeVoterCallRig::new(c, 1)?;
    let leader = rig.elect_leader(c, &policy)?;
    let follower = rig.follower(leader);
    let peer = AuthenticatedPeer {
        installation: TEST_INST.to_owned(),
        node_id: follower,
        incarnation: 1,
        role: PeerRole::Peer,
    };

    let mut client = LeaderCallClient::new(follower, 1, TEST_INST.to_owned(), PeerRole::Peer);
    let clock = SimClock::new(DEFAULT_WALL_BASE);

    // Exercise ALL FOUR leader-call kinds!
    let kinds = [
        LeaderCallKind::Admission,
        LeaderCallKind::Finalization,
        LeaderCallKind::Settlement,
        LeaderCallKind::SlotAppend,
    ];
    for (i, kind) in kinds.into_iter().enumerate() {
        let key = sample_key_for(kind, i as u8);
        let payload = format!("effect-kind-{kind:?}-seed-{}", c.seed().0).into_bytes();

        // 0. Drop BEFORE send (leader unreachable): NotCommitted(NoLeader, retryable), zero effect!
        let ctx0 = Ctx::background().child(&clock, Duration::from_secs(10));
        let (pre_id, _) = client.begin_call(
            rig.group,
            Some(leader),
            kind,
            key.clone(),
            make_id(10),
            1,
            payload.clone(),
            true,
            ctx0,
            &clock,
        );
        let pre_fail = client.on_send_status(
            pre_id,
            SendStatus::Unreachable(UnreachableReason::Disconnected),
            &clock,
        );
        match pre_fail.as_slice() {
            [
                ForwardAction::Resolved {
                    outcome: Outcome::NotCommitted(u),
                    ..
                },
            ] if u.retryable() && u.code() == Code::Unavailable => {}
            other => {
                return Err(format!(
                    "before-send drop for {kind:?} must be retryable NotCommitted(NoLeader), got {other:?}"
                ));
            }
        }
        if rig.servers[&leader].applied_count_for(kind, &key) != 0 {
            return Err(format!("before-send drop must not apply {kind:?}"));
        }

        let ctx = Ctx::background().child(&clock, Duration::from_secs(10));

        // 1. Begin call on follower -> wire frame to leader.
        let (call_id, acts1) = client.begin_call(
            rig.group,
            Some(leader),
            kind,
            key.clone(),
            make_id(10),
            1,
            payload.clone(),
            true,
            ctx,
            &clock,
        );
        let frame1 = match acts1.as_slice() {
            [ForwardAction::Send { to, frame }] if *to == leader => frame.clone(),
            other => return Err(format!("expected Send to leader, got {other:?}")),
        };
        // Simulate send succeeded -> stage transitions to SentAwaitingReply.
        let status_acts = client.on_send_status(call_id, SendStatus::Queued, &clock);
        if !status_acts.is_empty() {
            return Err(format!("unexpected status actions: {status_acts:?}"));
        }
        if client.stage(call_id) != Some(ForwardStage::SentAwaitingReply) {
            return Err("expected SentAwaitingReply after queued send".to_owned());
        }

        // 2. Leader receives, commits, fsyncs quorum, applies, AND the reply is DROPPED on the wire!
        rig.drop_next_reply_to = Some(follower);
        let decoded1 = decode_leader_call(&frame1.payload).map_err(|e| format!("decode1: {e}"))?;
        rig.submit_forwarded_call(c, leader, &peer, decoded1, &policy);
        rig.step_ticks(c, 15, &policy);
        if rig.dropped_replies == 0 {
            return Err(format!("expected dropped reply for {kind:?}"));
        }
        let first_receipt = rig.servers[&leader]
            .get_receipt(kind, &key)
            .cloned()
            .ok_or_else(|| format!("leader did not apply {kind:?}"))?;
        if rig.servers[&leader].applied_count_for(kind, &key) != 1 {
            return Err(format!("expected applied_count == 1 for {kind:?}"));
        }

        // 3. Follower detects connection drop after send -> retries with SAME idempotency key!
        let retry_acts = client.on_transport_drop(call_id, Some(leader), &clock);
        let frame2 = match retry_acts.as_slice() {
            [ForwardAction::Send { to, frame }] if *to == leader => frame.clone(),
            other => return Err(format!("expected retry Send for {kind:?}, got {other:?}")),
        };
        let _ = client.on_send_status(call_id, SendStatus::Queued, &clock);
        let decoded2 = decode_leader_call(&frame2.payload).map_err(|e| format!("decode2: {e}"))?;
        if decoded2.idempotency_key != key {
            return Err("retry MUST carry identical idempotency_key".to_owned());
        }
        rig.submit_forwarded_call(c, leader, &peer, decoded2, &policy);
        rig.step_ticks(c, 15, &policy);

        // 4. Follower receives reply -> IDENTICAL receipt, effect counted ONCE!
        let reply = rig
            .delivered_replies
            .pop()
            .ok_or_else(|| format!("expected retry reply for {kind:?}"))?
            .1;
        let resolved = client.on_reply(reply);
        match resolved.as_slice() {
            [
                ForwardAction::Resolved {
                    call_id: cid,
                    outcome: Outcome::Applied(got_receipt),
                },
            ] if *cid == call_id => {
                if *got_receipt != first_receipt {
                    return Err(format!(
                        "retried {kind:?} receipt mismatch: got {got_receipt:?} != first {first_receipt:?}"
                    ));
                }
            }
            other => {
                return Err(format!(
                    "expected identical Applied receipt on retry for {kind:?}, got {other:?}"
                ));
            }
        }
        if rig.servers[&leader].applied_count_for(kind, &key) != 1 {
            return Err(format!(
                "retried {kind:?} double-counted: count={}",
                rig.servers[&leader].applied_count_for(kind, &key)
            ));
        }

        // 5. Same idempotency key with DIFFERENT payload -> AppliedRejected(Conflict), still counted ONCE!
        let conflict_req = LeaderCallRequest {
            call_id: CallId {
                caller_node: follower,
                incarnation: 1,
                sequence: 900 + i as u64,
            },
            group: rig.group,
            kind,
            idempotency_key: key.clone(),
            authority: AuthorityClaim {
                org: make_id(10),
                policy_epoch: 1,
                installation: TEST_INST.to_owned(),
                caller_role: PeerRole::Peer,
            },
            payload: b"mutated-conflicting-payload".to_vec(),
        };
        rig.submit_forwarded_call(c, leader, &peer, conflict_req, &policy);
        rig.step_ticks(c, 10, &policy);
        let conflict_reply = rig
            .delivered_replies
            .pop()
            .ok_or_else(|| format!("expected conflict reply for {kind:?}"))?
            .1;
        match conflict_reply.outcome.into_outcome() {
            Outcome::AppliedRejected(rej) if rej.code() == Code::Conflict && !rej.retryable() => {}
            other => {
                return Err(format!(
                    "changed payload under same key for {kind:?} must be AppliedRejected(Conflict), got {other:?}"
                ));
            }
        }
        if rig.servers[&leader].applied_count_for(kind, &key) != 1 {
            return Err(format!("conflict mutated applied_count for {kind:?}"));
        }
        // Every voter that applied the committed log entry holds the identical receipt & count == 1.
        for (&vid, srv) in &rig.servers {
            if rig.cores[&vid].applied_index() >= first_receipt.index {
                if srv.applied_count_for(kind, &key) != 1 {
                    return Err(format!("voter {vid} applied_count != 1 for {kind:?}"));
                }
                if srv.get_receipt(kind, &key) != Some(&first_receipt) {
                    return Err(format!("voter {vid} receipt diverged for {kind:?}"));
                }
            }
        }
    }

    if rig.servers[&leader].effect_count() != 4 {
        return Err(format!(
            "expected exactly 4 effects (1 per kind), got {}",
            rig.servers[&leader].effect_count()
        ));
    }
    Ok(())
}

// obligation: O104-2 kind=sim suite=call-sim
#[test]
fn a_connection_dropped_after_the_leader_applied_then_retried_counts_once() {
    let suite = ClusterSuite::new(
        "call-sim",
        body_connection_dropped_after_leader_applied_retried_counts_once,
    );
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_follower_forwards_append_acked_after_quorum_fsync_and_apply(
    c: &mut Cluster<CallSimComp>,
) -> Result<(), String> {
    let policy = AcceptAllPolicy;
    let mut rig = ThreeVoterCallRig::new(c, 7)?;
    let leader = rig.elect_leader(c, &policy)?;
    let follower = rig.follower(leader);
    let peer = AuthenticatedPeer {
        installation: TEST_INST.to_owned(),
        node_id: follower,
        incarnation: 1,
        role: PeerRole::Peer,
    };

    // Exercise ALL FOUR leader-call kinds (`O104-1`: admission, finalization, settlement, slot append).
    for (seq, kind) in [
        LeaderCallKind::Admission,
        LeaderCallKind::Finalization,
        LeaderCallKind::Settlement,
        LeaderCallKind::SlotAppend,
    ]
    .into_iter()
    .enumerate()
    {
        let key = sample_key_for(kind, 7 + seq as u8);
        let req = LeaderCallRequest {
            call_id: CallId {
                caller_node: follower,
                incarnation: 1,
                sequence: 1 + seq as u64,
            },
            group: rig.group,
            kind,
            idempotency_key: key.clone(),
            authority: AuthorityClaim {
                org: make_id(10),
                policy_epoch: 1,
                installation: TEST_INST.to_owned(),
                caller_role: PeerRole::Peer,
            },
            payload: format!("forwarded-{kind:?}").into_bytes(),
        };
        rig.submit_forwarded_call(c, leader, &peer, req, &policy);
        // Immediately after submit (before quorum fsync and apply), ZERO acks may have been emitted!
        if !rig.delivered_replies.is_empty() {
            return Err(format!(
                "leader acknowledged {kind:?} before quorum fsync and apply"
            ));
        }
        rig.step_ticks(c, 20, &policy);

        let (to, reply) = rig.delivered_replies.pop().ok_or_else(|| {
            format!("expected LeaderCallReply for {kind:?} after quorum fsync and apply")
        })?;
        if to != follower {
            return Err(format!("reply went to {to}, expected follower {follower}"));
        }
        let receipt = match reply.outcome.into_outcome() {
            Outcome::Applied(r) => r,
            other => {
                return Err(format!(
                    "expected Applied receipt for {kind:?}, got {other:?}"
                ));
            }
        };
        if receipt.idempotency_key != key {
            return Err(format!("receipt idempotency_key mismatch for {kind:?}"));
        }
        if !rig.quorum_persist_before_ack_ok {
            return Err(format!(
                "ACK for {kind:?} was emitted before quorum WAL fsync!"
            ));
        }
        if !rig.applied_before_ack_ok {
            return Err(format!(
                "ACK for {kind:?} was emitted before local durable apply!"
            ));
        }
        // Verify at least 2 of 3 voters durably persisted the entry's index.
        let dur_count = rig
            .persisted_indices
            .get(&receipt.index)
            .map_or(0, BTreeSet::len);
        if dur_count < 2 {
            return Err(format!(
                "entry {} ({kind:?}) persisted on only {dur_count} voters before ACK",
                receipt.index
            ));
        }
    }
    Ok(())
}

// obligation: O104-1 kind=sim suite=call-sim
#[test]
fn a_follower_forwards_an_append_and_the_leader_acknowledges_only_after_quorum_fsync_and_apply() {
    let suite = ClusterSuite::new(
        "call-sim",
        body_follower_forwards_append_acked_after_quorum_fsync_and_apply,
    );
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

struct RefusingPolicy {
    auth_refusal: Option<CallOutcomeWire>,
    precondition_refusal: Option<CallOutcomeWire>,
}

impl LeaderCallPolicy for RefusingPolicy {
    fn authorize(
        &self,
        _peer: &AuthenticatedPeer,
        _req: &LeaderCallRequest,
    ) -> Result<(), Box<CallOutcomeWire>> {
        if let Some(ref r) = self.auth_refusal {
            return Err(Box::new(r.clone()));
        }
        Ok(())
    }

    fn check_precondition(
        &self,
        _peer: &AuthenticatedPeer,
        _req: &LeaderCallRequest,
    ) -> Result<(), Box<CallOutcomeWire>> {
        if let Some(ref r) = self.precondition_refusal {
            return Err(Box::new(r.clone()));
        }
        Ok(())
    }

    fn evaluate_apply(
        &self,
        _req: &LeaderCallRequest,
        _term: u64,
        _index: u64,
    ) -> Result<Vec<u8>, Cause> {
        unreachable!("refused before proposal")
    }
}

/// Stateful optimistic-version policy: accepts `expected_version == current_version` (encoded in
/// `payload[0]`) and increments `current_version` on apply (`O104-2`, `C05-19`).
struct OptimisticVersionPolicy {
    version: std::sync::atomic::AtomicU8,
}

impl OptimisticVersionPolicy {
    fn new(initial: u8) -> Self {
        Self {
            version: std::sync::atomic::AtomicU8::new(initial),
        }
    }
}

impl LeaderCallPolicy for OptimisticVersionPolicy {
    fn authorize(
        &self,
        _peer: &AuthenticatedPeer,
        _req: &LeaderCallRequest,
    ) -> Result<(), Box<CallOutcomeWire>> {
        Ok(())
    }

    fn check_precondition(
        &self,
        _peer: &AuthenticatedPeer,
        req: &LeaderCallRequest,
    ) -> Result<(), Box<CallOutcomeWire>> {
        let want = req.payload.first().copied().unwrap_or(0);
        let cur = self.version.load(std::sync::atomic::Ordering::Acquire);
        if want != cur {
            return Err(Box::new(CallOutcomeWire::NotCommitted {
                cause: Cause::Conflict,
            }));
        }
        Ok(())
    }

    fn evaluate_apply(
        &self,
        req: &LeaderCallRequest,
        term: u64,
        index: u64,
    ) -> Result<Vec<u8>, Cause> {
        let want = req.payload.first().copied().unwrap_or(0);
        if self
            .version
            .compare_exchange(
                want,
                want.saturating_add(1),
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            return Err(Cause::Conflict);
        }
        AcceptAllPolicy.evaluate_apply(req, term, index)
    }
}

fn body_leader_refusal_preserved_and_no_local_fallback_sim(
    c: &mut Cluster<CallSimComp>,
) -> Result<(), String> {
    let accept = AcceptAllPolicy;
    let mut rig = ThreeVoterCallRig::new(c, 3)?;
    let leader = rig.elect_leader(c, &accept)?;
    let follower = rig.follower(leader);
    let peer = AuthenticatedPeer {
        installation: TEST_INST.to_owned(),
        node_id: follower,
        incarnation: 1,
        role: PeerRole::Peer,
    };

    let mut client = LeaderCallClient::new(follower, 1, TEST_INST.to_owned(), PeerRole::Peer);
    let clock = SimClock::new(DEFAULT_WALL_BASE);

    // 1. Leader returns authorization / precondition refusals -> follower preserves exact refusal
    //    unchanged (NOT NoLeader).
    for (idx, is_auth, refusal, expected_code, expected_stage) in [
        (
            1u8,
            true,
            CallOutcomeWire::NotCommitted {
                cause: Cause::Forbidden,
            },
            Code::Forbidden,
            Stage::NotCommitted,
        ),
        (
            2u8,
            true,
            CallOutcomeWire::NotCommitted {
                cause: Cause::Unauthenticated,
            },
            Code::Unauthenticated,
            Stage::NotCommitted,
        ),
        (
            3u8,
            false,
            CallOutcomeWire::AppliedRejected {
                cause: Cause::Conflict,
            },
            Code::Conflict,
            Stage::AppliedRejected,
        ),
    ] {
        let policy = if is_auth {
            RefusingPolicy {
                auth_refusal: Some(refusal),
                precondition_refusal: None,
            }
        } else {
            RefusingPolicy {
                auth_refusal: None,
                precondition_refusal: Some(refusal),
            }
        };
        let ctx = Ctx::background().child(&clock, Duration::from_secs(5));
        let (call_id, acts) = client.begin_call(
            rig.group,
            Some(leader),
            LeaderCallKind::Admission,
            sample_key_for(LeaderCallKind::Admission, idx),
            make_id(10),
            1,
            b"cmd".to_vec(),
            true,
            ctx,
            &clock,
        );
        let frame = match acts.as_slice() {
            [ForwardAction::Send { frame, .. }] => frame.clone(),
            other => return Err(format!("expected Send, got {other:?}")),
        };
        let _ = client.on_send_status(call_id, SendStatus::Queued, &clock);
        let decoded = decode_leader_call(&frame.payload).map_err(|e| format!("decode: {e}"))?;
        rig.submit_forwarded_call(c, leader, &peer, decoded, &policy);
        let reply = rig
            .delivered_replies
            .pop()
            .ok_or_else(|| "expected immediate refusal reply".to_owned())?
            .1;
        let out = client.on_reply(reply);
        match out.as_slice() {
            [ForwardAction::Resolved { outcome, .. }] => {
                if outcome.stage() != Some(expected_stage) {
                    return Err(format!(
                        "refusal stage changed: got {:?}, expected {:?}",
                        outcome.stage(),
                        expected_stage
                    ));
                }
                let fault = outcome.fault().ok_or("expected fault")?;
                if fault.code() != expected_code || fault.retryable() {
                    return Err(format!(
                        "refusal altered: code={:?} retryable={}",
                        fault.code(),
                        fault.retryable()
                    ));
                }
            }
            other => return Err(format!("expected Resolved refusal, got {other:?}")),
        }
    }

    // 2. Ambiguous transport failure after send: deadline expires -> Ambiguous, ZERO local fallback!
    let ctx = Ctx::background().child(&clock, Duration::from_millis(50));
    let (amb_id, _) = client.begin_call(
        rig.group,
        Some(leader),
        LeaderCallKind::SlotAppend,
        sample_key_for(LeaderCallKind::SlotAppend, 9),
        make_id(10),
        1,
        b"ambiguous-batch".to_vec(),
        true,
        ctx,
        &clock,
    );
    let _ = client.on_send_status(amb_id, SendStatus::Queued, &clock);
    clock.advance_to(clock.now_mono().plus(Duration::from_millis(100)));
    let amb_out = client.on_transport_drop(amb_id, Some(leader), &clock);
    match amb_out.as_slice() {
        [
            ForwardAction::Resolved {
                outcome: Outcome::Ambiguous(u),
                ..
            },
        ] if !u.retryable() => {}
        other => return Err(format!("expected Ambiguous after deadline, got {other:?}")),
    }
    if client.local_fallback_attempts() != 0 {
        return Err("follower must NEVER run local fallback after Ambiguous!".to_owned());
    }
    if rig.servers[&follower].effect_count() != 0 {
        return Err("follower state machine must remain untouched after Ambiguous".to_owned());
    }
    Ok(())
}

// obligation: C05-19 kind=sim suite=call-sim
#[test]
fn leader_refusal_is_preserved_and_follower_never_runs_local_fallback_after_ambiguous_failure_sim()
{
    let suite = ClusterSuite::new(
        "call-sim",
        body_leader_refusal_preserved_and_no_local_fallback_sim,
    );
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_partitioned_leader_acknowledges_no_cached_receipt_or_lookup(
    c: &mut Cluster<CallSimComp>,
) -> Result<(), String> {
    let policy = AcceptAllPolicy;
    let mut rig = ThreeVoterCallRig::new(c, 5)?;
    let leader = rig.elect_leader(c, &policy)?;
    let follower = rig.follower(leader);
    let peer = AuthenticatedPeer {
        installation: TEST_INST.to_owned(),
        node_id: follower,
        incarnation: 1,
        role: PeerRole::Peer,
    };
    let key = sample_key_for(LeaderCallKind::SlotAppend, 5);
    let req = LeaderCallRequest {
        call_id: CallId {
            caller_node: follower,
            incarnation: 1,
            sequence: 1,
        },
        group: rig.group,
        kind: LeaderCallKind::SlotAppend,
        idempotency_key: key.clone(),
        authority: AuthorityClaim {
            org: make_id(10),
            policy_epoch: 1,
            installation: TEST_INST.to_owned(),
            caller_role: PeerRole::Peer,
        },
        payload: b"quorum-gated-lookup".to_vec(),
    };
    rig.submit_forwarded_call(c, leader, &peer, req.clone(), &policy);
    rig.step_ticks(c, 15, &policy);
    if rig.delivered_replies.pop().is_none() {
        return Err("initial write should have succeeded".to_owned());
    }

    // Isolate the leader from BOTH other voters so it cannot obtain a Safe ReadIndex quorum!
    for other in [1u64, 2, 3].into_iter().filter(|&n| n != leader) {
        c.net.cut(leader as u32, other as u32);
        c.net.cut(other as u32, leader as u32);
    }

    // Retry / lookup the ALREADY APPLIED key on the partitioned leader:
    // Because C05-15 requires a live quorum observation even for receipt lookup/replay,
    // the partitioned leader MUST NOT answer Applied and, once deposed by check_quorum, MUST fail
    // the lookup as Ambiguous (never falsely claiming NotCommitted or Applied!).
    let mut retry_req = req;
    retry_req.call_id.sequence = 2;
    rig.submit_forwarded_call(c, leader, &peer, retry_req, &policy);
    rig.step_ticks(c, 35, &policy);

    let mut saw_ambiguous_failure = false;
    for (_, reply) in &rig.delivered_replies {
        match &reply.outcome {
            CallOutcomeWire::Applied(_) => {
                return Err(format!(
                    "partitioned leader answered Applied cached receipt without quorum: {reply:?}"
                ));
            }
            CallOutcomeWire::NotCommitted { .. } => {
                return Err(format!(
                    "partitioned leader falsely answered NotCommitted for already-applied lookup: {reply:?}"
                ));
            }
            CallOutcomeWire::Ambiguous { .. } => {
                saw_ambiguous_failure = true;
            }
            CallOutcomeWire::AppliedRejected { .. } => {}
        }
    }
    if !saw_ambiguous_failure {
        return Err(
            "expected partitioned/deposed leader to fail pending lookup as Ambiguous".to_owned(),
        );
    }

    // Part 2 (`C05-15` release fence on freshly applied write):
    // Heal cluster, elect leader, submit a new write, and cut the leader's network as soon as
    // quorum persist/apply is triggered (BEFORE the post-apply Safe ReadIndex release fence can
    // confirm quorum): the partitioned leader MUST NEVER emit `Applied`!
    for other in [1u64, 2, 3].into_iter().filter(|&n| n != leader) {
        c.net.heal(leader as u32, other as u32);
        c.net.heal(other as u32, leader as u32);
    }
    rig.delivered_replies.clear();
    let leader2 = rig.elect_leader(c, &policy)?;
    let follower2 = rig.follower(leader2);
    let peer2 = AuthenticatedPeer {
        installation: TEST_INST.to_owned(),
        node_id: follower2,
        incarnation: 1,
        role: PeerRole::Peer,
    };
    let key2 = sample_key_for(LeaderCallKind::Admission, 15);
    let req2 = LeaderCallRequest {
        call_id: CallId {
            caller_node: follower2,
            incarnation: 1,
            sequence: 10,
        },
        group: rig.group,
        kind: LeaderCallKind::Admission,
        idempotency_key: key2.clone(),
        authority: AuthorityClaim {
            org: make_id(10),
            policy_epoch: 1,
            installation: TEST_INST.to_owned(),
            caller_role: PeerRole::Peer,
        },
        payload: b"release-fenced-write".to_vec(),
    };
    rig.submit_forwarded_call(c, leader2, &peer2, req2, &policy);
    // Drive until the leader has applied `key2` locally, then immediately cut its network before
    // the post-apply release ReadIndex heartbeat round completes (or while it is still pending).
    // Even if the fast-path completes within the same tick, verify that cutting immediately after
    // local apply completion (before check_quorum) never allows an unconfirmed release.
    let mut saw_applied_before_cut = false;
    for _ in 0..20 {
        let acts = rig
            .cores
            .get_mut(&leader2)
            .expect("core")
            .on_event(Event::Tick);
        rig.handle_core_actions(c, leader2, acts, &policy);
        let stop_timer = c.set_timer(1, Duration::from_millis(2));
        while let Some(ev) = c.next_event() {
            match ev {
                ClusterEvent::Timer { node: 1, timer } if timer == stop_timer => break,
                ClusterEvent::Message(delivery) => {
                    let to = u64::from(delivery.to);
                    let mut msg = Message::default();
                    if msg.merge_from_bytes(&delivery.payload).is_ok() {
                        let acts = rig
                            .cores
                            .get_mut(&to)
                            .expect("core")
                            .on_event(Event::Message(msg));
                        rig.handle_core_actions(c, to, acts, &policy);
                    }
                }
                ClusterEvent::Completion { completion, .. } => {
                    match completion.result {
                        CallSimComp::Persist {
                            node,
                            generation,
                            number,
                            entry_indices,
                        } => {
                            for idx in entry_indices {
                                rig.persisted_indices.entry(idx).or_default().insert(node);
                            }
                            let acts = rig.cores.get_mut(&node).expect("core").on_event(
                                Event::Persisted {
                                    generation,
                                    number,
                                    result: Ok(()),
                                },
                            );
                            rig.handle_core_actions(c, node, acts, &policy);
                        }
                        CallSimComp::Apply {
                            node,
                            generation,
                            upto,
                            entries,
                        } => {
                            for (term, index, data) in entries {
                                if !data.is_empty() {
                                    let srv = rig.servers.get_mut(&node).expect("server");
                                    let _ = srv.on_applied_entry(&data, term, index, &policy);
                                }
                            }
                            rig.applied_witness.insert(node, upto);
                            if node == leader2
                                && rig.servers[&leader2]
                                    .get_receipt(LeaderCallKind::Admission, &key2)
                                    .is_some()
                            {
                                // Cut leader2's network RIGHT BEFORE `Event::Applied` triggers the
                                // post-apply release ReadIndex fence!
                                for other in [1u64, 2, 3].into_iter().filter(|&n| n != leader2) {
                                    c.net.cut(leader2 as u32, other as u32);
                                    c.net.cut(other as u32, leader2 as u32);
                                }
                                saw_applied_before_cut = true;
                            }
                            let acts =
                                rig.cores
                                    .get_mut(&node)
                                    .expect("core")
                                    .on_event(Event::Applied {
                                        generation,
                                        upto,
                                        result: Ok(()),
                                    });
                            rig.handle_core_actions(c, node, acts, &policy);
                        }
                    }
                }
                _ => {}
            }
        }
        if saw_applied_before_cut {
            break;
        }
    }
    if !saw_applied_before_cut {
        return Err("expected leader2 to reach local apply before partition cut".to_owned());
    }
    // Step past check_quorum timeout: leader2 was partitioned before its release ReadIndex could
    // confirm quorum, so it MUST NEVER emit `Applied` and MUST fail as `Ambiguous`!
    rig.step_ticks(c, 35, &policy);
    let mut saw_ambiguous_release = false;
    for (_, reply) in &rig.delivered_replies {
        match &reply.outcome {
            CallOutcomeWire::Applied(_) => {
                return Err(format!(
                    "partitioned leader acknowledged freshly applied write without quorum release fence: {reply:?}"
                ));
            }
            CallOutcomeWire::NotCommitted { .. } => {
                return Err(format!(
                    "partitioned leader falsely answered NotCommitted after local apply: {reply:?}"
                ));
            }
            CallOutcomeWire::Ambiguous { .. } => saw_ambiguous_release = true,
            CallOutcomeWire::AppliedRejected { .. } => {}
        }
    }
    if !saw_ambiguous_release {
        return Err(
            "expected leader partitioned before release fence to fail as Ambiguous".to_owned(),
        );
    }
    Ok(())
}

// obligation: C05-15 kind=sim suite=call-sim
#[test]
fn a_deposed_or_partitioned_leader_acknowledges_no_cached_receipt_or_lookup() {
    let suite = ClusterSuite::new(
        "call-sim",
        body_partitioned_leader_acknowledges_no_cached_receipt_or_lookup,
    );
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

// ------------------------------------------------------------------------------------------------
// Real mTLS 1.3 Loopback Production Tests (`O104-2`, `D3-7`, `C05-19`, `O104-4`)
// ------------------------------------------------------------------------------------------------

async fn bind_loopback_pair(ca: &TestCa, seed_base: u64) -> (PeerTransport, PeerTransport) {
    let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback");
    let cfg1 = PeerTransportConfig::new(1, 1, PeerRole::Peer, Seed(seed_base + 1));
    let cfg2 = PeerTransportConfig::new(2, 1, PeerRole::Peer, Seed(seed_base + 2));

    let leader_net = PeerTransport::bind(
        addr,
        cfg1,
        ca.issue_peer(1, PeerRole::Peer, seed_base + 11),
        ca.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]),
    )
    .await
    .expect("bind leader");
    let follower_net = PeerTransport::bind(
        addr,
        cfg2,
        ca.issue_peer(2, PeerRole::Peer, seed_base + 12),
        ca.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]),
    )
    .await
    .expect("bind follower");
    leader_net.add_peer(2, follower_net.local_addr());
    follower_net.add_peer(1, leader_net.local_addr());
    (leader_net, follower_net)
}

fn single_voter_leader_core(node_id: u64, group: u64) -> ReplicaCore {
    let cs = ConfState {
        voters: vec![node_id],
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
        ReplicaConfig::new(node_id, group),
        storage,
        Box::new(RngTimeouts::new(Seed(777).rng())),
    )
    .expect("open");
    let acts = core.on_event(Event::Campaign);
    drive_single_voter_local(&mut core, acts, None, &AcceptAllPolicy);
    assert_eq!(core.role(), StateRole::Leader);
    assert!(core.applied_index() >= 1);
    core
}

fn drive_single_voter_local(
    core: &mut ReplicaCore,
    initial: Vec<Action>,
    mut server: Option<&mut LeaderCallServer>,
    policy: &dyn LeaderCallPolicy,
) -> Vec<LeaderCallReply> {
    let mut replies = Vec::new();
    let mut queue = initial;
    while !queue.is_empty() {
        let mut next = Vec::new();
        for act in queue {
            match act {
                Action::Persist {
                    generation, number, ..
                } => {
                    next.extend(core.on_event(Event::Persisted {
                        generation,
                        number,
                        result: Ok(()),
                    }));
                }
                Action::Apply {
                    generation,
                    entries,
                } => {
                    let upto = entries.last().map_or(0, |e| e.index);
                    if let Some(srv) = server.as_deref_mut() {
                        for e in &entries {
                            if !e.data.is_empty() {
                                let _ = srv.on_applied_entry(&e.data, e.term, e.index, policy);
                            }
                        }
                    }
                    next.extend(core.on_event(Event::Applied {
                        generation,
                        upto,
                        result: Ok(()),
                    }));
                }
                Action::Reply { token, outcome } => {
                    let term = core.term();
                    if let Some(srv) = server.as_deref_mut() {
                        for ca in srv.on_proposal_reply(token, outcome, term, policy) {
                            match ca {
                                LeaderCallAction::Reply { reply, .. } => replies.push(reply),
                                LeaderCallAction::Propose { token, payload } => {
                                    next.extend(core.on_event(Event::Propose { token, payload }));
                                }
                                LeaderCallAction::ReadIndexForLookup { token } => {
                                    next.extend(core.on_event(Event::ReadIndex { token }));
                                }
                            }
                        }
                    }
                }
                Action::ReadReady { token, index, term } => {
                    if let Some(srv) = server.as_deref_mut() {
                        for ca in srv.on_read_ready(token, index, term) {
                            if let LeaderCallAction::Reply { reply, .. } = ca {
                                replies.push(reply);
                            }
                        }
                    }
                }
                Action::ReadFailed { token, fault } => {
                    if let Some(srv) = server.as_deref_mut() {
                        for ca in srv.on_read_failed(token, fault) {
                            if let LeaderCallAction::Reply { reply, .. } = ca {
                                replies.push(reply);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        queue = next;
    }
    replies
}

// obligation: O104-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_dropped_after_the_leader_applied_then_retried_counts_once_loopback() {
    let ca = TestCa::new(TEST_INST, 15000);
    let (leader_net, follower_net) = bind_loopback_pair(&ca, 15000).await;
    let timeout = Duration::from_secs(10);

    let group = 11u64;
    let mut leader_core = single_voter_leader_core(1, group);
    let mut leader_srv = LeaderCallServer::new(1, group, default_authority(&[1, 2]));
    let policy = AcceptAllPolicy;
    let mut follower_client = LeaderCallClient::new(2, 1, TEST_INST.to_owned(), PeerRole::Peer);
    let clock = SimClock::new(DEFAULT_WALL_BASE);

    for (idx, kind) in [
        LeaderCallKind::Admission,
        LeaderCallKind::Finalization,
        LeaderCallKind::Settlement,
        LeaderCallKind::SlotAppend,
    ]
    .into_iter()
    .enumerate()
    {
        let key = sample_key_for(kind, idx as u8);
        let payload = format!("loopback-payload-{kind:?}").into_bytes();
        let ctx = Ctx::background().child(&clock, Duration::from_secs(10));

        // 1. Follower sends LeaderCall over real mTLS 1.3 loopback.
        let (call_id, acts) = follower_client.begin_call(
            group,
            Some(1),
            kind,
            key.clone(),
            make_id(10),
            1,
            payload,
            true,
            ctx,
            &clock,
        );
        let frame = match acts.as_slice() {
            [ForwardAction::Send { to: 1, frame }] => frame.clone(),
            other => panic!("expected Send to 1, got {other:?}"),
        };
        let status = follower_net.send(1, frame);
        assert_eq!(status, SendStatus::Queued);
        assert!(
            follower_client
                .on_send_status(call_id, status, &clock)
                .is_empty()
        );

        // 2. Leader receives authenticated frame, commits & applies, then reply is DROPPED!
        let (inbound, auth_peer) = tokio::time::timeout(
            timeout,
            leader_net.recv_group_authenticated(u128::from(group)),
        )
        .await
        .expect("leader recv timeout")
        .expect("inbound call");
        assert_eq!(inbound.kind, FrameKind::LeaderCall);
        assert_eq!(auth_peer.node_id, 2);
        assert_eq!(auth_peer.role, PeerRole::Peer);
        let req = decode_leader_call(&inbound.payload).expect("decode call");
        let call_acts = leader_srv.on_request(&auth_peer, req, &leader_core, &policy);
        let mut produced_replies = Vec::new();
        for ca_act in call_acts {
            match ca_act {
                LeaderCallAction::Propose { token, payload } => {
                    let core_acts = leader_core.on_event(Event::Propose { token, payload });
                    produced_replies.extend(drive_single_voter_local(
                        &mut leader_core,
                        core_acts,
                        Some(&mut leader_srv),
                        &policy,
                    ));
                }
                LeaderCallAction::Reply { reply, .. } => produced_replies.push(reply),
                LeaderCallAction::ReadIndexForLookup { token } => {
                    let core_acts = leader_core.on_event(Event::ReadIndex { token });
                    produced_replies.extend(drive_single_voter_local(
                        &mut leader_core,
                        core_acts,
                        Some(&mut leader_srv),
                        &policy,
                    ));
                }
            }
        }
        assert_eq!(produced_replies.len(), 1);
        let first_receipt = match produced_replies.remove(0).outcome.into_outcome() {
            Outcome::Applied(r) => r,
            other => panic!("expected Applied on first attempt, got {other:?}"),
        };
        // Simulate connection drop: do NOT send first reply back to follower!
        assert_eq!(leader_srv.applied_count_for(kind, &key), 1);

        // 3. Follower detects drop and retries over real mTLS 1.3 loopback.
        let retry_acts = follower_client.on_transport_drop(call_id, Some(1), &clock);
        let retry_frame = match retry_acts.as_slice() {
            [ForwardAction::Send { to: 1, frame }] => frame.clone(),
            other => panic!("expected retry Send, got {other:?}"),
        };
        let retry_status = follower_net.send(1, retry_frame);
        assert_eq!(retry_status, SendStatus::Queued);
        let _ = follower_client.on_send_status(call_id, retry_status, &clock);

        // 4. Leader receives retry, confirms live quorum ReadIndex, replies over mTLS loopback!
        let (inbound2, auth_peer2) = tokio::time::timeout(
            timeout,
            leader_net.recv_group_authenticated(u128::from(group)),
        )
        .await
        .expect("leader recv2 timeout")
        .expect("inbound retry");
        let req2 = decode_leader_call(&inbound2.payload).expect("decode retry");
        let call_acts2 = leader_srv.on_request(&auth_peer2, req2, &leader_core, &policy);
        let mut retry_replies = Vec::new();
        for ca_act in call_acts2 {
            match ca_act {
                LeaderCallAction::ReadIndexForLookup { token } => {
                    let core_acts = leader_core.on_event(Event::ReadIndex { token });
                    retry_replies.extend(drive_single_voter_local(
                        &mut leader_core,
                        core_acts,
                        Some(&mut leader_srv),
                        &policy,
                    ));
                }
                LeaderCallAction::Reply { reply, .. } => retry_replies.push(reply),
                LeaderCallAction::Propose { .. } => {
                    panic!("retried already-applied call MUST NOT re-propose!")
                }
            }
        }
        assert_eq!(retry_replies.len(), 1);
        let reply_frame = encode_leader_reply_frame(&retry_replies[0]).expect("reply frame");
        assert_eq!(leader_net.send(2, reply_frame), SendStatus::Queued);

        // 5. Follower receives reply over mTLS loopback and verifies IDENTICAL receipt!
        let (reply_in, _) = tokio::time::timeout(
            timeout,
            follower_net.recv_group_authenticated(u128::from(group)),
        )
        .await
        .expect("follower recv reply timeout")
        .expect("reply frame");
        assert_eq!(reply_in.kind, FrameKind::LeaderReply);
        let decoded_reply = decode_leader_reply(&reply_in.payload).expect("decode reply");
        let resolved = follower_client.on_reply(decoded_reply);
        match resolved.as_slice() {
            [
                ForwardAction::Resolved {
                    call_id: cid,
                    outcome: Outcome::Applied(got),
                },
            ] if *cid == call_id => {
                assert_eq!(
                    *got, first_receipt,
                    "retried {kind:?} receipt MUST be identical"
                );
            }
            other => panic!("expected identical Applied receipt, got {other:?}"),
        }
        assert_eq!(
            leader_srv.applied_count_for(kind, &key),
            1,
            "{kind:?} MUST count once"
        );
    }

    assert_eq!(leader_srv.effect_count(), 4);
    leader_net.shutdown().await;
    follower_net.shutdown().await;
}

// obligation: D3-7
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarded_caller_identity_is_bound_to_mtls_certificate_and_refuses_spoofed_stale_or_foreign_authority()
 {
    let ca = TestCa::new(TEST_INST, 16000);
    let (leader_net, follower_net) = bind_loopback_pair(&ca, 16000).await;
    let timeout = Duration::from_secs(10);

    let group = 12u64;
    let leader_core = single_voter_leader_core(1, group);
    let mut auth = default_authority(&[1, 2]);
    // Require policy_epoch >= 5 for org 10, and restrict node 2 to org 10 only.
    auth.org_policy_epochs.insert(make_id(10), 5);
    auth.org_policy_epochs.insert(make_id(99), 1);
    let mut allowed = BTreeMap::new();
    let mut node2_orgs = BTreeSet::new();
    node2_orgs.insert(make_id(10));
    allowed.insert(2u64, node2_orgs);
    auth.member_allowed_orgs = Some(allowed);

    let mut leader_srv = LeaderCallServer::new(1, group, auth.clone());
    let policy = AcceptAllPolicy;

    let base_req = |caller_node: u64,
                    incarnation: u64,
                    org: Id,
                    policy_epoch: u64,
                    inst: &str,
                    role: PeerRole| LeaderCallRequest {
        call_id: CallId {
            caller_node,
            incarnation,
            sequence: 1,
        },
        group,
        kind: LeaderCallKind::SlotAppend,
        idempotency_key: IdempotencyKey::BatchIdentity {
            org,
            project: make_id(11),
            source: make_id(12),
            producer: make_id(13),
            slot: 3,
            batch_id: make_id(60),
        },
        authority: AuthorityClaim {
            org,
            policy_epoch,
            installation: inst.to_owned(),
            caller_role: role,
        },
        payload: b"payload".to_vec(),
    };

    // 1. Over real mTLS loopback, node 2 sends a request spoofing caller_node = 1 (another member!).
    let spoofed = base_req(1, 1, make_id(10), 5, TEST_INST, PeerRole::Peer);
    let frame = encode_leader_call_frame(&spoofed).expect("encode spoofed");
    assert_eq!(follower_net.send(1, frame), SendStatus::Queued);
    let (inbound, cert_peer) = tokio::time::timeout(
        timeout,
        leader_net.recv_group_authenticated(u128::from(group)),
    )
    .await
    .expect("recv")
    .expect("frame");
    // Peer identity MUST come strictly from the mTLS certificate (node_id == 2), NOT request!
    assert_eq!(cert_peer.node_id, 2);
    assert_eq!(cert_peer.role, PeerRole::Peer);
    assert_eq!(cert_peer.installation, TEST_INST);

    let decoded_spoof = decode_leader_call(&inbound.payload).expect("decode");
    let acts = leader_srv.on_request(&cert_peer, decoded_spoof, &leader_core, &policy);
    match acts.as_slice() {
        [LeaderCallAction::Reply { to: 2, reply }] => match &reply.outcome {
            CallOutcomeWire::NotCommitted {
                cause: Cause::Forbidden,
            } => {}
            other => panic!("expected Forbidden on spoofed caller_node, got {other:?}"),
        },
        other => panic!("expected immediate refusal Reply (no proposal!), got {other:?}"),
    }
    assert_eq!(leader_srv.effect_count(), 0);
    assert_eq!(leader_srv.rejected_request_count(), 1);

    // 2. Direct exhaustive validation checks for every D3-7 refusal condition:
    let good_peer = AuthenticatedPeer {
        installation: TEST_INST.to_owned(),
        node_id: 2,
        incarnation: 1,
        role: PeerRole::Peer,
    };

    // 2a. Spoofed incarnation.
    assert!(matches!(
        validate_forwarded_caller(
            &good_peer,
            &base_req(2, 99, make_id(10), 5, TEST_INST, PeerRole::Peer),
            &auth
        ),
        Err(CallerAuthError::IncarnationSpoofed { .. })
    ));

    // 2b. Foreign installation on cert.
    let foreign_inst_peer = AuthenticatedPeer {
        installation: "other-inst".to_owned(),
        node_id: 2,
        incarnation: 1,
        role: PeerRole::Peer,
    };
    assert!(matches!(
        validate_forwarded_caller(
            &foreign_inst_peer,
            &base_req(2, 1, make_id(10), 5, "other-inst", PeerRole::Peer),
            &auth
        ),
        Err(CallerAuthError::ForeignInstallation { .. })
    ));

    // 2c. Wrong role on cert (e.g. Agent trying to issue Peer leader call).
    let wrong_role_peer = AuthenticatedPeer {
        installation: TEST_INST.to_owned(),
        node_id: 2,
        incarnation: 1,
        role: PeerRole::Agent,
    };
    assert!(matches!(
        validate_forwarded_caller(
            &wrong_role_peer,
            &base_req(2, 1, make_id(10), 5, TEST_INST, PeerRole::Agent),
            &auth
        ),
        Err(CallerAuthError::RoleMismatch { .. })
    ));

    // 2d. Unknown node ID (not in authorized membership).
    let unknown_peer = AuthenticatedPeer {
        installation: TEST_INST.to_owned(),
        node_id: 77,
        incarnation: 1,
        role: PeerRole::Peer,
    };
    assert!(matches!(
        validate_forwarded_caller(
            &unknown_peer,
            &base_req(77, 1, make_id(10), 5, TEST_INST, PeerRole::Peer),
            &auth
        ),
        Err(CallerAuthError::UnknownMember { node_id: 77 })
    ));

    // 2e. Cross-org escalation (node 2 naming org 99 which it is not allowed to touch).
    assert!(matches!(
        validate_forwarded_caller(
            &good_peer,
            &base_req(2, 1, make_id(99), 1, TEST_INST, PeerRole::Peer),
            &auth
        ),
        Err(CallerAuthError::CrossOrgEscalation { .. })
    ));

    // 2f. Foreign/unknown org (org 88 not in authority table).
    assert!(matches!(
        validate_forwarded_caller(
            &good_peer,
            &base_req(2, 1, make_id(88), 1, TEST_INST, PeerRole::Peer),
            &auth
        ),
        Err(CallerAuthError::ForeignOrganization { .. })
    ));

    // 2g. Body idempotency key naming a different org than authority claim.
    let mut body_mismatch = base_req(2, 1, make_id(10), 5, TEST_INST, PeerRole::Peer);
    body_mismatch.idempotency_key = IdempotencyKey::WindowId {
        org: make_id(99),
        window_id: 1,
    };
    body_mismatch.kind = LeaderCallKind::Settlement;
    assert!(matches!(
        validate_forwarded_caller(&good_peer, &body_mismatch, &auth),
        Err(CallerAuthError::BodyOrgMismatch { .. })
    ));

    // 2h. Stale policy_epoch (epoch 4 < current required epoch 5) refused BEFORE processing.
    let stale_req = base_req(2, 1, make_id(10), 4, TEST_INST, PeerRole::Peer);
    assert!(matches!(
        validate_forwarded_caller(&good_peer, &stale_req, &auth),
        Err(CallerAuthError::StalePolicyEpoch {
            got: 4,
            required: 5
        })
    ));
    let stale_acts = leader_srv.on_request(&good_peer, stale_req, &leader_core, &policy);
    match stale_acts.as_slice() {
        [LeaderCallAction::Reply { reply, .. }] => {
            let outcome = reply.outcome.clone().into_outcome();
            assert_eq!(outcome.stage(), Some(Stage::NotCommitted));
            assert_eq!(outcome.fault().map(|f| f.code()), Some(Code::Forbidden));
            assert!(!outcome.fault().expect("fault").retryable());
        }
        other => panic!("expected immediate pre-processing refusal, got {other:?}"),
    }
    assert_eq!(leader_srv.effect_count(), 0);

    // 3. Valid call passes validation and encodes/decodes cleanly without serializing any raw Scope.
    let valid_req = base_req(2, 1, make_id(10), 5, TEST_INST, PeerRole::Peer);
    validate_forwarded_caller(&good_peer, &valid_req, &auth).expect("valid request passes");
    let wire = encode_leader_call(&valid_req).expect("encode");
    assert_eq!(decode_leader_call(&wire).expect("decode"), valid_req);

    // 4. Wire codec edge cases: truncated, bit-flipped CRC, trailing bytes, bad magic all fail closed.
    assert!(decode_leader_call(&[]).is_err());
    assert!(decode_leader_call(&wire[..wire.len() - 1]).is_err());
    let mut flipped = wire.clone();
    flipped[10] ^= 0xff;
    assert!(decode_leader_call(&flipped).is_err());
    let mut trailing = wire.clone();
    trailing.push(0x00);
    assert!(decode_leader_call(&trailing).is_err());

    leader_net.shutdown().await;
    follower_net.shutdown().await;
}

// obligation: C05-19
#[test]
fn leader_refusal_is_preserved_unchanged_and_no_local_fallback_after_ambiguity() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let mut client = LeaderCallClient::new(2, 1, TEST_INST.to_owned(), PeerRole::Peer);

    let cases = [
        (
            CallOutcomeWire::NotCommitted {
                cause: Cause::Forbidden,
            },
            Stage::NotCommitted,
            Code::Forbidden,
            false,
        ),
        (
            CallOutcomeWire::NotCommitted {
                cause: Cause::Unauthenticated,
            },
            Stage::NotCommitted,
            Code::Unauthenticated,
            false,
        ),
        (
            CallOutcomeWire::AppliedRejected {
                cause: Cause::Conflict,
            },
            Stage::AppliedRejected,
            Code::Conflict,
            false,
        ),
        (
            CallOutcomeWire::AppliedRejected {
                cause: Cause::QuotaExceeded,
            },
            Stage::AppliedRejected,
            Code::Quota,
            false,
        ),
        (
            CallOutcomeWire::AppliedRejected {
                cause: Cause::Invalid(InvalidReason::Batch),
            },
            Stage::AppliedRejected,
            Code::Invalid,
            false,
        ),
    ];

    for (i, (wire_outcome, want_stage, want_code, want_retryable)) in cases.into_iter().enumerate()
    {
        let ctx = Ctx::background().child(&clock, Duration::from_secs(5));
        let (call_id, _) = client.begin_call(
            1,
            Some(1),
            LeaderCallKind::Admission,
            sample_key_for(LeaderCallKind::Admission, i as u8),
            make_id(10),
            1,
            b"body".to_vec(),
            true,
            ctx,
            &clock,
        );
        let _ = client.on_send_status(call_id, SendStatus::Queued, &clock);
        let reply = LeaderCallReply {
            call_id,
            group: 1,
            leader_id: 1,
            term: 3,
            outcome: wire_outcome,
        };
        let encoded = encode_leader_reply(&reply).expect("encode reply");
        let decoded = decode_leader_reply(&encoded).expect("decode reply");
        assert_eq!(decoded, reply);

        let resolved = client.on_reply(decoded);
        match resolved.as_slice() {
            [ForwardAction::Resolved { outcome, .. }] => {
                assert_eq!(outcome.stage(), Some(want_stage));
                let f = outcome.fault().expect("fault");
                assert_eq!(f.code(), want_code);
                assert_eq!(f.retryable(), want_retryable);
            }
            other => panic!("expected Resolved, got {other:?}"),
        }
    }

    // Untyped transport fault after send -> Ambiguous, non-retryable, ZERO local fallback.
    let ctx = Ctx::background().child(&clock, Duration::from_secs(5));
    let (cid, _) = client.begin_call(
        1,
        Some(1),
        LeaderCallKind::Finalization,
        sample_key_for(LeaderCallKind::Finalization, 1),
        make_id(10),
        1,
        b"fin".to_vec(),
        true,
        ctx,
        &clock,
    );
    let _ = client.on_send_status(cid, SendStatus::Queued, &clock);
    let acts = client.on_untyped_transport_fault(cid);
    match acts.as_slice() {
        [
            ForwardAction::Resolved {
                outcome: Outcome::Ambiguous(u),
                ..
            },
        ] => {
            assert_eq!(u.code(), Code::Unavailable);
            assert!(!u.retryable());
        }
        other => panic!("expected non-retryable Ambiguous, got {other:?}"),
    }
    assert_eq!(client.local_fallback_attempts(), 0);

    // Monotonicity after send: once attempt 1 crossed the wire and dropped, a retry that fails
    // before send (Unreachable) or receives NotCommitted(NoLeader) from a follower MUST stay
    // Ambiguous (never downgrading to NotCommitted) with zero local fallback.
    let ctx_m1 = Ctx::background().child(&clock, Duration::from_secs(5));
    let (m1, _) = client.begin_call(
        1,
        Some(1),
        LeaderCallKind::SlotAppend,
        sample_key_for(LeaderCallKind::SlotAppend, 11),
        make_id(10),
        1,
        b"mono-1".to_vec(),
        true,
        ctx_m1,
        &clock,
    );
    assert!(
        client
            .on_send_status(m1, SendStatus::Queued, &clock)
            .is_empty()
    );
    let retry_acts = client.on_transport_drop(m1, Some(2), &clock);
    assert!(matches!(
        retry_acts.as_slice(),
        [ForwardAction::Send { to: 2, .. }]
    ));
    let retry_fail = client.on_send_status(
        m1,
        SendStatus::Unreachable(UnreachableReason::Disconnected),
        &clock,
    );
    match retry_fail.as_slice() {
        [
            ForwardAction::Resolved {
                call_id,
                outcome: Outcome::Ambiguous(u),
            },
        ] if *call_id == m1 => {
            assert_eq!(u.code(), Code::Unavailable);
            assert!(u.retryable());
        }
        other => panic!("retry Unreachable after prior send MUST stay Ambiguous, got {other:?}"),
    }

    let ctx_m2 = Ctx::background().child(&clock, Duration::from_secs(5));
    let (m2, _) = client.begin_call(
        1,
        Some(1),
        LeaderCallKind::SlotAppend,
        sample_key_for(LeaderCallKind::SlotAppend, 12),
        make_id(10),
        1,
        b"mono-2".to_vec(),
        true,
        ctx_m2,
        &clock,
    );
    assert!(
        client
            .on_send_status(m2, SendStatus::Queued, &clock)
            .is_empty()
    );
    let retry_acts2 = client.on_transport_drop(m2, Some(2), &clock);
    let retry_wire_id = match retry_acts2.as_slice() {
        [ForwardAction::Send { to: 2, frame }] => {
            decode_leader_call(&frame.payload)
                .expect("decode retry")
                .call_id
        }
        other => panic!("expected retry Send, got {other:?}"),
    };
    assert!(
        client
            .on_send_status(m2, SendStatus::Queued, &clock)
            .is_empty()
    );
    let follower_no_leader = LeaderCallReply {
        call_id: retry_wire_id,
        group: 1,
        leader_id: 2,
        term: 4,
        outcome: CallOutcomeWire::NotCommitted {
            cause: Cause::NoLeader,
        },
    };
    match client.on_reply(follower_no_leader).as_slice() {
        [
            ForwardAction::Resolved {
                call_id,
                outcome: Outcome::Ambiguous(u),
            },
        ] if *call_id == m2 => {
            assert_eq!(u.code(), Code::Unavailable);
            assert!(u.retryable());
        }
        other => panic!("NotCommitted reply on post-send retry MUST stay Ambiguous, got {other:?}"),
    }
    assert_eq!(client.local_fallback_attempts(), 0);

    // Optimistic version precondition + idempotent retry (`O104-2`, `C05-19`):
    // Attempt 1 applies and advances version 1 -> 2; retry of the SAME idempotency key with the
    // original payload (expected_version = 1) MUST hit dedup BEFORE `check_precondition` and
    // return the original receipt, while a NEW key with stale expected_version = 1 is refused
    // `NotCommitted(Conflict)`.
    let mut leader_core = single_voter_leader_core(1, 22);
    let mut leader_srv = LeaderCallServer::new(1, 22, default_authority(&[1, 2]));
    let ver_policy = OptimisticVersionPolicy::new(1);
    let peer2 = AuthenticatedPeer {
        installation: TEST_INST.to_owned(),
        node_id: 2,
        incarnation: 1,
        role: PeerRole::Peer,
    };
    let ver_key = sample_key_for(LeaderCallKind::Admission, 33);
    let ver_req1 = LeaderCallRequest {
        call_id: CallId {
            caller_node: 2,
            incarnation: 1,
            sequence: 1,
        },
        group: 22,
        kind: LeaderCallKind::Admission,
        idempotency_key: ver_key.clone(),
        authority: AuthorityClaim {
            org: make_id(10),
            policy_epoch: 1,
            installation: TEST_INST.to_owned(),
            caller_role: PeerRole::Peer,
        },
        payload: vec![1u8, b'o', b'k'],
    };
    let mut ver_replies = Vec::new();
    for act in leader_srv.on_request(&peer2, ver_req1.clone(), &leader_core, &ver_policy) {
        if let LeaderCallAction::Propose { token, payload } = act {
            let core_acts = leader_core.on_event(Event::Propose { token, payload });
            ver_replies.extend(drive_single_voter_local(
                &mut leader_core,
                core_acts,
                Some(&mut leader_srv),
                &ver_policy,
            ));
        }
    }
    assert_eq!(ver_replies.len(), 1);
    let orig_receipt = match ver_replies.remove(0).outcome.into_outcome() {
        Outcome::Applied(r) => r,
        other => panic!("expected Applied on version 1, got {other:?}"),
    };
    // Retry SAME key with original payload (version=1, though state is now version=2):
    let mut ver_retry = ver_req1.clone();
    ver_retry.call_id.sequence = 2;
    let mut retry_replies = Vec::new();
    for act in leader_srv.on_request(&peer2, ver_retry, &leader_core, &ver_policy) {
        if let LeaderCallAction::ReadIndexForLookup { token } = act {
            let core_acts = leader_core.on_event(Event::ReadIndex { token });
            retry_replies.extend(drive_single_voter_local(
                &mut leader_core,
                core_acts,
                Some(&mut leader_srv),
                &ver_policy,
            ));
        }
    }
    assert_eq!(retry_replies.len(), 1);
    match retry_replies.remove(0).outcome.into_outcome() {
        Outcome::Applied(r) => assert_eq!(
            r, orig_receipt,
            "retry of applied call must return original receipt despite mutated optimistic version"
        ),
        other => panic!("retry was wrongly rejected by precondition check: {other:?}"),
    }
    // A DIFFERENT key with stale expected_version=1 MUST be rejected `NotCommitted(Conflict)`:
    let mut stale_new_req = ver_req1;
    stale_new_req.call_id.sequence = 3;
    stale_new_req.idempotency_key = sample_key_for(LeaderCallKind::Admission, 34);
    let stale_acts = leader_srv.on_request(&peer2, stale_new_req, &leader_core, &ver_policy);
    match stale_acts.as_slice() {
        [LeaderCallAction::Reply { reply, .. }] => match reply.outcome {
            CallOutcomeWire::NotCommitted {
                cause: Cause::Conflict,
            } => {}
            ref other => panic!("expected NotCommitted(Conflict) for stale version, got {other:?}"),
        },
        other => panic!("expected immediate precondition refusal, got {other:?}"),
    }

    // In-flight coalescing MUST NOT coalesce a term-(T+1) retry onto an undecided term-T proposal:
    let mut term_core = single_voter_leader_core(1, 23);
    let mut term_srv = LeaderCallServer::new(1, 23, default_authority(&[1, 2]));
    let term1 = term_core.term();
    let inflight_key = sample_key_for(LeaderCallKind::Finalization, 44);
    let term_req1 = LeaderCallRequest {
        call_id: CallId {
            caller_node: 2,
            incarnation: 1,
            sequence: 1,
        },
        group: 23,
        kind: LeaderCallKind::Finalization,
        idempotency_key: inflight_key.clone(),
        authority: AuthorityClaim {
            org: make_id(10),
            policy_epoch: 1,
            installation: TEST_INST.to_owned(),
            caller_role: PeerRole::Peer,
        },
        payload: b"same-payload".to_vec(),
    };
    let prop1 = term_srv.on_request(&peer2, term_req1.clone(), &term_core, &AcceptAllPolicy);
    let tok1 = match prop1.as_slice() {
        [LeaderCallAction::Propose { token, .. }] => *token,
        other => panic!("expected initial Propose, got {other:?}"),
    };
    // Same term retry coalesces cleanly (empty actions).
    let mut same_term_retry = term_req1.clone();
    same_term_retry.call_id.sequence = 2;
    assert!(
        term_srv
            .on_request(&peer2, same_term_retry, &term_core, &AcceptAllPolicy)
            .is_empty(),
        "same-term in-flight retry should coalesce"
    );
    // Depose leader via a higher-term peer message, then re-elect in an even higher term without
    // completing tok1:
    let step_down = term_core.on_event(Event::Message(Message {
        msg_type: raft::eraftpb::MessageType::MsgHeartbeat as i32,
        from: 99,
        to: 1,
        term: term1 + 1,
        ..Message::default()
    }));
    let _ = drive_single_voter_local(&mut term_core, step_down, None, &AcceptAllPolicy);
    let camp_acts = term_core.on_event(Event::Campaign);
    let _ = drive_single_voter_local(&mut term_core, camp_acts, None, &AcceptAllPolicy);
    assert!(term_core.term() > term1, "term must advance");
    assert_eq!(term_core.role(), StateRole::Leader);
    let mut new_term_retry = term_req1;
    new_term_retry.call_id.sequence = 3;
    let prop2 = term_srv.on_request(&peer2, new_term_retry, &term_core, &AcceptAllPolicy);
    match prop2.as_slice() {
        [LeaderCallAction::Propose { token, .. }] if *token != tok1 => {}
        other => panic!(
            "retry in higher term must start a fresh proposal instead of coalescing onto deposed term-{term1} proposal, got {other:?}"
        ),
    }

    // Reordered network replies (`O104-2`):
    // (a) A stale non-final `NotCommitted` from attempt 1 arriving after attempt 2 was dispatched
    //     MUST be ignored so active attempt 2 is not prematurely aborted.
    let ctx_r1 = Ctx::background().child(&clock, Duration::from_secs(5));
    let key_r1 = sample_key_for(LeaderCallKind::SlotAppend, 15);
    let (r1, _) = client.begin_call(
        1,
        Some(1),
        LeaderCallKind::SlotAppend,
        key_r1.clone(),
        make_id(10),
        1,
        b"reorder-1".to_vec(),
        true,
        ctx_r1,
        &clock,
    );
    assert!(
        client
            .on_send_status(r1, SendStatus::Queued, &clock)
            .is_empty()
    );
    let retry_r1_acts = client.on_transport_drop(r1, Some(2), &clock);
    let r1_attempt2_wire = match retry_r1_acts.as_slice() {
        [ForwardAction::Send { to: 2, frame }] => {
            decode_leader_call(&frame.payload)
                .expect("decode retry")
                .call_id
        }
        other => panic!("expected retry Send, got {other:?}"),
    };
    assert!(
        client
            .on_send_status(r1, SendStatus::Queued, &clock)
            .is_empty()
    );
    // Stale NotCommitted from attempt 1 (`r1`) arrives late -> MUST be ignored!
    assert!(
        client
            .on_reply(LeaderCallReply {
                call_id: r1,
                group: 1,
                leader_id: 1,
                term: 2,
                outcome: CallOutcomeWire::NotCommitted {
                    cause: Cause::NoLeader,
                },
            })
            .is_empty(),
        "stale non-final reply from attempt 1 must not abort active attempt 2"
    );
    // Attempt 2 then arrives with Applied -> resolves cleanly!
    let r1_receipt = sp_replica::call::CallReceipt {
        group: 1,
        kind: LeaderCallKind::SlotAppend,
        idempotency_key: key_r1,
        term: 3,
        index: 7,
        payload_digest: sp_model::sha256(b"reorder-1"),
        receipt_bytes: b"rcpt-r1".to_vec(),
    };
    match client
        .on_reply(LeaderCallReply {
            call_id: r1_attempt2_wire,
            group: 1,
            leader_id: 2,
            term: 3,
            outcome: CallOutcomeWire::Applied(r1_receipt.clone()),
        })
        .as_slice()
    {
        [
            ForwardAction::Resolved {
                call_id,
                outcome: Outcome::Applied(got),
            },
        ] if *call_id == r1 => assert_eq!(*got, r1_receipt),
        other => panic!("expected attempt 2 Applied after ignoring stale attempt 1, got {other:?}"),
    }

    // (b) A late final `Applied` from attempt 1 arriving after attempt 2 was dispatched MUST
    //     resolve the logical call with the exact durable receipt!
    let ctx_r2 = Ctx::background().child(&clock, Duration::from_secs(5));
    let key_r2 = sample_key_for(LeaderCallKind::SlotAppend, 16);
    let (r2, _) = client.begin_call(
        1,
        Some(1),
        LeaderCallKind::SlotAppend,
        key_r2.clone(),
        make_id(10),
        1,
        b"reorder-2".to_vec(),
        true,
        ctx_r2,
        &clock,
    );
    assert!(
        client
            .on_send_status(r2, SendStatus::Queued, &clock)
            .is_empty()
    );
    let _ = client.on_transport_drop(r2, Some(2), &clock);
    assert!(
        client
            .on_send_status(r2, SendStatus::Queued, &clock)
            .is_empty()
    );
    let r2_receipt = sp_replica::call::CallReceipt {
        group: 1,
        kind: LeaderCallKind::SlotAppend,
        idempotency_key: key_r2,
        term: 2,
        index: 8,
        payload_digest: sp_model::sha256(b"reorder-2"),
        receipt_bytes: b"rcpt-r2".to_vec(),
    };
    match client
        .on_reply(LeaderCallReply {
            call_id: r2,
            group: 1,
            leader_id: 1,
            term: 2,
            outcome: CallOutcomeWire::Applied(r2_receipt.clone()),
        })
        .as_slice()
    {
        [
            ForwardAction::Resolved {
                call_id,
                outcome: Outcome::Applied(got),
            },
        ] if *call_id == r2 => assert_eq!(*got, r2_receipt),
        other => panic!("expected late Applied from attempt 1 to resolve cleanly, got {other:?}"),
    }
}

// obligation: O104-4
#[test]
fn forwarding_preserves_distinct_cancelled_read_timeout_and_precondition_conflict() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let mut client = LeaderCallClient::new(2, 1, TEST_INST.to_owned(), PeerRole::Peer);

    // 1. Caller cancellation before send -> NotCommitted(Cancelled), non-retryable.
    let cancelled_ctx = Ctx::background().child(&clock, Duration::from_secs(5));
    cancelled_ctx.cancel();
    let (_cid1, acts1) = client.begin_call(
        1,
        Some(1),
        LeaderCallKind::Admission,
        sample_key_for(LeaderCallKind::Admission, 1),
        make_id(10),
        1,
        b"a".to_vec(),
        true,
        cancelled_ctx,
        &clock,
    );
    match acts1.as_slice() {
        [
            ForwardAction::Resolved {
                outcome: Outcome::NotCommitted(u),
                ..
            },
        ] => {
            assert_eq!(u.code(), Code::Cancelled);
            assert!(!u.retryable());
        }
        other => panic!("expected NotCommitted(Cancelled), got {other:?}"),
    }

    // 2. Caller cancellation AFTER send -> Ambiguous(Cancelled), non-retryable (still Cancelled!).
    let mid_ctx = Ctx::background().child(&clock, Duration::from_secs(5));
    let (cid2, _) = client.begin_call(
        1,
        Some(1),
        LeaderCallKind::Admission,
        sample_key_for(LeaderCallKind::Admission, 2),
        make_id(10),
        1,
        b"b".to_vec(),
        true,
        mid_ctx.clone(),
        &clock,
    );
    let _ = client.on_send_status(cid2, SendStatus::Queued, &clock);
    mid_ctx.cancel();
    let acts2 = client.on_poll_ctx(cid2, &clock);
    match acts2.as_slice() {
        [
            ForwardAction::Resolved {
                outcome: Outcome::Ambiguous(u),
                ..
            },
        ] => {
            assert_eq!(u.code(), Code::Cancelled);
            assert!(!u.retryable());
        }
        other => panic!("expected Ambiguous(Cancelled), got {other:?}"),
    }

    // 3. Quorum-read freshness deadline (`ReadBehind`, retryable `Stale`) preserved across forwarding.
    let ctx3 = Ctx::background().child(&clock, Duration::from_secs(5));
    let (cid3, _) = client.begin_call(
        1,
        Some(1),
        LeaderCallKind::Admission,
        sample_key_for(LeaderCallKind::Admission, 3),
        make_id(10),
        1,
        b"c".to_vec(),
        true,
        ctx3,
        &clock,
    );
    let _ = client.on_send_status(cid3, SendStatus::Queued, &clock);
    let stale_reply = LeaderCallReply {
        call_id: cid3,
        group: 1,
        leader_id: 1,
        term: 2,
        outcome: CallOutcomeWire::NotCommitted {
            cause: Cause::ReadBehind,
        },
    };
    let decoded3 =
        decode_leader_reply(&encode_leader_reply(&stale_reply).expect("enc")).expect("dec");
    match client.on_reply(decoded3).as_slice() {
        [
            ForwardAction::Resolved {
                outcome: Outcome::NotCommitted(u),
                ..
            },
        ] => {
            assert_eq!(u.code(), Code::Stale);
            assert!(u.retryable());
        }
        other => panic!("expected retryable Stale(ReadBehind), got {other:?}"),
    }

    // 4. Optimistic precondition Conflict preserved as Conflict (NOT NoLeader / QuorumLost).
    let ctx4 = Ctx::background().child(&clock, Duration::from_secs(5));
    let (cid4, _) = client.begin_call(
        1,
        Some(1),
        LeaderCallKind::Admission,
        sample_key_for(LeaderCallKind::Admission, 4),
        make_id(10),
        1,
        b"d".to_vec(),
        true,
        ctx4,
        &clock,
    );
    let _ = client.on_send_status(cid4, SendStatus::Queued, &clock);
    let conflict_reply = LeaderCallReply {
        call_id: cid4,
        group: 1,
        leader_id: 1,
        term: 2,
        outcome: CallOutcomeWire::AppliedRejected {
            cause: Cause::Conflict,
        },
    };
    let decoded4 =
        decode_leader_reply(&encode_leader_reply(&conflict_reply).expect("enc")).expect("dec");
    match client.on_reply(decoded4).as_slice() {
        [
            ForwardAction::Resolved {
                outcome: Outcome::AppliedRejected(r),
                ..
            },
        ] => {
            assert_eq!(r.code(), Code::Conflict);
            assert!(!r.retryable());
        }
        other => panic!("expected AppliedRejected(Conflict), got {other:?}"),
    }

    // 5. Before-send transport unreachable stays NotCommitted(NoLeader, retryable).
    let ctx5 = Ctx::background().child(&clock, Duration::from_secs(5));
    let (cid5, _) = client.begin_call(
        1,
        Some(1),
        LeaderCallKind::SlotAppend,
        sample_key_for(LeaderCallKind::SlotAppend, 5),
        make_id(10),
        1,
        b"e".to_vec(),
        true,
        ctx5,
        &clock,
    );
    match client
        .on_send_status(
            cid5,
            SendStatus::Unreachable(UnreachableReason::QueueFull),
            &clock,
        )
        .as_slice()
    {
        [
            ForwardAction::Resolved {
                outcome: Outcome::NotCommitted(u),
                ..
            },
        ] => {
            assert_eq!(u.code(), Code::Unavailable);
            assert!(u.retryable());
        }
        other => panic!("expected retryable NotCommitted(NoLeader), got {other:?}"),
    }

    // 6. Elapsed quorum-read deadline and cancellation on a LIVE dispatched `ReadIndexCoalescer`
    //    round against a real elected 3-voter leader whose network is partitioned before
    //    `check_quorum` fires (`O104-4`):
    //    - caller cancellation mid-round -> `Code::Cancelled` (non-retryable);
    //    - explicit caller deadline -> `Code::Timeout` (`DeadlineExceeded`), NOT no-quorum;
    //    - default latest 5s freshness cap -> retryable `Code::Stale` (`ReadBehind`), NOT no-quorum.
    use sp_replica::reads::{DEFAULT_LATEST_READ_TIMEOUT, HostedGroups, ReadIndexCoalescer};
    let mut c3: Cluster<CallSimComp> = Cluster::new(Seed(333), Default::default());
    let mut rig3 = ThreeVoterCallRig::new(&mut c3, 33).expect("rig3");
    let leader3 = rig3
        .elect_leader(&mut c3, &AcceptAllPolicy)
        .expect("elect3");
    // Cut leader3 from peers so its live Safe ReadIndex round stays in flight without quorum
    // (we advance `clock` without ticking `check_quorum` so deadlines expire cleanly while in flight).
    for other in [1u64, 2, 3].into_iter().filter(|&n| n != leader3) {
        c3.net.cut(leader3 as u32, other as u32);
        c3.net.cut(other as u32, leader3 as u32);
    }
    let mut hosted3 = HostedGroups::new();
    hosted3.add_voter_slot(33);
    let mut coal = ReadIndexCoalescer::new(33, Some(33));

    let latest_id = coal
        .enqueue_read(
            &hosted3,
            &rig3.cores[&leader3],
            0,
            true,
            Ctx::background(),
            &clock,
        )
        .expect("enqueue latest");
    let explicit_ctx = Ctx::background().child(&clock, Duration::from_millis(250));
    let explicit_id = coal
        .enqueue_read(
            &hosted3,
            &rig3.cores[&leader3],
            1,
            false,
            explicit_ctx,
            &clock,
        )
        .expect("enqueue explicit");
    let cancel_read_ctx = Ctx::background().child(&clock, Duration::from_secs(5));
    let cancel_read_id = coal
        .enqueue_read(
            &hosted3,
            &rig3.cores[&leader3],
            0,
            true,
            cancel_read_ctx.clone(),
            &clock,
        )
        .expect("enqueue cancel");

    // Actually dispatch the coalesced Safe ReadIndex round into the elected leader's `ReplicaCore`!
    let (round_tok, disp_acts) = coal
        .dispatch_if_idle(rig3.cores.get_mut(&leader3).expect("leader core"))
        .expect("must dispatch live Safe ReadIndex round on elected leader");
    assert_eq!(coal.in_flight_round(), Some(round_tok));
    assert!(
        !disp_acts
            .iter()
            .any(|a| matches!(a, Action::ReadFailed { .. })),
        "elected leader with committed term entry must start a live ReadIndex round"
    );

    // Cancel `cancel_read_ctx` mid-round -> `Code::Cancelled` (non-retryable).
    cancel_read_ctx.cancel();
    let (res_cancel, _) =
        coal.poll_deadlines_with_core(rig3.cores.get_mut(&leader3).expect("core"), &clock);
    let err_cancel = res_cancel
        .iter()
        .find(|(id, _)| *id == cancel_read_id)
        .expect("cancelled read resolved")
        .1
        .as_ref()
        .expect_err("expected Cancelled");
    assert_eq!(err_cancel.fault().code(), Code::Cancelled);
    assert!(!err_cancel.retryable());

    // Advance past explicit deadline (250ms < 5s) while ReadIndex round is still in flight:
    // explicit read expires `Code::Timeout` (NOT Unavailable/no-quorum), default latest still waits.
    clock.advance_to(clock.now_mono().plus(Duration::from_millis(300)));
    let (res_short, _) =
        coal.poll_deadlines_with_core(rig3.cores.get_mut(&leader3).expect("core"), &clock);
    let err_exp = res_short
        .iter()
        .find(|(id, _)| *id == explicit_id)
        .expect("explicit read expired")
        .1
        .as_ref()
        .expect_err("expected Timeout");
    assert_eq!(err_exp.fault().code(), Code::Timeout);
    assert!(!err_exp.retryable());
    assert!(!res_short.iter().any(|(id, _)| *id == latest_id));
    assert_eq!(coal.in_flight_round(), Some(round_tok));

    // Advance past 5s default latest freshness cap: expires retryable `Code::Stale` (NOT no-quorum)
    // and emits `Event::ReadDeadline` (`Code::Timeout`, NOT `QuorumLostOnReadFence`) on `ReplicaCore`.
    clock.advance_to(clock.now_mono().plus(DEFAULT_LATEST_READ_TIMEOUT));
    let (res_latest, dl_acts) =
        coal.poll_deadlines_with_core(rig3.cores.get_mut(&leader3).expect("core"), &clock);
    let err_latest = res_latest
        .iter()
        .find(|(id, _)| *id == latest_id)
        .expect("latest read expired")
        .1
        .as_ref()
        .expect_err("expected Stale");
    assert_eq!(err_latest.fault().code(), Code::Stale);
    assert!(err_latest.retryable());
    assert!(dl_acts.iter().any(|a| matches!(
        a,
        Action::ReadFailed { token, fault } if *token == round_tok && fault.code() == Code::Timeout
    )));
}
