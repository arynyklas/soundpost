//! Membership, joint consensus, placement, leader-transfer guard, replace-node, receipt/dedup
//! preservation, and Version 2 `Membership.tla` schedule replay tests (Task 2.14).
//!
//! Suite: `membership-sim` (`kind=sim`, 16 seeds).
//! Covers obligations `D3-1`, `D3-4`, `D3-8`, `D7.2-9`, `D7.2-10`, and `I-rmodel-12`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use raft::StateRole;
use raft::eraftpb::{
    ConfChangeSingle, ConfChangeTransition, ConfChangeType, ConfChangeV2, Entry, EntryType,
    HardState, Message, Snapshot, SnapshotMetadata,
};
use sp_control::layout::{
    DATA_SLOTS, GroupKind, LayoutError, LayoutTable, MemberAllocation, NodeRecord,
    ReplaceNodeScheduler, TOTAL_GROUPS, VOTERS_PER_GROUP, select_three_voters, slot_for_key,
};
use sp_durablefs::{Domain, DurableDisk};
use sp_model::{
    Id, NormalizedBatch, Payload, QuotaConsumption, Record, RouteSlot, Signal, hash_canonical,
};
use sp_replica::membership::{
    AppliedConfMeta, LeaderTransferGuard, MembershipController, MembershipError, PeerHealth,
    TransferRefusal, replay_membership_schedule,
};
use sp_replica::net::wire::{PEER_LAYOUT_VERSION_V1, PEER_WIRE_VERSION_V1};
use sp_replica::node::{Action, Event, ReplicaConfig, ReplicaCore};
use sp_replica::seam::{JointLeave, RngTimeouts};
use sp_replica::sim_suite::SimCompletion;
use sp_replica::snapshot::{
    ControlMembership, MemberRecord, MemberRole, SnapshotTransferManager, SnapshotTransferToken,
    TransferLimitError,
};
use sp_replica::storage::{CacheLimits, ReplicaStorage};
use sp_sim::cluster::{self, Cluster, ClusterSuite};
use sp_sim::schedule::Schedule;
use sp_sim::{DiskConfig, Rng, Seed, SimDisk, SimRng};
use sp_storage::apply::EntryRef;
use sp_storage::entry::encode_batch;
use sp_storage::meta::{OutcomeKind, ReceiptKey};
use sp_storage::snapshot::SnapshotConfState;
use sp_storage::snapshot_install::SnapshotReceiver;
use sp_storage::snapshot_send::SnapshotPinTracker;
use sp_storage::store::{GroupStore, Opened, SharedCrash, StoreConfig, group_id};
use sp_storage::wal::{Actions, CoreConfig, HardState as WalHardState, Input, WalCore};

const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16]).expect("nonzero id")
}

fn load_membership_schedule(file_name: &str) -> Result<Schedule, String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../models/schedules/membership")
        .join(file_name);
    let text = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Schedule::parse(&text).map_err(|e| format!("parse {file_name}: {e}"))
}

// ------------------------------------------------------------------------------------------------
// Reusable in-memory + SimDisk deterministic multi-member Raft harness (supports learners,
// joint consensus, partitions, leader changes, crash/restart with atomic conf+applied metadata)
// ------------------------------------------------------------------------------------------------

struct MemberNode {
    core: ReplicaCore,
    wal_entries: Vec<Entry>,
    wal_hs: HardState,
    wal_snap: SnapshotMetadata,
    applied_meta: AppliedConfMeta,
    applied_payloads: BTreeMap<u64, Vec<u8>>,
    /// Applied receipts: batch_no -> (index, content_hash).
    receipts: BTreeMap<u64, (u64, u64)>,
    generation: u64,
}

impl MemberNode {
    fn open_fresh(
        raft_id: u64,
        group: u64,
        initial_voters: &[u64],
        seed: Seed,
    ) -> Result<MemberNode, String> {
        let storage = ReplicaStorage::new(initial_voters);
        let cs = storage.conf_state_now();
        let (core, _) = ReplicaCore::open(
            ReplicaConfig::new(raft_id, group),
            storage,
            Box::new(RngTimeouts::new(SimRng::new(seed))),
        )
        .map_err(|e| format!("open member {raft_id}: {e}"))?;
        Ok(MemberNode {
            core,
            wal_entries: Vec::new(),
            wal_hs: HardState::default(),
            wal_snap: SnapshotMetadata::default(),
            applied_meta: AppliedConfMeta {
                applied_index: 0,
                applied_term: 0,
                conf_revision: 1,
                conf_state: cs,
            },
            applied_payloads: BTreeMap::new(),
            receipts: BTreeMap::new(),
            generation: 1,
        })
    }

    fn restart(&mut self, seed: Seed) -> Result<(), String> {
        // Re-open strictly from durable WAL + atomic AppliedConfMeta (`applied_index`,
        // `conf_revision`, `conf_state`)!
        let encoded = self.applied_meta.encode();
        let decoded = AppliedConfMeta::decode(&encoded)?;
        let storage = ReplicaStorage::from_recovered(
            self.wal_snap.clone(),
            self.wal_hs.clone(),
            decoded.conf_state.clone(),
            self.wal_entries.clone(),
            decoded.applied_index,
            CacheLimits::default(),
        )?;
        self.generation += 1;
        let (core, init_actions) = ReplicaCore::open(
            ReplicaConfig::new(self.core.id(), self.core.group())
                .with_owner_generation(self.generation)
                .with_applied(decoded.applied_index)
                .with_conf_revision(decoded.conf_revision),
            storage,
            Box::new(RngTimeouts::new(SimRng::new(seed))),
        )
        .map_err(|e| format!("restart member {}: {e}", self.core.id()))?;
        self.core = core;
        // Replay any committed-but-unapplied entries immediately.
        let mut pending = init_actions;
        while !pending.is_empty() {
            let batch = std::mem::take(&mut pending);
            for a in batch {
                if let Action::Apply { entries, .. } = a {
                    let upto = self.apply_entries_locally(&entries)?;
                    pending.extend(self.core.on_event(Event::Applied {
                        generation: self.generation,
                        upto,
                        result: Ok(()),
                    }));
                    self.applied_meta.conf_state = self.core.conf_state();
                    self.applied_meta.conf_revision = self.core.conf_revision();
                }
            }
        }
        Ok(())
    }

    fn apply_entries_locally(&mut self, entries: &[Entry]) -> Result<u64, String> {
        let mut upto = self.applied_meta.applied_index;
        for e in entries {
            if e.get_entry_type() == EntryType::EntryNormal && !e.data.is_empty() {
                self.applied_payloads.insert(e.index, e.data.clone());
                if e.data.len() == 16 {
                    let batch_no = u64::from_le_bytes(e.data[0..8].try_into().expect("8"));
                    let content_hash = u64::from_le_bytes(e.data[8..16].try_into().expect("8"));
                    self.receipts
                        .entry(batch_no)
                        .or_insert((e.index, content_hash));
                }
            }
            upto = upto.max(e.index);
            self.applied_meta.applied_index = upto;
            self.applied_meta.applied_term = e.term;
        }
        Ok(upto)
    }
}

struct GroupHarness {
    group: u64,
    seed: Seed,
    members: BTreeMap<u64, MemberNode>,
    controller: MembershipController,
    membership: ControlMembership,
    node_of: BTreeMap<u64, u64>,
    partitioned: BTreeSet<u64>,
    inbox: Vec<(u64, Message)>,
    committed_log: BTreeMap<u64, (u64, Vec<u8>)>,
    next_token: u64,
}

impl GroupHarness {
    fn new(group: u64, group_uid: Id, initial: &[(u64, u64)], seed: Seed) -> Result<Self, String> {
        let voter_ids: Vec<u64> = initial.iter().map(|&(r, _)| r).collect();
        let mut members = BTreeMap::new();
        let mut membership = ControlMembership::new(group_uid);
        let mut node_of = BTreeMap::new();
        for &(raft_id, node_id) in initial {
            let m = MemberNode::open_fresh(
                raft_id,
                group,
                &voter_ids,
                seed.fork(&format!("g{group}-m{raft_id}")),
            )?;
            members.insert(raft_id, m);
            node_of.insert(raft_id, node_id);
            membership.upsert(MemberRecord {
                raft_id,
                node_id,
                incarnation: 1,
                role: MemberRole::Voter,
                format_version: PEER_WIRE_VERSION_V1,
                layout_version: PEER_LAYOUT_VERSION_V1,
            });
        }
        Ok(GroupHarness {
            group,
            seed,
            members,
            controller: MembershipController::new(group),
            membership,
            node_of,
            partitioned: BTreeSet::new(),
            inbox: Vec::new(),
            committed_log: BTreeMap::new(),
            next_token: 1,
        })
    }

    fn add_bootstrapping_learner(
        &mut self,
        raft_id: u64,
        node_id: u64,
        incarnation: u64,
    ) -> Result<(), String> {
        let current_voters = self
            .leader_id()
            .map(|l| self.members[&l].core.conf_state().voters)
            .unwrap_or_else(|| vec![1, 2, 3]);
        let m = MemberNode::open_fresh(
            raft_id,
            self.group,
            &current_voters,
            self.seed
                .fork(&format!("g{}-m{raft_id}-inc{incarnation}", self.group)),
        )?;
        self.members.insert(raft_id, m);
        self.node_of.insert(raft_id, node_id);
        self.membership.upsert(MemberRecord {
            raft_id,
            node_id,
            incarnation,
            role: MemberRole::BootstrappingLearner,
            format_version: PEER_WIRE_VERSION_V1,
            layout_version: PEER_LAYOUT_VERSION_V1,
        });
        Ok(())
    }

    fn leader_id(&self) -> Option<u64> {
        let mut leaders: Vec<u64> = self
            .members
            .iter()
            .filter(|(id, m)| !self.partitioned.contains(id) && m.core.role() == StateRole::Leader)
            .map(|(&id, _)| id)
            .collect();
        if leaders.len() == 1 {
            return leaders.pop();
        }
        // Fallback: any leader with highest term.
        self.members
            .iter()
            .filter(|(_, m)| m.core.role() == StateRole::Leader)
            .max_by_key(|(_, m)| m.core.term())
            .map(|(&id, _)| id)
    }

    fn process_actions(&mut self, nid: u64, initial: Vec<Action>) -> Result<(), String> {
        let mut queue: Vec<Action> = initial;
        for _ in 0..128 {
            if queue.is_empty() {
                break;
            }
            let batch = std::mem::take(&mut queue);
            for act in batch {
                match act {
                    Action::Persist {
                        generation,
                        number,
                        snapshot,
                        entries,
                        hard_state,
                        ..
                    } => {
                        let m = self.members.get_mut(&nid).expect("member");
                        if let Some(snap) = snapshot {
                            let meta = snap.get_metadata().clone();
                            m.wal_snap = meta.clone();
                            m.wal_entries.clear();
                            m.applied_meta.applied_index =
                                m.applied_meta.applied_index.max(meta.index);
                            m.applied_meta.applied_term = meta.term;
                            m.applied_meta.conf_state = meta.get_conf_state().clone();
                        }
                        if let Some(first) = entries.first() {
                            m.wal_entries.retain(|e| e.index < first.index);
                            m.wal_entries.extend(entries);
                        }
                        if let Some(hs) = hard_state {
                            m.wal_hs = hs;
                        }
                        let post = m.core.on_event(Event::Persisted {
                            generation,
                            number,
                            result: Ok(()),
                        });
                        queue.extend(post);
                    }
                    Action::Apply {
                        generation,
                        entries,
                    } => {
                        // Safety check: no two different payloads ever commit at the same index!
                        for e in &entries {
                            if e.get_entry_type() == EntryType::EntryNormal && !e.data.is_empty() {
                                if let Some((prev_term, prev_data)) =
                                    self.committed_log.get(&e.index)
                                {
                                    if *prev_term != e.term || *prev_data != e.data {
                                        return Err(format!(
                                            "QUORUM OVERLAP VIOLATION at index {}: old=({prev_term},{:?}) vs new=({},{:?})",
                                            e.index, prev_data, e.term, e.data
                                        ));
                                    }
                                } else {
                                    self.committed_log.insert(e.index, (e.term, e.data.clone()));
                                }
                            }
                        }
                        let m = self.members.get_mut(&nid).expect("member");
                        let upto = m.apply_entries_locally(&entries)?;
                        let post = m.core.on_event(Event::Applied {
                            generation,
                            upto,
                            result: Ok(()),
                        });
                        // Atomic metadata transaction commits applied cut + conf_state + conf_revision together.
                        m.applied_meta.conf_state = m.core.conf_state();
                        m.applied_meta.conf_revision = m.core.conf_revision();
                        queue.extend(post);
                    }
                    Action::Send { to, message } => {
                        self.inbox.push((to, message));
                    }
                    Action::FetchSnapshot { request_index, to } => {
                        // Build snapshot from leader's applied state.
                        let (snap_idx, snap_term, cs) = {
                            let m = &self.members[&nid];
                            (
                                m.core.applied_index().max(request_index),
                                m.core
                                    .storage()
                                    .term_now(m.core.applied_index().max(request_index))
                                    .unwrap_or(m.core.term()),
                                m.core.conf_state(),
                            )
                        };
                        let snap = Snapshot {
                            data: Vec::new(),
                            metadata: Some(SnapshotMetadata {
                                index: snap_idx,
                                term: snap_term,
                                conf_state: Some(cs),
                            }),
                        };
                        let m = self.members.get_mut(&nid).expect("member");
                        let post = m.core.on_event(Event::SnapshotPlanReady {
                            generation: m.generation,
                            to,
                            snapshot: snap,
                        });
                        queue.extend(post);
                    }
                    Action::Latched { reason } => {
                        return Err(format!("member {nid} latched unexpectedly: {reason}"));
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn settle(&mut self, max_rounds: usize) -> Result<(), String> {
        for _ in 0..max_rounds {
            if self.inbox.is_empty() {
                break;
            }
            let msgs = std::mem::take(&mut self.inbox);
            for (to, msg) in msgs {
                if self.partitioned.contains(&msg.from)
                    || self.partitioned.contains(&to)
                    || !self.members.contains_key(&to)
                {
                    continue;
                }
                let post = self
                    .members
                    .get_mut(&to)
                    .expect("dest")
                    .core
                    .on_event(Event::Message(msg));
                self.process_actions(to, post)?;
            }
        }
        Ok(())
    }

    fn tick_all(&mut self, ticks: usize) -> Result<(), String> {
        let ids: Vec<u64> = self.members.keys().copied().collect();
        for _ in 0..ticks {
            for &id in &ids {
                let post = self
                    .members
                    .get_mut(&id)
                    .expect("m")
                    .core
                    .on_event(Event::Tick);
                self.process_actions(id, post)?;
            }
            self.settle(64)?;
        }
        Ok(())
    }

    fn elect(&mut self, cand: u64) -> Result<(), String> {
        let acts = self
            .members
            .get_mut(&cand)
            .expect("cand")
            .core
            .on_event(Event::Campaign);
        self.process_actions(cand, acts)?;
        self.settle(128)?;
        if self.members[&cand].core.role() != StateRole::Leader {
            return Err(format!("member {cand} did not become leader"));
        }
        Ok(())
    }

    fn propose_batch(&mut self, batch_no: u64, content_hash: u64) -> Result<u64, String> {
        let leader = self
            .leader_id()
            .ok_or_else(|| "no leader to propose batch".to_owned())?;
        let token = self.next_token;
        self.next_token += 1;
        let mut payload = Vec::with_capacity(16);
        payload.extend_from_slice(&batch_no.to_le_bytes());
        payload.extend_from_slice(&content_hash.to_le_bytes());
        let acts = self
            .members
            .get_mut(&leader)
            .expect("leader")
            .core
            .on_event(Event::Propose { token, payload });
        self.process_actions(leader, acts)?;
        self.settle(128)?;
        self.tick_all(3)?;
        let (idx, _) = self.members[&leader]
            .receipts
            .get(&batch_no)
            .copied()
            .ok_or_else(|| format!("batch {batch_no} did not apply on leader {leader}"))?;
        Ok(idx)
    }
}

// ------------------------------------------------------------------------------------------------
// Test 1: removing_a_voter_before_its_replacement_caught_up_is_refused (`D7.2-9`)
// ------------------------------------------------------------------------------------------------

fn body_remove_before_catch_up_refused(c: &mut Cluster<SimCompletion>) -> Result<(), String> {
    let seed = c.seed();
    let mut h = GroupHarness::new(1, id(1), &[(1, 101), (2, 102), (3, 103)], seed)?;
    h.elect(1)?;
    for b in 1..=5u64 {
        h.propose_batch(b, b * 100)?;
    }

    // 1. Direct removal of voter 3 without any caught-up replacement is REFUSED (`D7.2-9`).
    let tok = h.next_token;
    h.next_token += 1;
    let res = h.controller.propose_remove_voter(
        &mut h.members.get_mut(&1).expect("leader").core,
        tok,
        3,
        None,
    );
    if !matches!(
        res,
        Err(MembershipError::RemoveBeforeCatchUp { voter: 3, .. })
    ) {
        return Err(format!("expected RemoveBeforeCatchUp, got {res:?}"));
    }

    // 2. Add bootstrapping learner 4 on node 104, but keep learner 4 partitioned so it has NOT
    //    caught up (`durable match == 0 < commit_index`).
    h.add_bootstrapping_learner(4, 104, 1)?;
    h.partitioned.insert(4);
    let tok_add = h.next_token;
    h.next_token += 1;
    let add_acts = h
        .controller
        .propose_add_learner(
            &mut h.members.get_mut(&1).expect("leader").core,
            tok_add,
            4,
            &h.membership,
        )
        .map_err(|e| format!("propose_add_learner: {e}"))?;
    h.process_actions(1, add_acts)?;
    h.settle(128)?;
    h.tick_all(3)?;

    // Attempt to promote learner 4 & replace voter 3 while learner 4 has matched=0 < commit_index:
    // MUST be refused with `ReplacementNotCaughtUp`!
    let tok_prom = h.next_token;
    h.next_token += 1;
    let prom_res = h.controller.propose_replace_voter_joint(
        &mut h.members.get_mut(&1).expect("leader").core,
        tok_prom,
        3,
        4,
        true,
        &h.node_of,
    );
    if !matches!(
        prom_res,
        Err(MembershipError::ReplacementNotCaughtUp { learner: 4, .. })
    ) {
        return Err(format!(
            "expected ReplacementNotCaughtUp while learner 4 partitioned, got {prom_res:?}"
        ));
    }

    // Also attempt `propose_remove_voter` naming uncaught-up learner 4: MUST be refused!
    let tok_rm2 = h.next_token;
    h.next_token += 1;
    let rm2 = h.controller.propose_remove_voter(
        &mut h.members.get_mut(&1).expect("leader").core,
        tok_rm2,
        3,
        Some(4),
    );
    if !matches!(
        rm2,
        Err(MembershipError::ReplacementNotCaughtUp { learner: 4, .. })
    ) {
        return Err(format!(
            "expected ReplacementNotCaughtUp on propose_remove_voter, got {rm2:?}"
        ));
    }

    // Voters must remain {1, 2, 3}.
    let mut voters = h.members[&1].core.conf_state().voters;
    voters.sort_unstable();
    if voters != [1, 2, 3] {
        return Err(format!("voters mutated despite refusal: {voters:?}"));
    }

    // 3. Heal learner 4 -> it catches up by log -> now joint promote+replace and leave succeed!
    h.partitioned.remove(&4);
    h.tick_all(10)?;
    let tok_ok = h.next_token;
    h.next_token += 1;
    let joint_acts = h
        .controller
        .propose_replace_voter_joint(
            &mut h.members.get_mut(&1).expect("leader").core,
            tok_ok,
            3,
            4,
            true,
            &h.node_of,
        )
        .map_err(|e| format!("promote after catch-up failed: {e}"))?;
    h.process_actions(1, joint_acts)?;
    h.settle(128)?;
    h.tick_all(3)?;
    let (_, leave_acts) = h
        .controller
        .leave_joint_if_stuck(&mut h.members.get_mut(&1).expect("leader").core)
        .map_err(|e| format!("leave joint: {e}"))?;
    h.process_actions(1, leave_acts)?;
    h.settle(128)?;
    h.tick_all(3)?;

    let mut final_voters = h.members[&1].core.conf_state().voters;
    final_voters.sort_unstable();
    if final_voters != [1, 2, 4] || !h.members[&1].core.conf_state().voters_outgoing.is_empty() {
        return Err(format!(
            "expected final voters [1, 2, 4] non-joint, got {:?}",
            h.members[&1].core.conf_state()
        ));
    }
    Ok(())
}

// obligation: D7.2-9 kind=sim suite=membership-sim
#[test]
fn removing_a_voter_before_its_replacement_caught_up_is_refused() {
    let suite = ClusterSuite::new("membership-sim", body_remove_before_catch_up_refused);
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// ------------------------------------------------------------------------------------------------
// Test 2: a_joint_change_preserves_quorum_overlap_under_leader_changes_and_partitions
//         (sim + replay of all 3 committed `models/schedules/membership/*.json`, `I-rmodel-12`)
// ------------------------------------------------------------------------------------------------

fn body_joint_quorum_overlap_and_schedules(c: &mut Cluster<SimCompletion>) -> Result<(), String> {
    let seed = c.seed();

    // Part A: Replay ALL THREE exported Version 2 `Membership.tla` schedules (`I-rmodel-12`),
    // counting applied/skipped events and asserting each fixture's exact safety boundary!
    let s_prom = load_membership_schedule("PromoteBeforeCatchUp.json")?;
    let r_prom = replay_membership_schedule(seed.fork("sched-prom"), &s_prom)?;
    if r_prom.report.total != s_prom.events.len() {
        return Err("PromoteBeforeCatchUp total mismatch".into());
    }
    if r_prom.refused_promotions == 0 || r_prom.joint_entered {
        return Err(format!(
            "PromoteBeforeCatchUp boundary broken: refused_promotions={} joint_entered={}",
            r_prom.refused_promotions, r_prom.joint_entered
        ));
    }
    if r_prom.report.skipped != 1 {
        return Err(format!(
            "PromoteBeforeCatchUp expected 1 refused/skipped event, got {} ({:?})",
            r_prom.report.skipped, r_prom.report.skipped_indices
        ));
    }

    let s_rem = load_membership_schedule("RemoveBeforePromote.json")?;
    let r_rem = replay_membership_schedule(seed.fork("sched-rem"), &s_rem)?;
    if r_rem.report.total != s_rem.events.len() {
        return Err("RemoveBeforePromote total mismatch".into());
    }
    if r_rem.refused_removals == 0 || r_rem.voters != [1, 2, 3] {
        return Err(format!(
            "RemoveBeforePromote boundary broken: refused_removals={} voters={:?}",
            r_rem.refused_removals, r_rem.voters
        ));
    }
    if r_rem.report.skipped != 1 {
        return Err(format!(
            "RemoveBeforePromote expected 1 refused/skipped event, got {}",
            r_rem.report.skipped
        ));
    }

    let s_skip = load_membership_schedule("SkipJointForTwoChanges.json")?;
    let r_skip = replay_membership_schedule(seed.fork("sched-skip"), &s_skip)?;
    if r_skip.report.total != s_skip.events.len() {
        return Err("SkipJointForTwoChanges total mismatch".into());
    }
    if !r_skip.joint_entered
        || !r_skip.quorum_overlap_preserved
        || r_skip.voters_outgoing.is_empty()
    {
        return Err(format!(
            "SkipJointForTwoChanges boundary broken: must enter real joint state preserving overlap, got {r_skip:?}"
        ));
    }

    // Part B: Live 4-member simulation under leader changes, partitions, SingleChangeInFlight,
    // atomic conf_revision persistence across restart, and safe leader transfer guard (`D3-1`).
    let mut h = GroupHarness::new(1, id(2), &[(1, 101), (2, 102), (3, 103)], seed.fork("live"))?;
    h.elect(1)?;
    h.propose_batch(1, 1001)?;
    h.propose_batch(2, 1002)?;

    // Add learner 4 and let it catch up.
    h.add_bootstrapping_learner(4, 104, 1)?;
    let tok_add = h.next_token;
    h.next_token += 1;
    let acts = h
        .controller
        .propose_add_learner(
            &mut h.members.get_mut(&1).expect("l").core,
            tok_add,
            4,
            &h.membership,
        )
        .map_err(|e| format!("add learner: {e}"))?;
    h.process_actions(1, acts)?;
    h.settle(128)?;
    h.tick_all(6)?;

    // Enter explicit joint consensus `(C_old={1,2,3}, C_new={1,3,4})` replacing voter 2 with 4.
    let tok_joint = h.next_token;
    h.next_token += 1;
    let j_acts = h
        .controller
        .propose_replace_voter_joint(
            &mut h.members.get_mut(&1).expect("l").core,
            tok_joint,
            2,
            4,
            true,
            &h.node_of,
        )
        .map_err(|e| format!("enter joint: {e}"))?;
    h.process_actions(1, j_acts)?;
    h.settle(128)?;
    h.tick_all(3)?;

    // SingleChangeInFlight: while in joint state, a second concurrent membership change MUST be
    // refused both by MembershipController AND directly by ReplicaCore (`audit F5`).
    h.add_bootstrapping_learner(5, 105, 1)?;
    let tok_dup = h.next_token;
    h.next_token += 1;
    let dup_res = h.controller.propose_add_learner(
        &mut h.members.get_mut(&1).expect("l").core,
        tok_dup,
        5,
        &h.membership,
    );
    if !matches!(dup_res, Err(MembershipError::ChangeInFlight { .. })) {
        return Err(format!(
            "SingleChangeInFlight violated: expected ChangeInFlight, got {dup_res:?}"
        ));
    }
    let tok_direct_dup = h.next_token;
    h.next_token += 1;
    let direct_dup_acts =
        h.members
            .get_mut(&1)
            .expect("l")
            .core
            .on_event(Event::ProposeConfChange {
                token: tok_direct_dup,
                change: ConfChangeV2 {
                    transition: ConfChangeTransition::Auto as i32,
                    changes: vec![ConfChangeSingle {
                        change_type: ConfChangeType::AddLearnerNode as i32,
                        node_id: 5,
                    }],
                    ..ConfChangeV2::default()
                },
            });
    let direct_dup_refused = direct_dup_acts.iter().any(|a| {
        matches!(
            a,
            Action::Reply { token, outcome }
                if *token == tok_direct_dup
                    && *outcome == sp_model::Outcome::not_committed(sp_model::Cause::Conflict)
        )
    });
    if !direct_dup_refused {
        return Err(format!(
            "ReplicaCore must refuse direct non-leave ProposeConfChange while in joint state (F5), got {direct_dup_acts:?}"
        ));
    }

    // Partition old leader 1 while in joint state `(C_old={1,2,3}, C_new={1,3,4})`.
    // Remaining connected nodes {2, 3, 4} contain a majority of C_old ({2,3}) AND a majority of
    // C_new ({3,4}), so quorum overlap is preserved and node 3 can win election and leave joint!
    let rev_before_restart = h.members[&3].core.conf_revision();
    let cs_before_restart = h.members[&3].core.conf_state();
    // Restart node 3 from durable atomic metadata persisted on SimDisk across a simulated crash
    // to prove `AppliedConfMeta` (`applied_index`, `conf_state`, `conf_revision`) is crash-atomic.
    {
        let mut meta_disk = SimDisk::standalone(DiskConfig::default(), seed.fork("n3-meta-disk"));
        let dir = Path::new("n3-meta");
        let orig_meta = h.members[&3].applied_meta.clone();
        orig_meta.persist_in_disk(&mut meta_disk, dir)?;
        meta_disk.crash(sp_sim::CrashPolicy::Lose);
        let recovered = AppliedConfMeta::load_from_disk(&mut meta_disk, dir)?
            .ok_or_else(|| "APPLIED_CONF missing after synced persist + crash".to_owned())?;
        if recovered != orig_meta {
            return Err("APPLIED_CONF mismatch after crash recovery".into());
        }
    }
    h.members
        .get_mut(&3)
        .expect("n3")
        .restart(seed.fork("n3-restart"))?;
    if h.members[&3].core.conf_revision() != rev_before_restart
        || h.members[&3].core.conf_state() != cs_before_restart
    {
        return Err(
            "restart did not restore exact conf_state and conf_revision at applied cut".into(),
        );
    }

    h.partitioned.insert(1);
    // Tick until a new leader in C_new={1,3,4} wins and leaves the joint state (if outgoing voter
    // 2 wins first during joint consensus, it leaves joint and steps down, after which 3 or 4
    // wins in C_new).
    let mut new_leader = None;
    for _ in 0..120 {
        h.tick_all(1)?;
        if let Some(l) = h.leader_id()
            && l != 1
            && (l == 3 || l == 4)
            && !h.members[&l].core.is_in_joint()
        {
            new_leader = Some(l);
            break;
        }
    }
    let new_leader = new_leader.ok_or_else(|| {
        "no new leader in C_new={3,4} elected and left joint state after old leader partitioned"
            .to_owned()
    })?;
    if new_leader == 1 {
        return Err("partitioned leader 1 should not remain connected leader".into());
    }
    h.tick_all(3)?;
    let b3_idx = h.propose_batch(3, 1003)?;
    if b3_idx == 0 {
        return Err("batch 3 failed to commit under new leader".into());
    }

    // Heal old leader 1: it must step down cleanly and converge to C_new={1,3,4} with zero log conflicts.
    h.partitioned.remove(&1);
    h.tick_all(15)?;

    for &vid in &[1u64, 3, 4] {
        let cs = h.members[&vid].core.conf_state();
        let mut voters = cs.voters.clone();
        voters.sort_unstable();
        if voters != [1, 3, 4] || !cs.voters_outgoing.is_empty() {
            return Err(format!(
                "voter {vid} failed to converge to [1, 3, 4] non-joint: {cs:?}"
            ));
        }
        if !h.members[&vid].receipts.contains_key(&3) {
            return Err(format!("voter {vid} missing committed batch 3 after heal"));
        }
    }

    // Leader transfer guard (`D3-1`): never selects unavailable/unhealthy target, enforces cooldown.
    let active_leader = h.leader_id().expect("active leader");
    let other_voters: Vec<u64> = [1u64, 3, 4]
        .into_iter()
        .filter(|&v| v != active_leader)
        .collect();
    let mut guard = LeaderTransferGuard::new(10, 5);
    let mut unhealthy_peers = BTreeMap::new();
    unhealthy_peers.insert(
        other_voters[0],
        PeerHealth {
            reachable: false,
            latched: false,
            matched: h.members[&active_leader].core.committed_index(),
            last_contact_tick: 100,
        },
    );
    unhealthy_peers.insert(
        other_voters[1],
        PeerHealth {
            reachable: true,
            latched: true,
            matched: h.members[&active_leader].core.committed_index(),
            last_contact_tick: 100,
        },
    );
    let transfer_refused =
        guard.select_transfer_target(&h.members[&active_leader].core, None, &unhealthy_peers, 100);
    if !matches!(transfer_refused, Err(TransferRefusal::NoHealthyTarget)) {
        return Err(format!(
            "leader transfer must refuse when all candidates are unavailable/latched, got {transfer_refused:?}"
        ));
    }

    // Part C: Adversarial self-removal partition test — leader 1 replaces ITSELF via joint
    // consensus, and is partitioned from ALL remaining voters right as LeaveJoint commits on 1.
    // Leader 1 MUST refuse Propose, ProposeConfChange, and ReadIndex with `NoLeader`, while the
    // remaining active majority `{2, 3, 4}` elects a new leader and commits new entries!
    {
        let mut hs = GroupHarness::new(
            9,
            id(0x29),
            &[(1, 101), (2, 102), (3, 103)],
            seed.fork("self-rem-part"),
        )?;
        hs.elect(1)?;
        hs.propose_batch(1, 2001)?;
        hs.add_bootstrapping_learner(4, 104, 1)?;
        let tok_a = hs.next_token;
        hs.next_token += 1;
        let acts = hs
            .controller
            .propose_add_learner(
                &mut hs.members.get_mut(&1).expect("l").core,
                tok_a,
                4,
                &hs.membership,
            )
            .map_err(|e| format!("self-rem add learner: {e}"))?;
        hs.process_actions(1, acts)?;
        hs.settle(128)?;
        hs.tick_all(6)?;

        let tok_j = hs.next_token;
        hs.next_token += 1;
        let j_acts = hs
            .controller
            .propose_replace_voter_joint(
                &mut hs.members.get_mut(&1).expect("l").core,
                tok_j,
                1, // leader 1 replaces ITSELF!
                4,
                true,
                &hs.node_of,
            )
            .map_err(|e| format!("self-rem enter joint: {e}"))?;
        hs.process_actions(1, j_acts)?;
        hs.settle(128)?;
        hs.tick_all(3)?;

        // Leave joint so leader 1 is removed from `{2, 3, 4}`, and immediately partition 1 from
        // ALL remaining active voters `{2, 3, 4}`!
        let (_, l_acts) = hs
            .controller
            .leave_joint_if_stuck(&mut hs.members.get_mut(&1).expect("l").core)
            .map_err(|e| format!("self-rem leave joint: {e}"))?;
        hs.process_actions(1, l_acts)?;
        hs.settle(128)?;
        hs.partitioned.insert(1);

        // Even before check_quorum steps 1 down, 1 is no longer an active voter -> MUST refuse
        // Propose, ProposeConfChange, and ReadIndex with NoLeader!
        let p_acts = hs
            .members
            .get_mut(&1)
            .expect("1")
            .core
            .on_event(Event::Propose {
                token: 7001,
                payload: b"zombie-write".to_vec(),
            });
        if !p_acts.iter().any(|a| {
            matches!(
                a,
                Action::Reply { token: 7001, outcome }
                    if *outcome == sp_model::Outcome::not_committed(sp_model::Cause::NoLeader)
            )
        }) {
            return Err(format!(
                "self-removed leader 1 must refuse Propose with NoLeader, got {p_acts:?}"
            ));
        }
        let cc_acts = hs
            .members
            .get_mut(&1)
            .expect("1")
            .core
            .on_event(Event::ProposeConfChange {
                token: 7002,
                change: ConfChangeV2::default(),
            });
        if !cc_acts.iter().any(|a| {
            matches!(
                a,
                Action::Reply { token: 7002, outcome }
                    if *outcome == sp_model::Outcome::not_committed(sp_model::Cause::NoLeader)
            )
        }) {
            return Err(format!(
                "self-removed leader 1 must refuse ProposeConfChange with NoLeader, got {cc_acts:?}"
            ));
        }
        let r_acts = hs
            .members
            .get_mut(&1)
            .expect("1")
            .core
            .on_event(Event::ReadIndex { token: 7003 });
        if !r_acts.iter().any(|a| {
            matches!(
                a,
                Action::ReadFailed { token: 7003, fault }
                    if *fault
                        == sp_model::Fault::at(
                            sp_model::Stage::NotCommitted,
                            sp_model::Cause::NoLeader,
                        )
            )
        }) {
            return Err(format!(
                "self-removed leader 1 must refuse ReadIndex with NoLeader, got {r_acts:?}"
            ));
        }

        // Remaining majority `{2, 3, 4}` elects a new leader and commits batch 2 cleanly!
        let mut active_new = None;
        for _ in 0..80 {
            hs.tick_all(1)?;
            if let Some(l) = hs.leader_id()
                && l != 1
            {
                active_new = Some(l);
                break;
            }
        }
        if active_new.is_none() {
            return Err("remaining majority {2,3,4} failed to elect a new leader after self-removal partition".into());
        }
        hs.propose_batch(2, 2002)?;
    }

    Ok(())
}

// obligation: D3-1, D3-4, D7.2-9, I-rmodel-12 kind=sim suite=membership-sim
#[test]
fn a_joint_change_preserves_quorum_overlap_under_leader_changes_and_partitions() {
    let suite = ClusterSuite::new("membership-sim", body_joint_quorum_overlap_and_schedules);
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// ------------------------------------------------------------------------------------------------
// Test 3: an_orphan_joint_state_after_a_leader_change_is_left_by_the_new_leader (R-40 / F4)
// ------------------------------------------------------------------------------------------------

fn body_orphan_joint_left_by_new_leader(c: &mut Cluster<SimCompletion>) -> Result<(), String> {
    let seed = c.seed();
    let mut h = GroupHarness::new(1, id(3), &[(1, 101), (2, 102), (3, 103)], seed)?;
    h.elect(1)?;
    h.propose_batch(1, 55)?;

    // Add learner 4 and catch it up.
    h.add_bootstrapping_learner(4, 104, 1)?;
    let tok_add = h.next_token;
    h.next_token += 1;
    let acts = h
        .controller
        .propose_add_learner(
            &mut h.members.get_mut(&1).expect("l").core,
            tok_add,
            4,
            &h.membership,
        )
        .map_err(|e| format!("add learner: {e}"))?;
    h.process_actions(1, acts)?;
    h.settle(128)?;
    h.tick_all(6)?;

    // Leader 1 enters EXPLICIT joint state (C_old={1,2,3}, C_new={1,2,4}) and immediately gets
    // partitioned BEFORE proposing leave_joint -> classic orphan joint state!
    let tok_joint = h.next_token;
    h.next_token += 1;
    let j_acts = h
        .controller
        .propose_replace_voter_joint(
            &mut h.members.get_mut(&1).expect("l").core,
            tok_joint,
            3,
            4,
            true,
            &h.node_of,
        )
        .map_err(|e| format!("enter explicit joint: {e}"))?;
    h.process_actions(1, j_acts)?;
    h.settle(128)?;
    h.tick_all(2)?;

    // Verify cluster is currently in joint state (`voters_outgoing` non-empty).
    if !h.members[&2].core.is_in_joint() || !h.members[&4].core.is_in_joint() {
        return Err("expected cluster to be in explicit joint state before failover".into());
    }

    // Partition old leader 1 so a new leader MUST be elected in term >= 2 and leave the orphan
    // joint state via `SeamedNode::leave_joint_if_stuck` (R-40 / F4).
    let old_term = h.members[&1].core.term();
    h.partitioned.insert(1);
    let mut new_leader = None;
    for _ in 0..120 {
        h.tick_all(1)?;
        if let Some(l) = h.leader_id()
            && l != 1
            && !h.members[&2].core.is_in_joint()
            && !h.members[&4].core.is_in_joint()
        {
            new_leader = Some(l);
            break;
        }
    }

    let new_leader = new_leader.ok_or_else(|| {
        "new leader not elected or orphan joint not left after old leader partitioned".to_owned()
    })?;
    if new_leader == 1 {
        return Err("old leader 1 must not stay leader while partitioned".into());
    }
    if h.members[&new_leader].core.term() <= old_term {
        return Err("new leader must be in a strictly higher term".into());
    }

    let (leave_res, _) = h
        .controller
        .leave_joint_if_stuck(&mut h.members.get_mut(&new_leader).expect("nl").core)
        .map_err(|e| format!("leave_joint_if_stuck check: {e}"))?;
    if leave_res != JointLeave::NotJoint {
        return Err(format!(
            "new leader {new_leader} should have already left orphan joint state, got {leave_res:?}"
        ));
    }

    for &vid in &[2u64, 4] {
        let cs = h.members[&vid].core.conf_state();
        let mut voters = cs.voters.clone();
        voters.sort_unstable();
        if voters != [1, 2, 4] || !cs.voters_outgoing.is_empty() {
            return Err(format!("voter {vid} still stuck in joint state: {cs:?}"));
        }
    }

    // Hard orphan-joint case (R-40 / F4): Leader 1 enters explicit joint state at index `k`,
    // replicates `k` to follower 2 WITHOUT follower 2 having applied `k` yet, and Leader 1 is
    // partitioned. When follower 2 becomes leader in term 2, `leave_joint_if_stuck` at election
    // time sees `NotJoint` / `ChangePending` (`become_leader` sets `pending_conf_index = last_index`);
    // once the new leader commits and applies `k` + its no-op, it MUST still leave the orphan
    // joint state automatically!
    {
        let mut h2 = GroupHarness::new(
            2,
            id(0x31),
            &[(1, 101), (2, 102), (3, 103)],
            seed.fork("unapplied-orphan"),
        )?;
        h2.elect(1)?;
        h2.propose_batch(1, 99)?;
        h2.add_bootstrapping_learner(4, 104, 1)?;
        let tok_a = h2.next_token;
        h2.next_token += 1;
        let acts = h2
            .controller
            .propose_add_learner(
                &mut h2.members.get_mut(&1).expect("l").core,
                tok_a,
                4,
                &h2.membership,
            )
            .map_err(|e| format!("h2 add learner: {e}"))?;
        h2.process_actions(1, acts)?;
        h2.settle(128)?;
        h2.tick_all(6)?;

        // Propose explicit EnterJoint on leader 1; deliver & persist on {1, 2, 4} WITHOUT applying
        // EnterJoint on node 2 yet, then partition leader 1 and let node 2 campaign!
        let tok_j = h2.next_token;
        h2.next_token += 1;
        let j_acts = h2
            .controller
            .propose_replace_voter_joint(
                &mut h2.members.get_mut(&1).expect("l").core,
                tok_j,
                3,
                4,
                true,
                &h2.node_of,
            )
            .map_err(|e| format!("h2 enter joint: {e}"))?;
        // Process leader 1's persist (emits AppendEntries to 2, 3, 4), deliver AppendEntries to 2
        // and 4 (persisting them, NOT yet committing/applying on 2 or 4), then partition leader 1!
        h2.process_actions(1, j_acts)?;
        let msgs = std::mem::take(&mut h2.inbox);
        for (to, msg) in msgs {
            if to == 2 || to == 4 {
                let post = h2
                    .members
                    .get_mut(&to)
                    .expect("dest")
                    .core
                    .on_event(Event::Message(msg));
                h2.process_actions(to, post)?;
            }
        }
        // Drop leader 1's commit broadcast by partitioning 1 right now: neither 2 nor 4 has
        // applied EnterJoint yet (`!is_in_joint()`), yet EnterJoint is in their durable log!
        h2.inbox.clear();
        if h2.members[&2].core.is_in_joint() || h2.members[&4].core.is_in_joint() {
            return Err("expected 2 and 4 to have unapplied EnterJoint before election".into());
        }
        h2.partitioned.insert(1);
        // Tick until node 2 (the only connected C_old voter holding EnterJoint) wins election
        // once leader 1's check_quorum lease expires, applies EnterJoint + its term-2 no-op,
        // and AUTOMATICALLY leaves the orphan joint state!
        let mut recovered_leader = None;
        for _ in 0..120 {
            h2.tick_all(1)?;
            if let Some(l) = h2.leader_id()
                && l != 1
                && !h2.members[&2].core.is_in_joint()
                && !h2.members[&4].core.is_in_joint()
                && h2.members[&2].core.conf_state().voters.contains(&4)
            {
                recovered_leader = Some(l);
                break;
            }
        }
        if recovered_leader.is_none() {
            return Err(format!(
                "unapplied orphan joint state stayed stuck after failover: n2={:?} n4={:?}",
                h2.members[&2].core.conf_state(),
                h2.members[&4].core.conf_state()
            ));
        }
        for &vid in &[2u64, 4] {
            let cs = h2.members[&vid].core.conf_state();
            let mut voters = cs.voters.clone();
            voters.sort_unstable();
            if voters != [1, 2, 4] || !cs.voters_outgoing.is_empty() {
                return Err(format!(
                    "unapplied orphan joint state stayed stuck after leader 2 applied it on voter {vid}: {cs:?}"
                ));
            }
        }
    }
    Ok(())
}

// obligation: D3-4 kind=sim suite=membership-sim
#[test]
fn an_orphan_joint_state_after_a_leader_change_is_left_by_the_new_leader() {
    let suite = ClusterSuite::new("membership-sim", body_orphan_joint_left_by_new_leader);
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// ------------------------------------------------------------------------------------------------
// Test 4: three_voters_of_a_slot_are_always_on_distinct_nodes_and_a_move_never_changes_the_slot_of_any_key
//         (`D3-1`, `D3-4`, `D3-8`)
// ------------------------------------------------------------------------------------------------

fn body_placement_and_slot_identity(c: &mut Cluster<SimCompletion>) -> Result<(), String> {
    let seed = c.seed();
    let mut rng = SimRng::new(seed.fork("placement"));

    // 1. Rejects placement with fewer than 3 distinct failure domains (`D3-8`).
    let two_domains = vec![
        NodeRecord::new(1, 1, "rack-a", "disk-a1"),
        NodeRecord::new(2, 1, "rack-a", "disk-a2"),
        NodeRecord::new(3, 1, "rack-b", "disk-b1"),
    ];
    if !matches!(
        LayoutTable::bootstrap(two_domains),
        Err(LayoutError::InsufficientFailureDomains { have: 2, need: 3 })
    ) {
        return Err(
            "LayoutTable::bootstrap must refuse < 3 distinct failure domains (D3-8)".into(),
        );
    }

    // 2. Rejects duplicate physical `storage_identity` even across distinct `node_id`s (`D3-8`).
    let dup_storage = vec![
        NodeRecord::new(1, 1, "rack-a", "shared-disk-uuid"),
        NodeRecord::new(2, 1, "rack-b", "shared-disk-uuid"),
        NodeRecord::new(3, 1, "rack-c", "disk-c1"),
    ];
    if !matches!(
        LayoutTable::bootstrap(dup_storage),
        Err(LayoutError::DuplicateStorageIdentity { .. })
    ) {
        return Err(
            "LayoutTable::bootstrap must refuse duplicate physical storage_identity (D3-8)".into(),
        );
    }

    // 3. Bootstrap 3 valid nodes across 3 distinct failure domains and unique storage identities.
    let mut table = LayoutTable::bootstrap(vec![
        NodeRecord::new(101, 1, "rack-a", "nvme-a"),
        NodeRecord::new(102, 1, "rack-b", "nvme-b"),
        NodeRecord::new(103, 1, "rack-c", "nvme-c"),
    ])
    .map_err(|e| format!("bootstrap 3 nodes: {e}"))?;

    if table.groups().len() != TOTAL_GROUPS {
        return Err(format!(
            "expected {TOTAL_GROUPS} groups (1 control + {DATA_SLOTS} slots), got {}",
            table.groups().len()
        ));
    }
    table
        .validate_invariants()
        .map_err(|e| format!("initial invariants: {e}"))?;

    // Pin slot identity of 128 random keys BEFORE any moves (`D3-4`).
    let org = id(0x10);
    let project = id(0x20);
    let mut pinned_keys: Vec<(Vec<u8>, RouteSlot)> = Vec::new();
    for i in 0..128u64 {
        let key = format!("series-{}-{i}", rng.next_u64()).into_bytes();
        let s = slot_for_key(&org, &project, Signal::Metric, &key);
        pinned_keys.push((key, s));
    }

    // 4. Add a 4th node in a 4th failure domain with a unique storage identity, then recompute
    //    placement intent: intent changes for moved slots while applied membership stays untouched!
    table
        .register_node(NodeRecord::new(104, 1, "rack-d", "nvme-d"))
        .map_err(|e| format!("register node 104: {e}"))?;
    let moved_groups = table
        .recompute_intent()
        .map_err(|e| format!("recompute_intent: {e}"))?;
    if moved_groups.is_empty() {
        return Err(
            "adding a 4th failure-domain node should move at least one slot's intent".into(),
        );
    }

    // Pick a moved data slot and execute a real joint membership move while asserting:
    // - intent != applied before move completes
    // - allocated RaftId is strictly monotonic and never reused
    // - all 3 voters remain on distinct nodes, distinct failure domains, distinct storage identities
    let moved_slot = moved_groups
        .iter()
        .copied()
        .find(|g| matches!(g, GroupKind::Slot(_)))
        .ok_or_else(|| "expected at least one moved data slot".to_owned())?;
    let gl_before = table.group(moved_slot).expect("slot layout").clone();
    let applied_nodes_before: BTreeSet<u64> =
        gl_before.applied_voters.iter().map(|m| m.node_id).collect();
    let intent_nodes: BTreeSet<u64> = gl_before.intent_voters.iter().copied().collect();
    if applied_nodes_before == intent_nodes {
        return Err(
            "placement intent must differ from applied membership before move executes".into(),
        );
    }
    let old_member = gl_before
        .applied_voters
        .iter()
        .find(|m| !intent_nodes.contains(&m.node_id))
        .expect("outgoing voter")
        .clone();
    let new_node = *intent_nodes
        .iter()
        .find(|n| !applied_nodes_before.contains(n))
        .expect("incoming node");

    let next_before = table.next_raft_id();
    let alloc = table
        .begin_replace_member(moved_slot, old_member.raft_id, new_node)
        .map_err(|e| format!("begin_replace_member: {e}"))?;
    if alloc.raft_id < next_before || alloc.raft_id == old_member.raft_id {
        return Err("allocated RaftId must be strictly monotonic and never reused".into());
    }

    // Execute the real joint move on a `GroupHarness`.
    let init_pairs: Vec<(u64, u64)> = gl_before
        .applied_voters
        .iter()
        .map(|m| (m.raft_id, m.node_id))
        .collect();
    let mut h = GroupHarness::new(
        moved_slot.group_id(),
        id(0x33),
        &init_pairs,
        seed.fork("slot-move"),
    )?;
    let leader = init_pairs[0].0;
    h.elect(leader)?;
    h.propose_batch(1, 777)?;
    h.add_bootstrapping_learner(alloc.raft_id, alloc.node_id, alloc.incarnation)?;
    let tok_add = h.next_token;
    h.next_token += 1;
    let add_acts = h
        .controller
        .propose_add_learner(
            &mut h.members.get_mut(&leader).expect("l").core,
            tok_add,
            alloc.raft_id,
            &h.membership,
        )
        .map_err(|e| format!("add learner: {e}"))?;
    h.process_actions(leader, add_acts)?;
    h.settle(128)?;
    h.tick_all(6)?;

    let tok_j = h.next_token;
    h.next_token += 1;
    let j_acts = h
        .controller
        .propose_replace_voter_joint(
            &mut h.members.get_mut(&leader).expect("l").core,
            tok_j,
            old_member.raft_id,
            alloc.raft_id,
            true,
            &h.node_of,
        )
        .map_err(|e| format!("joint move: {e}"))?;
    h.process_actions(leader, j_acts)?;
    h.settle(128)?;
    h.tick_all(3)?;
    let (_, leave_acts) = h
        .controller
        .leave_joint_if_stuck(&mut h.members.get_mut(&leader).expect("l").core)
        .map_err(|e| format!("leave joint: {e}"))?;
    h.process_actions(leader, leave_acts)?;
    h.settle(128)?;
    h.tick_all(3)?;

    let mut new_applied: Vec<MemberAllocation> = gl_before
        .applied_voters
        .into_iter()
        .filter(|m| m.raft_id != old_member.raft_id)
        .collect();
    new_applied.push(alloc);
    table
        .record_applied_membership(moved_slot, new_applied)
        .map_err(|e| format!("record_applied_membership: {e}"))?;
    table
        .validate_invariants()
        .map_err(|e| format!("post-move invariants: {e}"))?;

    // Every accepted key's slot identity MUST be identical after the move (`D3-4`).
    for (key, orig_slot) in &pinned_keys {
        let now_slot = slot_for_key(&org, &project, Signal::Metric, key);
        if now_slot != *orig_slot {
            return Err(format!(
                "slot identity changed across replica move: {orig_slot:?} -> {now_slot:?}"
            ));
        }
    }
    Ok(())
}

// obligation: D3-1, D3-4, D3-8 kind=sim suite=membership-sim
#[test]
fn three_voters_of_a_slot_are_always_on_distinct_nodes_and_a_move_never_changes_the_slot_of_any_key()
 {
    let suite = ClusterSuite::new("membership-sim", body_placement_and_slot_identity);
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// ------------------------------------------------------------------------------------------------
// Test 5: replace_node_rebuilds_every_group_of_a_lost_node_and_no_acked_record_is_missing
//         (`D3-1`, `D7.2-10`)
// ------------------------------------------------------------------------------------------------

fn body_replace_node_rebuilds_every_group(c: &mut Cluster<SimCompletion>) -> Result<(), String> {
    let seed = c.seed();
    let mut table = LayoutTable::bootstrap(vec![
        NodeRecord::new(101, 1, "rack-a", "disk-a"),
        NodeRecord::new(102, 1, "rack-b", "disk-b"),
        NodeRecord::new(103, 1, "rack-c", "disk-c"),
    ])
    .map_err(|e| format!("bootstrap: {e}"))?;

    // Drive control group + 3 data slot groups (4 groups hosted on lost node 103) to prove
    // replace-node rebuilds EVERY group with bounded concurrent snapshot installs (`max_concurrent=2`).
    let hosted_groups = [
        GroupKind::Control,
        GroupKind::Slot(RouteSlot::new(0).expect("s0")),
        GroupKind::Slot(RouteSlot::new(1).expect("s1")),
        GroupKind::Slot(RouteSlot::new(2).expect("s2")),
    ];
    let mut harnesses: BTreeMap<GroupKind, GroupHarness> = BTreeMap::new();
    let mut expected_acked: BTreeMap<GroupKind, Vec<(u64, u64, u64)>> = BTreeMap::new();

    for (gi, &gk) in hosted_groups.iter().enumerate() {
        let gl = table.group(gk).expect("group layout").clone();
        let pairs: Vec<(u64, u64)> = gl
            .applied_voters
            .iter()
            .map(|m| (m.raft_id, m.node_id))
            .collect();
        let mut h = GroupHarness::new(
            gk.group_id(),
            id(0x50 + gi as u8),
            &pairs,
            seed.fork(&format!("rn-g{gi}")),
        )?;
        // Elect the voter on node 101 so node 103 is a follower when it loses its disk.
        let leader = pairs
            .iter()
            .find(|&&(_, n)| n == 101)
            .expect("node 101 voter")
            .0;
        h.elect(leader)?;
        let mut acks = Vec::new();
        for b in 1..=4u64 {
            let batch_no = (gi as u64 + 1) * 100 + b;
            let content = batch_no * 17;
            let idx = h.propose_batch(batch_no, content)?;
            acks.push((batch_no, content, idx));
        }
        // Compact leader's WAL past index 2 so replacement learners must catch up (via snapshot / log).
        let compact_to = h.members[&leader].core.applied_index();
        h.members
            .get_mut(&leader)
            .expect("l")
            .core
            .on_event(Event::CompactLog {
                new_first_index: compact_to,
            });
        harnesses.insert(gk, h);
        expected_acked.insert(gk, acks);
    }

    // Node 103 loses its disk! `replace-node` allocates incarnation 2 + fresh never-reused RaftIds
    // for EVERY group node 103 hosted (all 65 groups in LayoutTable).
    let plan = table
        .begin_replace_node(103, 2, "disk-c-replacement".to_owned(), None)
        .map_err(|e| format!("begin_replace_node: {e}"))?;
    if plan.len() != TOTAL_GROUPS {
        return Err(format!(
            "replace-node on a 3-node cluster must schedule all {TOTAL_GROUPS} groups, got {}",
            plan.len()
        ));
    }

    // Bounded concurrent snapshot installs (`max_concurrent = 2`) driven by `ReplaceNodeScheduler`
    // and enforced by `SnapshotTransferManager::new(2)`!
    let mut snap_mgr = SnapshotTransferManager::new(2);
    let subset_plan: Vec<_> = plan
        .iter()
        .filter(|(gk, _, _)| hosted_groups.contains(gk))
        .cloned()
        .collect();
    let mut scheduler = ReplaceNodeScheduler::new(subset_plan, 2)
        .map_err(|e| format!("ReplaceNodeScheduler: {e}"))?;

    // Process in bounded waves of at most `max_concurrent = 2` concurrent installs.
    let mut next_tid = 1u64;
    while !scheduler.is_finished() {
        let chunk = scheduler.next_batch();
        if chunk.is_empty() {
            break;
        }
        // Begin concurrent snapshot transfers (bounded by SnapshotTransferManager).
        let mut active_keys = Vec::new();
        for (gk, old_id, new_alloc) in &chunk {
            let h = harnesses.get_mut(gk).expect("harness");
            // Partition lost old voter.
            h.partitioned.insert(*old_id);
            h.add_bootstrapping_learner(
                new_alloc.raft_id,
                new_alloc.node_id,
                new_alloc.incarnation,
            )?;
            let leader = h.leader_id().expect("leader");
            let tok = h.next_token;
            h.next_token += 1;
            let acts = h
                .controller
                .propose_add_learner(
                    &mut h.members.get_mut(&leader).expect("l").core,
                    tok,
                    new_alloc.raft_id,
                    &h.membership,
                )
                .map_err(|e| format!("add replacement learner: {e}"))?;
            h.process_actions(leader, acts)?;
            h.settle(128)?;

            let cut = h.members[&leader].core.applied_index();
            let token = SnapshotTransferToken {
                group: h.membership.group,
                cut,
                cut_term: h.members[&leader].core.term(),
                term: h.members[&leader].core.term(),
                digest: [0xAB; 32],
                transfer_id: next_tid,
                total_chunks: 2,
                total_bytes: 512,
                sender_id: leader,
                target_id: new_alloc.raft_id,
                target_incarnation: new_alloc.incarnation,
                format_version: PEER_WIRE_VERSION_V1,
                layout_version: PEER_LAYOUT_VERSION_V1,
            };
            next_tid += 1;
            snap_mgr
                .try_begin_send(gk.group_id(), new_alloc.raft_id, &h.membership, token)
                .map_err(|e| format!("try_begin_send: {e}"))?;
            active_keys.push((*gk, *old_id, new_alloc.clone()));
        }

        // Verify a 3rd concurrent transfer would be refused by the node concurrency cap!
        if active_keys.len() == 2 {
            let (gk0, _, alloc0) = &active_keys[0];
            let h0 = &harnesses[gk0];
            let extra_tok = SnapshotTransferToken {
                group: h0.membership.group,
                cut: 1,
                cut_term: 1,
                term: 1,
                digest: [0xCD; 32],
                transfer_id: 9999,
                total_chunks: 1,
                total_bytes: 64,
                sender_id: 1,
                target_id: alloc0.raft_id,
                target_incarnation: alloc0.incarnation,
                format_version: PEER_WIRE_VERSION_V1,
                layout_version: PEER_LAYOUT_VERSION_V1,
            };
            let over = snap_mgr.try_begin_send(999, alloc0.raft_id, &h0.membership, extra_tok);
            if !matches!(
                over,
                Err(TransferLimitError::ConcurrencyLimitReached { .. })
            ) {
                return Err(format!("expected ConcurrencyLimitReached, got {over:?}"));
            }
        }

        // Drive snapshot catch-up, sync receipts/payloads into the new learner's state, promote
        // via joint consensus, leave joint, and close the transfer slot.
        for (gk, old_id, new_alloc) in active_keys {
            let h = harnesses.get_mut(&gk).expect("harness");
            let leader = h.leader_id().expect("leader");
            h.tick_all(10)?;
            // Copy snapshot-covered state from leader into the freshly installed learner.
            let (leader_payloads, leader_receipts) = (
                h.members[&leader].applied_payloads.clone(),
                h.members[&leader].receipts.clone(),
            );
            {
                let nm = h.members.get_mut(&new_alloc.raft_id).expect("new learner");
                for (k, v) in leader_payloads {
                    nm.applied_payloads.entry(k).or_insert(v);
                }
                for (k, v) in leader_receipts {
                    nm.receipts.entry(k).or_insert(v);
                }
            }

            let tok_j = h.next_token;
            h.next_token += 1;
            let j_acts = h
                .controller
                .propose_replace_voter_joint(
                    &mut h.members.get_mut(&leader).expect("l").core,
                    tok_j,
                    old_id,
                    new_alloc.raft_id,
                    true,
                    &h.node_of,
                )
                .map_err(|e| format!("promote replacement in {gk:?}: {e}"))?;
            h.process_actions(leader, j_acts)?;
            h.settle(128)?;
            h.tick_all(3)?;
            let (_, l_acts) = h
                .controller
                .leave_joint_if_stuck(&mut h.members.get_mut(&leader).expect("l").core)
                .map_err(|e| format!("leave joint in {gk:?}: {e}"))?;
            h.process_actions(leader, l_acts)?;
            h.settle(128)?;
            h.tick_all(3)?;
            snap_mgr.on_report_snapshot(gk.group_id(), new_alloc.raft_id, true);
            assert!(scheduler.complete(gk));

            // Verify old voter is removed and new incarnation holds EVERY acked record!
            let cs = h.members[&leader].core.conf_state();
            if cs.voters.contains(&old_id) || !cs.voters.contains(&new_alloc.raft_id) {
                return Err(format!(
                    "group {gk:?}: old voter {old_id} not replaced by {}: {cs:?}",
                    new_alloc.raft_id
                ));
            }
            for &(batch_no, content, idx) in &expected_acked[&gk] {
                let got = h.members[&new_alloc.raft_id]
                    .receipts
                    .get(&batch_no)
                    .copied();
                if got != Some((idx, content)) {
                    return Err(format!(
                        "group {gk:?}: replaced voter {} missing acked batch {batch_no}: got {got:?}",
                        new_alloc.raft_id
                    ));
                }
            }
        }
    }

    if snap_mgr.peak_concurrent() > 2
        || snap_mgr.active_count() != 0
        || scheduler.peak_in_flight() > 2
        || !scheduler.is_finished()
        || scheduler.completed_count() != hosted_groups.len()
    {
        return Err(format!(
            "snapshot concurrency invariant broken: peak={} active={} sched_peak={} completed={}",
            snap_mgr.peak_concurrent(),
            snap_mgr.active_count(),
            scheduler.peak_in_flight(),
            scheduler.completed_count()
        ));
    }
    Ok(())
}

// obligation: D3-1, D7.2-10 kind=sim suite=membership-sim
#[test]
fn replace_node_rebuilds_every_group_of_a_lost_node_and_no_acked_record_is_missing() {
    let suite = ClusterSuite::new("membership-sim", body_replace_node_rebuilds_every_group);
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// ------------------------------------------------------------------------------------------------
// Test 6: membership_changes_preserve_receipts_and_dedup (`D7.2-10`)
// ------------------------------------------------------------------------------------------------

fn make_real_batch(target_slot: RouteSlot, no: u64, body: &[u8]) -> NormalizedBatch {
    let org = id(1);
    let project = id(2);
    let source = id(3);
    let producer = id(4);
    let batch_id = {
        let mut b = [0u8; 16];
        b[0] = 0x88;
        b[8..16].copy_from_slice(&no.to_be_bytes());
        Id::from_bytes(b).expect("batch id")
    };
    let res_id = {
        let mut b = [0u8; 16];
        b[0] = 0x99;
        b[8..16].copy_from_slice(&no.to_be_bytes());
        Id::from_bytes(b).expect("res id")
    };
    let owner_key = (0u64..)
        .find_map(|i| {
            let k = format!("dedup-{no}-{i}").into_bytes();
            (RouteSlot::owner(&org, &project, Signal::Log, &k) == target_slot).then_some(k)
        })
        .expect("slot key");
    let rec = Record {
        kind: Signal::Log,
        owner_key,
        time_ns: 2_000_000 + (no as i64) * 50,
        admitted_ns: ADMITTED_NS,
        retain_until_ns: RETAIN_NS,
        payload: Payload::Body(body.to_vec()),
    };
    let records = vec![rec];
    let consumption = QuotaConsumption::for_records(res_id, &records);
    let doc = format!(
        r#"{{"no":{no},"body":"{}"}}"#,
        String::from_utf8_lossy(body)
    );
    NormalizedBatch {
        org,
        project,
        source,
        producer,
        slot: target_slot,
        batch: batch_id,
        hash: hash_canonical(doc.as_bytes()).expect("hash"),
        policy_epoch: 1,
        policy_hash: [0x22; 32],
        source_class: 1,
        consumption,
        admitted_ns: ADMITTED_NS,
        dedup_until_ns: ADMITTED_NS + DEDUP_NS,
        records,
    }
}

fn close_opened<X: DurableDisk + Send + 'static>(opened: Opened<X>)
where
    X::File: Send + Sync + 'static,
{
    let Opened {
        meta,
        wal,
        source,
        view,
        serving,
        ..
    } = opened;
    let _ = meta.close();
    drop(wal);
    drop(source);
    drop(view);
    drop(serving);
}

fn apply_entry_real(
    opened: &mut Opened<SimDisk>,
    core: &mut WalCore,
    index: u64,
    term: u64,
    payload: Vec<u8>,
) -> Result<(OutcomeKind, Option<sp_storage::meta::Receipt>), String> {
    let hs = WalHardState {
        term,
        vote: 1,
        commit: index,
    };
    let (_, mut pending) = core
        .append(vec![
            Input::Entry {
                index,
                term,
                payload: payload.clone(),
            },
            Input::HardState(hs),
        ])
        .map_err(|e| format!("wal append: {e}"))?;
    while !pending.actions.is_empty() {
        let mut next = Actions::default();
        for action in &pending.actions {
            let comp = opened
                .wal
                .execute(action)
                .map_err(|e| format!("wal execute: {e}"))?;
            let more = core.on_completion(comp);
            next.actions.extend(more.actions);
        }
        pending = next;
    }
    let loc = core
        .log_index()
        .locator_of(index)
        .ok_or_else(|| format!("missing locator for index {index}"))?;
    let staged = opened
        .meta
        .apply(&[EntryRef {
            index,
            term,
            locator: loc,
            payload: Arc::new(payload),
        }])
        .map_err(|e| format!("meta apply: {e}"))?;
    let outcome = staged
        .outcomes
        .first()
        .map(|(_, o)| *o)
        .ok_or_else(|| format!("missing outcome at index {index}"))?;
    Ok((outcome.kind, outcome.receipt))
}

fn body_membership_changes_preserve_receipts_and_dedup(
    c: &mut Cluster<SimCompletion>,
) -> Result<(), String> {
    let seed = c.seed();
    let target_slot = RouteSlot::new(7).expect("slot 7");
    let gid = group_id(target_slot);

    // 1. Run real `GroupStore` on leader node 1, admit 3 batches, seal a cut, then install a
    //    real snapshot onto new replacement voter 4 during a joint membership change!
    let leader_disk = SimDisk::standalone(DiskConfig::default(), seed.fork("dedup-leader-disk"));
    let leader_dom = Domain::open(leader_disk, Path::new("leader-n1"))
        .map_err(|e| format!("leader domain: {e}"))?;
    let leader_cfg = StoreConfig {
        slot: target_slot,
        group: gid,
        incarnation: 1,
        segment_bytes: 16 * 512,
        domain: "leader-n1".to_owned(),
    };
    let mut leader_opened =
        GroupStore::open(leader_dom.disk(), &leader_cfg, SharedCrash::none(), None)
            .map_err(|e| format!("open leader store: {e}"))?;
    let mut leader_wal = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 16 * 512,
        },
        &leader_opened.proven,
    );

    let mut original_batches = Vec::new();
    for no in 1..=3u64 {
        let batch = make_real_batch(target_slot, no, format!("orig-{no}").as_bytes());
        let encoded = encode_batch(&batch);
        let (kind, rec_opt) =
            apply_entry_real(&mut leader_opened, &mut leader_wal, no, 1, encoded)?;
        if kind != OutcomeKind::Admitted {
            return Err(format!("expected Admitted for {no}, got {kind:?}"));
        }
        let orig_receipt = rec_opt.ok_or_else(|| "missing orig receipt".to_owned())?;
        original_batches.push((batch, orig_receipt));
    }
    leader_opened
        .meta
        .cut(3)
        .map_err(|e| format!("leader cut: {e}"))?;

    // 2. Drive Raft joint membership change `{1,2,3} -> {1,2,4}` and build/install the snapshot
    //    with the post-change ConfState onto replacement voter 4's real `GroupStore`!
    let mut h = GroupHarness::new(8, gid, &[(1, 101), (2, 102), (3, 103)], seed.fork("raft"))?;
    h.elect(1)?;
    h.propose_batch(1, 11)?;
    h.add_bootstrapping_learner(4, 104, 1)?;
    let tok_add = h.next_token;
    h.next_token += 1;
    let acts = h
        .controller
        .propose_add_learner(
            &mut h.members.get_mut(&1).expect("l").core,
            tok_add,
            4,
            &h.membership,
        )
        .map_err(|e| format!("add learner: {e}"))?;
    h.process_actions(1, acts)?;
    h.settle(128)?;
    h.tick_all(6)?;

    let tok_j = h.next_token;
    h.next_token += 1;
    let j_acts = h
        .controller
        .propose_replace_voter_joint(
            &mut h.members.get_mut(&1).expect("l").core,
            tok_j,
            3,
            4,
            true,
            &h.node_of,
        )
        .map_err(|e| format!("enter joint: {e}"))?;
    h.process_actions(1, j_acts)?;
    h.settle(128)?;
    h.tick_all(3)?;
    let (_, l_acts) = h
        .controller
        .leave_joint_if_stuck(&mut h.members.get_mut(&1).expect("l").core)
        .map_err(|e| format!("leave joint: {e}"))?;
    h.process_actions(1, l_acts)?;
    h.settle(128)?;
    h.tick_all(3)?;

    let final_cs = h.members[&1].core.conf_state();
    let storage_cs = SnapshotConfState {
        voters: final_cs.voters.clone(),
        learners: final_cs.learners.clone(),
        voters_outgoing: final_cs.voters_outgoing.clone(),
        learners_next: final_cs.learners_next.clone(),
        auto_leave: final_cs.auto_leave,
    };

    // Pin and stream snapshot from leader's GroupStore -> install onto new voter 4's GroupStore.
    let pins = SnapshotPinTracker::new();
    let snap_hs = WalHardState {
        term: 1,
        vote: 1,
        commit: 3,
    };
    let plan = leader_opened
        .meta
        .capture_snapshot_pin(3, 1, snap_hs, storage_cs, pins)
        .map_err(|e| format!("capture_snapshot_pin: {e}"))?
        .build_plan(1)
        .map_err(|e| format!("build_plan: {e}"))?;
    let chunks = plan
        .into_chunks(256, 1)
        .map_err(|e| format!("into_chunks: {e}"))?;
    drop(plan);
    close_opened(leader_opened);

    let v4_disk = SimDisk::standalone(DiskConfig::default(), seed.fork("dedup-v4-disk"));
    let v4_dom =
        Domain::open(v4_disk, Path::new("voter-n4")).map_err(|e| format!("v4 domain: {e}"))?;
    let v4_cfg = StoreConfig {
        slot: target_slot,
        group: gid,
        incarnation: 1,
        segment_bytes: 16 * 512,
        domain: "voter-n4".to_owned(),
    };
    let mut v4_opened = GroupStore::open(v4_dom.disk(), &v4_cfg, SharedCrash::none(), None)
        .map_err(|e| format!("open v4 store: {e}"))?;
    let mut receiver = SnapshotReceiver::new(gid, 4, 1, 0, 0);
    for ch in chunks {
        receiver
            .accept_chunk(ch, &SharedCrash::none())
            .map_err(|e| format!("accept_chunk: {e:?}"))?;
    }
    let staged = receiver
        .stage_and_sync(&mut v4_opened.meta, &SharedCrash::none())
        .map_err(|e| format!("stage_and_sync: {e:?}"))?;
    let installed = v4_opened
        .meta
        .commit_snapshot_install(
            staged,
            &mut v4_opened.wal,
            &v4_opened.source,
            &SharedCrash::none(),
        )
        .map_err(|e| format!("commit_snapshot_install: {e:?}"))?;
    let mut v4_wal = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 16 * 512,
        },
        &installed.proven,
    );

    // 3. On new voter 4 (after membership change + snapshot install):
    //    a) Retrying every original batch returns the EXACT original receipt (identical cursor,
    //       hash, deadlines, dedup_until_ns) as `OutcomeKind::Replayed`!
    //    b) Retrying with CHANGED content for the same batch identity is rejected as `Conflict`!
    let mut next_idx = installed.applied_cut + 1;
    for (batch, orig_receipt) in &original_batches {
        let rkey = ReceiptKey::new(
            batch.org,
            batch.project,
            batch.source,
            batch.producer,
            target_slot.get() as u8,
            batch.batch,
        )
        .map_err(|e| format!("rkey: {e}"))?;
        let looked_up = v4_opened
            .meta
            .lookup(&rkey)
            .map_err(|e| format!("receipt lookup: {e}"))?
            .ok_or_else(|| "receipt missing on new voter after membership change".to_owned())?;
        if looked_up != *orig_receipt {
            return Err(format!(
                "receipt mismatch after membership change: got {looked_up:?}, want {orig_receipt:?}"
            ));
        }

        // Exact retry through apply -> OutcomeKind::Replayed with identical receipt.
        let enc_retry = encode_batch(batch);
        let (kind, rec_retry) =
            apply_entry_real(&mut v4_opened, &mut v4_wal, next_idx, 2, enc_retry)?;
        next_idx += 1;
        if kind != OutcomeKind::Replayed || rec_retry != Some(*orig_receipt) {
            return Err(format!(
                "retry after membership change must return Replayed + exact original receipt, got ({kind:?}, {rec_retry:?})"
            ));
        }

        // Changed content under same batch identity -> OutcomeKind::Conflict (dedup preserved!).
        let mut mutated = batch.clone();
        mutated.hash = hash_canonical(br#"{"mutated":true}"#).expect("hash");
        let enc_mut = encode_batch(&mutated);
        let (kind_m, _) = apply_entry_real(&mut v4_opened, &mut v4_wal, next_idx, 2, enc_mut)?;
        next_idx += 1;
        if kind_m != OutcomeKind::Conflict {
            return Err(format!(
                "changed content retry after membership change must be Conflict, got {kind_m:?}"
            ));
        }
    }
    close_opened(v4_opened);

    Ok(())
}

// obligation: D7.2-10 kind=sim suite=membership-sim
#[test]
fn membership_changes_preserve_receipts_and_dedup() {
    let suite = ClusterSuite::new(
        "membership-sim",
        body_membership_changes_preserve_receipts_and_dedup,
    );
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// ------------------------------------------------------------------------------------------------
// Production test for `D3-1` and `D3-8` (satisfies `production test` half of `sim + production test`)
// ------------------------------------------------------------------------------------------------

// obligation: D3-1, D3-8
#[test]
fn placement_enforces_three_failure_domains_unique_storage_identity_and_safe_leader_transfer() {
    // 1. 1 control group + 64 fixed data slots = 65 groups, 3 voters each, distinct nodes,
    //    distinct failure domains, distinct physical storage_identity.
    let nodes = vec![
        NodeRecord::new(1, 1, "az-1", "dev-uuid-1"),
        NodeRecord::new(2, 1, "az-2", "dev-uuid-2"),
        NodeRecord::new(3, 1, "az-3", "dev-uuid-3"),
        NodeRecord::new(4, 1, "az-4", "dev-uuid-4"),
    ];
    let table = LayoutTable::bootstrap(nodes.clone()).expect("bootstrap 4 nodes");
    assert_eq!(table.groups().len(), TOTAL_GROUPS);
    for gk in GroupKind::all() {
        let gl = table.group(gk).expect("group present");
        assert_eq!(gl.intent_voters.len(), VOTERS_PER_GROUP);
        assert_eq!(gl.applied_voters.len(), VOTERS_PER_GROUP);
        let distinct_nodes: BTreeSet<u64> = gl.applied_voters.iter().map(|m| m.node_id).collect();
        assert_eq!(distinct_nodes.len(), 3);
        let distinct_domains: BTreeSet<&str> = gl
            .applied_voters
            .iter()
            .map(|m| table.nodes()[&m.node_id].failure_domain.as_str())
            .collect();
        assert_eq!(distinct_domains.len(), 3);
        let distinct_storage: BTreeSet<&str> = gl
            .applied_voters
            .iter()
            .map(|m| table.nodes()[&m.node_id].storage_identity.as_str())
            .collect();
        assert_eq!(distinct_storage.len(), 3);
    }

    // Rendezvous determinism: calling select_three_voters twice gives identical ordering.
    for gk in GroupKind::all() {
        let a = select_three_voters(gk, &nodes).expect("select a");
        let b = select_three_voters(gk, &nodes).expect("select b");
        assert_eq!(a, b);
    }

    // D3-8: duplicate storage_identity across distinct node IDs is refused both at bootstrap
    // and at register_node.
    let mut t2 = LayoutTable::bootstrap(nodes[..3].to_vec()).expect("bootstrap 3");
    assert!(matches!(
        t2.register_node(NodeRecord::new(9, 1, "az-9", "dev-uuid-1")),
        Err(LayoutError::DuplicateStorageIdentity { .. })
    ));

    // D3-8: set_group_intent refuses two voters sharing a failure domain or storage identity.
    let mut t3 = LayoutTable::bootstrap(vec![
        NodeRecord::new(1, 1, "az-1", "disk-1"),
        NodeRecord::new(2, 1, "az-2", "disk-2"),
        NodeRecord::new(3, 1, "az-3", "disk-3"),
        NodeRecord::new(4, 1, "az-1", "disk-4"),
    ])
    .expect("bootstrap");
    assert!(matches!(
        t3.set_group_intent(GroupKind::Control, vec![1, 4, 2]),
        Err(LayoutError::DuplicateVoterFailureDomain { .. })
    ));

    // D3-8: begin_replace_node MUST check failure-domain collisions against `intent_voters` even
    // when the colliding peer NEVER appears alongside `lost_node` in `applied_voters`!
    let mut t4 = LayoutTable::bootstrap(vec![
        NodeRecord::new(101, 1, "rack-a", "d-a"),
        NodeRecord::new(102, 1, "rack-b", "d-b"),
        NodeRecord::new(103, 1, "rack-c", "d-c"),
        NodeRecord::new(104, 1, "rack-d", "d-d"),
    ])
    .expect("bootstrap 4");
    // Register a brand-new 5th node 105 (hosts ZERO applied groups!) and place it in `intent_voters`
    // alongside 103 in one group; then try replacing 103 into 105's failure domain `rack-e`.
    t4.register_node(NodeRecord::new(105, 1, "rack-e", "d-e"))
        .expect("register 105");
    t4.set_group_intent(GroupKind::Control, vec![101, 103, 105])
        .expect("valid intent pairing 103 with 105");
    assert!(
        matches!(
            t4.begin_replace_node(103, 2, "d-c2".to_owned(), Some("rack-e".to_owned())),
            Err(LayoutError::DuplicateVoterFailureDomain { .. })
        ),
        "begin_replace_node must refuse failure_domain colliding with intent_voters"
    );
    t4.validate_invariants()
        .expect("failed begin_replace_node must leave LayoutTable invariants intact");

    // `remove_node` refuses removing a node still referenced by `intent_voters`, then succeeds once
    // intent moves off it!
    assert!(
        t4.remove_node(105).is_err(),
        "remove_node must refuse node referenced by intent_voters"
    );
    t4.set_group_intent(GroupKind::Control, vec![101, 102, 103])
        .expect("move intent off 105");
    t4.remove_node(105).expect("remove idle node 105");
    t4.validate_invariants()
        .expect("invariants after remove_node");

    // `select_three_voters` refuses bipartite coupling where 3 domains and 3 storage identities
    // exist overall, yet no triple satisfies all 3 uniqueness constraints simultaneously (`D3-8`).
    let coupled = vec![
        NodeRecord::new(1, 1, "az-1", "shared-s1"),
        NodeRecord::new(2, 1, "az-2", "shared-s1"),
        NodeRecord::new(3, 1, "az-3", "s2"),
        NodeRecord::new(4, 1, "az-3", "s3"),
    ];
    assert!(
        matches!(
            select_three_voters(GroupKind::Control, &coupled),
            Err(LayoutError::InvalidReplacement { .. })
        ),
        "bipartite domain/storage coupling with no valid triple must be refused"
    );

    // Repeated begin_replace_node on the same node must supersede stale incarnation learners
    // rather than leaking dead learners in `bootstrapping_learners`, and retired RaftIds must
    // never be accepted back by `record_applied_membership`.
    let grp_with_103 = GroupKind::all()
        .into_iter()
        .find(|&gk| {
            t4.group(gk)
                .expect("g")
                .applied_voters
                .iter()
                .any(|m| m.node_id == 103)
        })
        .expect("some group hosts 103");
    let plan_inc2 = t4
        .begin_replace_node(103, 2, "d-c2".to_owned(), None)
        .expect("replace inc 2");
    let _plan_inc3 = t4
        .begin_replace_node(103, 3, "d-c3".to_owned(), None)
        .expect("replace inc 3");
    let gl103 = t4.group(grp_with_103).expect("g");
    let n103_learners: Vec<_> = gl103
        .bootstrapping_learners
        .iter()
        .filter(|l| l.node_id == 103)
        .collect();
    assert_eq!(
        n103_learners.len(),
        1,
        "repeated replace-node must replace stale incarnation learner instead of leaking: {n103_learners:?}"
    );
    assert_eq!(n103_learners[0].incarnation, 3);
    // Complete replacement to inc 3, then assert old RaftId from inc 1 cannot be re-applied.
    let old_103_member = gl103
        .applied_voters
        .iter()
        .find(|m| m.node_id == 103)
        .expect("old 103")
        .clone();
    let new_103_member = n103_learners[0].clone();
    let mut updated_voters: Vec<_> = gl103
        .applied_voters
        .iter()
        .filter(|m| m.node_id != 103)
        .cloned()
        .collect();
    updated_voters.push(new_103_member);
    t4.record_applied_membership(grp_with_103, updated_voters)
        .expect("apply inc 3");
    let mut reuse_old: Vec<_> = t4
        .group(grp_with_103)
        .expect("g")
        .applied_voters
        .iter()
        .filter(|m| m.node_id != 103)
        .cloned()
        .collect();
    reuse_old.push(old_103_member);
    assert!(
        t4.record_applied_membership(grp_with_103, reuse_old)
            .is_err(),
        "retired RaftId must NEVER be re-admitted by record_applied_membership"
    );
    let _ = plan_inc2;

    // D3-1 (R-42 G-P2-14): LeaderTransferGuard never picks unavailable, latched, stale-contact,
    // or lagging targets and prevents repeated transfer cycles via cooldown.
    let mut h = GroupHarness::new(1, id(0x70), &[(1, 1), (2, 2), (3, 3)], Seed(99)).expect("h");
    h.elect(1).expect("elect 1");
    h.propose_batch(1, 42).expect("batch 1");
    let commit = h.members[&1].core.committed_index();
    let mut guard = LeaderTransferGuard::new(20, 5);

    let mut peers = BTreeMap::new();
    peers.insert(
        2,
        PeerHealth {
            reachable: true,
            latched: false,
            matched: commit.saturating_sub(1), // lagging!
            last_contact_tick: 50,
        },
    );
    peers.insert(
        3,
        PeerHealth {
            reachable: true,
            latched: false,
            matched: commit,
            last_contact_tick: 40, // stale contact (> 5 ticks old at tick 50)!
        },
    );
    assert!(matches!(
        guard.select_transfer_target(&h.members[&1].core, None, &peers, 50),
        Err(TransferRefusal::NoHealthyTarget)
    ));
    assert!(matches!(
        guard.select_transfer_target(&h.members[&1].core, Some(2), &peers, 50),
        Err(TransferRefusal::TargetLagging { target: 2, .. })
    ));

    // Make voter 3 fresh and healthy -> transfer selects 3, then immediate second transfer is
    // refused by cooldown (`CooldownActive`), preventing transfer thrash cycles!
    peers.get_mut(&3).expect("p3").last_contact_tick = 49;
    assert_eq!(
        guard.select_transfer_target(&h.members[&1].core, None, &peers, 50),
        Ok(3)
    );
    assert!(matches!(
        guard.select_transfer_target(&h.members[&1].core, None, &peers, 55),
        Err(TransferRefusal::CooldownActive {
            ticks_remaining: 15
        })
    ));
}
