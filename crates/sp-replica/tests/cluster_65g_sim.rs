// Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0
//! Sampled 3-voter × 65-group skewed-intake deterministic cluster simulator suite
//! (`plan2` Task 2.23 Step 2).
//!
//! Runs a 3-voter cluster hosting all 65 groups (group 0 = control group, groups 1..=64 = the 64
//! fixed data slots) over real [`ReplicaCore`] instances and [`sp_sim::Cluster`]:
//! * Skewed Zipf/hot-slot intake: 3 hot data slots receive ~70% of writes while cold slots and the
//!   control group receive the rest and all 65 groups stay active and tick.
//! * Fault injection: symmetric and asymmetric partitions (verifying minority refuses/never ACKs),
//!   voter crash + restart from durable `SimDisk` state, disk stall, and disk wipe with new
//!   incarnation + snapshot rejoin.
//! * History verification: runs BOTH [`sp_sim::history::check_durable`] AND
//!   [`sp_sim::history::check_linearizable`] on EVERY SINGLE ONE of the 65 groups' histories.
//!
//! Registered suite (`docs/obligations/suites.md`): `cluster-65g-sim` (`D16-1`, `R11-2`, `D7.2-8`).

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use raft::StateRole;
use raft::eraftpb::{
    ConfState, Entry, HardState, Message, MessageType, Snapshot, SnapshotMetadata,
};
use raft::protocompat::PbMessageExt;
use sp_model::Outcome;
use sp_replica::errors::{ApplyError, PersistError};
use sp_replica::node::{Action, Event, ReplicaConfig, ReplicaCore, TICK_INTERVAL};
use sp_replica::seam::RngTimeouts;
use sp_replica::storage::{CacheLimits, ReplicaStorage};
use sp_sim::cluster::{self, Cluster, ClusterConfig, ClusterEvent, ClusterSuite};
use sp_sim::history::{
    BatchId, Call, History, KvModel, OpId, Outcome as HistOutcome, Receipt as HistReceipt,
    Reply as HistReply, Row as HistRow, Snapshot as HistSnapshot, check_durable,
    check_linearizable,
};
use sp_sim::{CrashPolicy, Disk, NodeId, Rng};

const NUM_GROUPS: u64 = 65; // group 0 = control, groups 1..=64 = 64 data slots
const VOTERS: [NodeId; 3] = [1, 2, 3];
const HOT_SLOTS: [u64; 3] = [1, 2, 3];

#[derive(Clone, Debug, PartialEq, Eq)]
enum SimDone {
    Persist {
        group: u64,
        generation: u64,
        number: u64,
    },
    Apply {
        group: u64,
        generation: u64,
        upto: u64,
    },
}

// ------------------------------------------------------------------------------------------------
// Compact binary persistence on SimDisk (WAL + Meta + Snapshot payload)
// ------------------------------------------------------------------------------------------------

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
    push_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}

fn read_u32(src: &[u8], pos: &mut usize) -> Result<u32, String> {
    if *pos + 4 > src.len() {
        return Err("EOF reading u32".to_owned());
    }
    let v = u32::from_le_bytes(src[*pos..*pos + 4].try_into().expect("4 bytes"));
    *pos += 4;
    Ok(v)
}

fn read_u64(src: &[u8], pos: &mut usize) -> Result<u64, String> {
    if *pos + 8 > src.len() {
        return Err("EOF reading u64".to_owned());
    }
    let v = u64::from_le_bytes(src[*pos..*pos + 8].try_into().expect("8 bytes"));
    *pos += 8;
    Ok(v)
}

fn read_bytes<'a>(src: &'a [u8], pos: &mut usize) -> Result<&'a [u8], String> {
    let len = read_u32(src, pos)? as usize;
    if *pos + len > src.len() {
        return Err("EOF reading bytes".to_owned());
    }
    let out = &src[*pos..*pos + len];
    *pos += len;
    Ok(out)
}

#[derive(Clone, Debug, Default)]
struct WalImage {
    hard_state: HardState,
    conf_state: ConfState,
    snapshot: SnapshotMetadata,
    entries: Vec<Entry>,
}

impl WalImage {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_bytes(&mut out, &self.hard_state.write_to_bytes().expect("hs"));
        push_bytes(&mut out, &self.conf_state.write_to_bytes().expect("cs"));
        push_bytes(&mut out, &self.snapshot.write_to_bytes().expect("snap"));
        push_u32(&mut out, self.entries.len() as u32);
        for e in &self.entries {
            push_bytes(&mut out, &e.write_to_bytes().expect("entry"));
        }
        out
    }

    fn decode(src: &[u8]) -> Result<WalImage, String> {
        let mut pos = 0;
        let mut hs = HardState::default();
        hs.merge_from_bytes(read_bytes(src, &mut pos)?)
            .map_err(|e| format!("hs: {e}"))?;
        let mut cs = ConfState::default();
        cs.merge_from_bytes(read_bytes(src, &mut pos)?)
            .map_err(|e| format!("cs: {e}"))?;
        let mut snap = SnapshotMetadata::default();
        snap.merge_from_bytes(read_bytes(src, &mut pos)?)
            .map_err(|e| format!("snap: {e}"))?;
        let count = read_u32(src, &mut pos)? as usize;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let mut e = Entry::default();
            e.merge_from_bytes(read_bytes(src, &mut pos)?)
                .map_err(|e| format!("entry: {e}"))?;
            entries.push(e);
        }
        Ok(WalImage {
            hard_state: hs,
            conf_state: cs,
            snapshot: snap,
            entries,
        })
    }

    fn last_index(&self) -> u64 {
        self.entries.last().map_or(self.snapshot.index, |e| e.index)
    }

    fn apply_entries(&mut self, incoming: &[Entry]) {
        let Some(first) = incoming.first() else {
            return;
        };
        self.entries.retain(|e| e.index < first.index);
        self.entries.extend_from_slice(incoming);
    }
}

#[derive(Clone, Debug, Default)]
struct MetaImage {
    applied: u64,
    conf_state: ConfState,
    kv: BTreeMap<u32, (u64, u64)>,
    receipts: BTreeMap<u64, u64>,
}

impl MetaImage {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_u64(&mut out, self.applied);
        push_bytes(&mut out, &self.conf_state.write_to_bytes().expect("cs"));
        push_u32(&mut out, self.kv.len() as u32);
        for (&k, &(v, b)) in &self.kv {
            push_u32(&mut out, k);
            push_u64(&mut out, v);
            push_u64(&mut out, b);
        }
        push_u32(&mut out, self.receipts.len() as u32);
        for (&b, &r) in &self.receipts {
            push_u64(&mut out, b);
            push_u64(&mut out, r);
        }
        out
    }

    fn decode(src: &[u8]) -> Result<MetaImage, String> {
        let mut pos = 0;
        let applied = read_u64(src, &mut pos)?;
        let mut cs = ConfState::default();
        cs.merge_from_bytes(read_bytes(src, &mut pos)?)
            .map_err(|e| format!("meta cs: {e}"))?;
        let kv_len = read_u32(src, &mut pos)? as usize;
        let mut kv = BTreeMap::new();
        for _ in 0..kv_len {
            let k = read_u32(src, &mut pos)?;
            let v = read_u64(src, &mut pos)?;
            let b = read_u64(src, &mut pos)?;
            kv.insert(k, (v, b));
        }
        let r_len = read_u32(src, &mut pos)? as usize;
        let mut receipts = BTreeMap::new();
        for _ in 0..r_len {
            let b = read_u64(src, &mut pos)?;
            let r = read_u64(src, &mut pos)?;
            receipts.insert(b, r);
        }
        Ok(MetaImage {
            applied,
            conf_state: cs,
            kv,
            receipts,
        })
    }

    fn to_hist_snapshot(&self) -> HistSnapshot {
        let mut snap = HistSnapshot::default();
        for (&k, &(v, b)) in &self.kv {
            snap.rows.insert(
                k,
                HistRow {
                    value: v,
                    batch: BatchId(b),
                },
            );
        }
        for (&b, &r) in &self.receipts {
            snap.receipts.insert(BatchId(b), HistReceipt(r));
        }
        snap
    }
}

fn write_atomic_sim(
    disk: &mut sp_sim::SimDisk,
    dir: &str,
    name: &str,
    data: &[u8],
) -> Result<(), String> {
    let tmp = format!("{dir}/{name}.tmp");
    let dst = format!("{dir}/{name}");
    let tp = Path::new(&tmp);
    let dp = Path::new(&dst);
    let _ = disk.remove(tp);
    let f = disk.create(tp).map_err(|e| format!("create {tmp}: {e}"))?;
    disk.write_all_at(f, 0, data)
        .map_err(|e| format!("write {tmp}: {e}"))?;
    disk.sync_data(f).map_err(|e| format!("sync {tmp}: {e}"))?;
    disk.rename(tp, dp)
        .map_err(|e| format!("rename {tmp}->{dst}: {e}"))?;
    disk.sync_dir(Path::new(dir))
        .map_err(|e| format!("sync_dir {dir}: {e}"))?;
    Ok(())
}

fn read_sim_file(disk: &mut sp_sim::SimDisk, path_str: &str) -> Result<Option<Vec<u8>>, String> {
    let p = Path::new(path_str);
    match disk.open(p) {
        Ok(f) => {
            let len = disk.len(f).map_err(|e| format!("len {path_str}: {e}"))? as usize;
            let mut buf = vec![0u8; len];
            if len > 0 {
                disk.read_exact_at(f, 0, &mut buf)
                    .map_err(|e| format!("read {path_str}: {e}"))?;
            }
            Ok(Some(buf))
        }
        Err(sp_sim::DiskError::NotFound) => Ok(None),
        Err(e) => Err(format!("open {path_str}: {e}")),
    }
}

fn encode_kv_cmd(op_id: u32, batch_id: u64, key: u32, value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(28);
    out.extend_from_slice(b"SPKV");
    out.extend_from_slice(&op_id.to_le_bytes());
    out.extend_from_slice(&batch_id.to_le_bytes());
    out.extend_from_slice(&key.to_le_bytes());
    out.extend_from_slice(&value.to_le_bytes());
    out
}

fn decode_kv_cmd(bytes: &[u8]) -> Option<(u32, u64, u32, u64)> {
    if bytes.len() != 28 || &bytes[0..4] != b"SPKV" {
        return None;
    }
    let op_id = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
    let batch_id = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
    let key = u32::from_le_bytes(bytes[16..20].try_into().ok()?);
    let value = u64::from_le_bytes(bytes[20..28].try_into().ok()?);
    Some((op_id, batch_id, key, value))
}

fn encode_net_msg(group: u64, msg: &Message) -> Vec<u8> {
    let body = msg.write_to_bytes().expect("encode raft msg");
    let mut out = Vec::with_capacity(8 + body.len());
    out.extend_from_slice(&group.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn decode_net_msg(bytes: &[u8]) -> Result<(u64, Message), String> {
    if bytes.len() < 8 {
        return Err("truncated net msg".to_owned());
    }
    let group = u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes"));
    let mut msg = Message::default();
    msg.merge_from_bytes(&bytes[8..])
        .map_err(|e| format!("decode raft msg: {e}"))?;
    Ok((group, msg))
}

// ------------------------------------------------------------------------------------------------
// 65-group × 3-voter cluster driver
// ------------------------------------------------------------------------------------------------

struct PendingPersist {
    generation: u64,
    number: u64,
    snapshot: Option<Snapshot>,
    entries: Vec<Entry>,
    hard_state: Option<HardState>,
}

struct PendingApply {
    generation: u64,
    entries: Vec<Entry>,
}

struct VoterGroupRt {
    core: ReplicaCore,
    wal: WalImage,
    meta: MetaImage,
    inflight_persists: VecDeque<PendingPersist>,
    inflight_applies: VecDeque<PendingApply>,
    durable_wal_last: u64,
    seq: u64,
}

struct GroupState {
    voters: BTreeMap<NodeId, VoterGroupRt>,
    history: History,
    client_ops: BTreeMap<u64, (OpId, BatchId, u32, u64)>,
    read_ops: BTreeMap<u64, (OpId, u32)>,
    applied_batches: BTreeSet<BatchId>,
    released_ops: BTreeSet<OpId>,
    acked_batches: BTreeMap<BatchId, (u32, u64, u64)>,
    next_token: u64,
    next_read_token: u64,
    next_batch_id: u64,
    granted_votes: BTreeMap<(NodeId, u64), u64>,
}

struct Cluster65 {
    groups: Vec<GroupState>,
    tick_timers: BTreeMap<(NodeId, sp_sim::TimerId), ()>,
}

impl Cluster65 {
    fn open(cluster: &mut Cluster<SimDone>) -> Result<Cluster65, String> {
        let voter_u64s: Vec<u64> = VOTERS.iter().map(|&v| u64::from(v)).collect();
        let mut groups = Vec::with_capacity(NUM_GROUPS as usize);
        for g in 0..NUM_GROUPS {
            let mut voters = BTreeMap::new();
            for &id in &VOTERS {
                let rt = Self::open_voter(cluster, g, id, &voter_u64s, true)?;
                voters.insert(id, rt);
            }
            groups.push(GroupState {
                voters,
                history: History::with_seed(cluster.seed().fork(&format!("hist-g{g}"))),
                client_ops: BTreeMap::new(),
                read_ops: BTreeMap::new(),
                applied_batches: BTreeSet::new(),
                released_ops: BTreeSet::new(),
                acked_batches: BTreeMap::new(),
                next_token: 1,
                next_read_token: 100_000,
                next_batch_id: g * 10_000 + 1,
                granted_votes: BTreeMap::new(),
            });
        }
        Ok(Cluster65 {
            groups,
            tick_timers: BTreeMap::new(),
        })
    }

    fn open_voter(
        cluster: &mut Cluster<SimDone>,
        group: u64,
        id: NodeId,
        voters: &[u64],
        fresh: bool,
    ) -> Result<VoterGroupRt, String> {
        let dir = format!("g{group}");
        let wal_file = format!("{dir}/wal.bin");
        let meta_file = format!("{dir}/meta.bin");

        let (wal, meta, storage) = if fresh {
            let cs = ConfState {
                voters: voters.to_vec(),
                ..ConfState::default()
            };
            let wal = WalImage {
                hard_state: HardState::default(),
                conf_state: cs.clone(),
                snapshot: SnapshotMetadata::default(),
                entries: Vec::new(),
            };
            let meta = MetaImage {
                applied: 0,
                conf_state: cs,
                kv: BTreeMap::new(),
                receipts: BTreeMap::new(),
            };
            let disk = &mut cluster.node_mut(id).disk;
            write_atomic_sim(disk, &dir, "wal.bin", &wal.encode())?;
            write_atomic_sim(disk, &dir, "meta.bin", &meta.encode())?;
            let store = ReplicaStorage::with_cache_limits(voters, CacheLimits::default());
            (wal, meta, store)
        } else {
            let disk = &mut cluster.node_mut(id).disk;
            let wal = match read_sim_file(disk, &wal_file)? {
                Some(bytes) => WalImage::decode(&bytes)?,
                None => WalImage {
                    conf_state: ConfState {
                        voters: voters.to_vec(),
                        ..ConfState::default()
                    },
                    ..WalImage::default()
                },
            };
            let meta = match read_sim_file(disk, &meta_file)? {
                Some(bytes) => MetaImage::decode(&bytes)?,
                None => MetaImage {
                    applied: 0,
                    conf_state: wal.conf_state.clone(),
                    kv: BTreeMap::new(),
                    receipts: BTreeMap::new(),
                },
            };
            let cs = if !meta.conf_state.voters.is_empty() {
                meta.conf_state.clone()
            } else {
                wal.conf_state.clone()
            };
            let store = ReplicaStorage::from_recovered(
                wal.snapshot.clone(),
                wal.hard_state.clone(),
                cs,
                wal.entries.clone(),
                meta.applied,
                CacheLimits::default(),
            )?;
            (wal, meta, store)
        };

        let owner_gen = cluster.node(id).owner_generation();
        let timeout_rng = cluster
            .seed()
            .fork(&format!("r65-g{group}-n{id}-gen{owner_gen}"))
            .rng();
        let cfg = ReplicaConfig::new(u64::from(id), group)
            .with_owner_generation(owner_gen)
            .with_applied(meta.applied);
        let (core, init_actions) =
            ReplicaCore::open(cfg, storage, Box::new(RngTimeouts::new(timeout_rng)))
                .map_err(|e| format!("open g{group} n{id}: {e}"))?;
        let durable_wal_last = wal.last_index();
        let mut rt = VoterGroupRt {
            core,
            wal,
            meta,
            inflight_persists: VecDeque::new(),
            inflight_applies: VecDeque::new(),
            durable_wal_last,
            seq: 1,
        };
        for act in init_actions {
            if let Action::Apply {
                generation,
                entries,
            } = act
            {
                let upto = entries.last().map_or(0, |e| e.index);
                rt.inflight_applies.push_back(PendingApply {
                    generation,
                    entries,
                });
                let seq = rt.seq;
                rt.seq += 1;
                let cid = cluster.completion_id(id, group, seq, upto);
                cluster.submit_apply(
                    id,
                    cid,
                    SimDone::Apply {
                        group,
                        generation,
                        upto,
                    },
                );
            }
        }
        Ok(rt)
    }

    fn schedule_node_ticks(&mut self, cluster: &mut Cluster<SimDone>) {
        for &id in &VOTERS {
            if cluster.node(id).is_running() {
                let tid = cluster.set_timer(id, TICK_INTERVAL);
                self.tick_timers.insert((id, tid), ());
            }
        }
    }

    fn leader_of(&self, group: u64, cluster: &Cluster<SimDone>) -> Option<NodeId> {
        let gs = &self.groups[group as usize];
        gs.voters
            .iter()
            .find(|&(&id, rt)| {
                cluster.node(id).is_running()
                    && rt.core.role() == StateRole::Leader
                    && !rt.core.is_latched()
            })
            .map(|(&id, _)| id)
    }

    fn handle_actions(
        &mut self,
        cluster: &mut Cluster<SimDone>,
        group: u64,
        id: NodeId,
        actions: Vec<Action>,
    ) -> Result<(), String> {
        let gs = &mut self.groups[group as usize];
        for action in actions {
            match action {
                Action::Persist {
                    generation,
                    number,
                    snapshot,
                    entries,
                    hard_state,
                    ..
                } => {
                    let rt = gs.voters.get_mut(&id).expect("voter");
                    rt.inflight_persists.push_back(PendingPersist {
                        generation,
                        number,
                        snapshot,
                        entries,
                        hard_state,
                    });
                    let seq = rt.seq;
                    rt.seq += 1;
                    let cid = cluster.completion_id(id, group, seq, number);
                    cluster.submit_disk(
                        id,
                        cid,
                        SimDone::Persist {
                            group,
                            generation,
                            number,
                        },
                    );
                }
                Action::Send { to, message } => {
                    if message.get_msg_type() == MessageType::MsgRequestVoteResponse
                        && !message.reject
                    {
                        if let Some(&prev) = gs.granted_votes.get(&(id, message.term))
                            && prev != message.to
                        {
                            return Err(format!(
                                "DOUBLE VOTE g{group} node {id} term {}: {prev} vs {}",
                                message.term, message.to
                            ));
                        }
                        gs.granted_votes.insert((id, message.term), message.to);
                    }
                    cluster
                        .net
                        .send(id, to as NodeId, encode_net_msg(group, &message));
                }
                Action::Apply {
                    generation,
                    entries,
                } => {
                    let rt = gs.voters.get_mut(&id).expect("voter");
                    for e in &entries {
                        if e.index > rt.durable_wal_last {
                            return Err(format!(
                                "g{group} node {id} apply index {} > durable wal {}",
                                e.index, rt.durable_wal_last
                            ));
                        }
                    }
                    let upto = entries.last().map_or(0, |e| e.index);
                    rt.inflight_applies.push_back(PendingApply {
                        generation,
                        entries,
                    });
                    let seq = rt.seq;
                    rt.seq += 1;
                    let cid = cluster.completion_id(id, group, seq, upto);
                    cluster.submit_apply(
                        id,
                        cid,
                        SimDone::Apply {
                            group,
                            generation,
                            upto,
                        },
                    );
                }
                Action::Reply { token, outcome } => {
                    if let Some(&(op_id, batch_id, key, val)) = gs.client_ops.get(&token)
                        && !gs.released_ops.contains(&op_id)
                    {
                        match &outcome {
                            Outcome::Applied(pos) => {
                                let reply = HistReply::Ack {
                                    receipt: HistReceipt(pos.index),
                                };
                                gs.history.release(op_id);
                                gs.history.sent(op_id, reply.clone());
                                gs.history.observed(op_id, reply);
                                gs.released_ops.insert(op_id);
                                gs.acked_batches.insert(batch_id, (key, val, pos.index));
                            }
                            Outcome::NotCommitted(_) => {
                                gs.history.sent(op_id, HistReply::Failed);
                                gs.history.observed(op_id, HistReply::Failed);
                                gs.released_ops.insert(op_id);
                            }
                            Outcome::Ambiguous(_) => {
                                gs.history.sent(op_id, HistReply::Ambiguous);
                                gs.history.observed(op_id, HistReply::Ambiguous);
                                gs.released_ops.insert(op_id);
                            }
                            Outcome::AppliedRejected(_) => {
                                gs.history.sent(op_id, HistReply::Rejected);
                                gs.history.observed(op_id, HistReply::Rejected);
                                gs.released_ops.insert(op_id);
                            }
                        }
                    }
                }
                Action::ReadReady { token, .. } => {
                    if let Some((op_id, key)) = gs.read_ops.remove(&token) {
                        let rt = gs.voters.get(&id).expect("voter");
                        let val = rt.meta.kv.get(&key).map(|&(v, _)| v);
                        let reply = HistReply::Value(val);
                        gs.history.sent(op_id, reply.clone());
                        gs.history.observed(op_id, reply);
                    }
                }
                Action::ReadFailed { token, .. } => {
                    if let Some((op_id, _)) = gs.read_ops.remove(&token) {
                        gs.history.sent(op_id, HistReply::Failed);
                        gs.history.observed(op_id, HistReply::Failed);
                    }
                }
                Action::Latched { reason } => {
                    return Err(format!("g{group} node {id} latched unexpectedly: {reason}"));
                }
                Action::FetchEntries { .. }
                | Action::FetchSnapshot { .. }
                | Action::LeaderChanged { .. } => {}
            }
        }
        Ok(())
    }

    fn step_one(&mut self, cluster: &mut Cluster<SimDone>) -> Result<bool, String> {
        let Some(ev) = cluster.next_event() else {
            return Ok(false);
        };
        match ev {
            ClusterEvent::Timer { node, timer } => {
                if self.tick_timers.remove(&(node, timer)).is_some()
                    && cluster.node(node).is_running()
                {
                    let tid = cluster.set_timer(node, TICK_INTERVAL);
                    self.tick_timers.insert((node, tid), ());
                    for g in 0..NUM_GROUPS {
                        let acts = self.groups[g as usize]
                            .voters
                            .get_mut(&node)
                            .expect("voter")
                            .core
                            .on_event(Event::Tick);
                        self.handle_actions(cluster, g, node, acts)?;
                    }
                }
            }
            ClusterEvent::Message(delivery) => {
                if !cluster.node(delivery.to).is_running() {
                    return Ok(true);
                }
                let (group, msg) = decode_net_msg(&delivery.payload)?;
                let acts = self.groups[group as usize]
                    .voters
                    .get_mut(&delivery.to)
                    .expect("voter")
                    .core
                    .on_event(Event::Message(msg));
                self.handle_actions(cluster, group, delivery.to, acts)?;
            }
            ClusterEvent::Completion {
                node,
                completion,
                stale,
            } => {
                if !cluster.node(node).is_running() {
                    return Ok(true);
                }
                match completion.result {
                    SimDone::Persist {
                        group,
                        generation,
                        number,
                    } => {
                        if stale {
                            let acts = self.groups[group as usize]
                                .voters
                                .get_mut(&node)
                                .expect("voter")
                                .core
                                .on_event(Event::Persisted {
                                    generation,
                                    number,
                                    result: Ok(()),
                                });
                            self.handle_actions(cluster, group, node, acts)?;
                            return Ok(true);
                        }
                        let dir = format!("g{group}");
                        let gs = &mut self.groups[group as usize];
                        let rt = gs.voters.get_mut(&node).expect("voter");
                        let mut persisted_any = false;
                        while let Some(front) = rt.inflight_persists.front() {
                            if front.number > number {
                                break;
                            }
                            let op = rt.inflight_persists.pop_front().expect("front");
                            if op.generation != generation {
                                continue;
                            }
                            if let Some(ref snap) = op.snapshot {
                                let meta_snap = snap.get_metadata();
                                rt.wal.snapshot = meta_snap.clone();
                                rt.wal.conf_state = meta_snap.get_conf_state().clone();
                                rt.wal.entries.retain(|e| e.index > meta_snap.index);
                                if !snap.data.is_empty() {
                                    let decoded = MetaImage::decode(&snap.data)?;
                                    rt.meta = decoded;
                                    rt.meta.applied = rt.meta.applied.max(meta_snap.index);
                                    write_atomic_sim(
                                        &mut cluster.node_mut(node).disk,
                                        &dir,
                                        "meta.bin",
                                        &rt.meta.encode(),
                                    )?;
                                }
                            }
                            if !op.entries.is_empty() {
                                rt.wal.apply_entries(&op.entries);
                            }
                            if let Some(ref hs) = op.hard_state {
                                rt.wal.hard_state = hs.clone();
                            }
                            persisted_any = true;
                        }
                        if persisted_any {
                            let bytes = rt.wal.encode();
                            let disk = &mut cluster.node_mut(node).disk;
                            let res: Result<(), PersistError> =
                                write_atomic_sim(disk, &dir, "wal.bin", &bytes)
                                    .map_err(PersistError::Io);
                            if res.is_ok() {
                                rt.durable_wal_last = rt.wal.last_index();
                            }
                            let acts = rt.core.on_event(Event::Persisted {
                                generation,
                                number,
                                result: res,
                            });
                            self.handle_actions(cluster, group, node, acts)?;
                        }
                    }
                    SimDone::Apply {
                        group,
                        generation,
                        upto,
                    } => {
                        if stale {
                            let acts = self.groups[group as usize]
                                .voters
                                .get_mut(&node)
                                .expect("voter")
                                .core
                                .on_event(Event::Applied {
                                    generation,
                                    upto,
                                    result: Ok(()),
                                });
                            self.handle_actions(cluster, group, node, acts)?;
                            return Ok(true);
                        }
                        let dir = format!("g{group}");
                        let gs = &mut self.groups[group as usize];
                        let rt = gs.voters.get_mut(&node).expect("voter");
                        let mut to_commit = Vec::new();
                        while let Some(front) = rt.inflight_applies.front() {
                            let last_idx = front.entries.last().map_or(0, |e| e.index);
                            if last_idx > upto {
                                break;
                            }
                            let op = rt.inflight_applies.pop_front().expect("front");
                            if op.generation != generation {
                                continue;
                            }
                            to_commit.extend(op.entries);
                        }
                        if !to_commit.is_empty() {
                            for e in &to_commit {
                                if let Some((op_raw, batch_raw, key, val)) = decode_kv_cmd(&e.data)
                                {
                                    let bid = BatchId(batch_raw);
                                    if !rt.meta.receipts.contains_key(&batch_raw) {
                                        rt.meta.kv.insert(key, (val, batch_raw));
                                        rt.meta.receipts.insert(batch_raw, e.index);
                                    }
                                    if gs.applied_batches.insert(bid) {
                                        gs.history.outcome(
                                            OpId(op_raw),
                                            HistOutcome::Applied {
                                                index: e.index,
                                                receipt: HistReceipt(e.index),
                                            },
                                        );
                                    }
                                }
                                rt.meta.applied = rt.meta.applied.max(e.index);
                            }
                            let bytes = rt.meta.encode();
                            let disk = &mut cluster.node_mut(node).disk;
                            let res: Result<(), ApplyError> =
                                write_atomic_sim(disk, &dir, "meta.bin", &bytes)
                                    .map_err(ApplyError::Io);
                            let acts = rt.core.on_event(Event::Applied {
                                generation,
                                upto: rt.meta.applied,
                                result: res,
                            });
                            self.handle_actions(cluster, group, node, acts)?;
                        }
                    }
                }
            }
        }
        Ok(true)
    }

    fn run_for(&mut self, cluster: &mut Cluster<SimDone>, dur: Duration) -> Result<(), String> {
        let deadline = cluster.now_mono().plus(dur);
        while cluster.now_mono() < deadline {
            if !self.step_one(cluster)? {
                break;
            }
        }
        Ok(())
    }

    fn propose_write(
        &mut self,
        cluster: &mut Cluster<SimDone>,
        group: u64,
        target: NodeId,
        key: u32,
        value: u64,
    ) -> Result<bool, String> {
        if !cluster.node(target).is_running() {
            return Ok(false);
        }
        let gs = &mut self.groups[group as usize];
        let batch_raw = gs.next_batch_id;
        gs.next_batch_id += 1;
        let token = gs.next_token;
        gs.next_token += 1;
        let op_id = gs.history.invoke(Call::Write {
            batch: BatchId(batch_raw),
            key,
            value,
        });
        gs.history.proposed(op_id);
        gs.client_ops
            .insert(token, (op_id, BatchId(batch_raw), key, value));
        let payload = encode_kv_cmd(op_id.0, batch_raw, key, value);
        let acts = gs
            .voters
            .get_mut(&target)
            .expect("voter")
            .core
            .on_event(Event::Propose { token, payload });
        self.handle_actions(cluster, group, target, acts)?;
        Ok(true)
    }

    fn issue_read(
        &mut self,
        cluster: &mut Cluster<SimDone>,
        group: u64,
        target: NodeId,
        key: u32,
    ) -> Result<(), String> {
        if !cluster.node(target).is_running() {
            return Ok(());
        }
        let gs = &mut self.groups[group as usize];
        let token = gs.next_read_token;
        gs.next_read_token += 1;
        let op_id = gs.history.invoke(Call::Read { key });
        gs.read_ops.insert(token, (op_id, key));
        let acts = gs
            .voters
            .get_mut(&target)
            .expect("voter")
            .core
            .on_event(Event::ReadIndex { token });
        self.handle_actions(cluster, group, target, acts)?;
        Ok(())
    }

    fn crash_and_restart_node(
        &mut self,
        cluster: &mut Cluster<SimDone>,
        victim: NodeId,
        policy: CrashPolicy,
    ) -> Result<(), String> {
        let voter_u64s: Vec<u64> = VOTERS.iter().map(|&v| u64::from(v)).collect();
        self.tick_timers.retain(|&(n, _), _| n != victim);
        cluster.crash_node(victim, policy);
        // Let healthy majority continue for 3 ticks while victim is down.
        self.run_for(cluster, TICK_INTERVAL * 3)?;
        cluster.restart_node(victim);
        for g in 0..NUM_GROUPS {
            let rt = Self::open_voter(cluster, g, victim, &voter_u64s, false)?;
            self.groups[g as usize].voters.insert(victim, rt);
        }
        let tid = cluster.set_timer(victim, TICK_INTERVAL);
        self.tick_timers.insert((victim, tid), ());
        Ok(())
    }

    fn wipe_and_snapshot_rejoin(
        &mut self,
        cluster: &mut Cluster<SimDone>,
        victim: NodeId,
    ) -> Result<(), String> {
        let voter_u64s: Vec<u64> = VOTERS.iter().map(|&v| u64::from(v)).collect();
        let prev_inc = cluster.node(victim).member_incarnation();
        self.tick_timers.retain(|&(n, _), _| n != victim);
        cluster.wipe_disk(victim);
        let new_inc = cluster.node(victim).member_incarnation();
        assert!(
            new_inc > prev_inc,
            "wipe_disk must allocate a strictly newer member incarnation"
        );
        // Reopen every group on the wiped disk from empty state and install a leader snapshot
        // carrying the group's durable applied state + ConfState (simulating snapshot rejoin).
        for g in 0..NUM_GROUPS {
            let rt = Self::open_voter(cluster, g, victim, &voter_u64s, true)?;
            self.groups[g as usize].voters.insert(victim, rt);

            if let Some(leader) = self.leader_of(g, cluster)
                && leader != victim
            {
                let (snap_msg, snap_idx) = {
                    let lrt = self.groups[g as usize].voters.get(&leader).expect("leader");
                    let applied = lrt.meta.applied;
                    let term = lrt.core.term();
                    if applied > 0 {
                        let snap = Snapshot {
                            data: lrt.meta.encode(),
                            metadata: Some(SnapshotMetadata {
                                conf_state: Some(lrt.core.conf_state()),
                                index: applied,
                                term,
                            }),
                        };
                        let msg = Message {
                            msg_type: MessageType::MsgSnapshot as i32,
                            from: u64::from(leader),
                            to: u64::from(victim),
                            term,
                            snapshot: Some(snap),
                            ..Message::default()
                        };
                        (Some(msg), applied)
                    } else {
                        (None, 0)
                    }
                };
                if let Some(msg) = snap_msg {
                    let acts = self.groups[g as usize]
                        .voters
                        .get_mut(&victim)
                        .expect("victim")
                        .core
                        .on_event(Event::Message(msg));
                    self.handle_actions(cluster, g, victim, acts)?;
                    assert!(snap_idx > 0);
                }
            }
        }
        let tid = cluster.set_timer(victim, TICK_INTERVAL);
        self.tick_timers.insert((victim, tid), ());
        Ok(())
    }
}

fn run_65g_seed(cluster: &mut Cluster<SimDone>) -> Result<(), String> {
    let mut c65 = Cluster65::open(cluster)?;
    c65.schedule_node_ticks(cluster);

    // Phase 1: Initial elections across all 65 groups (control + 64 data slots).
    c65.run_for(cluster, TICK_INTERVAL * 22)?;

    let mut elected_count = 0usize;
    for g in 0..NUM_GROUPS {
        if c65.leader_of(g, cluster).is_some() {
            elected_count += 1;
        }
    }
    if elected_count < NUM_GROUPS as usize {
        // Give any late-tie election one more randomized window.
        c65.run_for(cluster, TICK_INTERVAL * 15)?;
    }

    let mut total_writes = 0u64;
    let mut hot_writes = 0u64;

    // Helper: pick skewed group (~70% hot slots [1,2,3], ~30% control group 0 + cold slots 4..64).
    let pick_group = |rng: &mut sp_sim::SimRng, step: usize| -> u64 {
        if step == 0 {
            return 0; // Always exercise the control group!
        }
        let roll = rng.below(100);
        if roll < 70 {
            HOT_SLOTS[rng.below(HOT_SLOTS.len() as u64) as usize]
        } else if roll < 78 {
            0
        } else {
            4 + rng.below(NUM_GROUPS - 4)
        }
    };

    // Phase 1b: Skewed healthy writes + reads.
    for step in 0..14usize {
        let g = pick_group(cluster.rng(), step);
        if let Some(leader) = c65.leader_of(g, cluster) {
            let key = cluster.rng().below(4) as u32;
            let val = 100 + step as u64;
            if c65.propose_write(cluster, g, leader, key, val)? {
                total_writes += 1;
                if HOT_SLOTS.contains(&g) {
                    hot_writes += 1;
                }
            }
            if step % 3 == 0 {
                c65.run_for(cluster, TICK_INTERVAL * 2)?;
                c65.issue_read(cluster, g, leader, key)?;
            }
        }
    }
    c65.run_for(cluster, TICK_INTERVAL * 5)?;

    // Phase 2: Symmetric OR asymmetric partition of one voter.
    let part_victim = VOTERS[cluster.rng().below(3) as usize];
    let asymmetric = (cluster.seed().0 & 1) == 1;
    for &peer in &VOTERS {
        if peer != part_victim {
            cluster.net.cut(part_victim, peer);
            if !asymmetric {
                cluster.net.cut(peer, part_victim);
            }
        }
    }
    // Attempt a write to the partitioned voter on a hot slot (must NOT falsely ACK if deposed!)
    let _ = c65.propose_write(cluster, HOT_SLOTS[0], part_victim, 0, 999)?;
    // Let majority elect if needed and commit skewed writes while partitioned.
    c65.run_for(cluster, TICK_INTERVAL * 16)?;
    for step in 14..24usize {
        let g = pick_group(cluster.rng(), step);
        if let Some(leader) = c65.leader_of(g, cluster)
            && leader != part_victim
        {
            let key = cluster.rng().below(4) as u32;
            let val = 200 + step as u64;
            if c65.propose_write(cluster, g, leader, key, val)? {
                total_writes += 1;
                if HOT_SLOTS.contains(&g) {
                    hot_writes += 1;
                }
            }
        }
    }
    c65.run_for(cluster, TICK_INTERVAL * 4)?;
    // Heal partition.
    for &peer in &VOTERS {
        if peer != part_victim {
            cluster.net.heal(part_victim, peer);
            cluster.net.heal(peer, part_victim);
        }
    }
    c65.run_for(cluster, TICK_INTERVAL * 5)?;

    // Phase 3: Disk stall on one voter + crash & restart of another voter.
    let stall_victim = VOTERS[(part_victim as usize) % 3];
    cluster.stall_disk(stall_victim, TICK_INTERVAL * 6);
    let crash_victim = VOTERS[(part_victim as usize + 1) % 3];
    let crash_policy = if (cluster.seed().0 & 2) == 0 {
        CrashPolicy::Lose
    } else {
        CrashPolicy::Subset
    };
    c65.crash_and_restart_node(cluster, crash_victim, crash_policy)?;

    for step in 24..32usize {
        let g = pick_group(cluster.rng(), step);
        if let Some(leader) = c65.leader_of(g, cluster) {
            let key = cluster.rng().below(4) as u32;
            let val = 300 + step as u64;
            if c65.propose_write(cluster, g, leader, key, val)? {
                total_writes += 1;
                if HOT_SLOTS.contains(&g) {
                    hot_writes += 1;
                }
            }
        }
    }
    c65.run_for(cluster, TICK_INTERVAL * 8)?;

    // Phase 4: Disk wipe (new incarnation) + snapshot rejoin, followed by post-rejoin writes & reads.
    let wipe_victim = VOTERS[cluster.rng().below(3) as usize];
    c65.wipe_and_snapshot_rejoin(cluster, wipe_victim)?;
    c65.run_for(cluster, TICK_INTERVAL * 10)?;

    for step in 32..38usize {
        let g = pick_group(cluster.rng(), step);
        if let Some(leader) = c65.leader_of(g, cluster) {
            let key = cluster.rng().below(4) as u32;
            let val = 400 + step as u64;
            if c65.propose_write(cluster, g, leader, key, val)? {
                total_writes += 1;
                if HOT_SLOTS.contains(&g) {
                    hot_writes += 1;
                }
            }
            if step % 2 == 0 {
                c65.run_for(cluster, TICK_INTERVAL * 2)?;
                c65.issue_read(cluster, g, leader, key)?;
            }
        }
    }
    // Final convergence window so all commits and snapshot installs finish applying.
    c65.run_for(cluster, TICK_INTERVAL * 12)?;

    if total_writes == 0 || hot_writes == 0 {
        return Err(format!(
            "skewed intake produced no writes (total={total_writes}, hot={hot_writes})"
        ));
    }

    // Verify durable state and run BOTH check_durable AND check_linearizable on EVERY group!
    for g in 0..NUM_GROUPS {
        let gs = &mut c65.groups[g as usize];
        // Pick the highest durable applied MetaImage from disk across running voters as the
        // group's recovered state, and assert every ACKed batch is present on >= 2 voters' disks!
        let mut best_meta: Option<MetaImage> = None;
        let mut voter_metas = Vec::new();
        for &id in &VOTERS {
            let path = format!("g{g}/meta.bin");
            if let Some(bytes) = read_sim_file(&mut cluster.node_mut(id).disk, &path)? {
                let m = MetaImage::decode(&bytes)?;
                if best_meta.as_ref().is_none_or(|cur| m.applied > cur.applied) {
                    best_meta = Some(m.clone());
                }
                voter_metas.push((id, m));
            }
        }
        for (&bid, &(k, _v, idx)) in &gs.acked_batches {
            let durable_copies = voter_metas
                .iter()
                .filter(|(_, m)| m.receipts.get(&bid.0) == Some(&idx) && m.kv.contains_key(&k))
                .count();
            if durable_copies < 2 {
                return Err(format!(
                    "g{g}: ACKed batch {:?} (index {idx}) present on only {durable_copies}/3 disks",
                    bid
                ));
            }
        }
        if let Some(meta) = best_meta {
            gs.history.recovery(meta.to_hist_snapshot());
        }
        check_durable(&gs.history)
            .map_err(|ce| format!("g{g} durability violation: {:?}", ce.violation))?;
        check_linearizable(&gs.history, &KvModel)
            .map_err(|ce| format!("g{g} linearizability violation: {:?}", ce.violation))?;
    }

    Ok(())
}

// obligation: D16-1, R11-2, D7.2-8 kind=sim suite=cluster-65g-sim
#[test]
fn three_voters_65_groups_skewed_intake_faults_and_checked_histories_sim() {
    let suite = ClusterSuite::new("cluster-65g-sim", run_65g_seed)
        .with_config(ClusterConfig::with_nodes(3));
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs > 0);
}
