//! Deterministic multi-voter cluster simulation suites for `sp-replica` (Task 2.11).
//!
//! Runs real [`ReplicaCore`] instances on top of [`sp_sim::Cluster`] (`SimDisk`, `SimNet`,
//! `SimClock`, `History`), persisting WAL entries, hard states, and durable apply cuts to each
//! node's [`sp_sim::SimDisk`] using atomic write-sync-rename-sync_dir steps so crash policies
//! (`Lose`, `Keep`, `Subset`) exercise real disk durability boundaries.
//!
//! Registered suites (`docs/obligations/suites.md`):
//! * `repl-commit-sim` (`D7.1-12`, `D7.1-17`, `D7.1-18`)
//! * `repl-crash-sim` (`D7.1-12`, `D7.1-17`)
//! * `repl-partition-sim` (`D7.1-12`, `D7.1-17`)
//! * `repl-elect-sim` (`I-rep-1`)
//! * `repl-tick-sim` (`O103-1`)
//! * `repl-model-sim` (`I-rmodel-12`)

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use raft::StateRole;
use raft::eraftpb::{ConfState, Entry, HardState, Message, MessageType, SnapshotMetadata};
use raft::protocompat::PbMessageExt;
use sp_model::{Outcome, Stage};
use sp_sim::cluster::{Cluster, ClusterConfig, ClusterEvent, ClusterSuite};
use sp_sim::history::{
    BatchId, Call, OpId, Outcome as HistOutcome, Receipt, Reply, Row, Snapshot as HistSnapshot,
};
use sp_sim::schedule::{
    EventOutcome, ReplayReport, ReplicaEvent, Schedule, ScheduleEvent, SurviveEntry,
};
use sp_sim::{Clock, CrashPolicy, Disk, Mono, NodeId, Rng};

use crate::errors::{ApplyError, CommittedPosition, PersistError};
use crate::node::{Action, Event, MAX_TICK_LAG, ReplicaConfig, ReplicaCore, TICK_INTERVAL};
use crate::seam::RngTimeouts;
use crate::storage::{CacheLimits, ReplicaStorage};

/// Asynchronous completion payload carried by [`Cluster<SimCompletion>`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SimCompletion {
    PersistDone {
        group: u64,
        generation: u64,
        number: u64,
        ok: bool,
    },
    ApplyDone {
        group: u64,
        generation: u64,
        upto: u64,
        ok: bool,
    },
}

// ------------------------------------------------------------------------------------------------
// Crash-consistent binary encoding on `SimDisk` (zero `std::fs`, zero `std::time`)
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
        return Err("unexpected EOF reading u32".to_owned());
    }
    let v = u32::from_le_bytes(src[*pos..*pos + 4].try_into().expect("4 bytes"));
    *pos += 4;
    Ok(v)
}

fn read_u64(src: &[u8], pos: &mut usize) -> Result<u64, String> {
    if *pos + 8 > src.len() {
        return Err("unexpected EOF reading u64".to_owned());
    }
    let v = u64::from_le_bytes(src[*pos..*pos + 8].try_into().expect("8 bytes"));
    *pos += 8;
    Ok(v)
}

fn read_bytes<'a>(src: &'a [u8], pos: &mut usize) -> Result<&'a [u8], String> {
    let len = read_u32(src, pos)? as usize;
    if *pos + len > src.len() {
        return Err("unexpected EOF reading bytes".to_owned());
    }
    let out = &src[*pos..*pos + len];
    *pos += len;
    Ok(out)
}

/// Durable WAL image stored atomically on a voter's [`sp_sim::SimDisk`].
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
        let mut pos = 0usize;
        let mut hs = HardState::default();
        hs.merge_from_bytes(read_bytes(src, &mut pos)?)
            .map_err(|e| format!("decode hs: {e}"))?;
        let mut cs = ConfState::default();
        cs.merge_from_bytes(read_bytes(src, &mut pos)?)
            .map_err(|e| format!("decode cs: {e}"))?;
        let mut snap = SnapshotMetadata::default();
        snap.merge_from_bytes(read_bytes(src, &mut pos)?)
            .map_err(|e| format!("decode snap: {e}"))?;
        let count = read_u32(src, &mut pos)? as usize;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let mut e = Entry::default();
            e.merge_from_bytes(read_bytes(src, &mut pos)?)
                .map_err(|err| format!("decode entry: {err}"))?;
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

/// Durable applied state stored atomically on a voter's [`sp_sim::SimDisk`].
#[derive(Clone, Debug, Default)]
struct MetaImage {
    applied: u64,
    conf_state: ConfState,
    /// `key -> (value, batch_id)`.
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
        let mut pos = 0usize;
        let applied = read_u64(src, &mut pos)?;
        let mut cs = ConfState::default();
        cs.merge_from_bytes(read_bytes(src, &mut pos)?)
            .map_err(|e| format!("decode meta cs: {e}"))?;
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
}

fn write_atomic_sim(
    disk: &mut sp_sim::SimDisk,
    dir: &str,
    name: &str,
    data: &[u8],
) -> Result<(), String> {
    let tmp_path_str = format!("{dir}/{name}.tmp");
    let dst_path_str = format!("{dir}/{name}");
    let tmp_path = Path::new(&tmp_path_str);
    let dst_path = Path::new(&dst_path_str);
    let _ = disk.remove(tmp_path);
    let f = disk
        .create(tmp_path)
        .map_err(|e| format!("create {tmp_path_str}: {e}"))?;
    disk.write_all_at(f, 0, data)
        .map_err(|e| format!("write {tmp_path_str}: {e}"))?;
    disk.sync_data(f)
        .map_err(|e| format!("sync {tmp_path_str}: {e}"))?;
    disk.rename(tmp_path, dst_path)
        .map_err(|e| format!("rename {tmp_path_str}->{dst_path_str}: {e}"))?;
    disk.sync_dir(Path::new(dir))
        .map_err(|e| format!("sync_dir {dir}: {e}"))?;
    Ok(())
}

fn read_sim_file(disk: &mut sp_sim::SimDisk, path_str: &str) -> Result<Option<Vec<u8>>, String> {
    let path = Path::new(path_str);
    match disk.open(path) {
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

/// Wire framing for a KV command proposed inside a replicated entry payload:
/// `[magic "SPKV": 4][op_id: 4][batch_id: 8][key: 4][value: 8]` (28 bytes).
pub fn encode_kv_cmd(op_id: u32, batch_id: u64, key: u32, value: u64) -> Vec<u8> {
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

/// Wire envelope for `SimNet` messages so multi-group tests route messages by group:
/// `[group: 8][eraftpb::Message bytes]`.
fn encode_net_msg(group: u64, msg: &Message) -> Vec<u8> {
    let body = msg.write_to_bytes().expect("encode raft message");
    let mut out = Vec::with_capacity(8 + body.len());
    out.extend_from_slice(&group.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn decode_net_msg(bytes: &[u8]) -> Result<(u64, Message), String> {
    if bytes.len() < 8 {
        return Err("truncated net message".to_owned());
    }
    let group = u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes"));
    let mut msg = Message::default();
    msg.merge_from_bytes(&bytes[8..])
        .map_err(|e| format!("decode raft message: {e}"))?;
    Ok((group, msg))
}

// ------------------------------------------------------------------------------------------------
// Reusable simulated replicated group over `sp_sim::Cluster<SimCompletion>`
// ------------------------------------------------------------------------------------------------

struct PendingPersistOp {
    generation: u64,
    number: u64,
    snapshot: Option<raft::eraftpb::Snapshot>,
    entries: Vec<Entry>,
    hard_state: Option<HardState>,
}

struct PendingApplyOp {
    generation: u64,
    entries: Vec<Entry>,
}

struct VoterRuntime {
    core: ReplicaCore,
    wal_image: WalImage,
    meta_image: MetaImage,
    /// In-flight persists waiting for `SimCompletion::PersistDone`.
    inflight_persists: VecDeque<PendingPersistOp>,
    /// In-flight applies waiting for `SimCompletion::ApplyDone`.
    inflight_applies: VecDeque<PendingApplyOp>,
    /// Applied entry indices recorded in exact apply order.
    applied_log: Vec<(u64, u64, Vec<u8>)>,
    /// Replies emitted by `ReplicaCore`.
    replies: Vec<(u64, Outcome<CommittedPosition>)>,
    /// ReadReady responses emitted by `ReplicaCore`.
    read_ready: Vec<(u64, u64, u64)>,
    /// ReadFailed responses emitted by `ReplicaCore`.
    read_failed: Vec<(u64, sp_model::Fault)>,
    /// Highest WAL index durably synced on `SimDisk`.
    durable_wal_last_index: u64,
    /// Highest Ready number durably synced on `SimDisk`.
    durable_ready_number: u64,
    /// Monotonic completion seq counter.
    seq: u64,
}

/// Multi-voter replicated group driver on [`Cluster<SimCompletion>`].
struct SimGroup {
    group: u64,
    voters: Vec<NodeId>,
    nodes: BTreeMap<NodeId, VoterRuntime>,
    /// Vote safety tracker across crashes: `(node, term) -> candidate_voted_for`.
    granted_votes: BTreeMap<(NodeId, u64), u64>,
    /// Rejected vote responses emitted: `(voter, term, candidate)`.
    rejected_votes: Vec<(NodeId, u64, u64)>,
    /// Client operation metadata for history verification: `token -> (op_id, batch_id, key, value)`.
    client_ops: BTreeMap<u64, (OpId, BatchId, u32, u64)>,
    /// History batches already recorded as `Outcome::Applied` (so each batch records once globally).
    history_applied_batches: BTreeSet<BatchId>,
    /// History op IDs already released/observed.
    history_released_ops: BTreeSet<OpId>,
    /// Count of messages sent by any node (for assertions).
    sent_messages: Vec<(NodeId, NodeId, MessageType, u64, u64)>,
    /// Whether `SimGroup` auto-schedules `Persist` completions onto `cluster.submit_disk`.
    auto_persist: bool,
    /// Whether `SimGroup` auto-schedules `Apply` completions onto `cluster.submit_apply`.
    auto_apply: bool,
    /// Optional per-node hold on persist completions (for deterministic ordering assertions).
    hold_persist_nodes: BTreeSet<NodeId>,
    /// Optional per-node hold on apply completions.
    hold_apply_nodes: BTreeSet<NodeId>,
    /// Tick timing records `(node, scheduled_ns, delivered_ns)`.
    tick_records: Vec<(NodeId, u64, u64)>,
    /// Pending tick timer deadlines `(node, timer_id) -> scheduled_ns`.
    tick_timers: BTreeMap<(NodeId, sp_sim::TimerId), u64>,
}

impl SimGroup {
    fn new(
        cluster: &mut Cluster<SimCompletion>,
        group: u64,
        voters: &[NodeId],
    ) -> Result<Self, String> {
        let voter_u64s: Vec<u64> = voters.iter().map(|&id| u64::from(id)).collect();
        let mut nodes = BTreeMap::new();
        for &id in voters {
            let rt = Self::build_voter(cluster, group, id, &voter_u64s, true)?;
            nodes.insert(id, rt);
        }
        Ok(SimGroup {
            group,
            voters: voters.to_vec(),
            nodes,
            granted_votes: BTreeMap::new(),
            rejected_votes: Vec::new(),
            client_ops: BTreeMap::new(),
            history_applied_batches: BTreeSet::new(),
            history_released_ops: BTreeSet::new(),
            sent_messages: Vec::new(),
            auto_persist: true,
            auto_apply: true,
            hold_persist_nodes: BTreeSet::new(),
            hold_apply_nodes: BTreeSet::new(),
            tick_records: Vec::new(),
            tick_timers: BTreeMap::new(),
        })
    }

    fn build_voter(
        cluster: &mut Cluster<SimCompletion>,
        group: u64,
        id: NodeId,
        voters: &[u64],
        fresh: bool,
    ) -> Result<VoterRuntime, String> {
        let dir = format!("g{group}");
        let wal_file = format!("{dir}/wal.bin");
        let meta_file = format!("{dir}/meta.bin");

        let (wal_image, meta_image, storage) = if fresh {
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
                None => {
                    let cs = ConfState {
                        voters: voters.to_vec(),
                        ..ConfState::default()
                    };
                    WalImage {
                        conf_state: cs,
                        ..WalImage::default()
                    }
                }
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
            .fork(&format!("raft-g{group}-n{id}-gen{owner_gen}"))
            .rng();
        let cfg = ReplicaConfig::new(u64::from(id), group)
            .with_owner_generation(owner_gen)
            .with_applied(meta_image.applied);
        let (core, init_actions) =
            ReplicaCore::open(cfg, storage, Box::new(RngTimeouts::new(timeout_rng)))
                .map_err(|e| format!("open voter {id}: {e}"))?;
        let durable_wal_last_index = wal_image.last_index();

        let mut rt = VoterRuntime {
            core,
            wal_image,
            meta_image,
            inflight_persists: VecDeque::new(),
            inflight_applies: VecDeque::new(),
            applied_log: Vec::new(),
            replies: Vec::new(),
            read_ready: Vec::new(),
            read_failed: Vec::new(),
            durable_wal_last_index,
            durable_ready_number: 0,
            seq: 1,
        };
        // Queue any startup replay actions (committed-unapplied entries!).
        for act in init_actions {
            if let Action::Apply {
                generation,
                entries,
            } = act
            {
                rt.inflight_applies.push_back(PendingApplyOp {
                    generation,
                    entries,
                });
            }
        }
        Ok(rt)
    }

    fn schedule_ticks(&mut self, cluster: &mut Cluster<SimCompletion>) {
        let voters = self.voters.clone();
        for id in voters {
            if cluster.node(id).is_running() {
                self.schedule_next_tick(cluster, id);
            }
        }
    }

    fn schedule_next_tick(&mut self, cluster: &mut Cluster<SimCompletion>, id: NodeId) {
        let scheduled_ns =
            cluster.node(id).clock().now_mono().as_nanos() + TICK_INTERVAL.as_nanos() as u64;
        let tid = cluster.set_timer(id, TICK_INTERVAL);
        self.tick_timers.insert((id, tid), scheduled_ns);
    }

    fn leader(&self) -> Option<NodeId> {
        self.nodes
            .iter()
            .find(|(_, rt)| rt.core.role() == StateRole::Leader && !rt.core.is_latched())
            .map(|(&id, _)| id)
    }

    fn handle_actions(
        &mut self,
        cluster: &mut Cluster<SimCompletion>,
        id: NodeId,
        actions: Vec<Action>,
    ) -> Result<(), String> {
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
                    let rt = self.nodes.get_mut(&id).expect("voter");
                    rt.inflight_persists.push_back(PendingPersistOp {
                        generation,
                        number,
                        snapshot,
                        entries,
                        hard_state,
                    });
                    if self.auto_persist && !self.hold_persist_nodes.contains(&id) {
                        let seq = rt.seq;
                        rt.seq += 1;
                        let cid = cluster.completion_id(id, self.group, seq, number);
                        cluster.submit_disk(
                            id,
                            cid,
                            SimCompletion::PersistDone {
                                group: self.group,
                                generation,
                                number,
                                ok: true,
                            },
                        );
                    }
                }
                Action::Send { to, message } => {
                    let rt = self.nodes.get(&id).expect("voter");
                    // Strict PR-2 invariant: a message cannot leave while a Persist that produced
                    // it is still uncertified! (Checked via `inflight_persists`: any Ready that
                    // emitted Persist must have been certified before its messages release.)
                    if message.get_msg_type() == MessageType::MsgRequestVoteResponse {
                        if message.reject {
                            self.rejected_votes.push((id, message.term, message.to));
                        } else {
                            if let Some(&prev) = self.granted_votes.get(&(id, message.term))
                                && prev != message.to
                            {
                                return Err(format!(
                                    "DOUBLE VOTE on node {id} term {}: voted for {prev} and {}",
                                    message.term, message.to
                                ));
                            }
                            self.granted_votes.insert((id, message.term), message.to);
                        }
                    }
                    self.sent_messages.push((
                        id,
                        to as NodeId,
                        message.get_msg_type(),
                        message.term,
                        rt.durable_ready_number,
                    ));
                    cluster
                        .net
                        .send(id, to as NodeId, encode_net_msg(self.group, &message));
                }
                Action::Apply {
                    generation,
                    entries,
                } => {
                    let rt = self.nodes.get_mut(&id).expect("voter");
                    // Invariant (`D7.1-18`): committed entries MUST already be locally persisted!
                    for e in &entries {
                        if e.index > rt.durable_wal_last_index {
                            return Err(format!(
                                "node {id} emitted Action::Apply for index {} > durable_wal_last_index {}",
                                e.index, rt.durable_wal_last_index
                            ));
                        }
                    }
                    let upto = entries.last().map_or(0, |e| e.index);
                    rt.inflight_applies.push_back(PendingApplyOp {
                        generation,
                        entries,
                    });
                    if self.auto_apply && !self.hold_apply_nodes.contains(&id) {
                        let seq = rt.seq;
                        rt.seq += 1;
                        let cid = cluster.completion_id(id, self.group, seq, upto);
                        cluster.submit_apply(
                            id,
                            cid,
                            SimCompletion::ApplyDone {
                                group: self.group,
                                generation,
                                upto,
                                ok: true,
                            },
                        );
                    }
                }
                Action::Reply { token, outcome } => {
                    let rt = self.nodes.get_mut(&id).expect("voter");
                    rt.replies.push((token, outcome.clone()));
                    if let Some(&(op_id, _batch_id, _key, _val)) = self.client_ops.get(&token)
                        && !self.history_released_ops.contains(&op_id)
                    {
                        match &outcome {
                            Outcome::Applied(pos) => {
                                let reply = Reply::Ack {
                                    receipt: Receipt(pos.index),
                                };
                                cluster.history_mut().release(op_id);
                                cluster.history_mut().sent(op_id, reply.clone());
                                cluster.history_mut().observed(op_id, reply);
                                self.history_released_ops.insert(op_id);
                            }
                            Outcome::NotCommitted(_) => {
                                let reply = Reply::Failed;
                                cluster.history_mut().sent(op_id, reply.clone());
                                cluster.history_mut().observed(op_id, reply);
                                self.history_released_ops.insert(op_id);
                            }
                            Outcome::Ambiguous(_) => {
                                cluster.history_mut().sent(op_id, Reply::Ambiguous);
                                cluster.history_mut().observed(op_id, Reply::Ambiguous);
                                self.history_released_ops.insert(op_id);
                            }
                            Outcome::AppliedRejected(_) => {
                                let reply = Reply::Rejected;
                                cluster.history_mut().release(op_id);
                                cluster.history_mut().sent(op_id, reply.clone());
                                cluster.history_mut().observed(op_id, reply);
                                self.history_released_ops.insert(op_id);
                            }
                        }
                    }
                }
                Action::ReadReady { token, index, term } => {
                    self.nodes
                        .get_mut(&id)
                        .expect("voter")
                        .read_ready
                        .push((token, index, term));
                }
                Action::ReadFailed { token, fault } => {
                    self.nodes
                        .get_mut(&id)
                        .expect("voter")
                        .read_failed
                        .push((token, fault));
                }
                Action::FetchEntries {
                    generation,
                    term,
                    low,
                    high,
                    ctx,
                    ..
                } => {
                    let entries: Vec<Entry> = {
                        let rt = self.nodes.get(&id).expect("voter");
                        rt.wal_image
                            .entries
                            .iter()
                            .filter(|e| e.index >= low && e.index < high)
                            .cloned()
                            .collect()
                    };
                    let next = self.nodes.get_mut(&id).expect("voter").core.on_event(
                        Event::EntriesFetched {
                            generation,
                            term,
                            ctx,
                            entries,
                        },
                    );
                    self.handle_actions(cluster, id, next)?;
                }
                Action::FetchSnapshot { .. }
                | Action::LeaderChanged { .. }
                | Action::Latched { .. } => {}
            }
        }
        Ok(())
    }

    /// Executes the oldest pending `Persist` on `id`, syncing `wal.bin` to `SimDisk` FIRST, then
    /// notifying `ReplicaCore` with `Event::Persisted`.
    fn complete_persist(
        &mut self,
        cluster: &mut Cluster<SimCompletion>,
        id: NodeId,
        generation: u64,
        number: u64,
        ok: bool,
    ) -> Result<bool, String> {
        let Some(rt) = self.nodes.get_mut(&id) else {
            return Ok(false);
        };
        if generation != rt.core.owner_generation() {
            // Stale completion from before a crash: hand to core so it drops & counts it.
            let next = rt.core.on_event(Event::Persisted {
                generation,
                number,
                result: if ok {
                    Ok(())
                } else {
                    Err(PersistError::Io("injected".to_owned()))
                },
            });
            self.handle_actions(cluster, id, next)?;
            return Ok(false);
        }
        let pos = rt
            .inflight_persists
            .iter()
            .position(|p| p.number == number && p.generation == generation);
        let Some(pos) = pos else {
            return Ok(false);
        };
        // Persist every pending op up through `pos` in order to `SimDisk`.
        let mut to_write = Vec::new();
        for _ in 0..=pos {
            if let Some(op) = rt.inflight_persists.pop_front() {
                to_write.push(op);
            }
        }
        if ok {
            for op in &to_write {
                if let Some(snap) = &op.snapshot {
                    let meta = snap.get_metadata();
                    rt.wal_image.snapshot = meta.clone();
                    rt.wal_image.entries.clear();
                    rt.wal_image.conf_state = meta.get_conf_state().clone();
                    rt.wal_image.hard_state.term = rt.wal_image.hard_state.term.max(meta.term);
                    rt.wal_image.hard_state.commit = rt.wal_image.hard_state.commit.max(meta.index);
                }
                if !op.entries.is_empty() {
                    rt.wal_image.apply_entries(&op.entries);
                }
                if let Some(hs) = &op.hard_state {
                    rt.wal_image.hard_state = hs.clone();
                }
            }
            let encoded = rt.wal_image.encode();
            let dir = format!("g{}", self.group);
            let disk = &mut cluster.node_mut(id).disk;
            write_atomic_sim(disk, &dir, "wal.bin", &encoded)?;
            rt.durable_wal_last_index = rt.wal_image.last_index();
            rt.durable_ready_number = rt.durable_ready_number.max(number);
        }
        let next = rt.core.on_event(Event::Persisted {
            generation,
            number,
            result: if ok {
                Ok(())
            } else {
                Err(PersistError::Io("injected persist error".to_owned()))
            },
        });
        self.handle_actions(cluster, id, next)?;
        Ok(true)
    }

    /// Executes the oldest pending `Apply` on `id`, syncing `meta.bin` to `SimDisk` FIRST, then
    /// notifying `ReplicaCore` with `Event::Applied`.
    fn complete_apply(
        &mut self,
        cluster: &mut Cluster<SimCompletion>,
        id: NodeId,
        generation: u64,
        upto: u64,
        ok: bool,
    ) -> Result<bool, String> {
        let Some(rt) = self.nodes.get_mut(&id) else {
            return Ok(false);
        };
        if generation != rt.core.owner_generation() {
            let next = rt.core.on_event(Event::Applied {
                generation,
                upto,
                result: if ok {
                    Ok(())
                } else {
                    Err(ApplyError::Io("injected".to_owned()))
                },
            });
            self.handle_actions(cluster, id, next)?;
            return Ok(false);
        }
        let Some(op) = rt.inflight_applies.pop_front() else {
            return Ok(false);
        };
        let actual_upto = op.entries.last().map_or(upto, |e| e.index);
        if ok {
            for e in &op.entries {
                rt.applied_log.push((e.index, e.term, e.data.clone()));
                if let Some((op_id, batch_id, key, value)) = decode_kv_cmd(&e.data) {
                    rt.meta_image.kv.insert(key, (value, batch_id));
                    rt.meta_image.receipts.insert(batch_id, e.index);
                    let bid = BatchId(batch_id);
                    let outcome = HistOutcome::Applied {
                        index: e.index,
                        receipt: Receipt(e.index),
                    };
                    if self.history_applied_batches.insert(bid) {
                        cluster.history_mut().outcome(OpId(op_id), outcome.clone());
                    }
                    cluster.history_mut().node_outcome(id, OpId(op_id), outcome);
                }
            }
            rt.meta_image.applied = rt.meta_image.applied.max(actual_upto);
            rt.meta_image.conf_state = rt.core.conf_state();
            let encoded = rt.meta_image.encode();
            let dir = format!("g{}", self.group);
            let disk = &mut cluster.node_mut(id).disk;
            write_atomic_sim(disk, &dir, "meta.bin", &encoded)?;
        }
        // Assert `advance_apply_to` has NOT yet advanced `core.applied_index()` past `actual_upto`.
        if ok && rt.core.applied_index() >= actual_upto {
            return Err(format!(
                "advance_apply_to was already called for {} before durable apply completed on node {id}",
                actual_upto
            ));
        }
        let next = rt.core.on_event(Event::Applied {
            generation,
            upto: actual_upto,
            result: if ok {
                Ok(())
            } else {
                Err(ApplyError::Io("injected apply error".to_owned()))
            },
        });
        self.handle_actions(cluster, id, next)?;
        Ok(true)
    }

    /// Crashes `id` under `policy` and restarts it cleanly from its `SimDisk`.
    fn crash_and_restart(
        &mut self,
        cluster: &mut Cluster<SimCompletion>,
        id: NodeId,
        policy: CrashPolicy,
    ) -> Result<(), String> {
        cluster.crash_and_restart_node(id, policy);
        let voter_u64s: Vec<u64> = self.voters.iter().map(|&v| u64::from(v)).collect();
        let rt = Self::build_voter(cluster, self.group, id, &voter_u64s, false)?;
        let startup_applies: Vec<(u64, u64)> = rt
            .inflight_applies
            .iter()
            .filter_map(|op| op.entries.last().map(|e| (op.generation, e.index)))
            .collect();
        let seq_base = rt.seq;
        self.nodes.insert(id, rt);
        if self.auto_apply && !self.hold_apply_nodes.contains(&id) {
            for (i, (generation, upto)) in startup_applies.into_iter().enumerate() {
                let cid = cluster.completion_id(id, self.group, seq_base + i as u64, upto);
                cluster.submit_apply(
                    id,
                    cid,
                    SimCompletion::ApplyDone {
                        group: self.group,
                        generation,
                        upto,
                        ok: true,
                    },
                );
            }
        }
        self.schedule_next_tick(cluster, id);
        Ok(())
    }

    /// Proposes a KV write on `id` and records the invocation in `cluster.history_mut()`.
    fn propose_kv(
        &mut self,
        cluster: &mut Cluster<SimCompletion>,
        id: NodeId,
        token: u64,
        batch_id: u64,
        key: u32,
        value: u64,
    ) -> Result<OpId, String> {
        let op_id = cluster.history_mut().invoke(Call::Write {
            batch: BatchId(batch_id),
            key,
            value,
        });
        self.client_ops
            .insert(token, (op_id, BatchId(batch_id), key, value));
        let payload = encode_kv_cmd(op_id.0, batch_id, key, value);
        let actions = self
            .nodes
            .get_mut(&id)
            .expect("voter")
            .core
            .on_event(Event::Propose { token, payload });
        // If accepted into the log, mark Proposed in history; otherwise mark NoProposal.
        if actions.iter().any(|a| {
            matches!(
                a,
                Action::Reply {
                    outcome: Outcome::NotCommitted(_),
                    ..
                }
            )
        }) {
            cluster.history_mut().no_proposal(op_id);
        } else {
            cluster.history_mut().proposed(op_id);
        }
        self.handle_actions(cluster, id, actions)?;
        Ok(op_id)
    }

    /// Dispatches one [`ClusterEvent`] belonging to this group (returns `true` if handled).
    fn step_event(
        &mut self,
        cluster: &mut Cluster<SimCompletion>,
        ev: &ClusterEvent<SimCompletion>,
    ) -> Result<bool, String> {
        match ev {
            ClusterEvent::Timer { node, timer } => {
                let Some(scheduled_ns) = self.tick_timers.remove(&(*node, *timer)) else {
                    return Ok(false);
                };
                let delivered_ns = cluster.node(*node).clock().now_mono().as_nanos();
                self.tick_records.push((*node, scheduled_ns, delivered_ns));
                if cluster.node(*node).is_running() {
                    let actions = self
                        .nodes
                        .get_mut(node)
                        .expect("voter")
                        .core
                        .on_event(Event::Tick);
                    self.handle_actions(cluster, *node, actions)?;
                    self.schedule_next_tick(cluster, *node);
                }
                Ok(true)
            }
            ClusterEvent::Completion {
                node, completion, ..
            } => match completion.result {
                SimCompletion::PersistDone {
                    group,
                    generation,
                    number,
                    ok,
                } if group == self.group => {
                    self.complete_persist(cluster, *node, generation, number, ok)?;
                    Ok(true)
                }
                SimCompletion::ApplyDone {
                    group,
                    generation,
                    upto,
                    ok,
                } if group == self.group => {
                    self.complete_apply(cluster, *node, generation, upto, ok)?;
                    Ok(true)
                }
                _ => Ok(false),
            },
            ClusterEvent::Message(delivery) => {
                let (group, msg) = decode_net_msg(&delivery.payload)?;
                if group != self.group {
                    return Ok(false);
                }
                if cluster.node(delivery.to).is_running() {
                    let actions = self
                        .nodes
                        .get_mut(&delivery.to)
                        .expect("voter")
                        .core
                        .on_event(Event::Message(msg));
                    self.handle_actions(cluster, delivery.to, actions)?;
                }
                Ok(true)
            }
        }
    }

    /// Drives the cluster event loop until virtual time reaches `until` or `max_steps` events run.
    fn run_until(
        &mut self,
        cluster: &mut Cluster<SimCompletion>,
        until: Mono,
        max_steps: usize,
    ) -> Result<usize, String> {
        let mut steps = 0usize;
        while steps < max_steps && cluster.now_mono() < until {
            let Some(ev) = cluster.next_event() else {
                break;
            };
            self.step_event(cluster, &ev)?;
            steps += 1;
        }
        Ok(steps)
    }

    /// Drives until a leader is elected and all 3 voters have finished persisting and applying the
    /// initial election commit so no leftover election persist/apply is in flight.
    fn elect_leader(&mut self, cluster: &mut Cluster<SimCompletion>) -> Result<NodeId, String> {
        let deadline = cluster.now_mono().plus(Duration::from_secs(10));
        for _ in 0..8_000 {
            if let Some(lid) = self.leader() {
                let all_settled = self.voters.iter().all(|id| {
                    let rt = &self.nodes[id];
                    rt.core.committed_index() >= 1
                        && rt.core.applied_index() >= 1
                        && rt.inflight_persists.is_empty()
                        && rt.inflight_applies.is_empty()
                });
                if all_settled {
                    return Ok(lid);
                }
            }
            if cluster.now_mono() >= deadline {
                break;
            }
            let Some(ev) = cluster.next_event() else {
                break;
            };
            self.step_event(cluster, &ev)?;
        }
        Err("failed to elect and settle a leader within 10s virtual time".to_owned())
    }

    fn record_recovery_snapshot(&self, cluster: &mut Cluster<SimCompletion>, node: NodeId) {
        let rt = &self.nodes[&node];
        let mut rows = BTreeMap::new();
        for (&k, &(v, b)) in &rt.meta_image.kv {
            rows.insert(
                k,
                Row {
                    value: v,
                    batch: BatchId(b),
                },
            );
        }
        let mut receipts = BTreeMap::new();
        for (&b, &r) in &rt.meta_image.receipts {
            receipts.insert(BatchId(b), Receipt(r));
        }
        cluster
            .history_mut()
            .recovery(HistSnapshot { rows, receipts });
    }
}

// ------------------------------------------------------------------------------------------------
// Suite 1: `repl-commit-sim` (`D7.1-12`, `D7.1-17`, `D7.1-18`)
// ------------------------------------------------------------------------------------------------

fn body_follower_sends_no_response_before_certify(
    c: &mut Cluster<SimCompletion>,
) -> Result<(), String> {
    let mut g = SimGroup::new(c, 1, &[1, 2, 3])?;
    g.schedule_ticks(c);
    let leader = g.elect_leader(c)?;
    let follower = g.voters.iter().copied().find(|&v| v != leader).expect("f");

    // Hold persistence on `follower` so we can inspect the exact boundary before `Persisted`.
    g.hold_persist_nodes.insert(follower);
    let sent_before = g.sent_messages.len();
    g.propose_kv(c, leader, 10, 100, 1, 42)?;

    // Drive until `follower` receives the AppendReq and queues its Persist.
    let deadline = c.now_mono().plus(Duration::from_secs(2));
    while c.now_mono() < deadline && g.nodes[&follower].inflight_persists.is_empty() {
        let Some(ev) = c.next_event() else {
            break;
        };
        g.step_event(c, &ev)?;
    }
    let pending_num = g.nodes[&follower]
        .inflight_persists
        .front()
        .map(|p| (p.generation, p.number))
        .ok_or("follower never received an AppendReq requiring persistence")?;
    if g.nodes[&follower].core.held_message_count() == 0 {
        return Err("follower must hold its AppendResp until Persisted".to_owned());
    }
    // Verify ZERO MsgAppendResponse left `follower` before its persist was certified.
    let premature_ack = g.sent_messages[sent_before..]
        .iter()
        .any(|&(from, _, ty, _, _)| from == follower && ty == MessageType::MsgAppendResponse);
    if premature_ack {
        return Err(
            "follower sent MsgAppendResponse BEFORE its entries/hard_state were certified"
                .to_owned(),
        );
    }

    // Now certify `follower`'s persist and verify its AppendResp is released.
    g.hold_persist_nodes.remove(&follower);
    g.complete_persist(c, follower, pending_num.0, pending_num.1, true)?;
    let sent_after = g.sent_messages[sent_before..]
        .iter()
        .any(|&(from, _, ty, _, _)| from == follower && ty == MessageType::MsgAppendResponse);
    if !sent_after {
        return Err("follower must release MsgAppendResponse after Persisted".to_owned());
    }
    let finish = c.now_mono().plus(Duration::from_secs(2));
    g.run_until(c, finish, 500)?;
    g.record_recovery_snapshot(c, leader);
    Ok(())
}

pub fn suite_follower_sends_no_response_before_certify() -> ClusterSuite<SimCompletion> {
    ClusterSuite::new(
        "repl-commit-sim",
        body_follower_sends_no_response_before_certify,
    )
}

fn body_no_message_leaves_before_ready_certified(
    c: &mut Cluster<SimCompletion>,
) -> Result<(), String> {
    let mut g = SimGroup::new(c, 1, &[1, 2, 3])?;
    g.schedule_ticks(c);
    let leader = g.elect_leader(c)?;

    // Hold persistence on ALL nodes (leader AND followers) — strict PR-2!
    for &id in &g.voters.clone() {
        g.hold_persist_nodes.insert(id);
    }

    let sent_before_propose = g.sent_messages.len();
    g.propose_kv(c, leader, 11, 101, 2, 77)?;

    // Leader's Ready has new entry -> strict PR-2 MUST hold leader's MsgAppend before Persisted!
    let leader_pending = g.nodes[&leader]
        .inflight_persists
        .front()
        .map(|p| (p.generation, p.number))
        .ok_or("leader proposal must emit Action::Persist")?;
    let leader_sent_premature = g.sent_messages[sent_before_propose..]
        .iter()
        .any(|&(from, _, ty, _, _)| from == leader && ty == MessageType::MsgAppend);
    if leader_sent_premature {
        return Err(
            "PR-2 violated: leader sent MsgAppend before its own Ready was certified".to_owned(),
        );
    }
    if g.nodes[&leader].core.held_message_count() == 0 {
        return Err("leader must hold outgoing messages while Ready is uncertified".to_owned());
    }

    // Certify leader's Ready -> MsgAppend now leaves to followers.
    g.complete_persist(c, leader, leader_pending.0, leader_pending.1, true)?;
    let leader_sent_after = g.sent_messages[sent_before_propose..]
        .iter()
        .any(|&(from, _, ty, _, _)| from == leader && ty == MessageType::MsgAppend);
    if !leader_sent_after {
        return Err("leader must release held MsgAppend upon Persisted".to_owned());
    }

    // Deliver to followers while followers' persists are STILL held -> ZERO follower AppendResp
    // acknowledging the new entry (once a follower queues its Persist for the entry, ZERO messages
    // may leave it until Persisted)!
    let until = c.now_mono().plus(Duration::from_millis(80));
    let mut follower_queued_at: BTreeMap<NodeId, usize> = BTreeMap::new();
    for _ in 0..100 {
        if c.now_mono() >= until {
            break;
        }
        let Some(ev) = c.next_event() else {
            break;
        };
        g.step_event(c, &ev)?;
        for &id in &g.voters {
            if id != leader && !g.nodes[&id].inflight_persists.is_empty() {
                follower_queued_at
                    .entry(id)
                    .or_insert(g.sent_messages.len());
            }
        }
    }
    if follower_queued_at.is_empty() {
        return Err("no follower queued a Persist for the replicated entry".to_owned());
    }
    for (fid, idx_when_queued) in &follower_queued_at {
        let premature = g.sent_messages[*idx_when_queued..]
            .iter()
            .any(|&(from, _, _, _, _)| from == *fid);
        if premature {
            return Err(format!(
                "PR-2 violated: follower {fid} sent a message while its Ready persist was uncertified"
            ));
        }
        if g.nodes[fid].core.held_message_count() == 0 {
            return Err(format!(
                "PR-2 violated: follower {fid} should hold its AppendResp until Persisted"
            ));
        }
    }

    // Certify followers and let commit complete cleanly.
    g.hold_persist_nodes.clear();
    for &id in &g.voters.clone() {
        while let Some(p) = g.nodes[&id]
            .inflight_persists
            .back()
            .map(|p| (p.generation, p.number))
        {
            g.complete_persist(c, id, p.0, p.1, true)?;
        }
    }
    let finish = c.now_mono().plus(Duration::from_secs(2));
    g.run_until(c, finish, 500)?;
    let acked = g.nodes[&leader]
        .replies
        .iter()
        .any(|(tok, out)| *tok == 11 && matches!(out, Outcome::Applied(_)));
    if !acked {
        return Err("proposal did not commit and apply after all persists certified".to_owned());
    }
    g.record_recovery_snapshot(c, leader);
    Ok(())
}

pub fn suite_no_message_leaves_before_ready_certified() -> ClusterSuite<SimCompletion> {
    ClusterSuite::new(
        "repl-commit-sim",
        body_no_message_leaves_before_ready_certified,
    )
}

fn body_advance_apply_waits_for_durable_apply(
    c: &mut Cluster<SimCompletion>,
) -> Result<(), String> {
    let mut g = SimGroup::new(c, 1, &[1, 2, 3])?;
    g.schedule_ticks(c);
    let leader = g.elect_leader(c)?;
    let applied_before = g.nodes[&leader].core.applied_index();

    // Hold apply on the leader so committed entries queue in `inflight_applies`.
    g.hold_apply_nodes.insert(leader);
    g.propose_kv(c, leader, 12, 102, 3, 99)?;

    let deadline = c.now_mono().plus(Duration::from_secs(2));
    while c.now_mono() < deadline && g.nodes[&leader].inflight_applies.is_empty() {
        let Some(ev) = c.next_event() else {
            break;
        };
        g.step_event(c, &ev)?;
    }
    if g.nodes[&leader].inflight_applies.is_empty() {
        return Err("leader never emitted Action::Apply for committed entry".to_owned());
    }
    if g.nodes[&leader].core.applied_index() != applied_before {
        return Err(format!(
            "advance_apply_to advanced applied_index from {applied_before} to {} before durable apply",
            g.nodes[&leader].core.applied_index()
        ));
    }
    if g.nodes[&leader].replies.iter().any(|(tok, _)| *tok == 12) {
        return Err("leader emitted Reply before durable apply completed".to_owned());
    }

    // Complete durable apply and verify `applied_index` and `Reply::Applied` now advance.
    g.hold_apply_nodes.remove(&leader);
    let (owner_gen, upto) = g.nodes[&leader]
        .inflight_applies
        .front()
        .map(|op| (op.generation, op.entries.last().expect("entry").index))
        .expect("inflight apply");
    g.complete_apply(c, leader, owner_gen, upto, true)?;
    if g.nodes[&leader].core.applied_index() < upto {
        return Err("applied_index did not advance after Event::Applied".to_owned());
    }
    if !g.nodes[&leader]
        .replies
        .iter()
        .any(|(tok, out)| *tok == 12 && matches!(out, Outcome::Applied(_)))
    {
        return Err("Reply::Applied was not emitted after durable apply".to_owned());
    }
    g.record_recovery_snapshot(c, leader);
    Ok(())
}

pub fn suite_advance_apply_waits_for_durable_apply() -> ClusterSuite<SimCompletion> {
    ClusterSuite::new(
        "repl-commit-sim",
        body_advance_apply_waits_for_durable_apply,
    )
}

fn body_committed_entries_applied_after_local_persist(
    c: &mut Cluster<SimCompletion>,
) -> Result<(), String> {
    let mut g = SimGroup::new(c, 1, &[1, 2, 3])?;
    g.schedule_ticks(c);
    let leader = g.elect_leader(c)?;

    // Propose multiple entries under network jitter and verify `Action::Apply` on every voter
    // NEVER receives an entry above `durable_wal_last_index` (enforced inside `handle_actions`).
    for i in 1..=6u64 {
        g.propose_kv(c, leader, 20 + i, 200 + i, i as u32, i * 10)?;
        let step_until = c.now_mono().plus(Duration::from_millis(120));
        g.run_until(c, step_until, 300)?;
    }
    let settle_until = c.now_mono().plus(Duration::from_secs(2));
    g.run_until(c, settle_until, 2_000)?;

    for &id in &g.voters {
        let rt = &g.nodes[&id];
        if rt.core.applied_index() > rt.durable_wal_last_index {
            return Err(format!(
                "voter {id} applied_index {} > durable_wal_last_index {}",
                rt.core.applied_index(),
                rt.durable_wal_last_index
            ));
        }
        if rt.core.applied_index() < 6 {
            return Err(format!(
                "voter {id} did not apply committed entries: applied={}",
                rt.core.applied_index()
            ));
        }
    }
    g.record_recovery_snapshot(c, leader);
    Ok(())
}

pub fn suite_committed_entries_applied_after_local_persist() -> ClusterSuite<SimCompletion> {
    ClusterSuite::new(
        "repl-commit-sim",
        body_committed_entries_applied_after_local_persist,
    )
}

fn body_commit_needs_two_durable_copies(c: &mut Cluster<SimCompletion>) -> Result<(), String> {
    let mut g = SimGroup::new(c, 1, &[1, 2, 3])?;
    g.schedule_ticks(c);
    let leader = g.elect_leader(c)?;
    let others: Vec<NodeId> = g.voters.iter().copied().filter(|&v| v != leader).collect();
    let f_live = others[0];
    let f_cut = others[1];

    // Cut `f_cut` completely so only `{leader, f_live}` can communicate.
    c.net.cut(leader, f_cut);
    c.net.cut(f_cut, leader);
    c.net.cut(f_live, f_cut);
    c.net.cut(f_cut, f_live);

    let commit_before = g.nodes[&leader].core.committed_index();
    let sent_before = g.sent_messages.len();
    // Hold persist on `leader` AND `f_live`: 0 durable copies -> unpersisted leader MUST NOT
    // count its own entry, MUST NOT commit, and MUST NOT send MsgAppend (PR-2).
    g.hold_persist_nodes.insert(leader);
    g.hold_persist_nodes.insert(f_live);
    g.propose_kv(c, leader, 30, 300, 1, 111)?;
    if g.nodes[&leader].core.persisted_index() >= g.nodes[&leader].core.last_index() {
        return Err("leader persisted_index advanced before Event::Persisted".to_owned());
    }
    if g.nodes[&leader].core.committed_index() > commit_before {
        return Err("leader committed an unpersisted own entry".to_owned());
    }
    if g.sent_messages[sent_before..]
        .iter()
        .any(|&(from, _, ty, _, _)| from == leader && ty == MessageType::MsgAppend)
    {
        return Err("leader sent MsgAppend before its own entry was persisted".to_owned());
    }

    // Certify ONLY `leader` (1 of 3 durable copies) -> MUST NOT commit yet!
    let l_p = g.nodes[&leader]
        .inflight_persists
        .back()
        .map(|p| (p.generation, p.number))
        .ok_or("leader missing persist")?;
    g.complete_persist(c, leader, l_p.0, l_p.1, true)?;
    let mid = c.now_mono().plus(Duration::from_millis(150));
    g.run_until(c, mid, 200)?;
    if g.nodes[&leader].core.committed_index() > commit_before {
        return Err("committed with only 1 durable copy (leader only)".to_owned());
    }
    if g.nodes[&f_live].inflight_persists.is_empty() {
        return Err("f_live did not receive replicated entry while persist held".to_owned());
    }

    // Now certify `f_live` (and flush any remaining held persists on leader/f_live) -> 2 of 3 durable!
    g.hold_persist_nodes.clear();
    for id in [f_live, leader] {
        while let Some(p) = g.nodes[&id]
            .inflight_persists
            .back()
            .map(|p| (p.generation, p.number))
        {
            g.complete_persist(c, id, p.0, p.1, true)?;
        }
    }
    let finish = c.now_mono().plus(Duration::from_secs(2));
    g.run_until(c, finish, 1_000)?;
    if g.nodes[&leader].core.committed_index() <= commit_before {
        return Err("failed to commit once 2 of 3 copies were durable".to_owned());
    }
    if !g.nodes[&leader]
        .replies
        .iter()
        .any(|(tok, out)| *tok == 30 && matches!(out, Outcome::Applied(_)))
    {
        return Err("leader did not ACK after 2-of-3 durable commit and apply".to_owned());
    }
    g.record_recovery_snapshot(c, leader);
    Ok(())
}

pub fn suite_commit_needs_two_durable_copies() -> ClusterSuite<SimCompletion> {
    ClusterSuite::new("repl-commit-sim", body_commit_needs_two_durable_copies)
}

// ------------------------------------------------------------------------------------------------
// Suite 2: `repl-crash-sim` (`D7.1-12`, `D7.1-17`)
// ------------------------------------------------------------------------------------------------

fn body_no_double_vote_across_crash(c: &mut Cluster<SimCompletion>) -> Result<(), String> {
    let mut g = SimGroup::new(c, 1, &[1, 2, 3])?;
    // Node 1 campaigns directly in term 1 to send real VoteReq to node 2 (bypassing pre-vote by
    // driving pre-vote response first, or using direct MsgRequestVote).
    let target_term = 2u64;
    let make_vote_req = |from: u64, to: u64, term: u64| {
        let mut m = Message::default();
        m.set_msg_type(MessageType::MsgRequestVote);
        m.from = from;
        m.to = to;
        m.term = term;
        m.index = 0;
        m.log_term = 0;
        m
    };

    // Phase 1: crash-BEFORE-persist. Hold persist on node 2 when candidate 1 asks for a vote in
    // `target_term`; ZERO VoteResp may leave, and crashing with `Lose` leaves node 2 clean with
    // no vote granted on the wire.
    g.hold_persist_nodes.insert(2);
    let actions = g
        .nodes
        .get_mut(&2)
        .expect("n2")
        .core
        .on_event(Event::Message(make_vote_req(1, 2, target_term)));
    g.handle_actions(c, 2, actions)?;

    // Before persist completes, ZERO vote responses have left node 2!
    if g.sent_messages
        .iter()
        .any(|&(from, _, ty, _, _)| from == 2 && ty == MessageType::MsgRequestVoteResponse)
    {
        return Err("node 2 sent VoteResp before persisting its vote".to_owned());
    }
    g.crash_and_restart(c, 2, CrashPolicy::Lose)?;
    if g.granted_votes.contains_key(&(2, target_term)) {
        return Err("node 2 granted a vote on the wire before persist".to_owned());
    }

    // Phase 2: crash-AFTER-persist. Candidate 1 asks again after restart; node 2 persists its vote
    // durably on SimDisk and releases the VoteResp grant.
    let actions = g
        .nodes
        .get_mut(&2)
        .expect("n2")
        .core
        .on_event(Event::Message(make_vote_req(1, 2, target_term)));
    g.handle_actions(c, 2, actions)?;
    if g.sent_messages
        .iter()
        .any(|&(from, _, ty, _, _)| from == 2 && ty == MessageType::MsgRequestVoteResponse)
    {
        return Err("node 2 sent VoteResp before persisting its vote on retry".to_owned());
    }

    // Complete persist -> vote for node 1 in `target_term` is now durable on SimDisk and sent!
    let (owner_gen, num) = g.nodes[&2]
        .inflight_persists
        .front()
        .map(|p| (p.generation, p.number))
        .ok_or("node 2 did not persist vote")?;
    g.complete_persist(c, 2, owner_gen, num, true)?;
    if g.granted_votes.get(&(2, target_term)) != Some(&1) {
        return Err("node 2 did not grant vote to candidate 1".to_owned());
    }

    // Crash node 2 with a seeded CrashPolicy and restart from SimDisk!
    let policy = match c.rng().below(3) {
        0 => CrashPolicy::Lose,
        1 => CrashPolicy::Keep,
        _ => CrashPolicy::Subset,
    };
    g.hold_persist_nodes.remove(&2);
    g.crash_and_restart(c, 2, policy)?;

    // Now candidate 3 requests a vote in the SAME `target_term`: node 2 MUST explicitly reject it!
    let actions = g
        .nodes
        .get_mut(&2)
        .expect("n2")
        .core
        .on_event(Event::Message(make_vote_req(3, 2, target_term)));
    g.handle_actions(c, 2, actions)?;
    let until = c.now_mono().plus(Duration::from_millis(50));
    g.run_until(c, until, 100)?;

    if !g
        .rejected_votes
        .iter()
        .any(|&(voter, term, cand)| voter == 2 && term == target_term && cand == 3)
    {
        return Err(
            "restarted voter 2 did not emit an explicit reject VoteResp to candidate 3".to_owned(),
        );
    }
    // `handle_actions` already errors on any double vote; verify durable hard_state still says vote == 1.
    let hs = g.nodes[&2].core.storage().hard_state_now();
    if hs.term != target_term || hs.vote != 1 {
        return Err(format!(
            "restarted voter 2 lost durable vote: term={}, vote={}",
            hs.term, hs.vote
        ));
    }
    Ok(())
}

pub fn suite_no_double_vote_across_crash() -> ClusterSuite<SimCompletion> {
    ClusterSuite::new("repl-crash-sim", body_no_double_vote_across_crash)
}

fn body_restart_replays_committed_unapplied_before_serving(
    c: &mut Cluster<SimCompletion>,
) -> Result<(), String> {
    let mut g = SimGroup::new(c, 1, &[1, 2, 3])?;
    g.schedule_ticks(c);
    let leader = g.elect_leader(c)?;
    let follower = g.voters.iter().copied().find(|&v| v != leader).expect("f");

    // First commit entry 1 normally across all nodes.
    g.propose_kv(c, leader, 40, 400, 1, 10)?;
    let t1 = c.now_mono().plus(Duration::from_secs(1));
    g.run_until(c, t1, 800)?;

    // Now hold apply on `follower` so committed entries 2 and 3 persist in `follower`'s WAL with
    // updated `hard_state.commit`, while `meta.bin` stays at the older `applied` cut!
    let old_applied = g.nodes[&follower].core.applied_index();
    g.hold_apply_nodes.insert(follower);
    g.propose_kv(c, leader, 41, 401, 2, 20)?;
    g.propose_kv(c, leader, 42, 402, 3, 30)?;
    let t2 = c.now_mono().plus(Duration::from_secs(1));
    g.run_until(c, t2, 1_000)?;

    if g.nodes[&follower].wal_image.hard_state.commit <= old_applied {
        return Err("follower WAL commit did not advance past old applied cut".to_owned());
    }
    if g.nodes[&follower].meta_image.applied != old_applied {
        return Err("follower meta applied should still be at old_applied".to_owned());
    }
    let expected_commit = g.nodes[&follower].wal_image.hard_state.commit;
    let expected_term = g.nodes[&follower].wal_image.hard_state.term;

    // Crash and restart `follower` while still holding apply so we can observe the pre-serving gate!
    let policy = match c.rng().below(3) {
        0 => CrashPolicy::Lose,
        1 => CrashPolicy::Keep,
        _ => CrashPolicy::Subset,
    };
    g.crash_and_restart(c, follower, policy)?;

    let rt = &g.nodes[&follower];
    if rt.core.term() != expected_term {
        return Err(format!(
            "recovered term {} != expected {expected_term}",
            rt.core.term()
        ));
    }
    if rt.core.conf_state().voters != vec![1, 2, 3] {
        return Err("recovered conf_state voters mismatch".to_owned());
    }
    if rt.core.applied_index() != old_applied {
        return Err(format!(
            "recovered applied_index {} != old_applied {old_applied}",
            rt.core.applied_index()
        ));
    }
    if rt.core.is_serving() {
        return Err(
            "restarted node must NOT serve before replaying committed-unapplied entries".to_owned(),
        );
    }
    if rt.inflight_applies.is_empty() {
        return Err(
            "restart must immediately emit Action::Apply for committed-unapplied entries"
                .to_owned(),
        );
    }

    // Propose and ReadIndex while `!is_serving()` MUST be refused `CatchingUp`!
    let refused_prop = g
        .nodes
        .get_mut(&follower)
        .expect("f")
        .core
        .on_event(Event::Propose {
            token: 999,
            payload: b"too-early".to_vec(),
        });
    if !refused_prop.iter().any(|a| {
        matches!(
            a,
            Action::Reply { token: 999, outcome }
                if outcome.stage() == Some(Stage::NotCommitted)
                && outcome.fault().is_some_and(|f| f.detail() == "catching_up" && f.retryable())
        )
    }) {
        return Err(format!(
            "expected CatchingUp refusal before replay finishes, got {refused_prop:?}"
        ));
    }
    let refused_read = g
        .nodes
        .get_mut(&follower)
        .expect("f")
        .core
        .on_event(Event::ReadIndex { token: 998 });
    if !refused_read.iter().any(|a| {
        matches!(
            a,
            Action::ReadFailed { token: 998, fault }
                if fault.detail() == "catching_up" && fault.retryable()
        )
    }) {
        return Err("expected ReadFailed(CatchingUp) before replay finishes".to_owned());
    }

    // Complete startup replay apply -> node becomes serving and KV state has keys 1, 2, 3!
    g.hold_apply_nodes.remove(&follower);
    while let Some((owner_gen, upto)) = g.nodes[&follower]
        .inflight_applies
        .front()
        .map(|op| (op.generation, op.entries.last().expect("e").index))
    {
        g.complete_apply(c, follower, owner_gen, upto, true)?;
    }
    if !g.nodes[&follower].core.is_serving() {
        return Err(
            "node should be serving after replaying committed-unapplied entries".to_owned(),
        );
    }
    if g.nodes[&follower].core.applied_index() < expected_commit {
        return Err("applied_index did not reach recovered commit".to_owned());
    }
    if g.nodes[&follower].meta_image.kv.get(&2).map(|&(v, _)| v) != Some(20)
        || g.nodes[&follower].meta_image.kv.get(&3).map(|&(v, _)| v) != Some(30)
    {
        return Err("replayed KV rows missing after restart".to_owned());
    }
    g.record_recovery_snapshot(c, follower);
    Ok(())
}

pub fn suite_restart_replays_committed_unapplied_before_serving() -> ClusterSuite<SimCompletion> {
    ClusterSuite::new(
        "repl-crash-sim",
        body_restart_replays_committed_unapplied_before_serving,
    )
}

// ------------------------------------------------------------------------------------------------
// Suite 3: `repl-partition-sim` (`D7.1-12`, `D7.1-17`)
// ------------------------------------------------------------------------------------------------

fn body_conflicting_suffix_replaced(c: &mut Cluster<SimCompletion>) -> Result<(), String> {
    let mut g = SimGroup::new(c, 1, &[1, 2, 3])?;
    g.schedule_ticks(c);
    let old_leader = g.elect_leader(c)?;
    let others: Vec<NodeId> = g
        .voters
        .iter()
        .copied()
        .filter(|&v| v != old_leader)
        .collect();

    // Commit one baseline entry while all 3 voters are connected.
    g.propose_kv(c, old_leader, 50, 500, 1, 1)?;
    let t1 = c.now_mono().plus(Duration::from_secs(1));
    g.run_until(c, t1, 800)?;

    // Isolate `old_leader` from `{others[0], others[1]}`.
    for &p in &others {
        c.net.cut(old_leader, p);
        c.net.cut(p, old_leader);
    }

    // Propose a conflicting uncommitted entry on isolated `old_leader` (persisted locally to its WAL).
    let stale_key = 99u32;
    let stale_val = 9999u64;
    g.propose_kv(c, old_leader, 51, 501, stale_key, stale_val)?;
    let t2 = c.now_mono().plus(Duration::from_millis(100));
    g.run_until(c, t2, 200)?;

    // Let the majority `{others[0], others[1]}` elect a new leader and commit two entries.
    let deadline = c.now_mono().plus(Duration::from_secs(30));
    let mut new_leader = None;
    while c.now_mono() < deadline {
        if let Some(&id) = others
            .iter()
            .find(|&&id| g.nodes[&id].core.role() == StateRole::Leader)
            && g.nodes[&id].core.term() > g.nodes[&old_leader].core.term()
            && g.nodes[&id].core.committed_index() >= g.nodes[&id].core.last_index()
        {
            new_leader = Some(id);
            break;
        }
        let Some(ev) = c.next_event() else {
            break;
        };
        g.step_event(c, &ev)?;
    }
    let new_leader = new_leader.ok_or("majority partition failed to elect a new leader")?;
    g.propose_kv(c, new_leader, 52, 502, 2, 200)?;
    g.propose_kv(c, new_leader, 53, 503, 3, 300)?;
    let t3 = c.now_mono().plus(Duration::from_secs(1));
    g.run_until(c, t3, 1_000)?;

    // Heal partition: `old_leader` becomes follower, truncates conflicting suffix, and applies new log.
    for &p in &others {
        c.net.heal(old_leader, p);
        c.net.heal(p, old_leader);
    }
    let t4 = c.now_mono().plus(Duration::from_secs(2));
    g.run_until(c, t4, 2_000)?;

    // Verify `old_leader` NEVER applied or acknowledged the conflicting entry (`stale_key`).
    if g.nodes[&old_leader].meta_image.kv.contains_key(&stale_key) {
        return Err("conflicting old suffix entry was applied on old_leader".to_owned());
    }
    if g.nodes[&old_leader]
        .replies
        .iter()
        .any(|(tok, out)| *tok == 51 && matches!(out, Outcome::Applied(_)))
    {
        return Err("conflicting old suffix entry was acknowledged as Applied".to_owned());
    }
    // Verify definite NotCommitted reply for the replaced entry (token 51)!
    if !g.nodes[&old_leader]
        .replies
        .iter()
        .any(|(tok, out)| *tok == 51 && matches!(out, Outcome::NotCommitted(_)))
    {
        return Err("replaced conflicting proposal must receive definite NotCommitted".to_owned());
    }
    // Verify all 3 voters converged on identical KV state!
    let expected_kv = g.nodes[&new_leader].meta_image.kv.clone();
    for &id in &g.voters {
        if g.nodes[&id].meta_image.kv != expected_kv {
            return Err(format!(
                "voter {id} KV state {:?} diverged from leader {:?}",
                g.nodes[&id].meta_image.kv, expected_kv
            ));
        }
    }
    g.record_recovery_snapshot(c, old_leader);
    Ok(())
}

pub fn suite_conflicting_suffix_replaced() -> ClusterSuite<SimCompletion> {
    ClusterSuite::new("repl-partition-sim", body_conflicting_suffix_replaced)
}

fn body_deposed_leader_never_acks_uncommitted(
    c: &mut Cluster<SimCompletion>,
) -> Result<(), String> {
    let mut g = SimGroup::new(c, 1, &[1, 2, 3])?;
    g.schedule_ticks(c);
    let old_leader = g.elect_leader(c)?;
    let others: Vec<NodeId> = g
        .voters
        .iter()
        .copied()
        .filter(|&v| v != old_leader)
        .collect();

    // Partition `old_leader`.
    for &p in &others {
        c.net.cut(old_leader, p);
        c.net.cut(p, old_leader);
    }

    // Propose two entries on partitioned `old_leader`: token 61 (will be overwritten after heal)
    // and token 62 (will hit caller deadline while undecided after step-down -> Ambiguous!).
    g.propose_kv(c, old_leader, 61, 601, 10, 1000)?;
    g.propose_kv(c, old_leader, 62, 602, 11, 1100)?;
    let t1 = c.now_mono().plus(Duration::from_millis(200));
    g.run_until(c, t1, 200)?;

    // Wait for `old_leader` to step down via `check_quorum` OR majority to elect a new leader.
    let deadline = c.now_mono().plus(Duration::from_secs(30));
    let mut new_leader = None;
    while c.now_mono() < deadline {
        if let Some(&id) = others
            .iter()
            .find(|&&id| g.nodes[&id].core.role() == StateRole::Leader)
            && g.nodes[&id].core.term() > g.nodes[&old_leader].core.term()
        {
            new_leader = Some(id);
            break;
        }
        let Some(ev) = c.next_event() else {
            break;
        };
        g.step_event(c, &ev)?;
    }
    let new_leader = new_leader.ok_or("majority failed to elect new leader")?;

    // Fire deadline for token 62 on deposed `old_leader` while still undecided -> Ambiguous!
    let dl_actions = g
        .nodes
        .get_mut(&old_leader)
        .expect("old")
        .core
        .on_event(Event::ProposalDeadline { token: 62 });
    g.handle_actions(c, old_leader, dl_actions)?;
    if !g.nodes[&old_leader]
        .replies
        .iter()
        .any(|(tok, out)| *tok == 62 && matches!(out, Outcome::Ambiguous(_)))
    {
        return Err(
            "undecided proposal on deposed leader must report Ambiguous at deadline".to_owned(),
        );
    }

    // New leader commits an entry at the conflicting index, then heal!
    g.propose_kv(c, new_leader, 63, 603, 20, 2000)?;
    let t2 = c.now_mono().plus(Duration::from_secs(1));
    g.run_until(c, t2, 800)?;

    for &p in &others {
        c.net.heal(old_leader, p);
        c.net.heal(p, old_leader);
    }
    let t3 = c.now_mono().plus(Duration::from_secs(2));
    g.run_until(c, t3, 1_500)?;

    // Neither 61 nor 62 may ever be acknowledged as Applied!
    for tok in [61u64, 62] {
        if g.nodes[&old_leader]
            .replies
            .iter()
            .any(|(t, out)| *t == tok && matches!(out, Outcome::Applied(_)))
        {
            return Err(format!(
                "deposed leader acknowledged uncommitted proposal {tok}"
            ));
        }
    }
    if !g.nodes[&old_leader]
        .replies
        .iter()
        .any(|(t, out)| *t == 61 && matches!(out, Outcome::NotCommitted(_)))
    {
        return Err("overwritten proposal 61 must resolve NotCommitted after heal".to_owned());
    }
    g.record_recovery_snapshot(c, new_leader);
    Ok(())
}

pub fn suite_deposed_leader_never_acks_uncommitted() -> ClusterSuite<SimCompletion> {
    ClusterSuite::new(
        "repl-partition-sim",
        body_deposed_leader_never_acks_uncommitted,
    )
}

// ------------------------------------------------------------------------------------------------
// Suite 4: `repl-elect-sim` (`I-rep-1`: 1,000-seed determinism)
// ------------------------------------------------------------------------------------------------

fn three_voter_deterministic_workload(c: &mut Cluster<SimCompletion>) -> Result<(), String> {
    let mut g = SimGroup::new(c, 1, &[1, 2, 3])?;
    g.schedule_ticks(c);
    let leader = g.elect_leader(c)?;
    g.propose_kv(c, leader, 1, 10, 1, 100)?;
    g.propose_kv(c, leader, 2, 11, 2, 200)?;
    let until = c.now_mono().plus(Duration::from_secs(2));
    g.run_until(c, until, 800)?;
    if g.nodes[&leader].core.applied_index() < 3 {
        return Err("workload did not commit and apply proposals".to_owned());
    }
    Ok(())
}

fn body_three_voter_determinism(c: &mut Cluster<SimCompletion>) -> Result<(), String> {
    // Run the workload on `c` AND run an independent twin with the exact same seed, asserting
    // byte-for-byte identical cluster traces!
    let seed = c.seed();
    three_voter_deterministic_workload(c)?;
    let mut twin = Cluster::new(seed, ClusterConfig::with_nodes(3));
    three_voter_deterministic_workload(&mut twin)?;
    let trace_a = c.trace().bytes();
    let trace_b = twin.trace().bytes();
    if trace_a != trace_b {
        return Err(format!(
            "seed {} produced non-deterministic three-voter trace (len {} vs {})",
            seed.0,
            trace_a.len(),
            trace_b.len()
        ));
    }
    Ok(())
}

pub fn suite_three_voter_determinism() -> ClusterSuite<SimCompletion> {
    ClusterSuite::new("repl-elect-sim", body_three_voter_determinism)
}

// ------------------------------------------------------------------------------------------------
// Suite 5: `repl-tick-sim` (`O103-1`: tick liveness under stalled disk & slow apply)
// ------------------------------------------------------------------------------------------------

fn body_ticks_on_schedule_while_disk_stalled_and_apply_slow(
    c: &mut Cluster<SimCompletion>,
) -> Result<(), String> {
    let mut g = SimGroup::new(c, 1, &[1, 2, 3])?;
    g.schedule_ticks(c);
    let leader = g.elect_leader(c)?;
    let follower = g.voters.iter().copied().find(|&v| v != leader).expect("f");

    // Slow apply by 10x (500ms per cohort) on ALL voters, and stall `follower`'s disk for 5 s
    // while actively proposing writes so BOTH the 5 s disk stall (real Persist waiting on
    // `follower`'s SimDisk) AND the 10x slow apply (real 500ms Apply cohorts on leader and healthy
    // follower) execute continuously across the entire 5 s virtual-time window.
    for &id in &g.voters {
        c.set_apply_delay(id, Duration::from_millis(500));
    }
    c.stall_disk(follower, Duration::from_secs(5));

    g.tick_records.clear();
    let start_term = g.nodes[&leader].core.term();
    let applied_before = g.nodes[&leader].core.applied_index();
    let follower_durable_before = g.nodes[&follower].durable_wal_last_index;

    // Submit 5 writes spaced 800 ms apart across the 5 s stall window.
    let stall_end = c.now_mono().plus(Duration::from_secs(5));
    let mut saw_follower_stalled_persist = false;
    for i in 1..=5u64 {
        g.propose_kv(c, leader, 80 + i, 800 + i, i as u32, i * 100)?;
        let slice_until = c.now_mono().plus(Duration::from_millis(800)).min(stall_end);
        g.run_until(c, slice_until, 1_500)?;
        if !g.nodes[&follower].inflight_persists.is_empty()
            && g.nodes[&follower].durable_wal_last_index == follower_durable_before
        {
            saw_follower_stalled_persist = true;
        }
    }
    g.run_until(c, stall_end, 2_000)?;

    if !saw_follower_stalled_persist {
        return Err(
            "follower disk stall never actually held an in-flight persist during the 5s window"
                .to_owned(),
        );
    }
    if g.nodes[&leader].core.applied_index() <= applied_before {
        return Err("leader failed to execute slow applies during the 5s window".to_owned());
    }

    // Check every scheduled tick across ALL voters over the 5 s window: ZERO late ticks, NO leader change!
    for &id in &g.voters {
        let node_ticks: Vec<(u64, u64)> = g
            .tick_records
            .iter()
            .filter(|&&(n, _, _)| n == id)
            .map(|&(_, s, d)| (s, d))
            .collect();
        if node_ticks.len() < 45 {
            return Err(format!(
                "expected >= 45 ticks on voter {id} over 5s, got {}",
                node_ticks.len()
            ));
        }
        for (sched, deliv) in node_ticks {
            let lag = deliv.saturating_sub(sched);
            if lag > MAX_TICK_LAG.as_nanos() as u64 {
                return Err(format!(
                    "voter {id} tick lag {lag}ns exceeded MAX_TICK_LAG {}ns",
                    MAX_TICK_LAG.as_nanos()
                ));
            }
        }
    }
    if g.nodes[&leader].core.role() != StateRole::Leader {
        return Err("leader changed spuriously during 5s disk stall / slow apply".to_owned());
    }
    if g.nodes[&leader].core.term() != start_term {
        return Err(format!(
            "spurious election changed term from {start_term} to {}",
            g.nodes[&leader].core.term()
        ));
    }
    Ok(())
}

pub fn suite_ticks_on_schedule_while_disk_stalled_and_apply_slow() -> ClusterSuite<SimCompletion> {
    ClusterSuite::new(
        "repl-tick-sim",
        body_ticks_on_schedule_while_disk_stalled_and_apply_slow,
    )
}

fn body_stalled_leader_migrates_while_unaffected_keeps_leader(
    c: &mut Cluster<SimCompletion>,
) -> Result<(), String> {
    // Two groups (Group 1 and Group 2) on the same 3-node cluster.
    let mut g1 = SimGroup::new(c, 1, &[1, 2, 3])?;
    let mut g2 = SimGroup::new(c, 2, &[1, 2, 3])?;
    g1.schedule_ticks(c);
    g2.schedule_ticks(c);

    // Elect and settle leaders for both groups.
    let deadline = c.now_mono().plus(Duration::from_secs(10));
    while c.now_mono() < deadline {
        let g1_settled = g1.leader().is_some()
            && g1.voters.iter().all(|id| {
                let rt = &g1.nodes[id];
                rt.core.applied_index() >= 1
                    && rt.inflight_persists.is_empty()
                    && rt.inflight_applies.is_empty()
            });
        let g2_settled = g2.leader().is_some()
            && g2.voters.iter().all(|id| {
                let rt = &g2.nodes[id];
                rt.core.applied_index() >= 1
                    && rt.inflight_persists.is_empty()
                    && rt.inflight_applies.is_empty()
            });
        if g1_settled && g2_settled {
            break;
        }
        let Some(ev) = c.next_event() else {
            break;
        };
        if !g1.step_event(c, &ev)? {
            g2.step_event(c, &ev)?;
        }
    }
    let g1_leader = g1.leader().ok_or("g1 failed to elect leader")?;
    let g1_term_before = g1.nodes[&g1_leader].core.term();
    let g2_leader = g2.leader().ok_or("g2 failed to elect leader")?;
    let g2_term_before = g2.nodes[&g2_leader].core.term();

    // Stall ONLY Group 1's leader disk (holding g1_leader's persist while it has an in-flight
    // proposal — simulating a stalled WAL disk on Group 1 while Group 2 has an independent healthy
    // disk and continues serving writes!).
    g1.hold_persist_nodes.insert(g1_leader);
    g1.propose_kv(c, g1_leader, 70, 700, 1, 777)?;
    let g2_applied_before = g2.nodes[&g2_leader].core.applied_index();
    g2.propose_kv(c, g2_leader, 71, 701, 2, 888)?;

    // Run up to 10 seconds of virtual time (enough to resolve split votes under `pre_vote` and
    // 10..20 tick election windows, and well below design §13's 30 s resume bound):
    // - Group 1's stalled leader cannot persist -> holds messages -> leadership migrates away and
    //   NO ACK is released for token 70!
    // - Group 2 (unaffected disk) commits token 71 and keeps its leader and term with ZERO
    //   spurious elections!
    let min_observe = c.now_mono().plus(Duration::from_secs(5));
    let until = c.now_mono().plus(Duration::from_secs(10));
    for _ in 0..20_000 {
        if c.now_mono() >= until {
            break;
        }
        let g1_migrated = g1.voters.iter().any(|&id| {
            id != g1_leader
                && g1.nodes[&id].core.role() == StateRole::Leader
                && g1.nodes[&id].core.term() > g1_term_before
        });
        let g2_committed = g2.nodes[&g2_leader].core.applied_index() > g2_applied_before;
        if g1_migrated && g2_committed && c.now_mono() >= min_observe {
            break;
        }
        let Some(ev) = c.next_event() else {
            break;
        };
        if !g1.step_event(c, &ev)? {
            g2.step_event(c, &ev)?;
        }
    }

    // Group 1 must have migrated leadership away from `g1_leader` and NEVER acked token 70!
    let new_g1_leader = g1.voters.iter().copied().find(|&id| {
        id != g1_leader
            && g1.nodes[&id].core.role() == StateRole::Leader
            && g1.nodes[&id].core.term() > g1_term_before
    });
    if new_g1_leader.is_none() {
        return Err(format!(
            "Group 1 leadership did not migrate away from stalled leader {g1_leader}"
        ));
    }
    if g1.nodes[&g1_leader]
        .replies
        .iter()
        .any(|(tok, out)| *tok == 70 && matches!(out, Outcome::Applied(_)))
    {
        return Err(
            "stalled Group 1 leader released an ACK for an unpersisted proposal".to_owned(),
        );
    }

    // Group 2 (unaffected) must keep its original leader and term AND apply its write!
    if g2.nodes[&g2_leader].core.role() != StateRole::Leader
        || g2.nodes[&g2_leader].core.term() != g2_term_before
    {
        return Err(format!(
            "unaffected Group 2 changed leader/term during Group 1 stall (was leader {g2_leader} term {g2_term_before})"
        ));
    }
    if g2.nodes[&g2_leader].core.applied_index() <= g2_applied_before {
        return Err("unaffected Group 2 did not commit and apply its write".to_owned());
    }
    Ok(())
}

pub fn suite_stalled_leader_migrates_while_unaffected_keeps_leader() -> ClusterSuite<SimCompletion>
{
    ClusterSuite::new(
        "repl-tick-sim",
        body_stalled_leader_migrates_while_unaffected_keeps_leader,
    )
}

// ------------------------------------------------------------------------------------------------
// Suite 6: `repl-model-sim` (`I-rmodel-12`: ThreeVoter v2 schedule replay against real ReplicaCore)
// ------------------------------------------------------------------------------------------------

/// Observables returned after replaying one `ThreeVoter` v2 schedule against real `ReplicaCore`s.
#[derive(Clone, Debug)]
pub struct ScheduleReplaySummary {
    pub name: String,
    pub report: ReplayReport,
    pub wire_messages_remaining: usize,
    pub node_roles: BTreeMap<NodeId, StateRole>,
    pub node_committed: BTreeMap<NodeId, u64>,
    pub node_applied: BTreeMap<NodeId, u64>,
    pub node_last_index: BTreeMap<NodeId, u64>,
    pub node_held_messages: BTreeMap<NodeId, usize>,
    pub node_pending_persists: BTreeMap<NodeId, usize>,
    pub node_latched: BTreeMap<NodeId, bool>,
    pub acked_replies: Vec<(NodeId, u64)>,
    pub read_ready_events: Vec<(NodeId, u64, u64)>,
    pub read_failed_events: Vec<(NodeId, u64)>,
    pub sent_append_responses: BTreeMap<NodeId, usize>,
    pub sent_heartbeats: BTreeMap<NodeId, usize>,
}

fn model_node_id(name: &str) -> Result<NodeId, String> {
    match name {
        "v1" => Ok(1),
        "v2" => Ok(2),
        "v3" => Ok(3),
        other => Err(format!("unknown ThreeVoter node name `{other}`")),
    }
}

fn msg_matches_model_kind(msg: &Message, kind: &str) -> bool {
    match kind {
        "VoteReq" => msg.get_msg_type() == MessageType::MsgRequestVote,
        "VoteResp" => msg.get_msg_type() == MessageType::MsgRequestVoteResponse,
        "AppendReq" => msg.get_msg_type() == MessageType::MsgAppend,
        "AppendResp" => msg.get_msg_type() == MessageType::MsgAppendResponse,
        "Heartbeat" => msg.get_msg_type() == MessageType::MsgHeartbeat,
        "HeartbeatResp" => msg.get_msg_type() == MessageType::MsgHeartbeatResponse,
        _ => false,
    }
}

/// Replays one Version 2 `ThreeVoter` TLA+ schedule against three real [`ReplicaCore`] instances
/// on `cluster`, counting applied and skipped events and returning observables to assert the
/// fixture's exact safety boundary (`I-rmodel-12`).
pub fn replay_three_voter_schedule(
    cluster: &mut Cluster<SimCompletion>,
    schedule: &Schedule,
) -> Result<ScheduleReplaySummary, String> {
    let mut g = SimGroup::new(cluster, 1, &[1, 2, 3])?;
    // Schedule replay drives persistence and apply explicitly from `persist_done` and `apply_done`.
    g.auto_persist = false;
    g.auto_apply = false;

    // Explicit wire queue so Deliver/Drop/Duplicate match exact `(from, to, kind)` messages.
    let mut wire: VecDeque<Message> = VecDeque::new();
    let mut next_token = 1u64;

    let drain_net_to_wire = |cluster: &mut Cluster<SimCompletion>, wire: &mut VecDeque<Message>| {
        while let Some(d) = cluster.net.pop_next() {
            if let Ok((grp, msg)) = decode_net_msg(&d.payload)
                && grp == 1
            {
                wire.push_back(msg);
            }
        }
    };

    let mut driver = |cluster: &mut Cluster<SimCompletion>,
                      _idx: usize,
                      event: &ScheduleEvent|
     -> Result<EventOutcome, String> {
        let ScheduleEvent::Replica(rev) = event else {
            return Ok(EventOutcome::Skipped);
        };
        drain_net_to_wire(cluster, &mut wire);
        match rev {
            ReplicaEvent::Tick { node } => {
                let id = model_node_id(node)?;
                // In `ThreeVoter.tla`, `tick` starts a candidate election directly (no pre-vote).
                // On real `raft-rs` with `pre_vote = true`, `Campaign` enters `PreCandidate` and
                // emits `MsgRequestPreVote` immediately (no-write Ready); completing the pre-vote
                // handshake with connected peers transitions `id` to `Candidate` in term+1 with
                // `Persist` pending for `(term, vote)` and `MsgRequestVote` held (strict PR-2)!
                let actions = g
                    .nodes
                    .get_mut(&id)
                    .expect("n")
                    .core
                    .on_event(Event::Campaign);
                g.handle_actions(cluster, id, actions)?;
                drain_net_to_wire(cluster, &mut wire);

                // Resolve pre-vote messages immediately so real VoteReq waits on `persist_done`.
                let mut pre_votes = Vec::new();
                wire.retain(|m| {
                    if m.get_msg_type() == MessageType::MsgRequestPreVote {
                        pre_votes.push(m.clone());
                        false
                    } else {
                        true
                    }
                });
                for pv in pre_votes {
                    let to = pv.to as NodeId;
                    let a = g
                        .nodes
                        .get_mut(&to)
                        .expect("to")
                        .core
                        .on_event(Event::Message(pv));
                    g.handle_actions(cluster, to, a)?;
                }
                drain_net_to_wire(cluster, &mut wire);
                let mut pre_resps = Vec::new();
                wire.retain(|m| {
                    if m.get_msg_type() == MessageType::MsgRequestPreVoteResponse {
                        pre_resps.push(m.clone());
                        false
                    } else {
                        true
                    }
                });
                for pr in pre_resps {
                    let to = pr.to as NodeId;
                    let a = g
                        .nodes
                        .get_mut(&to)
                        .expect("to")
                        .core
                        .on_event(Event::Message(pr));
                    g.handle_actions(cluster, to, a)?;
                }
                drain_net_to_wire(cluster, &mut wire);
                Ok(EventOutcome::Applied)
            }
            ReplicaEvent::PersistDone { node, ok } => {
                let id = model_node_id(node)?;
                // Group-commit all queued persists on `id` cumulatively (matching `WalCore`
                // group-commit and cumulative `on_persist_ready`).
                let pending = g.nodes[&id]
                    .inflight_persists
                    .back()
                    .map(|p| (p.generation, p.number));
                let Some((owner_gen, num)) = pending else {
                    return Ok(EventOutcome::Skipped);
                };
                g.complete_persist(cluster, id, owner_gen, num, *ok)?;
                drain_net_to_wire(cluster, &mut wire);
                Ok(EventOutcome::Applied)
            }
            ReplicaEvent::Deliver {
                from,
                kind,
                term: _term,
                to,
            } => {
                let f = u64::from(model_node_id(from)?);
                let t = u64::from(model_node_id(to)?);
                let pos = wire
                    .iter()
                    .position(|m| m.from == f && m.to == t && msg_matches_model_kind(m, kind));
                let Some(pos) = pos else {
                    return Ok(EventOutcome::Skipped);
                };
                let msg = wire.remove(pos).expect("msg");
                let actions = g
                    .nodes
                    .get_mut(&(t as NodeId))
                    .expect("to")
                    .core
                    .on_event(Event::Message(msg));
                g.handle_actions(cluster, t as NodeId, actions)?;
                drain_net_to_wire(cluster, &mut wire);
                Ok(EventOutcome::Applied)
            }
            ReplicaEvent::Drop {
                from,
                kind,
                term: _term,
                to,
            } => {
                let f = u64::from(model_node_id(from)?);
                let t = u64::from(model_node_id(to)?);
                let pos = wire
                    .iter()
                    .position(|m| m.from == f && m.to == t && msg_matches_model_kind(m, kind));
                if let Some(pos) = pos {
                    wire.remove(pos);
                    Ok(EventOutcome::Applied)
                } else {
                    Ok(EventOutcome::Skipped)
                }
            }
            ReplicaEvent::Duplicate {
                from,
                kind,
                term: _term,
                to,
            } => {
                let f = u64::from(model_node_id(from)?);
                let t = u64::from(model_node_id(to)?);
                let found = wire
                    .iter()
                    .find(|m| m.from == f && m.to == t && msg_matches_model_kind(m, kind))
                    .cloned();
                if let Some(msg) = found {
                    wire.push_back(msg);
                    Ok(EventOutcome::Applied)
                } else {
                    Ok(EventOutcome::Skipped)
                }
            }
            ReplicaEvent::Propose { batch, node } => {
                let id = model_node_id(node)?;
                let tok = next_token;
                next_token += 1;
                let actions = g
                    .nodes
                    .get_mut(&id)
                    .expect("n")
                    .core
                    .on_event(Event::Propose {
                        token: tok,
                        payload: batch.as_bytes().to_vec(),
                    });
                g.handle_actions(cluster, id, actions)?;
                drain_net_to_wire(cluster, &mut wire);
                Ok(EventOutcome::Applied)
            }
            ReplicaEvent::ApplyDone { cut: _, node } => {
                let id = model_node_id(node)?;
                let pending = g.nodes[&id]
                    .inflight_applies
                    .front()
                    .map(|op| (op.generation, op.entries.last().expect("e").index));
                let Some((owner_gen, upto)) = pending else {
                    return Ok(EventOutcome::Skipped);
                };
                g.complete_apply(cluster, id, owner_gen, upto, true)?;
                drain_net_to_wire(cluster, &mut wire);
                Ok(EventOutcome::Applied)
            }
            ReplicaEvent::Crash { node, survive } => {
                let id = model_node_id(node)?;
                let policy = SurviveEntry::crash_policy(survive);
                cluster.crash_node(id, policy);
                Ok(EventOutcome::Applied)
            }
            ReplicaEvent::Restart { node } => {
                let id = model_node_id(node)?;
                if cluster.node(id).is_running() {
                    return Ok(EventOutcome::Skipped);
                }
                cluster.restart_node(id);
                let voter_u64s: Vec<u64> = g.voters.iter().map(|&v| u64::from(v)).collect();
                let rt = SimGroup::build_voter(cluster, 1, id, &voter_u64s, false)?;
                g.nodes.insert(id, rt);
                Ok(EventOutcome::Applied)
            }
            ReplicaEvent::Partition { node } => {
                let id = model_node_id(node)?;
                for &other in &g.voters {
                    if other != id {
                        cluster.net.cut(id, other);
                        cluster.net.cut(other, id);
                    }
                }
                Ok(EventOutcome::Applied)
            }
            ReplicaEvent::Heal { node } => {
                let id = model_node_id(node)?;
                for &other in &g.voters {
                    if other != id {
                        cluster.net.heal(id, other);
                        cluster.net.heal(other, id);
                    }
                }
                Ok(EventOutcome::Applied)
            }
            ReplicaEvent::Read { node } => {
                let id = model_node_id(node)?;
                let tok = next_token;
                next_token += 1;
                let actions = g
                    .nodes
                    .get_mut(&id)
                    .expect("n")
                    .core
                    .on_event(Event::ReadIndex { token: tok });
                g.handle_actions(cluster, id, actions)?;
                drain_net_to_wire(cluster, &mut wire);
                Ok(EventOutcome::Applied)
            }
        }
    };

    let report = schedule.replay(cluster, &mut driver)?;
    drain_net_to_wire(cluster, &mut wire);

    let mut node_roles = BTreeMap::new();
    let mut node_committed = BTreeMap::new();
    let mut node_applied = BTreeMap::new();
    let mut node_last_index = BTreeMap::new();
    let mut node_held_messages = BTreeMap::new();
    let mut node_pending_persists = BTreeMap::new();
    let mut node_latched = BTreeMap::new();
    let mut acked_replies = Vec::new();
    let mut read_ready_events = Vec::new();
    let mut read_failed_events = Vec::new();
    let mut sent_append_responses: BTreeMap<NodeId, usize> = BTreeMap::new();
    let mut sent_heartbeats: BTreeMap<NodeId, usize> = BTreeMap::new();

    for (&id, rt) in &g.nodes {
        node_roles.insert(id, rt.core.role());
        node_committed.insert(id, rt.core.committed_index());
        node_applied.insert(id, rt.core.applied_index());
        node_last_index.insert(id, rt.core.last_index());
        node_held_messages.insert(id, rt.core.held_message_count());
        node_pending_persists.insert(id, rt.inflight_persists.len());
        node_latched.insert(id, rt.core.is_latched());
        for (tok, out) in &rt.replies {
            if matches!(out, Outcome::Applied(_)) {
                acked_replies.push((id, *tok));
            }
        }
        for &(tok, idx, term) in &rt.read_ready {
            read_ready_events.push((id, tok, idx));
            let _ = term;
        }
        for &(tok, _) in &rt.read_failed {
            read_failed_events.push((id, tok));
        }
    }
    for &(from, _, ty, _, _) in &g.sent_messages {
        if ty == MessageType::MsgAppendResponse {
            *sent_append_responses.entry(from).or_default() += 1;
        } else if ty == MessageType::MsgHeartbeat {
            *sent_heartbeats.entry(from).or_default() += 1;
        }
    }

    Ok(ScheduleReplaySummary {
        name: schedule.name.clone(),
        report,
        wire_messages_remaining: wire.len(),
        node_roles,
        node_committed,
        node_applied,
        node_last_index,
        node_held_messages,
        node_pending_persists,
        node_latched,
        acked_replies,
        read_ready_events,
        read_failed_events,
        sent_append_responses,
        sent_heartbeats,
    })
}
