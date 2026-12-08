//! Sans-IO peer flow control, per-group scheduling, priority lanes, safe contiguous append
//! merging, seeded reconnect backoff, and `SimNet` adapter (Task 2.12).
//!
//! Covers obligations `I-rep-4`, `I-rep-6`, and `I-rep-7`. Zero ambient I/O or clocks.

use core::fmt;
use std::collections::{BTreeMap, VecDeque};

use raft::eraftpb::{Message, MessageType};
use sp_sim::{Clock, Mono, NetConfig, Rng, Seed, SimClock, SimNet, SimRng, Trace};

use crate::net::wire::{
    ChannelLane, FLAG_URGENT, FrameKind, MAX_PEER_MESSAGE_LEN, PeerRole, WireError,
    check_peer_message_bound, crc32c, decode_frame, decode_raft_message, encode_frame,
    encode_raft_message,
};

/// Scheduling priority tier inside [`PeerScheduler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Priority {
    /// Votes, pre-votes, read-fence heartbeats (non-empty context), heartbeat responses, pings.
    /// Never delayed by an idle batching window or snapshot chunks.
    Urgent = 0,
    /// Idle heartbeats, Raft appends, append responses, leader calls/replies.
    Control = 1,
    /// Bulk snapshot transfer chunks on [`ChannelLane::Snapshot`].
    Bulk = 2,
}

/// Scheduling metadata derived from an outbound message for supersession and safe append merging.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutboundMeta {
    IdleHeartbeat {
        term: u64,
        commit: u64,
    },
    ReadFenceHeartbeat {
        term: u64,
    },
    Append {
        term: u64,
        prev_index: u64,
        prev_log_term: u64,
        commit: u64,
        first_entry_index: u64,
        last_entry_index: u64,
        last_entry_term: u64,
        entry_count: usize,
    },
    Other,
}

/// One framed message queued for outbound transmission to a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundFrame {
    pub group: u128,
    pub kind: FrameKind,
    pub flags: u8,
    pub priority: Priority,
    pub payload: Vec<u8>,
    pub meta: OutboundMeta,
}

impl OutboundFrame {
    /// Encodes a Raft `Message` into an [`OutboundFrame`] with its scheduling priority and
    /// supersession/merge metadata.
    pub fn from_raft_message(group: u128, msg: &Message) -> Result<OutboundFrame, WireError> {
        let payload = encode_raft_message(msg)?;
        let (priority, flags, meta) = match msg.get_msg_type() {
            MessageType::MsgHeartbeat if !msg.context.is_empty() => (
                Priority::Urgent,
                FLAG_URGENT,
                OutboundMeta::ReadFenceHeartbeat { term: msg.term },
            ),
            MessageType::MsgHeartbeat => (
                Priority::Control,
                0,
                OutboundMeta::IdleHeartbeat {
                    term: msg.term,
                    commit: msg.commit,
                },
            ),
            MessageType::MsgHeartbeatResponse
            | MessageType::MsgRequestVote
            | MessageType::MsgRequestVoteResponse
            | MessageType::MsgRequestPreVote
            | MessageType::MsgRequestPreVoteResponse
            | MessageType::MsgReadIndex
            | MessageType::MsgReadIndexResp => (Priority::Urgent, FLAG_URGENT, OutboundMeta::Other),
            MessageType::MsgAppend if !msg.entries.is_empty() => {
                let first = &msg.entries[0];
                let last = msg.entries.last().expect("non-empty");
                (
                    Priority::Control,
                    0,
                    OutboundMeta::Append {
                        term: msg.term,
                        prev_index: msg.index,
                        prev_log_term: msg.log_term,
                        commit: msg.commit,
                        first_entry_index: first.index,
                        last_entry_index: last.index,
                        last_entry_term: last.term,
                        entry_count: msg.entries.len(),
                    },
                )
            }
            _ => (Priority::Control, 0, OutboundMeta::Other),
        };
        Ok(OutboundFrame {
            group,
            kind: FrameKind::Raft,
            flags,
            priority,
            payload,
            meta,
        })
    }

    /// Wraps a bulk snapshot chunk on [`ChannelLane::Snapshot`] (`Priority::Bulk`).
    pub fn snapshot_chunk(group: u128, payload: Vec<u8>) -> Result<OutboundFrame, WireError> {
        check_peer_message_bound(payload.len())?;
        Ok(OutboundFrame {
            group,
            kind: FrameKind::SnapshotChunk,
            flags: 0,
            priority: Priority::Bulk,
            payload,
            meta: OutboundMeta::Other,
        })
    }

    /// Wraps an urgent keepalive/probe `Ping` frame.
    pub fn ping(group: u128, payload: Vec<u8>) -> Result<OutboundFrame, WireError> {
        check_peer_message_bound(payload.len())?;
        Ok(OutboundFrame {
            group,
            kind: FrameKind::Ping,
            flags: FLAG_URGENT,
            priority: Priority::Urgent,
            payload,
            meta: OutboundMeta::Other,
        })
    }

    /// Wraps a `LeaderCall` frame on the control lane.
    pub fn leader_call(group: u128, payload: Vec<u8>) -> Result<OutboundFrame, WireError> {
        check_peer_message_bound(payload.len())?;
        Ok(OutboundFrame {
            group,
            kind: FrameKind::LeaderCall,
            flags: 0,
            priority: Priority::Control,
            payload,
            meta: OutboundMeta::Other,
        })
    }

    /// Wraps a `LeaderReply` frame on the control lane.
    pub fn leader_reply(group: u128, payload: Vec<u8>) -> Result<OutboundFrame, WireError> {
        check_peer_message_bound(payload.len())?;
        Ok(OutboundFrame {
            group,
            kind: FrameKind::LeaderReply,
            flags: 0,
            priority: Priority::Control,
            payload,
            meta: OutboundMeta::Other,
        })
    }

    /// Which wire connection lane carries this frame.
    pub fn lane(&self) -> ChannelLane {
        match self.kind {
            FrameKind::SnapshotChunk => ChannelLane::Snapshot,
            _ => ChannelLane::Control,
        }
    }
}

/// Peer identity authenticated from the mTLS leaf certificate and verified `peer-v1` handshake
/// (`D3-3`, `D3-7`). Never populated from untrusted request payload fields.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AuthenticatedPeer {
    pub installation: String,
    pub node_id: u64,
    pub incarnation: u64,
    pub role: PeerRole,
}

/// An authenticated inbound frame delivered by the peer transport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboundFrame {
    pub from: u64,
    pub group: u128,
    pub kind: FrameKind,
    pub flags: u8,
    pub payload: Vec<u8>,
}

/// Why a send was refused as unreachable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnreachableReason {
    QueueFull,
    GroupQueueFull,
    PayloadTooLarge,
    Closed,
    Disconnected,
}

/// Outcome of [`PeerNet::send`] / [`PeerScheduler::enqueue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendStatus {
    Queued,
    Superseded,
    Merged,
    Unreachable(UnreachableReason),
}

/// Transport notification emitted back to the replication core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetNotice {
    pub peer: u64,
    pub group: u128,
    pub reason: UnreachableReason,
}

/// Bounded per-peer and per-group flow control parameters (`I-rep-4`, `I-rep-6`, `I-rep-7`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowConfig {
    pub max_queued_bytes: usize,
    pub max_queued_msgs: usize,
    pub max_inflight_bytes: usize,
    pub max_inflight_msgs: usize,
    pub max_total_bytes: usize,
    pub max_total_msgs: usize,
    pub max_snapshot_queued_bytes: usize,
    pub max_snapshot_queued_msgs: usize,
    pub max_group_queued_bytes: usize,
    pub max_group_queued_msgs: usize,
    pub idle_batch_window_ns: u64,
    pub max_frame_payload: usize,
    pub reconnect_base_ns: u64,
    pub reconnect_max_ns: u64,
    pub inbound_group_capacity: usize,
}

impl Default for FlowConfig {
    fn default() -> FlowConfig {
        FlowConfig {
            max_queued_bytes: 32 * 1024 * 1024,
            max_queued_msgs: 256,
            max_inflight_bytes: 32 * 1024 * 1024,
            max_inflight_msgs: 128,
            max_total_bytes: 48 * 1024 * 1024,
            max_total_msgs: 320,
            max_snapshot_queued_bytes: 16 * 1024 * 1024,
            max_snapshot_queued_msgs: 64,
            max_group_queued_bytes: 16 * 1024 * 1024,
            max_group_queued_msgs: 64,
            idle_batch_window_ns: 0,
            max_frame_payload: MAX_PEER_MESSAGE_LEN,
            reconnect_base_ns: 50_000_000,
            reconnect_max_ns: 5_000_000_000,
            inbound_group_capacity: 64,
        }
    }
}

/// Token tracking one in-flight frame until transmission finishes (`PeerScheduler::on_sent`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InFlightToken {
    pub id: u64,
    pub peer: u64,
    pub lane: ChannelLane,
    pub bytes: usize,
}

/// Snapshot of a peer's flow-control counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerStats {
    pub queued_bytes: usize,
    pub queued_msgs: usize,
    pub inflight_bytes: usize,
    pub inflight_msgs: usize,
    pub snapshot_queued_bytes: usize,
    pub snapshot_queued_msgs: usize,
    pub superseded_heartbeats: u64,
    pub merged_appends: u64,
    pub suppressed_appends: u64,
    pub dropped_unreachable: u64,
}

/// Common transport boundary implemented by both [`SimPeerHandle`] (`SimNet` adapter) and
/// [`crate::net::PeerTransport`] (production tokio mTLS shell).
pub trait PeerNet {
    fn send(&mut self, to: u64, frame: OutboundFrame) -> SendStatus;
    fn poll_notices(&mut self) -> Vec<NetNotice>;
    fn try_recv(&mut self) -> Option<InboundFrame>;
}

// ------------------------------------------------------------------------------------------------
// PeerScheduler (per-peer bounded flow control + per-group isolation + priority lanes)
// ------------------------------------------------------------------------------------------------

#[derive(Debug)]
struct QueuedEntry {
    frame: OutboundFrame,
    ready_at: Mono,
}

#[derive(Debug, Default)]
struct PeerState {
    urgent_groups: BTreeMap<u128, VecDeque<QueuedEntry>>,
    rr_urgent: Option<u128>,
    control_groups: BTreeMap<u128, VecDeque<QueuedEntry>>,
    rr_control: Option<u128>,
    snapshot_groups: BTreeMap<u128, VecDeque<QueuedEntry>>,
    rr_snapshot: Option<u128>,
    /// Per-group queued `(bytes, msgs)` for `Priority::Urgent` frames (isolated from slow Control
    /// appends so a group's own append backlog never drops its urgent votes or read-fence heartbeats).
    urgent_group_usage: BTreeMap<u128, (usize, usize)>,
    /// Per-group queued `(bytes, msgs)` for `Priority::Control` frames.
    control_group_usage: BTreeMap<u128, (usize, usize)>,
    inflight: BTreeMap<u64, (ChannelLane, usize)>,
    snapshot_inflight_bytes: usize,
    snapshot_inflight_msgs: usize,
    stats: PeerStats,
}

/// Sans-IO per-peer scheduler enforcing byte/count caps, per-group isolation, heartbeat
/// supersession, read-fence priority, and safe contiguous append merging.
#[derive(Debug)]
pub struct PeerScheduler {
    config: FlowConfig,
    peers: BTreeMap<u64, PeerState>,
    notices: Vec<NetNotice>,
    next_token_id: u64,
    closed: bool,
}

impl PeerScheduler {
    pub fn new(config: FlowConfig) -> PeerScheduler {
        PeerScheduler {
            config,
            peers: BTreeMap::new(),
            notices: Vec::new(),
            next_token_id: 1,
            closed: false,
        }
    }

    pub fn config(&self) -> &FlowConfig {
        &self.config
    }

    /// Enqueues `frame` for `peer` at timestamp `now`.
    pub fn enqueue(&mut self, peer: u64, frame: OutboundFrame, now: Mono) -> SendStatus {
        if self.closed {
            self.notices.push(NetNotice {
                peer,
                group: frame.group,
                reason: UnreachableReason::Closed,
            });
            return SendStatus::Unreachable(UnreachableReason::Closed);
        }
        let payload_len = frame.payload.len();
        if payload_len > self.config.max_frame_payload
            || payload_len > MAX_PEER_MESSAGE_LEN
            || payload_len > self.config.max_inflight_bytes
        {
            self.notices.push(NetNotice {
                peer,
                group: frame.group,
                reason: UnreachableReason::PayloadTooLarge,
            });
            return SendStatus::Unreachable(UnreachableReason::PayloadTooLarge);
        }

        let cfg = &self.config;
        let state = self.peers.entry(peer).or_default();

        // 1. Idle heartbeat supersession (I-rep-6): replace existing queued idle heartbeat in-place,
        //    never regressing to a lower term or lower commit in the same term.
        if let OutboundMeta::IdleHeartbeat {
            term: new_term,
            commit: new_commit,
        } = frame.meta
            && let Some(q) = state.control_groups.get_mut(&frame.group)
            && let Some(existing) = q
                .iter_mut()
                .rev()
                .find(|e| matches!(e.frame.meta, OutboundMeta::IdleHeartbeat { .. }))
        {
            if let OutboundMeta::IdleHeartbeat {
                term: old_term,
                commit: old_commit,
            } = existing.frame.meta
                && (new_term < old_term || (new_term == old_term && new_commit < old_commit))
            {
                state.stats.superseded_heartbeats += 1;
                return SendStatus::Superseded;
            }
            let old_len = existing.frame.payload.len();
            let new_q_bytes = state
                .stats
                .queued_bytes
                .saturating_sub(old_len)
                .saturating_add(payload_len);
            let new_tot_bytes = new_q_bytes.saturating_add(state.stats.inflight_bytes);
            let (g_bytes, g_msgs) = state
                .control_group_usage
                .get(&frame.group)
                .copied()
                .unwrap_or((0, 0));
            let new_g_bytes = g_bytes.saturating_sub(old_len).saturating_add(payload_len);
            if new_q_bytes <= cfg.max_queued_bytes
                && new_tot_bytes <= cfg.max_total_bytes
                && new_g_bytes <= cfg.max_group_queued_bytes
            {
                existing.frame = frame;
                state.stats.queued_bytes = new_q_bytes;
                state.stats.superseded_heartbeats += 1;
                state
                    .control_group_usage
                    .insert(existing.frame.group, (new_g_bytes, g_msgs));
                return SendStatus::Superseded;
            }
        }

        // 2. Safe contiguous append merging and duplicate suppression (I-rep-7).
        if matches!(frame.meta, OutboundMeta::Append { .. })
            && let Some(status) = try_merge_or_suppress_append(state, cfg, &frame)
        {
            return status;
        }

        // 3. Enforce bounded queues by bytes and count (snapshot lane, per-group, and total per-peer).
        if frame.lane() == ChannelLane::Snapshot {
            let snap_bytes = state
                .stats
                .snapshot_queued_bytes
                .saturating_add(payload_len);
            let snap_msgs = state.stats.snapshot_queued_msgs.saturating_add(1);
            let new_q_bytes = state.stats.queued_bytes.saturating_add(payload_len);
            let new_q_msgs = state.stats.queued_msgs.saturating_add(1);
            let new_tot_bytes = new_q_bytes.saturating_add(state.stats.inflight_bytes);
            let new_tot_msgs = new_q_msgs.saturating_add(state.stats.inflight_msgs);
            if snap_bytes > cfg.max_snapshot_queued_bytes
                || snap_msgs > cfg.max_snapshot_queued_msgs
                || new_q_bytes > cfg.max_queued_bytes
                || new_q_msgs > cfg.max_queued_msgs
                || new_tot_bytes > cfg.max_total_bytes
                || new_tot_msgs > cfg.max_total_msgs
            {
                state.stats.dropped_unreachable += 1;
                self.notices.push(NetNotice {
                    peer,
                    group: frame.group,
                    reason: UnreachableReason::QueueFull,
                });
                return SendStatus::Unreachable(UnreachableReason::QueueFull);
            }
            state.stats.snapshot_queued_bytes = snap_bytes;
            state.stats.snapshot_queued_msgs = snap_msgs;
            state.stats.queued_bytes = new_q_bytes;
            state.stats.queued_msgs = new_q_msgs;
            state
                .snapshot_groups
                .entry(frame.group)
                .or_default()
                .push_back(QueuedEntry {
                    frame,
                    ready_at: now,
                });
            return SendStatus::Queued;
        }

        // Urgent / Control frame checks: total peer budget + per-group isolation budget.
        let new_q_bytes = state.stats.queued_bytes.saturating_add(payload_len);
        let new_q_msgs = state.stats.queued_msgs.saturating_add(1);
        let new_tot_bytes = new_q_bytes.saturating_add(state.stats.inflight_bytes);
        let new_tot_msgs = new_q_msgs.saturating_add(state.stats.inflight_msgs);
        if new_q_bytes > cfg.max_queued_bytes
            || new_q_msgs > cfg.max_queued_msgs
            || new_tot_bytes > cfg.max_total_bytes
            || new_tot_msgs > cfg.max_total_msgs
        {
            state.stats.dropped_unreachable += 1;
            self.notices.push(NetNotice {
                peer,
                group: frame.group,
                reason: UnreachableReason::QueueFull,
            });
            return SendStatus::Unreachable(UnreachableReason::QueueFull);
        }

        let usage_map = match frame.priority {
            Priority::Urgent => &mut state.urgent_group_usage,
            Priority::Control | Priority::Bulk => &mut state.control_group_usage,
        };
        let (g_bytes, g_msgs) = usage_map.get(&frame.group).copied().unwrap_or((0, 0));
        let new_g_bytes = g_bytes.saturating_add(payload_len);
        let new_g_msgs = g_msgs.saturating_add(1);
        if new_g_bytes > cfg.max_group_queued_bytes || new_g_msgs > cfg.max_group_queued_msgs {
            state.stats.dropped_unreachable += 1;
            self.notices.push(NetNotice {
                peer,
                group: frame.group,
                reason: UnreachableReason::GroupQueueFull,
            });
            return SendStatus::Unreachable(UnreachableReason::GroupQueueFull);
        }

        state.stats.queued_bytes = new_q_bytes;
        state.stats.queued_msgs = new_q_msgs;
        usage_map.insert(frame.group, (new_g_bytes, new_g_msgs));

        match frame.priority {
            Priority::Urgent => {
                // Urgent frames (votes, read-fence heartbeats, pings) bypass any idle batch window!
                state
                    .urgent_groups
                    .entry(frame.group)
                    .or_default()
                    .push_back(QueuedEntry {
                        frame,
                        ready_at: now,
                    });
            }
            Priority::Control | Priority::Bulk => {
                let ready_at =
                    Mono::from_nanos(now.as_nanos().saturating_add(cfg.idle_batch_window_ns));
                state
                    .control_groups
                    .entry(frame.group)
                    .or_default()
                    .push_back(QueuedEntry { frame, ready_at });
            }
        }
        SendStatus::Queued
    }

    fn snapshot_inflight_caps(&self) -> (usize, usize) {
        let max_msgs = if self.config.max_inflight_msgs > 1 {
            self.config.max_inflight_msgs - 1
        } else {
            self.config.max_inflight_msgs
        };
        let max_bytes = self
            .config
            .max_snapshot_queued_bytes
            .min(self.config.max_inflight_bytes);
        (max_bytes, max_msgs)
    }

    /// Returns true if `peer` has at least one frame ready to transmit on `lane` at `now`
    /// without exceeding in-flight caps.
    pub fn has_ready(&self, peer: u64, lane: ChannelLane, now: Mono) -> bool {
        if self.closed {
            return false;
        }
        let Some(state) = self.peers.get(&peer) else {
            return false;
        };
        if state.stats.inflight_msgs >= self.config.max_inflight_msgs {
            return false;
        }
        let max_ib = self.config.max_inflight_bytes;
        let cur_ib = state.stats.inflight_bytes;
        match lane {
            ChannelLane::Control => {
                let fits = |q: &VecDeque<QueuedEntry>| -> bool {
                    q.front().is_some_and(|e| {
                        e.ready_at <= now && cur_ib.saturating_add(e.frame.payload.len()) <= max_ib
                    })
                };
                state.urgent_groups.values().any(fits) || state.control_groups.values().any(fits)
            }
            ChannelLane::Snapshot => {
                let (snap_max_bytes, snap_max_msgs) = self.snapshot_inflight_caps();
                if state.snapshot_inflight_msgs >= snap_max_msgs {
                    return false;
                }
                let snap_cur_bytes = state.snapshot_inflight_bytes;
                let fits = |q: &VecDeque<QueuedEntry>| -> bool {
                    q.front().is_some_and(|e| {
                        let len = e.frame.payload.len();
                        e.ready_at <= now
                            && cur_ib.saturating_add(len) <= max_ib
                            && snap_cur_bytes.saturating_add(len) <= snap_max_bytes
                    })
                };
                state.snapshot_groups.values().any(fits)
            }
        }
    }

    /// Pops the next ready frame for `(peer, lane)` at `now`, respecting priority (`Urgent` before
    /// `Control`, round-robin across groups) and in-flight byte/count caps.
    pub fn pop_ready(
        &mut self,
        peer: u64,
        lane: ChannelLane,
        now: Mono,
    ) -> Option<(OutboundFrame, InFlightToken)> {
        if self.closed {
            return None;
        }
        let (snap_max_bytes, snap_max_msgs) = self.snapshot_inflight_caps();
        let max_ib = self.config.max_inflight_bytes;
        let max_im = self.config.max_inflight_msgs;
        let state = self.peers.get_mut(&peer)?;
        if state.stats.inflight_msgs >= max_im {
            return None;
        }
        let cur_ib = state.stats.inflight_bytes;

        // Tag: 0 = urgent, 1 = control, 2 = snapshot
        let popped = match lane {
            ChannelLane::Control => {
                if let Some((group, entry)) = pop_round_robin(
                    &mut state.urgent_groups,
                    &mut state.rr_urgent,
                    now,
                    cur_ib,
                    max_ib,
                ) {
                    Some((group, entry, 0u8))
                } else {
                    pop_round_robin(
                        &mut state.control_groups,
                        &mut state.rr_control,
                        now,
                        cur_ib,
                        max_ib,
                    )
                    .map(|(group, entry)| (group, entry, 1u8))
                }
            }
            ChannelLane::Snapshot => {
                if state.snapshot_inflight_msgs >= snap_max_msgs {
                    return None;
                }
                let eff_max = max_ib
                    .saturating_sub(cur_ib)
                    .min(snap_max_bytes.saturating_sub(state.snapshot_inflight_bytes));
                pop_round_robin(
                    &mut state.snapshot_groups,
                    &mut state.rr_snapshot,
                    now,
                    0,
                    eff_max,
                )
                .map(|(group, entry)| (group, entry, 2u8))
            }
        };

        let (group, entry, bucket) = popped?;
        let bytes = entry.frame.payload.len();
        state.stats.queued_bytes = state.stats.queued_bytes.saturating_sub(bytes);
        state.stats.queued_msgs = state.stats.queued_msgs.saturating_sub(1);
        match bucket {
            0 => {
                if let Some((gb, gm)) = state.urgent_group_usage.get_mut(&group) {
                    *gb = gb.saturating_sub(bytes);
                    *gm = gm.saturating_sub(1);
                    if *gm == 0 {
                        state.urgent_group_usage.remove(&group);
                    }
                }
            }
            1 => {
                if let Some((gb, gm)) = state.control_group_usage.get_mut(&group) {
                    *gb = gb.saturating_sub(bytes);
                    *gm = gm.saturating_sub(1);
                    if *gm == 0 {
                        state.control_group_usage.remove(&group);
                    }
                }
            }
            _ => {
                state.stats.snapshot_queued_bytes =
                    state.stats.snapshot_queued_bytes.saturating_sub(bytes);
                state.stats.snapshot_queued_msgs =
                    state.stats.snapshot_queued_msgs.saturating_sub(1);
            }
        }

        let token_id = self.next_token_id;
        self.next_token_id = self.next_token_id.wrapping_add(1).max(1);
        state.stats.inflight_bytes = state.stats.inflight_bytes.saturating_add(bytes);
        state.stats.inflight_msgs = state.stats.inflight_msgs.saturating_add(1);
        if lane == ChannelLane::Snapshot {
            state.snapshot_inflight_bytes = state.snapshot_inflight_bytes.saturating_add(bytes);
            state.snapshot_inflight_msgs = state.snapshot_inflight_msgs.saturating_add(1);
        }
        state.inflight.insert(token_id, (lane, bytes));

        let token = InFlightToken {
            id: token_id,
            peer,
            lane,
            bytes,
        };
        Some((entry.frame, token))
    }

    /// Earliest timestamp at which a queued frame for `(peer, lane)` will become ready.
    pub fn next_ready_time(&self, peer: u64, lane: ChannelLane) -> Option<Mono> {
        if self.closed {
            return None;
        }
        let state = self.peers.get(&peer)?;
        let earliest = |map: &BTreeMap<u128, VecDeque<QueuedEntry>>| -> Option<Mono> {
            map.values()
                .filter_map(|q| q.front().map(|e| e.ready_at))
                .min()
        };
        match lane {
            ChannelLane::Control => match (
                earliest(&state.urgent_groups),
                earliest(&state.control_groups),
            ) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            },
            ChannelLane::Snapshot => earliest(&state.snapshot_groups),
        }
    }

    /// Earliest **strictly future** (`> now`) timestamp at which a batch-delayed frame on
    /// `(peer, lane)` will become ready without being blocked on in-flight capacity.
    ///
    /// Returns `None` if no frame is waiting on a timer (either nothing is queued or the lane is
    /// blocked on in-flight budget and must wait for `on_sent` rather than spinning on a timer).
    pub fn next_delayed_ready_time(&self, peer: u64, lane: ChannelLane, now: Mono) -> Option<Mono> {
        if self.closed {
            return None;
        }
        let state = self.peers.get(&peer)?;
        if state.stats.inflight_msgs >= self.config.max_inflight_msgs {
            return None;
        }
        let max_ib = self.config.max_inflight_bytes;
        let cur_ib = state.stats.inflight_bytes;
        match lane {
            ChannelLane::Control => {
                let earliest_future =
                    |map: &BTreeMap<u128, VecDeque<QueuedEntry>>| -> Option<Mono> {
                        map.values()
                            .filter_map(|q| {
                                let e = q.front()?;
                                if e.ready_at > now
                                    && cur_ib.saturating_add(e.frame.payload.len()) <= max_ib
                                {
                                    Some(e.ready_at)
                                } else {
                                    None
                                }
                            })
                            .min()
                    };
                match (
                    earliest_future(&state.urgent_groups),
                    earliest_future(&state.control_groups),
                ) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                }
            }
            ChannelLane::Snapshot => {
                let (snap_max_bytes, snap_max_msgs) = self.snapshot_inflight_caps();
                if state.snapshot_inflight_msgs >= snap_max_msgs {
                    return None;
                }
                let snap_cur = state.snapshot_inflight_bytes;
                state
                    .snapshot_groups
                    .values()
                    .filter_map(|q| {
                        let e = q.front()?;
                        let len = e.frame.payload.len();
                        if e.ready_at > now
                            && cur_ib.saturating_add(len) <= max_ib
                            && snap_cur.saturating_add(len) <= snap_max_bytes
                        {
                            Some(e.ready_at)
                        } else {
                            None
                        }
                    })
                    .min()
            }
        }
    }

    /// Releases in-flight budget when a transmission completes.
    pub fn on_sent(&mut self, token: InFlightToken) {
        let Some(state) = self.peers.get_mut(&token.peer) else {
            return;
        };
        if let Some((lane, bytes)) = state.inflight.remove(&token.id) {
            state.stats.inflight_bytes = state.stats.inflight_bytes.saturating_sub(bytes);
            state.stats.inflight_msgs = state.stats.inflight_msgs.saturating_sub(1);
            if lane == ChannelLane::Snapshot {
                state.snapshot_inflight_bytes = state.snapshot_inflight_bytes.saturating_sub(bytes);
                state.snapshot_inflight_msgs = state.snapshot_inflight_msgs.saturating_sub(1);
            }
        }
    }

    /// Clears in-flight accounting ONLY for `lane` when that lane's TCP/mTLS stream drops,
    /// leaving the sibling lane's in-flight accounting intact (`I-rep-7`).
    pub fn on_lane_disconnect(&mut self, peer: u64, lane: ChannelLane) {
        let Some(state) = self.peers.get_mut(&peer) else {
            return;
        };
        let mut removed_bytes = 0usize;
        let mut removed_msgs = 0usize;
        state.inflight.retain(|_, &mut (tok_lane, bytes)| {
            if tok_lane == lane {
                removed_bytes = removed_bytes.saturating_add(bytes);
                removed_msgs = removed_msgs.saturating_add(1);
                false
            } else {
                true
            }
        });
        state.stats.inflight_bytes = state.stats.inflight_bytes.saturating_sub(removed_bytes);
        state.stats.inflight_msgs = state.stats.inflight_msgs.saturating_sub(removed_msgs);
        if lane == ChannelLane::Snapshot {
            state.snapshot_inflight_bytes = 0;
            state.snapshot_inflight_msgs = 0;
        }
    }

    /// Clears in-flight accounting across all lanes when `peer`'s whole link drops.
    pub fn on_disconnect(&mut self, peer: u64) {
        if let Some(state) = self.peers.get_mut(&peer) {
            state.inflight.clear();
            state.stats.inflight_bytes = 0;
            state.stats.inflight_msgs = 0;
            state.snapshot_inflight_bytes = 0;
            state.snapshot_inflight_msgs = 0;
        }
    }

    /// Marks the scheduler closed and drops all queued and in-flight entries (`I-rep-7`).
    pub fn shutdown(&mut self) {
        self.closed = true;
        for state in self.peers.values_mut() {
            state.urgent_groups.clear();
            state.control_groups.clear();
            state.snapshot_groups.clear();
            state.urgent_group_usage.clear();
            state.control_group_usage.clear();
            state.inflight.clear();
            state.snapshot_inflight_bytes = 0;
            state.snapshot_inflight_msgs = 0;
            state.stats.queued_bytes = 0;
            state.stats.queued_msgs = 0;
            state.stats.inflight_bytes = 0;
            state.stats.inflight_msgs = 0;
            state.stats.snapshot_queued_bytes = 0;
            state.stats.snapshot_queued_msgs = 0;
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn stats(&self, peer: u64) -> PeerStats {
        self.peers.get(&peer).map(|s| s.stats).unwrap_or_default()
    }

    pub fn take_notices(&mut self) -> Vec<NetNotice> {
        core::mem::take(&mut self.notices)
    }

    /// Lists all peers that currently have at least one queued frame.
    pub fn active_peers(&self) -> Vec<u64> {
        self.peers
            .iter()
            .filter(|(_, s)| s.stats.queued_msgs > 0)
            .map(|(&p, _)| p)
            .collect()
    }
}

fn pop_round_robin(
    groups: &mut BTreeMap<u128, VecDeque<QueuedEntry>>,
    cursor: &mut Option<u128>,
    now: Mono,
    cur_inflight_bytes: usize,
    max_inflight_bytes: usize,
) -> Option<(u128, QueuedEntry)> {
    if groups.is_empty() {
        return None;
    }
    let keys: Vec<u128> = groups.keys().copied().collect();
    let start = match *cursor {
        Some(prev) => keys.iter().position(|&k| k > prev).unwrap_or(0),
        None => 0,
    };
    let mut chosen: Option<u128> = None;
    for offset in 0..keys.len() {
        let g = keys[(start + offset) % keys.len()];
        if let Some(q) = groups.get(&g)
            && let Some(front) = q.front()
            && front.ready_at <= now
            && cur_inflight_bytes.saturating_add(front.frame.payload.len()) <= max_inflight_bytes
        {
            chosen = Some(g);
            break;
        }
    }
    let group = chosen?;
    let entry = groups.get_mut(&group)?.pop_front()?;
    if groups.get(&group).is_some_and(VecDeque::is_empty) {
        groups.remove(&group);
    }
    *cursor = Some(group);
    Some((group, entry))
}

/// Checks that a Raft `MsgAppend` carries no auxiliary fields that merging would lose.
fn has_plain_append_fields(msg: &Message) -> bool {
    msg.context.is_empty()
        && msg.snapshot.is_none()
        && !msg.reject
        && msg.reject_hint == 0
        && msg.request_snapshot == 0
        && msg.priority == 0
        && msg.deprecated_priority == 0
}

/// Attempts safe contiguous append merging or duplicate-append suppression against the immediate
/// tail control frame of `frame.group` (`I-rep-7`).
fn try_merge_or_suppress_append(
    state: &mut PeerState,
    cfg: &FlowConfig,
    next: &OutboundFrame,
) -> Option<SendStatus> {
    let q = state.control_groups.get_mut(&next.group)?;
    let tail = q.back_mut()?;
    if !matches!(tail.frame.meta, OutboundMeta::Append { .. }) {
        return None;
    }
    let prev_msg = decode_raft_message(&tail.frame.payload).ok()?;
    let next_msg = decode_raft_message(&next.payload).ok()?;

    if prev_msg.from != next_msg.from
        || prev_msg.to != next_msg.to
        || prev_msg.term != next_msg.term
        || prev_msg.entries.is_empty()
        || next_msg.entries.is_empty()
        || !has_plain_append_fields(&prev_msg)
        || !has_plain_append_fields(&next_msg)
    {
        return None;
    }

    let old_len = tail.frame.payload.len();
    let (g_bytes, g_msgs) = state
        .control_group_usage
        .get(&next.group)
        .copied()
        .unwrap_or((0, 0));

    // Case A: Exact duplicate append (suppress repeat, keep nondecreasing commit frontier).
    if prev_msg.index == next_msg.index
        && prev_msg.log_term == next_msg.log_term
        && prev_msg.entries == next_msg.entries
    {
        if next_msg.commit <= prev_msg.commit {
            state.stats.suppressed_appends += 1;
            return Some(SendStatus::Superseded);
        }
        let mut updated = prev_msg;
        updated.commit = next_msg.commit;
        updated.commit_term = next_msg.commit_term;
        let encoded = encode_raft_message(&updated).ok()?;
        if encoded.len() > cfg.max_frame_payload
            || encoded.len() > MAX_PEER_MESSAGE_LEN
            || encoded.len() > cfg.max_inflight_bytes
        {
            return None;
        }
        let new_q_bytes = state
            .stats
            .queued_bytes
            .saturating_sub(old_len)
            .saturating_add(encoded.len());
        let new_tot_bytes = new_q_bytes.saturating_add(state.stats.inflight_bytes);
        let new_g_bytes = g_bytes
            .saturating_sub(old_len)
            .saturating_add(encoded.len());
        if new_q_bytes > cfg.max_queued_bytes
            || new_tot_bytes > cfg.max_total_bytes
            || new_g_bytes > cfg.max_group_queued_bytes
        {
            return None;
        }
        let first = &updated.entries[0];
        let last = updated.entries.last().expect("non-empty");
        tail.frame.payload = encoded;
        tail.frame.meta = OutboundMeta::Append {
            term: updated.term,
            prev_index: updated.index,
            prev_log_term: updated.log_term,
            commit: updated.commit,
            first_entry_index: first.index,
            last_entry_index: last.index,
            last_entry_term: last.term,
            entry_count: updated.entries.len(),
        };
        state.stats.queued_bytes = new_q_bytes;
        state.stats.suppressed_appends += 1;
        state
            .control_group_usage
            .insert(next.group, (new_g_bytes, g_msgs));
        return Some(SendStatus::Superseded);
    }

    // Case B: Strictly contiguous append merge preserving continuity, term, nondecreasing commit
    // (including `commit_term`), and `max_frame_payload` / `max_inflight_bytes` bounds.
    if prev_msg.index.checked_add(1) != Some(prev_msg.entries[0].index) {
        return None;
    }
    if !prev_msg
        .entries
        .windows(2)
        .all(|w| w[0].index.checked_add(1) == Some(w[1].index))
    {
        return None;
    }
    let prev_last = prev_msg.entries.last()?;
    if next_msg.index != prev_last.index || next_msg.log_term != prev_last.term {
        return None;
    }
    if prev_last.index.checked_add(1) != Some(next_msg.entries[0].index) {
        return None;
    }
    if !next_msg
        .entries
        .windows(2)
        .all(|w| w[0].index.checked_add(1) == Some(w[1].index))
    {
        return None;
    }

    let mut merged = prev_msg;
    merged.entries.extend(next_msg.entries);
    if next_msg.commit > merged.commit {
        merged.commit = next_msg.commit;
        merged.commit_term = next_msg.commit_term;
    }

    let encoded = encode_raft_message(&merged).ok()?;
    if encoded.len() > cfg.max_frame_payload
        || encoded.len() > MAX_PEER_MESSAGE_LEN
        || encoded.len() > cfg.max_inflight_bytes
    {
        return None;
    }
    let new_q_bytes = state
        .stats
        .queued_bytes
        .saturating_sub(old_len)
        .saturating_add(encoded.len());
    let new_tot_bytes = new_q_bytes.saturating_add(state.stats.inflight_bytes);
    let new_g_bytes = g_bytes
        .saturating_sub(old_len)
        .saturating_add(encoded.len());
    if new_q_bytes > cfg.max_queued_bytes
        || new_tot_bytes > cfg.max_total_bytes
        || new_g_bytes > cfg.max_group_queued_bytes
    {
        return None;
    }

    let first = &merged.entries[0];
    let last = merged.entries.last().expect("non-empty");
    tail.frame.payload = encoded;
    tail.frame.meta = OutboundMeta::Append {
        term: merged.term,
        prev_index: merged.index,
        prev_log_term: merged.log_term,
        commit: merged.commit,
        first_entry_index: first.index,
        last_entry_index: last.index,
        last_entry_term: last.term,
        entry_count: merged.entries.len(),
    };
    state.stats.queued_bytes = new_q_bytes;
    state.stats.merged_appends += 1;
    state
        .control_group_usage
        .insert(next.group, (new_g_bytes, g_msgs));
    Some(SendStatus::Merged)
}

// ------------------------------------------------------------------------------------------------
// InboundDispatcher (per-group bounded mailboxes; stalled group never blocks other groups)
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InboundDropReason {
    GroupMailboxFull,
}

impl fmt::Display for InboundDropReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InboundDropReason::GroupMailboxFull => write!(f, "inbound group mailbox full"),
        }
    }
}

/// Per-group bounded inbound dispatcher (`I-rep-6`): a stalled receiving handler on group A
/// overflows only group A's mailbox while group B continues receiving immediately.
#[derive(Debug)]
pub struct InboundDispatcher {
    per_group_cap: usize,
    groups: BTreeMap<u128, VecDeque<(InboundFrame, Option<AuthenticatedPeer>)>>,
    rr_cursor: Option<u128>,
    dropped: BTreeMap<u128, u64>,
}

impl InboundDispatcher {
    pub fn new(per_group_cap: usize) -> InboundDispatcher {
        InboundDispatcher {
            per_group_cap: per_group_cap.max(1),
            groups: BTreeMap::new(),
            rr_cursor: None,
            dropped: BTreeMap::new(),
        }
    }

    /// Delivers `frame` into its group's bounded mailbox without blocking any other group.
    pub fn deliver(&mut self, frame: InboundFrame) -> Result<(), InboundDropReason> {
        self.deliver_inner(frame, None)
    }

    /// Delivers `frame` bound to its mTLS-verified [`AuthenticatedPeer`] (`D3-7`).
    pub fn deliver_authenticated(
        &mut self,
        frame: InboundFrame,
        peer: AuthenticatedPeer,
    ) -> Result<(), InboundDropReason> {
        self.deliver_inner(frame, Some(peer))
    }

    fn deliver_inner(
        &mut self,
        frame: InboundFrame,
        peer: Option<AuthenticatedPeer>,
    ) -> Result<(), InboundDropReason> {
        let q = self.groups.entry(frame.group).or_default();
        if q.len() >= self.per_group_cap {
            *self.dropped.entry(frame.group).or_insert(0) += 1;
            return Err(InboundDropReason::GroupMailboxFull);
        }
        q.push_back((frame, peer));
        Ok(())
    }

    /// Receives the next frame for `group`.
    pub fn recv_group(&mut self, group: u128) -> Option<InboundFrame> {
        self.recv_group_with_peer(group).map(|(f, _)| f)
    }

    /// Receives the next frame for `group` together with its certificate-bound [`AuthenticatedPeer`].
    pub fn recv_group_authenticated(
        &mut self,
        group: u128,
    ) -> Option<(InboundFrame, AuthenticatedPeer)> {
        let (frame, peer) = self.recv_group_with_peer(group)?;
        peer.map(|p| (frame, p))
    }

    fn recv_group_with_peer(
        &mut self,
        group: u128,
    ) -> Option<(InboundFrame, Option<AuthenticatedPeer>)> {
        let q = self.groups.get_mut(&group)?;
        let item = q.pop_front()?;
        if q.is_empty() {
            self.groups.remove(&group);
        }
        Some(item)
    }

    /// Receives the next frame across all ready groups in fair round-robin order.
    pub fn recv_any(&mut self) -> Option<InboundFrame> {
        self.recv_any_with_peer().map(|(f, _)| f)
    }

    /// Receives the next frame across all ready groups together with its certificate-bound
    /// [`AuthenticatedPeer`].
    pub fn recv_any_authenticated(&mut self) -> Option<(InboundFrame, AuthenticatedPeer)> {
        let (frame, peer) = self.recv_any_with_peer()?;
        peer.map(|p| (frame, p))
    }

    fn recv_any_with_peer(&mut self) -> Option<(InboundFrame, Option<AuthenticatedPeer>)> {
        if self.groups.is_empty() {
            return None;
        }
        let keys: Vec<u128> = self.groups.keys().copied().collect();
        let start = match self.rr_cursor {
            Some(prev) => keys.iter().position(|&k| k > prev).unwrap_or(0),
            None => 0,
        };
        let group = keys[start];
        self.rr_cursor = Some(group);
        self.recv_group_with_peer(group)
    }

    pub fn group_len(&self, group: u128) -> usize {
        self.groups.get(&group).map_or(0, VecDeque::len)
    }

    pub fn dropped_for_group(&self, group: u128) -> u64 {
        self.dropped.get(&group).copied().unwrap_or(0)
    }
}

// ------------------------------------------------------------------------------------------------
// Seeded ReconnectBackoff
// ------------------------------------------------------------------------------------------------

/// Deterministic seeded exponential backoff with jitter for peer reconnects (`plan2` Task 2.12).
#[derive(Debug)]
pub struct ReconnectBackoff {
    base_ns: u64,
    max_ns: u64,
    attempt: u32,
    rng: SimRng,
}

impl ReconnectBackoff {
    pub fn new(base_ns: u64, max_ns: u64, rng: SimRng) -> ReconnectBackoff {
        let base = base_ns.max(1);
        let max = max_ns.max(base);
        ReconnectBackoff {
            base_ns: base,
            max_ns: max,
            attempt: 0,
            rng,
        }
    }

    /// Draws the next backoff delay in `[base_ns, min(max_ns, base_ns * 2^attempt)]`.
    pub fn next_delay_ns(&mut self) -> u64 {
        let shift = self.attempt.min(30);
        let ceiling = self.base_ns.saturating_mul(1u64 << shift).min(self.max_ns);
        self.attempt = self.attempt.saturating_add(1);
        self.rng.between(self.base_ns, ceiling)
    }

    /// Resets backoff to the initial window after a successful connection.
    pub fn reset(&mut self) {
        self.attempt = 0;
    }
}

// ------------------------------------------------------------------------------------------------
// SimPeerNetwork: SimNet adapter implementing `PeerNet` with real `peer-v1` wire framing
// ------------------------------------------------------------------------------------------------

/// Multi-node simulated peer network combining `sp_sim::SimNet`, [`PeerScheduler`],
/// [`InboundDispatcher`], and real `peer-v1` wire encoding/decoding.
#[derive(Debug)]
pub struct SimPeerNetwork {
    clock: SimClock,
    net: SimNet,
    schedulers: BTreeMap<u64, PeerScheduler>,
    dispatchers: BTreeMap<u64, InboundDispatcher>,
    /// Keyed by `(from, to, wire_crc32c)` -> queue of `(token, remaining_copies)` so dropped,
    /// reordered, or duplicated `SimNet` packets never leak or mis-credit in-flight budget.
    in_flight: BTreeMap<(u64, u64, u32), VecDeque<(InFlightToken, usize)>>,
}

impl SimPeerNetwork {
    pub fn new(
        nodes: &[u64],
        net_cfg: NetConfig,
        flow_cfg: FlowConfig,
        seed: Seed,
        clock: SimClock,
        trace: Trace,
    ) -> SimPeerNetwork {
        let mut schedulers = BTreeMap::new();
        let mut dispatchers = BTreeMap::new();
        for &node in nodes {
            schedulers.insert(node, PeerScheduler::new(flow_cfg.clone()));
            dispatchers.insert(
                node,
                InboundDispatcher::new(flow_cfg.inbound_group_capacity),
            );
        }
        SimPeerNetwork {
            net: SimNet::new(net_cfg, seed, clock.clone(), trace),
            clock,
            schedulers,
            dispatchers,
            in_flight: BTreeMap::new(),
        }
    }

    /// Returns a per-node handle implementing [`PeerNet`].
    pub fn handle(&mut self, node: u64) -> SimPeerHandle<'_> {
        SimPeerHandle { net: self, node }
    }

    /// Flushes all ready frames from every node's [`PeerScheduler`] through `peer-v1` encoding
    /// into [`SimNet`], draining `Control` lane ahead of `Snapshot` lane.
    pub fn flush_all(&mut self) -> usize {
        let now = self.clock.now_mono();
        let nodes: Vec<u64> = self.schedulers.keys().copied().collect();
        let mut sent = 0usize;
        for from in nodes {
            let peers = self
                .schedulers
                .get(&from)
                .map(PeerScheduler::active_peers)
                .unwrap_or_default();
            for to in peers {
                for lane in [ChannelLane::Control, ChannelLane::Snapshot] {
                    loop {
                        let popped = self
                            .schedulers
                            .get_mut(&from)
                            .and_then(|s| s.pop_ready(to, lane, now));
                        let Some((frame, token)) = popped else {
                            break;
                        };
                        let encoded =
                            encode_frame(frame.kind, frame.flags, frame.group, &frame.payload)
                                .expect("outbound frame validated before enqueue");
                        let tag = crc32c(&encoded);
                        let before = self.net.in_flight();
                        self.net.send(from as u32, to as u32, encoded);
                        let added = self.net.in_flight().saturating_sub(before);
                        if added == 0 {
                            // `SimNet` dropped the frame immediately (cut or `drop_ppm`); release
                            // in-flight budget so dropped packets never leak capacity.
                            if let Some(sched) = self.schedulers.get_mut(&from) {
                                sched.on_sent(token);
                            }
                        } else {
                            self.in_flight
                                .entry((from, to, tag))
                                .or_default()
                                .push_back((token, added));
                        }
                        sent += 1;
                    }
                }
            }
        }
        sent
    }

    /// Delivers all `SimNet` messages due at or before the current clock time.
    pub fn deliver_due(&mut self) -> usize {
        let now = self.clock.now_mono();
        let mut delivered = 0usize;
        while let Some(due) = self.net.next_due() {
            if due > now {
                break;
            }
            if let Some(d) = self.net.pop_next() {
                self.deliver_wire(d.from as u64, d.to as u64, &d.payload);
                delivered += 1;
            }
        }
        delivered
    }

    /// Advances the virtual clock to the next due `SimNet` delivery, flushes ready frames, and
    /// delivers that message. Returns the new timestamp or `None` when idle.
    pub fn step_to_next(&mut self) -> Option<Mono> {
        self.flush_all();
        let due = self.net.next_due()?;
        if due > self.clock.now_mono() {
            self.clock.advance_to(due);
        }
        if let Some(d) = self.net.pop_next() {
            self.deliver_wire(d.from as u64, d.to as u64, &d.payload);
        }
        self.flush_all();
        Some(due)
    }

    fn deliver_wire(&mut self, from: u64, to: u64, raw: &[u8]) {
        let tag = crc32c(raw);
        if let Some(q) = self.in_flight.get_mut(&(from, to, tag)) {
            if let Some((tok, remaining)) = q.front_mut() {
                if let Some(sched) = self.schedulers.get_mut(&from) {
                    // Idempotent on duplicates (`on_sent` removes `tok.id` once).
                    sched.on_sent(*tok);
                }
                *remaining = remaining.saturating_sub(1);
                if *remaining == 0 {
                    q.pop_front();
                }
            }
            if q.is_empty() {
                self.in_flight.remove(&(from, to, tag));
            }
        }
        let Ok(frame) = decode_frame(raw) else {
            return;
        };
        if let Some(disp) = self.dispatchers.get_mut(&to) {
            let _ = disp.deliver(InboundFrame {
                from,
                group: frame.header.group,
                kind: frame.header.kind,
                flags: frame.header.flags,
                payload: frame.payload,
            });
        }
    }

    pub fn recv_group(&mut self, node: u64, group: u128) -> Option<InboundFrame> {
        self.dispatchers.get_mut(&node)?.recv_group(group)
    }

    pub fn stats(&self, from: u64, to: u64) -> PeerStats {
        self.schedulers
            .get(&from)
            .map(|s| s.stats(to))
            .unwrap_or_default()
    }

    pub fn dropped_for_group(&self, node: u64, group: u128) -> u64 {
        self.dispatchers
            .get(&node)
            .map_or(0, |d| d.dropped_for_group(group))
    }

    pub fn cut_link(&mut self, from: u64, to: u64) {
        self.net.cut(from as u32, to as u32);
        if let Some(sched) = self.schedulers.get_mut(&from) {
            sched.on_disconnect(to);
        }
        self.in_flight
            .retain(|&(f, t, _), _| !(f == from && t == to));
    }

    pub fn heal_link(&mut self, from: u64, to: u64) {
        self.net.heal(from as u32, to as u32);
    }

    pub fn shutdown_node(&mut self, node: u64) {
        if let Some(sched) = self.schedulers.get_mut(&node) {
            sched.shutdown();
        }
    }
}

/// Per-node [`PeerNet`] adapter over [`SimPeerNetwork`].
pub struct SimPeerHandle<'a> {
    net: &'a mut SimPeerNetwork,
    node: u64,
}

impl PeerNet for SimPeerHandle<'_> {
    fn send(&mut self, to: u64, frame: OutboundFrame) -> SendStatus {
        let now = self.net.clock.now_mono();
        let Some(sched) = self.net.schedulers.get_mut(&self.node) else {
            return SendStatus::Unreachable(UnreachableReason::Closed);
        };
        sched.enqueue(to, frame, now)
    }

    fn poll_notices(&mut self) -> Vec<NetNotice> {
        self.net
            .schedulers
            .get_mut(&self.node)
            .map(PeerScheduler::take_notices)
            .unwrap_or_default()
    }

    fn try_recv(&mut self) -> Option<InboundFrame> {
        self.net.dispatchers.get_mut(&self.node)?.recv_any()
    }
}
