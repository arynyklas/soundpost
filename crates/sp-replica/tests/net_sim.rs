//! Deterministic simulation suites (`peer-net-sim`) for per-peer flow control, priority lanes,
//! per-group isolation, heartbeat supersession, read-fence priority, safe contiguous append
//! merging, and seeded reconnect backoff (Task 2.12).
//!
//! Covers obligations `I-rep-4`, `I-rep-6`, and `I-rep-7` (`kind=sim suite=peer-net-sim`).

use raft::eraftpb::{Entry, Message, MessageType};
use sp_replica::net::{
    ChannelLane, FlowConfig, FrameKind, InboundDispatcher, InboundDropReason, InboundFrame,
    MAX_PEER_MESSAGE_LEN, OutboundFrame, PeerNet, PeerScheduler, ReconnectBackoff, SendStatus,
    SimPeerNetwork, UnreachableReason, decode_raft_message,
};
use sp_sim::{Clock, DEFAULT_WALL_BASE, Mono, NetConfig, Rng, SimClock, Suite, Trace, World, sim};

fn make_heartbeat(from: u64, to: u64, term: u64, commit: u64, ctx: &[u8]) -> Message {
    Message {
        msg_type: MessageType::MsgHeartbeat as i32,
        from,
        to,
        term,
        commit,
        context: ctx.to_vec(),
        ..Message::default()
    }
}

fn make_vote(from: u64, to: u64, term: u64) -> Message {
    Message {
        msg_type: MessageType::MsgRequestVote as i32,
        from,
        to,
        term,
        index: 5,
        log_term: term,
        ..Message::default()
    }
}

fn make_append(
    from: u64,
    to: u64,
    term: u64,
    prev_index: u64,
    prev_log_term: u64,
    commit: u64,
    entries: Vec<(u64, u64, Vec<u8>)>,
) -> Message {
    Message {
        msg_type: MessageType::MsgAppend as i32,
        from,
        to,
        term,
        index: prev_index,
        log_term: prev_log_term,
        commit,
        entries: entries
            .into_iter()
            .map(|(t, idx, data)| Entry {
                term: t,
                index: idx,
                data,
                ..Entry::default()
            })
            .collect(),
        ..Message::default()
    }
}

fn body_full_peer_queue(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().rng();
    let max_msgs = 4 + (rng.below(6) as usize);
    let payload_len = 64 + (rng.below(64) as usize);
    let max_bytes = max_msgs * payload_len;

    let cfg = FlowConfig {
        max_queued_bytes: max_bytes,
        max_queued_msgs: max_msgs,
        max_inflight_bytes: max_bytes,
        max_inflight_msgs: max_msgs,
        max_total_bytes: max_bytes,
        max_total_msgs: max_msgs,
        max_snapshot_queued_bytes: max_bytes / 2,
        max_snapshot_queued_msgs: max_msgs / 2,
        max_group_queued_bytes: max_bytes,
        max_group_queued_msgs: max_msgs,
        ..FlowConfig::default()
    };
    let mut sched = PeerScheduler::new(cfg.clone());
    let now = Mono::from_nanos(1_000);

    let mut queued = 0usize;
    let mut unreachable = 0usize;
    for i in 0..(max_msgs * 3) {
        let group = 1 + (i % 3) as u128;
        let frame = OutboundFrame::leader_call(group, vec![(i & 0xff) as u8; payload_len])
            .map_err(|e| e.to_string())?;
        match sched.enqueue(2, frame, now) {
            SendStatus::Queued => queued += 1,
            SendStatus::Unreachable(UnreachableReason::QueueFull) => unreachable += 1,
            other => return Err(format!("unexpected status: {other:?}")),
        }
        let st = sched.stats(2);
        if st.queued_bytes > cfg.max_queued_bytes
            || st.queued_msgs > cfg.max_queued_msgs
            || st.queued_bytes + st.inflight_bytes > cfg.max_total_bytes
            || st.queued_msgs + st.inflight_msgs > cfg.max_total_msgs
        {
            return Err(format!("queue exceeded bound: {st:?} vs {cfg:?}"));
        }
    }
    if queued != max_msgs || unreachable == 0 {
        return Err(format!(
            "expected {max_msgs} queued and >0 unreachable, got queued={queued} unreachable={unreachable}"
        ));
    }
    let notices = sched.take_notices();
    if notices.len() != unreachable {
        return Err(format!(
            "expected {unreachable} unreachable notices, got {}",
            notices.len()
        ));
    }
    for n in notices {
        if n.peer != 2 || n.reason != UnreachableReason::QueueFull {
            return Err(format!("wrong notice: {n:?}"));
        }
    }

    // Byte-bound refusal with a single large message before count cap is reached.
    let mut byte_sched = PeerScheduler::new(FlowConfig {
        max_queued_bytes: 500,
        max_queued_msgs: 100,
        max_total_bytes: 500,
        max_total_msgs: 100,
        max_group_queued_bytes: 500,
        max_group_queued_msgs: 100,
        ..FlowConfig::default()
    });
    assert_eq!(
        byte_sched.enqueue(
            2,
            OutboundFrame::leader_call(1, vec![1; 300]).map_err(|e| e.to_string())?,
            now
        ),
        SendStatus::Queued
    );
    assert_eq!(
        byte_sched.enqueue(
            2,
            OutboundFrame::leader_call(1, vec![2; 250]).map_err(|e| e.to_string())?,
            now
        ),
        SendStatus::Unreachable(UnreachableReason::QueueFull)
    );
    if byte_sched.stats(2).queued_bytes != 300 {
        return Err(format!(
            "byte-bounded queue grew past cap: {:?}",
            byte_sched.stats(2)
        ));
    }

    // Shutdown marks closed and refuses any further sends as Closed.
    sched.shutdown();
    assert!(sched.is_closed());
    assert_eq!(
        sched.enqueue(
            2,
            OutboundFrame::ping(1, b"after".to_vec()).map_err(|e| e.to_string())?,
            now
        ),
        SendStatus::Unreachable(UnreachableReason::Closed)
    );
    Ok(())
}

// obligation: I-rep-4, I-rep-7 kind=sim suite=peer-net-sim
#[test]
fn a_full_peer_queue_reports_unreachable_and_never_grows_past_its_bound() {
    let suite = Suite::new("peer-net-sim", body_full_peer_queue);
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_snapshot_chunks_do_not_delay_heartbeats(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().rng();
    let chunk_count = 8 + (rng.below(16) as usize);
    let cfg = FlowConfig {
        max_queued_bytes: 2 * 1024 * 1024,
        max_queued_msgs: 128,
        max_inflight_bytes: 2 * 1024 * 1024,
        max_inflight_msgs: 128,
        max_total_bytes: 2 * 1024 * 1024,
        max_total_msgs: 128,
        max_snapshot_queued_bytes: 1024 * 1024,
        max_snapshot_queued_msgs: 32,
        max_group_queued_bytes: 1024 * 1024,
        max_group_queued_msgs: 64,
        ..FlowConfig::default()
    };
    let mut sched = PeerScheduler::new(cfg);
    let now = Mono::from_nanos(10_000);

    // Flood the snapshot lane with large chunks (even past snapshot cap).
    for i in 0..(chunk_count + 32) {
        let chunk = OutboundFrame::snapshot_chunk(1, vec![(i & 0xff) as u8; 16 * 1024])
            .map_err(|e| e.to_string())?;
        let _ = sched.enqueue(2, chunk, now);
    }
    // Snapshot saturation MUST leave reserved headroom for heartbeats & votes.
    let hb = make_heartbeat(1, 2, 3, 10, b"read-fence-1");
    let hb_frame = OutboundFrame::from_raft_message(1, &hb).map_err(|e| e.to_string())?;
    let st = sched.enqueue(2, hb_frame, now);
    if st != SendStatus::Queued {
        return Err(format!(
            "heartbeat must still enqueue under snapshot flood, got {st:?}"
        ));
    }

    // Control lane MUST dequeue the heartbeat immediately, NEVER a SnapshotChunk.
    let (popped, tok) = sched
        .pop_ready(2, ChannelLane::Control, now)
        .ok_or_else(|| "control lane must yield heartbeat immediately".to_owned())?;
    if popped.kind != FrameKind::Raft {
        return Err(format!("control lane yielded non-Raft: {:?}", popped.kind));
    }
    let decoded = decode_raft_message(&popped.payload).map_err(|e| e.to_string())?;
    if decoded.get_msg_type() != MessageType::MsgHeartbeat || decoded.context != b"read-fence-1" {
        return Err(format!("expected read-fence heartbeat, got {decoded:?}"));
    }
    sched.on_sent(tok);

    // Snapshot lane still holds its chunks independently.
    let (snap, snap_tok) = sched
        .pop_ready(2, ChannelLane::Snapshot, now)
        .ok_or_else(|| "snapshot lane should still have chunks".to_owned())?;
    if snap.kind != FrameKind::SnapshotChunk {
        return Err(format!("snapshot lane yielded {:?}", snap.kind));
    }
    sched.on_sent(snap_tok);
    Ok(())
}

// obligation: I-rep-4, I-rep-6 kind=sim suite=peer-net-sim
#[test]
fn snapshot_chunks_do_not_delay_heartbeats() {
    let suite = Suite::new("peer-net-sim", body_snapshot_chunks_do_not_delay_heartbeats);
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_group_isolation_and_heartbeat_supersession(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed();
    let mut rng = seed.rng();
    let batch_window_ns = 25_000_000u64;
    let cfg = FlowConfig {
        max_queued_bytes: 512 * 1024,
        max_queued_msgs: 64,
        max_inflight_bytes: 512 * 1024,
        max_inflight_msgs: 64,
        max_total_bytes: 512 * 1024,
        max_total_msgs: 64,
        max_group_queued_bytes: 32 * 1024,
        max_group_queued_msgs: 8,
        idle_batch_window_ns: batch_window_ns,
        inbound_group_capacity: 4,
        ..FlowConfig::default()
    };
    let mut sched = PeerScheduler::new(cfg.clone());
    let t0 = Mono::from_nanos(1_000_000);

    // 1. Group 1 floods its per-group cap.
    for i in 0..16u64 {
        let _ = sched.enqueue(
            2,
            OutboundFrame::leader_call(1, vec![(i & 0xff) as u8; 1024])
                .map_err(|e| e.to_string())?,
            t0,
        );
    }
    // Group 1's own Urgent read-fence heartbeat MUST STILL enqueue despite Group 1's Control
    // backlog hitting max_group_queued_msgs (I-rep-6).
    let g1_rf = OutboundFrame::from_raft_message(1, &make_heartbeat(1, 2, 4, 1, b"g1-rf"))
        .map_err(|e| e.to_string())?;
    if sched.enqueue(2, g1_rf, t0) != SendStatus::Queued {
        return Err("group 1 urgent read-fence blocked by its own control backlog".to_owned());
    }
    let (g1_pop, tok_g1) = sched
        .pop_ready(2, ChannelLane::Control, t0)
        .ok_or_else(|| "group 1 urgent read-fence must pop immediately at t0".to_owned())?;
    if g1_pop.group != 1 {
        return Err(format!(
            "expected group 1 urgent frame, got {}",
            g1_pop.group
        ));
    }
    sched.on_sent(tok_g1);

    // Group 2's vote to the SAME peer 2 MUST still enqueue and pop FIRST (Urgent).
    let vote =
        OutboundFrame::from_raft_message(2, &make_vote(1, 2, 4)).map_err(|e| e.to_string())?;
    if sched.enqueue(2, vote, t0) != SendStatus::Queued {
        return Err("group 2 vote blocked by group 1 saturation".to_owned());
    }
    let (first, tok1) = sched
        .pop_ready(2, ChannelLane::Control, t0)
        .ok_or_else(|| "group 2 vote must pop immediately at t0".to_owned())?;
    if first.group != 2 {
        return Err(format!(
            "expected group 2 urgent vote before group 1 traffic, got group {}",
            first.group
        ));
    }
    sched.on_sent(tok1);

    // 2. Idle heartbeat supersession: enqueue 50 idle heartbeats for group 3; queue holds at most 1.
    let mut sched2 = PeerScheduler::new(cfg.clone());
    let mut superseded = 0u64;
    for c in 1..=50u64 {
        let hb = OutboundFrame::from_raft_message(3, &make_heartbeat(1, 2, 5, c, b""))
            .map_err(|e| e.to_string())?;
        match sched2.enqueue(2, hb, t0) {
            SendStatus::Queued => {}
            SendStatus::Superseded => superseded += 1,
            other => return Err(format!("unexpected idle hb status: {other:?}")),
        }
    }
    if superseded != 49 || sched2.stats(2).queued_msgs != 1 {
        return Err(format!(
            "idle heartbeats must supersede in-place: superseded={superseded}, stats={:?}",
            sched2.stats(2)
        ));
    }

    // Idle heartbeat waits for idle_batch_window_ns at t0.
    if sched2.pop_ready(2, ChannelLane::Control, t0).is_some() {
        return Err("idle heartbeat should respect idle batching window at t0".to_owned());
    }

    // 3. Read-fence heartbeat (non-empty context) is NOT superseded by idle heartbeats and
    //    is NOT delayed by the idle batching window.
    let rf_ctx = format!("rf-{}", rng.next_u64()).into_bytes();
    let rf_hb = OutboundFrame::from_raft_message(3, &make_heartbeat(1, 2, 5, 50, &rf_ctx))
        .map_err(|e| e.to_string())?;
    if sched2.enqueue(2, rf_hb, t0) != SendStatus::Queued {
        return Err("read-fence heartbeat must enqueue cleanly".to_owned());
    }
    let idle_after = OutboundFrame::from_raft_message(3, &make_heartbeat(1, 2, 5, 51, b""))
        .map_err(|e| e.to_string())?;
    if sched2.enqueue(2, idle_after, t0) != SendStatus::Superseded {
        return Err("idle heartbeat should supersede only the prior idle heartbeat".to_owned());
    }
    let (popped_rf, rf_tok) = sched2
        .pop_ready(2, ChannelLane::Control, t0)
        .ok_or_else(|| {
            "read-fence heartbeat must NOT be delayed by idle batching window".to_owned()
        })?;
    let dec_rf = decode_raft_message(&popped_rf.payload).map_err(|e| e.to_string())?;
    if dec_rf.context != rf_ctx {
        return Err(format!("expected read-fence ctx, got {:?}", dec_rf.context));
    }
    sched2.on_sent(rf_tok);

    // After the batching window elapses, the latest idle heartbeat (commit=51) pops.
    // A stale lower-term or lower-commit idle heartbeat must NEVER regress the queued one!
    let stale_term_hb = OutboundFrame::from_raft_message(3, &make_heartbeat(1, 2, 4, 99, b""))
        .map_err(|e| e.to_string())?;
    let _ = sched2.enqueue(2, stale_term_hb, t0);
    let stale_commit_hb = OutboundFrame::from_raft_message(3, &make_heartbeat(1, 2, 5, 10, b""))
        .map_err(|e| e.to_string())?;
    let _ = sched2.enqueue(2, stale_commit_hb, t0);

    let t1 = Mono::from_nanos(t0.as_nanos() + batch_window_ns);
    let (popped_idle, idle_tok) = sched2
        .pop_ready(2, ChannelLane::Control, t1)
        .ok_or_else(|| "idle heartbeat should release after batching window".to_owned())?;
    let dec_idle = decode_raft_message(&popped_idle.payload).map_err(|e| e.to_string())?;
    if dec_idle.term != 5 || dec_idle.commit != 51 || !dec_idle.context.is_empty() {
        return Err(format!(
            "stale idle hb regressed term/commit: expected (5, 51), got {dec_idle:?}"
        ));
    }
    sched2.on_sent(idle_tok);

    // 4. Stalled receiving handler of group 1 on InboundDispatcher never blocks group 2.
    let mut disp = InboundDispatcher::new(4);
    for i in 0..8u8 {
        let res = disp.deliver(InboundFrame {
            from: 1,
            group: 1,
            kind: FrameKind::Raft,
            flags: 0,
            payload: vec![i],
        });
        if i < 4 && res.is_err() {
            return Err("first 4 frames for group 1 should fit".to_owned());
        }
        if i >= 4 && res != Err(InboundDropReason::GroupMailboxFull) {
            return Err("stalled group 1 overflow must drop only group 1".to_owned());
        }
    }
    for i in 0..4u8 {
        disp.deliver(InboundFrame {
            from: 1,
            group: 2,
            kind: FrameKind::Raft,
            flags: 0,
            payload: vec![100 + i],
        })
        .map_err(|e| format!("group 2 blocked by stalled group 1: {e}"))?;
    }
    if disp.dropped_for_group(1) != 4 || disp.dropped_for_group(2) != 0 {
        return Err("unexpected drop counts".to_owned());
    }
    for i in 0..4u8 {
        let f = disp
            .recv_group(2)
            .ok_or_else(|| "group 2 frame missing".to_owned())?;
        if f.payload != vec![100 + i] {
            return Err("group 2 order corrupted".to_owned());
        }
    }

    // 5. End-to-end SimPeerNetwork with stalled group 1 and healthy group 2.
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let trace = Trace::new(clock.clone());
    let mut net = SimPeerNetwork::new(
        &[1, 2],
        NetConfig {
            min_delay_ns: 1_000_000,
            ..NetConfig::default()
        },
        cfg,
        seed.fork("iso"),
        clock.clone(),
        trace,
    );
    for i in 0..6u8 {
        let _ = net.handle(1).send(
            2,
            OutboundFrame::leader_call(1, vec![i; 32]).map_err(|e| e.to_string())?,
        );
    }
    let _ = net.handle(1).send(
        2,
        OutboundFrame::from_raft_message(2, &make_vote(1, 2, 7)).map_err(|e| e.to_string())?,
    );
    clock.advance_to(Mono::from_nanos(
        clock.now_mono().as_nanos() + batch_window_ns,
    ));
    net.flush_all();
    while net.step_to_next().is_some() {}
    let g2_rx = net
        .recv_group(2, 2)
        .ok_or_else(|| "group 2 vote did not arrive in SimPeerNetwork".to_owned())?;
    let dec = decode_raft_message(&g2_rx.payload).map_err(|e| e.to_string())?;
    if dec.get_msg_type() != MessageType::MsgRequestVote || dec.term != 7 {
        return Err(format!("wrong group 2 message: {dec:?}"));
    }
    Ok(())
}

// obligation: I-rep-6 kind=sim suite=peer-net-sim
#[test]
fn a_stalled_group_handler_and_idle_heartbeats_do_not_block_other_groups_or_read_fence_heartbeats()
{
    let suite = Suite::new(
        "peer-net-sim",
        body_group_isolation_and_heartbeat_supersession,
    );
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_flow_control_and_append_merge(world: &mut World<()>) -> Result<(), String> {
    let mut rng = world.seed().rng();
    let now = Mono::from_nanos(100);

    // 1. Combined in-flight + queued budget enforced across all groups.
    let cfg = FlowConfig {
        max_queued_bytes: 1024,
        max_queued_msgs: 8,
        max_inflight_bytes: 512,
        max_inflight_msgs: 2,
        max_total_bytes: 768,
        max_total_msgs: 4,
        max_group_queued_bytes: 1024,
        max_group_queued_msgs: 8,
        ..FlowConfig::default()
    };
    let mut sched = PeerScheduler::new(cfg);
    for g in 1..=3u128 {
        assert_eq!(
            sched.enqueue(
                2,
                OutboundFrame::leader_call(g, vec![1; 200]).map_err(|e| e.to_string())?,
                now
            ),
            SendStatus::Queued
        );
    }
    let (_, t1) = sched
        .pop_ready(2, ChannelLane::Control, now)
        .ok_or_else(|| "p1 missing".to_owned())?;
    let (_, t2) = sched
        .pop_ready(2, ChannelLane::Control, now)
        .ok_or_else(|| "p2 missing".to_owned())?;
    if sched.pop_ready(2, ChannelLane::Control, now).is_some() {
        return Err("pop_ready exceeded max_inflight_msgs".to_owned());
    }
    assert_eq!(
        sched.enqueue(
            2,
            OutboundFrame::leader_call(4, vec![2; 200]).map_err(|e| e.to_string())?,
            now
        ),
        SendStatus::Unreachable(UnreachableReason::QueueFull)
    );
    sched.on_sent(t1);
    assert_eq!(
        sched.enqueue(
            2,
            OutboundFrame::leader_call(4, vec![2; 200]).map_err(|e| e.to_string())?,
            now
        ),
        SendStatus::Queued
    );
    let (_, t3) = sched
        .pop_ready(2, ChannelLane::Control, now)
        .ok_or_else(|| "pop should resume after on_sent".to_owned())?;
    sched.on_sent(t2);
    sched.on_sent(t3);

    // 2. Safe contiguous append merging preserves continuity, term, nondecreasing commit, and frame bound.
    let mut msched = PeerScheduler::new(FlowConfig {
        max_frame_payload: 4096,
        ..FlowConfig::default()
    });
    let a1 = make_append(
        1,
        2,
        5,
        10,
        5,
        10,
        vec![(5, 11, vec![0x11; 64]), (5, 12, vec![0x22; 64])],
    );
    let a2 = make_append(1, 2, 5, 12, 5, 11, vec![(5, 13, vec![0x33; 64])]);
    let dup_lower = make_append(
        1,
        2,
        5,
        10,
        5,
        9,
        vec![
            (5, 11, vec![0x11; 64]),
            (5, 12, vec![0x22; 64]),
            (5, 13, vec![0x33; 64]),
        ],
    );
    let non_contig = make_append(1, 2, 5, 15, 5, 12, vec![(5, 16, vec![0x44; 64])]);
    let diff_term = make_append(1, 2, 6, 16, 5, 12, vec![(6, 17, vec![0x55; 64])]);
    let big_next = make_append(1, 2, 6, 17, 6, 13, vec![(6, 18, vec![0x66; 4040])]);

    assert_eq!(
        msched.enqueue(
            2,
            OutboundFrame::from_raft_message(1, &a1).map_err(|e| e.to_string())?,
            now
        ),
        SendStatus::Queued
    );
    assert_eq!(
        msched.enqueue(
            2,
            OutboundFrame::from_raft_message(1, &a2).map_err(|e| e.to_string())?,
            now
        ),
        SendStatus::Merged
    );
    assert_eq!(
        msched.enqueue(
            2,
            OutboundFrame::from_raft_message(1, &dup_lower).map_err(|e| e.to_string())?,
            now
        ),
        SendStatus::Superseded
    );
    assert_eq!(
        msched.enqueue(
            2,
            OutboundFrame::from_raft_message(1, &non_contig).map_err(|e| e.to_string())?,
            now
        ),
        SendStatus::Queued
    );
    assert_eq!(
        msched.enqueue(
            2,
            OutboundFrame::from_raft_message(1, &diff_term).map_err(|e| e.to_string())?,
            now
        ),
        SendStatus::Queued
    );
    assert_eq!(
        msched.enqueue(
            2,
            OutboundFrame::from_raft_message(1, &big_next).map_err(|e| e.to_string())?,
            now
        ),
        SendStatus::Queued
    );

    let (f1, k1) = msched
        .pop_ready(2, ChannelLane::Control, now)
        .ok_or_else(|| "m1 missing".to_owned())?;
    let m1 = decode_raft_message(&f1.payload).map_err(|e| e.to_string())?;
    if m1.term != 5 || m1.index != 10 || m1.log_term != 5 || m1.commit != 11 {
        return Err(format!("merged append header wrong: {m1:?}"));
    }
    let idxs: Vec<u64> = m1.entries.iter().map(|e| e.index).collect();
    if idxs != vec![11, 12, 13] {
        return Err(format!("merged append entries not contiguous: {idxs:?}"));
    }
    msched.on_sent(k1);

    let (f2, k2) = msched
        .pop_ready(2, ChannelLane::Control, now)
        .ok_or_else(|| "m2 missing".to_owned())?;
    let m2 = decode_raft_message(&f2.payload).map_err(|e| e.to_string())?;
    if m2.entries.len() != 1 || m2.entries[0].index != 16 {
        return Err(format!(
            "non-contiguous append must remain separate: {m2:?}"
        ));
    }
    msched.on_sent(k2);

    let (f3, k3) = msched
        .pop_ready(2, ChannelLane::Control, now)
        .ok_or_else(|| "m3 missing".to_owned())?;
    let m3 = decode_raft_message(&f3.payload).map_err(|e| e.to_string())?;
    if m3.term != 6 || m3.entries.len() != 1 || m3.entries[0].index != 17 {
        return Err(format!(
            "different-term append must remain separate: {m3:?}"
        ));
    }
    msched.on_sent(k3);

    let (f4, k4) = msched
        .pop_ready(2, ChannelLane::Control, now)
        .ok_or_else(|| "m4 missing".to_owned())?;
    let m4 = decode_raft_message(&f4.payload).map_err(|e| e.to_string())?;
    if m4.entries.len() != 1 || m4.entries[0].index != 18 || f4.payload.len() > 4096 {
        return Err(format!(
            "oversized merge must be refused: len={}",
            f4.payload.len()
        ));
    }
    msched.on_sent(k4);

    // 3. Adversarial append merge checks:
    //    (a) gapped prev_msg must never be merged with next_msg
    //    (b) u64::MAX index must never saturate-wrap and merge duplicate u64::MAX
    //    (c) commit_term updates alongside commit when next.commit > prev.commit
    //    (d) extra fields (e.g. non-empty context) prevent silent-drop merging
    let mut adv_sched = PeerScheduler::new(FlowConfig::default());
    let gapped_prev = make_append(
        1,
        2,
        5,
        10,
        5,
        10,
        vec![(5, 11, vec![1]), (5, 13, vec![3])], // gap at 12!
    );
    let after_gap = make_append(1, 2, 5, 13, 5, 10, vec![(5, 14, vec![4])]);
    assert_eq!(
        adv_sched.enqueue(
            2,
            OutboundFrame::from_raft_message(1, &gapped_prev).map_err(|e| e.to_string())?,
            now
        ),
        SendStatus::Queued
    );
    let gap_st = adv_sched.enqueue(
        2,
        OutboundFrame::from_raft_message(1, &after_gap).map_err(|e| e.to_string())?,
        now,
    );
    if gap_st == SendStatus::Merged {
        return Err("non-contiguous prev_msg must NOT be merged with next append".to_owned());
    }

    let max_prev = make_append(1, 2, 5, u64::MAX - 1, 5, 10, vec![(5, u64::MAX, vec![1])]);
    let max_next = make_append(1, 2, 5, u64::MAX, 5, 10, vec![(5, u64::MAX, vec![2])]);
    assert_eq!(
        adv_sched.enqueue(
            2,
            OutboundFrame::from_raft_message(2, &max_prev).map_err(|e| e.to_string())?,
            now
        ),
        SendStatus::Queued
    );
    if adv_sched.enqueue(
        2,
        OutboundFrame::from_raft_message(2, &max_next).map_err(|e| e.to_string())?,
        now,
    ) == SendStatus::Merged
    {
        return Err("u64::MAX saturating_add must NOT merge duplicate index u64::MAX".to_owned());
    }

    let mut ct1 = make_append(1, 2, 6, 10, 5, 10, vec![(6, 11, vec![1])]);
    ct1.commit_term = 5;
    let mut ct2 = make_append(1, 2, 6, 11, 6, 11, vec![(6, 12, vec![2])]);
    ct2.commit_term = 6;
    assert_eq!(
        adv_sched.enqueue(
            2,
            OutboundFrame::from_raft_message(3, &ct1).map_err(|e| e.to_string())?,
            now
        ),
        SendStatus::Queued
    );
    assert_eq!(
        adv_sched.enqueue(
            2,
            OutboundFrame::from_raft_message(3, &ct2).map_err(|e| e.to_string())?,
            now
        ),
        SendStatus::Merged
    );
    let (f_ct, k_ct) = adv_sched
        .pop_ready(2, ChannelLane::Control, now)
        .ok_or_else(|| "ct missing".to_owned())?;
    // Drain groups 1 and 2 first if round-robin picks them; locate group 3 frame.
    let mut g3_frame = if f_ct.group == 3 { Some(f_ct) } else { None };
    adv_sched.on_sent(k_ct);
    while g3_frame.is_none() {
        let (f, k) = adv_sched
            .pop_ready(2, ChannelLane::Control, now)
            .ok_or_else(|| "group 3 merged frame missing".to_owned())?;
        if f.group == 3 {
            g3_frame = Some(f);
        }
        adv_sched.on_sent(k);
    }
    let m_ct = decode_raft_message(&g3_frame.expect("g3").payload).map_err(|e| e.to_string())?;
    if m_ct.commit != 11 || m_ct.commit_term != 6 {
        return Err(format!(
            "merged append lost commit_term update: commit={} commit_term={}",
            m_ct.commit, m_ct.commit_term
        ));
    }

    // 4. A frame larger than `max_inflight_bytes` must never wedge the queue un-poppable,
    //    and `next_delayed_ready_time` returns `None` when blocked on in-flight capacity (no spin).
    let mut tiny_if = PeerScheduler::new(FlowConfig {
        max_queued_bytes: 1024,
        max_inflight_bytes: 256,
        max_inflight_msgs: 2,
        max_total_bytes: 1024,
        max_group_queued_bytes: 1024,
        max_snapshot_queued_bytes: 200,
        ..FlowConfig::default()
    });
    let too_big_for_if =
        OutboundFrame::leader_call(1, vec![0xaa; 512]).map_err(|e| e.to_string())?;
    if !matches!(
        tiny_if.enqueue(2, too_big_for_if, now),
        SendStatus::Unreachable(_)
    ) {
        return Err(
            "frame larger than max_inflight_bytes must be refused so it never wedges pop_ready"
                .to_owned(),
        );
    }
    assert_eq!(
        tiny_if.enqueue(
            2,
            OutboundFrame::leader_call(1, vec![1; 100]).map_err(|e| e.to_string())?,
            now
        ),
        SendStatus::Queued
    );
    assert_eq!(
        tiny_if.enqueue(
            2,
            OutboundFrame::snapshot_chunk(1, vec![2; 120]).map_err(|e| e.to_string())?,
            now
        ),
        SendStatus::Queued
    );
    assert_eq!(
        tiny_if.enqueue(
            2,
            OutboundFrame::leader_call(1, vec![3; 100]).map_err(|e| e.to_string())?,
            now
        ),
        SendStatus::Queued
    );
    let (_, tok_ctrl) = tiny_if
        .pop_ready(2, ChannelLane::Control, now)
        .ok_or_else(|| "ctrl pop missing".to_owned())?;
    let (_, tok_snap) = tiny_if
        .pop_ready(2, ChannelLane::Snapshot, now)
        .ok_or_else(|| "snap pop missing".to_owned())?;
    // Both inflight slots (2/2) are now busy; `next_delayed_ready_time` must be `None` (no spin!).
    if tiny_if.has_ready(2, ChannelLane::Control, now)
        || tiny_if
            .next_delayed_ready_time(2, ChannelLane::Control, now)
            .is_some()
    {
        return Err(
            "blocked-on-inflight lane must not return a zero-delay timer for busy-spin".to_owned(),
        );
    }
    // Disconnecting ONLY Snapshot lane must preserve Control lane's in-flight accounting!
    tiny_if.on_lane_disconnect(2, ChannelLane::Snapshot);
    let st_after_snap_drop = tiny_if.stats(2);
    if st_after_snap_drop.inflight_msgs != 1 || st_after_snap_drop.inflight_bytes != 100 {
        return Err(format!(
            "on_lane_disconnect(Snapshot) corrupted Control in-flight stats: {st_after_snap_drop:?}"
        ));
    }
    tiny_if.on_sent(tok_ctrl);
    let _ = tok_snap;

    // 5. SimPeerNetwork under loss/duplication/jitter MUST NOT leak in-flight budget.
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let trace = Trace::new(clock.clone());
    let mut lossy = SimPeerNetwork::new(
        &[1, 2],
        NetConfig {
            drop_ppm: 500_000,
            duplicate_ppm: 250_000,
            min_delay_ns: 1_000_000,
            jitter_ns: 2_000_000,
            ..NetConfig::default()
        },
        FlowConfig {
            max_queued_bytes: 64 * 1024,
            max_queued_msgs: 32,
            max_inflight_bytes: 4096,
            max_inflight_msgs: 4,
            max_total_bytes: 64 * 1024,
            max_total_msgs: 32,
            max_group_queued_bytes: 64 * 1024,
            max_group_queued_msgs: 32,
            ..FlowConfig::default()
        },
        world.seed().fork("lossy"),
        clock,
        trace,
    );
    for i in 0..20u8 {
        let _ = lossy.handle(1).send(
            2,
            OutboundFrame::leader_call(1, vec![i; 64]).map_err(|e| e.to_string())?,
        );
        lossy.flush_all();
        while lossy.step_to_next().is_some() {}
    }
    let st_lossy = lossy.stats(1, 2);
    if st_lossy.inflight_msgs != 0 || st_lossy.inflight_bytes != 0 || st_lossy.queued_msgs != 0 {
        return Err(format!(
            "SimPeerNetwork leaked in-flight budget under packet loss/dup/jitter: {st_lossy:?}"
        ));
    }

    let _ = (rng.next_u64(), MAX_PEER_MESSAGE_LEN);
    Ok(())
}

// obligation: I-rep-7 kind=sim suite=peer-net-sim
#[test]
fn per_peer_flow_control_bounds_inflight_and_queued_and_merges_only_safe_contiguous_appends() {
    let suite = Suite::new("peer-net-sim", body_flow_control_and_append_merge);
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs >= 16);
}

fn body_seeded_reconnect_backoff(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed();
    let base = 50_000_000u64;
    let max = 1_600_000_000u64;
    let mut b1 = ReconnectBackoff::new(base, max, seed.fork("bk").rng());
    let mut b2 = ReconnectBackoff::new(base, max, seed.fork("bk").rng());
    for _ in 0..12 {
        let d1 = b1.next_delay_ns();
        let d2 = b2.next_delay_ns();
        if d1 != d2 {
            return Err(format!("same seed gave different backoff: {d1} vs {d2}"));
        }
        if d1 < base || d1 > max {
            return Err(format!("backoff {d1} out of [{base}, {max}]"));
        }
    }
    b1.reset();
    let after_reset = b1.next_delay_ns();
    if after_reset < base || after_reset > base * 2 {
        return Err(format!("delay after reset too high: {after_reset}"));
    }
    Ok(())
}

// obligation: I-rep-4 kind=sim suite=peer-net-sim
#[test]
fn seeded_reconnect_backoff_is_deterministic_and_bounded() {
    let suite = Suite::new("peer-net-sim", body_seeded_reconnect_backoff);
    let runs = sim::evidence(&suite, 0..16);
    assert!(runs >= 16);
}
