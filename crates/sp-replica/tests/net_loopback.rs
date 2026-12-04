//! Real-socket loopback mTLS transport tests (Task 2.12).
//!
//! Covers obligations `D6-17`, `I-rep-4`, `I-rep-6`, and `I-rep-7` (`production test`).

mod pki_support;

use core::time::Duration;
use std::collections::BTreeMap;
use std::net::SocketAddr;

use pki_support::TestCa;
use raft::eraftpb::{Entry, Message, MessageType};
use sp_model::{
    Id, MAX_BATCH_BYTES, MAX_BODY, MAX_RECORDS, NormalizedBatch, Payload, QuotaConsumption, Record,
    RouteSlot, Signal, hash_canonical,
};
use sp_replica::errors::MAX_ENTRY;
use sp_replica::net::conn::RawPeerConn;
use sp_replica::net::tls::build_client_config;
use sp_replica::net::{
    ChannelLane, FlowConfig, FrameKind, Handshake, MAX_PEER_MESSAGE_LEN, OutboundFrame,
    PEER_FRAME_HEADER_LEN, PEER_LAYOUT_VERSION_V1, PEER_WIRE_VERSION_V1, PeerNet, PeerRole,
    PeerTransport, PeerTransportConfig, SendStatus, SimPeerNetwork, UnreachableReason,
    decode_raft_message, encode_frame,
};
use sp_sim::{DEFAULT_WALL_BASE, NetConfig, Seed, SimClock, Trace};
use sp_storage::entry::{
    MAX_BATCH_ENTRY_LEN, decode_batch, encode_batch_checked, encoded_batch_len,
};
use sp_storage::wal::{
    Kind as WalKind, Position as WalPos, decode as wal_decode, encode as wal_encode,
};

fn routed_key(org: &Id, project: &Id, kind: Signal, slot: RouteSlot) -> Vec<u8> {
    for i in 0u64.. {
        let key = format!("max-key-{i}").into_bytes();
        if RouteSlot::owner(org, project, kind, &key) == slot {
            return key;
        }
    }
    unreachable!("routing reaches every slot")
}

fn build_largest_legal_batch() -> NormalizedBatch {
    let org = Id::from_bytes([1u8; 16]).expect("id");
    let project = Id::from_bytes([2u8; 16]).expect("id");
    let source = Id::from_bytes([3u8; 16]).expect("id");
    let producer = Id::from_bytes([4u8; 16]).expect("id");
    let batch_id = Id::from_bytes([5u8; 16]).expect("id");
    let reservation_id = Id::from_bytes([6u8; 16]).expect("id");
    let slot = RouteSlot::new(7).expect("slot");

    let key = routed_key(&org, &project, Signal::Log, slot);
    let per_record = MAX_BATCH_BYTES / MAX_RECORDS;
    let body_len = per_record - key.len();
    assert!(body_len <= MAX_BODY);

    let records: Vec<Record> = (0..MAX_RECORDS)
        .map(|i| Record {
            kind: Signal::Log,
            owner_key: key.clone(),
            time_ns: 1_700_000_000_000 + i as i64,
            admitted_ns: 1_700_000_000_500,
            retain_until_ns: 1_800_000_000_000,
            payload: Payload::Body(vec![(i % 251) as u8; body_len]),
        })
        .collect();
    let consumption = QuotaConsumption::for_records(reservation_id, &records);
    let batch = NormalizedBatch {
        org,
        project,
        source,
        producer,
        slot,
        batch: batch_id,
        hash: hash_canonical(b"{\"max\":true}").expect("hash"),
        policy_epoch: 1,
        policy_hash: [0xcd; 32],
        source_class: 1,
        consumption,
        admitted_ns: 1_700_000_000_500,
        dedup_until_ns: 1_700_604_800_500,
        records,
    };
    assert_eq!(batch.canonical_admitted_bytes(), MAX_BATCH_BYTES as u64);
    batch.validate().expect("largest legal batch validates");
    batch
}

async fn bind_pair(
    ca: &TestCa,
    flow: FlowConfig,
    seed_base: u64,
) -> (PeerTransport, PeerTransport) {
    let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback");
    let mut cfg1 = PeerTransportConfig::new(1, 1, PeerRole::Peer, Seed(seed_base + 1));
    cfg1.flow = flow.clone();
    let mut cfg2 = PeerTransportConfig::new(2, 1, PeerRole::Peer, Seed(seed_base + 2));
    cfg2.flow = flow;

    let n1 = PeerTransport::bind(
        addr,
        cfg1,
        ca.issue_peer(1, PeerRole::Peer, seed_base + 11),
        ca.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]),
    )
    .await
    .expect("bind n1");
    let n2 = PeerTransport::bind(
        addr,
        cfg2,
        ca.issue_peer(2, PeerRole::Peer, seed_base + 12),
        ca.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]),
    )
    .await
    .expect("bind n2");
    n1.add_peer(2, n2.local_addr());
    n2.add_peer(1, n1.local_addr());
    (n1, n2)
}

// obligation: D6-17
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_largest_legal_entry_passes_codec_wal_frame_and_the_transport_as_one_entry_and_a_larger_one_is_refused_before_decode()
 {
    let ca = TestCa::new("inst-max-entry", 5000);
    let (n1, n2) = bind_pair(&ca, FlowConfig::default(), 5000).await;
    let timeout = Duration::from_secs(10);

    // 1. Build the exact largest legal NormalizedBatch (4 MiB payload + 512 records + consumption).
    let max_batch = build_largest_legal_batch();
    let entry_bytes = encode_batch_checked(&max_batch).expect("encode_batch_checked");
    assert_eq!(entry_bytes.len(), encoded_batch_len(&max_batch));
    assert_eq!(entry_bytes.len(), MAX_BATCH_ENTRY_LEN);
    assert!(entry_bytes.len() < MAX_ENTRY);

    // 2. Pass through WAL frame codec as ONE entry.
    let wal_pos = WalPos {
        group: 7,
        generation: 1,
        segment: 0,
        offset: 0,
    };
    let wal_bytes = wal_encode(wal_pos, WalKind::Entry, 1, 1, 0, &entry_bytes, 4096)
        .expect("wal frame encodes largest legal entry");
    let wal_frame = wal_decode(&wal_bytes, wal_pos, 4096).expect("wal frame decodes");
    assert_eq!(wal_frame.payload, entry_bytes);

    // 3. Wrap into ONE Raft MsgAppend entry and transmit over REAL loopback mTLS TCP sockets!
    let msg = Message {
        msg_type: MessageType::MsgAppend as i32,
        from: 1,
        to: 2,
        term: 1,
        index: 0,
        log_term: 0,
        commit: 1,
        entries: vec![Entry {
            term: 1,
            index: 1,
            data: wal_frame.payload,
            ..Entry::default()
        }],
        ..Message::default()
    };
    let outbound = OutboundFrame::from_raft_message(7, &msg).expect("outbound raft frame");
    assert_eq!(n1.send(2, outbound), SendStatus::Queued);

    let received = tokio::time::timeout(timeout, n2.recv_group(7))
        .await
        .expect("loopback timeout")
        .expect("received frame");
    assert_eq!(received.from, 1);
    assert_eq!(received.group, 7);
    assert_eq!(received.kind, FrameKind::Raft);

    let decoded_msg = decode_raft_message(&received.payload).expect("decode raft msg");
    assert_eq!(
        decoded_msg.entries.len(),
        1,
        "must arrive as ONE entry, never split"
    );
    let decoded_batch = decode_batch(&decoded_msg.entries[0].data).expect("decode batch");
    assert_eq!(decoded_batch, max_batch);
    let before_decoded = n2.frames_decoded();
    assert_eq!(before_decoded, 1);

    // 4. An entry larger than MAX_ENTRY is refused before proposal/encode.
    let mut too_big_msg = msg.clone();
    too_big_msg.entries[0].data.resize(MAX_ENTRY + 1, 0xee);
    assert!(OutboundFrame::from_raft_message(7, &too_big_msg).is_err());

    // 5. A raw peer frame header advertising length = MAX_PEER_MESSAGE_LEN + 1 is refused by the
    //    server BEFORE allocating or decoding a payload (frames_decoded stays 1)!
    let client_mat = ca.issue_peer(1, PeerRole::Peer, 5011);
    let client_policy = ca.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]);
    let client_cfg = build_client_config(&client_mat, client_policy, Some(2)).expect("cfg");
    let mut raw = RawPeerConn::connect_tls(n2.local_addr(), client_cfg, timeout)
        .await
        .expect("tls connect");
    let hs = Handshake {
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
        node_id: 1,
        incarnation: 1,
        role: PeerRole::Peer,
        lane: ChannelLane::Control,
    };
    raw.exchange_handshake(&hs, timeout)
        .await
        .expect("valid handshake");
    let mut hostile_hdr = [0u8; PEER_FRAME_HEADER_LEN];
    hostile_hdr[0..2].copy_from_slice(&PEER_WIRE_VERSION_V1.to_le_bytes());
    hostile_hdr[2] = FrameKind::Raft.code();
    hostile_hdr[4..20].copy_from_slice(&7u128.to_le_bytes());
    hostile_hdr[20..24].copy_from_slice(&((MAX_PEER_MESSAGE_LEN as u32) + 1).to_le_bytes());
    // Send ONLY the 32-byte header (no 6+ MiB payload!) — server must close immediately on header check!
    raw.write_raw_bytes(&hostile_hdr)
        .await
        .expect("write hostile header");
    assert!(
        raw.read_frame(Duration::from_secs(2)).await.is_err(),
        "server must close connection on oversized frame header before decode"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        n2.frames_decoded(),
        before_decoded,
        "oversized frame must be refused before decode"
    );

    n1.shutdown().await;
    n2.shutdown().await;
}

// obligation: I-rep-4, I-rep-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_simulated_and_the_real_transport_carry_the_same_messages_in_the_same_order_per_group()
{
    let ca = TestCa::new("inst-parity", 6000);
    let flow = FlowConfig::default();

    // Workload: 4 groups, mixed LeaderCall, LeaderReply, Ping, and Raft messages (non-merging).
    let mut workload: Vec<(u128, OutboundFrame)> = Vec::new();
    for seq in 0..40u64 {
        let group = 1 + (seq % 4) as u128;
        let frame = match seq % 4 {
            0 => OutboundFrame::leader_call(group, format!("call-{group}-{seq}").into_bytes())
                .expect("lc"),
            1 => OutboundFrame::leader_reply(group, format!("reply-{group}-{seq}").into_bytes())
                .expect("lr"),
            2 => {
                let msg = Message {
                    msg_type: MessageType::MsgAppendResponse as i32,
                    from: 1,
                    to: 2,
                    term: 3,
                    index: seq + 1,
                    ..Message::default()
                };
                OutboundFrame::from_raft_message(group, &msg).expect("raft")
            }
            _ => OutboundFrame::leader_call(group, format!("call2-{group}-{seq}").into_bytes())
                .expect("lc2"),
        };
        workload.push((group, frame));
    }

    // 1. Run through SimPeerNetwork (no drop/jitter).
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let trace = Trace::new(clock.clone());
    let mut sim_net = SimPeerNetwork::new(
        &[1, 2],
        NetConfig {
            min_delay_ns: 1_000_000,
            ..NetConfig::default()
        },
        flow.clone(),
        Seed(6000),
        clock.clone(),
        trace,
    );
    for (_, frame) in &workload {
        assert_eq!(sim_net.handle(1).send(2, frame.clone()), SendStatus::Queued);
    }
    sim_net.flush_all();
    while sim_net.step_to_next().is_some() {}
    let mut sim_per_group: BTreeMap<u128, Vec<(FrameKind, Vec<u8>)>> = BTreeMap::new();
    for g in 1..=4u128 {
        while let Some(f) = sim_net.recv_group(2, g) {
            sim_per_group
                .entry(g)
                .or_default()
                .push((f.kind, f.payload));
        }
    }

    // 2. Run the exact same workload through real loopback mTLS PeerTransport!
    let (n1, n2) = bind_pair(&ca, flow, 6000).await;
    for (_, frame) in &workload {
        assert_eq!(n1.send(2, frame.clone()), SendStatus::Queued);
    }
    let mut real_per_group: BTreeMap<u128, Vec<(FrameKind, Vec<u8>)>> = BTreeMap::new();
    let deadline = Duration::from_secs(10);
    let mut total_rx = 0usize;
    while total_rx < workload.len() {
        let f = tokio::time::timeout(deadline, n2.recv())
            .await
            .expect("real transport timeout")
            .expect("frame");
        assert_eq!(f.from, 1);
        real_per_group
            .entry(f.group)
            .or_default()
            .push((f.kind, f.payload));
        total_rx += 1;
    }

    assert_eq!(
        sim_per_group, real_per_group,
        "simulated and real transport must deliver identical messages in identical order per group"
    );
    assert_eq!(
        sim_per_group.values().map(Vec::len).sum::<usize>(),
        workload.len()
    );

    n1.shutdown().await;
    n2.shutdown().await;
}

// obligation: I-rep-4, I-rep-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_chunks_do_not_delay_heartbeats_over_real_mtls_sockets() {
    let ca = TestCa::new("inst-lane-prio", 7000);
    let (n1, n2) = bind_pair(&ca, FlowConfig::default(), 7000).await;
    let timeout = Duration::from_secs(5);

    // Warm up connection with one ping so TLS handshake is established.
    assert_eq!(
        n1.send(2, OutboundFrame::ping(1, b"warm".to_vec()).expect("warm")),
        SendStatus::Queued
    );
    let _ = tokio::time::timeout(timeout, n2.recv_group(1))
        .await
        .expect("warm timeout")
        .expect("warm");

    // Flood 24 large 256 KiB SnapshotChunks (6 MiB total) on group 10 via the Snapshot lane.
    for i in 0..24u8 {
        let chunk = OutboundFrame::snapshot_chunk(10, vec![i; 256 * 1024]).expect("chunk");
        let _ = n1.send(2, chunk);
    }

    // Immediately send a read-fence heartbeat on group 1 via the Control lane and measure latency!
    let hb = Message {
        msg_type: MessageType::MsgHeartbeat as i32,
        from: 1,
        to: 2,
        term: 9,
        commit: 42,
        context: b"urgent-read-fence".to_vec(),
        ..Message::default()
    };
    let t_send = std::time::Instant::now();
    assert_eq!(
        n1.send(2, OutboundFrame::from_raft_message(1, &hb).expect("hb")),
        SendStatus::Queued
    );
    let got_hb = tokio::time::timeout(timeout, n2.recv_group(1))
        .await
        .expect("hb timeout")
        .expect("hb frame");
    let elapsed = t_send.elapsed();
    let dec = decode_raft_message(&got_hb.payload).expect("dec hb");
    assert_eq!(dec.context, b"urgent-read-fence");
    assert!(
        elapsed < Duration::from_millis(500),
        "heartbeat should arrive promptly on its own control lane, took {elapsed:?}"
    );

    // Confirm snapshot chunks also arrive intact on group 10.
    let first_chunk = tokio::time::timeout(timeout, n2.recv_group(10))
        .await
        .expect("chunk timeout")
        .expect("chunk");
    assert_eq!(first_chunk.kind, FrameKind::SnapshotChunk);
    assert_eq!(first_chunk.payload.len(), 256 * 1024);

    n1.shutdown().await;
    n2.shutdown().await;
}

// obligation: I-rep-6, I-rep-7
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_group_handler_does_not_block_other_groups_and_shutdown_releases_waiters() {
    let ca = TestCa::new("inst-iso-shutdown", 8000);
    let flow = FlowConfig {
        max_queued_bytes: 1024,
        max_queued_msgs: 2,
        max_inflight_bytes: 1024,
        max_inflight_msgs: 2,
        max_total_bytes: 1024,
        max_total_msgs: 2,
        max_group_queued_bytes: 1024,
        max_group_queued_msgs: 2,
        inbound_group_capacity: 2,
        ..FlowConfig::default()
    };

    // 1. Stalled receiving handler on group 1 (never drained) MUST NOT block group 2 over real sockets!
    let (n1, n2) = bind_pair(
        &ca,
        FlowConfig {
            inbound_group_capacity: 2,
            ..FlowConfig::default()
        },
        8000,
    )
    .await;
    let timeout = Duration::from_secs(5);
    for i in 0..10u8 {
        let _ = n1.send(2, OutboundFrame::leader_call(1, vec![i; 64]).expect("g1"));
    }
    let vote = Message {
        msg_type: MessageType::MsgRequestVote as i32,
        from: 1,
        to: 2,
        term: 11,
        ..Message::default()
    };
    assert_eq!(
        n1.send(2, OutboundFrame::from_raft_message(2, &vote).expect("g2")),
        SendStatus::Queued
    );
    // Group 1 is never read; group 2's vote still arrives promptly!
    let rx2 = tokio::time::timeout(timeout, n2.recv_group(2))
        .await
        .expect("group 2 must not be blocked by stalled group 1")
        .expect("g2 frame");
    let dec = decode_raft_message(&rx2.payload).expect("dec vote");
    assert_eq!(dec.term, 11);
    n1.shutdown().await;
    n2.shutdown().await;

    // 2. Shutdown releases blocked `send_or_wait` waiters promptly (never hangs)!
    let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback");
    let mut cfg = PeerTransportConfig::new(1, 1, PeerRole::Peer, Seed(8100));
    cfg.flow = flow.clone();
    let node = std::sync::Arc::new(
        PeerTransport::bind(
            addr,
            cfg,
            ca.issue_peer(1, PeerRole::Peer, 8101),
            ca.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]),
        )
        .await
        .expect("bind"),
    );
    // Point peer 2 at an unreachable closed port so queue stays full.
    let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("ephemeral");
    let dead_addr = dead_listener.local_addr().expect("addr");
    drop(dead_listener);
    node.add_peer(2, dead_addr);

    assert_eq!(
        node.send(2, OutboundFrame::leader_call(1, vec![1; 128]).expect("f1")),
        SendStatus::Queued
    );
    assert_eq!(
        node.send(2, OutboundFrame::leader_call(1, vec![2; 128]).expect("f2")),
        SendStatus::Queued
    );
    // Queue is now full (2/2). Spawn a waiter that blocks on `send_or_wait`.
    let node_clone = node.clone();
    let waiter = tokio::spawn(async move {
        node_clone
            .send_or_wait(2, OutboundFrame::leader_call(1, vec![3; 128]).expect("f3"))
            .await
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    node.shutdown().await;

    let res = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("shutdown must release blocked waiter promptly")
        .expect("task join");
    assert_eq!(res, SendStatus::Unreachable(UnreachableReason::Closed));

    // Calling `add_peer` after shutdown is a safe no-op.
    node.add_peer(2, dead_addr);

    // 3. `send_or_wait` wakes cleanly when capacity frees up over a real mTLS peer (no shutdown),
    //    and concurrent `send_or_wait` + `shutdown` never loses wakeups across repeated races.
    let mut drain_flow = flow.clone();
    drain_flow.inbound_group_capacity = 16;
    let (s1, s2) = bind_pair(&ca, drain_flow, 8200).await;
    let s1 = std::sync::Arc::new(s1);
    let mut handles = Vec::new();
    for i in 0..8u8 {
        let tx = s1.clone();
        handles.push(tokio::spawn(async move {
            tx.send_or_wait(2, OutboundFrame::leader_call(1, vec![i; 128]).expect("f"))
                .await
        }));
    }
    for h in handles {
        let st = tokio::time::timeout(Duration::from_secs(5), h)
            .await
            .expect("send_or_wait must wake as capacity drains")
            .expect("join");
        assert_eq!(st, SendStatus::Queued);
    }
    for _ in 0..8 {
        let f = tokio::time::timeout(Duration::from_secs(5), s2.recv_group(1))
            .await
            .expect("drained frames must arrive")
            .expect("frame");
        assert_eq!(f.payload.len(), 128);
    }
    s1.shutdown().await;
    s2.shutdown().await;

    // 4. Stress tight `send_or_wait` vs `shutdown` race (verifies `.enable()` prevents lost wakeups).
    for iter in 0..20u64 {
        let mut rcfg = PeerTransportConfig::new(1, 1, PeerRole::Peer, Seed(8300 + iter));
        rcfg.flow = flow.clone();
        let rnode = std::sync::Arc::new(
            PeerTransport::bind(
                "127.0.0.1:0".parse().expect("loopback"),
                rcfg,
                ca.issue_peer(1, PeerRole::Peer, 8400 + iter),
                ca.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]),
            )
            .await
            .expect("bind race node"),
        );
        assert_eq!(
            rnode.send(2, OutboundFrame::leader_call(1, vec![1; 128]).expect("f1")),
            SendStatus::Queued
        );
        assert_eq!(
            rnode.send(2, OutboundFrame::leader_call(1, vec![2; 128]).expect("f2")),
            SendStatus::Queued
        );
        let r_tx = rnode.clone();
        let r_wait = tokio::spawn(async move {
            r_tx.send_or_wait(2, OutboundFrame::leader_call(1, vec![3; 128]).expect("f3"))
                .await
        });
        let r_rx = rnode.clone();
        let r_recv = tokio::spawn(async move { r_rx.recv().await });
        tokio::task::yield_now().await;
        rnode.shutdown().await;
        let wst = tokio::time::timeout(Duration::from_secs(2), r_wait)
            .await
            .expect("send_or_wait must never miss concurrent shutdown")
            .expect("join");
        assert_eq!(wst, SendStatus::Unreachable(UnreachableReason::Closed));
        let rst = tokio::time::timeout(Duration::from_secs(2), r_recv)
            .await
            .expect("recv must never miss concurrent shutdown")
            .expect("join");
        assert!(rst.is_none());
    }

    // Also silence unused import warning if any.
    let _ = encode_frame;
}
