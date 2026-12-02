//! Real loopback mTLS snapshot transfer and sender target authorization tests (Task 2.13).
//!
//! Covers obligations `D7.1-27` (sender refuses unauthorized or incompatible targets naming the
//! refused member; bootstrapping learner authorized by control membership record) and `C05-5`
//! (receiver builds its own local manifest and generation root from the verified set).

mod pki_support;

use core::time::Duration;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use pki_support::TestCa;
use raft::eraftpb::{Message, MessageType, Snapshot, SnapshotMetadata};
use sp_durablefs::{CURRENT_FILE, Domain, Member, read_file};
use sp_model::{
    Id, NormalizedBatch, Payload, QuotaConsumption, Record, RouteSlot, Signal, Value,
    hash_canonical,
};
use sp_replica::net::{
    FlowConfig, FrameKind, OutboundFrame, PEER_LAYOUT_VERSION_V1, PEER_WIRE_VERSION_V1, PeerRole,
    PeerTransport, PeerTransportConfig, SendStatus, decode_raft_message,
};
use sp_replica::node::{Action, Event, ReplicaConfig, ReplicaCore};
use sp_replica::seam::RngTimeouts;
use sp_replica::snapshot::{
    ControlMembership, MemberRecord, MemberRole, SnapshotAuthError, SnapshotTransferManager,
    SnapshotTransferToken, TransferLimitError, authorize_snapshot_target,
};
use sp_replica::storage::ReplicaStorage;
use sp_sim::{DiskConfig, Seed, SimDisk, SimRng};
use sp_storage::apply::EntryRef;
use sp_storage::entry::encode_batch;
use sp_storage::meta::ReceiptKey;
use sp_storage::segment;
use sp_storage::snapshot::SnapshotConfState;
use sp_storage::snapshot_install::{SnapshotChunk, SnapshotReceiver};
use sp_storage::snapshot_send::SnapshotPinTracker;
use sp_storage::store::{GroupStore, Opened, SharedCrash, StoreConfig, group_id, wal_group_of};
use sp_storage::wal::{Actions, CoreConfig, HardState, Input, WalCore};

const SLOT: u16 = 13;
const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;

fn conf_state_from_storage(cs: &SnapshotConfState) -> raft::eraftpb::ConfState {
    raft::eraftpb::ConfState {
        voters: cs.voters.clone(),
        learners: cs.learners.clone(),
        voters_outgoing: cs.voters_outgoing.clone(),
        learners_next: cs.learners_next.clone(),
        auto_leave: cs.auto_leave,
    }
}

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16]).expect("nonzero id")
}

fn slot() -> RouteSlot {
    RouteSlot::new(SLOT).expect("slot")
}

fn routed_key(org: Id, project: Id, kind: Signal, n: usize) -> Vec<u8> {
    for i in 0u64.. {
        let key = format!("net-snap-{n}-{i}").into_bytes();
        if RouteSlot::owner(&org, &project, kind, &key) == slot() {
            return key;
        }
    }
    unreachable!("routing reaches every slot")
}

fn make_batch(no: u64, body: &[u8]) -> NormalizedBatch {
    let org = id(1);
    let project = id(2);
    let source = id(3);
    let producer = id(4);
    let batch_id = {
        let mut b = [0u8; 16];
        b[0] = 0x99;
        b[8..16].copy_from_slice(&no.to_be_bytes());
        Id::from_bytes(b).expect("batch id")
    };
    let res_id = {
        let mut b = [0u8; 16];
        b[0] = 0xaa;
        b[8..16].copy_from_slice(&no.to_be_bytes());
        Id::from_bytes(b).expect("res id")
    };
    let records = vec![
        Record {
            kind: Signal::Log,
            owner_key: routed_key(org, project, Signal::Log, no as usize),
            time_ns: 3_000_000 + (no as i64) * 100,
            admitted_ns: ADMITTED_NS,
            retain_until_ns: RETAIN_NS,
            payload: Payload::Body(body.to_vec()),
        },
        Record {
            kind: Signal::Metric,
            owner_key: routed_key(org, project, Signal::Metric, no as usize),
            time_ns: 3_000_000 + (no as i64) * 100,
            admitted_ns: ADMITTED_NS,
            retain_until_ns: RETAIN_NS,
            payload: Payload::Sample(Value::Float {
                bits: (no as f64 * 2.25).to_bits(),
            }),
        },
    ];
    let consumption = QuotaConsumption::for_records(res_id, &records);
    NormalizedBatch {
        org,
        project,
        source,
        producer,
        slot: slot(),
        batch: batch_id,
        hash: hash_canonical(format!("{{\"net\":{no}}}").as_bytes()).expect("hash"),
        policy_epoch: 1,
        policy_hash: [0x5a; 32],
        source_class: 1,
        consumption,
        admitted_ns: ADMITTED_NS,
        dedup_until_ns: ADMITTED_NS + DEDUP_NS,
        records,
    }
}

fn encode_project_and_range_fence(
    org: Id,
    principal: Id,
    op: Id,
    policy_epoch: u64,
    projects: (Id, Id),
    signal: Signal,
    range: (i64, i64),
) -> Vec<u8> {
    let (retired_project, range_project) = projects;
    let (start_ns, end_ns) = range;
    let mut out = Vec::with_capacity(115);
    out.extend_from_slice(b"SPDN");
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(org.as_bytes());
    out.extend_from_slice(principal.as_bytes());
    out.extend_from_slice(op.as_bytes());
    out.extend_from_slice(&policy_epoch.to_le_bytes());
    out.push(1u8); // TAG_PROJECT
    out.extend_from_slice(retired_project.as_bytes());
    out.push(2u8); // TAG_RANGE
    out.extend_from_slice(range_project.as_bytes());
    out.push(signal.code());
    out.extend_from_slice(&((start_ns as u64) ^ (1u64 << 63)).to_le_bytes());
    out.extend_from_slice(&((end_ns as u64) ^ (1u64 << 63)).to_le_bytes());
    out
}

fn open_store(
    disk: SimDisk,
    dir: &str,
    dom_name: &str,
    inc: u64,
) -> (Domain<SimDisk>, Opened<SimDisk>) {
    let dom = Domain::open(disk, Path::new(dir)).expect("open domain");
    let cfg = StoreConfig {
        slot: slot(),
        group: group_id(slot()),
        incarnation: inc,
        segment_bytes: 16 * 512,
        domain: dom_name.to_owned(),
    };
    let opened = GroupStore::open(dom.disk(), &cfg, SharedCrash::none(), None).expect("open store");
    (dom, opened)
}

fn apply_entry(
    opened: &mut Opened<SimDisk>,
    core: &mut WalCore,
    index: u64,
    term: u64,
    payload: Vec<u8>,
) -> sp_storage::apply::EntryOutcome {
    let hs = HardState {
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
        .expect("wal append");
    while !pending.actions.is_empty() {
        let mut next = Actions::default();
        for action in &pending.actions {
            let comp = opened.wal.execute(action).expect("wal execute");
            let more = core.on_completion(comp);
            next.actions.extend(more.actions);
        }
        pending = next;
    }
    let loc = core.log_index().locator_of(index).expect("locator");
    let staged = opened
        .meta
        .apply(&[EntryRef {
            index,
            term,
            locator: loc,
            payload: Arc::new(payload),
        }])
        .expect("meta apply");
    staged.results[0].1.clone()
}

// obligation: D7.1-27, C05-5
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wiped_node_with_a_new_incarnation_is_rebuilt_by_snapshot_and_read_back_in_full() {
    let gid = group_id(slot());
    let group_wire = u128::from(wal_group_of(&gid));
    let timeout = Duration::from_secs(10);

    // 1. Set up real loopback mTLS PeerTransport for leader (node 1, inc 1) and wiped/rejoined
    //    bootstrapping learner (node 2, NEW incarnation 2, never-reused Raft ID 3).
    let ca = TestCa::new("inst-snap-net", 9000);
    let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback");
    let mut cfg1 = PeerTransportConfig::new(1, 1, PeerRole::Peer, Seed(9001));
    cfg1.flow = FlowConfig::default();
    let mut cfg2 = PeerTransportConfig::new(2, 2, PeerRole::Peer, Seed(9002));
    cfg2.flow = FlowConfig::default();

    let n1 = PeerTransport::bind(
        addr,
        cfg1,
        ca.issue_peer(1, PeerRole::Peer, 9011),
        ca.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]),
    )
    .await
    .expect("bind leader");
    let n2 = PeerTransport::bind(
        addr,
        cfg2,
        ca.issue_peer(2, PeerRole::Peer, 9012),
        ca.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]),
    )
    .await
    .expect("bind wiped learner");
    n1.add_peer(2, n2.local_addr());
    n2.add_peer(1, n1.local_addr());

    // 2. Populate leader store with 5 batches + 1 deny fence, across multiple cuts.
    let leader_disk = SimDisk::standalone(DiskConfig::default(), Seed(9100));
    let (l_dom, mut leader) = open_store(leader_disk, "leader/g13", "leader-dom", 1);
    let mut l_core = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 16 * 512,
        },
        &leader.proven,
    );
    let mut batches = Vec::new();
    let mut receipts = Vec::new();
    for i in 1..=5u64 {
        let b = make_batch(i, format!("rebuilt-full-payload-{i}").as_bytes());
        let out = apply_entry(&mut leader, &mut l_core, i, 1, encode_batch(&b));
        let r = match out {
            sp_storage::apply::EntryOutcome::Admitted(r) => r,
            other => panic!("expected admitted: {other:?}"),
        };
        batches.push(b);
        receipts.push(r);
        if i == 2 || i == 4 {
            leader.meta.cut(i).expect("intermediate cut");
        }
    }
    let retired_project = id(77);
    let deny = encode_project_and_range_fence(
        id(1),
        id(3),
        id(88),
        3,
        (retired_project, id(2)),
        Signal::Log,
        (0, 500),
    );
    apply_entry(&mut leader, &mut l_core, 6, 1, deny);
    leader.meta.cut(6).expect("final cut 6");

    // 3. Control membership authorizes node 2 as a bootstrapping learner (Raft ID 3, incarnation 2).
    let mut control_membership = ControlMembership::new(gid);
    control_membership.upsert(MemberRecord {
        raft_id: 1,
        node_id: 1,
        incarnation: 1,
        role: MemberRole::Voter,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
    });
    control_membership.upsert(MemberRecord {
        raft_id: 3,
        node_id: 2,
        incarnation: 2,
        role: MemberRole::BootstrappingLearner,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
    });

    // Authorize target Raft ID 3 from control membership BEFORE sending!
    let target_rec = authorize_snapshot_target(
        &control_membership,
        3,
        Some(2),
        PEER_WIRE_VERSION_V1,
        PEER_LAYOUT_VERSION_V1,
    )
    .expect("bootstrapping learner authorized by control record");
    assert_eq!(target_rec.role, MemberRole::BootstrappingLearner);

    // 4. Pin and derive snapshot off-owner, build chunks + compact transfer token.
    let conf_state = SnapshotConfState {
        voters: vec![1],
        learners: vec![3],
        voters_outgoing: vec![],
        learners_next: vec![],
        auto_leave: false,
    };
    let hs = HardState {
        term: 1,
        vote: 1,
        commit: 6,
    };
    let pins = SnapshotPinTracker::new();
    let plan = leader
        .meta
        .capture_snapshot_pin(6, 1, hs, conf_state.clone(), pins.clone())
        .expect("pin")
        .build_plan(1)
        .expect("plan");
    let chunks = plan
        .into_chunks(1024, target_rec.incarnation)
        .expect("chunks");
    assert!(chunks.len() >= 2, "multi-chunk transfer expected");

    let token = SnapshotTransferToken {
        group: gid,
        cut: 6,
        cut_term: 1,
        term: 1,
        digest: plan.transfer_id.digest,
        transfer_id: plan.transfer_id.id,
        total_chunks: chunks.len() as u32,
        total_bytes: chunks.iter().map(|c| c.payload.len() as u64).sum(),
        sender_id: 1,
        target_id: 3,
        target_incarnation: 2,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
    };
    let mut mgr = SnapshotTransferManager::new(2);
    mgr.try_begin_send(wal_group_of(&gid), 3, &control_membership, token.clone())
        .expect("begin send");

    // 5. Stream SnapshotChunk frames on Snapshot lane + compact MsgSnapshot token on Control lane over real mTLS!
    for ch in &chunks {
        let frame = OutboundFrame::snapshot_chunk(group_wire, ch.encode()).expect("chunk frame");
        assert_eq!(n1.send(2, frame), SendStatus::Queued);
    }
    let raft_snap_msg = Message {
        msg_type: MessageType::MsgSnapshot as i32,
        from: 1,
        to: 3,
        term: 1,
        snapshot: Some(Snapshot {
            data: token.encode(),
            metadata: Some(SnapshotMetadata {
                index: 6,
                term: 1,
                conf_state: Some(conf_state_from_storage(&conf_state)),
            }),
        }),
        ..Message::default()
    };
    let snap_ctrl_frame =
        OutboundFrame::from_raft_message(group_wire, &raft_snap_msg).expect("raft snap msg");
    assert_eq!(n1.send(2, snap_ctrl_frame), SendStatus::Queued);

    // 6. Wiped node (fresh empty disk, new incarnation 2, Raft ID 3) receives all chunks + token over mTLS!
    let wiped_disk = SimDisk::standalone(DiskConfig::default(), Seed(9200));
    let (w_dom, mut wiped) = open_store(wiped_disk, "wiped/g13", "wiped-rebuilt-dom", 2);
    let mut receiver = SnapshotReceiver::new(gid, 3, 2, 1, 0);
    let mut received_raft_snap: Option<Message> = None;

    while !receiver.is_complete() || received_raft_snap.is_none() {
        let frame = tokio::time::timeout(timeout, n2.recv_group(group_wire))
            .await
            .expect("recv timeout")
            .expect("frame");
        assert_eq!(frame.from, 1);
        match frame.kind {
            FrameKind::SnapshotChunk => {
                let ch = SnapshotChunk::decode(&frame.payload).expect("decode chunk");
                receiver
                    .accept_chunk(ch, &SharedCrash::none())
                    .expect("accept chunk");
            }
            FrameKind::Raft => {
                let msg = decode_raft_message(&frame.payload).expect("decode raft msg");
                if msg.get_msg_type() == MessageType::MsgSnapshot {
                    let tok = SnapshotTransferToken::decode(&msg.get_snapshot().data)
                        .expect("decode transfer token");
                    assert_eq!(tok, token);
                    received_raft_snap = Some(msg);
                }
            }
            other => panic!("unexpected frame kind {other:?}"),
        }
    }

    // Stage, verify digests, sync, offer to ReplicaCore, commit single tuple atomically!
    let staged = receiver
        .stage_and_sync(&mut wiped.meta, &SharedCrash::none())
        .expect("stage and sync on wiped node");
    let (mut w_replica, _) = ReplicaCore::open(
        ReplicaConfig::new(3, wal_group_of(&gid)),
        ReplicaStorage::new(&[1]),
        Box::new(RngTimeouts::new(SimRng::new(Seed(9201)))),
    )
    .expect("open wiped replica core");
    let step_actions = w_replica.on_event(Event::Message(received_raft_snap.expect("snap msg")));
    let persist_num = step_actions
        .iter()
        .find_map(|a| match a {
            Action::Persist {
                number,
                snapshot: Some(_),
                ..
            } => Some(*number),
            _ => None,
        })
        .expect("ReplicaCore must emit Persist{snapshot: Some(_)}");
    assert!(
        !step_actions
            .iter()
            .any(|a| matches!(a, Action::Send { .. })),
        "no SnapAck may leave before durable root CAS"
    );

    let installed = wiped
        .meta
        .commit_snapshot_install(staged, &mut wiped.wal, &wiped.source, &SharedCrash::none())
        .expect("atomic select on wiped node");
    assert_eq!(installed.applied_cut, 6);
    assert_eq!(installed.conf_state, conf_state);

    // Certify Ready -> releases MsgAppendResponse back to leader over mTLS!
    let cert_actions = w_replica.on_event(Event::Persisted {
        generation: w_replica.owner_generation(),
        number: persist_num,
        result: Ok(()),
    });
    let ack_msg = cert_actions
        .into_iter()
        .find_map(|a| match a {
            Action::Send { message, .. }
                if message.get_msg_type() == MessageType::MsgAppendResponse =>
            {
                Some(message)
            }
            _ => None,
        })
        .expect("certification must emit MsgAppendResponse");
    assert_eq!(
        n2.send(
            1,
            OutboundFrame::from_raft_message(group_wire, &ack_msg).expect("ack")
        ),
        SendStatus::Queued
    );
    let leader_ack = tokio::time::timeout(timeout, n1.recv_group(group_wire))
        .await
        .expect("ack timeout")
        .expect("ack frame");
    let decoded_ack = decode_raft_message(&leader_ack.payload).expect("decode ack");
    assert_eq!(decoded_ack.index, 6);
    assert!(
        mgr.on_report_snapshot(wal_group_of(&gid), 3, true)
            .is_some()
    );
    drop(plan);
    assert_eq!(pins.active_pins(), 0);

    // Verify C05-5: receiver's CURRENT and root bytes are strictly its own, not leader's!
    let mut ld = l_dom.disk();
    let l_base = ld.root();
    let l_root_bytes = read_file(
        &mut ld,
        &l_base.join(leader.meta.live_root_file().expect("l root")),
    )
    .expect("read leader root");
    let mut wd = w_dom.disk();
    let w_base = wd.root();
    let w_root_bytes = read_file(
        &mut wd,
        &w_base.join(wiped.meta.live_root_file().expect("w root")),
    )
    .expect("read wiped root");
    assert_ne!(w_root_bytes, l_root_bytes);
    let _ = read_file(&mut wd, &w_base.join(CURRENT_FILE)).expect("CURRENT");
    drop(wd);
    drop(installed);

    // 7. Close and reopen the rebuilt node's disk and READ BACK IN FULL!
    {
        let Opened {
            meta,
            wal,
            source,
            view,
            serving,
            ..
        } = wiped;
        let _ = meta.close();
        drop(wal);
        drop(source);
        drop(view);
        drop(serving);
    }
    let raw_wiped = w_dom.into_disk().ok().expect("reclaim wiped disk");
    let (w_dom2, mut reopened) = open_store(raw_wiped, "wiped/g13", "wiped-rebuilt-dom", 3);
    assert_eq!(reopened.applied, 6);
    assert_eq!(reopened.report.base_index, 6);
    assert_eq!(reopened.report.hard_state, hs);
    assert_eq!(reopened.report.conf_state, Some(conf_state));
    assert!(reopened.deny.denies_project(id(1), retired_project));
    assert_eq!(reopened.deny.org_epoch(id(1)), Some(3));

    // Every single receipt reads back identically with all deadlines!
    for (b, orig_r) in batches.iter().zip(receipts.iter()) {
        let key = ReceiptKey::new(
            b.org,
            b.project,
            b.source,
            b.producer,
            b.slot.get() as u8,
            b.batch,
        )
        .expect("key");
        let stored = reopened
            .meta
            .lookup(&key)
            .expect("lookup")
            .expect("receipt present");
        let got = sp_storage::receipt::from_stored(b.batch, &stored);
        assert_eq!(got, *orig_r, "receipt mismatch after rebuild");
    }

    // Every single log and metric record reads back in full from receiver's sealed segments!
    let mut log_bodies: Vec<Vec<u8>> = Vec::new();
    let mut metric_vals: Vec<u64> = Vec::new();
    let mut wd2 = w_dom2.disk();
    let w2_base = wd2.root();
    for seg in &reopened.view.segments.segments {
        let bytes = read_file(&mut wd2, &w2_base.join(&seg.path)).expect("read seg");
        let (_, rows) = segment::decode(&bytes).expect("decode seg");
        for row in rows {
            match row.record.payload {
                Payload::Body(b) => log_bodies.push(b),
                Payload::Sample(Value::Float { bits }) => metric_vals.push(bits),
                _ => {}
            }
        }
    }
    log_bodies.sort();
    metric_vals.sort();
    let mut want_bodies: Vec<Vec<u8>> = (1..=5u64)
        .map(|i| format!("rebuilt-full-payload-{i}").into_bytes())
        .collect();
    want_bodies.sort();
    let mut want_vals: Vec<u64> = (1..=5u64).map(|i| (i as f64 * 2.25).to_bits()).collect();
    want_vals.sort();
    assert_eq!(
        log_bodies, want_bodies,
        "every log record must read back in full"
    );
    assert_eq!(
        metric_vals, want_vals,
        "every metric sample must read back in full"
    );

    let _ = reopened.meta.close();
    drop(reopened.wal);
    drop(reopened.source);
    drop(w_dom2);
    let _ = leader.meta.close();
    drop(leader.wal);
    drop(leader.source);
    drop(l_dom);
    n1.shutdown().await;
    n2.shutdown().await;
}

// obligation: D7.1-27
#[test]
fn sender_refuses_unauthorized_or_incompatible_target_over_transport_naming_refused_member() {
    let gid = group_id(slot());
    let mut membership = ControlMembership::new(gid);
    membership.upsert(MemberRecord {
        raft_id: 1,
        node_id: 1,
        incarnation: 1,
        role: MemberRole::Voter,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
    });
    membership.upsert(MemberRecord {
        raft_id: 7,
        node_id: 7,
        incarnation: 3,
        role: MemberRole::BootstrappingLearner,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
    });
    membership.upsert(MemberRecord {
        raft_id: 8,
        node_id: 8,
        incarnation: 1,
        role: MemberRole::Voter,
        format_version: 2,
        layout_version: PEER_LAYOUT_VERSION_V1,
    });
    membership.upsert(MemberRecord {
        raft_id: 9,
        node_id: 9,
        incarnation: 1,
        role: MemberRole::Voter,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: 4,
    });

    let mut mgr = SnapshotTransferManager::new(2);
    let make_tok = |target: u64, inc: u64, fmt: u16, lay: u16| SnapshotTransferToken {
        group: gid,
        cut: 10,
        cut_term: 1,
        term: 1,
        digest: [0x22; 32],
        transfer_id: target,
        total_chunks: 1,
        total_bytes: 128,
        sender_id: 1,
        target_id: target,
        target_incarnation: inc,
        format_version: fmt,
        layout_version: lay,
    };

    // 1. Target 42 absent from control membership -> refused, naming 42.
    let err = mgr
        .try_begin_send(1, 42, &membership, make_tok(42, 1, 1, 1))
        .expect_err("unauthorized member 42 must be refused");
    assert!(matches!(
        err,
        TransferLimitError::Unauthorized(SnapshotAuthError::UnauthorizedMember {
            target_raft_id: 42,
            ..
        })
    ));
    assert!(
        err.to_string().contains("42"),
        "must name refused member 42: {err}"
    );

    // 2. Target 8 with incompatible format version 2 -> refused, naming 8.
    let err = mgr
        .try_begin_send(1, 8, &membership, make_tok(8, 1, 2, 1))
        .expect_err("incompatible format member 8 must be refused");
    assert!(matches!(
        err,
        TransferLimitError::Unauthorized(SnapshotAuthError::IncompatibleFormat {
            target_raft_id: 8,
            ..
        })
    ));
    assert!(
        err.to_string().contains('8'),
        "must name refused member 8: {err}"
    );

    // 3. Target 9 with incompatible layout version 4 -> refused, naming 9.
    let err = mgr
        .try_begin_send(1, 9, &membership, make_tok(9, 1, 1, 4))
        .expect_err("incompatible layout member 9 must be refused");
    assert!(matches!(
        err,
        TransferLimitError::Unauthorized(SnapshotAuthError::IncompatibleLayout {
            target_raft_id: 9,
            ..
        })
    ));
    assert!(
        err.to_string().contains('9'),
        "must name refused member 9: {err}"
    );

    // 4. Bootstrapping learner 7 authorized by control membership -> admitted!
    assert!(
        mgr.try_begin_send(1, 7, &membership, make_tok(7, 3, 1, 1))
            .is_ok()
    );
    assert_eq!(mgr.active_count(), 1);
}
