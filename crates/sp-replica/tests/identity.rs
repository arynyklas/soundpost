//! Member identity, format/layout version guard, amnesia refusal, bootstrapping learner admission,
//! and ordinary-lag admission tests (Task 2.14, `D3-5`, D86).
//!
//! Evidence kind: `production test`.

mod pki_support;

use core::time::Duration;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;

use pki_support::TestCa;
use raft::StateRole;
use raft::eraftpb::{HardState, Message, MessageType};
use sp_model::Id;
use sp_replica::identity::{
    AdmissionOutcome, DiskStateKind, IdentityGate, IdentityRefusal, MEMBER_IDENTITY_FILE,
    MemberIdentity, MemberOpenCheck, RecoveryAction, verify_member_open, verify_peer_handshake,
};
use sp_replica::net::wire::{
    ChannelLane, Handshake, PEER_LAYOUT_VERSION_V1, PEER_WIRE_VERSION_V1, PeerRole, WireError,
    decode_handshake, encode_handshake,
};
use sp_replica::net::{OutboundFrame, PeerTransport, PeerTransportConfig, SendStatus};
use sp_replica::node::{Action, Event, GuardedOpenError, ReplicaConfig, ReplicaCore};
use sp_replica::seam::RngTimeouts;
use sp_replica::snapshot::{ControlMembership, MemberRecord, MemberRole};
use sp_replica::storage::ReplicaStorage;
use sp_sim::{DiskConfig, Seed, SimDisk, SimRng};

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16]).expect("nonzero id")
}

fn three_voter_membership(group: Id) -> ControlMembership {
    let mut m = ControlMembership::new(group);
    for (raft_id, node_id) in [(1u64, 101u64), (2, 102), (3, 103)] {
        m.upsert(MemberRecord {
            raft_id,
            node_id,
            incarnation: 1,
            role: MemberRole::Voter,
            format_version: PEER_WIRE_VERSION_V1,
            layout_version: PEER_LAYOUT_VERSION_V1,
        });
    }
    m
}

// obligation: D3-5
#[test]
fn a_member_with_an_unknown_format_or_layout_version_is_refused_and_never_votes() {
    let cluster_id = id(0xAA);
    let group_id = id(0x11);
    let membership = three_voter_membership(group_id);

    // 1. Unknown format_version at wire handshake decode and at identity handshake verification.
    for bad_fmt in [0u16, 2, 99] {
        let hs = Handshake {
            format_version: bad_fmt,
            layout_version: PEER_LAYOUT_VERSION_V1,
            node_id: 102,
            incarnation: 1,
            role: PeerRole::Peer,
            lane: ChannelLane::Control,
        };
        let raw = encode_handshake(&hs).expect("encode bad-format handshake");
        assert_eq!(
            decode_handshake(&raw),
            Err(WireError::UnsupportedFormatVersion(bad_fmt)),
            "wire decoder must refuse unknown format_version={bad_fmt}"
        );

        let disk_state = DiskStateKind::Valid {
            term: 1,
            last_index: 5,
            commit_index: 5,
            applied_index: 5,
        };
        let res = verify_peer_handshake(&hs, 2, &membership, &disk_state, cluster_id);
        match res {
            Err(ref refusal @ IdentityRefusal::UnsupportedFormatVersion { raft_id, found, .. }) => {
                assert_eq!(raft_id, 2);
                assert_eq!(found, bad_fmt);
                assert!(!refusal.can_vote());
            }
            other => panic!("expected UnsupportedFormatVersion for {bad_fmt}, got {other:?}"),
        }
    }

    // 2. Unknown layout_version at wire handshake decode and at ReplicaCore::open_guarded.
    for bad_layout in [0u16, 2, 7] {
        let hs = Handshake {
            format_version: PEER_WIRE_VERSION_V1,
            layout_version: bad_layout,
            node_id: 103,
            incarnation: 1,
            role: PeerRole::Peer,
            lane: ChannelLane::Control,
        };
        let raw = encode_handshake(&hs).expect("encode bad-layout handshake");
        assert_eq!(
            decode_handshake(&raw),
            Err(WireError::UnsupportedLayoutVersion(bad_layout)),
            "wire decoder must refuse unknown layout_version={bad_layout}"
        );

        let check = MemberOpenCheck {
            expected_cluster_id: cluster_id,
            raft_id: 3,
            node_id: 103,
            incarnation: 1,
            format_version: PEER_WIRE_VERSION_V1,
            layout_version: bad_layout,
            disk_state: DiskStateKind::Valid {
                term: 1,
                last_index: 5,
                commit_index: 5,
                applied_index: 5,
            },
        };
        let opened = ReplicaCore::open_guarded(
            ReplicaConfig::new(3, 1),
            ReplicaStorage::new(&[1, 2, 3]),
            Box::new(RngTimeouts::new(SimRng::new(Seed(10)))),
            &check,
            &membership,
        );
        match opened {
            Err(GuardedOpenError::Identity(
                ref refusal @ IdentityRefusal::UnsupportedLayoutVersion { raft_id, found, .. },
            )) => {
                assert_eq!(raft_id, 3);
                assert_eq!(found, bad_layout);
                assert!(!refusal.can_vote());
            }
            Err(other) => {
                panic!("expected GuardedOpenError::Identity(UnsupportedLayoutVersion), got {other}")
            }
            Ok(_) => panic!("expected refusal for bad layout_version={bad_layout}, got Ok"),
        }
    }

    // 3. IdentityGate refuses the incompatible member and ensures it NEVER participates in voting.
    let mut gate = IdentityGate::new();
    let ok_check_1 = MemberOpenCheck {
        expected_cluster_id: cluster_id,
        raft_id: 1,
        node_id: 101,
        incarnation: 1,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
        disk_state: DiskStateKind::Valid {
            term: 1,
            last_index: 3,
            commit_index: 3,
            applied_index: 3,
        },
    };
    let bad_check_2 = MemberOpenCheck {
        expected_cluster_id: cluster_id,
        raft_id: 2,
        node_id: 102,
        incarnation: 1,
        format_version: 2,
        layout_version: PEER_LAYOUT_VERSION_V1,
        disk_state: DiskStateKind::Valid {
            term: 1,
            last_index: 3,
            commit_index: 3,
            applied_index: 3,
        },
    };
    assert!(matches!(
        gate.admit_or_refuse(&ok_check_1, &membership),
        Ok(AdmissionOutcome::AdmittedVoter { raft_id: 1, .. })
    ));
    assert!(matches!(
        gate.admit_or_refuse(&bad_check_2, &membership),
        Err(IdentityRefusal::UnsupportedFormatVersion { raft_id: 2, .. })
    ));
    assert!(!gate.may_vote(2));
    assert!(gate.is_refused(2));

    // Construct a live candidate (node 1) trying to win an election with only node 2 (refused)
    // reachable (node 3 partitioned): node 1 MUST NOT become leader because node 2 never votes.
    let (mut n1, _) = ReplicaCore::open(
        ReplicaConfig::new(1, 1),
        ReplicaStorage::new(&[1, 2, 3]),
        Box::new(RngTimeouts::new(SimRng::new(Seed(21)))),
    )
    .expect("open n1");
    let (mut n2, _) = ReplicaCore::open(
        ReplicaConfig::new(2, 1),
        ReplicaStorage::new(&[1, 2, 3]),
        Box::new(RngTimeouts::new(SimRng::new(Seed(22)))),
    )
    .expect("open n2");

    let mut pending_msgs: Vec<Message> = Vec::new();
    for act in n1.on_event(Event::Campaign) {
        if let Action::Persist { number, .. } = act {
            for post in n1.on_event(Event::Persisted {
                generation: 1,
                number,
                result: Ok(()),
            }) {
                if let Action::Send { message, .. } = post {
                    pending_msgs.push(message);
                }
            }
        } else if let Action::Send { message, .. } = act {
            pending_msgs.push(message);
        }
    }

    for msg in pending_msgs {
        if msg.to == 2 && gate.filter_message(&msg) {
            for act in n2.on_event(Event::Message(msg)) {
                if let Action::Send { message: resp, .. } = act
                    && gate.filter_message(&resp)
                {
                    let _ = n1.on_event(Event::Message(resp));
                }
            }
        }
    }
    assert!(
        gate.dropped_vote_messages() > 0,
        "gate must have blocked vote traffic with refused member 2"
    );
    assert_ne!(
        n1.role(),
        StateRole::Leader,
        "candidate must not win election with vote from refused incompatible member"
    );

    // Even a forged MsgRequestVoteResponse from member 2 is dropped by the gate.
    let forged_vote = Message {
        msg_type: MessageType::MsgRequestVoteResponse as i32,
        from: 2,
        to: 1,
        term: n1.term().max(1),
        reject: false,
        ..Message::default()
    };
    assert!(
        !gate.filter_message(&forged_vote),
        "forged vote response from refused member 2 must be dropped"
    );

    // 4. Fail-closed gate check: a member that has NOT completed handshake/open admission
    //    (pending or unknown peer, neither admitted nor refused) MUST NEVER vote (`D3-5`).
    let mut fresh_gate = IdentityGate::new();
    fresh_gate
        .admit_or_refuse(&ok_check_1, &membership)
        .expect("admit 1");
    let pending_vote_resp = Message {
        msg_type: MessageType::MsgRequestVoteResponse as i32,
        from: 3, // never admitted yet!
        to: 1,
        term: 2,
        reject: false,
        ..Message::default()
    };
    assert!(
        !fresh_gate.filter_message(&pending_vote_resp),
        "unadmitted pending member 3 must be blocked fail-closed from voting"
    );
    let unknown_vote_req = Message {
        msg_type: MessageType::MsgRequestVote as i32,
        from: 99,
        to: 1,
        term: 2,
        ..Message::default()
    };
    assert!(
        !fresh_gate.filter_message(&unknown_vote_req),
        "unknown peer 99 must be blocked fail-closed from voting"
    );
}

// obligation: D3-5
#[test]
fn a_voter_started_over_an_empty_or_foreign_state_is_refused_as_that_member_and_does_not_vote() {
    let cluster_id = id(0xBB);
    let foreign_cluster = id(0xCC);
    let group_id = id(0x22);
    let mut membership = three_voter_membership(group_id);

    // 1. Durable MemberIdentity created with the node's first domain round-trips and detects corruption.
    let mut disk = SimDisk::standalone(DiskConfig::default(), Seed(42));
    let ident = MemberIdentity::new(cluster_id, 102, 1, "nvme-disk-b").expect("build identity");
    ident
        .create_in_disk(&mut disk, Path::new("node2"))
        .expect("persist identity");
    let loaded = MemberIdentity::load_from_disk(&mut disk, Path::new("node2"))
        .expect("load identity")
        .expect("identity present");
    assert_eq!(loaded, ident);

    let mut raw_ident = ident.encode().expect("encode");
    raw_ident[6] ^= 0xFF;
    assert!(
        MemberIdentity::decode(&raw_ident).is_err(),
        "corrupted {MEMBER_IDENTITY_FILE} bytes must fail closed"
    );

    // 2. Amnesiac voter over an EMPTY state under its existing voter incarnation is REFUSED with
    //    explicit D86 guidance naming `replace-node or restore`, and cannot open or vote.
    let empty_voter_check = MemberOpenCheck {
        expected_cluster_id: cluster_id,
        raft_id: 2,
        node_id: 102,
        incarnation: 1,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
        disk_state: DiskStateKind::Empty,
    };
    let err = match ReplicaCore::open_guarded(
        ReplicaConfig::new(2, 1),
        ReplicaStorage::new(&[1, 2, 3]),
        Box::new(RngTimeouts::new(SimRng::new(Seed(43)))),
        &empty_voter_check,
        &membership,
    ) {
        Err(e) => e,
        Ok(_) => panic!("amnesiac voter over empty state must be refused"),
    };
    match err {
        GuardedOpenError::Identity(
            ref refusal @ IdentityRefusal::AmnesiacVoterEmptyState {
                raft_id, action, ..
            },
        ) => {
            assert_eq!(raft_id, 2);
            assert_eq!(action, RecoveryAction::ReplaceNodeOrRestore);
            assert!(!refusal.can_vote());
            let msg = refusal.to_string();
            assert!(
                msg.contains("replace-node") && msg.contains("restore"),
                "refusal message must direct operator to replace-node or restore (D86), got: {msg}"
            );
        }
        other => panic!("expected AmnesiacVoterEmptyState, got {other:?}"),
    }

    // 3. Voter over a SHORTER (truncated) state is refused with replace-node/restore guidance.
    let shorter_check = MemberOpenCheck {
        expected_cluster_id: cluster_id,
        raft_id: 2,
        node_id: 102,
        incarnation: 1,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
        disk_state: DiskStateKind::Shorter {
            observed_last_index: 2,
            required_min_index: 10,
        },
    };
    let err_short = verify_member_open(&shorter_check, &membership)
        .expect_err("shorter voter state must be refused");
    assert!(matches!(
        err_short,
        IdentityRefusal::AmnesiacVoterShorterState {
            raft_id: 2,
            action: RecoveryAction::ReplaceNodeOrRestore,
            ..
        }
    ));
    assert!(!err_short.can_vote());
    assert!(err_short.to_string().contains("replace-node"));

    // 4. Voter over a FOREIGN state (other cluster, other node, or old/foreign incarnation) is refused.
    let foreign_cases = [
        DiskStateKind::Foreign {
            found_cluster_id: foreign_cluster,
            found_node_id: 102,
            found_incarnation: 1,
        },
        DiskStateKind::Foreign {
            found_cluster_id: cluster_id,
            found_node_id: 103,
            found_incarnation: 1,
        },
        DiskStateKind::Foreign {
            found_cluster_id: cluster_id,
            found_node_id: 102,
            found_incarnation: 9,
        },
    ];
    for foreign in foreign_cases {
        let check = MemberOpenCheck {
            expected_cluster_id: cluster_id,
            raft_id: 2,
            node_id: 102,
            incarnation: 1,
            format_version: PEER_WIRE_VERSION_V1,
            layout_version: PEER_LAYOUT_VERSION_V1,
            disk_state: foreign,
        };
        let err_foreign = match ReplicaCore::open_guarded(
            ReplicaConfig::new(2, 1),
            ReplicaStorage::new(&[1, 2, 3]),
            Box::new(RngTimeouts::new(SimRng::new(Seed(44)))),
            &check,
            &membership,
        ) {
            Err(e) => e,
            Ok(_) => panic!("foreign state must be refused"),
        };
        match err_foreign {
            GuardedOpenError::Identity(
                ref refusal @ IdentityRefusal::ForeignState {
                    raft_id, action, ..
                },
            ) => {
                assert_eq!(raft_id, 2);
                assert_eq!(action, RecoveryAction::ReplaceNodeOrRestore);
                assert!(!refusal.can_vote());
                assert!(refusal.to_string().contains("replace-node"));
            }
            other => panic!("expected ForeignState refusal, got {other:?}"),
        }
    }

    // 5. Incarnation mismatch against control membership is refused (old incarnation cannot impersonate new).
    let wrong_inc = MemberOpenCheck {
        expected_cluster_id: cluster_id,
        raft_id: 2,
        node_id: 102,
        incarnation: 7,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
        disk_state: DiskStateKind::Valid {
            term: 1,
            last_index: 5,
            commit_index: 5,
            applied_index: 5,
        },
    };
    let err_inc = verify_member_open(&wrong_inc, &membership)
        .expect_err("incarnation mismatch must be refused");
    assert!(matches!(
        err_inc,
        IdentityRefusal::IncarnationMismatch {
            raft_id: 2,
            expected: 1,
            got: 7,
            action: RecoveryAction::ReplaceNodeOrRestore,
        }
    ));

    // 6. Verify IdentityGate guarantees amnesiac voter 2 NEVER votes even if a candidate solicits it.
    let mut gate = IdentityGate::new();
    assert!(
        gate.admit_or_refuse(&empty_voter_check, &membership)
            .is_err()
    );
    assert!(!gate.may_vote(2));
    let vote_req = Message {
        msg_type: MessageType::MsgRequestVote as i32,
        from: 1,
        to: 2,
        term: 2,
        ..Message::default()
    };
    assert!(
        !gate.filter_message(&vote_req),
        "vote request targeting amnesiac voter 2 must be refused"
    );

    // 7. Contrast control (Task 2.5): Bootstrapping learner with EMPTY disk IS admitted by the
    //    control membership record (and still cannot vote until promoted).
    membership.upsert(MemberRecord {
        raft_id: 4,
        node_id: 102,
        incarnation: 2,
        role: MemberRole::BootstrappingLearner,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
    });
    let boot_learner = MemberOpenCheck {
        expected_cluster_id: cluster_id,
        raft_id: 4,
        node_id: 102,
        incarnation: 2,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
        disk_state: DiskStateKind::Empty,
    };
    let learner_adm = gate
        .admit_or_refuse(&boot_learner, &membership)
        .expect("bootstrapping learner must be admitted by control membership record");
    assert_eq!(
        learner_adm,
        AdmissionOutcome::BootstrappingLearner {
            raft_id: 4,
            node_id: 102,
            incarnation: 2,
        }
    );
    assert!(!learner_adm.may_vote(), "learner must not vote");
    assert!(!gate.may_vote(4));

    // 8. Contrast control (Task 2.5): Ordinary lag (valid voter behind leader commit) is NOT refused.
    let lagging_voter = MemberOpenCheck {
        expected_cluster_id: cluster_id,
        raft_id: 3,
        node_id: 103,
        incarnation: 1,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
        disk_state: DiskStateKind::Valid {
            term: 1,
            last_index: 1,
            commit_index: 1,
            applied_index: 1,
        },
    };
    let lag_adm = gate
        .admit_or_refuse(&lagging_voter, &membership)
        .expect("ordinary lagging voter must NOT be refused");
    assert!(lag_adm.may_vote());
    let (opened_lag, _) = ReplicaCore::open_guarded(
        ReplicaConfig::new(3, 1).with_applied(1),
        ReplicaStorage::from_recovered(
            Default::default(),
            HardState {
                term: 1,
                vote: 1,
                commit: 1,
            },
            raft::eraftpb::ConfState {
                voters: vec![1, 2, 3],
                ..Default::default()
            },
            vec![raft::eraftpb::Entry {
                term: 1,
                index: 1,
                ..Default::default()
            }],
            1,
            Default::default(),
        )
        .expect("recovered storage"),
        Box::new(RngTimeouts::new(SimRng::new(Seed(45)))),
        &lagging_voter,
        &membership,
    )
    .expect("lagging voter must open cleanly");
    assert_eq!(opened_lag.role(), StateRole::Follower);

    // Sanity: map of known members stays consistent.
    let mut roles = BTreeMap::new();
    for id_r in [1u64, 2, 3, 4] {
        roles.insert(id_r, gate.may_vote(id_r));
    }
    assert!(!roles[&2]);
    assert!(roles[&3]);
    assert!(!roles[&4]);

    // 9. Cross-check invariants in `verify_member_open` and `ReplicaCore::open_guarded` (`D3-5`):
    //    (a) Impossible `DiskStateKind::Valid` (`applied_index > commit_index` or `commit_index > last_index`)
    //        MUST be refused as `CorruptState`.
    let impossible_valid = MemberOpenCheck {
        expected_cluster_id: cluster_id,
        raft_id: 3,
        node_id: 103,
        incarnation: 1,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
        disk_state: DiskStateKind::Valid {
            term: 1,
            last_index: 3,
            commit_index: 5,
            applied_index: 10,
        },
    };
    assert!(
        matches!(
            verify_member_open(&impossible_valid, &membership),
            Err(IdentityRefusal::CorruptState { raft_id: 3, .. })
        ),
        "impossible Valid disk state with applied > commit > last must be refused as CorruptState"
    );

    //    (b) `open_guarded` MUST refuse when `config.id != check.raft_id` (cannot open voter 2 using
    //        voter 3's valid identity check!).
    assert!(
        ReplicaCore::open_guarded(
            ReplicaConfig::new(2, 1),
            ReplicaStorage::new(&[1, 2, 3]),
            Box::new(RngTimeouts::new(SimRng::new(Seed(46)))),
            &lagging_voter, // raft_id = 3 != config.id = 2!
            &membership,
        )
        .is_err(),
        "open_guarded must refuse mismatched config.id vs check.raft_id"
    );

    //    (c) `open_guarded` MUST refuse when `check.disk_state` claims non-empty Valid history but the
    //        recovered `ReplicaStorage` is actually empty/shorter (`AmnesiacVoterShorterState`).
    assert!(
        matches!(
            ReplicaCore::open_guarded(
                ReplicaConfig::new(3, 1),
                ReplicaStorage::new(&[1, 2, 3]), // empty storage: last_index == 0 < claimed 1!
                Box::new(RngTimeouts::new(SimRng::new(Seed(47)))),
                &lagging_voter,
                &membership,
            ),
            Err(GuardedOpenError::Identity(
                IdentityRefusal::AmnesiacVoterShorterState { raft_id: 3, .. }
            ))
        ),
        "open_guarded must refuse empty/shorter storage that disagrees with claimed Valid disk_state"
    );
}

// obligation: D3-5
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_with_mismatched_incarnation_is_refused_over_mtls_before_any_frame_is_decoded() {
    let ca = TestCa::new("inst-inc", 5000);
    let bind_addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback");
    let timeout = Duration::from_secs(3);

    let spawn_node = |node_id: u64, incarnation: u64, key_tag: u64| {
        let mat = ca.issue_peer(node_id, PeerRole::Peer, key_tag);
        let policy = ca.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]);
        let cfg = PeerTransportConfig::new(node_id, incarnation, PeerRole::Peer, Seed(key_tag));
        PeerTransport::bind(bind_addr, cfg, mat, policy)
    };

    // 1. Inbound rejection: server (node 1) pins expected incarnation 2 for node 2, while
    //    node 2 connects with stale incarnation 1 -> refused BEFORE any frame is decoded!
    let server = spawn_node(1, 1, 5001).await.expect("bind server");
    server.set_expected_incarnation(2, 2);

    let stale_client = spawn_node(2, 1, 5002).await.expect("bind stale client");
    stale_client.add_peer(1, server.local_addr());
    assert_eq!(
        stale_client.send(1, OutboundFrame::ping(1, b"stale".to_vec()).expect("ping")),
        SendStatus::Queued
    );
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        server.frames_decoded(),
        0,
        "server must decode ZERO frames from stale incarnation 1"
    );
    assert!(
        server.rejected_connections() >= 1,
        "server must count inbound incarnation mismatch rejection"
    );
    stale_client.shutdown().await;

    // 2. Outbound rejection: client (node 2, inc 2) pins expected incarnation 9 for server (node 1,
    //    whose live incarnation is 1) -> client rejects server's handshake on outbound lane!
    let fresh_client = spawn_node(2, 2, 5003).await.expect("bind fresh client");
    fresh_client.set_expected_incarnation(1, 9);
    fresh_client.add_peer(1, server.local_addr());
    assert_eq!(
        fresh_client.send(
            1,
            OutboundFrame::ping(1, b"blocked-out".to_vec()).expect("ping")
        ),
        SendStatus::Queued
    );
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        server.frames_decoded(),
        0,
        "no frame may be sent or decoded when outbound incarnation pin mismatches"
    );
    assert!(
        fresh_client.rejected_connections() >= 1,
        "client must count outbound incarnation mismatch rejection"
    );

    // 3. Control check: updating client's expected incarnation for node 1 to 1 (matching live
    //    server) allows the valid replacement incarnation (node 2, inc 2) to deliver frames!
    fresh_client.set_expected_incarnation(1, 1);
    assert_eq!(
        fresh_client.send(
            1,
            OutboundFrame::ping(1, b"valid-inc2".to_vec()).expect("ping")
        ),
        SendStatus::Queued
    );
    let got = tokio::time::timeout(timeout, server.recv())
        .await
        .expect("timeout receiving valid inc2 frame")
        .expect("frame");
    assert_eq!(got.from, 2);
    assert!(got.payload == b"valid-inc2" || got.payload == b"blocked-out");
    assert!(server.frames_decoded() >= 1);

    fresh_client.clear_expected_incarnation(1);
    server.clear_expected_incarnation(2);
    fresh_client.shutdown().await;
    server.shutdown().await;
}
