//! Control apply determinism: identical table digests across all voters and after replay
//! (`plan2` Task 2.17).
//!
//! Covers obligation `C05-16` (`production test` + `sim` suite `control-sim`).

use std::path::Path;

use sp_control::apply::apply_entry;
use sp_control::command::{Body, Command, CommandScope, ControlEntry, Precondition, RecordKey};
use sp_control::layout::{GroupKind, LayoutTable, NodeRecord};
use sp_control::retry::RetryConfig;
use sp_control::sim_suite::{CONTROL_SIM_SUITE, run_three_voter_determinism_sim};
use sp_control::state::ControlState;
use sp_control::store::{ControlCutPolicy, ControlDomain, ControlDomainConfig, ControlIdentity};
use sp_model::{Id, RouteSlot};
use sp_sim::{DiskConfig, Seed, SimClock, SimDisk, Suite, Trace, Wall, sim};

fn sim_disk(seed: u64) -> SimDisk {
    SimDisk::new(
        DiskConfig::default(),
        Seed(seed),
        Trace::new(SimClock::new(Wall::from_nanos(1_000))),
    )
}

fn id(tag: u8, n: u64) -> Id {
    let mut b = [0u8; 16];
    b[0] = tag;
    b[8..16].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(b).expect("nonzero id")
}

fn three_nodes() -> Vec<NodeRecord> {
    vec![
        NodeRecord::new(1, 1, "az-a", "disk-a"),
        NodeRecord::new(2, 1, "az-b", "disk-b"),
        NodeRecord::new(3, 1, "az-c", "disk-c"),
    ]
}

fn build_mixed_log() -> Vec<ControlEntry> {
    let org = id(0x01, 20);
    let project = id(0x02, 20);
    let principal = id(0x03, 20);
    let slot0 = GroupKind::Slot(RouteSlot::new(0).expect("slot 0"));

    let mut entries = Vec::new();
    let mut push = |seq: u64, ts: i64, term: u64, index: u64, command: Command| {
        entries.push(ControlEntry {
            admission_seq: seq,
            admitted_at_ns: ts,
            term,
            index,
            command,
        });
    };

    // Books, duplicates, changed-payload conflict, stale precondition, layout, instance, login, authority.
    let c1 = Command {
        id: id(0x80, 1),
        issued_at_ns: 1_000,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::Version(
            RecordKey::Book {
                org,
                book_id: id(0x09, 1),
            },
            0,
        ),
        body: Body::PutBookRecord {
            org,
            book_id: id(0x09, 1),
            value: b"alpha".to_vec(),
        },
    };
    push(1, 1_000, 1, 1, c1.clone());
    push(2, 1_005, 1, 2, c1); // exact duplicate
    push(
        3,
        1_010,
        1,
        3,
        Command {
            id: id(0x80, 1), // conflict: changed body
            issued_at_ns: 1_010,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org,
                book_id: id(0x09, 1),
                value: b"tampered".to_vec(),
            },
        },
    );
    push(
        4,
        1_020,
        1,
        4,
        Command {
            id: id(0x80, 4),
            issued_at_ns: 1_020,
            scope: CommandScope::ClusterLayout,
            precondition: Precondition::Version(RecordKey::Node { node_id: 4 }, 0),
            body: Body::AddNode(NodeRecord::new(4, 1, "az-d", "disk-d")),
        },
    );
    push(
        5,
        1_030,
        1,
        5,
        Command {
            id: id(0x80, 5),
            issued_at_ns: 1_030,
            scope: CommandScope::ClusterLayout,
            precondition: Precondition::Version(RecordKey::GroupLayout { group: slot0 }, 0),
            body: Body::SetLayout {
                group: slot0,
                voters: vec![1, 2, 4],
            },
        },
    );
    push(
        6,
        1_040,
        2,
        6,
        Command {
            id: id(0x80, 6),
            issued_at_ns: 1_040,
            scope: CommandScope::InstanceAdmin,
            precondition: Precondition::None,
            body: Body::PutInstanceRecord {
                key: "region.mode".into(),
                value: b"strict".to_vec(),
            },
        },
    );
    push(
        7,
        1_050,
        2,
        7,
        Command {
            id: id(0x80, 7),
            issued_at_ns: 1_050,
            scope: CommandScope::LoginScoped { principal },
            precondition: Precondition::None,
            body: Body::RecordLogin {
                principal,
                session_id: id(0x04, 1),
                expires_at_ns: 50_000,
                state_tag: 1,
            },
        },
    );
    push(
        8,
        1_060,
        2,
        8,
        Command {
            id: id(0x80, 8),
            issued_at_ns: 1_060,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::AdvancePolicyEpoch { org, new_epoch: 3 },
        },
    );
    push(
        9,
        1_070,
        2,
        9,
        Command {
            id: id(0x80, 9),
            issued_at_ns: 1_070,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::SetClosingProject {
                org,
                project,
                closing: true,
            },
        },
    );
    push(
        10,
        1_080,
        2,
        10,
        Command {
            id: id(0x80, 10),
            issued_at_ns: 1_080,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutAdmissionRecord {
                reservation_id: id(0x05, 1),
                org,
                project,
                slot: 3,
                policy_epoch: 3,
                bytes: 2048,
                series: 2,
                state: 1,
            },
        },
    );
    entries
}

// obligation: C05-16
#[test]
fn the_same_log_gives_identical_table_digests_on_every_voter_and_after_replay() {
    let ctl_group = id(0xC0, 20);
    let log = build_mixed_log();
    let retry_cfg = RetryConfig {
        window_ns: 100_000,
        max_entries: 6,
        max_prune_per_command: 4,
    };

    // Apply on 3 independent voters (in-memory state machines).
    let mut voters: Vec<ControlState> = (0..3)
        .map(|_| {
            ControlState::with_layout(
                ctl_group,
                retry_cfg,
                LayoutTable::bootstrap(three_nodes()).expect("bootstrap"),
            )
        })
        .collect();
    let mut outcomes = vec![Vec::new(); 3];
    for (v_idx, voter) in voters.iter_mut().enumerate() {
        for entry in &log {
            let (out, _, _) = apply_entry(voter, entry);
            outcomes[v_idx].push(out);
        }
    }
    assert_eq!(outcomes[0], outcomes[1]);
    assert_eq!(outcomes[0], outcomes[2]);
    let expected_digests = voters[0].table_digests();
    assert_eq!(voters[1].table_digests(), expected_digests);
    assert_eq!(voters[2].table_digests(), expected_digests);

    // Also replay the same log on a durable ControlDomain with a cut in the middle + unapplied WAL tail + reopen!
    let disk = sim_disk(120);
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(id(0xAA, 20), 1, 1, ctl_group),
        retry: retry_cfg,
        cut: ControlCutPolicy {
            max_tail_commands: 5,
            max_tail_bytes: 64 * 1024,
        },
        segment_bytes: 1024 * 1024,
        initial_layout: Some(LayoutTable::bootstrap(three_nodes()).expect("bootstrap")),
    };
    let mut dom = ControlDomain::create(disk, Path::new("ctl"), cfg.clone()).expect("create");
    for entry in &log[..7] {
        dom.commit_entry(entry.clone()).expect("commit");
    }
    // Append remaining 3 entries to WAL only (simulating crash after WAL certify before redb apply).
    for entry in &log[7..] {
        dom.append_wal_only_for_crash_tail(entry.clone())
            .expect("wal tail");
    }
    let disk = dom.into_disk().expect("into_disk");
    let (reopened, report) =
        ControlDomain::open_existing(disk, Path::new("ctl"), cfg).expect("reopen");
    assert_eq!(report.replayed_tail_entries, 3);
    assert_eq!(reopened.state().table_digests(), expected_digests);
    assert_eq!(reopened.state().state_digest(), voters[0].state_digest());
}

// obligation: C05-16 kind=sim suite=control-sim
#[test]
fn replicated_control_log_produces_identical_digests_under_sim_restarts_and_cuts() {
    let suite = Suite::new(CONTROL_SIM_SUITE, run_three_voter_determinism_sim);
    sim::evidence(&suite, 0..16);
}

#[test]
fn remove_node_and_repeated_replace_node_preserve_identical_state_and_versions_across_reopen_and_snapshot()
 {
    let cluster_id = id(0xAA, 21);
    let ctl_group = id(0xC0, 21);
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 1, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 1024 * 1024,
        initial_layout: Some(LayoutTable::bootstrap(three_nodes()).expect("bootstrap")),
    };
    let mut dom =
        ControlDomain::create(sim_disk(121), Path::new("ctl"), cfg.clone()).expect("create");

    // 1. Add node 4, then remove node 4.
    let add4 = Command {
        id: id(0x81, 1),
        issued_at_ns: 1_000,
        scope: CommandScope::ClusterLayout,
        precondition: Precondition::Version(RecordKey::Node { node_id: 4 }, 0),
        body: Body::AddNode(NodeRecord::new(4, 1, "az-d", "disk-d")),
    };
    assert!(matches!(
        dom.commit_command(add4, 1_000, 1).expect("add4").0,
        sp_model::Outcome::Applied(_)
    ));
    let rem4 = Command {
        id: id(0x81, 2),
        issued_at_ns: 1_001,
        scope: CommandScope::ClusterLayout,
        precondition: Precondition::Version(RecordKey::Node { node_id: 4 }, 1),
        body: Body::RemoveNode { node_id: 4 },
    };
    assert!(matches!(
        dom.commit_command(rem4, 1_001, 1).expect("rem4").0,
        sp_model::Outcome::Applied(_)
    ));

    // 2. Repeated ReplaceNode on node 1 (inc=2, then inc=3) retires inc=2 bootstrapping learner RaftIds!
    let rep2 = Command {
        id: id(0x81, 3),
        issued_at_ns: 1_002,
        scope: CommandScope::ClusterLayout,
        precondition: Precondition::Version(RecordKey::Node { node_id: 1 }, 0),
        body: Body::ReplaceNode {
            node_id: 1,
            new_incarnation: 2,
            storage_identity: "disk-a-2".into(),
            failure_domain: "az-a".into(),
        },
    };
    assert!(matches!(
        dom.commit_command(rep2, 1_002, 1).expect("rep2").0,
        sp_model::Outcome::Applied(_)
    ));
    let rep3 = Command {
        id: id(0x81, 4),
        issued_at_ns: 1_003,
        scope: CommandScope::ClusterLayout,
        precondition: Precondition::Version(RecordKey::Node { node_id: 1 }, 1),
        body: Body::ReplaceNode {
            node_id: 1,
            new_incarnation: 3,
            storage_identity: "disk-a-3".into(),
            failure_domain: "az-a".into(),
        },
    };
    assert!(matches!(
        dom.commit_command(rep3, 1_003, 1).expect("rep3").0,
        sp_model::Outcome::Applied(_)
    ));

    let live_digests = dom.state().table_digests();
    let live_node4_ver = dom.state().record_version(&RecordKey::Node { node_id: 4 });
    let snap = dom
        .build_snapshot(sp_control::snapshot::CONTROL_SNAPSHOT_CHUNK_TARGET)
        .expect("snap");
    let snap_state =
        sp_control::snapshot::verify_and_restore_snapshot(&snap, RetryConfig::default())
            .expect("restore snap");

    let disk = dom.into_disk().expect("into_disk");
    let (reopened, _) = ControlDomain::open_existing(disk, Path::new("ctl"), cfg).expect("reopen");

    assert_eq!(
        reopened.state().table_digests(),
        live_digests,
        "reopened digests must match live after RemoveNode + repeated ReplaceNode"
    );
    assert_eq!(
        live_node4_ver,
        reopened
            .state()
            .record_version(&RecordKey::Node { node_id: 4 }),
        "live and reopened voters must agree on removed node version"
    );
    assert_eq!(
        live_node4_ver,
        snap_state.record_version(&RecordKey::Node { node_id: 4 }),
        "live and snapshotted voters must agree on removed node version"
    );
    assert_eq!(live_node4_ver, 0, "removed node version must reset to 0");
}

#[test]
fn duplicate_admission_seq_and_retry_digest_preserve_bijection_across_reopen() {
    let cluster_id = id(0xAA, 22);
    let ctl_group = id(0xC0, 22);
    let org = id(0x01, 22);
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 1, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 1024 * 1024,
        initial_layout: None,
    };
    let mut dom =
        ControlDomain::create(sim_disk(122), Path::new("ctl"), cfg.clone()).expect("create");

    let e1 = ControlEntry {
        admission_seq: 5,
        admitted_at_ns: 1_000,
        term: 1,
        index: 1,
        command: Command {
            id: id(0x82, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org,
                book_id: id(0x09, 1),
                value: b"first".to_vec(),
            },
        },
    };
    assert!(matches!(
        dom.commit_entry(e1).expect("e1").0,
        sp_model::Outcome::Applied(_)
    ));

    // Different command_id colliding on admission_seq = 5 MUST NOT corrupt RetryTable or cause live/reopen divergence!
    let e2 = ControlEntry {
        admission_seq: 5,
        admitted_at_ns: 1_001,
        term: 1,
        index: 2,
        command: Command {
            id: id(0x82, 2),
            issued_at_ns: 1_001,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org,
                book_id: id(0x09, 2),
                value: b"colliding-seq".to_vec(),
            },
        },
    };
    let (out2, _) = dom.commit_entry(e2).expect("e2");
    assert!(
        matches!(out2, sp_model::Outcome::AppliedRejected(_)),
        "colliding admission_seq must be rejected, got {out2:?}"
    );
    let live_digests = dom.state().table_digests();
    let disk = dom.into_disk().expect("into_disk");
    let (reopened, _) = ControlDomain::open_existing(disk, Path::new("ctl"), cfg).expect("reopen");
    assert_eq!(reopened.state().table_digests(), live_digests);
    assert!(
        reopened.state().retry().get(&id(0x82, 1)).is_some(),
        "original retry entry must survive reopen"
    );

    // RetryTable::table_digest must depend on admission_seq!
    let mut s_a = ControlState::new(ctl_group, RetryConfig::default());
    let mut s_b = ControlState::new(ctl_group, RetryConfig::default());
    let cmd = Command {
        id: id(0x83, 1),
        issued_at_ns: 1_000,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::PutBookRecord {
            org,
            book_id: id(0x09, 9),
            value: b"same".to_vec(),
        },
    };
    apply_entry(
        &mut s_a,
        &ControlEntry {
            admission_seq: 10,
            admitted_at_ns: 1_000,
            term: 1,
            index: 1,
            command: cmd.clone(),
        },
    );
    apply_entry(
        &mut s_b,
        &ControlEntry {
            admission_seq: 20,
            admitted_at_ns: 1_000,
            term: 1,
            index: 1,
            command: cmd,
        },
    );
    assert_ne!(
        s_a.table_digests().retry,
        s_b.table_digests().retry,
        "retry table digest must bind admission_seq"
    );
}
