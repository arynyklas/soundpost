//! Control command framework, closed commands, preconditions, PR-3 retry window & exclusion floor,
//! PR-9 layout-intent commands, and compact retry metadata (`plan2` Task 2.17).
//!
//! Covers obligations `C05-6`, `C05-18`, `C05-20`, `O4-1`, `O102-1`, and `I-ctl-4`.

use std::path::Path;

use sp_control::apply::{FairnessConfig, WriterFairnessScheduler, apply_entry};
use sp_control::command::{
    Body, Command, CommandError, CommandScope, ControlEntry, Precondition, RecordKey,
};
use sp_control::layout::{GroupKind, LayoutTable, NodeRecord};
use sp_control::retry::{DEFAULT_MAX_PRUNE_PER_COMMAND, DEFAULT_RETRY_WINDOW_NS, RetryConfig};
use sp_control::snapshot::{CONTROL_SNAPSHOT_CHUNK_TARGET, build_control_snapshot};
use sp_control::state::ControlState;
use sp_control::store::{ControlCutPolicy, ControlDomain, ControlDomainConfig, ControlIdentity};
use sp_model::{Cause, Code, Id, Outcome, RouteSlot};
use sp_sim::{DiskConfig, Seed, SimClock, SimDisk, Trace, Wall};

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
        NodeRecord::new(1, 1, "az-a", "nvme-node-1"),
        NodeRecord::new(2, 1, "az-b", "nvme-node-2"),
        NodeRecord::new(3, 1, "az-c", "nvme-node-3"),
    ]
}

fn book_cmd(
    cmd_id: Id,
    org: Id,
    book_id: Id,
    value: Vec<u8>,
    pre: Precondition,
    issued_at_ns: i64,
) -> Command {
    Command {
        id: cmd_id,
        issued_at_ns,
        scope: CommandScope::OrgScoped { org },
        precondition: pre,
        body: Body::PutBookRecord {
            org,
            book_id,
            value,
        },
    }
}

// obligation: C05-6, O4-1, I-ctl-4
#[test]
fn a_duplicate_command_id_returns_the_original_result_and_applies_once() {
    let ctl_group = id(0xC0, 1);
    let org = id(0x01, 1);
    let book = id(0x02, 1);
    let cmd_id = id(0x10, 1);

    let mut state = ControlState::new(ctl_group, RetryConfig::default());

    let cmd = book_cmd(
        cmd_id,
        org,
        book,
        b"v1-body".to_vec(),
        Precondition::Version(RecordKey::Book { org, book_id: book }, 0),
        1_000,
    );
    let entry1 = ControlEntry {
        admission_seq: 1,
        admitted_at_ns: 1_000,
        term: 1,
        index: 1,
        command: cmd.clone(),
    };
    let (out1, _, _) = apply_entry(&mut state, &entry1);
    let res1 = match out1 {
        Outcome::Applied(r) => r,
        other => panic!("expected Applied, got {other:?}"),
    };
    assert_eq!(res1.revision, 1);
    assert_eq!(
        state.record_version(&RecordKey::Book { org, book_id: book }),
        1
    );

    // Exact duplicate with restamped issued_at_ns and new log position returns identical original result and applies once.
    let mut dup_cmd = cmd.clone();
    dup_cmd.issued_at_ns = 9_999;
    let entry2 = ControlEntry {
        admission_seq: 2,
        admitted_at_ns: 9_999,
        term: 1,
        index: 2,
        command: dup_cmd,
    };
    let (out2, delta2, _) = apply_entry(&mut state, &entry2);
    assert_eq!(out2, Outcome::Applied(res1.clone()));
    assert_eq!(state.revision(), 1, "duplicate must not bump revision");
    assert_eq!(
        state.record_version(&RecordKey::Book { org, book_id: book }),
        1
    );
    assert!(delta2.is_empty(), "duplicate must not mutate tables");

    // Changed content under the same command ID is Conflict (applied-and-rejected), leaving state unchanged.
    let changed = book_cmd(
        cmd_id,
        org,
        book,
        b"DIFFERENT-BODY".to_vec(),
        Precondition::Version(RecordKey::Book { org, book_id: book }, 0),
        10_000,
    );
    let entry3 = ControlEntry {
        admission_seq: 3,
        admitted_at_ns: 10_000,
        term: 1,
        index: 3,
        command: changed,
    };
    let (out3, _, _) = apply_entry(&mut state, &entry3);
    match out3 {
        Outcome::AppliedRejected(rej) => {
            assert_eq!(rej.fault().code(), Code::Conflict);
            assert!(!rej.fault().retryable());
        }
        other => panic!("expected AppliedRejected(Conflict), got {other:?}"),
    }
    assert_eq!(
        state.books().get(org, book).expect("book stays").value,
        b"v1-body"
    );
}

// obligation: C05-6
#[test]
fn an_unknown_command_or_a_stale_expected_version_is_refused_typed() {
    let ctl_group = id(0xC0, 1);
    let org = id(0x01, 1);
    let book = id(0x02, 1);

    // 1. Unknown command wire tag refuses with typed CommandError::UnknownCommand -> non-retryable Invalid fault.
    let cmd = book_cmd(
        id(0x10, 1),
        org,
        book,
        b"ok".to_vec(),
        Precondition::None,
        100,
    );
    let mut encoded = cmd.encode().expect("encode");
    // Corrupt the body tag to an unknown value 0xFEFE.
    let body_tag_offset = Command::wire_body_tag_offset(&encoded).expect("offset");
    encoded[body_tag_offset..body_tag_offset + 2].copy_from_slice(&0xFEFEu16.to_le_bytes());
    let err = Command::decode(&encoded).expect_err("unknown tag must fail");
    assert_eq!(err, CommandError::UnknownCommand(0xFEFE));
    let fault = err.to_fault();
    assert_eq!(fault.code(), Code::Invalid);
    assert!(!fault.retryable());

    // 2. Stale expected version is refused typed as AppliedRejected(Conflict).
    let mut state = ControlState::new(ctl_group, RetryConfig::default());
    let e1 = ControlEntry {
        admission_seq: 1,
        admitted_at_ns: 100,
        term: 1,
        index: 1,
        command: book_cmd(
            id(0x10, 2),
            org,
            book,
            b"first".to_vec(),
            Precondition::Version(RecordKey::Book { org, book_id: book }, 0),
            100,
        ),
    };
    assert!(matches!(
        apply_entry(&mut state, &e1).0,
        Outcome::Applied(_)
    ));

    let stale = ControlEntry {
        admission_seq: 2,
        admitted_at_ns: 200,
        term: 1,
        index: 2,
        command: book_cmd(
            id(0x10, 3),
            org,
            book,
            b"second".to_vec(),
            Precondition::Version(RecordKey::Book { org, book_id: book }, 0), // stale: current is 1
            200,
        ),
    };
    let (out, _, _) = apply_entry(&mut state, &stale);
    match out {
        Outcome::AppliedRejected(rej) => {
            assert_eq!(rej.fault().code(), Code::Conflict);
            assert!(!rej.fault().retryable());
        }
        other => panic!("expected AppliedRejected(Conflict), got {other:?}"),
    }
    assert_eq!(state.books().get(org, book).unwrap().value, b"first");
}

// obligation: O4-1, I-ctl-4
#[test]
fn a_command_older_than_the_retry_window_is_stale_and_pruning_never_reapplies() {
    let ctl_group = id(0xC0, 1);
    let org = id(0x01, 1);
    let book = id(0x02, 1);
    let mut state = ControlState::new(ctl_group, RetryConfig::default());

    let cmd1 = book_cmd(
        id(0x20, 1),
        org,
        book,
        b"initial".to_vec(),
        Precondition::None,
        1_000,
    );
    let e1 = ControlEntry {
        admission_seq: 1,
        admitted_at_ns: 1_000,
        term: 1,
        index: 1,
        command: cmd1.clone(),
    };
    assert!(matches!(
        apply_entry(&mut state, &e1).0,
        Outcome::Applied(_)
    ));

    // Advance past the 24-hour retry window with another command so seq 1 is pruned and exclusion_floor advances to 1.
    let after_24h = 1_000 + DEFAULT_RETRY_WINDOW_NS + 1_000_000_000;
    let e2 = ControlEntry {
        admission_seq: 2,
        admitted_at_ns: after_24h,
        term: 1,
        index: 2,
        command: book_cmd(
            id(0x20, 2),
            org,
            book,
            b"newer".to_vec(),
            Precondition::None,
            after_24h,
        ),
    };
    assert!(matches!(
        apply_entry(&mut state, &e2).0,
        Outcome::Applied(_)
    ));
    assert_eq!(state.retry().exclusion_floor(), 1);
    assert!(state.retry().get(&cmd1.id).is_none());

    // Retrying cmd1 (whose identity is at admission_seq = 1 <= exclusion_floor) MUST be Stale and never overwrite "newer".
    let retry_e1 = ControlEntry {
        admission_seq: 1,
        admitted_at_ns: after_24h + 500,
        term: 1,
        index: 3,
        command: cmd1,
    };
    let (out, _, _) = apply_entry(&mut state, &retry_e1);
    match out {
        Outcome::AppliedRejected(rej) => {
            assert_eq!(rej.fault().code(), Code::Stale);
            assert!(!rej.fault().retryable());
        }
        other => panic!("expected AppliedRejected(Stale), got {other:?}"),
    }
    assert_eq!(state.books().get(org, book).unwrap().value, b"newer");
}

// obligation: O4-1
#[test]
fn a_pruned_command_below_the_floor_is_stale_and_never_reapplied() {
    // Tests: (1) count-triggered pruning at identical timestamp, (2) retry with restamped time,
    // (3) bounded pruning per command, (4) exclusion_floor persisted across reopen and snapshot.
    let ctl_group = id(0xC0, 2);
    let org = id(0x01, 2);
    let cfg = RetryConfig {
        window_ns: DEFAULT_RETRY_WINDOW_NS,
        max_entries: 16,
        max_prune_per_command: 4,
    };
    let mut state = ControlState::new(ctl_group, cfg);

    // Count-triggered pruning: 25 commands all at the EXACT same timestamp t = 5_000.
    let first_cmd = book_cmd(
        id(0x30, 1),
        org,
        id(0x02, 1),
        b"first-v1".to_vec(),
        Precondition::None,
        5_000,
    );
    for seq in 1..=25u64 {
        let cmd = if seq == 1 {
            first_cmd.clone()
        } else {
            book_cmd(
                id(0x30, seq),
                org,
                id(0x02, seq),
                format!("v-{seq}").into_bytes(),
                Precondition::None,
                5_000,
            )
        };
        let entry = ControlEntry {
            admission_seq: seq,
            admitted_at_ns: 5_000,
            term: 1,
            index: seq,
            command: cmd,
        };
        assert!(matches!(
            apply_entry(&mut state, &entry).0,
            Outcome::Applied(_)
        ));
    }
    // Overwrite book 1 so we can prove reapplying first_cmd would have clobbered it.
    let overwrite = ControlEntry {
        admission_seq: 26,
        admitted_at_ns: 5_000,
        term: 1,
        index: 26,
        command: book_cmd(
            id(0x30, 26),
            org,
            id(0x02, 1),
            b"overwritten".to_vec(),
            Precondition::None,
            5_000,
        ),
    };
    assert!(matches!(
        apply_entry(&mut state, &overwrite).0,
        Outcome::Applied(_)
    ));
    assert!(
        state.retry().exclusion_floor() >= 10,
        "count-triggered floor must advance"
    );
    assert!(
        state.retry().len() <= 16,
        "retry table bounded by max_entries"
    );

    // Retry first_cmd with a RESTAMPED future time (+48 hours), keeping its original admission_seq = 1.
    let mut restamped_cmd = first_cmd.clone();
    restamped_cmd.issued_at_ns = 5_000 + 2 * DEFAULT_RETRY_WINDOW_NS;
    let restamped_retry = ControlEntry {
        admission_seq: 1,
        admitted_at_ns: 5_000 + 2 * DEFAULT_RETRY_WINDOW_NS,
        term: 1,
        index: 27,
        command: restamped_cmd,
    };
    let (out, _, _) = apply_entry(&mut state, &restamped_retry);
    match out {
        Outcome::AppliedRejected(rej) => {
            assert_eq!(rej.fault().code(), Code::Stale);
            assert!(!rej.fault().retryable());
        }
        other => panic!("expected Stale for count-pruned restamped retry, got {other:?}"),
    }
    assert_eq!(
        state.books().get(org, id(0x02, 1)).unwrap().value,
        b"overwritten"
    );

    // Bounded pruning check: jump time by 48h after filling 16 entries; a single command prunes at most max_prune_per_command (4).
    let before_len = state.retry().len();
    let jump_entry = ControlEntry {
        admission_seq: 28,
        admitted_at_ns: 5_000 + 2 * DEFAULT_RETRY_WINDOW_NS,
        term: 1,
        index: 28,
        command: book_cmd(
            id(0x30, 28),
            org,
            id(0x02, 99),
            b"after-jump".to_vec(),
            Precondition::None,
            5_000 + 2 * DEFAULT_RETRY_WINDOW_NS,
        ),
    };
    let _ = apply_entry(&mut state, &jump_entry);
    // 1 inserted, at most 4 pruned => net drop <= 3.
    assert!(
        state.retry().len() >= before_len + 1 - 4,
        "pruning must be bounded per command (DEFAULT_MAX_PRUNE_PER_COMMAND={DEFAULT_MAX_PRUNE_PER_COMMAND})"
    );

    // Floor persistence across durable store reopen.
    let disk = sim_disk(41);
    let domain_cfg = ControlDomainConfig {
        identity: ControlIdentity::new(id(0xAA, 1), 1, 1, ctl_group),
        retry: RetryConfig {
            window_ns: DEFAULT_RETRY_WINDOW_NS,
            max_entries: 4,
            max_prune_per_command: 4,
        },
        cut: ControlCutPolicy::default(),
        segment_bytes: 1024 * 1024,
        initial_layout: None,
    };
    let mut dom =
        ControlDomain::create(disk, Path::new("ctl"), domain_cfg.clone()).expect("create");
    for seq in 1..=8u64 {
        let cmd = book_cmd(
            id(0x31, seq),
            org,
            id(0x02, seq),
            b"x".to_vec(),
            Precondition::None,
            1_000,
        );
        dom.commit_command(cmd, 1_000, 1).expect("commit");
    }
    let floor_before = dom.state().retry().exclusion_floor();
    assert!(floor_before >= 4);
    let disk = dom.into_disk().expect("into_disk");
    let (mut reopened, _) =
        ControlDomain::open_existing(disk, Path::new("ctl"), domain_cfg).expect("reopen");
    assert_eq!(reopened.state().retry().exclusion_floor(), floor_before);
    let stale_after_reopen = ControlEntry {
        admission_seq: 1,
        admitted_at_ns: 999_999,
        term: 1,
        index: reopened.state().applied_index() + 1,
        command: book_cmd(
            id(0x31, 1),
            org,
            id(0x02, 1),
            b"x".to_vec(),
            Precondition::None,
            999_999,
        ),
    };
    let (out, _) = reopened
        .commit_entry(stale_after_reopen)
        .expect("commit stale");
    assert_eq!(out.fault().map(|f| f.code()), Some(Code::Stale));
}

// obligation: O102-1, C05-18
#[test]
fn instance_scope_and_login_commands_are_not_stale_because_of_unrelated_commits() {
    let ctl_group = id(0xC0, 3);
    let org = id(0x01, 3);
    let principal = id(0x05, 1);
    let session = id(0x06, 1);
    let mut state = ControlState::new(ctl_group, RetryConfig::default());

    // Seed an instance record and a login record at version 1.
    let seed_inst = ControlEntry {
        admission_seq: 1,
        admitted_at_ns: 1_000,
        term: 1,
        index: 1,
        command: Command {
            id: id(0x40, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::InstanceAdmin,
            precondition: Precondition::Version(
                RecordKey::InstanceRecord {
                    key: "site.banner".into(),
                },
                0,
            ),
            body: Body::PutInstanceRecord {
                key: "site.banner".into(),
                value: b"hello".to_vec(),
            },
        },
    };
    assert!(matches!(
        apply_entry(&mut state, &seed_inst).0,
        Outcome::Applied(_)
    ));

    let seed_login = ControlEntry {
        admission_seq: 2,
        admitted_at_ns: 1_001,
        term: 1,
        index: 2,
        command: Command {
            id: id(0x40, 2),
            issued_at_ns: 1_001,
            scope: CommandScope::LoginScoped { principal },
            precondition: Precondition::Version(
                RecordKey::LoginSession {
                    principal,
                    session_id: session,
                },
                0,
            ),
            body: Body::RecordLogin {
                principal,
                session_id: session,
                expires_at_ns: 9_000_000,
                state_tag: 1,
            },
        },
    };
    assert!(matches!(
        apply_entry(&mut state, &seed_login).0,
        Outcome::Applied(_)
    ));

    // Perform 50 unrelated commits advancing global revision from 2 to 52.
    for i in 1..=50u64 {
        let e = ControlEntry {
            admission_seq: 2 + i,
            admitted_at_ns: 2_000 + i as i64,
            term: 1,
            index: 2 + i,
            command: book_cmd(
                id(0x41, i),
                org,
                id(0x02, i),
                b"unrelated".to_vec(),
                Precondition::None,
                2_000,
            ),
        };
        assert!(matches!(apply_entry(&mut state, &e).0, Outcome::Applied(_)));
    }
    assert_eq!(state.revision(), 52);

    // Instance-scope and login commands carrying preconditions ONLY on the records they read STILL SUCCEED!
    let inst_update = Command {
        id: id(0x40, 100),
        issued_at_ns: 3_000,
        scope: CommandScope::InstanceAdmin,
        precondition: Precondition::Records(vec![(
            RecordKey::InstanceRecord {
                key: "site.banner".into(),
            },
            1,
        )]),
        body: Body::PutInstanceRecord {
            key: "site.banner".into(),
            value: b"updated".to_vec(),
        },
    };
    let login_update = Command {
        id: id(0x40, 101),
        issued_at_ns: 3_001,
        scope: CommandScope::LoginScoped { principal },
        precondition: Precondition::Records(vec![(
            RecordKey::LoginSession {
                principal,
                session_id: session,
            },
            1,
        )]),
        body: Body::RecordLogin {
            principal,
            session_id: session,
            expires_at_ns: 18_000_000,
            state_tag: 2,
        },
    };

    // Simulate proposal race loss under fairness scheduler: re-judging against current state succeeds because read records didn't change.
    let mut fairness = WriterFairnessScheduler::new(FairnessConfig::default());
    fairness.enqueue(inst_update.clone(), 0);
    assert!(fairness.rejudge_after_drop(&inst_update.id, &state).is_ok());

    let e_inst = ControlEntry {
        admission_seq: 53,
        admitted_at_ns: 3_000,
        term: 1,
        index: 53,
        command: inst_update,
    };
    let e_login = ControlEntry {
        admission_seq: 54,
        admitted_at_ns: 3_001,
        term: 1,
        index: 54,
        command: login_update,
    };
    assert!(matches!(
        apply_entry(&mut state, &e_inst).0,
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_entry(&mut state, &e_login).0,
        Outcome::Applied(_)
    ));

    // Instance-scope and login commands MUST refuse Precondition::Global (O102-1).
    let bad_global_inst = Command {
        id: id(0x40, 102),
        issued_at_ns: 3_002,
        scope: CommandScope::InstanceAdmin,
        precondition: Precondition::Global(54),
        body: Body::PutInstanceRecord {
            key: "site.banner".into(),
            value: b"bad".to_vec(),
        },
    };
    assert_eq!(
        bad_global_inst.validate_shape(),
        Err(CommandError::GlobalPreconditionForbidden)
    );

    // C05-18: if a record the command actually read CHANGED while dropped, re-judging returns Conflict immediately.
    let racing_inst = Command {
        id: id(0x40, 103),
        issued_at_ns: 3_003,
        scope: CommandScope::InstanceAdmin,
        precondition: Precondition::Version(
            RecordKey::InstanceRecord {
                key: "site.banner".into(),
            },
            1,
        ), // already 2!
        body: Body::PutInstanceRecord {
            key: "site.banner".into(),
            value: b"stale-view".to_vec(),
        },
    };
    fairness.enqueue(racing_inst.clone(), 1);
    let rejudge = fairness.rejudge_after_drop(&racing_inst.id, &state);
    assert_eq!(rejudge, Err(Cause::Conflict));
}

// obligation: C05-20
#[test]
fn layout_intent_commands_enforce_closed_scopes_idempotency_preconditions_and_never_replicate_local_paths()
 {
    let ctl_group = id(0xC0, 4);
    let layout = LayoutTable::bootstrap(three_nodes()).expect("bootstrap");
    let mut state = ControlState::with_layout(ctl_group, RetryConfig::default(), layout);

    // 1. AddNode with a valid 4th node in a 4th failure domain succeeds, touching only Node(4).
    let add_cmd = Command {
        id: id(0x50, 1),
        issued_at_ns: 1_000,
        scope: CommandScope::ClusterLayout,
        precondition: Precondition::Version(RecordKey::Node { node_id: 4 }, 0),
        body: Body::AddNode(NodeRecord::new(4, 1, "az-d", "nvme-node-4")),
    };
    let (out, _, _) = apply_entry(
        &mut state,
        &ControlEntry {
            admission_seq: 1,
            admitted_at_ns: 1_000,
            term: 1,
            index: 1,
            command: add_cmd.clone(),
        },
    );
    let add_res = match out {
        Outcome::Applied(r) => r,
        other => panic!("expected Applied for AddNode, got {other:?}"),
    };
    assert!(state.layout().table().nodes().contains_key(&4));

    // Command-ID idempotency on AddNode returns identical original result.
    let (dup, _, _) = apply_entry(
        &mut state,
        &ControlEntry {
            admission_seq: 2,
            admitted_at_ns: 1_001,
            term: 1,
            index: 2,
            command: add_cmd,
        },
    );
    assert_eq!(dup, Outcome::Applied(add_res));

    // 2. SetLayout changes placement intent DISTINCT from applied Raft membership.
    let slot0 = GroupKind::Slot(RouteSlot::new(0).expect("slot 0"));
    let applied_before = state
        .layout()
        .table()
        .group(slot0)
        .unwrap()
        .applied_voters
        .clone();
    let set_layout_cmd = Command {
        id: id(0x50, 2),
        issued_at_ns: 1_002,
        scope: CommandScope::ClusterLayout,
        precondition: Precondition::Version(RecordKey::GroupLayout { group: slot0 }, 0),
        body: Body::SetLayout {
            group: slot0,
            voters: vec![1, 2, 4],
        },
    };
    assert!(matches!(
        apply_entry(
            &mut state,
            &ControlEntry {
                admission_seq: 3,
                admitted_at_ns: 1_002,
                term: 1,
                index: 3,
                command: set_layout_cmd
            }
        )
        .0,
        Outcome::Applied(_)
    ));
    let gl = state.layout().table().group(slot0).unwrap();
    assert_eq!(gl.intent_voters, vec![1, 2, 4]);
    assert_eq!(
        gl.applied_voters, applied_before,
        "SetLayout updates intent only, never applied Raft membership"
    );

    // 3. ReplaceNode advances node incarnation and storage identity cleanly.
    let replace_cmd = Command {
        id: id(0x50, 3),
        issued_at_ns: 1_003,
        scope: CommandScope::ClusterLayout,
        precondition: Precondition::Version(RecordKey::Node { node_id: 4 }, 1),
        body: Body::ReplaceNode {
            node_id: 4,
            new_incarnation: 2,
            storage_identity: "nvme-node-4-gen2".into(),
            failure_domain: "az-d".into(),
        },
    };
    assert!(matches!(
        apply_entry(
            &mut state,
            &ControlEntry {
                admission_seq: 4,
                admitted_at_ns: 1_003,
                term: 1,
                index: 4,
                command: replace_cmd
            }
        )
        .0,
        Outcome::Applied(_)
    ));
    assert_eq!(state.layout().table().nodes()[&4].incarnation, 2);

    // 4. RemoveNode refuses while node 4 is referenced by slot0's intent_voters, then succeeds once moved off.
    let remove_busy = Command {
        id: id(0x50, 4),
        issued_at_ns: 1_004,
        scope: CommandScope::ClusterLayout,
        precondition: Precondition::Version(RecordKey::Node { node_id: 4 }, 2),
        body: Body::RemoveNode { node_id: 4 },
    };
    assert!(matches!(
        apply_entry(
            &mut state,
            &ControlEntry {
                admission_seq: 5,
                admitted_at_ns: 1_004,
                term: 1,
                index: 5,
                command: remove_busy
            }
        )
        .0,
        Outcome::AppliedRejected(_)
    ));

    let restore_slot0 = Command {
        id: id(0x50, 5),
        issued_at_ns: 1_005,
        scope: CommandScope::ClusterLayout,
        precondition: Precondition::Version(RecordKey::GroupLayout { group: slot0 }, 1),
        body: Body::SetLayout {
            group: slot0,
            voters: vec![1, 2, 3],
        },
    };
    assert!(matches!(
        apply_entry(
            &mut state,
            &ControlEntry {
                admission_seq: 6,
                admitted_at_ns: 1_005,
                term: 1,
                index: 6,
                command: restore_slot0
            }
        )
        .0,
        Outcome::Applied(_)
    ));
    let remove_ok = Command {
        id: id(0x50, 6),
        issued_at_ns: 1_006,
        scope: CommandScope::ClusterLayout,
        precondition: Precondition::Version(RecordKey::Node { node_id: 4 }, 2),
        body: Body::RemoveNode { node_id: 4 },
    };
    assert!(matches!(
        apply_entry(
            &mut state,
            &ControlEntry {
                admission_seq: 7,
                admitted_at_ns: 1_006,
                term: 1,
                index: 7,
                command: remove_ok
            }
        )
        .0,
        Outcome::Applied(_)
    ));
    assert!(!state.layout().table().nodes().contains_key(&4));

    // 5. Wrong scope (non-ClusterLayout) and node-local filesystem paths are refused!
    let wrong_scope = Command {
        id: id(0x50, 7),
        issued_at_ns: 1_007,
        scope: CommandScope::OrgScoped { org: id(0x01, 1) },
        precondition: Precondition::None,
        body: Body::AddNode(NodeRecord::new(5, 1, "az-e", "nvme-node-5")),
    };
    assert!(wrong_scope.validate_shape().is_err());

    let local_path_cmd = Command {
        id: id(0x50, 8),
        issued_at_ns: 1_008,
        scope: CommandScope::ClusterLayout,
        precondition: Precondition::None,
        body: Body::AddNode(NodeRecord::new(
            5,
            1,
            "az-e",
            "/var/lib/soundpost/gen-0001/meta.redb",
        )),
    };
    assert!(matches!(
        local_path_cmd.validate_shape(),
        Err(CommandError::LocalPathForbidden(_))
    ));
}

// obligation: I-ctl-4
#[test]
fn retry_table_retains_compact_metadata_without_command_payloads_across_cuts_and_erasure() {
    let ctl_group = id(0xC0, 5);
    let org = id(0x01, 5);
    let disk = sim_disk(55);
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(id(0xAA, 5), 1, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy {
            max_tail_commands: 20,
            max_tail_bytes: 64 * 1024,
        },
        segment_bytes: 1024 * 1024,
        initial_layout: None,
    };
    let mut dom = ControlDomain::create(disk, Path::new("ctl"), cfg.clone()).expect("create");

    // Commit 100 book writes each carrying a 1 KiB payload (100 KiB of historical payload bytes),
    // then delete every book record (simulating erasure/removal) and cut.
    let big_payload = vec![0xABu8; 1024];
    let mut first_cmd = None;
    let mut first_result = None;
    for i in 1..=100u64 {
        let cmd = book_cmd(
            id(0x60, i),
            org,
            id(0x02, i),
            big_payload.clone(),
            Precondition::None,
            1_000 + i as i64,
        );
        let (out, _) = dom
            .commit_command(cmd.clone(), 1_000 + i as i64, 1)
            .expect("put");
        if i == 1 {
            first_cmd = Some(cmd);
            first_result = Some(out);
        }
        let del = Command {
            id: id(0x61, i),
            issued_at_ns: 2_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::DeleteBookRecord {
                org,
                book_id: id(0x02, i),
            },
        };
        dom.commit_command(del, 2_000 + i as i64, 1).expect("del");
    }
    dom.cut_now().expect("cut");

    // Snapshot must be compact: 0 live books + 200 tiny retry metadata records << 100 KiB historical payloads!
    let snap = build_control_snapshot(id(0xAA, 5), 1, dom.state(), CONTROL_SNAPSHOT_CHUNK_TARGET)
        .expect("snap");
    let total_snap_bytes: usize = snap.chunks.iter().map(|c| c.payload.len()).sum();
    assert!(
        total_snap_bytes < 40 * 1024,
        "snapshot bloated with historical payloads: {total_snap_bytes} bytes for 0 live books + 200 retry entries"
    );

    // Every single retry record encoded length is tiny (no 1 KiB payload stored).
    let rec = dom
        .state()
        .retry()
        .get(&id(0x60, 1))
        .expect("retry present");
    assert!(
        rec.encode().len() <= 200,
        "retry record must not carry command payload: {} bytes",
        rec.encode().len()
    );

    // Reopen after cut and retry first_cmd: returns exact original outcome without resurrecting deleted book!
    let disk = dom.into_disk().expect("into_disk");
    let (mut reopened, _) =
        ControlDomain::open_existing(disk, Path::new("ctl"), cfg).expect("reopen");
    let (retry_out, _) = reopened
        .commit_command(first_cmd.unwrap(), 9_000, 1)
        .expect("retry after cut");
    assert_eq!(retry_out, first_result.unwrap());
    assert!(
        reopened.state().books().get(org, id(0x02, 1)).is_none(),
        "retry must return original outcome without resurrecting deleted record"
    );
}

#[test]
fn writer_fairness_preserves_ticket_when_reserved_proposal_is_dropped_again() {
    let ctl_group = id(0xC0, 6);
    let org = id(0x01, 6);
    let state = ControlState::new(ctl_group, RetryConfig::default());
    let mut sched = WriterFairnessScheduler::new(FairnessConfig {
        escalation_drops: 1,
        duty_window: 4,
        duty_cap_reserved: 1,
        max_reserved_waiters: 8,
    });
    let cmd = book_cmd(
        id(0x66, 1),
        org,
        id(0x02, 1),
        b"fair".to_vec(),
        Precondition::Version(
            RecordKey::Book {
                org,
                book_id: id(0x02, 1),
            },
            0,
        ),
        1_000,
    );
    sched.enqueue(cmd.clone(), 0);
    assert_eq!(sched.rejudge_after_drop(&cmd.id, &state), Ok(1));
    let admitted = sched
        .next_admitted_reserved(&state)
        .expect("reserved turn granted");
    assert_eq!(admitted.id, cmd.id);

    // Suppose that reserved proposal is ALSO dropped (e.g. leader step-down) before commit!
    // Re-judging must still find the ticket and re-queue it rather than returning NotFound!
    assert_eq!(sched.rejudge_after_drop(&cmd.id, &state), Ok(2));
    assert_eq!(sched.reserved_len(), 1);
    sched.mark_completed(&cmd.id);
    assert_eq!(sched.reserved_len(), 0);
}

#[test]
fn command_validate_shape_and_codec_enforce_all_bounds_symmetrically() {
    let oversized_label = "a".repeat(sp_control::command::MAX_NODE_LABEL_BYTES + 1);
    let bad_node = Command {
        id: id(0x67, 1),
        issued_at_ns: 1_000,
        scope: CommandScope::ClusterLayout,
        precondition: Precondition::None,
        body: Body::AddNode(NodeRecord::new(9, 1, oversized_label, "disk-9")),
    };
    assert!(
        bad_node.encode().is_err(),
        "Command::encode must reject oversized failure_domain symmetrically with decode"
    );

    let too_many_pre = Command {
        id: id(0x67, 2),
        issued_at_ns: 1_000,
        scope: CommandScope::InstanceAdmin,
        precondition: Precondition::Records(
            (0..=sp_control::command::MAX_PRECONDITION_RECORDS)
                .map(|i| {
                    (
                        RecordKey::InstanceRecord {
                            key: format!("k{i}"),
                        },
                        0,
                    )
                })
                .collect(),
        ),
        body: Body::PutInstanceRecord {
            key: "ok".into(),
            value: b"v".to_vec(),
        },
    };
    assert!(
        too_many_pre.validate_shape().is_err(),
        "validate_shape must enforce MAX_PRECONDITION_RECORDS"
    );

    let empty_pre_key = Command {
        id: id(0x67, 3),
        issued_at_ns: 1_000,
        scope: CommandScope::InstanceAdmin,
        precondition: Precondition::Version(RecordKey::InstanceRecord { key: String::new() }, 0),
        body: Body::PutInstanceRecord {
            key: "ok".into(),
            value: b"v".to_vec(),
        },
    };
    assert!(
        empty_pre_key.validate_shape().is_err(),
        "validate_shape must reject empty instance_key in precondition"
    );
}
