//! PR-5 control applied-watermark authority view: immutable cell without wall-clock or heartbeat
//! contact time, empty on restart/install, immediate hiding on closing epoch (`plan2` Task 2.17).
//!
//! Covers obligation `D4-8` (`production test` + `sim` suite `control-sim`).

use sp_control::apply::apply_entry;
use sp_control::authority::{AuthorityPublisher, ReleaseCheck};
use sp_control::command::{Body, Command, CommandScope, ControlEntry, Precondition};
use sp_control::retry::RetryConfig;
use sp_control::sim_suite::{CONTROL_SIM_SUITE, run_authority_lifecycle_sim};
use sp_control::state::ControlState;
use sp_model::{Code, Id, Outcome};
use sp_sim::{Suite, sim};

fn id(tag: u8, n: u64) -> Id {
    let mut b = [0u8; 16];
    b[0] = tag;
    b[8..16].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(b).expect("nonzero id")
}

// obligation: D4-8
#[test]
fn a_release_check_refuses_stale_when_the_control_view_watermark_is_behind_or_unpublished() {
    let ctl_group = id(0xC0, 50);
    let org = id(0x01, 50);
    let project = id(0x02, 50);

    let publisher = AuthorityPublisher::new();
    let req = ReleaseCheck {
        required_control_index: 1,
        required_term: 1,
        org,
        project,
        scope_policy_epoch: 1,
    };

    // 1. Starts empty (unpublished) and refuses retryable `stale`.
    let err = publisher
        .check_release(&req)
        .expect_err("unpublished must refuse");
    assert_eq!(err.code(), Code::Stale);
    assert!(err.retryable());

    // 2. Publish applied_index = 1, term = 1, org policy epoch = 1.
    let mut state = ControlState::new(ctl_group, RetryConfig::default());
    let e1 = ControlEntry {
        admission_seq: 1,
        admitted_at_ns: 1_000,
        term: 1,
        index: 1,
        command: Command {
            id: id(0xB0, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::AdvancePolicyEpoch { org, new_epoch: 1 },
        },
    };
    assert!(matches!(
        apply_entry(&mut state, &e1).0,
        Outcome::Applied(_)
    ));
    publisher.publish_from_state(&state);

    // Check at index 1 passes (also mirrored into sp_storage::view::AuthorityCell!).
    assert!(publisher.check_release(&req).is_ok());
    assert!(
        publisher
            .storage_cell()
            .check_release(1, org, project, 1)
            .is_ok()
    );

    // Check requiring control_index = 2 refuses retryable `stale`.
    let behind_req = ReleaseCheck {
        required_control_index: 2,
        ..req
    };
    let err_behind = publisher
        .check_release(&behind_req)
        .expect_err("behind must refuse stale");
    assert_eq!(err_behind.code(), Code::Stale);
    assert!(err_behind.retryable());

    // 3. Closing epoch hides affected reads AT ONCE without waiting for physical cleanup.
    let e2 = ControlEntry {
        admission_seq: 2,
        admitted_at_ns: 2_000,
        term: 1,
        index: 2,
        command: Command {
            id: id(0xB0, 2),
            issued_at_ns: 2_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::SetClosingProject {
                org,
                project,
                closing: true,
            },
        },
    };
    assert!(matches!(
        apply_entry(&mut state, &e2).0,
        Outcome::Applied(_)
    ));
    publisher.publish_from_state(&state);

    let err_closing = publisher
        .check_release(&behind_req)
        .expect_err("closing project must hide reads");
    assert_eq!(err_closing.code(), Code::Forbidden);
    // An unaffected project in the same org still passes!
    let other_proj = ReleaseCheck {
        project: id(0x02, 99),
        ..behind_req
    };
    assert!(publisher.check_release(&other_proj).is_ok());

    // 4. Restart or snapshot install clears the cell back to unpublished (`stale`).
    publisher.on_restart();
    let err_restart = publisher
        .check_release(&other_proj)
        .expect_err("restart must clear cell");
    assert_eq!(err_restart.code(), Code::Stale);
    assert!(err_restart.retryable());

    publisher.publish_from_state(&state);
    assert!(publisher.check_release(&other_proj).is_ok());
    publisher.on_snapshot_install();
    let err_install = publisher
        .check_release(&other_proj)
        .expect_err("install must clear cell");
    assert_eq!(err_install.code(), Code::Stale);
    assert!(err_install.retryable());
}

// obligation: D4-8
#[test]
fn a_fresh_heartbeat_does_not_refresh_a_stale_policy_image() {
    let ctl_group = id(0xC0, 51);
    let org = id(0x01, 51);
    let project = id(0x02, 51);

    let publisher = AuthorityPublisher::new();
    let req_idx1 = ReleaseCheck {
        required_control_index: 1,
        required_term: 1,
        org,
        project,
        scope_policy_epoch: 1,
    };

    // Fresh heartbeats on an unpublished cell NEVER publish or clear stale!
    for i in 1..=10u64 {
        publisher.on_heartbeat(1, i, 1_000_000 * i as i64);
    }
    assert!(publisher.current().is_none());
    let err = publisher
        .check_release(&req_idx1)
        .expect_err("heartbeats must not publish empty cell");
    assert_eq!(err.code(), Code::Stale);
    assert!(err.retryable());

    // Publish policy image at applied_index = 1, policy_epoch = 1.
    let mut state = ControlState::new(ctl_group, RetryConfig::default());
    let e1 = ControlEntry {
        admission_seq: 1,
        admitted_at_ns: 1_000,
        term: 1,
        index: 1,
        command: Command {
            id: id(0xB1, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::AdvancePolicyEpoch { org, new_epoch: 1 },
        },
    };
    assert!(matches!(
        apply_entry(&mut state, &e1).0,
        Outcome::Applied(_)
    ));
    publisher.publish_from_state(&state);

    // Operation requires control_index = 5 (image at 1 is stale).
    // Deliver 100 fresh leader heartbeats with newer terms and timestamps: watermark MUST NOT advance!
    let req_idx5 = ReleaseCheck {
        required_control_index: 5,
        ..req_idx1
    };
    for hb in 1..=100u64 {
        publisher.on_heartbeat(1, 5, 9_000_000_000 + hb as i64);
    }
    let wm = publisher.current().expect("published").view.watermark;
    assert_eq!(
        wm.applied_index, 1,
        "heartbeats must never advance applied_index"
    );
    assert_eq!(wm.term, 1, "heartbeats must never advance applied term");
    let err_stale = publisher
        .check_release(&req_idx5)
        .expect_err("fresh heartbeats must not refresh stale policy image");
    assert_eq!(err_stale.code(), Code::Stale);
    assert!(err_stale.retryable());
}

// obligation: D4-8 kind=sim suite=control-sim
#[test]
fn authority_view_publication_and_release_checks_under_restart_install_and_closing_epoch_sim() {
    let suite = Suite::new(CONTROL_SIM_SUITE, run_authority_lifecycle_sim);
    sim::evidence(&suite, 0..16);
}

#[test]
fn committed_tombstones_and_org_barriers_are_enforced_by_storage_authority_cell() {
    let ctl_group = id(0xC0, 52);
    let org = id(0x01, 52);
    let project = id(0x02, 52);
    let other_project = id(0x02, 53);

    let publisher = AuthorityPublisher::new();
    let mut state = ControlState::new(ctl_group, RetryConfig::default());

    // Record a project tombstone barrier at index 1.
    let e1 = ControlEntry {
        admission_seq: 1,
        admitted_at_ns: 1_000,
        term: 1,
        index: 1,
        command: Command {
            id: id(0xB2, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::RecordAuthorityBarrier {
                org,
                project: Some(project),
                barrier_epoch: 3,
                tombstone: true,
            },
        },
    };
    assert!(matches!(
        apply_entry(&mut state, &e1).0,
        Outcome::Applied(_)
    ));
    publisher.publish_from_state(&state);

    // Storage AuthorityCell MUST enforce the committed tombstone identically to AuthorityPublisher!
    assert_eq!(
        publisher.storage_cell().check_release(1, org, project, 3),
        Err(sp_model::Cause::Forbidden),
        "storage AuthorityCell must reject tombstoned project"
    );
    assert!(
        publisher
            .storage_cell()
            .check_release(1, org, other_project, 3)
            .is_ok(),
        "unaffected project remains readable"
    );

    // Record an org-wide non-tombstone barrier at epoch 5.
    let e2 = ControlEntry {
        admission_seq: 2,
        admitted_at_ns: 2_000,
        term: 1,
        index: 2,
        command: Command {
            id: id(0xB2, 2),
            issued_at_ns: 2_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::RecordAuthorityBarrier {
                org,
                project: None,
                barrier_epoch: 5,
                tombstone: false,
            },
        },
    };
    assert!(matches!(
        apply_entry(&mut state, &e2).0,
        Outcome::Applied(_)
    ));
    publisher.publish_from_state(&state);
    assert_eq!(
        publisher
            .storage_cell()
            .check_release(2, org, other_project, 4),
        Err(sp_model::Cause::Forbidden),
        "storage AuthorityCell must reject scope below org-wide barrier epoch"
    );
    assert!(
        publisher
            .storage_cell()
            .check_release(2, org, other_project, 5)
            .is_ok()
    );
}
