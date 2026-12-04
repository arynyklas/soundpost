//! The node is unready while any of its write domains is latched (Task 1.8b, Go scenario inventory G11; controller
//! ruling R-27; design section 7.1: a failed fsync "marks the node unready").

mod group_support;
mod read_support;

use std::path::Path;

use group_support::*;
use read_support::*;
use sp_model::{Code, Outcome};
use sp_storage::engine::{DomainName, Readiness, UnreadyReason};

// obligation: D7.1-13 kind=production
#[test]
fn a_latched_domain_makes_the_node_unready_and_the_other_groups_keep_serving() {
    let rig = Rig::new(1201);
    let t = Tenant::new();
    let (s1, s2) = (slot(30), slot(31));
    let engine = rig.open(&[30, 31], limits(), 1);
    assert_eq!(engine.readiness(), Readiness::Ready);
    let c1 = put(&engine, &t, s1, 1, 0, 10, 1);
    put(&engine, &t, s2, 2, 0, 20, 2);
    assert_eq!(
        engine.readiness(),
        Readiness::Ready,
        "healthy domains: ready"
    );

    // the WAL of group 31 fails its next sync: no ACK, and whether the entry is durable is not known
    rig.disk
        .with(|d| d.fail_next_sync_data(Path::new("data/g31/wal/seg-00000000000000000000")))
        .expect("arming the failure");
    match engine.append(&ctx(), &t.scope(), &one(&t, s2, 3, 0, 30, 3)) {
        Outcome::Ambiguous(fault) => assert!(fault.latched(), "{fault:?}"),
        other => panic!("a failed fsync was answered {other:?}"),
    }

    // the node says so, explicitly and typed, and names the domain
    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: vec![DomainName::slot(s2)],
            reason: UnreadyReason::Latched,
        }
    );
    // the latched domain refuses its operations: no ACK, whatever is asked
    match engine.append(&ctx(), &t.scope(), &one(&t, s2, 4, 0, 40, 4)) {
        Outcome::NotCommitted(fault) => assert!(fault.latched(), "{fault:?}"),
        other => panic!("a latched domain answered {other:?}"),
    }
    // every other group keeps serving: appends are acknowledged and their receipts read back
    let c5 = put(&engine, &t, s1, 5, 0, 50, 5);
    assert!(c5.index > c1.index);
    let got = engine
        .lookup_receipt(&ctx(), &t.scope(), &request(&t, &one(&t, s1, 5, 0, 50, 5)))
        .expect("the receipt of the healthy group");
    assert_eq!(got.cursor, c5);
    // a scan spans every group, so it answers the typed fault of the latched one and never a result without its rows
    match engine.scan(&ctx(), &t.scope(), everything(&t)) {
        Err(fault) => assert!(
            fault.code() == Code::Unavailable && !fault.retryable(),
            "{fault:?}"
        ),
        Ok(_) => panic!("a scan over a latched group answered"),
    }
    // the state stays until the domain is recovered (a restart): it is never silently cleared
    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: vec![DomainName::slot(s2)],
            reason: UnreadyReason::Latched,
        }
    );
    engine.close().ok();
    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: Vec::new(),
            reason: UnreadyReason::Closing,
        },
        "a closed engine is not ready"
    );
}

// Readiness never lags a latch: the moment a caller is told its operation failed because the group latched, the node
// says it is unready, whichever member of the domain failed (the WAL's sync, the metadata commit), because the flag the
// readiness reads is set in the very step that latches the group, before any reply is released (review of Task 1.8b,
// finding 1).
// obligation: D7.1-13 kind=production
#[test]
fn readiness_is_unready_the_moment_a_caller_is_told_the_group_latched() {
    for (seed, member) in [
        (1202, "data/g31/wal/seg-00000000000000000000"),
        (1203, "data/g31/meta/meta.redb"),
    ] {
        let rig = Rig::new(seed);
        let t = Tenant::new();
        let (s1, s2) = (slot(30), slot(31));
        let engine = rig.open(&[30, 31], limits(), 1);
        put(&engine, &t, s1, 1, 0, 10, 1);
        put(&engine, &t, s2, 2, 0, 20, 2);
        assert_eq!(engine.readiness(), Readiness::Ready);
        rig.disk
            .with(|d| d.fail_next_sync_data(Path::new(member)))
            .expect("arming the failure");
        for no in 3..40 {
            match engine.append(&ctx(), &t.scope(), &one(&t, s2, no, 0, 10 * no as i64, no)) {
                Outcome::Applied(_) => continue,
                Outcome::Ambiguous(fault) => {
                    assert!(fault.latched(), "{member}: {fault:?}");
                    // the caller has the refusal in hand: the node is already unready, naming the domain
                    assert_eq!(
                        engine.readiness(),
                        Readiness::Unready {
                            domains: vec![DomainName::slot(s2)],
                            reason: UnreadyReason::Latched,
                        },
                        "{member}: readiness lagged the latch"
                    );
                    break;
                }
                other => panic!("{member}: {other:?}"),
            }
        }
        assert_ne!(engine.readiness(), Readiness::Ready, "{member}");
        engine.close().ok();
    }
}
