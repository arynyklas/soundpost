//! Committing a deny that is already in force is a no-op that answers with the original cursor (Task 1.8b, Go scenario
//! inventory G8; row `D12-14`; contract C12: the barrier saga retries).

mod group_support;
mod read_support;

use group_support::*;
use read_support::*;
use sp_model::{Outcome, Signal};
use sp_storage::deny::{DeletePredicate, DenyCursor};

fn committed(outcome: Outcome<DenyCursor>) -> DenyCursor {
    match outcome {
        Outcome::Applied(done) => done,
        other => panic!("the deny was answered {other:?}"),
    }
}

// obligation: D12-14 kind=production
#[test]
fn committing_a_deny_already_in_force_is_idempotent() {
    let rig = Rig::new(1301);
    let t = Tenant::new();
    let s = slot(30);
    let predicates = [
        DeletePredicate::Project {
            project: project_id(7),
        },
        DeletePredicate::Range {
            project: t.project,
            signal: Signal::Metric,
            start_ns: 1_000,
            end_ns: 2_000,
        },
    ];
    let engine = rig.open(&[30], limits(), 1);
    put(&engine, &t, s, 1, 0, 10, 1);

    let first = committed(engine.deny(&ctx(), &admin(&t, 2), &predicates));
    assert_eq!(first.fences.len(), 1);
    let in_force = engine.deny_set(s).expect("an open slot");
    assert_eq!(in_force.org_epoch(t.org), Some(2));

    // a retry, a periodic checkpoint: the same deny under the same capability. Nothing advances, nothing is rejected that
    // the first commit admitted, and the answer is the original one.
    put(&engine, &t, s, 2, 0, 20, 2);
    let again = committed(engine.deny(&ctx(), &admin(&t, 2), &predicates));
    assert_eq!(again, first, "the original cursor, not a new fence");
    let after = engine.deny_set(s).expect("an open slot");
    assert_eq!(*after, *in_force, "the set in force is unchanged");
    assert_eq!(
        after.org_epoch(t.org),
        Some(2),
        "the policy epoch did not advance"
    );
    put(&engine, &t, s, 3, 0, 30, 3);
    let mut scan = engine
        .scan(&ctx(), &t.scope_at(2), everything(&t))
        .expect("a scan");
    let kept = drain(&mut scan).expect("the rows");
    assert_eq!(
        values_of(&kept),
        vec![1, 2, 3],
        "nothing the first commit admitted is rejected"
    );

    // and after a restart the original cursor is still the answer
    engine.close().expect("close");
    let engine = rig.open(&[30], limits(), 2);
    let restarted = committed(engine.deny(&ctx(), &admin(&t, 2), &predicates));
    assert_eq!(restarted, first, "the original cursor survives a restart");
    assert_eq!(
        *engine.deny_set(s).expect("an open slot"),
        *in_force,
        "the set in force survives a restart unchanged"
    );

    // a deny under a newer capability is a new fence: it advances the epoch and has a cursor of its own
    let newer = committed(engine.deny(&ctx(), &admin(&t, 3), &predicates));
    assert_ne!(newer.fences, first.fences);
    assert!(newer.fences[0].index > first.fences[0].index);
    assert_eq!(
        engine.deny_set(s).expect("an open slot").org_epoch(t.org),
        Some(3)
    );
    // a deny of something not in force yet is a new fence too
    let other = committed(engine.deny(
        &ctx(),
        &admin(&t, 3),
        &[DeletePredicate::Project {
            project: project_id(8),
        }],
    ));
    assert!(other.fences[0].index > newer.fences[0].index);
    engine.close().ok();
}
