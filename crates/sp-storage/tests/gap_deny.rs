//! Committing a deny that is already in force is a no-op that answers with the original cursor (Task 1.8b, Go scenario
//! inventory G8; row `D12-14`; contract C12: the barrier saga retries).

mod group_support;
mod read_support;

use group_support::*;
use read_support::*;
use sp_model::{Outcome, Signal};
use sp_storage::deny::{DeletePredicate, DenyCursor};

fn put_at(
    engine: &E,
    t: &Tenant,
    s: sp_model::RouteSlot,
    epoch: u64,
    no: u64,
    time_ns: i64,
    value: u64,
) {
    let mut b = one(t, s, no, 0, time_ns, value);
    b.policy_epoch = epoch;
    applied(engine.append(&ctx(), &t.scope_at(epoch), &b));
}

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
    put_at(&engine, &t, s, 2, 2, 20, 2);
    let again = committed(engine.deny(&ctx(), &admin(&t, 2), &predicates));
    assert_eq!(again, first, "the original cursor, not a new fence");
    let after = engine.deny_set(s).expect("an open slot");
    assert_eq!(*after, *in_force, "the set in force is unchanged");
    assert_eq!(
        after.org_epoch(t.org),
        Some(2),
        "the policy epoch did not advance"
    );
    put_at(&engine, &t, s, 2, 3, 30, 3);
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

fn range(project: sp_model::Id, start_ns: i64, end_ns: i64) -> DeletePredicate {
    DeletePredicate::Range {
        project,
        signal: Signal::Metric,
        start_ns,
        end_ns,
    }
}

// A retried deny gets the cursor of its own original commit, found by what the deny is (its predicates and epoch) and
// never the current cut of the group: after an intervening append, after a wider deny that came later, for a deny that
// ranges jointly cover, for a newer capability, after an unrelated advance of the organization's epoch, and after a
// restart (review of Task 1.8b, finding 4).
// obligation: D12-14 kind=production
#[test]
fn a_retried_deny_gets_the_cursor_of_its_own_original_commit() {
    let rig = Rig::new(1302);
    let t = Tenant::new();
    let s = slot(30);
    let p = t.project;
    let engine = rig.open(&[30], limits(), 1);
    put(&engine, &t, s, 1, 0, 5_000_000, 1);
    let deny = |epoch: u64, predicates: &[DeletePredicate]| {
        committed(engine.deny(&ctx(), &admin(&t, epoch), predicates))
    };
    let (a, b) = (range(p, 100, 200), range(p, 0, 1_000));
    let first_a = deny(2, &[a]);
    put_at(&engine, &t, s, 2, 2, 5_000_001, 2);
    let first_b = deny(2, &[b]);
    assert!(first_b.fences[0].index > first_a.fences[0].index);
    // retry of the narrow range after the wider one: its own original cursor, not the wider fence's and not the cut
    put_at(&engine, &t, s, 2, 3, 5_000_002, 3);
    assert_eq!(deny(2, &[a]), first_a);
    assert_eq!(deny(2, &[b]), first_b);
    // a range a denied range already contains is in force: answered with the earliest fence that contains it
    let inside = deny(2, &[range(p, 120, 150)]);
    assert_eq!(inside.fences, first_a.fences);
    // two adjacent ranges together cover a third: in force, answered with the earliest of them
    let (d1, d2) = (
        deny(2, &[range(p, 2_000, 3_000)]),
        deny(2, &[range(p, 3_000, 4_000)]),
    );
    assert!(d2.fences[0].index > d1.fences[0].index);
    assert_eq!(deny(2, &[range(p, 2_500, 3_500)]).fences, d1.fences);
    // a project retired later, at the same epoch, covers a range denied before: the range's retry still gets its own
    // original cursor, not the retirement's
    let q = project_id(11);
    let range_q = range(q, 100, 200);
    let first_q = deny(2, &[range_q]);
    let retired_q = deny(2, &[DeletePredicate::Project { project: q }]);
    assert!(retired_q.fences[0].index > first_q.fences[0].index);
    assert_eq!(deny(2, &[range_q]), first_q);
    assert_eq!(
        deny(2, &[DeletePredicate::Project { project: q }]),
        retired_q
    );
    // a newer capability is a new fence, of its own cursor, whatever covers the range at the older epoch
    let newer = deny(3, &[a]);
    assert!(newer.fences[0].index > d2.fences[0].index);
    put_at(&engine, &t, s, 3, 4, 5_000_003, 4);
    assert_eq!(deny(3, &[a]), newer);
    // an unrelated advance of the organization's epoch does not make a newer-capability deny look in force
    deny(
        4,
        &[DeletePredicate::Project {
            project: project_id(9),
        }],
    );
    let fresh = deny(3, &[range(p, 5_000, 6_000)]);
    assert!(fresh.fences[0].index > newer.fences[0].index);
    assert_eq!(deny(3, &[a]), newer);
    assert_eq!(deny(3, &[range(p, 5_000, 6_000)]), fresh);

    // after a restart every answer is the same
    engine.close().expect("close");
    let engine = rig.open(&[30], limits(), 2);
    let deny = |epoch: u64, predicates: &[DeletePredicate]| {
        committed(engine.deny(&ctx(), &admin(&t, epoch), predicates))
    };
    assert_eq!(deny(2, &[a]), first_a);
    assert_eq!(deny(2, &[b]), first_b);
    assert_eq!(deny(2, &[range(p, 120, 150)]).fences, first_a.fences);
    assert_eq!(deny(2, &[range(p, 2_500, 3_500)]).fences, d1.fences);
    assert_eq!(deny(2, &[range_q]), first_q);
    assert_eq!(
        deny(2, &[DeletePredicate::Project { project: q }]),
        retired_q
    );
    assert_eq!(deny(3, &[a]), newer);
    assert_eq!(deny(3, &[range(p, 5_000, 6_000)]), fresh);
    engine.close().ok();
}
