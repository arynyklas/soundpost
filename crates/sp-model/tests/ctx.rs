//! The operation context on the simulator's virtual clock: no test sleeps and none reads the machine's time.

use std::time::Duration;

use sp_model::{Code, Ctx};
use sp_sim::{Clock, DEFAULT_WALL_BASE, Mono, SimClock};

fn clock_at(nanos: u64) -> SimClock {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    clock.advance_to(Mono::from_nanos(nanos));
    clock
}

const SECOND: u64 = 1_000_000_000;

// obligation: O109-4
#[test]
fn ctx_child_deadline_is_min_of_parent_and_now_plus_d() {
    let clock = clock_at(100 * SECOND);
    let now = clock.now_mono();

    // no parent deadline: now + d
    let root = Ctx::background();
    assert_eq!(root.deadline(), None);
    assert_eq!(
        root.child(&clock, Duration::from_secs(5)).deadline(),
        Some(Mono::from_nanos(105 * SECOND))
    );

    // the parent's deadline is sooner than now + d: the parent's
    let parent = root.child(&clock, Duration::from_secs(10));
    assert_eq!(parent.deadline(), Some(Mono::from_nanos(110 * SECOND)));
    assert_eq!(
        parent.child(&clock, Duration::from_secs(60)).deadline(),
        Some(Mono::from_nanos(110 * SECOND))
    );
    // now + d is sooner than the parent's: now + d
    assert_eq!(
        parent.child(&clock, Duration::from_secs(3)).deadline(),
        Some(Mono::from_nanos(103 * SECOND))
    );
    // equal: either
    assert_eq!(
        parent.child(&clock, Duration::from_secs(10)).deadline(),
        Some(Mono::from_nanos(110 * SECOND))
    );
    // a zero duration is a deadline of now
    assert_eq!(parent.child(&clock, Duration::ZERO).deadline(), Some(now));

    // the minimum is taken against the clock at the time of the call
    clock.advance_to(Mono::from_nanos(107 * SECOND));
    assert_eq!(
        parent.child(&clock, Duration::from_secs(1)).deadline(),
        Some(Mono::from_nanos(108 * SECOND))
    );
    assert_eq!(
        parent.child(&clock, Duration::from_secs(9)).deadline(),
        Some(Mono::from_nanos(110 * SECOND))
    );
    // a child of a child keeps the tightest deadline of the chain
    let tight = parent.child(&clock, Duration::from_secs(1));
    assert_eq!(
        tight.child(&clock, Duration::from_secs(50)).deadline(),
        Some(Mono::from_nanos(108 * SECOND))
    );
    // the parent is not changed by its children
    assert_eq!(parent.deadline(), Some(Mono::from_nanos(110 * SECOND)));
    // a huge duration saturates instead of wrapping to an earlier deadline
    assert_eq!(
        root.child(&clock, Duration::MAX).deadline(),
        Some(Mono::from_nanos(u64::MAX))
    );
}

// obligation: O109-4
#[test]
fn ctx_reports_timeout_after_its_deadline_and_cancelled_after_cancel() {
    let clock = clock_at(0);
    let ctx = Ctx::background().child(&clock, Duration::from_secs(2));
    assert_eq!(ctx.check(&clock), Ok(()));

    clock.advance_to(Mono::from_nanos(2 * SECOND - 1));
    assert_eq!(
        ctx.check(&clock),
        Ok(()),
        "one nanosecond before the deadline"
    );

    clock.advance_to(Mono::from_nanos(2 * SECOND));
    let fault = ctx.check(&clock).expect_err("at the deadline");
    assert_eq!(fault.code(), Code::Timeout);
    assert!(!fault.retryable());
    clock.advance_to(Mono::from_nanos(50 * SECOND));
    assert_eq!(
        ctx.check(&clock).expect_err("long after").code(),
        Code::Timeout
    );

    // cancel: a context without a deadline reports cancelled
    let clock = clock_at(0);
    let open = Ctx::background();
    assert_eq!(open.check(&clock), Ok(()));
    open.cancel();
    let fault = open.check(&clock).expect_err("cancelled");
    assert_eq!(fault.code(), Code::Cancelled);
    assert!(!fault.retryable());

    // cancel before the deadline: cancelled, and still cancelled after the deadline has passed too
    let timed = Ctx::background().child(&clock, Duration::from_secs(2));
    timed.cancel();
    assert_eq!(
        timed.check(&clock).expect_err("cancelled").code(),
        Code::Cancelled
    );
    clock.advance_to(Mono::from_nanos(3 * SECOND));
    assert_eq!(
        timed.check(&clock).expect_err("cancelled").code(),
        Code::Cancelled
    );
}

// obligation: O109-4
#[test]
fn cancelling_a_parent_cancels_its_children_and_not_the_other_way_round() {
    let clock = clock_at(0);
    let parent = Ctx::background();
    let child = parent.child(&clock, Duration::from_secs(10));
    let grandchild = child.child(&clock, Duration::from_secs(10));
    let sibling = parent.child(&clock, Duration::from_secs(10));

    child.cancel();
    assert_eq!(
        child.check(&clock).expect_err("cancelled").code(),
        Code::Cancelled
    );
    assert_eq!(
        grandchild.check(&clock).expect_err("cancelled").code(),
        Code::Cancelled
    );
    assert_eq!(
        parent.check(&clock),
        Ok(()),
        "a child does not cancel its parent"
    );
    assert_eq!(sibling.check(&clock), Ok(()), "nor its sibling");

    parent.cancel();
    assert_eq!(
        sibling.check(&clock).expect_err("cancelled").code(),
        Code::Cancelled
    );
    assert_eq!(
        parent.check(&clock).expect_err("cancelled").code(),
        Code::Cancelled
    );

    // a child made after the parent was cancelled starts cancelled
    let late = parent.child(&clock, Duration::from_secs(1));
    assert_eq!(
        late.check(&clock).expect_err("cancelled").code(),
        Code::Cancelled
    );
}
