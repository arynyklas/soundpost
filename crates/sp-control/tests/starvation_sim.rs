//! Deterministic writer fairness under saturating intake (Review Focus 6) and control/data disk
//! isolation (`plan2` Task 2.17).
//!
//! Registered suite (`docs/obligations/suites.md`):
//! * `ctl-starvation-sim` (`O107-1`, `I-ctl-2`, `C05-18`)

use sp_control::sim_suite::{
    CTL_STARVATION_SUITE, run_saturated_intake_starvation_sim, run_stalled_data_disk_isolation_sim,
    run_targeted_drop_retry_counter_sim,
};
use sp_sim::{Suite, sim};

// obligation: O107-1, C05-18 kind=sim suite=ctl-starvation-sim
#[test]
fn a_control_write_completes_while_every_voters_intake_is_saturated_and_proposals_are_dropped() {
    let suite = Suite::new(CTL_STARVATION_SUITE, run_saturated_intake_starvation_sim);
    sim::evidence(&suite, 0..16);
}

// obligation: O107-1, I-ctl-2 kind=sim suite=ctl-starvation-sim
#[test]
fn the_control_proposal_under_test_was_dropped_then_retried_within_the_bound_while_other_work_continued()
 {
    let suite = Suite::new(CTL_STARVATION_SUITE, run_targeted_drop_retry_counter_sim);
    sim::evidence(&suite, 0..16);
}

// obligation: I-ctl-2 kind=sim suite=ctl-starvation-sim
#[test]
fn control_commits_are_not_delayed_by_a_stalled_data_group_disk() {
    let suite = Suite::new(CTL_STARVATION_SUITE, run_stalled_data_disk_isolation_sim);
    sim::evidence(&suite, 0..16);
}
