//! Ready ordering and strict PR-2 persistence-before-send simulation tests (Task 2.11).
//!
//! Evidence kind: `sim` (`repl-commit-sim`), citing `D7.1-12` and `D7.1-18`.

use sp_replica::sim_suite::{
    suite_advance_apply_waits_for_durable_apply,
    suite_committed_entries_applied_after_local_persist,
    suite_follower_sends_no_response_before_certify,
    suite_no_message_leaves_before_ready_certified,
};
use sp_sim::cluster;
use sp_sim::history::KvModel;

// obligation: D7.1-12 kind=sim suite=repl-commit-sim
#[test]
fn a_follower_sends_no_response_before_its_entries_and_hard_state_are_certified() {
    let suite = suite_follower_sends_no_response_before_certify();
    let runs = cluster::evidence_with_history(&suite, &KvModel, 0..16);
    assert!(runs > 0);
}

// obligation: D7.1-18 kind=sim suite=repl-commit-sim
#[test]
fn no_message_of_a_ready_leaves_before_the_ready_is_certified_for_leader_and_follower() {
    let suite = suite_no_message_leaves_before_ready_certified();
    let runs = cluster::evidence_with_history(&suite, &KvModel, 0..16);
    assert!(runs > 0);
}

// obligation: D7.1-18 kind=sim suite=repl-commit-sim
#[test]
fn advance_apply_is_not_called_before_the_apply_is_durable() {
    let suite = suite_advance_apply_waits_for_durable_apply();
    let runs = cluster::evidence_with_history(&suite, &KvModel, 0..16);
    assert!(runs > 0);
}

// obligation: D7.1-18 kind=sim suite=repl-commit-sim
#[test]
fn committed_entries_are_applied_only_after_local_persistence() {
    let suite = suite_committed_entries_applied_after_local_persist();
    let runs = cluster::evidence_with_history(&suite, &KvModel, 0..16);
    assert!(runs > 0);
}
