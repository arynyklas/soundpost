//! Multi-voter cluster simulation tests for `ReplicaCore` over `sp_sim::Cluster` (Task 2.11):
//! double-vote prevention across crashes, 2-of-3 durable quorum commit, conflicting suffix
//! replacement, deposed leader safety, restart replay before serving, and 1,000-seed determinism.
//!
//! Evidence kind: `sim` (`repl-commit-sim`, `repl-crash-sim`, `repl-partition-sim`, `repl-elect-sim`),
//! citing `D7.1-12`, `D7.1-17`, and `I-rep-1`.

use sp_replica::sim_suite::{
    suite_commit_needs_two_durable_copies, suite_conflicting_suffix_replaced,
    suite_deposed_leader_never_acks_uncommitted, suite_no_double_vote_across_crash,
    suite_restart_replays_committed_unapplied_before_serving, suite_three_voter_determinism,
};
use sp_sim::cluster;
use sp_sim::history::KvModel;

// obligation: D7.1-12 kind=sim suite=repl-crash-sim
#[test]
fn a_vote_is_never_granted_twice_in_a_term_across_a_crash() {
    let suite = suite_no_double_vote_across_crash();
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// obligation: D7.1-17 kind=sim suite=repl-commit-sim
#[test]
fn commit_needs_two_durable_copies_of_three_and_never_counts_an_unpersisted_leader_entry() {
    let suite = suite_commit_needs_two_durable_copies();
    let runs = cluster::evidence_with_history(&suite, &KvModel, 0..16);
    assert!(runs > 0);
}

// obligation: D7.1-12 kind=sim suite=repl-partition-sim
#[test]
fn a_conflicting_suffix_on_a_follower_is_replaced_and_the_old_entries_are_never_applied_or_acknowledged()
 {
    let suite = suite_conflicting_suffix_replaced();
    let runs = cluster::evidence_with_history(&suite, &KvModel, 0..16);
    assert!(runs > 0);
}

// obligation: D7.1-17 kind=sim suite=repl-partition-sim
#[test]
fn a_deposed_leader_never_acknowledges_an_entry_that_did_not_commit() {
    let suite = suite_deposed_leader_never_acks_uncommitted();
    let runs = cluster::evidence_with_history(&suite, &KvModel, 0..16);
    assert!(runs > 0);
}

// obligation: D7.1-17 kind=sim suite=repl-crash-sim
#[test]
fn restart_recovers_hard_state_conf_state_and_applied_cut_and_replays_committed_unapplied_entries_before_serving()
 {
    let suite = suite_restart_replays_committed_unapplied_before_serving();
    let runs = cluster::evidence_with_history(&suite, &KvModel, 0..16);
    assert!(runs > 0);
}

// obligation: I-rep-1 kind=sim suite=repl-elect-sim
#[test]
fn the_same_seed_gives_the_same_trace_for_three_voters_across_1000_seeds() {
    let suite = suite_three_voter_determinism();
    let runs = cluster::evidence(&suite, 0..1000);
    assert!(runs > 0);
}
