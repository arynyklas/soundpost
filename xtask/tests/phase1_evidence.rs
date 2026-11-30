// Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0
//! The qualification evidence of the Phase 1 exit (Task 1.9, rulings R-36 and R-37).
//!
//! These are not tests of code: a drill, a campaign, a mutation or fuzz pass or a latency measurement runs on a lab VM
//! and leaves a record. Each function below stands for one committed evidence file, `qualification/evidence/phase1/
//! <function name>.json`, which `cargo xtask obligations run --phase 1` judges (`xtask/src/qualification.rs`: verdict,
//! counts against the budget, and the tree the record ran on). The test itself only fails when the file is absent from
//! the repository, so that a citation can never name evidence that was not committed.

use std::path::Path;

fn committed(name: &str) {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("qualification/evidence/phase1")
        .join(format!("{name}.json"));
    assert!(file.is_file(), "{} is not committed", file.display());
}

// obligation: I-camp-1 kind=qualification
#[test]
fn simulator_campaigns_pass_their_budget_on_the_gated_tree() {
    committed("simulator_campaigns_pass_their_budget_on_the_gated_tree");
}

// obligation: I-camp-2 kind=qualification
#[test]
fn the_storage_tests_pass_three_release_runs_and_threadsanitizer() {
    committed("the_storage_tests_pass_three_release_runs_and_threadsanitizer");
}

// obligation: I-camp-3 kind=qualification
#[test]
fn mutation_testing_leaves_no_unexplained_survivor() {
    committed("mutation_testing_leaves_no_unexplained_survivor");
}

// obligation: I-camp-4 kind=qualification
#[test]
fn the_fuzz_targets_ran_their_budget_without_a_crash() {
    committed("the_fuzz_targets_ran_their_budget_without_a_crash");
}

// obligation: I-camp-5, R11-3 kind=qualification
#[test]
fn power_loss_drills_lose_no_acked_record_and_no_frontier_slot() {
    committed("power_loss_drills_lose_no_acked_record_and_no_frontier_slot");
}

// obligation: I-camp-6 kind=qualification
#[test]
fn append_to_ack_latency_is_measured_with_and_without_the_frontier_sync() {
    committed("append_to_ack_latency_is_measured_with_and_without_the_frontier_sync");
}

// obligation: I-camp-7 kind=qualification
#[test]
fn every_go_scenario_family_is_mapped_or_explained() {
    committed("every_go_scenario_family_is_mapped_or_explained");
}
