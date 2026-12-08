// Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0
//! The qualification evidence of the Phase 2 exit (Task 2.23, rulings R-36, R-41 and R-42).
//!
//! These are not unit tests of code: campaigns, release repeats, ThreadSanitizer, mutation passes,
//! fuzz budgets, 3-node multi-VM qualification drills (items (a)-(n)) and the closed Go scenario
//! inventory run on lab VMs and leave committed JSON records under
//! `qualification/evidence/phase2/<function name>.json`. `cargo xtask obligations run --phase 2`
//! judges each file directly through `xtask/src/qualification.rs` (verdict, counts against floors,
//! ceilings and zeros, required PR-13 environment metadata, and package-closure binding to the
//! gated tree). Each placeholder test only fails when its evidence file is missing.

use std::path::Path;

fn committed(name: &str) {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("qualification/evidence/phase2")
        .join(format!("{name}.json"));
    assert!(file.is_file(), "{} is not committed", file.display());
}

// obligation: I-g2-1 kind=qualification
#[test]
fn phase2_simulator_campaigns_pass_their_budget() {
    committed("phase2_simulator_campaigns_pass_their_budget");
}

// obligation: I-g2-2 kind=qualification
#[test]
fn phase2_crates_pass_three_release_runs_and_threadsanitizer() {
    committed("phase2_crates_pass_three_release_runs_and_threadsanitizer");
}

// obligation: I-g2-3 kind=qualification
#[test]
fn phase2_mutation_testing_leaves_no_unexplained_survivor() {
    committed("phase2_mutation_testing_leaves_no_unexplained_survivor");
}

// obligation: I-g2-4 kind=qualification
#[test]
fn phase2_fuzz_targets_ran_their_budget_without_a_crash() {
    committed("phase2_fuzz_targets_ran_their_budget_without_a_crash");
}

// obligation: O103-2 kind=qualification
#[test]
fn phase2_three_node_tick_lag_and_skewed_intake() {
    committed("phase2_three_node_tick_lag_and_skewed_intake");
}

// obligation: D7.2-3, R11-5, D16-4 kind=qualification
#[test]
fn phase2_three_node_failover_dir_loss_and_reboot_drills() {
    committed("phase2_three_node_failover_dir_loss_and_reboot_drills");
}

// obligation: D7.1-30, C12-17 kind=qualification
#[test]
fn phase2_three_node_fsync_latency_and_commit_cost() {
    committed("phase2_three_node_fsync_latency_and_commit_cost");
}

// obligation: I-g2-5 kind=qualification
#[test]
fn phase2_three_node_qualification_items_a_through_n() {
    committed("phase2_three_node_qualification_items_a_through_n");
}

// obligation: I-g2-6 kind=qualification
#[test]
fn phase2_go_scenario_families_are_mapped_or_explained() {
    committed("phase2_go_scenario_families_are_mapped_or_explained");
}
