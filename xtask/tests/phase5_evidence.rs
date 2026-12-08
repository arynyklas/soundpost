// Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0
//! The qualification evidence of the Phase 5 exit (Task 5.8, rulings R-36, R-48 and R-49).
//!
//! These are not unit tests of code: `OutboxFencedClaim` and `BackupRestoreAuthority` TLA+ model
//! checks, 10,000-seed Phase 5 simulator crash campaigns (`artifacts-crash-sim`,
//! `workflow-outbox-sim`, `workflow-backup-sim`), `soundpost-symbolicate` seccomp/cgroup sandbox
//! escape probes, 3x release repeats, ThreadSanitizer, the full Chromium Playwright console e2e
//! suite, and `sp-diffref` Phase 4+5 route coverage run on lab VMs and leave committed JSON
//! records under `qualification/evidence/phase5/<function name>.json`.
//! `cargo xtask obligations run --phase 5` judges each file directly through
//! `xtask/src/qualification.rs`. Each placeholder test fails when its committed evidence file is
//! absent; `#[ignore]` stays until the signed lab evidence JSONs are committed under
//! `qualification/evidence/phase5/` (while `cargo xtask obligations run --phase 5` still fails
//! closed with `not run` when any evidence JSON is missing).

use std::path::Path;

fn committed(name: &str) {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("qualification/evidence/phase5")
        .join(format!("{name}.json"));
    assert!(file.is_file(), "{} is not committed", file.display());
}

// obligation: I-g5-1 kind=qualification
#[test]
#[ignore = "pending committed lab qualification evidence JSON under qualification/evidence/phase5/"]
fn phase5_tla_models_and_simulator_campaigns_pass() {
    committed("phase5_tla_models_and_simulator_campaigns_pass");
}

// obligation: I-g5-2 kind=qualification
#[test]
#[ignore = "pending committed lab qualification evidence JSON under qualification/evidence/phase5/"]
fn phase5_symbolicate_sandbox_release_repeat_and_tsan() {
    committed("phase5_symbolicate_sandbox_release_repeat_and_tsan");
}

// obligation: I-g5-3 kind=qualification
#[test]
#[ignore = "pending committed lab qualification evidence JSON under qualification/evidence/phase5/"]
fn phase5_chromium_console_e2e_and_diffref() {
    committed("phase5_chromium_console_e2e_and_diffref");
}
