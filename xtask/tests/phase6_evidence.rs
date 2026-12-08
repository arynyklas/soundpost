// Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0
//! The qualification evidence of the Phase 6 exit (Task 6.5, ruling R-36).
//!
//! These are not unit tests of code: real-kernel Linux 6.1 LTS and 6.6 LTS 60-second CPU and
//! off-CPU profiler soak runs, privacy canary verification, <= 3% overhead measurement,
//! `perf_event_paranoid` level-3 probing (`O79-1`), 8 KiB slot charge preservation (`O52-1`),
//! unmodified shipped seccomp + `runc` escape and privilege-drop battery (`O98-1`), 18/18 `O80-1`
//! mutation testing, 3x release repeats, and ThreadSanitizer run on lab VMs and leave committed
//! JSON records under `qualification/evidence/phase6/<function name>.json`.
//! `cargo xtask obligations run --phase 6` judges each file directly through
//! `xtask/src/qualification.rs`. Each placeholder test fails when its committed evidence file is
//! absent; `#[ignore]` stays until the signed lab evidence JSONs are committed under
//! `qualification/evidence/phase6/` (while `cargo xtask obligations run --phase 6` still fails
//! closed with `not run` when any evidence JSON is missing).

use std::path::Path;

fn committed(name: &str) {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("qualification/evidence/phase6")
        .join(format!("{name}.json"));
    assert!(file.is_file(), "{} is not committed", file.display());
}

// obligation: I-g6-1, O52-1, O79-1 kind=qualification
#[test]
#[ignore = "pending committed lab qualification evidence JSON under qualification/evidence/phase6/"]
fn phase6_real_kernel_61_and_66_native_profiler_acceptance() {
    committed("phase6_real_kernel_61_and_66_native_profiler_acceptance");
}

// obligation: I-g6-2, O98-1 kind=qualification
#[test]
#[ignore = "pending committed lab qualification evidence JSON under qualification/evidence/phase6/"]
fn phase6_seccomp_runc_mutation_release_repeat_and_tsan() {
    committed("phase6_seccomp_runc_mutation_release_repeat_and_tsan");
}
