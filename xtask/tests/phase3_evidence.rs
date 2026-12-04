// Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0
//! The qualification evidence of the Phase 3 exit (Task 3.10, rulings R-36 and R-48).
//!
//! These are not unit tests of code: 3x release repeats, ThreadSanitizer, Phase 3 fuzz budgets,
//! `sp-diffref` differential runs against the frozen Go reference, unchanged TypeScript/Python SDK
//! suites, and Chromium Playwright e2e flows run on lab VMs and leave committed JSON records under
//! `qualification/evidence/phase3/<function name>.json`. `cargo xtask obligations run --phase 3`
//! judges each file directly through `xtask/src/qualification.rs` (verdict, counts against floors,
//! ceilings and zeros, and package-closure binding to the gated tree). Each placeholder test only
//! fails when its evidence file is missing.
//!
//! NOTE: Until Task 3.10 lands with real lab evidence JSONs in `qualification/evidence/phase3/`
//! and adds `3.10` to `Landed tasks:` in `docs/obligations/README.md`, these tests use
//! `ready-obligation:` and `#[ignore]` so `cargo xtask obligations check` and `cargo test -p xtask`
//! pass cleanly without fake evidence (while `cargo xtask obligations run --phase 3` still refuses
//! ignored tests). Flip `ready-obligation:` -> `obligation:` and remove `#[ignore]` when committing
//! the real lab evidence JSONs.

use std::path::Path;

fn committed(name: &str) {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("qualification/evidence/phase3")
        .join(format!("{name}.json"));
    assert!(file.is_file(), "{} is not committed", file.display());
}

// ready-obligation: I-g3-1 kind=qualification
#[test]
#[ignore = "pending Task 3.10 lab evidence JSONs under qualification/evidence/phase3/"]
fn phase3_crates_pass_three_release_runs_tsan_and_fuzz() {
    committed("phase3_crates_pass_three_release_runs_tsan_and_fuzz");
}

// ready-obligation: I-g3-2 kind=qualification
#[test]
#[ignore = "pending Task 3.10 lab evidence JSONs under qualification/evidence/phase3/"]
fn phase3_diffref_corpus_zero_unruled_differences() {
    committed("phase3_diffref_corpus_zero_unruled_differences");
}

// ready-obligation: I-g3-3, C09-1, D6-12, D9-1, D9-2, O31-1, O77-1, R05-1 kind=qualification
#[test]
#[ignore = "pending Task 3.10 lab evidence JSONs under qualification/evidence/phase3/"]
fn phase3_unchanged_ts_and_python_sdk_suites_pass_against_rust() {
    committed("phase3_unchanged_ts_and_python_sdk_suites_pass_against_rust");
}

// ready-obligation: I-g3-3, D14-1, O95-1 kind=qualification
#[test]
#[ignore = "pending Task 3.10 lab evidence JSONs under qualification/evidence/phase3/"]
fn phase3_chromium_e2e_flows_pass_against_rust() {
    committed("phase3_chromium_e2e_flows_pass_against_rust");
}
