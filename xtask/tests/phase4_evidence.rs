// Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0
//! The qualification evidence of the Phase 4 exit (Task 4.9, ruling R-36).
//!
//! These are not unit tests of code: 10^6-case differential fuzzing of the four Go primitives
//! (`sp-gofmt`, `sp-goregex`, `sp-gotemplate`, `sp-gojson`), 3x release repeats, ThreadSanitizer,
//! the 8/8 locked OCI upstream oracle conformance matrix (`soundpost-querycheck`), query
//! normalization/smoke/persistence/isolation checks, 100 eval/min rule throughput under 100 rec/s
//! ingest, and `sp-diffref` Phase 4 route coverage run on lab VMs and leave committed JSON records
//! under `qualification/evidence/phase4/<function name>.json`.
//! `cargo xtask obligations run --phase 4` judges each file directly through
//! `xtask/src/qualification.rs` (verdict, counts against floors, ceilings and zeros, required tool
//! metadata, and package-closure binding to the gated tree). Each placeholder test fails when its
//! committed evidence file is absent; `#[ignore]` stays until the signed lab evidence JSONs are
//! committed under `qualification/evidence/phase4/` (while `cargo xtask obligations run --phase 4`
//! still fails closed with `not run` when any evidence JSON is missing).

use std::path::Path;

fn committed(name: &str) {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("qualification/evidence/phase4")
        .join(format!("{name}.json"));
    assert!(file.is_file(), "{} is not committed", file.display());
}

// obligation: I-g4-1 kind=qualification
#[test]
#[ignore = "pending committed lab qualification evidence JSON under qualification/evidence/phase4/"]
fn phase4_primitive_diff_fuzz_release_repeat_and_tsan() {
    committed("phase4_primitive_diff_fuzz_release_repeat_and_tsan");
}

// obligation: I-g4-2, O109-11 kind=qualification
#[test]
#[ignore = "pending committed lab qualification evidence JSON under qualification/evidence/phase4/"]
fn phase4_oci_oracle_conformance_zero_mismatches() {
    committed("phase4_oci_oracle_conformance_zero_mismatches");
}

// obligation: I-g4-3, D13-3 kind=qualification
#[test]
#[ignore = "pending committed lab qualification evidence JSON under qualification/evidence/phase4/"]
fn phase4_rules_rate_query_smoke_and_diffref() {
    committed("phase4_rules_rate_query_smoke_and_diffref");
}
