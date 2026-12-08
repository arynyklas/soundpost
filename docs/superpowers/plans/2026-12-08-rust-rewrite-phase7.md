<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Soundpost Rust Rewrite — Phase 7 Detailed Implementation Plan

**Date:** 2026-12-08
**Predecessor gate:** Phases 4, 5, and 6 exit gates PASSED.
**Scope:** Replace Go operational/qualification tools and fixture validators (`tools/{smoke,qualify,pcut,drills,adoption,browserevidence}`, `fixtures/`) with Rust crates (`sp-tools`, `sp-fixtures`, and extended `xtask`), verify source-digest stamping (`O60-1`), execute the artifact kill/orphan/resume smoke (`P-artifacts-5`), and cross-check Rust validator verdicts against the frozen Go validators on stored result directories before Go retirement in Phase 8.

---

## Global Rules for Phase 7

- Zero new third-party crates beyond the locked `R-43` vendored dependency set.
- `#![forbid(unsafe_code)]` across all Phase 7 crates and `xtask`.
- Every evidence report written or exported carries the repository `source_digest`; exporters refuse any report whose stamp is absent or mismatches the source part of the release build ID (`O60-1`).
- `cargo xtask release` builds `soundpost-perf-acquire` in isolation (`-p soundpost-perf-acquire`) so workspace feature unification cannot pull `tokio/signal` (`socketpair(53)`) into the seccomp-confined helper binary, and verifies zero `socketpair` symbols alongside `PT_INTERP`-free static ELF checks.
- Every difference between a Rust validator verdict and the Go validator on the same stored result directory is documented as a discrepancy ruling in `docs/obligations/discrepancies.md` before Phase 8 retires Go.

---

## Phase 7 Tasks (7.1 – 7.4)

### Task 7.1: Phase 7 Foundation, Obligations Itemization & `xtask` Hardening
- Register `plan7` in `docs/obligations/README.md` and itemize both `P7` rows (`O60-1`, `P-artifacts-5`) plus Phase 7 exit-gate rows (`I-g7-1`, `I-g7-2`).
- Add `crates/sp-tools/` workspace crate (`#![forbid(unsafe_code)]`, zero new external crates) providing owned Rust implementations of:
  - `evidence`: source-digest stamping & fail-closed stamp verification on export/merge/gate (`O60-1`),
  - `qualify`: obligation-derived qualification validator for single-host, distributed, queries, browser evidence, native profiling, privacy, overhead, and release-scope (`linux/amd64` only per `D10`),
  - `smoke`: live artifact kill/orphan/resume smoke driver (`P-artifacts-5`), single/distributed install smoke, and deletion/backup smoke,
  - `pcut`: power-cut load generator, receipt journal, and authenticated read-back verifier (`O8-1`),
  - `drills`: 3-node cluster failure, disk-loss, membership, and capacity drill validator,
  - `adoption`: cutover, shadow parity, policy compare, readiness, rollback, and redaction validator,
  - `browserevidence`: multi-browser Playwright evidence aggregator and row validator.
- Harden `xtask/src/release.rs` to build `soundpost-perf-acquire` in isolation and verify static ELF + zero `socketpair` symbols.

### Task 7.2: Live Artifact Kill/Orphan/Resume Smoke (`P-artifacts-5`) & `O60-1` Source-Digest Enforcement
- Implement and run the live `P-artifacts-5` artifact smoke against the Rust `soundpost` binary:
  1. Provision two organizations (Org A, Org B).
  2. Start an owned child upload session, receive durable fragment receipts, and `SIGKILL` the child before reference publication.
  3. Prove orphan fragment/artifact reads fail closed (`404`) for both organizations.
  4. Resume upload through the canonical endpoint, publish the reference, and compare exact cursors and SHA-256 hashes.
  5. Verify protected Org A reads succeed and cross-org Org B reads fail closed (`404`).
- Prove `O60-1` fail-closed behavior in unit + CLI tests: exporters and gate reject missing stamps, malformed stamps, and mismatched source-digest stamps relative to `BUILD.txt`.

### Task 7.3: Rust vs Go Validator Parity Cross-Check & Discrepancy Rulings
- Run the Rust `sp-tools` validators against stored result directories and Go test fixtures (`tools/qualify/`, `tools/browserevidence/`, `tools/adoption/`, `tools/drills/`, `tools/pcut/`), comparing verdicts against the Go validators.
- Record and rule any intentional discrepancy in `docs/obligations/discrepancies.md` (`I-g7-1`).

### Task 7.4: Phase 7 Exit Gate
- Add Phase 7 qualification rules to `xtask/src/qualification.rs` and unit tests in `xtask/tests/phase7_evidence.rs`.
- Run `cargo test --release` ×3 and TSan on `sp-tools` + `xtask`, commit gated `qualification/evidence/phase7/*.json`, and verify `cargo xtask obligations run --phase 7` PASS (`I-g7-2`).
