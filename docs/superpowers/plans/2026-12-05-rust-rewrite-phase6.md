<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Soundpost Rust Rewrite — Phase 6 Detailed Implementation Plan

**Date:** 2026-12-05
**Predecessor gate:** Phase 3 exit gate PASSED (`f0196689`); executes in parallel with Phases 4 and 5 per controller ruling `R-49`.
**Scope:** Replace Go native Linux CPU/off-CPU profiling acquisition, correlator, narrow privileged helper, and node agent with Rust crates `sp-native`, `soundpost-perf-acquire`, and `soundpost-agent`, qualified on real Linux 6.1 LTS and 6.6 LTS kernels.

---

## Global Rules for Phase 6

- Independently authored Apache-2.0 `perf_event` ring parser and correlator; zero `tools/perf` GPL code.
- Zero new third-party crates beyond the `R-43` locked vendored set.
- ONLY `sp-native` overrides `[lints.rust] unsafe_code = "deny"` (for tightly scoped, audited `perf_event_open`/mmap/seccomp/`prctl` Linux FFI); `soundpost-perf-acquire` and `soundpost-agent` inherit workspace `#![forbid(unsafe_code)]`.
- Strict privacy boundary: acquire ONLY allowlisted numeric fields; never persist raw perf records or emit command names, command lines, environment, stack, heap, local, or register bytes (`C10-2`, `D10.2-1`, `R08-1`).
- Per controller ruling `R-50`, Phase 1/2 lab re-qualification refreshes once after Phases 4–6 freeze the shared lower crates and again in Phase 8 without weakening `xtask/src/qualification.rs`.

---

## Phase 6 Tasks (6.1 – 6.5)

### Task 6.1: Phase 6 Foundation, Acquisition Contracts & Memory/FD Accounting (`sp-native`)
- Create workspace crate skeletons for `sp-native` (`unsafe_code = "deny"`), `soundpost-perf-acquire`, and `soundpost-agent`, register `plan6` and itemize all 16 `P6` rows into `6.1`–`6.5`, and register exit-gate rows `I-g6-1`..`I-g6-2`.
- Implement native acquisition target/session types, exact 64 MiB native memory and file-descriptor accounting with 8 KiB correlator slot charge (`O40-1`), refusing captures over cap with `resource_limit` instead of omitting CPUs while advertising complete coverage (`C10-1`).

### Task 6.2: Independently Authored `perf_event` Ring Parser, Identity Recheck & Correlator (`sp-native`)
- Independently author the `perf_event` mmap ring parser and pinned per-kernel scheduler state table (Linux 6.1 and 6.6 LTS).
- Enforce task identity recheck cadences (<=10 ms scheduler source, <=100 ms CPU stream and capture loop) filtering to authorized tasks before buffering (`O39-1`).
- Implement the per-session correlator (`C10-3`): closes only evidence-complete intervals, distinguishes CPU, blocked, runnable, and unknown units, keys on `(boot, namespace, process_start)`, emits non-additive coverage replacements, yields per-task coverage correction on unretained switch-out while invalidating the whole domain on loss, clock, identity, or capacity evidence (`O38-1`), and pairs every guard and timing constant with direct ordering-pinned unit tests (`O80-1`).

### Task 6.3: Narrow Privileged Helper (`soundpost-perf-acquire`) — `perf_event_open`, Seccomp (`rseq`), THP Disable & Privacy Boundary
- Implement `crates/soundpost-perf-acquire` running with `CAP_PERFMON` only: disables transparent huge pages (`PR_SET_THP_DISABLE`) for itself (`O53-1`), installs strict seccomp-BPF filter including `rseq` in the allowlist, streams only the closed sanitized event union (no command names, command lines, environment, stack, or register bytes), never persists raw perf records, and reports unsupported platforms and permission failures with distinct typed capability reasons (`C10-2`, `D10.2-1`, `R08-1`).

### Task 6.4: Node Agent (`soundpost-agent`) & Runtime/Browser Profiling Supplements
- Implement `crates/soundpost-agent` orchestrating `soundpost-perf-acquire`, running `sp-native` correlation, and uploading sanitized `ProfileChunk` batches via authenticated ingestion.
- Keep browser profiling behind a deployment flag with no signed-policy flag (`O6-5`).
- Separate runtime and browser profiling supplements (Python, Node, and explicitly tested Bun path) from the native engine gate, reporting unsupported sampling as a first-class capability reason rather than zero activity and never equating timing spans or long tasks with sampled CPU (`D10.3-1`, `R09-1`).

### Task 6.5: Phase 6 Exit Gate — Real-Kernel Linux 6.1 & 6.6 LTS Acceptance, Privacy Canary, Overhead, K8s Pod & Seccomp/Mutation Battery
- Run real-kernel Linux 6.1 LTS and 6.6 LTS 60-second CPU and off-CPU acceptance with acceptance harness yielding its own admission and keeping the 8 KiB product correlator slot charge (`O52-1`), probing `perf_event_paranoid` level 3 enforcement honestly (`O79-1`), verifying the privacy canary (zero leaked bytes) and `<= 3%` host overhead (`I-g6-1`).
- Verify the unprivileged Kubernetes native-profiler pod (`hostPID`, `CAP_PERFMON` only, shipped seccomp profile, read-only cgroup mount `O98-1`).
- Run seccomp (`rseq`) escape and privilege-drop battery, mutation testing (`O80-1`), and Phase 6 crates `cargo test --release` ×3 + ThreadSanitizer (`I-g6-2`), and pass `cargo xtask obligations run --phase 6`.
