<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Soundpost Rust Rewrite — Phase 8 Detailed Implementation Plan

**Date:** 2026-12-08
**Predecessor gate:** Phase 7 exit gate PASSED.
**Scope:** Update `deploy/` recipes to static Rust musl binaries, execute the complete Phase 8 lab qualification battery on the frozen Rust tree (refreshing Phase 1/2 evidence per `R-50`), verify two-machine byte-identical reproducible static musl releases (`I-release-1`), remove all Go source/tooling/vendored packages in one clean cutover commit, rewrite `README.md`, `docs/support/*`, and release notes, and pass `cargo xtask obligations run --phase 8` with zero unitemized, uncited, stale, or failing rows across Phases 0–8.

---

## Global Rules for Phase 8

- Zero weakened budgets, zero relabelled misses (`O88-1`, `D13-4`, `D13-6`), zero fabricated evidence.
- Honest disclosure of any environment-bounded constraints (`PR-13`, `D67`, `D79`, `D101`, `D110`, `D10` `linux/amd64`-only scope, `O61-1`/`O65-1` server SDK CPU budget).
- All first-party Markdown files (except approved specifications and plans) carry SPDX `Apache-2.0` headers (`O6-7`).
- Zero private lab hostnames or private IPs anywhere in committed files, evidence JSONs, or commit messages.

---

## Phase 8 Tasks (8.1 – 8.6)

### Task 8.1: Itemize All 37 `P8` Rows & Update `deploy/` Recipes to Static Rust Binaries
- Register `plan8` in `docs/obligations/README.md` and itemize all 37 `P8` rows across Tasks `8.1`–`8.6`.
- Update `deploy/Dockerfile`, `deploy/Dockerfile.perf-helper`, `deploy/compose.single.yaml`, `deploy/compose.distributed.yaml`, `deploy/helm/soundpost/`, and `deploy/systemd/` to build/run static Rust musl binaries (`soundpost`, `soundpost-symbolicate`, `soundpost-perf-acquire`, `soundpost-agent`), and replace Go deploy tests (`deploy/*_test.go`, `deploy/sandboxprobe/main.go`) with Rust contract tests (`D2-3`, `R01-1`, `R03-1`, `R11-4`).

### Task 8.2: Full Phase 8 Storage, Distributed, Queries, Power-Cut & Erasure Lab Qualification
- Execute on Linux lab VMs (performance, distributed, OCI oracle, and pinned Linux 6.1/6.6 kernel hosts):
  - **Single-host gate (`D13-1`, `O90-1`, `O91-1`, `O87-1`, `O8-1`):** 8 vCPU / 16 GiB ext4 cgroup (validated from cgroup files), 2k mixed rec/s, p95 durable ACK `< 250 ms`, RSS `< 12 GiB`, `kill -9` cold restart `<= 20 s`, FULL read-back via authenticated HTTP read routes using receipt batch IDs (`0` lost ACKs).
  - **Distributed 3-node gate (`D13-2`, `O8-1`, `R22-1`):** 3 nodes, 5k rec/s with storage leader `kill -9`, `healthy_strict_p95_ms < 500 ms`, resume `<= 30 s`, FULL read-back (`0` missing ACKed batch IDs), plus adversarial cross-org denial & outage recovery.
  - **Queries gate (`D13-3`):** 24h scans under active ingest, 10 interactive queries p95 `< 2 s` + `>= 100` rules/min.
  - **Erasure canary scan (`D12-10`):** physical cleanup verified by raw + format-aware canary scan across every file on every replica (`0` hits).
  - **Phase 1/2 evidence refresh (`R-50`) & full 8-model TLC (`cargo xtask models check`):** refresh all 145 TLC configs and Phase 1–6 evidence records against the final frozen Rust tree.

### Task 8.3: Multi-Browser E2E, Reference Compose Estate, 3 Acceptance Journeys & SDK Overhead
- **3-browser + headed E2E on a dedicated browser lab VM:** Chromium 156, Firefox 1555, WebKit 2370 + headed `investigation-journeys`, `accessibility`, `replay-profile` (`D13-6`, `D15-1`, `D16-2`).
- **Reference Compose full estate & 3 acceptance journeys (`O96-1`, `R19-1`, `R20-1`, `R21-1`, `R17-1`, `R18-1`):** gateway→model/dependency including Bun (`R19-1`), frontend→API→PostgreSQL with release/source-map/privacy (`R20-1`), scheduled/background job failure→retry→recovery (`R21-1`), and cutover/legacy history/deadman checks (`R17-1`, `R18-1`).
- **SDK / browser / replay / native overhead (`D13-4`, `O28-1`, `O54-1`, `O61-1`, `O65-1`):** warm alternating repetitions (`>= 30 s` × `>= 5`), cold reported not gated, server SDK CPU 5% budget reported honestly without claiming unmet rows.

### Task 8.4: Two-Machine Reproducible Static `x86_64-unknown-linux-musl` Release (`I-release-1`)
- Run `cargo xtask release --version 1.0.0 --out <dir>` on TWO independent Linux machines (different checkout paths) from the same clean committed tree and verify byte-identical SHA-256 hashes for all 5 static binaries (`soundpost`, `soundpost-symbolicate`, `soundpost-perf-acquire`, `soundpost-agent`, `soundpost-querycheck`) and `BUILD.txt` (`I-release-1`, `O109-12`).

### Task 8.5: Single Cutover Commit Removing All Go Code & Rewriting Product Docs
- Remove in ONE clean commit: `go.mod`, `go.sum`, `internal/`, `cmd/`, `tools/`, `fixtures/*.go`, `build/` Go scripts, Go `third_party/{format,portablemath,regex,templateprimitives,jsonparser,promhistbounds,timezone}`, Go CI workflows, and merge `THIRD_PARTY_NOTICES-rust` → `THIRD_PARTY_NOTICES`.
- Enforce SPDX headers on all first-party Markdown files (`O6-7`).
- Rewrite `README.md`, `docs/support/*`, and `RELEASE_NOTES.md` explicitly documenting:
  - Fresh v1 on-disk and peer format; earlier `0.1.0-preview.1` installs must be reinstalled, no importer, Go and Rust nodes never form one cluster (`O109-1`),
  - `linux/amd64`-only release scope (`O10-1`, `O109-12`),
  - Apache-2.0 licensing with zero AGPL/GPL code or corpora (`R01-1`, `O109-12`),
  - Server SDK 5% CPU budget honestly not claimed unless met (`O61-1`, `O65-1`),
  - Closed shadow roots before recorder start (`O101-1`), sector remapping & 30d governed backups (`O110-11`), and any `D67` named-external-resource notes (`O67-1`, `D1-1`, `R23-1`).

### Task 8.6: Final Phase 8 Exit Gate (`cargo xtask obligations run --phase 8`)
- Add Phase 8 qualification rules to `xtask/src/qualification.rs` and `xtask/tests/phase8_evidence.rs`.
- Run all 8 offline CI gates + `cargo xtask obligations run --phase 8` on the clean, SSH-signed, pushed HEAD — **100% PASS, 0 unitemized, 0 uncited, 0 stale, 0 failing rows across Phases 0–8**.
