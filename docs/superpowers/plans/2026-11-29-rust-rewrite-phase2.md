# Soundpost Rust Rewrite: Phase 2 Detailed Plan (replication and control)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** DRAFT of 2026-11-30, written as Task 1.9 Step 7 of the [main plan](2026-11-29-rust-rewrite.md); to be reviewed by `m1` and `m2` before execution. The main plan's rules apply unchanged: its Global Constraints, Review Focus, Format baseline, the rulings R-1 to R-31 of `docs/obligations/README.md` and the decisions D1 to D111 (cited by ID only; the ledger is private). This document adds what Phase 2 needs and proposes rulings (section "Proposed rulings") that the controller adopts or the owner vetoes. Per the main plan's phase table, the audit (Task 2.1), the itemization (Task 2.2), the TLA+ models (Tasks 2.3 to 2.7) and the simulator cluster harness (Task 2.10) may start before the Phase 1 gate, because they test against seams; no task that names real replication or control as evidence exits before that gate.

**Goal:** a three-voter replication layer for every data group and the control group, and the control state machine, such that the durable-ACK guarantees of the main plan hold with three voters: an ACK only after quorum durable persistence, ordered durable apply, view publication and the release checks; a deposed leader never commits or acknowledges; one node lost with independent storage loses no ACKed data; ticks never wait for disk; control commits cost bytes independent of total state; erasure reaches every voter's files.

**Architecture:** `sp-replica` holds one sans-IO `ReplicaCore` per group (raft-rs behind an audited adapter, Task 2.1) and the ready driver; `sp-control` holds the control state machine (per-record ledger tables, closed commands, effects); `sp-storage` gains the replicated group (Task 2.16), snapshots, retained log tail, compaction and erasure across voters. A single-host node is a one-voter group on the same `ReplicaCore` (proposed ruling PR-6): there is one write path. Production drivers run owner threads per group plus a tokio network shell; `sp-sim` runs the same cores in a seeded cluster with faulty disks, network and clocks. Every protocol is modelled in TLA+ before its code; each model's counterexample schedules replay against the real cores.

**Estimate:** 5 to 7 weeks (main plan), longer if the audit (Task 2.1) rejects the pinned raft-rs commit or the lab extension is not merged (section "Lab reality"). Durations are estimates, not measurements.

## What Phase 1 left (the facts the tasks build on)

Read from the landed tree at `0c297a4` and the ledger; every claim below is checked by the task that depends on it.

- `GroupCore` (single voter) has the five milestones as events; `CommitAdvanced{term, cursor}` is derived from certified persistence and its source "is replaced in Phase 2" (`crates/sp-storage/src/group.rs`). `Event::HardState` exists and orders the hard state in the certified log.
- `WalCore` is append-only and contiguous: `Input::{Entry{index,term,payload}, HardState}`, an entry must follow the last index (`AppendError::OutOfOrder`), `MAX_PAYLOAD` is 16 MiB, frames bind group, generation, segment, offset, index, term. **There is no suffix replacement**, no read-by-index table and no retained log tail across a cut. `docs/storage/format-v1.md` ends with "Not yet specified: compacted page codecs; multi-voter suffix handling is a Phase 2 model obligation".
- Erasure (Task 1.8) runs in a **quiet group** (admission stopped, the applied cut is the certified last entry, the new WAL is empty). A voter that follows a leader cannot stop admission; Task 2.7 and Task 2.21 replace that precondition.
- The entry payload (`entry.rs`, `SPBE` version 1) carries an opaque 16-byte quota-reservation token, the policy epoch and hash, the batch hash and per-record headers; it has no consumption fields, no fence kinds and no erasure probe.
- `Engine` owns 64 data groups (one `Domain` each) and `readiness()` (R-27); the control group does not exist; the pools are shared by the groups of a node (R-31).
- `sp-sim` has `SimNet` (per-link drop, duplicate, reorder, delay, partition, asymmetric) but no cluster harness (crash/restart of a node, disk wipe, clock skew, schedule replay); `xtask models` knows one model (`models/wal/WalApplyAck.tla`, matrix pinned in `REQUIRED`); `xtask lint-seams` lists cores in `CORES`.
- Rulings that bind every voter's domain: R-13 to R-16 (one owner, store-wide latch), R-18 (restart is not power-loss proof), R-21/R-30 (reads off the disk mutex), R-27 (node readiness), R-31 (hung disk; row `D7.1-16`, Task 2.22), R-11 (decided here, PR-3 and PR-4).
- Go scenario families the Phase 1 report marked "Phase 2" (follower forwarding, layout guards and the rejection of a stripped ledger at install). The Go `internal/replica` (184 tests) and `internal/control` (687 tests) are inventoried in Task 2.2 as scenario checklists only; no expected value is copied.
- Decision D109 (no data compatibility): the peer format and the control state format start at version 1; there is no mixed Go/Rust cluster and no rolling-upgrade ladder, but each member still declares its format and layout version and a member that cannot read the layout is refused (row `D3-5`).

## Fixed decisions (owner decision D112) and rulings

Decided by the owner on 2026-11-30 (D112, cited by ID only): PR-1 (library pin), PR-2 (strict persist-before-send, no flag), PR-3 and PR-4 (retry window and 1 s open-to-ready), PR-9 (the C05 amendment), PR-11 (90% classes), PR-12 (coordinated erasure with per-voter proof; entity mode in Phase 5). They are fixed; a task never reopens them. The other entries are controller rulings the owner may veto. Each is tested where it binds.

- **PR-1 (library).** Pin the upstream raft-rs commit `9f7274caaed6a9c6e85fe3637eaadca43a81b8b0` (2026-11-26, 30 commits after the 0.7.0 release) as an **audited path crate** under `third_party/raft-rs/` with `UPSTREAM`, `LICENSE` and `PATCHES.md`, features `prost-codec`, `default-features = false` (no `default-logger`). The patches are exactly: (P1) `proto/Cargo.toml` and `build.rs`: the generated `eraftpb` code is checked in and every `protobuf-build`/`protoc` build edge and feature edge is removed, so no default or harness/dev profile re-enables the protobuf codec; a regeneration check on a lab VM (pinned `protoc`, schema and generator revision) must reproduce the checked-in file byte for byte; (P2) a small injected election-timeout draw at `reset_randomized_election_timeout` (an owned seeded draw in simulation, the node's random source in production), replacing the hidden `rand` call. The 0.7.0 fallback with a RUSTSEC exception is **not** an approved option: if Task 2.1's criteria fail on the pin, Phase 2 stops for an owner decision (replace the library or re-scope). Unreleased upstream code is an owner-visible deviation (notes file).
- **PR-2 (ready ordering).** Strict only: no message of a `Ready`, leader's included, leaves before that `Ready`'s entries, hard state and snapshot are certified. There is no configuration flag and no alternative reachable in production. A leader-parallel-send timing experiment, if the owner authorizes it, is a separate measurement build outside the gate and outside this plan's rows; the TLA+ model does not carry it as a gate item.
- **PR-3 (R-11, retry table).** The control command-ID retry table keeps an entry for 24 hours or 100,000 entries, whichever bounds first, with a **replicated, monotonically advancing exclusion floor**: every pruned identity (age- or count-triggered) is covered by the floor, which is persisted and snapshotted; a command whose identity is below the floor is refused `Stale` as an applied-and-rejected outcome. Apply looks up the existing ID first (a retry keeps its original identity, timestamp and result; changed content under the same ID is a conflict), then applies the floor. Identity ordering uses the leader-assigned admission sequence stamped into the entry, never a restamped time or a wall clock; pruning is bounded per command (row `O4-1`).
- **PR-4 (R-11, control cut cadence).** The control domain cuts when the WAL tail since the last cut reaches a command count or a byte size, whichever first; both are set from the measured replay rate so that open-to-ready on a gate-sized control state is at most 1 s. The numbers are recorded by Task 2.17; the Go build's cadence is not a requirement (row `O32-1`).
- **PR-5 (authority view).** A data group consults the control group's **applied authority view** (policy epoch, closing and retired scopes, tombstones and barriers) as an immutable cell published by control apply together with its **applied watermark** (control group, term, applied index). No wall-clock or heartbeat contact time is part of the cell. A release check compares the cell with the requirement carried by the operation (the control index the scope or read fence was issued under) and refuses with a typed retryable `stale` while the cell's watermark is below it; a node that restarts or installs a snapshot starts with no view and refuses until the first publication. A closing control epoch hides the affected reads at once, independent of physical cleanup. The cell never replaces the C12 data-group fences or a Safe ReadIndex where one is required. Row `D4-8`.
- **PR-6 (one write path).** A single-host node runs every group as a one-voter raft group. The single-voter commit derivation of `GroupCore` is removed in Task 2.16 (clean cutover); the Phase 1 single-voter suites pass unchanged on the new path (row `D3-6`).
- **PR-7 (WAL truncation and retained tail).** A conflicting suffix is replaced by an appended `Truncate` frame (the physical log stays append-only; recovery replays it; truncating at or below the commit index is a fatal corruption fault). A cut keeps the superseded generation's WAL segments as read-only **retained segments**, named in the new generation's manifest with their digests, until the slowest connected follower's match has passed them or `retain_cap` (entries and bytes) is exceeded; nothing is copied, so the bytes per cut stay proportional to the new commands and the Task 1.6 bound is unchanged. A follower behind the retained range is sent a snapshot. If the retained-segment design fails the cost or recovery tests of Task 2.8, the fallback is to copy the tail into the new generation, which restates the Task 1.6 bound as new commands plus the cap and therefore needs the owner's approval (a bound is never weakened silently).
- **PR-8 (fence revision).** Contracts C07 name `FenceToken{Group, Term, Revision}` and are silent on `Revision`. Defined here as the group's applied configuration revision (it advances with each applied membership change), so a token dies with the term or with a membership change (row `D7.2-11`).
- **PR-9 (control command amendments; D112).** Amendment note to C05, like the D110 note: layout commands `SetLayout`, `AddNode`, `ReplaceNode`, `RemoveNode` (placement intent, distinct from actual membership and never a replicated file path) and, because C05's closed list lacks them, `CancelReservation` and `RecordBarrier` (DTOs owned by `internal/control/quota.go` and `fence.go` of C12) and `SetQuota` (the explicit audited quota change C12 requires; DTO owned by `sp-control::policy`, idempotent by command ID, precondition on the quota object). Each has a closed scope, an idempotency key and a precondition stated in the note.
- **PR-10 (remote reads).** Phase 2 serves reads from a voter of the group. A node hosting no voter of a slot answers a typed non-retryable `Unsupported` refusal naming the slot, never a miss or a partial result; the Phase 2 gate asserts exactly that refusal. Remote reads through an `sp-auth` peer-bound authority (never a serialized raw `Scope`) are Phase 3, carried by inventory row `D7.2-7` (explicit owner-approved split of `D7.2-4`).
- **PR-11 (pressure classes; D112).** The spec names only the thresholds; the owner fixed: low-priority admissions at 90% are `replay_chunk`, `profile_chunk` and `span`; a 2-point hysteresis band; a failing meter never persists a false safe reading: the first failure is treated as the 90% class and the node is marked unready, and 95% is a hard deny of all telemetry (rows `D12-2`, `D12-15`, `D12-16`).
- **PR-12 (saga ownership and entity mode).** Phase 2 models and builds the C12 barrier saga and the reservation cancellation protocol (rows `C12-1`, `C12-2`, `C12-8` to `C12-14`); Phase 5 extends them (backup, restore, quota reconciliation, the restore-authority checkpoint that completes a deletion). **Entity-mode deletion (replay/profile/artifact roots) is out of Phase 2**: the erasure probe and Task 2.21 cover `retire_org`, `retire_project` and `historical_range` only; an entity deletion is a Phase 5 obligation with its own protocol (a new inventory row `O110-20`, owner P5). The deferred generation switch has a defined terminal state: while a suffix entry may match, the voter reports `erase_pending(held: log_not_free)`; after a recorded bound it reports `erase_held` (typed, visible in the residual report), the logical deny is unaffected and the operation's receipt stays open; it never crosses an unproven suffix and never blocks admission.
- **PR-13 (lab methods and evidence honesty).** Partitions are injected by a user-space relay; "disk loss" is the removal of a stopped node's data directory and a start with a new incarnation of that **node** (a node, not the whole cluster); `kill -9` observes process death; a guest abrupt reboot is not host or storage power loss. Records name the observed mechanism and never claim independent-device failure domains or physical power loss; those are recorded "not run" and belong to Phase 8.

## Phase 2 Global Constraints (additions)

1. **Ready loop (as raft-rs exposes it).** One owner per group. Per `Ready`: extract every field (entries, hard state, snapshot, messages, persisted messages, read states, committed entries) in one step; make the append, truncation and snapshot metadata and required entries readable in a bounded in-memory `Storage` view before `advance_append_async(rd)` (which returns `()` and marks the entries stable in `Storage`); submit the ordered writes to the group's single WAL owner; hold **all** messages until the certified frontier covers that `Ready` (strict PR-2); on certification call `on_persist_ready(number)`; then `ready()`/`has_ready()` again for what became valid (committed entries come inside `Ready`; `LightReady` exists only on the synchronous `advance` path and is not used); apply, then `advance_apply_to(applied)` only after the apply is durable. A sync error is an unknown outcome: the group latches, nothing that depends on it is sent.
2. **No raft-rs call under blocking I/O.** `Storage` methods answer from memory; entries missing from the cache return `LogTemporarilyUnavailable` and are fetched off the owner loop; `tick`, `step` and `propose` run on the owner loop that never blocks on fsync, decode, apply, snapshot building or a disk read (`xtask lint-seams` forbids `std::fs`, `std::net`, `std::time` and thread-rng in the core modules; a test driver panics on any disk call made inside a raft call).
3. **Identity.** A voter is a durable `(node ID, member incarnation)` bound to a **never-reused Raft ID** allocated by control; a replaced node's old and new incarnations have different Raft IDs. The member incarnation is durable; the process/owner generation and operation IDs are ephemeral and separate. A node that opens a missing or different state is refused as that member (typed refusal pointing to replace-node or restore) and joins only as a new Raft ID; ordinary lag is not refusal. A bootstrapping learner's admission is authorized by the control membership record, not by the snapshot's ConfState. An amnesiac voter never votes.
4. **Peer input is bounded before it is decoded:** frame length, message size, entry size (design section 6 limits plus overhead), per-peer queue bytes and count. Peers are authenticated (mTLS, role-bound) before the first byte is decoded; members are non-Byzantine (D43).
5. **Release and quorum observation.** The read linearization point and the release decision are separate. For a leader-only release or validation, the owner starts a Safe ReadIndex round after the prerequisite (commit in its term, apply), binds the result to `(term, request, applied)`, and releases only while the same owner still holds that term; a ReadState produced earlier, forwarded from a follower, or delivered after a step-down is never reused as a leadership lease. A clock lease is never a freshness proof; `check_quorum` is a liveness aid, not a release check. The ACK path schedules this round explicitly (Task 2.16).
6. **Control apply is pure.** No clock, randomness or network inside apply; time, IDs and effects come from the command; commands carry `(command ID, precondition)`; every control member written per request or pass is a per-record ledger table.
7. **Fault classification** maps the stage reached to the four outcomes of the main plan (not committed, ambiguous, applied, applied-and-rejected); the table is a test (Task 2.15).

## Change log of the m1 and m2 review pass

Every amendment of that pass is now in the body of the task it binds: library, seam and audit truth table in 2.1; model content in 2.3 to 2.7; storage seam and retained provenance in 2.8; probe scope in 2.9; incarnation in 2.10; Ready loop, single WAL owner and tick test in 2.11; recoverable install in 2.13; identity, layout and `Unsupported` in 2.14; fault map and fences in 2.15; ACK path in 2.16; authority cell, retry floor and control tests in 2.17; cancellation, DTOs and audit tests in 2.18; pressure classes in 2.19; coordinated erasure in 2.21; readiness type in 2.22; the exit-gate items (a) to (n) below in 2.23 Step 5. Cut: the leader-parallel gate item and model switch, the 0.7.0 fallback, restart changing incarnation, the generic `Table<K, V>`. Kept because the spec requires it: erasure across voters (D110) and the 65-group tick-lag run.

**Exit gate items (Task 2.23 Step 5).** Each runs on the real lab with its evidence kind named. (a) 100 proposers over 8 groups as the gate smoke and the 200 over 65-group run recorded; per-group p99 tick lag below 20% of the election timeout; the only leader changes are those of named injected faults. (b) kill one node under load (a voter of most groups, the leader of at least one slot): **resume** is the quorum acknowledging new writes again (design section 13's 30 s), measured separately from **caught up** and **service-ready**; FULL read-back, receipts reconcile. (c) data-directory loss of one node, recorded as that fault class. (d) snapshot install with the relay cutting the transfer. (e) replace one voter of each of the 64 data groups and the control group, then a rolling restart. (f) leader-call drop per kind with identical receipts. (g) relay partitions. (h) guest abrupt reboot cycles on disposable VMs, recorded as process/VM-level observations, not physical power loss; ACK witness and read-back recorded separately. (i) per-commit bytes as actual write submission with a pinned reader at 1,000 and 100,000 prior records, ratio 1.25 for `O81-1` and `I-ctl-1`/`I-ctl-3`. (j) fsyncs per second per node; the p95 budget is compared with section 13's distributed figure. (k) snapshot bytes and transfer time; (m) control open-to-ready. (n) multi-voter erasure qualifier: canary, pinned reader, offline voter, older snapshot in flight, receipt read point, then independent local raw and format-aware scans of each voter's own held files after reclamation, each node reporting its own summary; the offline voter blocks the receipt, not the logical deny. Kinds of `I-g2-*`: 1 to 6 are all `qualification` (matching Phase 1's `I-camp-1` to `I-camp-7`, judged by the qualification evidence runner).

## Review Focus (Phase 2 additions)

The main plan's items 2, 3, 6, 7 and 8 are pinned to Phase 2 tasks as shown; five more failure classes are mandatory scenarios.

| # | Failure class | Pinned in |
|---|---|---|
| 2 | Raft ticks starve behind persist/apply; leaders change spuriously | Tasks 2.11 (structural), 2.23 (200 proposers over 65 groups) |
| 3 | Per-commit cost grows with state | Tasks 2.17, 2.18 (control), 2.8 (retained tail), 2.23 |
| 6 | A lost proposal starves a writer under saturating intake | Task 2.17 (deterministic reproduction in `sp-sim`), 2.23 |
| 7 | Send or ACK before the local fsync, with three voters | Tasks 2.3 (model), 2.11, 2.16 (sim and process kill), 2.23 |
| 8 | Erased bytes survive in some file, now on some voter | Tasks 2.7, 2.21, 2.23 |
| 9 | A deposed or partitioned leader acknowledges a write or serves a read | Tasks 2.3, 2.15, 2.16 |
| 10 | An old voter, an in-flight snapshot or a replaced disk reintroduces erased bytes or old policy | Tasks 2.4, 2.7, 2.21 |
| 11 | A reservation is refunded while its batch can still commit | Tasks 2.6, 2.18 |
| 12 | An amnesiac or foreign-format member votes or joins | Tasks 2.5, 2.14 |
| 13 | A leader call is applied twice, or a retry after a dropped connection is answered wrongly | Task 2.15 |

## Crates, files and dependencies

New crates: `sp-replica` (`crates/sp-replica`: `seam.rs`, `storage.rs`, `node.rs`, `ready.rs`, `fence.rs`, `membership.rs`, `snapshot.rs`, `call.rs`, `net/*` for the tokio shell, `sim_suite.rs`), `sp-control` (`crates/sp-control`: `command.rs`, `table.rs`, `apply.rs`, `state.rs`, `retry.rs`, `effects.rs`, `snapshot.rs`, `authority.rs`, `reserve.rs`, `fence.rs`, `layout.rs`, `store.rs`, `sim_suite.rs`). Changed: `sp-storage` (wal, group, snapshot, compaction, erase), `sp-sim` (cluster, schedule replay), `sp-model` (outcome stage and fault causes if the table needs more), `sp-auth` (no change; PR-10), `xtask` (`models` generalized to a list of models; `lint-seams` cores `sp-replica`, `sp-control`). New documents: `docs/replication/peer-v1.md` (peer wire format), `docs/support/raft-audit.md`, `docs/replication/erasure-across-voters.md`; `docs/storage/format-v1.md` and `models/README.md` are extended.

Dependencies entering `Cargo.lock` need a ledger row before they do (Global Constraints): `raft` and `raft-proto` (path crates, Task 2.1), `prost` 0.11.9 (the only prost, bringing `bytes`; our own envelopes are fixed-layout codecs like `entry.rs`), `lazy_static`, `fxhash`, `getset`, `thiserror` 1.x, `slog` (discard drain; no `rand` enters `Cargo.lock` after Task 2.1 patch P2), `tokio` (network shell only), `rustls` with `ring` (D111), `rustls-pki-types`; candidates decided in their tasks: a DER SAN reader (`x509-parser` or an owned fuzzed reader, Task 2.12), `rcgen` (dev only, test PKI), a zstd binding (Task 2.20). Lab-only tools in `docs/support/rust-toolchain.md`: none new under PR-1; a `protoc` archive only for regenerating the checked-in code (BSD-3-Clause, archive and sha256 recorded).

## Task order, lanes and routing

Task numbers are identities. Models are written first; the code task that owns a protocol starts only when its model's `correct` configuration and mutants are green (the main plan: "modelled in TLA+ before code").

| Task | Builds | Needs | Lane | Routing (proposal) |
|---|---|---|---|---|
| 2.1 | audit, library decision, election seam | — | A | `m5`; the decision reviewed by `m1` |
| 2.2 | obligation rows, Go replica/control inventory | — | B | `m3` scouting, `m5` rows |
| 2.3 | model: three voters | — | C | `m6` (hardest), `m1` review |
| 2.4 | model: snapshot install and rejoin | 2.3 vocabulary | C | `m5` |
| 2.5 | model: membership, layout, identity | 2.3 | C | `m5` |
| 2.6 | model: two slots plus control | 2.3 | D | `m5` |
| 2.7 | model: erasure across voters | 2.4, 2.6 | D | `m6` |
| 2.8 | WAL truncation, hard state, retained tail | 2.3 | A | `m5` |
| 2.9 | entry format, limits, largest command | — | B | `m5` |
| 2.10 | `sp-sim` cluster harness, schedule replay | 2.3 schedule format | C | `m5` |
| 2.11 | `sp-replica` core and ready driver | 2.1, 2.3, 2.8, 2.10 | A | `m5`, hard bugs `m6` |
| 2.12 | peer transport | 2.1, 2.9 | B | `m5` |
| 2.13 | snapshots | 2.4, 2.8, 2.11, 2.12 | A | `m5` |
| 2.14 | membership, placement, identity | 2.5, 2.11, 2.13 | A | `m5` |
| 2.15 | leader calls, ReadIndex, fences, fault map | 2.11, 2.12 | A | `m5` |
| 2.16 | replicated engine | 2.11, 2.13, 2.15 | A | `m5` |
| 2.17 | control framework and domain | 2.11 | D | `m5` |
| 2.18 | control commands: reservations, fences | 2.6, 2.16, 2.17 | D | `m5` |
| 2.19 | disk pressure, reserved capacity | 2.17 | B | `m5` |
| 2.20 | page codecs and compaction | Phase 1 gate | B | `m5` |
| 2.21 | erasure across voters (code) | 2.7, 2.13, 2.18 | D | `m6` for the protocol, `m5` |
| 2.22 | hung-disk watchdog, node readiness across voters | 2.16 | B | `m3` |
| 2.23 | Phase 2 exit | all | — | controller |

Lanes A to D are the parallel lanes a controller may run; lane A is the critical path (2.1, 2.8, 2.11, 2.13, 2.14, 2.15, 2.16).

## Lab reality

- **Time.** The current lab VMs carry remove-by 2026-12-06. The owner chose an extension (platform MR, new remove-by 2027-01-31); **the MR is pending a human merge**. Until it merges the lab may vanish on 2026-12-06. Work that needs only one Linux VM (the models, the audit executed against the vendored crate, simulator suites, the harness) is ordered first (Tasks 2.1 to 2.11 and the sim suites of later tasks); every task whose evidence is a real three-node run (2.12 loopback is fine on one VM, 2.16/2.23 real nodes, the qualification) waits for the merged extension. If the MR is not merged by the end of the models, the plan stops at the end of lane C and the controller asks the owner (notes file).
- **What the Phase 2 qualification needs.** Three VMs with independent storage (each its own virtual disk and file system on the lab's volumes), the same toolchain and archives as the build VMs, a fourth VM for load generators and the user-space relay, and the platform agent's confirmation of the lab's NIC cap (the lab network is shared and rate limited; every qualification record states the cap measured before the run, and workloads are sized to it). VM requests, DNS and egress go to the platform agent by peer or issue; no lab names, addresses or credentials enter a committed file.
- **What it can and cannot prove.** Per design section 13, three VMs on one hypervisor prove process death, VM stop and data-directory loss, not independent failure domains. Each qualification record names, per node, the file system, mount options, controller and cache mode and the datastore; claims are worded to match. Distinct hypervisors, a real device loss and the power-cut VM are the Phase 8 lab. `sysrq` power-loss cycles on a follower and on the leader are run on disposable VMs as in Task 1.9.
- **Hard rules kept:** no VM network or disk change; partitions by the harness relay (PR-13); never `pkill`; scratch under the checkout's own lab directory only.

## Phase 2: replication and control

Tests are derived from the Phase 2 obligation rows (section "Obligation rows itemized by this plan"). Each test is shown red first and cites its row (`// obligation:` and, for `sim` and `process-kill`, the suite registered in `docs/obligations/suites.md`). A task's tests cite only rows its task owns, and a model cites the model rows (`I-rmodel-N`) of its own task with `\* obligation:`, because the README refuses a citation of a row whose task has not landed; the code task that owns a spec row cites it from its sim and production tests. A suite registers its seed budget when it lands; budgets are set from measured throughput in Task 2.23. Suites: `wal-truncate-sim` (2.8), `cluster-sim` (2.10), `repl-commit-sim`, `repl-crash-sim`, `repl-partition-sim`, `repl-elect-sim`, `repl-tick-sim`, `repl-model-sim` (2.11), `peer-net-sim` (2.12), `snapshot-sim`, `snapshot-kill` (2.13), `member-sim` (2.14), `call-sim` (2.15), `repl-fault-sim`, `repl-engine-sim`, `repl-engine-kill` (2.16), `ctl-starvation-sim` (2.17), `ctl-saga-sim`, `ctl-effects-sim` (2.18), `pressure-sim` (2.19), `compact-sim` (2.20), `erase-voters-sim`, `erase-voters-kill` (2.21), `watchdog-sim` (2.22). Every cargo command uses `--locked --offline` on a lab VM.

### Task 2.1: raft-rs audit, library decision and the deterministic election seam

First task. Nothing else in `sp-replica` is written before its go/no-go criteria are recorded.

**Rows:** owns `I-rep-2` (each contract claim of the audit is a test), `I-rep-3` (library decision, lock hygiene, generated-code drift) and `O112-1` (the D112 library pin and patches). The audit also exercises the ordering that `D7.1-12`, `D7.1-17` and `D7.1-18` state for the code of Task 2.11.

**Amendments bound here:** election seam as PR-1 patch P2 (an injected draw; no wrapper that re-sets the timeout), tests for draw count and order across same-term reset, campaign, leader transfer, repeated traffic and a quiet tick, and same seed same trace over 1,000 seeds. The audit adds a truth table by role, peer message, term, Ready number and hard-state delta (all messages of a Ready are chosen by role at extraction; a pre-vote or no-write Ready need not sync); tests for no unstable leader self-match, previous-term commit (figure 8) with persisted peers, `ProposalDropped` versus a replaced empty entry, and that `ReadOnlyOption::LeaseBased` cannot be configured by the adapter. If a criterion fails with no patch answer, stop and return to the owner (D112).

**Files:**
- Create: `docs/support/raft-audit.md`; `crates/sp-replica/{Cargo.toml,src/lib.rs,src/seam.rs,src/audit_storage.rs}` (a memory `Storage` for the audit and the seam only); `third_party/raft-rs/{raft/,proto/,UPSTREAM,PATCHES.md,LICENSE}` (PR-1; `UPSTREAM` names the commit and its date, `PATCHES.md` lists every change with the test that needs it)
- Modify: `docs/support/rust-dependencies.md` (rows and the decision), `deny.toml`, `docs/support/rust-toolchain.md` (the regeneration-only `protoc` archive), `THIRD_PARTY_NOTICES`, workspace `Cargo.toml`
- Test: `crates/sp-replica/tests/{audit_ready.rs,audit_storage.rs,audit_readindex.rs,audit_membership.rs,audit_snapshot.rs,audit_limits.rs,seam.rs}`

**Interfaces:**
- Produces the election-timeout seam as PR-1 patch P2: `pub trait TimeoutSource { fn next(&mut self, node: u64, group: u64, term: u64, min: usize, max: usize) -> usize }` injected at the single draw in `reset_randomized_election_timeout` (seeded from `sp_sim::Rng` in simulation, the node's random source in production); the hidden `rand` call is removed from the patched crate.
- Audit facts to confirm at the pin: the only consult of the randomized timeout is `pass_election_timeout` in `tick_election`; the draw has one call site; the maps use `FxHasher`; no clock read; `RawNode.raft` and `set_randomized_election_timeout` visibility; draw count and order across reset, campaign, transfer, repeated traffic and a quiet tick.
- Contract claims, each an executable test against the pinned crate with an in-memory `Storage` (the audit is not prose):
  1. **Ready/advance (as exposed):** `ready()` yields `entries`, `hs`, `snapshot`, `messages`, `persisted_messages`, `read_states`, `must_sync` and committed entries inside `Ready`; `advance_append_async(rd)` and `on_persist_ready(number)` return `()` and `LightReady` belongs to the synchronous `advance`; after `advance_append_async` the owner may tick and step while persistence runs elsewhere provided the `Storage` view already serves the entries; `on_persist_ready` is cumulative; the adapter never calls `step` between `ready()` and `advance*`. `must_sync` is a may-sync fact.
  2. **Committed vs persisted:** committed entries are delivered only up to `min(committed, persisted)`; the apply-before-persist switch (`max_apply_unpersisted_log_limit`, upstream only) stays 0 and the adapter's config validation refuses anything else.
  3. **Follower and vote durability:** a follower's append response and a vote response are in `persisted_messages` and become sendable only after `on_persist_ready`; a leader's own match index advances only on persist, so commit never counts an unpersisted leader entry.
  4. **Conflicting suffix:** a `Ready.entries` may start at an index at or below the stable last index; `Storage::append` must truncate; the committed prefix is never truncated.
  5. **Storage:** `initial_state`, `first_index`, `last_index`, `term(idx)` (valid for `first_index-1..=last_index`), `entries(low, high, max_size, ctx)` with `LogTemporarilyUnavailable` and `on_entries_fetched(ctx)` (async fetch, `GetEntriesContext::can_async`), `snapshot(request_index, to)` with `SnapshotTemporarilyUnavailable`; all of them are called from inside `step`, `tick` and `ready`, so each must answer without I/O (the root cause of the Go tick starvation).
  6. **ReadIndex:** with `ReadOnlyOption::Safe` (set explicitly) a leader emits a `ReadState` only after a heartbeat round acknowledged by a quorum in its term and after it committed an entry in its term (`commit_to_current_term`); a partitioned or deposed leader emits none; a follower forwards the request to the leader. `LeaseBased` is never used (it depends on clocks).
  7. **Membership:** `ConfChangeV2` joint consensus, learners, `auto_leave`, one pending change at a time (a second proposal is replaced by an empty entry), `apply_conf_change` takes effect at the applier; the known case of `auto_leave` never firing when the leader steps down after entering the joint state (a `TODO` in `raft.rs`) is reproduced and the adapter's controller proposes the leave itself; the library does not check that a promoted learner caught up (the adapter does, Task 2.14).
  8. **Snapshot:** `Snapshot.data` is opaque and rides inside one message, so it carries only a transfer token and metadata (index, term, conf state); `report_snapshot`, `request_snapshot`; a `Ready` holding a snapshot blocks later entries until it is persisted.
  9. **Limits and drops:** no entry size cap (`limit_size` keeps the first entry whatever its size; `max_size_per_msg` 0 means one entry per message); `max_uncommitted_size` always admits a proposal when the uncommitted size is zero; `ProposalDropped` conditions (no leader, leader transfer, uncommitted limit, pending conf change) map to typed outcomes; the adapter refuses a proposal above the design section 6 limits before `propose` and a message above them before decode.
  10. **Configuration:** `pre_vote` and `check_quorum` on (a minority leader steps down: minority partitions stop admission), `batch_append`, `skip_bcast_commit` off, `max_inflight_msgs` and `max_committed_size_per_ready` bounded, `disable_proposal_forwarding` on (the adapter also refuses `propose` on a follower and uses leader calls, Task 2.15).
  11. **Determinism:** the same seed gives the same message trace in a three-node memory cluster over 1,000 seeds; no consult of the timeout between a reset and the override on any call path (a test that replaces the override with a poisoned value and drives every public call).
  12. **Memory:** unstable-entry buffer growth over 10^7 entries on 0.7.0 and on the pinned commit (upstream fix `#589`); recorded.
- **Go/no-go criteria** (recorded in `docs/support/raft-audit.md`): items 1 to 5 and 11 hold on the pin with only patches P1 and P2; item 6 holds; items 7 and 8 hold with the adapter work named; the upstream `harness` suites pass unchanged on a lab VM; `cargo deny check` reports no advisory; `Cargo.lock` has no `protobuf`, no build step needs `protoc`, and the P1 regeneration check reproduces the checked-in code; every audited feature profile (adapter, harness, dev) is resolved and none re-enables the default codec. A failed criterion is first answered with a recorded patch (`PATCHES.md`, with a test); with no patch answer Phase 2 stops for an owner decision (replace the library; the model of Task 2.3 is then its specification).

- [ ] **Step 1:** Write the executable audit (the tests above) against 0.7.0 first: record which pass, which fail and which need the upstream commit; the `thread_rng` consult and the `protobuf` lock entry are shown by a test and by `cargo deny` output.
- [ ] **Step 2:** Run them on a lab VM against the vendored pinned commit with `prost-codec`. Expected: the tests that depend on the PR-1 build change FAIL until the generated code is checked in and `build.rs` is removed.
- [ ] **Step 3:** Vendor the commit (`UPSTREAM`, `LICENSE`, `PATCHES.md`), check in the generated code (generated once on a lab VM with the regeneration-only `protoc`, a drift check re-generates and diffs), add the ledger rows and run `cargo deny check`, `cargo xtask deps check`, `cargo xtask notices`; implement `TimeoutSource` and `SeamedNode`.
- [ ] **Step 4:** Run the audit, `seam.rs` (1,000 seeds) and the upstream suites. Expected: PASS; write the decision and the criteria results into `docs/support/raft-audit.md`.
- [ ] **Step 5:** Commit; add Task 2.1 to the landed line of `docs/obligations/README.md` with its rows' citations.

### Task 2.2: Phase 2 obligation rows and the Go replica/control inventory

Second, before the models, because every model invariant cites a row and the ledger refuses a citation of an unknown row.

**Rows:** writes every row of the last section; owns none.

**Files:**
- Modify: `docs/obligations/{requirements,design,contracts,protocol,decisions,infrastructure}.md` (replace each of the 39 `P2` inventory rows by the evidence rows of this plan, add the new rows, split the rows named in "Row splits"), `docs/obligations/README.md` (alias `plan2` = this file; Landed tasks; ruling entries for the adopted PRs), `docs/obligations/suites.md` (suites register with their tasks)
- Create: `.superpowers/sdd/rust/phase2-report.md` (the inventory section)

**Interfaces:**
- Produces the rows of the section "Obligation rows itemized by this plan" in the README format, owned by their `2.N` task, evidence kinds as listed; the source cell cites the original spec text (`design#L..."…"`), `decision:D<n>`, `ruling:R-<n>` or `plan2#task-2.N`.
- Inventory rule: mechanically list every `Test*` and `t.Run` of `internal/replica` (184 tests) and `internal/control` (687 tests) at the Go reference, group them into behaviour families, map each family to an obligation row of this plan or state why it does not apply (D109/D110/D111 replaced it, or a later phase owns it); review unique schedules by hand; no expected value is copied. A behaviour found without a row becomes a candidate row, reviewed like the Phase 1 gaps.

- [ ] **Step 1:** Add the rows (cited by no test yet) and the alias; run `cargo xtask obligations check`. Expected: PASS only if every source reference resolves; a stale quote or a duplicate ID fails.
- [ ] **Step 2:** Produce the family inventory into `phase2-report.md` (counts per family, mapping, gaps G-P2-n); every gap gets a row or a ruling request.
- [ ] **Step 3:** The controller reviews the rows against the spec text (not against Go): each statement is observable and has an evidence kind that can prove it.
- [ ] **Step 4:** Run `cargo xtask obligations check` again. Expected: PASS.
- [ ] **Step 5:** Commit (docs only).

**Row splits** (one obligation, one row): `O84-1` keeps the framework statement (Task 2.17) and a new inventory row `O84-2` (owner P5) carries "the issue and job books use it"; `D7.2-4` keeps the voter-local reads and a new inventory row `D7.2-7` (owner P3) carries remote reads (PR-10); `O85-1` and `O46-1` keep their Phase 2 tables and Phase 4/5 re-cite for theirs through new inventory rows `O85-2` (P4/P5 tables) and `O46-2`.

### Task 2.3: TLA+ model of three voters: commit, durable apply, ACK, read

**Rows:** owns `I-rmodel-1` (the generalized runner and its pinned matrices), `I-rmodel-2` (the model's invariants) and `I-rmodel-3` (mutants, witnesses, schedules). Each invariant carries `\* obligation: I-rmodel-2`; the IDs in brackets below name the spec rows it discharges, which the sim tests of the owning code task cite.

**Amendments bound here:** the model sends every Ready class against its certified dependency, models vote requests and responses, message term and index identity, and a ghost committed-prefix history independent of the mutable log; direct invariants `DurableApplyAtMostCommit`, `LeaderAdvancesByCurrentTermMatch`, `ReadResultCarriesCurrentTermProof`; mutants and witnesses for ACK-before-view, send-before-sync, commit-only-hard-state loss and delayed old ReadIndex. A mutant pins its expected violated assertion and is valid if that one fails (others may fail too); witnesses make each antecedent reachable. `must_sync` is a plan-audit fact, not a model invariant. There is no leader-send-before-persist switch (PR-2). Runner support and manifests are installed before the first model test; the Phase 0 matrix may gain configurations additively (a named exception). Models: five new plus the existing `WalApplyAck`.

**Files:**
- Create: `models/replica/ThreeVoter.tla`, `models/replica/{correct,<mutant>,reach_<witness>}.cfg`, `models/schedules/replica/*.json` (exported counterexamples)
- Modify: `models/README.md`, `xtask/src/models.rs` (generalize to a list of models: each has `SPEC`, config directory, its pinned matrix like `REQUIRED`, its invariant list, its event vocabulary and minimum distinct states; the Phase 0 model's matrix and schedules stay byte-identical)
- Test: `xtask/tests/models.rs` (matrix, schedule validation for the new vocabulary)

**Interfaces:**
- Produces the model of one group of three voters with the durability milestones, over a network that loses, duplicates, reorders and delays messages, with crash and restart of any voter (volatile state lost, durable log, hard state and apply cut kept; the single-voter model's disk rules are reused at the abstraction "a certified write is durable, an uncertified one may or may not survive") and failure of a persist (the voter latches: unknown outcome, only restart recovers). Actions: `Propose`, `LeaderAppend` (volatile), `PersistStart`/`PersistDone` (certified), `Send` (after persist, PR-2), `FollowerAppend` with conflict truncation, `FollowerPersistAck`, `LeaderOnAck` (durable acks only), `Commit` (two durable copies of three, entry of the current term), `LearnCommit`, `Apply` (durable apply cut then view), `Reply` (the ACK: commit, the leader's own durable apply, view published, and the release check), `Timeout`, `Campaign`, `GrantVote` (term and vote durable first), `BecomeLeader`, `Crash`/`Restart`, `ReadIndex` (a quorum-confirmed heartbeat in the leader's term after a committed entry of that term, then the read waits for apply), `Retry` (a lost ACK retried by batch identity answers the original receipt).
- Invariants (each with `\* obligation: I-rmodel-2`): `ElectionSafety`, `LogMatching`, `LeaderCompleteness` (`D7.1-17`), `CommittedOnTwoDurable` (`D7.1-17`, `D16-1`), `NoAckBeforeQuorumDurable` and `NoAckBeforeApply` (`D7.1-17`, `D7.1-20`), `AckedSurvivesAnySingleNodeLoss` (`R11-2`, `D7.2-3`), `StateMachineSafety`, `FollowerNeverAcksUnpersisted` and `NoDoubleVote` (`D7.1-12`), `TruncationNeverCommitted` and `ReplacedEntryNeverAcked` (`D7.1-23`), `ReceiptStable` (`D7.1-20`), `ReadSeesEveryEarlierAck` (`D7.2-4`), `NoAckByLeaderWithoutQuorumObservation` (`C05-15`).
- Mutants, one wrong transition each: `FollowerAcksBeforePersist`, `LeaderCountsOwnBeforePersist`, `CommitPreviousTermByCount` (the thesis figure-8 case), `AckBeforeApply`, `ApplyBeforeCommit`, `VoteBeforePersist`, `AcceptStaleTermAppend`, `TruncateCommitted`, `ReadIndexWithoutQuorum`, `ReadIndexBeforeCommitInTerm`, `CountStaleTermAck`. Strict PR-2 (D112): there is no leader-send-before-persist switch in the model or gate.
- Witnesses (`reach_*`, each violated exactly when its step is reachable): an ACK after a leader change; a conflicting suffix replaced on a follower; a lost ACK retried and answered from the receipt; a read served by a new leader; a crash of the leader after its ACK followed by an election that keeps the entry; a voter restarting with a persisted suffix longer than its last send.
- Bounds (recorded like Task 0.10): three voters (symmetry-reduced), at most 3 terms, 3 entries, 2 crashes, 1 failed persist, bounded message duplication and loss; if `correct` exceeds 2 hours on 16 cores the model is split into election and replication models with the shared invariants stated twice (recorded), not weakened.
- Schedule vocabulary (`"version": 2`, a separate file set): `propose`, `tick` (an election-timeout expiry as an exogenous event), `deliver`, `drop`, `duplicate`, `persist_done` (`ok`), `apply_done`, `crash` (`survive` as in version 1), `restart`, `partition`, `heal`, `read`. `sp-sim` replays them in Task 2.10/2.11 counting skipped events and asserting the boundary the fixture is about.

- [ ] **Step 1:** Write the model and the mutant configurations; run `cargo xtask models check --only <mutants>`. Expected: each mutant fails its named invariant with a trace; export schedules for `FollowerAcksBeforePersist`, `LeaderCountsOwnBeforePersist`, `AckBeforeApply`, `ReadIndexWithoutQuorum`, `TruncateCommitted`.
- [ ] **Step 2:** Run `correct` and the witnesses. Expected: no violation within the recorded bounds; every witness reaches.
- [ ] **Step 3:** Generalize `xtask/src/models.rs` and pin the matrix; add the `xtask` tests. Run `cargo xtask models check` for both models.
- [ ] **Step 4:** Record bounds, distinct states and time in `models/README.md`.
- [ ] **Step 5:** Commit.

### Task 2.4: TLA+ model of snapshot install and rejoin

**Rows:** owns `I-rmodel-4` (invariants) and `I-rmodel-5` (mutants and witnesses); citations and brackets as in Task 2.3.

**Amendments bound here:** the model's install is the single recoverable tuple of Task 2.13 (generation, WAL base index and term, raft frontier and hard state, complete ConfState including the local Raft ID, applied cut, published view; one root compare-and-swap); it covers raft `restore` fast-forwarding a matching log with no install and refusing a ConfState without the local ID; assertions compare generation, configuration, tombstone and identity digests, not root inequality; `RejoinReachesLeaderState` is a witness under fairness, not a state invariant.

**Files:**
- Create: `models/replica/SnapshotInstall.tla`, its configurations and schedules
- Modify: `models/README.md`, `xtask/src/models.rs` (matrix)

**Interfaces:**
- Produces the model of a leader, a lagging or wiped follower and a transfer: the leader cuts (a new generation: the log before the cut is gone except the retained tail of PR-7), a follower whose next index is below the first index needs a snapshot; the snapshot is the leader's verified sealed set at its cut plus the metadata tables (applied cut, receipts, tombstones, deny sets) and the configuration; transfer in chunks that can be lost, duplicated, reordered or stale (a transfer identity `{group, cut, term, digest, id}`); the receiver installs into a new directory, syncs files and the parent, selects it atomically (the generation root), then acknowledges; crash and process death at every step; the receiver builds its own layout (C05-5); a wiped disk joins as a new incarnation.
- Invariants: `InstallIsAllOrNothing` (`D7.1-19`), `ReceiverAcksOnlyAfterDurableInstall` (`D7.1-12`), `NeverInstallBehindCommit` (a snapshot at or below the receiver's commit is ignored), `InstalledStateEqualsLeaderStateAtCut`, `InstallPreservesReceiptsAndDedup` (`D7.2-10`), `ConfigTravelsWithSnapshot`, `LocalLayoutNeverAdopted` (`C05-5`), `StaleTransferRejected`, `RejoinReachesLeaderState` (safety: after the suffix is applied the state digests are equal), `NoPhantomAckFromReplacedIncarnation` and `NoAmnesiaVoter` (`D3-5`, Review Focus 12).
- Mutants: `InstallInPlace`, `SelectBeforeSync`, `AckBeforeInstall`, `InstallOlderSnapshot`, `AdoptSenderLayout`, `AcceptStaleTransfer`, `DropReceipts`, `RejoinWithOldIdentityEmpty`, `SnapshotWithoutConfig`. Witnesses: an install after a cut that removed the follower's next entry; a stale transfer rejected; a crash after select and before ack; a wiped node joining as a new incarnation and catching up.

- [ ] **Step 1:** Model and mutants; run the mutants. Expected: each fails its invariant; export `InstallInPlace` and `AckBeforeInstall` schedules (replayed by Task 2.13).
- [ ] **Step 2:** Run `correct` and the witnesses. Expected: PASS within recorded bounds.
- [ ] **Step 3:** Pin the matrix; document in `models/README.md`.
- [ ] **Step 4:** Run `cargo xtask models check`. Expected: PASS.
- [ ] **Step 5:** Commit.

### Task 2.5: TLA+ model of membership, layout guard and identity

**Rows:** owns `I-rmodel-6` (invariants) and `I-rmodel-7` (mutants and witnesses); citations and brackets as in Task 2.3.

**Amendments bound here:** a voter is a durable `(node ID, member incarnation)` bound to a never-reused Raft ID allocated by control (old and new incarnations of one node differ); a bootstrapping learner is admitted by the control membership record, not by the snapshot's ConfState; ordinary lag is not refusal; `OrphanJointIsLeft` is a leave-after-step-down recovery witness under heal and fairness, not a state invariant; placement intent is distinct from actual membership.

**Files:**
- Create: `models/replica/Membership.tla`, configurations, schedules
- Modify: `models/README.md`, `xtask/src/models.rs`

**Interfaces:**
- Produces the model of one group's configuration changes through the log (joint consensus, learners, leave, replace-node), the placement of the 64 slots and the control group over a set of nodes (three voters of a slot on distinct nodes), the node-local layout (never replicated) and the member handshake (declared format and layout version, incarnation).
- Invariants: `JointQuorumOverlap` (a decision in a transition needs the majorities of both configurations), `NoRemoveBeforeCaughtUp` (a voter is removed or a learner promoted only when the replacement's durable match reached the commit index at the proposal; `D7.2-9`), `SingleChangeInFlight`, `DistinctNodePlacement` and `SlotIdentityFixed` (`D3-1`, `D3-4`), `RefusedMemberNeverVotes` (`D3-5`), `LocalLayoutNeverReplicated` (`C05-5`, `O12-1`), `NoAmnesiaVoter` (an empty or foreign state under an old incarnation never counts or votes), `OrphanJointIsLeft` (a witness and a liveness-free safety check that after a leader change a controller can propose the leave), `ChangeSurvivesLeaderChange`.
- Mutants: `PromoteBeforeCatchUp`, `RemoveBeforePromote`, `TwoChangesInFlight`, `SkipJointForTwoChanges`, `PlaceTwoVotersOnOneNode`, `RehashOnMove`, `AdmitOldFormatMember`, `ReplicateLayout`, `VoteWithEmptyState`. Witnesses: replace-node end to end; orphan joint; refused member.

- [ ] **Step 1:** Model and mutants; run mutants. Expected: each fails its invariant with a trace.
- [ ] **Step 2:** Run `correct` and witnesses. Expected: PASS within bounds.
- [ ] **Step 3:** Pin the matrix; document.
- [ ] **Step 4:** Run `cargo xtask models check`. Expected: PASS.
- [ ] **Step 5:** Commit.

### Task 2.6: TLA+ model of two slots plus control: reservations, cancellation and the barrier saga

**Rows:** owns `I-rmodel-8` (invariants) and `I-rmodel-9` (mutants and witnesses); citations and brackets as in Task 2.3.

**Amendments bound here:** the cancellation fence is committed first and the owner-group evidence is read at or after the fence under a ReadIndex round, evaluating the reservation against every preceding committed entry (committed-but-unapplied and snapshot-covered included); release only if the fence won and the evidence is tied to the fence's cursor; if the batch won it is finalized exactly once; a dropped or unknown fence or evidence keeps the charge. Mutants `EvidenceBeforeFence` (a reservation committing between a negative read and the fence) and `ReleaseOnPreFenceEvidence` replace the earlier ordering; `FenceBeforeEvidence` is restated accordingly; exact fence cursor and slot matching assertions are pinned.

**Files:**
- Create: `models/composed/TwoSlotControl.tla`, configurations, schedules
- Modify: `models/README.md`, `xtask/src/models.rs`

**Interfaces:**
- Produces the composition of the control group and two data slots, each an atomic append-only log (their replication is proved by Task 2.3; the model states that assumption), a router that can crash and a leader call that can be lost. Control holds reservations `{id, slot, bytes, epoch, state}` (reserved, consumed, cancelling, released) and the quota charge. Admission: reserve, propose to the slot, finalize. Slot apply: consume the reservation named by the entry unless a cancellation fence for it precedes the entry in the slot's log (applied-and-rejected), and record consumption as an effect `(group, index, reservation)` that control applies once. Cancellation: a cancellation fence is committed to the slot first, then owner-group linearizable evidence is read at or after the fence under a ReadIndex round covering every preceding committed entry (including committed-but-unapplied and snapshot-covered entries); only if the fence won and the evidence is tied to the fence's cursor may control release and refund. The barrier saga: control commits a closing epoch and an operation, each slot commits its barrier (old-epoch proposals ordered after it are rejected), control records each barrier's cursor, completes; a slot that is unavailable blocks completion; a replica that joins by log or snapshot inherits the barriers before it is ready.
- Invariants: `ChargeConservation`, `ConsumedExactlyOnce` and `EffectAppliedOnce` (`C12-2`, `C05-17`), `NoRefundOfCommitted` and `NoCommitAfterRelease` (`C12-14`), `AmbiguityKeepsCharge` and `TimeoutNeverRefunds` (`C12-13`), `FenceBeforeEvidence`, `CancelVersusCommittedUnappliedResolvesOnce` (`C12-14`), `NoSuccessAfterCompletion` (`C12-8`), `AllBarriersRecordedBeforeComplete` and `UnavailableSlotBlocksCompletion` (`C12-9`), `JoinerInheritsBarriers` (`C12-10`), `ClosingEpochDeniesNewGrants` (`C12-1`), `SourcePolicyChangeFencedLikeDeletion` (`C12-12`).
- Mutants: `RefundOnTimeout`, `ReleaseWithoutFence`, `EvidenceBeforeFence`, `ReleaseOnPreFenceEvidence`, `EvidenceFromAppliedState`, `EvidenceFromFollowerRead`, `CompleteWithoutSlotTwo`, `ReadyBeforeBarrier`, `ConsumeTwice`, `ApplyStaleEpochAfterBarrier`, `FinalizeWithoutDedup`, `RecordWrongCursor`. Witnesses: a cancel racing a committed-but-unapplied append (both outcomes reached); an ambiguous proposal keeps its charge; a saga completing after a heal; a late replica inheriting a barrier.

- [ ] **Step 1:** Model and mutants; run mutants. Expected: each fails its invariant; export `EvidenceFromAppliedState`, `ReleaseWithoutFence` and `ReadyBeforeBarrier` schedules (replayed in Task 2.18).
- [ ] **Step 2:** Run `correct` and witnesses. Expected: PASS within bounds.
- [ ] **Step 3:** Pin the matrix; document.
- [ ] **Step 4:** Run `cargo xtask models check`. Expected: PASS.
- [ ] **Step 5:** Commit.

### Task 2.7: TLA+ model of erasure across voters

**Rows:** owns `I-rmodel-10` (invariants) and `I-rmodel-11` (mutants and witnesses); citations and brackets as in Task 2.3.

**Amendments bound here (D112):** the coordinated cut is a per-voter proof protocol keyed by an operation/fence identity and a coverage epoch; the model covers `retire_org`, `retire_project` and `historical_range` only, entity mode is Phase 5. An acknowledgement is re-validated at receipt issuance against the voter's current `(incarnation, generation, cut, install counter)`; a later install, a delayed pre-fence proposal or a staged old snapshot invalidates it before the receipt issues; the coverage set keeps the old disks of replaced voters until proven gone or acknowledged, so removing a live offline disk from membership never lets a receipt pass; matching bytes of denied applications in the WAL are inside the proof. A deferred switch ends in `erase_pending` then `erase_held` (typed, visible in the residual report), never crossing an unproven suffix and never blocking admission.

**Files:**
- Create: `models/erasure/ErasureVoters.tla`, configurations, schedules, `docs/replication/erasure-across-voters.md` (the protocol in prose, written after the model)
- Modify: `models/README.md`, `xtask/src/models.rs`

**Interfaces:**
- Produces the model of one group of three voters, a deletion predicate and the bytes that match it. A deny fence entry `f` is committed and applied everywhere (logical erasure: rows are hidden at apply; entries matching the predicate after `f` are rejected at ordered apply but their payload bytes sit in the WAL). Every file of a voter is a set of byte holders (WAL generation, snapshot, sealed segments, a received snapshot directory) that may contain matching bytes. A voter erases **its own** files: it picks a local cut `c` at or below its applied index and above every matching entry it has applied, seals a filtered snapshot at `c`, and carries the suffix `(c, last]` into the new WAL generation only if every suffix entry is **proven free** of the predicate by its pinned header (organization, project, signal, time range, admission epoch; no payload decode) and otherwise **waits** (the switch is deferred until the log moves on); it reclaims after the readers close; then acknowledges. The ack is a statement about its own files, tied to `(incarnation, generation, cut)`; a snapshot install withdraws it; a replaced disk (new incarnation) inherits nothing; the receipt waits for every current voter's ack and states its read point (a notice committed after it is covered by the next receipt); a voter that is down blocks the receipt, not the logical deny. Snapshots a leader sends are filtered at their cut; an in-flight snapshot built before the erasure is refused by the receiver (its deny generation is behind) or, if installed, withdraws the ack and triggers a new erasure on that voter.
- Invariants: `AckedVoterHoldsNoMatchingByte` (`O110-8`, `O44-1`), `SwitchOnlyWithProvenFreeSuffix` (`O110-21`), `NoReintroductionAfterAck` (`O110-19`, `O35-1`), `InstallWithdrawsAck` (`O35-1`), `ReplacedDiskInheritsNothing` and `AckIsAboutOwnFilesOfThatIncarnation` (`O43-1`), `ReceiptWaitsForEveryVoter` and `ReceiptStatesReadPoint` (`O44-1`, `O74-1`), `LogicalDenyNeverWaits` (`D12-3`), `ErasureNeverTruncatesCommitted`, `FilteredSnapshotKeepsReceiptsAndRetainedRows` (`D12-6`), `ControlScrubAfterInstall` (`O41-1`: the control domain's filtered generation is rebuilt after an install in an erasure era).
- Mutants: `SwitchIgnoresSuffix`, `SwitchWithoutWaiting`, `AckBeforeReclaim`, `InstallStaleSnapshotNoWithdraw`, `AckSurvivesDiskReplacement`, `SnapshotBuiltUnfiltered`, `ReceiptBeforeAllAcks`, `ReceiptWithoutReadPoint`, `LogicalDenyWaitsForPhysical`. Witnesses: a switch deferred by a matching suffix entry and then completed; a stale snapshot refused; a voter down during the erasure completing after it returns; an install withdrawing a standing ack.

- [ ] **Step 1:** Model and mutants; run mutants. Expected: each fails its invariant with a trace; export `SwitchIgnoresSuffix` and `InstallStaleSnapshotNoWithdraw` schedules (replayed in Task 2.21).
- [ ] **Step 2:** Run `correct` and witnesses. Expected: PASS within bounds.
- [ ] **Step 3:** Pin the matrix; write the protocol document from the model; `cargo xtask models check` for all five models. Expected: PASS (rows `I-rmodel-10` and `I-rmodel-11`; the five models' result record by model is the input the obligation runner reads).
- [ ] **Step 4:** Add the five models' record to the obligation runner input (`target/models/result.json` by model).
- [ ] **Step 5:** Commit.

### Task 2.8: WAL for replication: suffix replacement, hard state, read by index, retained tail

**Rows:** owns `D7.1-23` (suffix replacement) and `D7.1-24` (bounded retained tail, bytes per cut).

**Amendments bound here:** `Storage` is a read seam: the working set the synchronous calls need (uncompacted committed/unapplied range, the pending-conf scan range, `term(first_index-1)`, the snapshot request index) is pinned in memory under admission and compaction bounds. Retained segments carry canonical provenance in the manifest: generation, segment number, certified frontier and length, bounded `{first, last}` index and term ranges and truncation ancestry (or bounded index anchors); the predecessor term at `first_index-1` is preserved, the available range is clamped, a hole is never served, and a segment referenced through repeated cuts is not rehashed on the write path (immutable identity pinned, background verification budgeted). Added tests: `repeated_cuts_with_a_truncation_across_the_retained_live_boundary_serve_the_canonical_log`, `a_hole_in_the_retained_range_is_never_served`, `no_entry_is_written_twice`.

**Files:**
- Modify: `crates/sp-storage/src/wal/{frame.rs,core.rs,recover.rs,group.rs,io.rs}`, `crates/sp-storage/src/{cut.rs,erase.rs,store.rs}`, `docs/storage/format-v1.md`, `models/wal/WalApplyAck.tla` (truncate action; the Phase 0 matrix gains its configurations)
- Test: `crates/sp-storage/tests/{wal_truncate.rs,wal_index.rs,cut_cost.rs}`

**Interfaces:**
- Produces:
  - Frame kind `Truncate{from_index}`: appended, synced and certified like any frame. `WalCore::truncate_and_append(from, inputs)` is one batch (the truncate frame then the new entries); `from` must be above the commit index of the certified hard state, else `AppendError::TruncatesCommitted` (a fatal fault, never an outcome of a valid peer). Recovery replays frames in order, a later frame at an index wins, the proven prefix and the frame-validity rules are unchanged; frames of a replaced suffix are never served, counted or certified again.
  - `LogIndex` (in memory): `term_at(index)` in O(1) from term runs, `locator_of(index)`, `first_index`, `last_index`; rebuilt at open from the certified prefix.
  - Hard state frames carry `{term, vote, commit}`; a commit above the certified last index is corrupt on open.
  - Retained tail (PR-7): at a cut the superseded generation's WAL segments that hold entries from `retain_from = min(apply cut, slowest connected voter's match + 1)` stay on disk read-only, listed in the new generation's manifest with length and digest (verified under the R-2 rules, including by the background pass); `LogIndex` spans the retained segments and the live WAL; `first_index` is `retain_from`; the segments are dropped by the first cut after nothing needs them, when `retain_cap` is exceeded, and by an erasure (they hold payload bytes). No frame is rewritten, so a cut writes the new commands plus one manifest entry per retained segment (bounded by the cap). Defaults are recorded in `format-v1.md`.
- Model: add `TruncateFrom` and its recovery to `WalApplyAck.tla` with mutants `RecoveryIgnoresTruncate` and `TruncateNotCertifiedBeforeAppend` (each must violate `RecoveryNeverDropsAProvenDurableFrame` or `ReleasedIsDurable`); export a schedule replayed by the first test below.

- [ ] **Step 1:** Tests: `a_conflicting_suffix_is_replaced_by_a_durable_truncate_and_recovery_serves_the_replacement` (sim, every boundary, plus the exported schedule; suite `wal-truncate-sim`), `truncating_at_or_below_the_commit_index_is_refused_as_a_fatal_fault`, `a_crash_between_the_truncate_and_the_new_entries_leaves_the_old_suffix_or_the_whole_replacement`, `replaced_frames_are_never_served_or_counted`, `term_and_locator_lookups_answer_from_memory_in_constant_time_and_survive_reopen`, `a_commit_above_the_certified_last_index_is_corrupt`, `a_cut_keeps_a_bounded_retained_tail_readable_and_the_first_index_after_it_is_the_retention_point` (`D7.1-24`), `bytes_per_cut_stay_proportional_to_new_commands_with_a_retained_tail` (the Task 1.6 bound unchanged, ratio 1.25), `a_crash_at_every_cut_step_with_retained_segments_serves_the_old_or_the_new_generation_and_never_a_half_retained_log`, `a_flipped_byte_in_a_retained_segment_is_found_by_the_background_pass`, and the Task 1.4, 1.6 and 1.8 suites unchanged.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement; update `format-v1.md`.
- [ ] **Step 4:** Run them, the Task 1.4/1.6/1.8 suites and `models check`. Expected: PASS.
- [ ] **Step 5:** Commit.

### Task 2.9: Replicated entry format, limits and the largest legal command

**Rows:** owns `D6-18` (the consumption fields and the pinned erasure probe).

**Amendments bound here (D112):** the erasure probe covers `retire_org`, `retire_project` and `historical_range`; entity mode (replay, profile, artifact roots) is Phase 5 (row `O110-20`). Test: `an_entity_mode_predicate_is_refused_by_phase_2_erasure_with_a_typed_error`.

**Files:**
- Modify: `crates/sp-storage/src/entry.rs`, `crates/sp-model/src/batch.rs`, `docs/storage/format-v1.md`
- Create: `docs/replication/peer-v1.md` (entry size and message limits section; the rest in Task 2.12)
- Test: `crates/sp-storage/tests/entry_limits.rs`

**Interfaces:**
- Produces entry kinds in the replicated payload: `Batch` (as `SPBE` version 1 plus the consumption fields `{reservation ID, admitted bytes, new series count}` replacing the opaque token), `Fence` (deny fence and barrier), `CancelFence{reservation}`, and the pinned **erasure probe** in the header: organization, project, source, the set of signals and the min and max observation time of its records, and the admission policy epoch, readable without decoding records (rows `D6-18` and `O110-21`). `MAX_ENTRY` is computed, not guessed: design section 6 gives 4 MiB decompressed, 512 records, 256 KiB per record and normalization adds per-record headers, rendered log lines and the owner keys; the constant is the proven maximum plus the reservation overhead, below `MAX_PAYLOAD` (16 MiB) and stated in the peer document with the derivation. Raft limits derive from it: `max_size_per_msg`, `max_uncommitted_size` (at least one maximal entry), the transport frame bound.
- The adapter refuses a proposal above `MAX_ENTRY` before `propose` (`TooLarge`, non-retryable) and a peer message above its bound before decode.

- [ ] **Step 1:** Tests: `the_largest_legal_normalized_batch_encodes_below_the_entry_bound_and_round_trips`, `a_batch_above_the_bound_is_refused_before_proposal`, `the_erasure_probe_is_derived_from_the_header_without_decoding_records` and `a_probe_never_misses_a_matching_record` (property test against full decode), `the_consumption_fields_round_trip_and_a_mismatch_with_the_batch_is_applied_rejected`; the end-to-end passage through the WAL frame and the transport is the test of Task 2.12.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run them and the Task 1.6 suites. Expected: PASS.
- [ ] **Step 5:** Commit.

### Task 2.10: `sp-sim` cluster harness and schedule replay

**Rows:** owns `I-sim-15` and `I-sim-16`.

**Amendments bound here:** a cluster restart changes the ephemeral owner generation, never the durable member incarnation; only a disk wipe creates a new incarnation and a new Raft ID.

**Files:**
- Create: `crates/sp-sim/src/{cluster.rs,schedule.rs}`
- Modify: `crates/sp-sim/src/{net.rs,clock.rs,history/*}`, `docs/obligations/infrastructure.md` (rows `I-sim-15`, `I-sim-16`)
- Test: `crates/sp-sim/tests/{cluster.rs,schedule.rs}`

**Interfaces:**
- Produces `Cluster` of N nodes, each with its own `SimDisk`, clock (offset and drift, set per node) and incarnation; faults: crash and restart of a node (the ephemeral owner generation changes while the durable member incarnation stays; completions of the old generation stay deliverable and identifiable), disk wipe with a new incarnation and Raft ID, per-link and asymmetric partitions, message drop, duplicate, reorder and delay, a stalled disk (operations never complete for a stated virtual time), slow apply. `Schedule::replay(&mut Cluster, schedule)` takes the exogenous events of the models (version 2 vocabulary) and **counts skipped events**; `run_with_history` feeds client histories (appends, receipt lookups, reads, with the outcome class of each) into the Phase 0 checkers: `check_durable` and `check_linearizable` against the spec model, with per-node outcomes. A failure prints `SP_SIM_SEED`, `SP_SIM_SUITE` and the build digest; the same seed replays the same trace byte for byte.

- [ ] **Step 1:** Tests: `the_same_seed_gives_the_same_cluster_trace` (1,000 seeds), `a_crashed_nodes_completions_are_delivered_after_its_restart_and_identified_stale`, `a_wiped_disk_comes_back_with_a_new_incarnation`, `an_asymmetric_partition_cuts_one_direction_only`, `a_stalled_disk_never_completes_for_the_stated_time_and_other_nodes_continue`, `a_schedule_replay_counts_skipped_events`, `per_node_clock_skew_changes_tick_times_not_the_logical_trace_of_other_nodes`.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run them with `cargo xtask lint-seams`. Expected: PASS.
- [ ] **Step 5:** Commit.

### Task 2.11: `sp-replica` core: raft adapter and ready driver (sans-IO)

Starts after Task 2.1 records its decision, Task 2.3 is green and Tasks 2.8 and 2.10 have landed.

**Rows:** owns `D7.1-12`, `D7.1-17`, `D7.1-18`, `O103-1`, `I-rep-1` and `I-rmodel-12` (every exported model schedule replays against the real cores and counts skipped events; later tasks cite it for theirs).

**Amendments bound here:** the Ready loop is Global Constraint 1 exactly (`advance_append_async` and `on_persist_ready` return `()`; `LightReady` is not used; all messages held until certified, strict, no flag). The adapter has a single WAL owner: `GroupCore` keeps `WalCore` and its `Wal(Completion)` events and `ReplicaCore` emits persist requests to it and receives the certified locator, with no second writer and no duplicate payload write; the release gate becomes asynchronous. Storage miss policy: only `entries` called with an async-capable context may return `LogTemporarilyUnavailable`; a fetch carries `(generation, term, index range)` and a stale completion is dropped. Tick test: scheduled, delivered and emitted tick times are distinguished; owner work per turn is bounded (decode, cache materialization, bounded copying and apply scheduling) with fair priority for ticks, completions and peer progress; a stalled leader's disk migrates leadership and releases no ACK, while an unaffected group sees no new election. Added tests: `raft_miss_paths_on_a_real_rawnode_stay_correct`, `a_late_fetch_from_another_term_is_dropped`, tick progress with real blocked workers plus maximum-sized messages, snapshots and saturated queues.

**Files:**
- Create: `crates/sp-replica/src/{storage.rs,node.rs,ready.rs,fence.rs,errors.rs,sim_suite.rs}`
- Modify: `xtask/src/lint_seams.rs` (core crate `sp-replica`, host files exempt), `docs/obligations/suites.md`
- Test: `crates/sp-replica/tests/{core.rs,ready_order.rs,tick.rs,cluster_sim.rs,schedules.rs}`

**Interfaces:**
- Produces `ReplicaCore` (one group; sans-IO): `on_event(Event) -> Vec<Action>`.
  - Events: `Tick`, `Message(PeerMessage)`, `Propose{token, payload}`, `ProposeConfChange`, `ReadIndex{token}`, `Persisted{number, result}`, `Applied{upto}`, `EntriesFetched{ctx, entries}`, `SnapshotBuilt`, `Unreachable(peer)`, `SnapshotStatus{peer, ok}`, `TransferLeader`.
  - Actions: `Persist{number, snapshot, entries, hard_state, must_sync}` (executed by the group's WAL: Task 2.8), `Send{to, message}` (only after the `Persisted` of the `Ready` that produced it, PR-2), `Apply{entries}` (committed and locally persisted), `ReadReady{token, index}`, `Reply{token, Outcome}`, `FetchEntries{ctx, low, high}`, `FetchSnapshot`, `LeaderChanged{leader, term}`.
  - The driver step per group is the Global Constraint 1 loop: take inputs without blocking; on `has_ready`, extract the `Ready` whole, update the in-memory `Storage` view, `advance_append_async`, hand the ordered persist to the single WAL owner, hold all messages; on the certified completion call `on_persist_ready`, release the held messages and pull the next `Ready` (its committed entries are applied); on `Applied` call `advance_apply_to`. The miss policy and the single-WAL-owner seam are defined in "Amendments bound here" above.
  - Config: `pre_vote`, `check_quorum`, `ReadOnlyOption::Safe`, tick 100 ms, election window 10 to 20 ticks and heartbeat 1 tick (recorded and tested; the main plan's tick-lag bound is 20% of the election timeout), per-node timeouts from `TimeoutSource`.
  - Proposal tokens tie to `(term, index)`: a committed entry at the proposed index with a different term is a definite `NotCommitted` (retryable: a leader change), the same entry is applied, a deposed leader with an undecided entry reports `Ambiguous` at its deadline.
- Suites (register in `suites.md`): `repl-commit-sim`, `repl-crash-sim`, `repl-partition-sim`, `repl-elect-sim`, `repl-tick-sim`, `repl-model-sim` (schedule replays), each over `Cluster` with `check_durable`/`check_linearizable`.

- [ ] **Step 1:** Tests:
  - `a_follower_sends_no_response_before_its_entries_and_hard_state_are_certified` and `no_message_of_a_ready_leaves_before_the_ready_is_certified_for_leader_and_follower` (sim, every operation boundary; replays the exported `FollowerAcksBeforePersist` and `LeaderCountsOwnBeforePersist` schedules and asserts the boundary).
  - `a_vote_is_never_granted_twice_in_a_term_across_a_crash`.
  - `commit_needs_two_durable_copies_of_three_and_never_counts_an_unpersisted_leader_entry`.
  - `a_conflicting_suffix_on_a_follower_is_replaced_and_the_old_entries_are_never_applied_or_acknowledged`.
  - `advance_apply_is_not_called_before_the_apply_is_durable` and `committed_entries_are_applied_only_after_local_persistence`.
  - `a_deposed_leader_never_acknowledges_an_entry_that_did_not_commit` (partition the leader, propose, heal).
  - `ticks_and_heartbeats_are_processed_on_schedule_while_the_disk_is_stalled_and_apply_is_slow` (virtual time: disk stalled 5 s, apply slowed 10×; no tick is late, no leader change; also on the real core with a driver whose disk panics inside any raft call).
  - `the_same_seed_gives_the_same_trace_for_three_voters_across_1000_seeds`.
  - `a_proposal_above_the_entry_bound_is_refused_before_propose_and_a_proposal_to_a_follower_is_refused_not_forwarded`.
  - `restart_recovers_hard_state_conf_state_and_applied_cut_and_replays_committed_unapplied_entries_before_serving`.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run them, `cargo xtask lint-seams` and `models check`. Expected: PASS.
- [ ] **Step 5:** Commit.

### Task 2.12: Peer transport (mTLS) and the peer wire format

**Rows:** owns `I-rep-4`, `I-rep-6`, `I-rep-7`, `D6-17` and `D3-3`.

**Files:**
- Create: `crates/sp-replica/src/net/{wire.rs,tls.rs,conn.rs,flow.rs,server.rs,mod.rs}` (the tokio shell, not a core), `docs/replication/peer-v1.md`
- Modify: `docs/support/rust-dependencies.md` (tokio, rustls, ring, pki types, SAN reader, `rcgen` dev)
- Test: `crates/sp-replica/tests/{wire.rs,net_loopback.rs,net_sim.rs,peer_tls.rs}`

**Interfaces:**
- Produces `trait PeerNet` (the boundary both drivers implement: the simulator's `SimNet` adapter and the tokio shell). Wire format version 1: handshake `{format, node ID, incarnation, role, layout version}`, then frames `{version, kind, group, length, crc32c}` with kinds `Raft`, `SnapshotChunk`, `LeaderCall`, `LeaderReply`, `Ping`; messages are bounded by `MAX_ENTRY` plus a fixed overhead before any allocation; every decoder returns an error, never panics. Per-peer bounded queues by bytes and count; a full queue reports `Unreachable` to the core; snapshot chunks travel on their own connection or lane and never delay heartbeats (priority, tested); reconnect backoff is seeded.
- Peers authenticate with installation-issued certificates under the installation CA; the node ID and the role come from the certificate (role-bound endpoints: a `peer` certificate is refused on any other endpoint and the reverse); a peer with a certificate of another installation, an expired one, a wrong role or a node ID not in the membership is refused before the first frame is decoded. Issuance and rotation are Phase 3 (`sp-auth` and config); tests use a test PKI.

- [ ] **Step 1:** Tests: `every_wire_decoder_rejects_truncated_oversized_and_unknown_input_without_panic` (plus a fuzz target registered for Task 2.23), `a_peer_without_a_valid_certificate_of_this_installation_and_role_is_refused_before_any_frame_is_decoded`, `a_wrong_role_endpoint_is_refused`, `the_largest_legal_entry_passes_codec_wal_frame_and_the_transport_as_one_entry_and_a_larger_one_is_refused_before_decode` (loopback, real sockets), `a_full_peer_queue_reports_unreachable_and_never_grows_past_its_bound`, `snapshot_chunks_do_not_delay_heartbeats`, `the_simulated_and_the_real_transport_carry_the_same_messages_in_the_same_order_per_group`, `a_handshake_with_an_unknown_format_or_layout_version_is_refused`.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement; decide the SAN reader (candidate `x509-parser` or an owned fuzzed reader) with its ledger row and `cargo deny`; vendor on a lab VM with egress.
- [ ] **Step 4:** Run them on a lab VM (loopback). Expected: PASS.
- [ ] **Step 5:** Commit.

### Task 2.13: Snapshots: build, transfer, install, retained tail

**Rows:** owns `D7.1-19`, `D7.1-25`, `D7.1-26`, `D7.1-27`, `D7.1-28` and `C05-5`.

**Amendments bound here:** the install is one recoverable transition. The transfer is authenticated, fully staged and verified outside the owner loop; the snapshot is offered to `step` only when the staged set is complete; the tuple `{generation, WAL base index and term, raft frontier and hard state, complete ConfState including the local Raft ID, applied cut, published view}` is committed by one root compare-and-swap and recovered whole. Raft's `restore` may fast-forward a matching log with no install or refuse (local ID absent from ConfState, index not above commit): both are defined outcomes and files are never selected for a snapshot raft refused. A snapshot missing any metadata table (applied cut, receipts, tombstones, deny sets, configuration) is refused (`D7.1-26`). The snapshot content is a `peer-v1` format contract (chunk size, identity, digest, atomic select). Added tests: `a_restore_fast_forward_installs_nothing`, `a_snapshot_not_listing_the_local_id_is_refused`, `a_crash_between_step_and_select_recovers_the_whole_old_tuple`, `a_snapshot_missing_any_metadata_table_is_refused`.

**Files:**
- Create: `crates/sp-replica/src/snapshot.rs`, `crates/sp-storage/src/{snapshot_send.rs,snapshot_install.rs}`
- Modify: `crates/sp-storage/src/{snapshot.rs,cut.rs,store.rs}`, `crates/sp-replica/src/{node.rs,net/*}`, `docs/replication/peer-v1.md`, `docs/storage/format-v1.md`
- Test: `crates/sp-storage/tests/snapshot_install.rs`, `crates/sp-replica/tests/{snapshot_sim.rs,snapshot_kill.rs,snapshot_net.rs}`

**Interfaces:**
- Consumes the Task 2.4 model. Produces: the sender pins the verified sealed set of its current generation at its cut and the metadata tables at that cut (applied cut, receipts and their deadlines, tombstones, deny sets, configuration); `Storage::snapshot` returns `SnapshotTemporarilyUnavailable` until the pinned plan exists and then metadata plus a transfer token (small, inside the raft message); chunks stream out of band with a transfer identity `{group, cut, term, digest, id}`, per-chunk checksum, flow control and a bound on concurrent snapshots per node; `report_snapshot` closes the transfer. The receiver stages into a new directory, verifies every sealed file's digest (the Phase 1 verified-set machinery, R-2), builds **its own** manifest and generation root (never copies the sender's root or layout, C05-5), syncs files and every parent, selects the generation by compare-and-swap, only then lets the raft `Ready` that carries the snapshot be certified; stale or foreign chunks are dropped; a snapshot at or below the receiver's commit is ignored.
- Measurement kept for the gate: snapshot bytes against state, transfer time at the lab's NIC cap, the effect of the retained tail on the number of snapshots after a 30 s restart (the arbitration of the payload-in-WAL question under D110 left snapshot size and transfer pressure as a Phase 2 measurement).

- [ ] **Step 1:** Tests: `an_install_is_all_or_nothing_at_every_operation` (sim, plus the exported `InstallInPlace` and `AckBeforeInstall` schedules), `an_install_after_a_process_kill_at_chunk_received_staged_files_synced_dirs_synced_selected_and_acked_serves_the_old_or_the_whole_new_generation` (process kill), `the_receiver_builds_its_own_layout_and_never_adopts_the_senders_root` (compare the receiver's root bytes with the sender's), `receipts_and_dedup_survive_an_install_and_a_retry_returns_the_original_receipt`, `a_stale_or_foreign_transfer_is_dropped`, `a_snapshot_behind_the_receivers_commit_is_ignored`, `a_follower_inside_the_retained_tail_is_caught_up_by_log_and_one_beyond_it_by_snapshot`, `at_most_the_bounded_number_of_snapshots_are_in_flight_per_node`, `a_snapshot_transfer_does_not_delay_heartbeats_or_ticks`, `a_wiped_node_with_a_new_incarnation_is_rebuilt_by_snapshot_and_read_back_in_full` (loopback transport).
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run them and the Task 1.8 erasure suites. Expected: PASS.
- [ ] **Step 5:** Commit.

### Task 2.14: Membership, placement, identity and the layout guard

**Rows:** owns `D3-1`, `D3-4`, `D3-5`, `D3-8`, `D7.2-9`, `D7.2-10`, `C05-14` and `O12-1`.

**Amendments bound here:** identity as in Task 2.5 (never-reused Raft IDs, learner admission by the control record, ordinary lag not refused); layout commands are the D112 C05 amendment (PR-9) with placement intent distinct from membership; `layout.rs` is created here and Task 2.17 consumes it; placement enforces three distinct declared failure domains and unique physical `storage_identity` (`D3-8`, R-42); the PR-10 non-voter `Unsupported` refusal is owned and tested by Task 2.15 (`D7.2-4`).

**Files:**
- Create: `crates/sp-replica/src/{membership.rs,identity.rs}`, `crates/sp-control/src/layout.rs` (commands of PR-9 land in Task 2.17's framework; the table here)
- Modify: `crates/sp-replica/src/{node.rs,net/*}`, `docs/replication/peer-v1.md`
- Test: `crates/sp-replica/tests/{membership_sim.rs,identity.rs,layout_guard.rs}`

**Interfaces:**
- Consumes the Task 2.5 model. Produces the membership controller per group: add learner, wait for catch-up (the learner's durable match reaches the commit index at proposal, by log inside the retained tail, else by snapshot), promote through joint consensus, leave joint, remove; it proposes the leave itself after a leader change (the orphan-joint case of the audit); one change in flight; a removal before the replacement caught up is refused with a typed error; configuration is applied in the same metadata transaction as the applied cut so a restart reports the configuration at the applied index. Placement: 64 slots plus the control group, three voters of a group on distinct nodes (rendezvous selection over nodes and their failure-domain labels, recorded per slot in control's layout table), slot identity never changes (no rehash on moves), moves by joint membership. Identity: a node creates its incarnation with its first domain; it is recorded in the control membership; a handshake or an open that finds a missing, shorter or different state refuses the member (typed refusal pointing to replace-node or restore, D86) and an amnesiac voter never votes; `replace-node` adds the new incarnation as a learner of every group it hosted (bounded concurrent installs), promotes it and removes the old one.
- The local layout (generation roots, manifests) is never replicated; a node leading no group still cuts, flushes and compacts.

- [ ] **Step 1:** Tests: `removing_a_voter_before_its_replacement_caught_up_is_refused`, `a_joint_change_preserves_quorum_overlap_under_leader_changes_and_partitions` (sim, with the exported schedules), `an_orphan_joint_state_after_a_leader_change_is_left_by_the_new_leader`, `three_voters_of_a_slot_are_always_on_distinct_nodes_and_a_move_never_changes_the_slot_of_any_key`, `a_member_with_an_unknown_format_or_layout_version_is_refused_and_never_votes`, `a_voter_started_over_an_empty_or_foreign_state_is_refused_as_that_member_and_does_not_vote`, `replace_node_rebuilds_every_group_of_a_lost_node_and_no_acked_record_is_missing`, `membership_changes_preserve_receipts_and_dedup`, `a_follower_that_leads_no_group_cuts_flushes_and_compacts_without_a_leader_term_or_quorum_read`.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run them with the Task 2.11 and 2.13 suites. Expected: PASS.
- [ ] **Step 5:** Commit.

### Task 2.15: Leader calls, forwarding, ReadIndex, fences and the fault map

**Rows:** owns `D7.2-4`, `D7.2-11`, `D7.2-13`, `C05-15`, `C05-19`, `D3-7`, `O104-1`, `O104-2`, `O104-3` and `O104-4`.

**Amendments bound here:** untyped transport faults map to a non-retryable typed fault without `Retry-After`; a deposed-leader read fence answers not-served, never false absence; a node hosting no voter of a slot answers a typed non-retryable `Unsupported` refusal naming the slot (PR-10, `D7.2-4`); the retry test asserts identical receipts; the idempotency key per kind is pinned (command ID, reservation or batch ID, batch identity); an ordered apply rejection maps to `AppliedRejected` for any kind; settlement is not a leader-call kind unless Task 2.18 defines its DTO, window-ID identity and reducer (the gap is recorded for the owner). A ReadState produced earlier, forwarded from a follower or delivered after a step-down is never reused as a leadership lease (Global Constraint 5); a fence token binds term, role and a live quorum observation, and its revision is the durable applied configuration revision (joint enter and leave, snapshot and restart included).

**Files:**
- Create: `crates/sp-replica/src/{call.rs,reads.rs,faultmap.rs}`
- Modify: `crates/sp-replica/src/{fence.rs,node.rs,net/*}`, `crates/sp-model/src/{fault.rs,outcome.rs}` if a cause is missing
- Test: `crates/sp-replica/tests/{calls.rs,reads.rs,faultmap.rs,fence.rs}`

**Interfaces:**
- Produces leader calls of four kinds (admission, finalization, settlement, slot append): request `{call ID (caller node, incarnation, sequence), kind, payload}`, answered by the leader; each kind is idempotent by an identity the effect itself carries (command ID, reservation or batch ID, window ID, batch identity), so a retry never double counts, whether the connection dropped before the send, after the leader applied, or after the reply was lost. Follower `Engine::append` forwards to the leader; acknowledgement is sent only after quorum fsync and apply at the leader.
- Fault map (a test table, stage reached × cause → outcome and retryability): no leader known, leader unreachable before the send → `NotCommitted`, retryable no-leader; send completed and no reply → `Ambiguous` unless the call kind is idempotent (then retried within the deadline, finally `Ambiguous` with the same identity); leader deposed with an undecided entry → `Ambiguous`; proposal dropped (uncommitted limit, transfer) → `NotCommitted`, retryable only where the producer knows it is transient; a minority leader (`check_quorum`) → no-leader; a latch, closing or failed-closed node → non-retryable, no `Retry-After`; apply rejection → `AppliedRejected`; quorum lost on a read fence → retryable.
- ReadIndex: `read_fence(ctx, group)` returns the quorum-confirmed commit cursor (`ReadOnlyOption::Safe`, follower requests forwarded by the library to the leader), `wait_applied(cursor)` honours the caller's deadline (default latest reads wait at most 5 seconds) and answers `stale`; a node hosting no voter of a slot answers a typed non-retryable `Unsupported` refusal naming the slot (PR-10, `D7.2-4`). Fences: `leadership(group) -> FenceToken{group, term, revision}` (PR-8) issued only to the live leader; `validate_fence(token)` runs a fresh ReadIndex round and fails `stale` on a different term or revision. Rule workers and outbox leases (Phases 4 and 5) consume these.

- [ ] **Step 1:** Tests: `a_connection_dropped_after_the_leader_applied_then_retried_counts_once` (each of the four kinds; sim and loopback), `a_transport_failure_before_the_send_is_no_leader_retryable_and_after_the_send_ambiguous_unless_idempotent`, the fault-map table as one test per row, `a_partitioned_leader_serves_no_read_index_and_acknowledges_no_lookup` (the exported `ReadIndexWithoutQuorum` schedule), `a_read_waits_for_the_applied_cursor_then_answers_stale_never_absent`, `a_non_voter_node_answers_unsupported_naming_the_slot` (`D7.2-4`, PR-10), `a_fence_token_dies_with_its_term_or_with_a_membership_change`, `a_follower_forwards_an_append_and_the_leader_acknowledges_only_after_quorum_fsync_and_apply`.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run them. Expected: PASS.
- [ ] **Step 5:** Commit.

### Task 2.16: The replicated engine

**Rows:** owns `D7.1-20`, `D7.1-21`, `D16-1`, `D3-6`, `D7.2-6`, `D7.2-8` and `R11-2`.

**Amendments bound here:** the ACK path schedules a Safe ReadIndex round explicitly after commit in the leader's term and apply, binds it to `(term, request, applied)` and releases only while the same owner still holds the term; the release check reads the PR-5 applied-watermark authority cell in the same owner step; the single-WAL-owner seam and asynchronous release gate are those of Task 2.11. A node hosting no voter answers `Unsupported` (PR-10, `D7.2-4`); `D7.2-6` includes per-shard watermarks, a missing shard as an error for rules and a marked partial result only if allowed.

**Files:**
- Modify: `crates/sp-storage/src/{group.rs,engine.rs,apply.rs,store.rs,view.rs,sim_suite.rs}`, `crates/sp-replica/src/node.rs`
- Test: `crates/sp-storage/tests/{group_sim.rs,append.rs}` (the Phase 1 suites, unchanged), `crates/sp-replica/tests/{engine_sim.rs,engine_kill.rs}`

**Interfaces:**
- Produces: `GroupCore` takes `CommitAdvanced{term, index}` from `ReplicaCore` (committed and locally persisted); the single-voter derivation is deleted (PR-6). Every voter runs the same apply pipeline (`CommitMeta` with the applied cut, outcomes and receipts, then `PublishView`); the leader replies with the token's outcome only after its own durable apply and view, and the release check (scope, published deny epoch, PR-5 authority freshness) in the same owner step as the reply. Open: raft state from the WAL and metadata (`applied` from the applied cut), committed-unapplied replay before the group serves. `Engine::scan` fans out over groups with per-group watermarks; a group without quorum or reachable voter is a typed error unless the request allows partial, then the result is marked partial and names the group; rules always set `AllowPartial=false` and never receive a partial result. A latched or unready group refuses its operations; the node is unready as in R-27 for any voter-group latch.

- [ ] **Step 1:** Tests: the Phase 1 suites unchanged on the one-voter replica path (`D3-6`); `three_voters_survive_a_crash_of_any_one_node_at_every_operation_boundary_with_checked_histories` (sim, all 65 groups sampled and 3 groups exhaustively; `check_durable`, `check_linearizable`); `a_crash_between_persist_and_send_or_ack_never_loses_an_acked_entry` (sim and process kill with a parent-side reply witness); `no_message_leaves_before_its_entries_are_durable` (process kill); `a_minority_partition_stops_admission_and_a_deposed_leader_never_acknowledges`; `a_retry_after_a_lost_ack_returns_the_original_receipt_from_any_voter`; `a_scan_with_a_missing_group_is_a_typed_error_or_a_marked_partial_result_and_never_a_silent_miss`; `a_follower_serves_a_read_after_a_read_index_fence_and_never_below_it`; `fault_injection_at_every_write_sync_apply_receipt_and_snapshot_step_never_acknowledges_before_durable_state` (suite `repl-fault-sim`).
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement; remove the single-voter commit derivation and any code it made obsolete.
- [ ] **Step 4:** Run them, the Task 1.4 to 1.8b suites and `models check`. Expected: PASS.
- [ ] **Step 5:** Commit.

### Task 2.17: `sp-control`: framework, domain and authority view

**Rows:** owns `I-rep-5`, `O107-1`, `C05-6`, `C05-16`, `C05-18`, `C05-20`, `O4-1`, `O32-1`, `O86-1`, `O84-1`, `O102-1`, `I-ctl-1`, `I-ctl-2`, `I-ctl-4`, `D4-8` and `D7.1-22`.

**Amendments bound here:** the authority view is the PR-5 applied-watermark cell (control group, term, applied index), with no wall-clock input, starting empty after a restart or install and refusing `stale` until published; a closing epoch hides affected reads at once. The retry table has the replicated exclusion floor of PR-3 (lookup existing ID first, changed body under the same ID conflicts, then the floor; identity by leader admission sequence; persisted and snapshotted; pruning bounded per command), and cuts honour the 1 s open-to-ready bound of PR-4 with its fixture and worst retained tail stated. Named per-record tables (`AdmissionLedger`, `SettlementLedger`, `RetryTable`) sit behind a narrow cost/bounds trait instead of a generic `Table<K, V>`. The control snapshot has its own format section in `control-v1.md` (chunk size, identity, digest, atomic select). Added tests: `a_pruned_command_below_the_floor_is_stale_and_never_reapplied` (including the count-triggered case and a retry with a restamped time), `a_fresh_heartbeat_does_not_refresh_a_stale_policy_image`, `the_control_proposal_under_test_was_dropped_then_retried_within_the_bound_while_other_work_continued` (names the counter: the targeted proposal's drop and retry events; `O107-1`, `I-ctl-2`); the cost test measures actual write submission (WAL, frontier, metadata, cut amortization) with a pinned reader.

**Files:**
- Create: `crates/sp-control/{Cargo.toml,src/{lib.rs,command.rs,table.rs,apply.rs,state.rs,retry.rs,effects.rs,snapshot.rs,authority.rs,layout.rs,store.rs,sim_suite.rs}}`, `docs/storage/control-v1.md`
- Modify: `xtask/src/lint_seams.rs` (core crate `sp-control`), `docs/obligations/suites.md`
- Test: `crates/sp-control/tests/{command.rs,tables.rs,determinism.rs,snapshot.rs,cadence.rs,starvation_sim.rs,authority.rs}`

**Interfaces:**
- Produces the control domain: its own `Domain`, WAL, redb database (per-record ledger tables from the start, D84, D85, D108), owner loop and I/O pools, independent of the data groups' pools (`I-ctl-2`), replicated by `ReplicaCore`.
  - `Command{id, issued_at, precondition, body}` with `Precondition::{None, Version(key, v), Records(keys and versions), Global(revision)}`; a closed `Body` enum whose reducers ship in the task that owns them (Phase 2 ships the commands of Task 2.18 and the layout commands of PR-9; later phases add variants with their rows through the same narrow cost/bounds table trait). The contracts' closed list is complete at the end of Phase 5.
  - Apply is pure: `apply(&mut Txn, &Entry) -> Outcome` with no clock, randomness or network (`lint-seams`); the entry carries the leader-assigned admission sequence and timestamp; a command below the replicated exclusion floor is `Stale` (PR-3); a duplicate command ID returns its original result (or `Conflict` on changed content); `Result{revision, affected, cursor}`.
  - Named per-record tables (`AdmissionLedger`, `SettlementLedger`, `RetryTable`) behind a narrow cost/bounds trait: typed records of bounded size (D86), the write set is accounted (`bytes_written()`), an admission touches only its own keys.
  - Snapshot: compact, chunked so no record exceeds the record limit; install replaces the store in a new generation; a missing or mismatched state store is a typed refusal pointing to replace-node or restore.
  - Cut cadence (PR-4) and the control cut through the generation machinery; `AuthorityView` published as an immutable cell from control apply with its applied watermark `(control group, term, applied index)` and no wall-clock or heartbeat contact time (policy epoch, closing and retired scopes, tombstones and barriers) for `sp-storage` release checks (PR-5).
  - Writer fairness: a control writer that keeps losing the proposal race is not starved under saturating intake; its retry earns a bounded turn, limited by a duty cap (rows `O107-1` and `C05-18`).

- [ ] **Step 1:** Tests: `a_duplicate_command_id_returns_the_original_result_and_applies_once`, `an_unknown_command_or_a_stale_expected_version_is_refused_typed`, `a_command_older_than_the_retry_window_is_stale_and_pruning_never_reapplies` (`O4-1`), `the_same_log_gives_identical_table_digests_on_every_voter_and_after_replay` (`C05-16`), `a_commit_writes_only_the_keys_it_touches` (write-set test with a generic book fixture, `O84-1`), `bytes_per_control_commit_do_not_depend_on_total_state` (`I-ctl-1`: fixture records 1,000 versus 100,000, ratio 1.25, absolute figure recorded; the admission, settlement, plan and evaluation shapes are `I-ctl-3` in Task 2.18), `a_control_snapshot_is_chunked_below_the_record_limit_and_installs_atomically` (`O86-1`), `a_missing_or_mismatched_state_store_refuses_with_a_typed_error_naming_replace_node_or_restore`, `a_reopen_replays_only_the_tail_since_the_last_control_cut_and_is_ready_within_the_bound` (`O32-1`), `a_control_write_completes_while_every_voters_intake_is_saturated_and_proposals_are_dropped` (sim, deterministic; `O107-1`, Review Focus 6), `control_commits_are_not_delayed_by_a_stalled_data_group_disk` (sim, `I-ctl-2`), `a_release_check_refuses_stale_when_the_control_view_watermark_is_behind_or_unpublished` (`D4-8`, PR-5), `instance_scope_and_login_commands_are_not_stale_because_of_unrelated_commits` (`O102-1`), and `xtask lint-seams` over the control core (`I-rep-5`).
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement; write `control-v1.md` (tables, keys, record limits, the retry window, the cadence numbers measured).
- [ ] **Step 4:** Run them. Expected: PASS.
- [ ] **Step 5:** Commit.

### Task 2.18: Control commands: reservations, quotas, fences, the barrier saga and effects

**Rows:** owns `C03-8`, `C03-9`, `D6-11`, `P-ingest-8`, `P-ingest-11`, `P-ingest-12`, `C12-1`, `C12-2`, `C12-3`, `C12-8` to `C12-16`, `C05-17`, `C05-21`, `O85-1`, `O46-1`, `O49-1`, `O82-1`, `D7.3-4`, `D7.3-9`, `D6-14` and `I-ctl-3`.

**Amendments bound here:** cancellation order as in Task 2.6 (fence first, evidence at or after it); DTO owners are fixed by D112 (PR-9): `SetQuota`, `RecordBarrier`, `CancelReservation`. The audit-append route of the spec and the per-record delta are one mechanism (an append-only record per audited read). Added tests: `a_batch_committing_between_the_negative_read_and_the_fence_is_consumed_not_refunded`, `an_audit_delta_is_appended_without_rewriting_prior_state` (`O49-1`), `a_reservation_charges_organization_project_source_bytes_and_canonical_series_before_the_proposal` (`P-ingest-8`), `cardinality_is_canonical_per_project_not_per_producer` (`C12-15`). The restore-authority checkpoint that completes a deletion is Phase 5.

**Files:**
- Create: `crates/sp-control/src/{reserve.rs,fence.rs,policy.rs,audit.rs,pump.rs}`; `crates/sp-storage/src/{reservation.rs,fence_entry.rs}` (data-side consumption ledger and fence apply)
- Modify: `crates/sp-control/src/{command.rs,state.rs,authority.rs}`, `crates/sp-storage/src/{apply.rs,group.rs}`
- Test: `crates/sp-control/tests/{reserve.rs,fence.rs,policy.rs,effects.rs,saga_sim.rs,cost.rs}`, `crates/sp-replica/tests/cluster_control_sim.rs`

**Interfaces:**
- Consumes the Task 2.6 model. Produces the commands `ReserveAdmission`, `FinalizeAdmission`, `CancelReservation` (reservation bound to batch hash, slot, policy epoch, admitted bytes and new canonical series IDs, charged against organization, project and source quotas), `SetQuota`, `PolicyChange` (epoch advance), `BeginFence`, `RecordBarrier`, `CompleteFence`, `DeleteScope` (global revision precondition, `O82-1`), `Audit` (per-record deltas, `O49-1`); the data-side apply that consumes a reservation exactly once, rejects a token under a committed cancellation fence, rejects old-epoch entries ordered after a barrier, and records consumption as an effect `(group, index, reservation)`; the effect pump on each data leader proposes `FinalizeAdmission` to control through a leader call in index order and checkpoints its cursor; control applies an effect iff its index is above the group's high-water mark (one record per group, bytes independent of history). Cancellation: the cancellation fence is committed to the owner slot first, then owner-group linearizable evidence is read at or after the fence under a ReadIndex round covering every preceding committed entry (not from applied state, not from a follower), tied to the fence cursor, then release; TTL, router death and crash never refund. Caps: derived from the first admitted source policy, tightened to the minimum, never raised by a policy increase alone; a lowered cap denies further excess and never refunds or erases acknowledged data. Series cardinality is canonical per project; new series and fields above the cap are rejected explicitly before the ACK. The saga reports its operation phase (`fencing`, `complete`, `held`, `failed`) from control; unavailable groups block completion; replicas joining by log or snapshot inherit barriers before readiness; a restart or a leader change at any step resumes pending fences before intake reopens.

- [ ] **Step 1:** Tests (each cites its row; the saga and cancellation tests replay the exported `EvidenceFromAppliedState`, `ReleaseWithoutFence` and `ReadyBeforeBarrier` schedules):
  - `a_token_that_is_unknown_stale_mismatched_or_consumed_refuses_admission_before_any_proposal` and `a_reservation_is_consumed_exactly_once_with_its_batch_under_duplicate_proposals`;
  - `an_ambiguous_proposal_keeps_its_charge_and_ttl_router_death_and_crash_never_refund`;
  - `a_cancel_racing_a_committed_but_unapplied_append_resolves_as_consumed_or_rejected_by_the_fence_never_both_or_neither` (sim, both outcomes reached);
  - `release_needs_owner_group_evidence_from_the_committed_log_and_a_committed_fence`;
  - `finalization_is_idempotent_by_reservation_and_batch_id` and `a_data_to_control_effect_applies_once_under_duplicate_delivery_and_a_crash_at_every_pump_step`;
  - `caps_derive_from_the_first_admitted_policy_tighten_to_the_minimum_and_are_not_raised_by_a_policy_increase` and `lowering_a_cap_denies_excess_and_never_refunds_or_erases`;
  - `new_series_above_the_cap_are_rejected_before_the_ack_and_no_index_grows_unbounded`;
  - `the_saga_commits_closing_epoch_barriers_and_cursors_in_order_and_reports_fencing_until_complete`, `an_old_epoch_write_ordered_after_its_barrier_is_rejected_and_none_commits_after_completion`, `an_unavailable_group_blocks_completion_and_a_heal_lets_it_finish`, `a_replica_joined_after_a_barrier_inherits_it_before_readiness`, `a_restart_or_leader_change_at_each_saga_step_resumes_before_intake_opens`, `a_stale_epoch_recording_intent_is_rejected_at_the_slot` (`C12-12`);
  - `a_503_after_a_committed_receipt_is_retried_and_returns_the_original_receipt_without_a_second_charge` (`P-ingest-11`);
  - `settlement_and_window_table_cost_grows_per_window_not_per_command` (`O46-1`), the per-request ledger test for the reservation tables (`O85-1`) and the cost tests for admission, settlement, plan and evaluation commits (`I-ctl-3`);
  - `scope_deletion_keeps_the_global_revision_precondition_while_admin_and_policy_writes_use_per_object_preconditions`.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run them and the Task 2.6 model. Expected: PASS.
- [ ] **Step 5:** Commit.

### Task 2.19: Disk pressure and reserved capacity

**Rows:** owns `D12-2`, `D12-15` and `D12-16`.

**Amendments bound here (D112):** the classes are PR-11 exactly (90% low-priority set, 2-point hysteresis, first meter failure treated as the 90% class and node unready, 95% hard deny); a test asserts each.

**Files:**
- Create: `crates/sp-storage/src/pressure.rs`, `docs/operations/disk-pressure.md`
- Modify: `crates/sp-control/src/{reserve.rs,store.rs}`, `crates/sp-storage/src/engine.rs`
- Test: `crates/sp-storage/tests/pressure.rs`, `crates/sp-control/tests/reserve_pressure.rs`

**Interfaces:**
- Produces `PressureMeter` (statvfs through `rustix` in the production driver, a simulated meter in `sp-sim`) and classes Normal, Warn (80%), DenyLow (90%: `replay_chunk`, `profile_chunk`, `span`, PR-11), DenyAll (95%) with hysteresis and the meter-failure policy of PR-11; control and audit commits, receipt lookups and consensus traffic keep a reserve and continue when telemetry is denied, until the reserve is exhausted; the class is part of the admission decision and of a visible status (counters, typed refusal); retention is never silently shortened.

- [ ] **Step 1:** Tests: `the_classes_start_at_80_90_and_95_percent_with_hysteresis`, `at_95_telemetry_is_denied_and_control_audit_and_receipt_lookups_continue_until_the_reserve_is_exhausted`, `a_low_priority_admission_is_denied_at_90_and_a_metric_is_not`, `a_failing_meter_treats_first_failure_as_90_percent_class_and_marks_the_node_unready`, `a_full_disk_fsync_failure_still_returns_no_ack_and_latches` (the Phase 1 row `D7.1-13`, now with replication), `capacity_warnings_and_loss_of_intake_are_visible_typed_statuses`.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run them. Expected: PASS.
- [ ] **Step 5:** Commit.

### Task 2.20: Sealed page codecs and compaction

**Rows:** owns `D7.3-2`, `D7.3-5` and `D7.3-10`.

**Files:**
- Create: `crates/sp-storage/src/{codec/{dict.rs,delta.rs,zstd.rs,page.rs},compact.rs}`
- Modify: `crates/sp-storage/src/{segment.rs,cut.rs,scan_build.rs}`, `docs/storage/format-v1.md`, `docs/support/rust-dependencies.md` (the zstd decision)
- Test: `crates/sp-storage/tests/{codec.rs,compact.rs,compact_sim.rs}`

**Interfaces:**
- Produces typed page encodings (dictionary-coded safe strings, delta and bit-packed timestamps and counters, exact float bits, optional zstd after type encoding; the zstd binding or a pure-Rust choice is decided here with its ledger row and a measurement of ratio and cost) and compaction: merging sealed segments into a new file generation of the node, a local operation (no leader term, `C05-5`), deterministic in logical result: legitimate duplicate logs are kept by record identity, only replication and batch identity deduplicate, out-of-order samples, native-histogram resets and replay dependency checkpoints are preserved, native histogram flavor, schema, bounds, spans, counts and stale distinctions are never narrowed.

- [ ] **Step 1:** Tests: `every_page_encoding_round_trips_every_value_exactly_including_nan_payloads_stale_markers_and_every_histogram_flavor` (property test against the model), `compaction_returns_the_same_logical_rows_as_the_uncompacted_segments_for_every_scan` (differential), `compaction_keeps_duplicate_logs_out_of_order_samples_resets_and_checkpoints`, `compaction_deduplicates_only_replication_and_batch_identity`, `two_voters_with_different_compaction_states_answer_every_scan_identically`, `compaction_runs_beside_appends_and_scans_without_blocking_them` (sim, stalled worker), `a_crash_at_every_compaction_step_leaves_the_old_or_the_new_generation` (sim), `compaction_never_leaves_an_erased_byte_behind_an_erasure` (with Task 1.8's canary scan).
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run them with the Task 1.6 to 1.8b suites. Expected: PASS.
- [ ] **Step 5:** Commit.

### Task 2.21: Erasure across voters

**Rows:** owns `O110-8`, `O110-21`, `O110-19`, `O110-22`, `O44-1`, `O43-1`, `O43-2`, `O35-1`, `O35-2`, `O41-1`, `O74-1` and `O74-2`.

**Amendments bound here (D112):** coordinated erasure with per-voter proof exactly as Task 2.7 (operation/fence identity, coverage epoch, re-validation of acknowledgements at receipt issuance, old disks of replaced voters kept in coverage, `erase_pending`/`erase_held`); entity mode is Phase 5. Added tests: `an_attestation_invalidated_by_an_install_before_issuance_is_not_in_the_receipt`, `a_removed_voters_old_disk_keeps_the_receipt_open`, `an_entity_mode_predicate_is_refused_by_phase_2_erasure_with_a_typed_error`, `a_deferred_switch_reports_erase_held_after_its_bound_and_never_blocks_admission`; the Task 2.20 concurrent-erasure test is cited here.

**Files:**
- Create: `crates/sp-storage/src/{erase_voter.rs,erase_cut.rs}`, `crates/sp-control/src/erase.rs`
- Modify: `crates/sp-storage/src/{erase.rs,snapshot_install.rs,residual.rs}`, `crates/sp-replica/src/{snapshot.rs,node.rs}`, `docs/replication/erasure-across-voters.md`
- Test: `crates/sp-storage/tests/erase_voters.rs`, `crates/sp-replica/tests/erase_cluster_sim.rs`

**Interfaces:**
- Consumes the Task 2.7 model. Produces the per-voter erasure: after the replicated deny fence and the completed control operation each voter erases its own files without stopping admission (the quiet-group precondition of Task 1.8 is replaced): the local cut and the proven-free suffix rule (evaluated from the pinned header of Task 2.9), the new generation carries the suffix re-bound to its generation, a deferred switch when a suffix entry may match, an erasure drops the retained segments of superseded generations (they hold the erased bytes, so a follower behind the new cut is sent a snapshot), reclamation once the readers close, then the voter's acknowledgement bound to `(incarnation, generation, cut)`; a snapshot install withdraws the voter's acknowledgement and starts a new erasure on that voter; a snapshot the leader sends is filtered at its cut and carries the deny generation, and a receiver whose deny generation is ahead refuses it; the control domain erases its own scoped records by a filtered generation (key-prefix filter) and rebuilds after an install in an erasure era; the control receipt waits for every current voter's ack, states its read point, and a notice committed after that point is covered by the next receipt; a voter down blocks the receipt, never the logical deny; the residual report names every voter's held files (its own only: no node reads another's files, D43).

- [ ] **Step 1:** Tests: `a_voter_erases_its_own_files_while_admission_continues_and_holds_no_matching_byte_after_its_ack` (sim; canary in WAL frame, segment, snapshot and a received snapshot directory; raw and format-aware scan), `the_generation_switch_waits_while_a_suffix_entry_may_match_and_completes_when_the_log_moves_on` (replays the exported `SwitchIgnoresSuffix` schedule), `an_in_flight_snapshot_built_before_the_erasure_cannot_reintroduce_erased_bytes` (replays `InstallStaleSnapshotNoWithdraw`), `an_install_withdraws_the_ack_and_the_voter_erases_again`, `a_replaced_disk_inherits_no_acknowledgement`, `the_receipt_waits_for_every_voter_states_its_read_point_and_a_later_notice_is_covered_by_the_next_receipt`, `an_offline_voter_blocks_the_receipt_and_not_the_logical_deny`, `the_control_domain_scrubs_erased_scopes_after_an_install_in_an_erasure_era`, `a_crash_at_every_erase_step_on_every_voter_converges` (sim and process kill).
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run them and the Task 1.8 suites. Expected: PASS.
- [ ] **Step 5:** Commit.

### Task 2.22: Hung-disk watchdog and node readiness across voters

**Rows:** owns `D7.1-16` and `D7.1-29`.

**Amendments bound here:** `Readiness::Unready` gains the reason `Hung` and names domains by name rather than only route slot, so a disk-level event is representable for data and control domains; the watchdog's deadline polling is independent of any worker queue, clears only on the matching operation's return, and lets leadership migrate without fabricating a disk failure; a healthy-device workload case and R-31 pool exhaustion are tested.

**Files:**
- Create: `crates/sp-storage/src/watchdog.rs`
- Modify: `crates/sp-storage/src/engine.rs` (`Engine::readiness`), `crates/sp-replica/src/node.rs`
- Test: `crates/sp-storage/tests/watchdog.rs`, `crates/sp-replica/tests/readiness_sim.rs`

**Interfaces:**
- Produces (rows `D7.1-16`, `D7.1-13`, ruling R-31) a watchdog over the in-flight disk operations of a node: a write or sync that does not return within its bound marks the node unready, naming the domains, and clears when the disk answers; it latches nothing (a hung disk is not a failed fsync); the domains on that disk stay stalled meanwhile; a replica that is unready as a voter stops campaigning and answering heartbeats it cannot persist for, so the group elects elsewhere; the typed status feeds the Phase 3 health surface.

- [ ] **Step 1:** Tests: `a_sync_that_does_not_return_marks_the_node_unready_naming_the_domain_and_latches_nothing`, `the_node_is_ready_again_when_the_disk_answers`, `a_stalled_leader_disk_moves_leadership_to_a_healthy_voter_and_no_ack_is_released_by_the_stalled_node` (sim), `other_groups_on_a_healthy_disk_keep_serving` (a per-group bound as in R-31).
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run them. Expected: PASS.
- [ ] **Step 5:** Commit.

### Task 2.23: Phase 2 exit

**Rows:** owns `D7.1-30`, `D16-4`, `O103-2`, `D7.2-3`, `R11-5`, `C12-17` and `I-g2-1` to `I-g2-6`.

- [ ] **Step 1:** `cargo xtask models check` for all five models and the Phase 0 model (pinned matrices, bounds, distinct states and times recorded in `models/README.md`); every exported schedule replays against the real cores in the sim suites with its skipped-event count asserted.
- [ ] **Step 2:** Measure simulator throughput per suite (every suite registered by Tasks 2.8 to 2.22 and the sampled 3 voters × 65 groups suite), set and record each suite's campaign budget, run the campaigns on a lab VM. Expected: 0 failures. The simulator suite over three voters and 65 groups uses skewed intake (a few hot slots), partitions, crashes, disk wipes and stalls, and checks `check_durable` and `check_linearizable` on every history.
- [ ] **Step 3:** `cargo test -p sp-replica -p sp-control -p sp-storage --release` 3× and under ThreadSanitizer (the pinned nightly, this check only). Expected: all green, 0 reports.
- [ ] **Step 4:** `cargo-mutants` on the replica adapter, ready driver, fence, membership, snapshot install, control apply, reservation and saga modules, plus hand-written ordering mutants: persist after send, follower ack before persist, leader counts own before persist, apply before commit, `advance_apply_to` before the apply is durable, commit by counting a previous term, a stale-term ack counted, ReadIndex without a quorum round, a lost leader-call dedup, a reservation refunded on timeout, a barrier skipped for an unavailable group, a snapshot installed without verification or adopting the sender's layout, an erasure ack before reclamation, a stale snapshot installed without withdrawing the ack. Every surviving viable mutant is killed by a new test or explained; timeouts and unviable mutants reported separately. `cargo-fuzz` for the recorded time budget on: the peer frame and message decoders, the snapshot chunk decoder, the control command and record decoders, the entry codec and probe, and the transport handshake; minimized crashes become regression tests.
- [ ] **Step 5:** The 3-node qualification on independent storage, items (a) to (n) of section "Exit gate items (Task 2.23 Step 5)", each with its mechanism and evidence kind recorded (storage identity, NIC cap, what it proves and what it does not).
- [ ] **Step 6:** Close the Go inventory of Task 2.2 (every family mapped, every gap closed by a row, a test or a ruling) in `phase2-report.md`.
- [ ] **Step 7:** Register the Phase 2 qualification result files with the drill runner of Task 1.9 (a `qualification` kind has no runner until its result file is registered). `cargo xtask obligations run --phase 2` on a lab VM. Expected: PASS; set the current phase to 3 in `docs/obligations/README.md`.
- [ ] **Step 8:** Phase 3 may already be running beside this phase (main plan); confirm that its detailed plan consumes the seams listed here (`Engine`, `ReadFence`/`FenceToken`, control `Transact` and the authority cell, readiness, the typed fault map). The gate asserts only PR-10's Phase 2 refusal, not Phase 3 behaviour.

---

## Obligation rows itemized by this plan

Task 2.2 writes these rows into the ledger (README format: `ID | source | statement | evidence kind | owning task | tests`). An inventory row keeps its ID for its first statement below and the others are new; the owning task is the last task whose test completes the row's kinds. A model cannot cite a row of an unlanded task (README), so the evidence of a TLA+ invariant is a model row of the task that lands the model (`I-rmodel-N`), and the spec rows it discharges are cited by the sim and production tests of their code tasks; no spec row below has the kind `model`. Sources cite the original spec text; the `plan2#task-2.N` form is for rows that exist only because of this plan. Kinds use the README vocabulary.

| ID | Replaces or extends | Testable statement | Kind | Task |
|---|---|---|---|---|
| D7.1-12 | kept | A follower persists entries and hard state before sending the response that acknowledges them, a vote response never leaves before the vote is durable, Ready batches are not advanced before their writes, sends and applies complete, and the leader counts only durable responses (the snapshot-install clause is `D7.1-19`). | sim | 2.11 |
| D7.1-17 | new | The leader counts only durable replica responses (never its own unpersisted entry); a three-voter group commits on two durable copies. | sim | 2.11 |
| D7.1-18 | new | No message of a Ready leaves before that Ready's entries, hard state and snapshot are certified (leader included, PR-2); the apply cursor advances only after the apply is durable; committed entries are applied only when locally persisted. | production test + sim | 2.11 |
| D7.1-19 | new | A snapshot receiver installs into a new directory, syncs files and parent, and selects it atomically as one recoverable tuple (generation, WAL base, raft frontier and hard state, configuration, applied cut, view), acknowledging only afterwards; a crash at each step serves the old tuple or the whole new one. | sim + process-kill | 2.13 |
| D7.1-20 | new | A crash between persist and send or ACK never leaves an ACKed entry absent after restart, and no message leaves before its entries are durable (three voters). | sim + process-kill | 2.16 |
| D7.1-21 | new | A restarting voter recovers hard state, configuration and applied cut, replays committed-unapplied entries before serving and refuses a log that lost certified entries. | sim | 2.16 |
| D7.1-22 | new | Each data group has its own WAL with group commit within the group, and control has its own WAL, apply lane, owner loop and pools with reserved capacity (the lab fsync-rate measurement is `D7.1-30`). | production test | 2.17 |
| D7.1-23 | new | A follower's conflicting uncommitted suffix is replaced by a durable truncate record that recovery replays (PR-7); a truncation at or below the commit index is a fatal fault; replaced frames are never served, counted or acknowledged. | sim | 2.8 |
| D7.1-24 | new | A cut keeps the superseded generation's WAL segments back to a bounded retention point readable without rewriting them (PR-7), so the first index after a cut is the retention point; bytes per cut stay proportional to the new commands (the Task 1.6 bound, unchanged). | production test | 2.8 |
| D7.1-25 | new | A follower inside the retained tail is caught up by log, one beyond it by snapshot (PR-7). | sim | 2.13 |
| D7.1-27 | new (R-42, G-P2-8) | A snapshot sender refuses a target absent from the group's authorized membership or unable to read its layout or format, naming the refused member; a bootstrapping learner is authorized by the control membership record, never solely by the snapshot's ConfState. | production test + sim | 2.13 |
| D7.1-28 | new (R-42, G-P2-9) | Snapshot derivation pins the applied cut and its files briefly, builds only that captured cut off the owner loop without blocking ticks, proposals, apply or reads, releases pins on failure while leaving prior state usable, and refuses any derived state beyond the captured applied cut. | sim + production test | 2.13 |
| D7.1-29 | new (R-42, G-P2-17) | A voter whose write domain is latched after failed persistence ceases campaigning and emitting persistence-dependent heartbeat, vote or acknowledgement responses so healthy voters can elect elsewhere and resume; node readiness names the failed domain while healthy independent domains keep serving under R-27. | sim | 2.22 |
| D7.1-30 | new (split from D7.1-22) | Fsyncs per second per node and p95 ACK latency under the three-node workload are measured and recorded against the design §13 distributed figure before any shared data WAL is considered (`plan2` Task 2.23 item (j)). | qualification | 2.23 |
| D7.1-16 | kept | A watchdog marks the node unready, naming the domains, when a sync or write does not return within its bound, and clears it when the disk answers; nothing is latched; the stalled disk's domains stay stalled (controller ruling R-31). | sim + production test | 2.22 |
| D16-1 | kept | Fault injection at every write, sync, apply, receipt and snapshot step of the replicated engine, with checked histories, shows no ACK before real durable state. | sim | 2.16 |
| D16-4 | new | Real three-node disk and process failure and receipt reconciliation show no ACK preceded real durable state. | qualification | 2.23 |
| O103-1 | kept | Ticks and heartbeats are processed on schedule while the disk is stalled and apply is slow; the leader does not change. | sim + production test | 2.11 |
| O103-2 | new | With 200 proposers spread and skewed over all 65 groups the 99th-percentile tick lag stays below 20% of the election timeout over a recorded run of at least 10 minutes, with no unexplained leader change. | qualification | 2.23 |
| I-rep-1 | new | Election timeouts come only from the `TimeoutSource` seam: the same seed gives the same three-voter trace over 1,000 seeds. | sim | 2.11 |
| I-rep-2 | new | Each contract claim of the raft audit (Ready, LightReady, advance, `on_persist_ready`, Storage, ReadIndex, membership, snapshot, limits) holds as a test against the pinned library. | production test | 2.1 |
| I-rep-3 | new | The library decision and its patches are recorded; the lock has no `protobuf`, no build step needs `protoc`, `cargo deny` is clean and the generated code equals its regeneration. | production test | 2.1 |
| I-rep-4 | new | Peer queues are bounded by bytes and count, a full queue reports unreachable, and snapshot chunks never delay heartbeats. | production test + sim | 2.12 |
| I-rep-6 | new (R-42, G-P2-6) | Peer scheduling isolates groups and heartbeat work: a stalled receiving handler or slow append of one group delays only that group's messages, superseded idle heartbeats do not form an unbounded queue, and a read-fence heartbeat is not delayed by an idle batching window. | sim + production test | 2.12 |
| I-rep-7 | new (R-42, G-P2-7) | Per-peer flow control bounds queued and in-flight bytes and message counts across all groups, shutdown releases blocked waiters, and merging or suppressing repeated appends preserves entry continuity, term and the nondecreasing commit frontier without exceeding the frame bound. | production test + sim | 2.12 |
| I-rep-5 | new | `xtask lint-seams` covers the `sp-replica` and `sp-control` cores. | production test | 2.17 |
| D6-17 | new | The largest legal normalized command (a full design section 6 batch plus reservation overhead) passes codec, WAL frame and peer transport as one entry; a larger one is refused before proposal and before decode; one-slot atomic admission is never split. | production test | 2.12 |
| D6-18 | new | The replicated entry carries the consumption fields (reservation ID, admitted bytes, new series count) and a pinned erasure probe (organization, project, source, signals, time range, admission epoch) readable without decoding records; the probe never misses a matching record. | production test | 2.9 |
| D3-3 | new | Peer RPC runs over mTLS with installation-issued certificates and role-bound endpoints: another installation, an expired certificate, a wrong role or an unknown node ID is refused before any frame is decoded. | production test | 2.12 |
| D3-1 | kept | Distributed mode runs three or more nodes with independent disks: one three-voter control group and 64 fixed data groups with three voters on distinct nodes; leader transfer never selects an unavailable or unhealthy target and does not induce repeated unnecessary transfer cycles (R-42). | sim + production test | 2.14 |
| D3-4 | new | A slot's hash identity never changes; replica moves use joint membership and never rehash accepted records. | sim | 2.14 |
| D3-5 | new | A member that cannot read the layout or format is refused and never votes; a voter over an empty or foreign state is refused as that member (replace-node or restore). | production test | 2.14 |
| D3-6 | new | A single-host node runs every group as a one-voter group on the replica core (PR-6); the Phase 1 single-voter suites pass unchanged. | sim + production test | 2.16 |
| D3-7 | new (R-42, G-P2-15) | The originating member of a forwarded leader call is bound to the authenticated peer certificate that sent it; stale or foreign authority is refused before processing without ever serializing a raw `Scope`. | production test | 2.15 |
| D3-8 | new (R-42, G-P2-16) | Three-voter placement requires three distinct declared failure domains and refuses duplicate physical `storage_identity` across voters even when node IDs differ; single-hypervisor Phase 2 lab qualification records storage identity honestly without claiming independent physical failure domains (PR-13). | sim + production test | 2.14 |
| D7.2-3 | kept | In three-node qualification, committed acknowledged entries survive loss of any one node with independent healthy storage (`kill -9`, data-directory loss, snapshot transfer and voter replacement across all groups), preserving quorum and dedup state (simulator proofs are `R11-2` and `D7.2-10`). | qualification | 2.23 |
| D7.2-8 | new | A minority partition stops admission and control writes (the leader steps down; typed retryable no-leader). | sim | 2.16 |
| D7.2-9 | new | Removing a voter before its replacement caught up is refused. | sim | 2.14 |
| D7.2-10 | new | After a membership change, a reassignment or a snapshot install, a retried batch returns its original receipt and no receipt or dedup state is lost. | sim | 2.14 |
| R11-2 | kept | Distributed mode loses no ACKed data on the failure of any one ingest or storage node (simulated crash and disk loss; real three-node qualification is `R11-5` and `D7.2-3`); SDK data killed before ACK is out of scope. | sim | 2.16 |
| R11-5 | new | Under distributed load healthy p95 ACK latency is below 500 ms, a node killed with `kill -9` (including a storage leader) leaves quorum acknowledging new writes again within 30 s, data-directory loss of one node loses no ACKed data, and FULL read-back reconciles all receipts with 0 missing ACKed records (PR-13). | qualification | 2.23 |
| D7.2-4 | kept (voter-local) | Authorized voter-local reads obtain a leader ReadIndex fence confirmed by a quorum in its term and wait for the selected voter's applied cursor; default latest reads wait at most 5 seconds then return a retryable freshness error (`stale`), never false absence, and a deposed or partitioned leader never serves one. A node hosting no voter of a slot answers a typed non-retryable `Unsupported` refusal naming the slot, never a miss or partial result (PR-10; remote reads are `D7.2-7`, P3; fan-out watermarks and `AllowPartial` are `D7.2-6`; alerts are `D7.2-12`, P4). | sim | 2.15 |
| D7.2-6 | new | Fan-out returns per-shard watermarks; a missing shard is a typed error, or with `AllowPartial` a marked partial result naming it; rules never receive a partial result. | sim | 2.16 |
| D7.2-7 | new (inventory, P3) | A node hosting no voter of a slot reads it through a peer with a peer-bound forwarded scope (PR-10). | inventory | P3 |
| D7.2-11 | new | A leadership fence token `{group, term, revision}` is issued only to the live leader and validates only after a fresh quorum observation in the same term and revision; it dies with the term or a membership change (PR-8). | sim | 2.15 |
| D7.2-13 | new (R-42, G-P2-1) | A read carrying a minimum receipt cursor waits until that cursor is applied on the selected voter; a caller joining a coalesced ReadIndex round never receives an index below its own minimum, and a proposal arriving after a validation round started waits for a subsequent round before validation. | sim + production test | 2.15 |
| C05-5 | kept | A snapshot install never adopts the sender's layout, manifest or generation root; the receiver builds its own from the verified set. | production test | 2.13 |
| C05-14 | new (also `O12-1`) | A node that leads no group cuts, flushes, compacts and publishes its layout without a leader term or quorum read. | sim | 2.14 |
| O12-1 | kept | A node's layout publish is a compare-and-swap on its revision and needs no leader term or quorum read; the layout is never replicated or taken from a peer. | sim | 2.14 |
| C05-15 | new | Acknowledgement, receipt lookup and every externally visible effect require a live quorum observation: a partitioned or deposed leader answers none. | sim | 2.15 |
| O104-1 | kept | Followers hand admission, finalization, settlement and slot appends to the leader through leader calls; the acknowledgement follows quorum fsync and apply at the leader. | sim | 2.15 |
| O104-2 | new | Each leader-call kind is idempotent: a connection dropped after the leader applied, then retried, counts once. | sim + production test | 2.15 |
| O104-3 | new | A transport failure before the send is no-leader (retryable); after the send the outcome is ambiguous unless the call is idempotent; the stage and cause table maps each fault to one outcome and retryability. | production test | 2.15 |
| O104-4 | new (R-42, G-P2-3) | Caller cancellation remains `cancelled`, an elapsed quorum-read deadline remains its retryable freshness or timeout outcome, and an optimistic precondition refusal remains a conflict or stale outcome rather than becoming no-quorum; forwarding preserves stage, cause and retryability. | production test | 2.15 |
| O107-1 | kept | A control write completes while every voter's intake is saturated and proposals are dropped: a control writer that keeps losing the race is not starved, and its retry earns a bounded turn, limited by a duty cap. | sim | 2.17 |
| C05-6 | kept | Control commits closed deterministic commands with an expected version and a command ID; an unknown command and a stale version are refused typed; a duplicate command ID returns the original result. | production test | 2.17 |
| C05-16 | new | Control apply is deterministic: the same log gives identical table digests on every voter and after replay; apply reads no clock, randomness or network. | sim + production test | 2.17 |
| C05-17 | new | A data-to-control effect `(group, index, record ID)` applies exactly once under duplicate delivery and a crash at each pump step. | sim | 2.18 |
| C05-18 | new (R-42, G-P2-2) | A control command whose read-record preconditions still hold is re-judged after losing a proposal race and receives a bounded turn under sustained intake; if a record it read changed, it returns the typed conflict and never retries against a different caller view, while unrelated record changes never make it stale. | sim + production test | 2.17 |
| C05-19 | new (R-42, G-P2-4) | A leader call preserves the leader's typed authorization or precondition refusal unchanged to the caller rather than recasting it as leader unavailability, and a follower never runs the transition locally after an ambiguous transport failure. | sim + production test | 2.15 |
| C05-20 | new (PR-9, D112) | Control implements the D112 layout-intent command amendment (`SetLayout`, `AddNode`, `ReplaceNode`, `RemoveNode`) with closed scopes, command-ID idempotency and entity preconditions; layout commands record placement intent distinct from actual Raft membership and never replicate node-local file paths. | production test | 2.17 |
| C05-21 | new (PR-9, D112) | Control implements the D112 quota and barrier command amendments (`CancelReservation`, `RecordBarrier`, `SetQuota`) with closed scopes, command-ID idempotency and per-object preconditions (`SetQuota` is audited and preconditions on the quota object). | production test | 2.18 |
| O4-1 | kept | The control retry table keeps a command ID for 24 hours or 100,000 entries, whichever bounds first, behind a replicated, monotonically advancing exclusion floor persisted and snapshotted across cuts: apply looks up an existing ID first (returning its original result on identical content and `Conflict` on changed content), then refuses any command below the exclusion floor as `Stale` (`applied-and-rejected`); identity ordering uses the leader-assigned admission sequence stamped into the entry, and pruning is bounded per command (PR-3). | production test | 2.17 |
| O32-1 | kept | The control domain cuts when the WAL tail reaches the recorded command count or byte size, whichever first, and a control reopen replays only the tail since the last cut and reaches open-to-ready in at most 1 s on a gate-sized control state (PR-4). | production test | 2.17 |
| O86-1 | kept | A control snapshot is compact and chunked below the record limit; a missing or mismatched state store is a typed refusal naming replace-node or restore. | production test | 2.17 |
| O84-1 | kept (framework) | Control books are per-record tables written key by key (generic book fixture). | production test | 2.17 |
| O84-2 | new (inventory, P5) | The issue and job books use the per-record framework. | inventory | P5 |
| O85-1 | kept (Phase 2 tables) | Each control member written per request or pass lives in a per-record ledger table keyed so an admission touches only its own keys; background writers batch once per pass. | production test | 2.18 |
| O85-2 | new (inventory, P5) | The rule, issue, job and delivery tables follow O85-1. | inventory | P5 |
| O102-1 | kept | Instance-scope and login commands carry preconditions only on the records they read. | production test | 2.17 |
| I-ctl-1 | new | Bytes per control commit of the framework's fixture records do not depend on total state (1,000 versus 100,000 prior records within 1.25×, absolute figure recorded). | production test | 2.17 |
| I-ctl-2 | new | Control has its own domain, WAL, owner loop and pools; a stalled data-group disk or saturated data intake does not delay control commits beyond the bound. | sim | 2.17 |
| I-ctl-3 | new | The bytes-per-commit bound of `I-ctl-1` holds for the admission, settlement, plan and evaluation command shapes. | production test | 2.18 |
| I-ctl-4 | new (R-42, G-P2-10) | The control retry table retains command identity, digest and original outcome rather than command payloads; a retry retains its original outcome across cuts and erasure, and compact control snapshot size and transient cut memory are bounded by retained state plus bounded per-command retry metadata, never historical payload bytes. | production test | 2.17 |
| D4-8 | new (the plan's first statement said "older than 5 s without leader contact"; aligned by Task 2.2 with PR-5 and the Task 2.17 amendment, which have no wall-clock input) | The policy epoch and closing state a data group consults come from the control group's applied authority view, an immutable cell published by control apply with its applied watermark, without waiting on a disk or lock; a release is refused with the typed retryable `stale` while the watermark is below the control index the operation requires and before the first publication after a restart or an install; no wall-clock or heartbeat time enters the cell (PR-5). | sim + production test | 2.17 |
| C03-8 | kept | A batch's reservation token is bound to `(batch hash, slot, policy epoch, canonical admitted bytes, new canonical series IDs)`, validated against the durable control reservation under a control ReadIndex round before the data proposal, and consumed exactly once with the batch. | production test + sim | 2.18 |
| C03-9 | new | An unknown, stale, mismatched or already consumed token refuses admission before any proposal. | production test | 2.18 |
| D6-11 | kept | Durable global reservations precede the data proposal; a failed reservation or a minority leader cannot return success. | sim | 2.18 |
| P-ingest-8 | kept | Reservations charge organization, project and source bytes and canonical series before the data proposal. | production test | 2.18 |
| P-ingest-11 | new | A retry after a 503 that followed a committed batch returns the original receipt without a second commit or charge. | sim | 2.18 |
| P-ingest-12 | new | A source-policy change runs as a saga with an operation ID that reports `fencing` while pending; a restart resumes pending fences before intake opens. | sim | 2.18 |
| C12-2 | kept | Hard org/project quotas use durable control reservations bound to `(batch hash, slot, policy epoch, canonical admitted bytes, new canonical series IDs)`: reserving precedes the data proposal, the data-group apply validates the token and consumes it with the batch exactly once (rejecting a token under a committed cancellation fence), and finalization is idempotent by reservation and batch ID. | sim | 2.18 |
| C12-13 | new | An ambiguous proposal leaves the reservation charged; TTL, router death and crash never refund it. | sim | 2.18 |
| C12-14 | new | The cancellation fence is committed first; release needs owner-group linearizable evidence read at or after the fence that covers every preceding committed entry, tied to the fence cursor; a batch committed between a negative read and the fence is consumed, never refunded. | sim | 2.18 |
| C12-15 | new | Cardinality is canonical per project, not multiplied by producer; the reservation carries the new canonical series IDs (the lab performance-gate measurement of metadata reservation cost is `C12-17`). | production test | 2.18 |
| C12-17 | new (split from C12-15) | Metadata reservation cost (bytes submitted per admission commit at 1,000 versus 100,000 prior records and under load) is measured and recorded in the Phase 2 qualification gate (`plan2` Task 2.23 item (i)). | qualification | 2.23 |
| C12-3 | kept | A cap derives from the first admitted source policy, tightens to the minimum, and is never raised by a policy increase alone; an authorized audited change raises it. | production test | 2.18 |
| C12-16 | new | Lowering a cap denies further excess and never refunds or erases acknowledged data; the source tier follows its current fenced policy and keeps existing charges. | production test | 2.18 |
| D7.3-4 | kept | New series and fields above the cap are rejected explicitly before the ACK. | production test | 2.18 |
| D7.3-9 | new | No index grows without bound or relabels silently (the series cap is enforced deterministically at apply). | production test | 2.18 |
| O46-1 | kept (Phase 2 tables) | Settlement and window-table cost grows per window, not per command with history. | production test | 2.18 |
| O46-2 | new (inventory, P5) | The same bound for the Phase 5 settlement paths. | inventory | P5 |
| O49-1 | kept | Elevated read audits are appended as per-record deltas, never by rewriting whole state. | production test | 2.18 |
| O82-1 | kept | Scope deletion keeps the global control revision as its precondition; admin commands and policy writes use per-object preconditions. | production test | 2.18 |
| C12-1 | kept | Policy restriction, source revocation and deletion run as a durable barrier saga: (1) control commits a closing epoch and an operation, denies new grants and affected reads and pauses derived effects; (2) each affected slot drains already ordered work and commits its epoch/tombstone barrier; (3) control records every barrier cursor, suppresses deleted-origin derived/outbox effects and marks the operation complete. | sim | 2.18 |
| C12-8 | new | An old-epoch proposal ordered after its slot's barrier is rejected; one ordered before may ACK; none commits successfully after completion. | sim | 2.18 |
| C12-9 | new | An unavailable group blocks completion and no fence is skipped; completion follows a heal. | sim | 2.18 |
| C12-10 | new | A replica that joins or installs a snapshot inherits the current barriers before it is ready. | sim | 2.18 |
| C12-11 | new | A restart or leader change at each saga step resumes the pending fences. | sim | 2.18 |
| C12-12 | new | The same saga fences control-to-data recording intents and source-policy changes: a stale-epoch intent is rejected at the slot. | sim | 2.18 |
| D6-14 | kept | Revocation, restrictive policy and deletion run as the barrier saga; control reports the operation phase (`fencing` until complete) and the operation is not success while fencing (HTTP 202 is Phase 3). | production test | 2.18 |
| O110-8 | kept | Erasure across voters uses a coordinated cut at which every voter's retained suffix is proven free of the predicate or the switch waits; a crash or process kill at every erase step on any voter converges on rerun and never serves an old generation; modelled before code. | sim + process-kill | 2.21 |
| O110-21 | new (the plan's first ID `O110-18` is taken by Phase 1's resource-exhaustion row; renamed by Task 2.2) | For `retire_org`, `retire_project` and `historical_range`, a voter switches generation only when every suffix entry is proven free of the predicate by its pinned header; otherwise it reports `erase_pending` then `erase_held` (PR-12) and never crosses the suffix. | sim | 2.21 |
| O110-19 | new | An old or offline voter and an in-flight snapshot cannot reintroduce erased bytes. | sim | 2.21 |
| O110-22 | new (R-42, G-P2-5) | Before destructive voter-local erasure, a voter queries the control-authority legal-hold gate under a quorum-confirmed read; an overlapping hold committed in control blocks the destructive pass, and a voter unable to confirm current control authority fails closed and erases nothing (full hold lifecycle commands stay Phase 5, `C11-4`). | sim | 2.21 |
| O44-1 | kept | Each voter erases its own files after the replicated tombstone and the completed control operation; the receipt waits for every voter's acknowledgement. | sim | 2.21 |
| O43-1 | kept | An acknowledgement is a voter's statement about its own files, tied to its incarnation, generation and cut; no node reads another's files; a replaced disk inherits none. | production test | 2.21 |
| O43-2 | new (R-42, G-P2-11) | A voter's erasure acknowledgement records evidence only, cannot alter authority preconditions of unrelated commands, cannot be forged by another principal, and a cluster with current acknowledgements commits no repeating acknowledgement or withdrawal loop while idle. | sim | 2.21 |
| O35-1 | kept | A snapshot install is local to the installing node, which never trusts its earlier record; an install withdraws its acknowledgement. | sim | 2.21 |
| O35-2 | new (R-42, G-P2-13) | An install or applied erasure that leaves local erased bytes marks durable local erasure debt that survives restart; only completion on this voter's own files clears that debt, and a concurrent install or erasure keeps debt beyond the cut covered by an in-flight pass. | sim | 2.21 |
| O41-1 | kept | After an install in an erasure era the control domain is rebuilt in a filtered generation scrubbed of erased scopes. | production test | 2.21 |
| O74-1 | kept | An erasure receipt states its read point; each acknowledgement is re-validated at receipt issuance against the voter's current incarnation, generation, cut and install counter; a notice committed after the read point is covered by the next receipt; the coverage includes old disks of replaced voters until proven gone. | production test | 2.21 |
| O74-2 | new (R-42, G-P2-12) | An erasure receipt uses acknowledgements tied to the deletion operation and coverage epoch it answers: proof of one operation never clears residue of a later one, a newer unrelated operation does not retroactively invalidate correctly covered earlier receipts, and any answering voter enforces the same read-point and current-incarnation checks. | sim + production test | 2.21 |
| D7.3-2 | kept | Sealed page codecs (dictionary-coded safe strings, delta or bit-packed timestamps, optional zstd) and compaction keep native histogram flavor, schema, bounds, spans, counts and stale distinctions and never narrow public precision. | production test | 2.20 |
| D7.3-5 | kept | Compaction is deterministic in logical result, keeps duplicate logs by record identity, deduplicates only replication and batch identity, and preserves out-of-order samples, resets and replay checkpoints. | production test | 2.20 |
| D7.3-10 | new | Compaction runs beside appends and scans on any voter without blocking them and a crash at each step leaves the old or the new generation; two voters in different compaction states answer every scan identically. | sim | 2.20 |
| D12-2 | kept | At 80% disk use the system warns, at 90% it denies new low-priority admissions (`replay_chunk`, `profile_chunk`, `span`), and at 95% it hard-denies all telemetry admissions before the consensus and audit reserve is exhausted, with a 2-point hysteresis band; a failing disk-pressure meter never persists a false safe reading (the first failure is treated as the 90% deny class and marks the node unready) (PR-11). | production test + sim | 2.19 |
| D12-15 | new | Control, audit, receipt lookups and consensus traffic keep a reserved capacity and continue while telemetry admissions are denied under disk pressure, until the reserve is exhausted (PR-11). | sim | 2.19 |
| D12-16 | new | Capacity warnings, meter-failure unreadiness and loss of intake are visible typed statuses; retention is never silently shortened under disk pressure (PR-11). | production test | 2.19 |
| I-rmodel-1 | new | `cargo xtask models check` runs every Phase 2 model against a pinned matrix (configurations, expectations, minimum distinct states, schedule vocabulary) and refuses a missing, extra or changed configuration; the Phase 0 matrix is unchanged. | production test | 2.3 |
| I-rmodel-2 | new | In the three-voter model `correct` holds within its recorded bounds: ElectionSafety, LogMatching, LeaderCompleteness, StateMachineSafety, TruncationNeverCommitted, ReplacedEntryNeverAcked, CommittedOnTwoDurable, NoAckBeforeQuorumDurable, NoAckBeforeApply, FollowerNeverAcksUnpersisted, NoDoubleVote, ReceiptStable, AckedSurvivesAnySingleNodeLoss, ReadSeesEveryEarlierAck and NoAckByLeaderWithoutQuorumObservation (discharging D7.1-12, D7.1-17, D7.1-20, D7.1-23, D7.2-3, D7.2-4, C05-15, D16-1, R11-2). | model | 2.3 |
| I-rmodel-3 | new | In the three-voter model each mutant violates exactly its named invariant, each witness reaches its step, and the exported version-2 schedules contain exogenous events only and validate against the runner's schedule parser (strict PR-2: no leader-send-before-persist switch). | model + production test | 2.3 |
| I-rmodel-4 | new | In the snapshot model `correct` holds InstallIsAllOrNothing, ReceiverAcksOnlyAfterDurableInstall, NeverInstallBehindCommit, InstalledStateEqualsLeaderStateAtCut, InstallPreservesReceiptsAndDedup, ConfigTravelsWithSnapshot, LocalLayoutNeverAdopted, StaleTransferRejected, RejoinReachesLeaderState, NoPhantomAckFromReplacedIncarnation and NoAmnesiaVoter (discharging D7.1-19, D7.2-10, C05-5, D3-5). | model | 2.4 |
| I-rmodel-5 | new | In the snapshot model each mutant violates exactly its named invariant and each witness reaches its step. | model | 2.4 |
| I-rmodel-6 | new | In the membership model `correct` holds JointQuorumOverlap, NoRemoveBeforeCaughtUp, SingleChangeInFlight, DistinctNodePlacement, SlotIdentityFixed, RefusedMemberNeverVotes, LocalLayoutNeverReplicated, NoAmnesiaVoter, OrphanJointIsLeft and ChangeSurvivesLeaderChange (discharging D7.2-9, D3-1, D3-4, D3-5, C05-5, O12-1). | model | 2.5 |
| I-rmodel-7 | new | In the membership model each mutant violates exactly its named invariant and each witness reaches its step. | model | 2.5 |
| I-rmodel-8 | new | In the composed model `correct` holds ChargeConservation, ConsumedExactlyOnce, EffectAppliedOnce, NoRefundOfCommitted, NoCommitAfterRelease, AmbiguityKeepsCharge, TimeoutNeverRefunds, FenceBeforeEvidence, CancelVersusCommittedUnappliedResolvesOnce, NoSuccessAfterCompletion, AllBarriersRecordedBeforeComplete, UnavailableSlotBlocksCompletion, JoinerInheritsBarriers, ClosingEpochDeniesNewGrants and SourcePolicyChangeFencedLikeDeletion (discharging C12-1, C12-2, C12-8 to C12-14, C05-17). | model | 2.6 |
| I-rmodel-9 | new | In the composed model each mutant violates exactly its named invariant and each witness reaches its step. | model | 2.6 |
| I-rmodel-10 | new | In the erasure model `correct` holds AckedVoterHoldsNoMatchingByte, SwitchOnlyWithProvenFreeSuffix, NoReintroductionAfterAck, InstallWithdrawsAck, ReplacedDiskInheritsNothing, AckIsAboutOwnFilesOfThatIncarnation, ReceiptWaitsForEveryVoter, ReceiptStatesReadPoint, LogicalDenyNeverWaits, ErasureNeverTruncatesCommitted, FilteredSnapshotKeepsReceiptsAndRetainedRows and ControlScrubAfterInstall (discharging O110-8, O110-21, O110-19, O44-1, O43-1, O35-1, O41-1, O74-1, D12-6). | model | 2.7 |
| I-rmodel-11 | new | In the erasure model each mutant violates exactly its named invariant and each witness reaches its step. | model | 2.7 |
| I-rmodel-12 | new | Exported model schedules replay against the real cores in the simulator and count skipped events; each asserts the boundary its fixture is about. | sim | 2.11 |
| I-sim-16 | new (the plan's first ID `I-sim-14` is taken by Phase 1's campaign-shard row; renamed by Task 2.2) | The cluster harness crashes and restarts nodes, wipes disks under a new incarnation, skews clocks, partitions (also asymmetrically), stalls disks and replays schedules deterministically. | sim + production test | 2.10 |
| I-sim-15 | new | Cluster client histories are checked for linearizability and durability with per-node outcomes. | sim | 2.10 |
| I-g2-1 | new | Every registered Phase 2 simulator suite passes its recorded campaign budget with zero failures. | qualification | 2.23 |
| I-g2-2 | new | The Phase 2 crates pass `cargo test --release` three times in a row and under ThreadSanitizer with zero reports. | qualification | 2.23 |
| I-g2-3 | new | `cargo-mutants` and the hand-written ordering mutants leave no viable mutant unexplained. | qualification | 2.23 |
| I-g2-4 | new | `cargo-fuzz` of the peer, snapshot, control and entry decoders runs its recorded budget with no open crash. | qualification | 2.23 |
| I-g2-5 | new | The 3-node qualification records storage identity, NIC cap and the observed fault mechanism per node and passes items (a) to (n) of `plan2` "Exit gate items (Task 2.23 Step 5)", claiming no independent-device failure domain or physical power loss (PR-13). | qualification | 2.23 |
| I-g2-6 | new | The Go replica and control scenario families are inventoried, mapped to obligation rows or to a stated reason, and every gap is closed by a row or controller ruling (controller ruling R-42) without copying expected values (recorded as qualification evidence for Task 2.23, like `I-camp-7`). | qualification | 2.23 |
| D7.1-26 | new | A snapshot missing any part of the metadata tables (applied cut, receipts, tombstones, deny sets, configuration) is refused, never installed. | sim | 2.13 |
| D7.2-12 | new (inventory, P4) | Alerts never evaluate partial data as healthy; rules set `AllowPartial=false`. | inventory | P4 |
| O110-20 | new (inventory, P5) | Entity-mode deletion (replay, profile and artifact roots) has its own multi-voter protocol and proof. | inventory | P5 |

Rows are cited by the tests named in their tasks; the exact test paths are filled in by each task's commit (`tests` column). The inventory rows `D7.2-7` (P3), `D7.2-12` (P4), `O84-2` (P5), `O85-2` (P5), `O46-2` (P5) and `O110-20` (P5) stay inventory rows of later phases; `D12-6` (Phase 1) is named by the erasure model only as a statement it discharges.

## Risks (Phase 2 additions)

| Risk | Effect | Mitigation |
|---|---|---|
| The pinned raft-rs commit is unreleased code | an upstream defect in a path the audit missed | the audit runs the upstream suites and our contract tests; PATCHES.md keeps the delta reviewable; per D112 (PR-1) there is no 0.7.0 fallback and an unpatchable failure stops Phase 2 for an owner decision (Task 2.1) |
| Leader waiting for its own fsync (PR-2) costs a round of latency | p95 ACK above the budget of design section 13 | strict PR-2 (D112) binds the gate with no switch in the model or production code; Task 2.23 measures and records p95 ACK latency and fsync rate, and any leader-parallel-send timing experiment requires separate owner authorization outside the gate |
| The three-voter TLA+ model is too large for TLC | a weakened model | split into election and replication models with both invariant sets stated and recorded; bounds are part of the gate; no invariant is dropped |
| Retained segments or snapshot size dominate cost | disk held or restart time grows; if the retained-segment design fails, copying the tail restates a Phase 1 bound | bounded cap; the cut-cost and crash-recovery tests decide; the copy fallback needs the owner's approval; Task 2.23 measures and reports before any change |
| 65 groups × 3 voters × fsyncs saturate one disk | tick or ACK latency under load | per-group group commit; pools bounded; sync pressure measured and recorded before any shared WAL is considered; R-31 watchdog |
| Lab extension not merged | no real three-node evidence | models and sim first; the plan stops at the end of lane C and asks the owner |
| Control scope creep (the contracts' command list is long) | Phase 2 never ends | Phase 2 ships the framework and the commands its rows name; later phases add commands through the same narrow cost/bounds table trait with their own rows |
| Spec silence (fence revision, pressure classes, layout commands) | rework after review | proposed rulings PR-8, PR-9, PR-11 are visible and cheap to reverse; owner veto before the code that depends on them |

## Stop rules

Stop and report instead of continuing when: a go/no-go criterion of Task 2.1 fails on the pinned commit with no patch answer (D112, PR-1); a model's `correct` configuration cannot be checked within its recorded bounds without dropping an invariant; a mutant of a model survives; a simulator seed finds a safety violation that the model did not predict (the model is then wrong and is fixed first); the single-voter suites of Phase 1 fail on the one-voter replica path; tick lag under the Task 2.23 workload exceeds the bound after the structural tests pass; a torn frontier slot is observed (the main plan already stops Phase 2 on it); the lab is gone before the qualification can run.
