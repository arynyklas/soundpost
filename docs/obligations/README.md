<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Obligation ledger

Every test of the Rust build cites an obligation: a testable statement taken from the specification, never from the Go build. A test's expected value comes from the row it cites (plan, Global Constraints, "Authority"). The ledger is this directory; `cargo xtask obligations check` and `cargo xtask obligations run --phase N` enforce it.

Landed tasks: 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.10, 1.1, 1.2, 1.3, 1.4, 1.5
Current phase: 1

`Landed tasks` lists the tasks of the plan whose code is committed; a row owned by a landed task must be cited by a test. A task adds itself to that line in the commit that lands it, and fills the `tests` column of its rows in the same commit. `Current phase` is set by the phase gate (Task 0.6 sets 1, Task 1.9 sets 2).

## Files

- [requirements.md](requirements.md), [design.md](design.md), [contracts.md](contracts.md), [protocol.md](protocol.md): one row per testable statement of the specification and the protocol documents, inventoried at section granularity (every section, requirement and protocol document has rows).
- [decisions.md](decisions.md): one row per owner decision D1 to D111, cited by ID only (the decision ledger is private). Decisions that describe a mechanism of the frozen Go build are `retired` with the deciding authority named.
- [infrastructure.md](infrastructure.md): the guarantees of the verification base (workspace, toolchain, dependencies, this ledger, the simulator, the history checker, the TLA+ model, the source digest, CI, the Phase 1 campaigns and drills).
- [discrepancies.md](discrepancies.md): differences found against the Go reference, each with its ruling.

Rows of Phase 0 and Phase 1 owners are itemized now, from the spec text only. Rows of Phases 2 to 8 are `inventory` rows (one statement per section or decision, owned by a phase `P<n>`); the plan of each later phase itemizes them before its code, replacing the inventory row by evidence rows.

## Row format

```
| ID | source | testable statement | evidence kind | owning task | tests |
```

- **ID**: stable, unique across the ledger. `R<nn>-<n>` requirements, `D<section>-<n>` design (`D7.1-4`), `C<nn>-<n>` contracts, `P-<doc>-<n>` protocol documents (`P-ingest-7`), `I-<area>-<n>` infrastructure (`I-sim-3`), `O<decision>-<n>` owner decisions (`O110-1`). An ID lives in the file of its prefix. One obligation has one row; a statement that appears in several sources lists them all in its source cell.
- **source**: references separated by `;`.
  - `alias#§token`: a heading (`§7.1`, `§C05`, `§Upload arm`) or table row (`§R11`) of the aliased document.
  - `alias#task-<n.m>`: the heading `Task <n.m>` of the aliased document (for the plan: `plan#task-1.3`). Prefer it, or `§`, for the plan: both survive edits of the plan's lines.
  - `alias#L<n>"snippet"`: the snippet (no `"`, `|` or `;` in it) must appear within 60 lines of line `n` and under the same heading as line `n`; the number is only a hint, so a line that moved a little still resolves, and a snippet that was edited, removed or moved to another section fails the check.
  - `decision:D<n>`: an owner decision (not resolvable here; the form is checked).
  - `ruling:R-<n>`: a controller ruling listed below (the README must list it).
- **testable statement**: an observable behaviour, in the words of the source.
- **evidence kind**: how it is proven, joined by `+` when a row needs several (each listed kind must be cited):
  - `model`: a TLA+ invariant checked by TLC.
  - `sim`: a test under the deterministic simulator (`sp-sim`), including simulated power loss at every operation boundary.
  - `process-kill`: a child process killed by its parent at a named crash point, then reopened in a fresh process. It proves restart, not power loss.
  - `production test`: any other test of the real code.
  - `qualification`: a drill or lab run recorded by a runner and a result file.
  - `inventory`: not yet itemized (owned by a later phase).
  - `retired`: superseded; the statement starts `Retired by <decision>:`.
- **owning task**: `<phase>.<task>` of the plan (`1.4`), or `P<n>` for a later phase's rows, or `—` for retired rows.
- **tests**: `path::name` of every test citing the row, exactly the citations found in the tree (empty is `—`).

## Citing

A test cites rows with a comment line directly above its `#[test]` function (other comments and attributes may sit between):

```
// obligation: D7.1-2, I-sim-3 kind=sim suite=<name>
```

`kind=` is `production` (the default), `sim`, `process-kill` or `qualification`; no test name or comment may claim more evidence than its kind. A `sim` or `process-kill` citation must also name a suite registered with that kind in [suites.md](suites.md) (`suite=<name>`), and the test must be listed in that suite's registry (the second table of `suites.md`; row `I-sim-11`): membership is by registration, so a citation the registry does not list is refused, and so is a listed test that no test cites into the suite. A TLA+ invariant cites with `\* obligation: <ID>` directly above its definition and has kind `model`. A Rust citation is a `//` line comment: text inside a block comment, a string or a raw string is not a citation. A cited Rust test is identified by its file, the inline modules around it and its name (`path::module::name`). The file must resolve through `cargo metadata` to exactly one lib, bin or test target, and to one module path by following the `mod` declarations from that target's root; a file no target compiles, a file two targets compile, a module declared both inline and as a file, two `#[test]` functions with one full path in a target, a missing module file and a `#[path]` attribute are errors. The gate credits the test only if its full path appears in `cargo test <target> -- --list` (compiled tests only; a cfg-disabled item never does) and runs it by its exact libtest path. Rows of a task that has not landed take no citation; citing an unknown ID, a retired or inventory row or the wrong kind fails the check.

## Commands

- `cargo xtask obligations check`: parses the ledger and the citations of the tree. Fails on a missing or empty source inventory (requirements, design, contracts, protocol, infrastructure, decisions), a decision that is skipped below the highest of `decisions.md` or cited but not in it, a row of a landed task without a citing test or without one of its listed kinds, a citation of an unknown ID or of a row whose task has not landed or of the wrong kind or of an unregistered suite or of a test its suite's registry does not list, a registry entry that no test cites into its suite, a cited file that no Cargo target compiles (or two do), a duplicate ID, a source reference that no longer resolves, a tests column that differs from the citations, an inventory row of a phase that has started, and a discrepancy whose ruling is not exact, whose spec text does not resolve or does not cite the decision or ruling that settles it, or whose regression test is not a test citing its obligation.
- `cargo xtask lint-seams`: fails on `std::time`, `rand::thread_rng`, `std::fs` or `std::net` in the `src` tree of a crate listed as a core in `xtask/src/lint_seams.rs` (initially `sp-sim`; each later core task adds its crate). `core::time::Duration` is a value type, not a clock, and is allowed.
- `cargo xtask obligations run --phase N [--build-digest <64 lowercase hex>]`: the phase gate. Every row owned by phase N or earlier must be itemized and cited; every cited test is executed by the runner of its evidence kind (`cargo test --exact` on the full test path on a lab VM for `sim`, `process-kill` and `production test`), a test with no libtest line for its exact path, an ignored test and a non-zero Cargo exit that no cited test explains are failures, and `target/obligations-phase-N.json` records row, test, kind, runner, result and build digest. A kind with no registered runner fails with `runner not available` and nothing runs for that kind: drills (`qualification`, by result file) register with Task 1.9. `model` evidence is the record `cargo xtask models check` left in `target/models/result.json` (TLC on a lab VM with the pinned tools, [models/README.md](../../models/README.md)): the runner `tlc` credits a cited invariant only if that run is complete, bound to the same digest, made of the specification and configurations as they are now, met every expectation, and its `correct` configuration checked the invariant (row `I-model-10`). The build digest is the source digest that `xtask` computes for the tree it evaluates ([`docs/support/source-digest.md`](../support/source-digest.md)); the gate records it and exports it to the tests it runs. `--build-digest` or `SP_BUILD_DIGEST` may repeat it, must be 64 lowercase hex digits and must equal it (row `I-digest-6`); the gate computes the digest again when it ends and fails, writing no result, when the tree changed while it ran. `models check` computes the digest of its tree itself the same way, accepts `--build-digest` or `SP_BUILD_DIGEST` only if it equals it, and records it (row `I-digest-8`).

## Discrepancies

`discrepancies.md` holds one record per difference between the Go reference and the Rust build:

```
| ID | observation | spec text | ruling | obligation | regression test |
```

The ID is `X-<area>-<n>` and unique; the spec text is a source reference (the passage that decides it); the ruling is exactly `Rust matches spec`, `Go matches spec`, `spec silent: owner D<n>` (a decision of the inventory that amends the spec) or `controller ruling R-<n>` (a ruling listed below). A plain spec match cites a spec passage; a spec-silent record cites `decision:D<n>` and a controller ruling cites `ruling:R-<n>` as the reference that settles it (a spec passage may be added). The obligation is the ID of the evidence row of a task that owns the difference, and the regression test is `path::module::name` of a test that cites that obligation, so the phase gate runs it like any cited test. Go output never supplies an expected value: it only exposes a difference that the spec text then decides.

## Controller rulings

Rulings of 2026-11-29 on spec ambiguities and conflicts found while itemizing the ledger. They are controller rulings; the owner may veto. Rows cite them as `ruling:R-<n>` and say "controller ruling R-<n>".

- R-1: (D16) D16 is a delegated (lane-level) decision, not an owner decision. This controller ruling supersedes its restriction on discarding a complete checksum-bad final record for the region beyond the certified frontier, because no release depended on those frames; no owner approval is needed. Inside the certified prefix D16's rule holds: a complete record failing its checksum is corruption.
- R-2: (D15) D15 carries over. The verified point is, per write domain, a durable cut plus the verified sealed files, each with its digest, under a checksum tied to the node-local generation root (manifest) digest. Open verifies the generation root, the mutable files by their own protocols and every sealed file written or changed since the verified point (new content and changed content alike). A record that is absent, cannot be read, fails its checksum or has a foreign format forces full verification before readiness. A background pass fully re-verifies every sealed file at every startup and at least daily, and a mismatch fails the store closed; bit rot in an already verified file is therefore found by the background pass after readiness, not at open.
- R-3: (D10) D10, which postdates the design, binds: the release is linux/amd64 only; Windows, arm64 and macOS rows are `out_of_release_scope` citing D10; the required Linux browser SDK qualification rows stay required.
- R-4: canonical JSON bytes are defined in Task 1.1: if an SDK or documented consumer computes or exposes the batch hash, that consumer's rule is the rule and is documented in `docs/protocol`; if the hash is server-internal, RFC 8785 (JCS). Task 1.1 owns rows `P-ingest-1` and `D6-6`.
- R-5: `cursor.index` is a decimal string (the ingestion-v1 uint64 rule); Phase 3 verifies it against SDK parsing.
- R-6: a `read_at_least` that cannot reach its cursor in time answers `stale`, retryable (D64); the HTTP mapping is Phase 3.
- R-7: a receipt lives exactly until its `dedup_until` (7 days) and is returned until then even if its data expired or was deleted.
- R-8: pending owner veto (already reported to the owner): restating C05's reader mutex and the ingestion protocol's shared ordering lock as observable guarantees; `C05-2` stays as written, and `D6-16` pins the proposal/apply ordering race schedule that the ordering lock used to guarantee.
- R-9: the scan slot pool is MaxConcurrent (16, D106) times the per-query project bound documented in `docs/queries`; Task 1.7 derives it; the plan's earlier fixed 2,048 is replaced by this formula.
- R-10: the replay-v1 retryable 503 for `corrupt` and `cancelled` versus the fault classification stays a Phase 3 ruling, unchanged (`P-replay-8`).
- R-11: whether D4's retry-table bound and D32's cut cadence apply to the Rust control WAL is undecided until the Phase 2 plan decides it; this ruling retires neither, and `O4-1` and `O32-1` stay inventory rows of P2.
- R-12: the SDKs are unchanged consumers that hash the exact bytes they send, so the server's batch hash is computed over the canonical rendering of the received JSON document as parsed, BEFORE any semantic normalization (defaults such as `complete: false`, field reordering by type, unit conversion, dropping unknown extensions); normalization runs after hashing and never changes the hash. `sp_model::hash_canonical` takes the received document, and no function hashes a normalized batch. Refines R-4 (which fixes the byte rule); `D6-6` and the Phase 3 row `P-ingest-10` state it.
- R-13: single owner. A data directory / write domain is owned by exactly one process, and one object of it, for its whole lifetime: the owner takes an exclusive `flock` on `<domain>/LOCK` when it opens the domain and holds it until it is closed (or dies); a second opener fails at once with a typed error (`Owned`). With one owner there is no competing writer for the compare-and-swap, and a failure never has to be conveyed to another process. The domain is opened once and the opened object owns the disk handle and the lock; every operation is a method of it with no disk or path parameter for the domain (it cannot be pointed at another disk or domain, or around the lock). Rows `I-fs-4`, `I-fs-10` and `I-fs-15`.
- R-14: store-wide latch. A sync failure on any file of a domain (or an uncertain publication) latches the whole domain: every later call of that store object refuses, not only calls that touch the file, and staging is one of those calls. A failed stage burns its generation number (recorded durably when possible); no later handle stages or commits a burned number. Rows `I-fs-12` and `I-fs-14`.
- R-15: failed fsync across a restart. Linux may keep data whose write-back failed in the page cache, so a restarted process can read content that never reached the medium. On a latch the owner writes and tries to sync a small `<domain>/UNCERTAIN` marker (best effort); an open that finds it (or the in-process quarantine) refuses service until an explicit operator acknowledgement (`acknowledge_uncertain`), called after a host reboot or a cache drop, which forces full verification (R-2) by removing the verified-set record. The supported procedure and its limit (the marker is best effort; nothing can tell a rebooted host from one that was not) are in the `generation` module documentation of `sp-durablefs`. Rows `I-fs-5` and `I-fs-13`.
- R-16: one owner per write domain, by construction. A write domain is owned through one object, `sp_durablefs::Domain`, opened once (it takes the R-13 lifetime lock and the disk) and holding, behind one mutex with the disk, the R-14 latch, the R-15 `UNCERTAIN` state and an owner epoch. Generation roots and group WALs are opened only on a handle of it (`DomainDisk`, a sealed `Member`) and take **no path**: the root lives in the domain directory, a WAL in a child directory named by one validated level, so every member path is under the domain root by construction (the handle refuses any other path; roots nested in or around a live domain are refused). Every member call checks the latch and the epoch, and every sync error sets the latch, under the disk mutex before the error is returned; marker and acknowledgement I/O run on a restricted internal path. The only acknowledgement is `Domain::acknowledge_uncertain`: generation cleanup (verified-set record, unpublished generations) and WAL directory durability first, then the marker, then the latch is lifted and the epoch bumped, so every member opened before it refuses until opened again. Members take no lock files of their own. The raw WAL functions that take a disk and a path exist only behind the `testing` feature. Rows `I-fs-18` and `I-wal-1` to `I-wal-5`.
- R-17: the atomic write unit is not an assumption the probe can discharge. Each frontier slot is a 4 KiB-aligned region; the record is at most 512 bytes at its start; the rest of the slot is written (zeros) at creation and never again; every frontier update writes exactly the first 512 bytes. A 512-byte write into one 512-byte sector is atomic on 512-byte-sector devices, and on 4 KiB-sector devices the whole block is the atomic unit, so the record is atomic on both. Creation refuses a device whose reported logical block size exceeds 4 KiB; when the probe cannot determine it, the size is recorded as unknown and creation proceeds under the 512-byte rule. The assumption (and its qualification by the Phase 1.9 and Phase 8 drills) stays documented in `docs/storage/format-v1.md`. Row `O109-7`.
- R-18: a process restart is not the model's power-loss recovery proof. A kill right after a frontier write can leave the valid newer slot (and the frames it names) only in the page cache, with no sync error and no marker; reading it back proves nothing about the medium. Recovery after a process restart therefore treats nothing as certified until it has itself synced the WAL segments up to the proven prefix, the frontier file and their directories (fsync makes the cached data durable or fails, and a failure latches the domain); only then does the owner install the certified locator and hard state. One extra sync per start, none per ACK; the failed-sync acknowledgement path (R-15) stays distinct. Rows `I-wal-6` and `I-wal-7`.
- R-19: write domains cannot nest, overlap or alias, across processes. A domain root carries a `DOMAIN` identity file written at creation; opening a root refuses (`Error::Nested`) when any ancestor directory up to `/` contains a `DOMAIN` file or any directory under the root (the generation staging directories aside) does, so a domain inside or around another cannot exist, whichever process opens it and whether or not the other owner is alive. The file is written before the search, so two processes creating nested domains at once cannot both miss each other. Member paths are used without following symbolic links: a domain handle refuses a path with a link anywhere in it, the last component included, and a root reached through a link is refused, so a second child name that links to the first (or out of the root) cannot reach the same files under another lock. Rows `I-wal-8` to `I-wal-10` (with `I-wal-9`, a failed acknowledgement latches the domain it ran on, and `I-wal-10`, the final certification gate: an operation reports certified state only after it re-reads the shared latch and owner epoch under the domain mutex).
- R-20: the metadata store does not detect a single-bit flip of redb's commit-slot selector (the primary bit of the unchecked god byte): with commit A then B returned, flipping only that bit selects the older, valid slot A, and redb serves A without an error (redb's checksums cover the slots and the trees, not the selector). The metadata store (redb with two-phase commits, `docs/storage/format-v1.md`) therefore guarantees fail-closed refusal of a damaged selected slot or tree, not of a selector-only flip. The ruling accepts this because the metadata file is not the authority for the certified history: Task 1.6's open replays the certified WAL tail beyond the metadata's applied cut, and apply is deterministic, so receipts, applied cursors and every other metadata row are restored identically. Task 1.6 must test exactly that: after a committed cut, flip the selector (one bit of the primary bit), reopen, and assert identical receipts and cursors, on the simulator and on a real file system. Rows `I-meta-15` (owned by Task 1.6).

## Source aliases

| alias | path |
|---|---|
| `requirements` | `docs/superpowers/specs/2026-11-03-soundpost-requirements.md` |
| `design` | `docs/superpowers/specs/2026-11-03-soundpost-design.md` |
| `contracts` | `docs/superpowers/specs/2026-11-03-soundpost-contracts.md` |
| `ingestion` | `docs/protocol/ingestion-v1.md` |
| `artifacts` | `docs/protocol/artifacts-v1.md` |
| `replay` | `docs/protocol/replay-v1.md` |
| `plan` | `docs/superpowers/plans/2026-11-29-rust-rewrite.md` |
| `source-digest` | `docs/support/source-digest.md` |
