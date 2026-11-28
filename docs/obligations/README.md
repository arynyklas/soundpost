<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Obligation ledger

Every test of the Rust build cites an obligation: a testable statement taken from the specification, never from the Go build. A test's expected value comes from the row it cites (plan, Global Constraints, "Authority"). The ledger is this directory; `cargo xtask obligations check` and `cargo xtask obligations run --phase N` enforce it.

Landed tasks: 0.1, 0.2, 0.3, 0.4, 0.7
Current phase: 0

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
  - `alias#L<n>"snippet"`: line `n` of the aliased document must still contain the snippet (no `"`, `|` or `;` in it). A moved or edited line fails the check.
  - `decision:D<n>`: an owner decision (not resolvable here; the form is checked).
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
// obligation: D7.1-2, I-sim-3 kind=sim
```

`kind=` is `production` (the default), `sim`, `process-kill` or `qualification`; no test name or comment may claim more evidence than its kind. A TLA+ invariant cites with `\* obligation: <ID>` directly above its definition and has kind `model`. Rows of a task that has not landed take no citation; citing an unknown ID, a retired or inventory row or the wrong kind fails the check.

## Commands

- `cargo xtask obligations check`: parses the ledger and the citations of the tree. Fails on a row of a landed task without a citing test or without one of its listed kinds, a citation of an unknown ID or of a row whose task has not landed or of the wrong kind, a duplicate ID, a source reference that no longer resolves, a tests column that differs from the citations, an inventory row of a phase that has started, and a discrepancy without a ruling, spec text or existing regression test.
- `cargo xtask obligations run --phase N [--build-digest HEX]`: the phase gate. Every row owned by phase N or earlier must be itemized and cited; every cited test is executed by the runner of its evidence kind (`cargo test` name filters on a lab VM for `sim`, `process-kill` and `production test`), a filter that matches zero tests is a failure, and `target/obligations-phase-N.json` records row, test, result and build digest. A kind with no registered runner fails with `runner not available`: TLC (`model`) registers with Task 0.10, drills (`qualification`) with Task 1.9. The digest comes from `--build-digest` or `SP_BUILD_DIGEST`.

## Discrepancies

`discrepancies.md` holds one record per difference between the Go reference and the Rust build:

```
| ID | observation | spec text | ruling | regression test |
```

The ID is `X-<area>-<n>`; the spec text is a source reference (the passage that decides it); the ruling is `Rust matches spec`, `Go matches spec` or `spec silent: owner D<n>` (the owner decision that amends the spec); the regression test is `path::name` of an existing test. A record without all four fails the check.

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
