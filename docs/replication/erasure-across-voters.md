<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Erasure Across Voters

Specification of the multi-voter physical erasure protocol for Soundpost data groups and the control domain. Derived from and formally verified by [`models/erasure/ErasureVoters.tla`](../../models/erasure/ErasureVoters.tla) (Task 2.7; obligations `I-rmodel-10` and `I-rmodel-11`; implemented in Task 2.21). Authority: design §12, decisions D35, D41, D43, D44, D74, D110 and D112, controller rulings R-41 (PR-12) and R-42, and `docs/storage/format-v1.md`.

## 1. Scope, Operation Identity and Modes

This protocol governs coordinated physical erasure across a three-voter Raft group and the control domain for the three Phase 2 deletion modes fixed by D112 (PR-12):

- `retire_org`
- `retire_project`
- `historical_range`

Entity-mode deletion (replay, profile and artifact roots) is out of Phase 2 scope and is carried by its own Phase 5 protocol (`O110-20`).

Every erasure operation is keyed by `(op_id, coverage_epoch)`:

- **`op_id` (operation / fence identity):** uniquely identifies the deletion operation and its replicated deny fence entry `f`. Proof of one operation never clears residue of a later operation (`O74-2`).
- **`coverage_epoch`:** identifies the coverage snapshot captured when the deny fence commits, bounding the set of voter incarnations whose files must be accounted for before an erasure receipt may be issued.

## 2. Logical Erasure vs. Physical Erasure

Logical erasure and physical erasure are strictly decoupled (`LogicalDenyNeverWaits`, `D12-3`):

1. **Deny fence commit:** Control commits the closing policy epoch and the group commits a `deny_fence` entry `f` carrying `(op_id, coverage_epoch, mode)` into its Raft log.
2. **Immediate logical hide at ordered apply:** The instant any voter applies `f` at ordered apply, every matching row is hidden from reads on that voter. Logical hiding never waits for generation switching, file reclamation, pinned readers, or offline voters.
3. **Post-fence matching entries in WAL:** A delayed pre-fence proposal that commits into the Raft log at an index `idx > f` is rejected at ordered apply (no row is materialized and no accepted-data visibility is granted). However, its WAL frame still contains matching payload bytes on disk; therefore its WAL bytes remain inside the physical erasure proof and must be cleared by a subsequent generation cut `c >= idx`.

## 3. Per-Voter Local Erasure Protocol

Each voter erases **only its own files** (`AckIsAboutOwnFilesOfThatIncarnation`, `O43-1`). No voter reads another voter's storage files or issues an acknowledgement on behalf of another voter or another disk incarnation.

Every voter tracks matching-byte residue across all local file classes:

- the live WAL generation (`vLiveWalMatch`),
- the live snapshot and sealed segment files (`vSnapMatch`),
- superseded generation files awaiting reader closure and reclamation (`vOldGenMatch`), and
- any staged incoming snapshot directory (`vStagedSnapMatch`).

A voter executes the following local state machine (`none -> pending -> held -> switched -> reclaimed`):

1. **Enter `erase_pending`:** Applying `deny_fence` (or receiving a snapshot install, a delayed pre-fence matching WAL entry, or a staged stale snapshot while `deny_fence` is already applied) places the voter in `erase_pending` and records durable local erasure debt (`O35-2`) that survives crash and restart until cleared by local reclamation on that voter's own files.
2. **Fail-closed legal-hold gate (`O110-22`):** Before executing any destructive local rewrite, the voter confirms with control authority under a quorum-confirmed read that no overlapping legal hold is committed. If a hold overlaps or current control authority cannot be confirmed, the voter fails closed and erases nothing.
3. **Local cut selection:** The voter selects a local cut `c` at or below its durable applied index (`c <= applied`), at or above both the deny fence (`c >= f`) and its current WAL base (`c >= base`), and above every matching entry it has applied.
4. **Pinned-header suffix proof (`SwitchOnlyWithProvenFreeSuffix`, `O110-21`):**
   - Unlike a single-voter quiet-group erasure (Task 1.8), a replicated voter cannot stop admission to force an empty WAL suffix `(c, last]`.
   - The voter inspects the pinned erasure probe in the header of every entry in `(c, last]` (organization, project, source, signal set, time range, admission epoch; no payload decode).
   - **Suffix proven free:** If every entry in `(c, last]` is proven free of the deletion predicate by its header, the voter seals a filtered snapshot at `c`, carries `(c, last]` intact into WAL generation `gen + 1`, and atomically swaps `CURRENT` to the new generation (`erase_switched`).
   - **Suffix unproven or matching:** If any entry in `(c, last]` matches or cannot be proven free by its pinned header, the voter **never** copies that suffix into the new generation (`SwitchIgnoresSuffix` is forbidden) and **never** drops or truncates committed entries in `(c, last]` (`SwitchWithoutWaiting` / `ErasureNeverTruncatesCommitted` is forbidden). Instead, the switch is deferred (`erase_pending -> erase_held`, typed and visible in the residual report, PR-12) without blocking admission, replication, or apply. Once ordered apply advances past the matching suffix entry (rejecting it logically), the voter cuts at the new `applied` index where the suffix is proven free and completes the switch.
5. **Filtered snapshot preservation (`FilteredSnapshotKeepsReceiptsAndRetainedRows`, `D12-6`, `O110-3`):**
   - The filtered snapshot at `c` strips all matching rows and matching bytes while preserving every retained (non-matching) row up to `c` and every historical receipt up to `c` (including receipts of erased rows whose payload was removed, subject to normal receipt expiry).
   - Hard state and frontier state are carried into the new generation.
6. **Pinned readers and reclamation (`AckedVoterHoldsNoMatchingByte`, `O110-8`, `O44-1`):**
   - After the generation switch, the superseded generation's files stay on disk while any pinned reader holds file leases on them.
   - Once all pinned readers on superseded files close, the voter reclaims the superseded generation files and any uncommitted staged stale snapshot directory, clearing `vOldGenMatch`, `vStagedSnapMatch`, and local erasure debt (`erase_reclaimed`).
   - A voter never emits an erasure acknowledgement before reclamation completes (`AckBeforeReclaim` is forbidden).
7. **Voter acknowledgement (`O43-1`, `O43-2`):**
   - Only in `erase_reclaimed` with zero matching bytes across every local file holder does the voter emit its acknowledgement, bound to:
     `(voter, incarnation, generation, cut, install_counter, op_id, coverage_epoch)`.
   - The acknowledgement records evidence only, cannot alter authority preconditions of unrelated commands, and produces no idle ack/withdrawal loop once current (`O43-2`).

## 4. Snapshot Transfer, Install and Ack Invalidation

Snapshots and late writes interact with erasure as follows (`O35-1`, `O110-19`, `InstallWithdrawsAck`, `NoReintroductionAfterAck`):

- **Filtered snapshots after erasure:** Any snapshot built by a voter that has applied `deny_fence` (`deny_epoch >= 1`) is built filtered and contains no matching bytes (`SnapshotBuiltUnfiltered` is forbidden).
- **Refusal of stale pre-erasure snapshots:** A voter that has already applied `deny_fence` refuses any incoming pre-erasure snapshot (`snap.deny_epoch < local_deny_epoch`) without installing it.
- **Local install withdraws standing ack:** Installing any snapshot on a voter is strictly local (`O35-1`). Every install increments `install_counter` and `generation`, immediately withdraws any standing acknowledgement for that voter incarnation (`InstallStaleSnapshotNoWithdraw` is forbidden), marks durable local erasure debt if `deny_fence` is in force, and requires a fresh local erasure pass and re-acknowledgement on the voter's own files.
- **Staged stale snapshot invalidation:** If an older snapshot directory containing matching bytes is staged on a voter's disk, any standing acknowledgement for that voter is invalidated until the staged directory is discarded or reclaimed and a clean pass is confirmed.
- **Delayed pre-fence WAL append invalidation:** If a delayed pre-fence matching entry replicates into a voter's live WAL after an earlier switch, reclaim, or acknowledgement, the voter's standing acknowledgement is immediately invalidated, local erasure debt is set, and the voter re-enters `erase_pending` until a new cut covers that entry.

## 5. Offline Voters, Disk Replacement and Coverage Set

Membership and hardware churn never allow matching bytes to escape coverage (`ReplacedDiskInheritsNothing`, `ReceiptWaitsForEveryVoter`, `O43-1`, `O44-1`, `O74-1`):

- **Offline voter:** A voter that is down blocks receipt issuance while leaving logical erasure unaffected on online voters. When it restarts, it recovers its durable state and local erasure debt, catches up, completes its local erasure pass, and acknowledges.
- **Disk replacement (new incarnation):** Replacing an offline voter's disk creates a fresh empty disk with a new durable incarnation (`inc' = inc + 1`) and a fresh Raft ID (Task 2.5). The new incarnation inherits **no** acknowledgement from the replaced disk (`AckSurvivesDiskReplacement` is forbidden); it must catch up, apply `deny_fence`, complete its own local erasure pass, and emit an acknowledgement for its own incarnation.
- **Retired offline disks stay in `coverage_set`:** When `deny_fence` commits, `coverage_set` records every voter incarnation `(voter, inc)` holding data for the group. When an offline voter's disk is replaced, the new incarnation `(voter, new_inc)` is added to `coverage_set` while the retired disk `(voter, old_inc)` **remains** in `coverage_set` until it is either:
  1. explicitly confirmed destroyed/wiped (`proven_gone`), or
  2. covered by a valid acknowledgement produced by `(voter, old_inc)` prior to retirement.
  Removing a live offline disk from Raft membership therefore never lets an erasure receipt pass while that disk may still hold matching bytes.

## 6. Control Domain Scrub After Install

The control domain itself holds scope metadata and records that participate in erasure (`ControlScrubAfterInstall`, `O41-1`):

- While an erasure era is active, any snapshot install on the control domain marks a control scrub pending (`ctrl_install_pending_scrub = true`) and clears control's scrubbed acknowledgement.
- Control must rebuild a new filtered generation (`ctrl_gen' = ctrl_gen + 1`) scrubbed of erased scopes before control is considered clean or an erasure receipt is issued.

## 7. Erasure Receipt Issuance and Read Point

An erasure receipt is issued only when all of the following hold simultaneously at the issuance step (`ReceiptWaitsForEveryVoter`, `ReceiptStatesReadPoint`, `O44-1`, `O74-1`, `O74-2`):

1. **Re-validation of every current voter:** For every current voter `v`, its standing acknowledgement is re-validated against `v`'s current `(incarnation, generation, install_counter)` and `(op_id, coverage_epoch)`, with `cut >= deny_fence_idx`, `cut <= applied`, no staged stale snapshot directory, and no matching bytes in live WAL (`ReceiptBeforeAllAcks` is forbidden).
2. **Coverage of every retired disk:** Every retired disk `(voter, old_inc)` in `coverage_set` is either `proven_gone` or backed by a valid acknowledgement for `(voter, old_inc)`.
3. **Control domain scrubbed:** The control domain has completed its filtered generation scrub in the current erasure era with no pending post-install scrub.
4. **Explicit read point:** The receipt records `read_point >= deny_fence_idx`, `op_id`, and `coverage_epoch` (`ReceiptWithoutReadPoint` is forbidden). Any notice or deletion committed after `read_point` is outside this receipt and is covered by the next receipt.

## 8. Explicit Boundaries Outside Physical Erasure

Per `O42-1` and `O110-11`, completion reports explicitly state what this protocol cannot guarantee:

- freed filesystem blocks and SSD/storage sector remapping beneath rewritten files, and
- governed backups taken before the deletion prior to their retention expiry (30-day backup lifecycle, Phase 5).

## 9. Formal Model Correspondence

Every safety rule above maps directly to `models/erasure/ErasureVoters.tla` (`models/README.md`), checked exhaustively by TLC (`I-rmodel-10`, `I-rmodel-11`):

| Protocol guarantee | TLA+ invariant | Negative mutant |
|---|---|---|
| Acked voter holds zero matching bytes in all file holders | `AckedVoterHoldsNoMatchingByte` | `AckBeforeReclaim` |
| Switch carries suffix only when proven free by pinned header | `SwitchOnlyWithProvenFreeSuffix` | `SwitchIgnoresSuffix` (`*`) |
| Erasure never drops or truncates committed suffix entries | `ErasureNeverTruncatesCommitted` | `SwitchWithoutWaiting` |
| No post-erasure unfiltered snapshot or reintroduction after ack | `NoReintroductionAfterAck` | `SnapshotBuiltUnfiltered` |
| Snapshot install always withdraws any standing ack | `InstallWithdrawsAck` | `InstallStaleSnapshotNoWithdraw` (`*`) |
| Replaced disk incarnation inherits no prior ack | `ReplacedDiskInheritsNothing` | `AckSurvivesDiskReplacement` |
| Ack covers only that voter incarnation's own reclaimed files | `AckIsAboutOwnFilesOfThatIncarnation` | — |
| Receipt waits for every current voter and every retired disk in coverage set | `ReceiptWaitsForEveryVoter` | `ReceiptBeforeAllAcks` |
| Receipt states its read point, operation ID and coverage epoch | `ReceiptStatesReadPoint` | `ReceiptWithoutReadPoint` |
| Logical deny hides matching rows at apply without waiting for physical cleanup | `LogicalDenyNeverWaits` | `LogicalDenyWaitsForPhysical` |
| Filtered snapshot preserves historical receipts and retained rows | `FilteredSnapshotKeepsReceiptsAndRetainedRows` | — |
| Control domain rebuilds filtered generation after install in erasure era | `ControlScrubAfterInstall` | — |

Mutants marked `(*)` export version-2 exogenous schedules under `models/schedules/erasure/` (`SwitchIgnoresSuffix.json` and `InstallStaleSnapshotNoWithdraw.json`) for deterministic replay in `sp-sim` in Task 2.21.
