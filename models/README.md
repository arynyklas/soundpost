<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# TLA+ models

Protocols the Go build got wrong are modelled here before their Rust code (decisions D109 to D111). A model is evidence of the kind `model` of the [obligation ledger](../docs/obligations/README.md): each invariant cites its row in a `\* obligation:` comment, and the phase gate (`cargo xtask obligations run --phase N`) accepts it only through the record of `cargo xtask models check`.

Nothing here runs on the owner's Windows PC: TLC runs on a lab build VM with the pinned tools (below).

## `wal/WalApplyAck.tla`: the single-voter write path (Task 0.10)

One write domain with one voter: one group's WAL, its two-slot frontier file, the metadata store, `CURRENT`, the generation root and the generation switch.

**Milestones** (one action each, in the order the core derives them; plan Global Constraints "Durability", Task 1.6): `Propose` → `WriteFrame` (frames written) → `SyncFrames` (frames synced) → `WriteFrontier` (a frontier slot written, once the directory entry of every segment up to the named frame is durable) → `SyncFrontier` (the frontier synced: the batch is *certified by a successful live sync*) → `CommitAdvance` (single voter: what is certified is committed) → `ApplyCommit` (the metadata transaction holding the applied cut and the receipt is durable) → `PublishView` → `Release` (the release check and the reply are one step; `Replay` answers a retried batch from its receipt). `CreateSeg`/`SyncSegDir` rotate the WAL; `SwitchStage`, `SwitchSyncFiles`, `SwitchSyncDirs`, `SwitchRename`, `SwitchDirSync` replace the generation (flush, erasure): stage the sealed files, the root naming them, the frontier seeded with the snapshot base, the first segment and the generation directory entry; sync the files, then the directory entries; compare-and-swap `CURRENT`; sync its directory; only then move the readers.

**Two certifications, kept apart.** A batch is certified either by a *successful live frontier sync* (`lh`) or by a *validated recovery proof after power loss* (`rp`): after a crash the proven prefix `Reopen` finds on the disk can be longer than any live sync reported, because a frontier write or sync that failed (and latched the store, so nothing was sent) may have landed. A reply records which of the two covered it (`NoReleaseBeforeSync`, I-model-1), and `RecoveryProofOnlyAfterPowerLoss` (I-model-11) states that a reply without a live sync rests on a recovery proof made after a crash. The model does not say, and must not be read to say, that the old frontier sync returned success, nor that a soft reopen that rereads the dirty cache may certify.

**Faults.** `Crash` may come at any point (even between a write and its sync). The disk follows the `SimDisk` rules (`docs/obligations/infrastructure.md` I-sim-1 to I-sim-3, I-sim-12) at the granularity of one sector: every object is a sector with a synced version, a latest write and the unsynced versions; a crash leaves each sector in its synced version or any unsynced one, independently, a sector write is atomic, and the survivors become the new disk. A file creation, rename or the `CURRENT` replacement is such a sector too, whose unsynced versions *may* be undone by a crash until its parent directory is synced. Every WAL, frontier, metadata and `CURRENT` operation can fail (a failed write may or may not have landed; a failed sync leaves the data in any crash state; the store latches `failed` and only a crash and reopen recovers; a failed metadata commit is durable or not); segment creation, the staging writes and the staging directory syncs do not fail in the model (a failure there is a crash at that point). `Damage` is media damage to a durable frame, frontier slot, generation root or sealed file: permanent; a frame, root or sealed file becomes `Bad`, a slot keeps its sequence and gets its `bad` flag.

**Generation root** (Format baseline). The sealed files of a generation are `Sealed(g)`, its root `Root(g)` names the generation and the digest of the sealed content, and the frontier slots carry a tag naming their generation. Open validates what the model has: a missing or damaged generation directory entry, root or sealed file, a root that does not name the sealed content, or a slot whose tag is not the generation `CURRENT` names is `Corrupt`, never silently replaced by an older generation. The claim is exactly that: the frontier's generation tag is checked. Root-named identities of the other mutable files (the WAL segments, the metadata database: incarnation, format version, initial state) and a reachable foreign-incarnation fault are **not** modelled; they are covered by the `GenerationRoot` tests of Task 1.3 and the crash matrix of Task 1.4. The mutant `root_not_synced` replaces `CURRENT` without syncing the sealed files and the root, and an honest crash then leaves a durable `CURRENT` naming a generation whose root is lost.

**Recovery** (`Reopen`, the proven-prefix rule of the plan): both slots must validate, else `Corrupt` (no fallback to the older slot, whichever slot fails); the slot with the higher sequence is the proven prefix; every frame inside it must validate and the last must match the frame checksum the slot names, else `Corrupt`; frames beyond the prefix are truncated; an applied cut beyond the prefix is `Corrupt`. `PlanMustRefuse` states that rule once more, without the mutation switches, on the disk exactly as `Reopen` found it, and `openChk` records it with the decision taken; `RecoveryNeverDropsAProvenDurableFrame` requires the two to agree, so a recovery that serves although a slot or a frame inside the prefix fails (the older slot included), or refuses because of damage beyond the proven prefix, is a violation.

**Not modelled** (stated, not withheld silently): replication (Phase 2 models the three-voter commit, snapshot install and erasure across voters); the term, the hard state and entry kinds (a frame is a batch at an index; the hard state rides on the frontier record and adds no new ordering); several frames per sector or per batch; byte-level frame checksums (a frame is valid or `Bad`) and a torn sector (sector writes are atomic; a device that tears a slot is the Phase 8 drill's business); the redb internals (the metadata commit is one atomic durable step, or an unknown outcome on failure); the release check's scope and deny-epoch test (it is the same owner step as the reply, so it adds no state); a concurrent second switcher (the compare-and-swap guard is modelled, the losing race is outside the checked envelope); a switch with writes in flight (the model switches at a quiescent cut: the generation switch waits); more than one switch; a dependency-aware namespace (names are independent sectors, so a staged segment entry can survive while its generation entry is lost, and `SyncSegDir` syncs one entry, where SimDisk syncs every eligible operation of the directory); `SyncFrames` syncs the generation's WAL as a whole, not one file; `Reopen` truncates the uncertified tail atomically (no independent length version, truncate error or crash before the truncation is synced), so the claims about stale-tail resurrection after a second crash are limited to the sector rule; and the schedules' crash survivors are explicit versions, which today's seeded `SimDisk::crash` API does not script. The numbers below are exhaustive within the bounds only.

### Invariants

Each invariant cites its row; `correct` checks all of them. `NoReleaseBeforeSync`, `RecoveryProofOnlyAfterPowerLoss` and `NoReleaseBeforeApplyCut` look at the milestones recorded at each reply (`rel`), the others at every state, including those after a recovery.

| invariant | row | statement |
|---|---|---|
| `NoReleaseBeforeSync` | I-model-1, I-model-7 | a reply is sent only for a batch certified by a successful live frontier sync or by a validated recovery proof made before the reply |
| `RecoveryProofOnlyAfterPowerLoss` | I-model-11 | a reply that no live sync covered rests on a recovery proof made after a crash; the recovery proof exceeds the live syncs only after power loss |
| `NoReleaseBeforeApplyCut` | I-model-2 | when a batch is replied to, the apply cut covering it was committed in metadata and the view covering it was published |
| `ReleasedIsDurable` | I-model-3, I-model-7 | after any crash a serving store holds every released batch at its cursor; a store that refuses service (`Corrupt`) has seen media damage |
| `RecoveryNeverDropsAProvenDurableFrame` | I-model-4, I-model-7 | recovery refuses exactly as the plan's rule demands on the disk it found, and a serving store's log extends every certified prefix |
| `ReceiptStable` | I-model-5 | the first receipt a batch was answered with is the durable receipt, every later reply carries it, and its cursor is the batch's position in the log |
| `OnlyCurrentGenerationServed` | I-model-6, I-model-7 | the served generation is the one the durable `CURRENT` names, never older than one served before, its directory exists, and an honest crash never makes a switch unrecoverable (`Corrupt` needs media damage) |
| `ScheduleExogenousOnly` | I-model-8 | the recorded schedule holds exogenous events only (the checked-in fixtures and the exporter are the evidence of the event contents; in `correct`, which records nothing, the invariant is trivially true) |

### Configurations

The first comment lines of a `.cfg` state its expectation (`\* expect: pass`, `violates <Invariant>` or `reaches <Property>`). The matrix of configurations and the expectation of each is **pinned in `xtask/src/models.rs`** (`REQUIRED`): `cargo xtask models check` and the gate fail when one is missing, extra or expects something else, so a green run cannot omit a mutant or a witness. A configuration selects `SPECIFICATION Spec` and nothing else that shapes the graph (no `CONSTRAINT`, `INIT`, `NEXT`, `VIEW`, `ALIAS`), and `correct` must keep at least the bounds below and search at least a million distinct states. A mutant enables exactly one wrong transition (a constant of the specification), records the schedule and lists only the invariant it must violate.

| configuration | wrong transition | must violate |
|---|---|---|
| `correct` | none | nothing (all invariants hold within the bounds below) |
| `early_ack` | the core treats the prefix as certified when the frames are synced, before the frontier is, so commit, apply, publish and release follow | `NoReleaseBeforeSync` |
| `apply_before_sync` | the apply cut is committed to metadata for written, not certified, frames | `ReleasedIsDurable` |
| `tail_as_torn` | recovery applies the torn-tail rule inside the certified prefix: it truncates at the first failing frame (media damage to a frame) | `RecoveryNeverDropsAProvenDurableFrame` |
| `tail_as_torn_slot` | the same rule for the slot: recovery falls back to the older frontier slot when the newer fails its checksum | `RecoveryNeverDropsAProvenDurableFrame` |
| `ignore_older_bad_slot` | recovery ignores a failing frontier slot that is older than the valid one and serves the same certified prefix (the plan requires `Corrupt`) | `RecoveryNeverDropsAProvenDurableFrame` |
| `serve_before_current_synced` | readers move to the new generation when `CURRENT` is replaced, before its directory is synced | `OnlyCurrentGenerationServed` |
| `root_not_synced` | `CURRENT` is replaced without syncing the sealed files and the root of the new generation | `OnlyCurrentGenerationServed` |
| `recovery_ignores_truncate` | recovery ignores a durable `Truncate{from}` frame in the proven prefix and serves the replaced old suffix (Task 2.8) | `RecoveryNeverDropsAProvenDurableFrame` |
| `truncate_not_certified_before_append` | the replacement entry is written and certified without first writing and syncing `Truncate{from}` (Task 2.8) | `RecoveryNeverDropsAProvenDurableFrame` |

`tail_as_torn_slot`, `ignore_older_bad_slot`, `serve_before_current_synced` and `root_not_synced` go beyond the three mutants of the plan. `ignore_older_bad_slot` is the blind spot of a retained-history check: it serves the same certified prefix, so the earlier form of the invariant (a serving store keeps `hist`, `Corrupt` is allowed after any damage) accepts it; the decision check against the disk as found rejects it.

**Reachability witnesses.** An invariant that never meets its antecedent passes for nothing. Each `reach_*` configuration checks the unmutated model against one `Unreachable_*` property (`I-model-12`), which is violated exactly when the risky step it names is reachable, and *expects* that violation:

| configuration | step reached |
|---|---|
| `reach_release_after_live_sync` | a batch is replied to after a successful live frontier sync |
| `reach_release_after_recovery_proof` | a batch is replied to after a crash whose recovery proof certified it |
| `reach_replay_after_crash` | a retried batch is answered from its receipt after a crash |
| `reach_recovery_truncates_tail` | recovery serves and truncates a valid but uncertified frame beyond the proven prefix |
| `reach_slot_reuse` | the third frontier write overwrites the slot of the first |
| `reach_generation_switch_completes` | a generation switch completes |
| `reach_recovery_on_new_generation` | after a crash, recovery opens the new generation `CURRENT` names |
| `reach_refusal_after_damage` | recovery refuses service (`Corrupt`) after media damage |
| `reach_recovery_proof_after_failed_frontier_write` | a frontier write failed yet landed; recovery proves the longer prefix (the kept branch; the lost branch is every other reopen after a failed write) |
| `reach_recovery_proof_after_failed_frontier_sync` | a frontier sync failed yet the slot is on the disk; recovery proves the longer prefix |
| `reach_live_certify_then_damage` | a frame certified by a successful live frontier sync (frames synced, frontier written and synced) is damaged, a crash and a reopen follow, and recovery refuses (`Corrupt`); the counterexample is a schedule fixture for Task 1.4 |
| `reach_truncate_replaces_suffix` | an uncommitted suffix is replaced by a durable `Truncate{from}` + replacement frame and recovery serves the replacement (Task 2.8) |

### Bounds and results

Recorded by `cargo xtask models check --model wal --workers 14` on a lab build VM (16 cores, TLC 2.19 on Temurin 21.0.13.1, tools jar v1.7.4), model files of the commit that last changed them.

`correct`: 3 batches (symmetry-reduced), at most 3 log entries, one frame per WAL segment (`SegSize = 1`, so every frame past the first rotates), at most 2 crashes, 1 failed disk operation, 1 media damage, 1 generation switch and 1 uncommitted suffix truncation (`MaxCrashes = 2`, `MaxFails = 1`, `MaxDamage = 1`, `MaxSwitches = 1`, `MaxTruncs = 1`; the three damage targets on). The mutants run with 2 batches, 1–2 entries and 1 crash, other bounds as `correct`, and stop at their first violation; each witness uses the least bounds that reach its step and stops at it.

| configuration | verdict | states generated | distinct states | depth | time (workers) |
|---|---|---|---|---|---|
| `correct` | no violation | 663,160,224 | 170,526,110 | 62 | 1,414.7 s (14) |
| `early_ack` | `NoReleaseBeforeSync` violated | 54,457 | 52,278 | 8 | 2.5 s (1) |
| `apply_before_sync` | `ReleasedIsDurable` violated | 4,537 | 4,377 | 6 | 1.3 s (1) |
| `tail_as_torn` | `RecoveryNeverDropsAProvenDurableFrame` violated | 11,054 | 10,638 | 8 | 1.5 s (1) |
| `tail_as_torn_slot` | `RecoveryNeverDropsAProvenDurableFrame` violated | 509 | 503 | 4 | 1.0 s (1) |
| `ignore_older_bad_slot` | `RecoveryNeverDropsAProvenDurableFrame` violated | 509 | 503 | 4 | 1.0 s (1) |
| `serve_before_current_synced` | `OnlyCurrentGenerationServed` violated | 1,702 | 1,686 | 5 | 1.4 s (1) |
| `root_not_synced` | `OnlyCurrentGenerationServed` violated | 21,132 | 20,210 | 7 | 1.6 s (1) |
| `recovery_ignores_truncate` | `RecoveryNeverDropsAProvenDurableFrame` violated | 31,000 | 26,597 | 13 | 2.1 s (1) |
| `truncate_not_certified_before_append` | `RecoveryNeverDropsAProvenDurableFrame` violated | 17,706 | 13,908 | 12 | 1.6 s (1) |
| `reach_release_after_live_sync` | `Unreachable_ReleaseAfterLiveSync` violated | 19 | 10 | 10 | 0.9 s (1) |
| `reach_release_after_recovery_proof` | `Unreachable_ReleaseAfterRecoveryProof` violated | 129 | 78 | 11 | 0.9 s (1) |
| `reach_replay_after_crash` | `Unreachable_ReplayAfterCrash` violated | 65 | 34 | 10 | 0.9 s (1) |
| `reach_recovery_truncates_tail` | `Unreachable_RecoveryTruncatesTail` violated | 48 | 20 | 5 | 1.0 s (1) |
| `reach_slot_reuse` | `Unreachable_SlotReuse` violated | 10,816 | 2,385 | 17 | 1.2 s (1) |
| `reach_generation_switch_completes` | `Unreachable_GenerationSwitchCompletes` violated | 16 | 11 | 6 | 0.9 s (1) |
| `reach_recovery_on_new_generation` | `Unreachable_RecoveryOnNewGeneration` violated | 555 | 346 | 7 | 1.1 s (1) |
| `reach_refusal_after_damage` | `Unreachable_RefusalAfterDamage` violated | 53 | 24 | 4 | 0.9 s (1) |
| `reach_recovery_proof_after_failed_frontier_write` | `Unreachable_RecoveryProofAfterFailedFrontierWrite` violated | 253 | 237 | 7 | 1.0 s (1) |
| `reach_recovery_proof_after_failed_frontier_sync` | `Unreachable_RecoveryProofAfterFailedFrontierSync` violated | 559 | 516 | 8 | 1.1 s (1) |
| `reach_live_certify_then_damage` | `Unreachable_LiveCertifiedFrameDamagedIsCorrupt` violated | 1,374 | 1,251 | 9 | 1.2 s (1) |
| `reach_truncate_replaces_suffix` | `Unreachable_TruncateReplacesSuffix` violated | 229 | 124 | 13 | 1.0 s (1) |

The exhaustive search covers every interleaving within these bounds; it is not a proof for larger ones. State count is not coverage: the witnesses above are the coverage evidence, and the cases still out of the envelope are listed under "Not modelled".

### Running

On a lab VM (no network, nothing is installed; [docs/support/rust-toolchain.md](../docs/support/rust-toolchain.md) says where the JDK and the jar live and pins their sha256):

```
cargo xtask models check [--build-digest <64 lowercase hex>]   # every active model's whole pinned matrix
cargo xtask models check --model replica                       # one model (a partial run, no gate evidence)
cargo xtask models check --model snapshot                      # one model (a partial run, no gate evidence)
cargo xtask models check --model membership                    # one model (a partial run, no gate evidence)
cargo xtask models check --model composed                      # one model (a partial run, no gate evidence)
cargo xtask models check --model erasure                       # one model (a partial run, no gate evidence)
cargo xtask models check --mutants                             # the mutants and witnesses only (a partial run)
cargo xtask models check --only early_ack,replica/AckBeforeApply,snapshot/InstallInPlace,membership/SkipJointForTwoChanges,composed/EvidenceFromAppliedState,erasure/SwitchIgnoresSuffix
cargo xtask models export early_ack                            # models/schedules/early_ack.json
cargo xtask models export replica/AckBeforeApply               # models/schedules/replica/AckBeforeApply.json
cargo xtask models export snapshot/InstallInPlace              # models/schedules/snapshot/InstallInPlace.json
cargo xtask models export membership/SkipJointForTwoChanges    # models/schedules/membership/SkipJointForTwoChanges.json
cargo xtask models export composed/EvidenceFromAppliedState    # models/schedules/composed/EvidenceFromAppliedState.json
cargo xtask models export erasure/SwitchIgnoresSuffix          # models/schedules/erasure/SwitchIgnoresSuffix.json
```

`check` parses every `.cfg` by TLC's own grammar (keywords with their arguments, comments and layout aside), so an indented, same-line or continued keyword is seen and refused like any other; it runs TLC once per configuration (always with one worker for every `Record = TRUE` configuration and every Phase 0 counterexample, whatever `--workers` says, because only the one-worker breadth-first search returns the same shortest counterexample run to run and committed schedules are compared with it; `correct` and non-recording Phase 2 counterexamples use the workers asked for, all cores by default), judges each run (a pass needs exit status 0, terminal statistics and, for `correct`, at least a million distinct states; a violation needs TLC's violation status, a counterexample of at least two states and, where the schedule is recorded, a `sched` that reads back; any other error line is a failure), and writes `target/models/result.json` (broken down per model in `"models": [...]` with bounds, states, depth, time and exit status of every configuration, the sha256 of each specification, of each configuration, of each TLC output and of the jar, the build digest, whether the run is complete) and the full output of every run as `target/models/<config>.out.txt` (for `wal`), `target/models/replica/<config>.out.txt` (for `replica`), `target/models/snapshot/<config>.out.txt` (for `snapshot`), `target/models/membership/<config>.out.txt` (for `membership`), `target/models/composed/<config>.out.txt` (for `composed`) or `target/models/erasure/<config>.out.txt` (for `erasure`). It exits non-zero when an expectation is not met, when any active model's matrix is not the pinned one, when a required schedule (`early_ack`, `tail_as_torn`, `reach_live_certify_then_damage`, `recovery_ignores_truncate`, `truncate_not_certified_before_append` for `wal`; `FollowerAcksBeforePersist`, `LeaderCountsOwnBeforePersist`, `AckBeforeApply`, `ReadIndexWithoutQuorum`, `TruncateCommitted` for `replica`; `InstallInPlace`, `AckBeforeInstall` for `snapshot`; `PromoteBeforeCatchUp`, `RemoveBeforePromote`, `SkipJointForTwoChanges` for `membership`; `EvidenceFromAppliedState`, `ReleaseWithoutFence`, `ReadyBeforeBarrier` for `composed`; `SwitchIgnoresSuffix`, `InstallStaleSnapshotNoWithdraw` for `erasure`) is missing or no longer the counterexample of its configuration, or when the tools are not the pinned ones. The gate's `model` runner treats the record as an index only: it needs a complete record bound to the gate's build digest, made of the files as they are now (exactly the pinned matrix), and it derives every verdict again from the recorded outputs (sha256 checked) and exit statuses with the same judgement, never from a recorded `ok`; the required schedules must be the recorded counterexamples; the invariant must be in `correct`'s list (a cited `Unreachable_*` property is credited by the `reach_*` configuration that violated it).

## `replica/ThreeVoter.tla`: three-voter commit, durable apply, ACK and read (Task 2.3)

One Raft group of three voters (`Voters = {v1, v2, v3}`, symmetry-reduced) over a network that reorders, delays, drops, duplicates and partitions messages, with voter crashes, restarts and failed persists.

**Strict PR-2 (owner decision D112).** Every Ready message class (`VoteReq`, `VoteResp`, `AppendReq`, `AppendResp`) leaves a voter only after its certified local dependency (entries and hard state) is durable. There is no leader-send-before-persist configuration switch in the model or gate; `SendBeforeSync` is strictly a negative mutant verifying `NoSendBeforePersist`.

**Milestones:** `Timeout` (candidate volatile term/self-vote) → `PersistDone` (certifies hard state and emits certified Ready messages) → `DeliverVoteReq` / `PersistDone` / `DeliverVoteResp` (election quorum) → `Propose` (leader volatile append) → `PersistDone` (certifies leader log and emits `AppendReq`) → `DeliverAppendReq` (follower volatile append / Raft conflict truncation) → `PersistDone` (follower certifies log/hard state and emits `AppendResp`) → `DeliverAppendResp` (durable current-term acks only; advances `commitIdx` when two durable copies of three hold a current-term entry) → `PersistDone` (certifies commit-only hard state) → `Apply` (durable `applyCut`) → `PublishView` (leader view publication) → `Reply` (ACK release requiring commit, durable apply, published view and current-term quorum observation) and `Retry` (retried batch answered from stored receipt). Linearizable reads follow Safe ReadIndex: `StartRead` (requires a committed entry in the leader's current term) → `ConfirmReadQuorum` (quorum heartbeat round in the leader's current term) → `CompleteRead` (waits for `applyCut` and `view` to cover `readIdx`).

**Faults:** `Crash` discards volatile state while keeping certified durable state (`durTerm`, `durVote`, `durLog`, `durCommit`, `applyCut`); uncertified writes either stay synced or land unsynced (reusing `WalApplyAck`'s certified-vs-uncertified boundary). A failed `PersistDone` leaves an unknown outcome (synced or unsynced) and latches the voter (`status = "latched"`); only `Crash` + `Restart` recovers it. `DropMsg`, `DuplicateMsg`, and `Partition`/`Heal` (isolating one voter and dropping in-flight messages on cut links) exercise network faults.

**Ghost history:** `commitHist` is an append-only committed-prefix sequence independent of every voter's mutable log, so no later overwrite or catch-up can mask a committed-prefix violation.

**Not modelled** (stated, not withheld silently): snapshot install and rejoin (Task 2.4); membership changes and joint consensus (Task 2.5); composed admission/erasure barriers (Tasks 2.6–2.7); disk sector checksums and WAL rotation internals (Task 0.10 `WalApplyAck` models them on the single voter); more than 3 voters; asymmetric partitions (`Partition` cuts both directions of the isolated voter's links); concurrent read rounds on the same leader; `must_sync` (a plan-audit fact, not a model invariant). Exhaustive numbers below hold within the recorded bounds only.

### Invariants (`ThreeVoter.tla`)

Each invariant cites `I-rmodel-2` (or `I-rmodel-3` for `ScheduleExogenousOnly`) and is checked by `correct`.

| invariant | row | discharges | statement |
|---|---|---|---|
| `ElectionSafety` | I-rmodel-2 | | at most one leader is elected in any term |
| `LogMatching` | I-rmodel-2 | | logs sharing an index and term share the identical prefix, and terms are monotonic |
| `LeaderCompleteness` | I-rmodel-2 | `D7.1-17` | every leader holds every committed entry whose term is at most the leader's term in both durable and volatile logs |
| `CommittedOnTwoDurable` | I-rmodel-2 | `D7.1-17`, `D16-1` | every entry in `commitHist` is durably persisted on at least two of the three voters |
| `NoAckBeforeQuorumDurable` | I-rmodel-2 | `D7.1-17`, `D7.1-20` | every ACKed batch was quorum-durable in `commitHist` at its ACK point |
| `NoAckBeforeApply` | I-rmodel-2 | `D7.1-17`, `D7.1-20` | every ACKed batch was durably applied (`applyCut`) and published (`view`) on the leader before ACK |
| `AckedSurvivesAnySingleNodeLoss` | I-rmodel-2 | `R11-2`, `D7.2-3` | for every ACKed batch and any single lost voter, at least one remaining voter durably holds it matching `commitHist` |
| `StateMachineSafety` | I-rmodel-2 | | every voter's applied durable prefix matches `commitHist` |
| `FollowerNeverAcksUnpersisted` | I-rmodel-2 | `D7.1-12` | no follower sends a positive `AppendResp` before persisting the covered log entries |
| `NoDoubleVote` | I-rmodel-2 | `D7.1-12` | no voter ever sends votes for two different candidates in the same term |
| `TruncationNeverCommitted` | I-rmodel-2 | `D7.1-23` | no truncation ever removes a committed entry, and `durCommit` / `commitIdx` never exceed log length |
| `ReplacedEntryNeverAcked` | I-rmodel-2 | `D7.1-23` | no entry replaced by conflict truncation was ever ACKed at that `(idx, term, batch)` |
| `ReceiptStable` | I-rmodel-2 | `D7.1-20` | a batch's first receipt index stays unique, matches `commitHist`, and never changes on retry |
| `ReadSeesEveryEarlierAck` | I-rmodel-2 | `D7.2-4` | every completed linearizable read sees every batch ACKed before the read started |
| `NoAckByLeaderWithoutQuorumObservation` | I-rmodel-2 | `C05-15` | no leader releases an ACK without observing a current-term quorum |
| `DurableApplyAtMostCommit` | I-rmodel-2 | | durable `applyCut` never exceeds `commitHist`, `durCommit`, `durLog` or volatile `commitIdx`, and `view <= applyCut` |
| `LeaderAdvancesByCurrentTermMatch` | I-rmodel-2 | | commit advances only by a current-term quorum match on durable logs, never by previous-term counts or stale-term acks |
| `ReadResultCarriesCurrentTermProof` | I-rmodel-2 | | every completed ReadIndex carries current-term leadership, quorum confirmation, a commit in that term and `applyCut >= readIdx` |
| `NoSendBeforePersist` | I-rmodel-2 | | strict PR-2 (D112): no Ready message class leaves a voter before its certified local dependency is persisted |
| `ScheduleExogenousOnly` | I-rmodel-3 | | `sched` records version-2 exogenous events only (empty when `Record = FALSE`) |

### Configurations (`models/replica/*.cfg`)

Pinned in `xtask/src/models.rs` (`REPLICA_REQUIRED`): 1 passing `correct` configuration, 16 single-fault mutants and 10 reachability witnesses. Each mutant enables exactly one mutation switch and pins its expected violated invariant; the five mutants marked with `*` set `Record = TRUE` and have committed version-2 schedules in `models/schedules/replica/`.

| configuration | wrong transition | must violate |
|---|---|---|
| `correct` | none | nothing (all 20 invariants + `TypeOK` + `ScheduleExogenousOnly` hold) |
| `FollowerAcksBeforePersist` `*` | follower emits `AppendResp` before persisting log entries | `FollowerNeverAcksUnpersisted` |
| `LeaderCountsOwnBeforePersist` `*` | leader sends volatile `AppendReq` and counts its own unpersisted log toward quorum | `CommittedOnTwoDurable` |
| `CommitPreviousTermByCount` | leader commits a previous-term entry by replica count alone (Raft Figure 8) | `LeaderAdvancesByCurrentTermMatch` |
| `AckBeforeApply` `*` | leader releases ACK before durable `Apply` | `NoAckBeforeApply` |
| `AckBeforeView` | leader releases ACK after `Apply` but before `PublishView` | `NoAckBeforeApply` |
| `ApplyBeforeCommit` | voter advances `applyCut` up to `durLog` without waiting for `durCommit` | `DurableApplyAtMostCommit` |
| `VoteBeforePersist` | voter emits `VoteResp` before persisting hard state, then crashes and votes again | `NoDoubleVote` |
| `AcceptStaleTermAppend` | follower accepts a stale-term `AppendReq`, overwriting committed entries | `TruncationNeverCommitted` |
| `TruncateCommitted` `*` | follower unconditionally truncates at `prevIdx` on duplicate `AppendReq`, dropping committed entries | `TruncationNeverCommitted` |
| `ReadIndexWithoutQuorum` `*` | leader completes ReadIndex without quorum heartbeat confirmation | `ReadResultCarriesCurrentTermProof` |
| `ReadIndexBeforeCommitInTerm` | leader starts ReadIndex before committing an entry in its current term | `ReadResultCarriesCurrentTermProof` |
| `CountStaleTermAck` | leader counts a stale-term `AppendResp` toward current-term match/commit | `LeaderAdvancesByCurrentTermMatch` |
| `SendBeforeSync` | candidate sends `VoteReq` before persisting term and self-vote (PR-2 negative mutant) | `NoSendBeforePersist` |
| `CommitOnlyHardStateLoss` | voter applies up to volatile `commitIdx` before persisting `durCommit`, then crashes | `DurableApplyAtMostCommit` |
| `DelayedOldReadIndex` | deposed leader retains and completes a stale ReadIndex round after stepping down | `ReadResultCarriesCurrentTermProof` |
| `AckWithoutQuorumObservation` | partitioned leader releases ACK without observing a current-term quorum | `NoAckByLeaderWithoutQuorumObservation` |

**Reachability witnesses (`I-rmodel-3`):** each runs on the unmutated model and expects its `Unreachable_*` action property to be violated:

| configuration | step reached |
|---|---|
| `reach_ack_after_leader_change` | a batch is ACKed by a new leader in term >= 2 after an earlier term-1 leader |
| `reach_conflict_suffix_replaced` | a follower replaces an uncommitted conflicting suffix from an earlier term |
| `reach_retry_answered_from_receipt` | a retried batch is answered from its stored receipt |
| `reach_read_by_new_leader` | a new leader in term >= 2 completes a linearizable read seeing an earlier ACK |
| `reach_leader_crash_after_ack_kept` | the leader crashes after releasing an ACK and a new leader is elected holding the entry |
| `reach_restart_with_longer_persisted_suffix` | a voter restarts with a persisted suffix longer than its last sent index |
| `reach_view_published_after_apply` | a leader publishes its serving view after durable `Apply` |
| `reach_commit_only_hard_state_persisted` | a voter persists a commit-only hard-state advance without new log entries |
| `reach_delayed_readindex_discarded` | a leader stepping down to a higher term discards its active ReadIndex round |
| `reach_failed_persist_latches_and_restarts` | a failed persist latches a voter and `Crash` + `Restart` recovers it |

### Bounds and results (`ThreeVoter.tla`)

Recorded by `cargo xtask models check --workers 14` on a lab build VM (16 cores, TLC 2.19 on Temurin 21.0.13.1, tools jar v1.7.4), model files of the commit that last changed them.

`correct`: 3 voters (symmetry-reduced via `VoterSymmetry == Permutations(Voters)`), `Batches = {b1}`, `MaxTerms = 2`, `MaxTimeouts = 2`, `MaxEntries = 1`, `MaxCrashes = 1`, `MaxFails = 1`, `MaxDups = 1`, `MaxDrops = 1`, `MaxPartitions = 1`, `MaxFaults = 1` (bounds total combined faults `crashes + fails + dups + drops + parts` so every fault class and ReadIndex interleaves exhaustively within the 16-core time budget), `MaxReads = 1`. Mutants and witnesses use the least bounds (1–2 terms, 1–2 entries, 0–2 faults) that reach their target transition.

| configuration | verdict | states generated | distinct states | depth | time (workers) |
|---|---|---|---|---|---|
| `correct` | no violation | 658,424,069 | 94,166,742 | 47 | 1,787.1 s (14) |
| `AcceptStaleTermAppend` | `TruncationNeverCommitted` violated | 59,486 | 19,935 | 20 | 2.4 s (14) |
| `AckBeforeApply` | `NoAckBeforeApply` violated | 774 | 672 | 13 | 1.1 s (1) |
| `AckBeforeView` | `NoAckBeforeApply` violated | 446 | 233 | 17 | 1.2 s (14) |
| `AckWithoutQuorumObservation` | `NoAckByLeaderWithoutQuorumObservation` violated | 4,713 | 1,862 | 18 | 1.9 s (14) |
| `ApplyBeforeCommit` | `DurableApplyAtMostCommit` violated | 42 | 24 | 12 | 1.0 s (14) |
| `CommitOnlyHardStateLoss` | `DurableApplyAtMostCommit` violated | 782 | 372 | 16 | 1.2 s (14) |
| `CommitPreviousTermByCount` | `LeaderAdvancesByCurrentTermMatch` violated | 245,187 | 66,977 | 25 | 3.2 s (14) |
| `CountStaleTermAck` | `LeaderAdvancesByCurrentTermMatch` violated | 225,968 | 75,053 | 21 | 3.7 s (14) |
| `DelayedOldReadIndex` | `ReadResultCarriesCurrentTermProof` violated | 75,617 | 23,286 | 21 | 2.8 s (14) |
| `FollowerAcksBeforePersist` | `FollowerNeverAcksUnpersisted` violated | 92 | 72 | 10 | 1.0 s (1) |
| `LeaderCountsOwnBeforePersist` | `CommittedOnTwoDurable` violated | 287 | 235 | 11 | 1.1 s (1) |
| `ReadIndexBeforeCommitInTerm` | `ReadResultCarriesCurrentTermProof` violated | 208 | 89 | 13 | 1.1 s (14) |
| `ReadIndexWithoutQuorum` | `ReadResultCarriesCurrentTermProof` violated | 13,013 | 11,930 | 16 | 1.6 s (1) |
| `SendBeforeSync` | `NoSendBeforePersist` violated | 45 | 32 | 11 | 1.0 s (14) |
| `TruncateCommitted` | `TruncationNeverCommitted` violated | 11,191 | 9,154 | 13 | 1.6 s (1) |
| `VoteBeforePersist` | `NoDoubleVote` violated | 2,631 | 870 | 12 | 1.4 s (14) |
| `reach_ack_after_leader_change` | `Unreachable_AckAfterLeaderChange` violated | 87,884 | 27,269 | 22 | 2.3 s (14) |
| `reach_commit_only_hard_state_persisted` | `Unreachable_CommitOnlyHardStatePersisted` violated | 151 | 84 | 16 | 1.0 s (14) |
| `reach_conflict_suffix_replaced` | `Unreachable_ConflictSuffixReplaced` violated | 9,453 | 3,656 | 17 | 1.7 s (14) |
| `reach_delayed_readindex_discarded` | `Unreachable_DelayedReadIndexDiscarded` violated | 11,372 | 4,205 | 18 | 1.8 s (14) |
| `reach_failed_persist_latches_and_restarts` | `Unreachable_FailedPersistLatchesAndRestarts` violated | 159 | 80 | 8 | 1.0 s (14) |
| `reach_leader_crash_after_ack_kept` | `Unreachable_LeaderCrashAfterAckKept` violated | 1,399,205 | 396,997 | 23 | 7.1 s (14) |
| `reach_read_by_new_leader` | `Unreachable_ReadByNewLeader` violated | 1,388,156 | 402,210 | 21 | 6.6 s (14) |
| `reach_restart_with_longer_persisted_suffix` | `Unreachable_RestartWithLongerPersistedSuffix` violated | 636 | 298 | 15 | 1.2 s (14) |
| `reach_retry_answered_from_receipt` | `Unreachable_RetryAnsweredFromReceipt` violated | 867 | 366 | 18 | 1.2 s (14) |
| `reach_view_published_after_apply` | `Unreachable_ViewPublishedAfterApply` violated | 385 | 212 | 18 | 1.2 s (14) |

## `replica/SnapshotInstall.tla`: snapshot install and rejoin (Task 2.4)

One leader, one lagging or wiped follower, and chunked out-of-band snapshot transfers over a network that reorders, drops, duplicates and injects stale, foreign or missing-local-ID transfers, with follower crashes at every step, disk wipes and new-incarnation rejoins.

**Single recoverable tuple (Task 2.4 & Task 2.13 amendment).** An install commits one recoverable tuple `{gen, walBaseIdx, walBaseTerm, raftTerm, raftCommit, confState, appliedCut, pubView, dataDigest, receipts, tombstones, denySet, layout, complete}` via a single `CURRENT` root compare-and-swap after staging into a new directory and syncing files and parent directories. The transfer is authenticated, fully staged and verified outside the owner loop; offering the snapshot to Raft `restore` and committing the root CAS happen atomically inside the owner loop (`SelectRoot`), preventing TOCTOU races against concurrent `AppendEntries`. Raft `restore` fast-forwards a durably matching WAL with no generation install, ignores snapshots at or below `fCommit`, and refuses any `ConfState` missing the local Raft ID without selecting files. Assertions compare generation, configuration, tombstone, deny, receipt and identity digests, never raw root equality.

**Milestones:** `LeaderCommitEntry` → `LeaderCut` (seals generation and optionally advances `lBase` beyond the PR-7 retained tail) → `StartTransfer` (pins verified sealed set + metadata tables + `ConfState` under transfer identity `{group, cut, term, digest, id}`, emits `1..NumChunks` chunks) → `DeliverChunk` (rejects stale/foreign chunks; stages valid chunks into a fresh directory) → `VerifyStaged` → `SyncStagedFiles` → `SyncStagedDirs` → `SelectRoot` (owner-loop `restore` checks + single root CAS) → `SyncRootDir` → `SendSnapAck` → `DeliverSnapAck` (leader ignores phantom acks from replaced incarnations) → `DeliverAppend` / `ApplyFollowerEntry` (suffix catch-up to leader state).

**Faults:** `CrashFollower` at any step (following SimDisk rules: unsynced `CURRENT` either reverts to the previous synced generation and its WAL or survives; dirty in-place or unsynced staged files leave `complete = FALSE` on crash and `fTornInstall = TRUE` on `RestartFollower`), `WipeDisk` (records wiped incarnation; `AttemptOldIdentityRejoin` is refused while `RejoinNewIncarnation` allocates a new incarnation and never-reused Raft ID), `DropChunk`, `DuplicateChunk`, `InjectStale` (`foreign_group`, `stale_term`, `missing_local_id`), and `LeaderStepTerm` (organic stale-term transfers).

**Not modelled** (stated, not withheld silently): multi-voter elections and quorum consensus (Task 2.3 `ThreeVoter.tla`); joint-consensus membership transitions and placement across 64 slots (Task 2.5); byte-level chunk checksums and per-node concurrent-snapshot byte/count flow-control budgets (tested in Task 2.12/2.13); erasure-era snapshot filtering (Task 2.7); more than one concurrent lagging follower. Exhaustive numbers below hold within the recorded bounds only.

### Invariants (`SnapshotInstall.tla`)

Each safety invariant cites `I-rmodel-4` and is checked by `correct`; `ScheduleExogenousOnly` cites `I-rmodel-5` and is also checked by `correct`. `RejoinReachesLeaderState` states the safety equality once the suffix is applied (`plan2#task-2.4` Interfaces) and is paired with the reachability witness `Unreachable_RejoinReachesLeaderState` (`plan2#task-2.4` Amendments).

| invariant | row | discharges | statement |
|---|---|---|---|
| `InstallIsAllOrNothing` | I-rmodel-4 | `D7.1-19` | every serving generation holds a complete, mutually consistent recoverable tuple and never tears across crashes |
| `ReceiverAcksOnlyAfterDurableInstall` | I-rmodel-4 | `D7.1-12` | no `SnapAck` is emitted before staged files, directories and `CURRENT` parent dir are durably synced (or a valid `restore` fast-forward) |
| `NeverInstallBehindCommit` | I-rmodel-4 | | no snapshot at or below the receiver's pre-install durable commit is ever installed |
| `InstalledStateEqualsLeaderStateAtCut` | I-rmodel-4 | | an installed generation's `walBaseTerm`, `dataDigest`, `receipts`, `tombstones`, `denySet` and `confState` equal the leader's canonical state digests at `appliedCut` |
| `InstallPreservesReceiptsAndDedup` | I-rmodel-4 | `D7.2-10` | an installed generation preserves every receipt and dedup entry up to `appliedCut` |
| `ConfigTravelsWithSnapshot` | I-rmodel-4 | | every installed generation carries a non-empty `confState` containing both the leader and the receiver's local Raft ID |
| `LocalLayoutNeverAdopted` | I-rmodel-4 | `C05-5` | the receiver always builds its own local layout and never adopts the sender's layout |
| `StaleTransferRejected` | I-rmodel-4 | | no stale or foreign transfer (`group`, `term`, `id`, `targetInc`) is ever accepted into staging or installed |
| `RejoinReachesLeaderState` | I-rmodel-4 | | once a follower (including a rejoined wiped incarnation) applies the suffix up to `lApplied`, all state digests equal the leader's |
| `NoPhantomAckFromReplacedIncarnation` | I-rmodel-4 | | the leader never accepts a `SnapAck` from a replaced incarnation and never advances `lMatchIdx` for an empty freshly rejoined disk |
| `NoAmnesiaVoter` | I-rmodel-4 | `D3-5` | a wiped empty disk never boots active or participates as a voter under its old incarnation |
| `ScheduleExogenousOnly` | I-rmodel-5 | | `sched` records version-2 exogenous snapshot events only (empty when `Record = FALSE`) |

### Configurations (`models/replica/snapshot/*.cfg`)

Pinned in `xtask/src/models.rs` (`SNAPSHOT_REQUIRED`): 1 passing `correct` configuration, 9 single-fault mutants and 8 reachability witnesses. The two mutants marked with `*` set `Record = TRUE` and have committed version-2 schedules in `models/schedules/snapshot/`.

| configuration | wrong transition | must violate |
|---|---|---|
| `correct` | none | nothing (all 12 cited invariants + `TypeOK` hold) |
| `InstallInPlace` `*` | receiver overwrites live generation in place while receiving chunks; crash + restart tears it | `InstallIsAllOrNothing` |
| `SelectBeforeSync` | receiver swaps `CURRENT` before syncing staged files and dirs; crash + restart leaves torn root | `InstallIsAllOrNothing` |
| `AckBeforeInstall` `*` | receiver sends `SnapAck` before durable root CAS and parent dir sync | `ReceiverAcksOnlyAfterDurableInstall` |
| `InstallOlderSnapshot` | receiver installs a snapshot with `cut <= fCommit` | `NeverInstallBehindCommit` |
| `AdoptSenderLayout` | receiver copies the sender's local layout token (`C05-5`) | `LocalLayoutNeverAdopted` |
| `AcceptStaleTransfer` | receiver accepts a stale/foreign transfer chunk into staging | `StaleTransferRejected` |
| `DropReceipts` | snapshot drops receipts/dedup metadata table during install (`D7.2-10`) | `InstallPreservesReceiptsAndDedup` |
| `RejoinWithOldIdentityEmpty` | wiped empty disk boots active under its old voter incarnation (`D3-5`) | `NoAmnesiaVoter` |
| `SnapshotWithoutConfig` | snapshot omits `ConfState` and receiver installs without config validation | `ConfigTravelsWithSnapshot` |

**Reachability witnesses (`I-rmodel-5`):** each runs on the unmutated model and expects its `Unreachable_*` action property to be violated:

| configuration | step reached |
|---|---|
| `reach_install_after_cut` | follower durably installs and acks a snapshot after a cut removed its `next_index` |
| `reach_stale_transfer_rejected` | receiver rejects a stale or foreign transfer chunk |
| `reach_crash_after_select_before_ack` | follower crashes after atomic root CAS selection and before sending `SnapAck` |
| `reach_wiped_rejoin_new_incarnation` | wiped follower rejoins under a new incarnation and installs a snapshot |
| `reach_rejoin_reaches_leader_state` | wiped node rejoins as new incarnation, installs snapshot at `cut`, applies suffix and matches leader state digests |
| `reach_restore_fast_forward` | raft `restore` fast-forwards a matching durable WAL with no generation install |
| `reach_confstate_missing_local_id_refused` | raft `restore` refuses a `ConfState` without the receiver's local Raft ID without selecting files |
| `reach_phantom_ack_ignored` | leader ignores a delayed `SnapAck` from a replaced incarnation |

### Bounds and results (`SnapshotInstall.tla`)

Recorded by `cargo xtask models check --model snapshot --workers 14` on a lab build VM (16 cores, TLC 2.19 on Temurin 21.0.13.1, tools jar v1.7.4), model files of the commit that last changed them.

`correct`: `GroupId = g1`, `ForeignGroup = g2`, `MaxIdx = 2`, `MaxTerms = 2`, `NumChunks = 2`, `MaxTransfers = 2`, `MaxCrashes = 1`, `MaxWipes = 1`, `MaxDrops = 1`, `MaxDups = 1`, `MaxStaleInjects = 1`, `MaxFaults = 2` (exhaustively interleaving all pairwise combinations of crash, wipe+rejoin, drop, duplicate and stale/foreign/missing-local-ID injection alongside cuts, chunk reordering, appends and restore fast-forward). Mutants and witnesses use the least bounds that reach their target transition.

| configuration | verdict | states generated | distinct states | depth | time (workers) |
|---|---|---|---|---|---|
| `correct` | no violation | 74,830,910 | 15,302,555 | 38 | 107.2 s (14) |
| `AcceptStaleTransfer` | `StaleTransferRejected` violated | 164 | 124 | 7 | 1.0 s (14) |
| `AckBeforeInstall` | `ReceiverAcksOnlyAfterDurableInstall` violated | 34 | 32 | 6 | 0.9 s (1) |
| `AdoptSenderLayout` | `LocalLayoutNeverAdopted` violated | 209 | 109 | 13 | 1.0 s (14) |
| `DropReceipts` | `InstallPreservesReceiptsAndDedup` violated | 209 | 109 | 13 | 1.0 s (14) |
| `InstallInPlace` | `InstallIsAllOrNothing` violated | 226 | 178 | 7 | 1.0 s (1) |
| `InstallOlderSnapshot` | `NeverInstallBehindCommit` violated | 239 | 124 | 14 | 0.9 s (14) |
| `RejoinWithOldIdentityEmpty` | `NoAmnesiaVoter` violated | 143 | 94 | 8 | 0.9 s (14) |
| `SelectBeforeSync` | `InstallIsAllOrNothing` violated | 1,029 | 492 | 15 | 1.1 s (14) |
| `SnapshotWithoutConfig` | `ConfigTravelsWithSnapshot` violated | 209 | 109 | 13 | 1.0 s (14) |
| `reach_confstate_missing_local_id_refused` | `Unreachable_ConfStateMissingLocalIdRefused` violated | 1,308 | 560 | 12 | 1.1 s (14) |
| `reach_crash_after_select_before_ack` | `Unreachable_CrashAfterSelectBeforeAck` violated | 639 | 309 | 14 | 1.0 s (14) |
| `reach_install_after_cut` | `Unreachable_InstallAfterCut` violated | 297 | 148 | 15 | 1.0 s (14) |
| `reach_phantom_ack_ignored` | `Unreachable_PhantomAckIgnored` violated | 591 | 241 | 15 | 1.0 s (14) |
| `reach_rejoin_reaches_leader_state` | `Unreachable_RejoinReachesLeaderState` violated | 4,328 | 1,511 | 20 | 1.3 s (14) |
| `reach_restore_fast_forward` | `Unreachable_RestoreFastForward` violated | 226 | 118 | 13 | 1.0 s (14) |
| `reach_stale_transfer_rejected` | `Unreachable_StaleTransferRejected` violated | 171 | 122 | 7 | 1.0 s (14) |
| `reach_wiped_rejoin_new_incarnation` | `Unreachable_WipedRejoinNewIncarnation` violated | 562 | 226 | 15 | 1.0 s (14) |

## `replica/Membership.tla`: membership, layout guard and identity (Task 2.5)

One Raft group's configuration changes through the log (joint consensus, learners, leave, replace-node), placement intent versus actual membership over a set of physical nodes (`Nodes = {n1, n2, n3, n4}`) and fixed slots (`Slots = {s0, s1}` plus the control group), never-reused Raft IDs per durable `(node ID, member incarnation)`, bootstrapping learner admission via the control membership record (not snapshot `ConfState`), node-local layout (never replicated; published locally via revision compare-and-swap without leader term or quorum read, `O12-1`, `C05-5`), and member handshake (declared format/layout version and incarnation; ordinary lag is not refusal).

**Amendments bound here (Task 2.5):**
- Every voter is a durable `(node ID, member incarnation)` bound to a monotonically allocated, never-reused Raft ID (`nextRaftId`); replacing a node in-place or moving to another node allocates a fresh Raft ID and incarnation, so old and new incarnations of one node always differ.
- A bootstrapping learner (empty disk, absent from `snapConfState`) is admitted by the control membership record (`ctrlLearners`), never by the snapshot's `ConfState`.
- Ordinary lag (`diskState = "lagging"`, valid format and incarnation) is admitted at handshake and never refused.
- `OrphanJointIsLeft` states the liveness-free safety check that after a leader change in a joint configuration the new leader/controller is unblocked to propose `leave_joint` (`I-rmodel-6`), paired with the recovery witness `Unreachable_OrphanJointLeft` (`I-rmodel-7`) showing a leader stepping down in joint state and a higher-term leader proposing, committing and applying `leave_joint`.
- Placement intent (`placementIntent`) is distinct from actual applied Raft membership (`cOld`, `cNew`, `slotPlacement`).

**Milestones:** `ControlAddLearner` (allocates fresh Raft ID + incarnation, records in `ctrlLearners`, updates `placementIntent`) → `HandshakeMember` (refuses old format/layout or wiped old incarnation; admits bootstrapping learner via `ctrlLearners` and ordinarily lagging voters) → `InstallSnapshotToLearner` / `ReplicateToMember` (catch-up until `durIdx[r] >= commitIdx` and `diskState = "valid"`) → `ProposeEnterJoint` → `CommitLog` (active quorum of `cOld`) → `ApplyLog` (enters joint `(cOld, cNew)`) → `ProposeLeaveJoint` (by original leader or by a higher-term leader after `StepDown` + `ElectLeader`) → `CommitLog` (joint quorum: majority of `cOld` AND majority of `cNew`) → `ApplyLog` (transitions to `cNew`, updates `slotPlacement`, preserves `keySlot`). `LocalLayoutPublish` updates any node's local layout revision independently without leader term or quorum read.

**Faults:** `StepDown` + `ElectLeader` (genuine Raft up-to-date log check `\A v \in Q : durIdx[cand] >= durIdx[v]` and uncommitted tail truncation), `WipeVoterDisk` (creates amnesia hazard under old incarnation), `LagVoter` (ordinary lag), `BadFormatPeer` (incompatible format/layout version).

**Not modelled** (stated, not withheld silently): chunk-level snapshot staging/crash recovery (Task 2.4 `SnapshotInstall.tla`); message-level Raft Ready persistence and ReadIndex (Task 2.3 `ThreeVoter.tla`); all 64 slots simultaneously (modeled via two distinct slots `s0`, `s1`, accepted keys `k1`, `k2`, and `ctrlPlacement`); rendezvous failure-domain topology hashing (Task 2.14); multi-slot reservation/barrier sagas and erasure across voters (Tasks 2.6–2.7). Exhaustive numbers below hold within the recorded bounds only.

### Invariants (`Membership.tla`)

Each safety invariant cites `I-rmodel-6` and is checked by `correct`; `ScheduleExogenousOnly` cites `I-rmodel-7` and is also checked by `correct`.

| invariant | row | discharges | statement |
|---|---|---|---|
| `JointQuorumOverlap` | I-rmodel-6 | | every decision in a transition requires majorities of both `C_old` and `C_new` and intersects every majority of either side |
| `NoRemoveBeforeCaughtUp` | I-rmodel-6 | `D7.2-9` | no learner is promoted before its durable match reaches `commitIdx` at proposal and no voter is removed without a caught-up replacement |
| `SingleChangeInFlight` | I-rmodel-6 | | at most one configuration change is uncommitted/unapplied in the log and no non-leave change is proposed while joint |
| `DistinctNodePlacement` | I-rmodel-6 | `D3-1` | all three voters of `cOld`, `cNew`, every proposed conf entry, every slot and control sit on distinct physical nodes |
| `SlotIdentityFixed` | I-rmodel-6 | `D3-4` | every accepted key keeps its original slot hash identity across all replica moves and membership transitions |
| `RefusedMemberNeverVotes` | I-rmodel-6 | `D3-5` | an incompatible-format or refused member is never admitted and never votes; ordinary lag is never refused |
| `LocalLayoutNeverReplicated` | I-rmodel-6 | `C05-5`, `O12-1` | every node owns its own local layout published locally; no Raft entry or peer transfer ever carries or adopts a layout |
| `NoAmnesiaVoter` | I-rmodel-6 | `D3-5` | a wiped or foreign-state voter under an old incarnation is never admitted and never votes; Raft IDs are never reused across `(node, inc)` |
| `OrphanJointIsLeft` | I-rmodel-6 | | liveness-free safety check: any leader in a committed joint state (including after step-down/failover) holds `cNew` and is unblocked to propose `leave_joint` |
| `ChangeSurvivesLeaderChange` | I-rmodel-6 | | every committed configuration change stays at its exact index, term, kind and target set across all leader changes |
| `ScheduleExogenousOnly` | I-rmodel-7 | | `sched` records version-2 exogenous membership events only (empty when `Record = FALSE`) |

### Configurations (`models/replica/membership/*.cfg`)

Pinned in `xtask/src/models.rs` (`MEMBERSHIP_REQUIRED`): 1 passing `correct` configuration, 9 single-fault mutants and 8 reachability witnesses. The three mutants marked with `*` set `Record = TRUE` and have committed version-2 schedules in `models/schedules/membership/`.

| configuration | wrong transition | must violate |
|---|---|---|
| `correct` | none | nothing (all 11 cited invariants + `TypeOK` hold) |
| `PromoteBeforeCatchUp` `*` | leader promotes a learner before its durable match reaches `commitIdx` / valid disk state | `NoRemoveBeforeCaughtUp` |
| `RemoveBeforePromote` `*` | leader removes a voter before a replacement learner caught up and was promoted | `NoRemoveBeforeCaughtUp` |
| `TwoChangesInFlight` | leader proposes a second configuration change while an earlier change is still in flight | `SingleChangeInFlight` |
| `SkipJointForTwoChanges` `*` | leader directly swaps `-oldV +newR` without joint consensus, allowing a `C_new` quorum disjoint from `C_old` | `JointQuorumOverlap` |
| `PlaceTwoVotersOnOneNode` | control places a replacement voter on a physical node already hosting a kept voter | `DistinctNodePlacement` |
| `RehashOnMove` | moving a replica rehashes an accepted key to another slot | `SlotIdentityFixed` |
| `AdmitOldFormatMember` | handshake admits a member presenting an incompatible/old format or layout version | `RefusedMemberNeverVotes` |
| `ReplicateLayout` | leader embeds its node-local layout in a Raft log entry and replicates it to peers | `LocalLayoutNeverReplicated` |
| `VoteWithEmptyState` | handshake admits a wiped voter over an empty disk under its old incarnation | `NoAmnesiaVoter` |

**Reachability witnesses (`I-rmodel-7`):** each runs on the unmutated model and expects its `Unreachable_*` action property to be violated:

| configuration | step reached |
|---|---|
| `reach_replace_node_end_to_end` | wiped voter is replaced end-to-end by a new incarnation with a fresh Raft ID through joint enter and leave |
| `reach_orphan_joint_left` | leader steps down in committed joint state; higher-term leader proposes, commits and applies `leave_joint` |
| `reach_refused_member` | member with incompatible format/layout version is refused at handshake |
| `reach_bootstrapping_learner_admitted` | bootstrapping learner (empty disk, absent from `snapConfState`) is admitted via control membership record |
| `reach_lagging_member_not_refused` | ordinarily lagging voter completes handshake as admitted without refusal |
| `reach_local_layout_publish_by_follower` | non-leader node publishes a new node-local layout revision without leader term or quorum |
| `reach_change_survives_leader_change` | leader failover occurs with a committed configuration change retained intact by the new leader |
| `reach_amnesia_voter_refused` | wiped voter attempting handshake under its old incarnation is refused |

### Bounds and results (`Membership.tla`)

Recorded by `cargo xtask models check --model membership --workers 14` on a lab build VM (16 cores, TLC 2.19 on Temurin 21.0.13.1, tools jar v1.7.4), model files of the commit that last changed them.

`correct`: `Nodes = {n1, n2, n3, n4}`, `InitNode1 = n1`, `InitNode2 = n2`, `InitNode3 = n3`, `PrimarySlot = s0`, `OtherSlot = s1`, `Key1 = k1`, `Key2 = k2`, `MaxTerms = 2`, `MaxLog = 3`, `MaxData = 1`, `MaxChanges = 1`, `MaxWipes = 1`, `MaxLags = 1`, `MaxBadFormat = 1`, `MaxLocalPublishes = 1`, `MaxStepDowns = 1`, `MaxFaults = 2` (exhaustively interleaving all pairwise combinations of disk wipe, ordinary lag, incompatible-format handshake and leader step-down alongside replace-node/move, joint enter/leave, leader failover and node-local layout publication). Mutants and witnesses use the least bounds that reach their target transition.

| configuration | verdict | states generated | distinct states | depth | time (workers) |
|---|---|---|---|---|---|
| `correct` | no violation | 41,946,859 | 9,768,360 | 27 | 74.2 s (14) |
| `AdmitOldFormatMember` | `RefusedMemberNeverVotes` violated | 55 | 47 | 7 | 0.9 s (14) |
| `PlaceTwoVotersOnOneNode` | `DistinctNodePlacement` violated | 146 | 117 | 8 | 0.9 s (14) |
| `PromoteBeforeCatchUp` | `NoRemoveBeforeCaughtUp` violated | 31 | 31 | 4 | 0.9 s (1) |
| `RehashOnMove` | `SlotIdentityFixed` violated | 1,154 | 565 | 14 | 1.1 s (14) |
| `RemoveBeforePromote` | `NoRemoveBeforeCaughtUp` violated | 2 | 2 | 2 | 0.9 s (1) |
| `ReplicateLayout` | `LocalLayoutNeverReplicated` violated | 2 | 2 | 2 | 0.9 s (14) |
| `SkipJointForTwoChanges` | `JointQuorumOverlap` violated | 713,290 | 346,948 | 12 | 10.9 s (1) |
| `TwoChangesInFlight` | `SingleChangeInFlight` violated | 93 | 77 | 7 | 0.9 s (14) |
| `VoteWithEmptyState` | `NoAmnesiaVoter` violated | 55 | 39 | 8 | 0.9 s (14) |
| `reach_amnesia_voter_refused` | `Unreachable_AmnesiaVoterRefused` violated | 5 | 5 | 3 | 0.9 s (14) |
| `reach_bootstrapping_learner_admitted` | `Unreachable_BootstrappingLearnerAdmitted` violated | 13 | 13 | 3 | 0.9 s (14) |
| `reach_change_survives_leader_change` | `Unreachable_ChangeSurvivesLeaderChange` violated | 1,266 | 635 | 10 | 1.1 s (14) |
| `reach_lagging_member_not_refused` | `Unreachable_LaggingMemberNotRefused` violated | 5 | 5 | 3 | 0.9 s (14) |
| `reach_local_layout_publish_by_follower` | `Unreachable_LocalLayoutPublishByFollower` violated | 3 | 3 | 2 | 0.9 s (14) |
| `reach_orphan_joint_left` | `Unreachable_OrphanJointLeft` violated | 9,815 | 3,513 | 14 | 1.7 s (14) |
| `reach_refused_member` | `Unreachable_RefusedMember` violated | 5 | 5 | 3 | 0.9 s (14) |
| `reach_replace_node_end_to_end` | `Unreachable_ReplaceNodeEndToEnd` violated | 4,548 | 1,734 | 14 | 1.4 s (14) |

## `composed/TwoSlotControl.tla`: two slots plus control — reservations, cancellation and the barrier saga (Task 2.6)

Composition of the control group and two data slots (`Slot1 = s0`, `Slot2 = s1`), each modelled as an atomic append-only committed log (per-group replication and linearizable ReadIndex are proved by Task 2.3 `ThreeVoter.tla`; this model states that assumption and composes cross-group protocols on top), together with a router that can crash/restart and time out, and leader calls (batch proposals, cancellation fences, cancellation evidence reads) that can be dropped.

**Amendment bound here (`C12-14`, fence-before-evidence):**
- Cancellation commits a `cancel_fence` entry into the owner slot's log **first**, then reads owner-group linearizable evidence under a ReadIndex round at or after the fence cursor (`readIdx >= fenceIdx`), evaluating the reservation against **every** preceding committed entry `1..(fenceIdx - 1)` — including snapshot-covered (`<= slotSnapCut[s]`), live applied (`<= slotApplied[s]`), and **committed-but-unapplied** (`(slotApplied[s]..fenceIdx - 1]`) entries.
- Release/refund (`ControlRelease`) is permitted **only** if the fence won (`outcome = "fence_won"`) and the evidence is tied to the exact owner slot and committed fence cursor (`slot = res[r].slot`, `ValidFenceCursor(slot, r, fenceIdx)`, `readIdx >= fenceIdx`, `source = "linearizable"`).
- If a batch preceded the fence (`batchIdx < fenceIdx`), the batch won: control never refunds it, and the batch is consumed and finalized once via deduplicated effect `(slot, idx, res)`.
- A dropped/unknown proposal, fence, or evidence call, router crash, or TTL timeout alone leaves the quota charge held.

**Barrier saga (`C12-1`, `C12-8`..`C12-12`):** Control commits a closing epoch and operation (`deletion` or `source_policy_change`, advancing `ctrlEpoch` so new grants in the closing epoch are denied immediately); each available slot drains work ordered before its barrier and commits its barrier entry (rejecting old-epoch proposals ordered after it at apply); control records every slot's exact barrier cursor once applied and completes only after all slots are recorded; an unavailable slot blocks completion; a replica joining by log or snapshot inherits current applied barriers before becoming ready.

**Milestones:** Admission (`ControlReserve` → `RouterProposeBatch` → `SlotCommitBatch` → `SlotApply` → `DeliverEffectToControl` with `(slot, idx, res)` deduplication); Cancellation (`ControlStartCancel` → `SlotCommitCancelFence` → `ReadCancelEvidenceLinearizable` → `ControlRelease`); Snapshot compaction (`SlotSnapshot`, preserving `slotSnapBatches` proof); Barrier saga (`ControlBeginBarrierSaga` → `SlotCommitBarrier` → `SlotApply` → `ControlRecordBarrier` → `ControlCompleteSaga`); Late joiner (`JoinStart` → `JoinInheritBarriers` → `JoinBecomeReady`).

**Faults:** `RouterCrash` / `RouterRestart`, `RouterTimeout`, `DropLeaderCall` (`proposal`, `fence`, `evidence`), `SlotGoDown` / `SlotHeal`, duplicate `DeliverEffectToControl`.

**Not modelled** (stated, not withheld silently): per-group Raft election, Ready persistence, and ReadIndex heartbeat mechanics (Task 2.3 `ThreeVoter.tla`); chunk-level snapshot transfer/staging (Task 2.4 `SnapshotInstall.tla`); membership joint-consensus transitions (Task 2.5 `Membership.tla`); erasure-era physical WAL/segment reclamation across voters (Task 2.7 `ErasureVoters.tla`); all 64 slots simultaneously (modeled via `Slot1` and `Slot2`); per-series cardinality accounting and explicit cap tightening arithmetic (tested in Task 2.18). Exhaustive numbers below hold within the recorded bounds only.

### Invariants (`TwoSlotControl.tla`)

Each safety invariant cites `I-rmodel-8` and is checked by `correct`; `ScheduleExogenousOnly` cites `I-rmodel-9` and is also checked by `correct`.

| invariant | row | discharges | statement |
|---|---|---|---|
| `ChargeConservation` | I-rmodel-8 | `C12-2` | `quotaUsed` equals the count of non-init, non-released reservations (`reserved`, `cancelling`, `consumed`) and never exceeds `QuotaCap` |
| `ConsumedExactlyOnce` | I-rmodel-8 | `C12-2`, `C05-17` | every reservation is consumed by slot apply at most once, at a committed batch on its owner slot with no preceding cancellation fence |
| `EffectAppliedOnce` | I-rmodel-8 | `C05-17`, `C12-2` | every `(slot, idx, res)` consumption effect is finalized in control at most once even under duplicate delivery |
| `NoRefundOfCommitted` | I-rmodel-8 | `C12-14` | no reservation with a winning committed batch (or consumed/finalized) is ever released/refunded |
| `NoCommitAfterRelease` | I-rmodel-8 | `C12-14` | no released reservation ever has a winning committed batch or non-zero consumption |
| `AmbiguityKeepsCharge` | I-rmodel-8 | `C12-13` | every release requires valid linearizable post-fence evidence tied to `(slot, fenceIdx)`; dropped/unknown proposals, fences or evidence keep the charge |
| `TimeoutNeverRefunds` | I-rmodel-8 | `C12-13` | router timeout or crash alone never refunds a reservation |
| `FenceBeforeEvidence` | I-rmodel-8 | `C12-14` | cancellation evidence is read strictly at or after the committed fence on the owner slot under linearizable ReadIndex, and release matches `(slot, fenceIdx)` |
| `CancelVersusCommittedUnappliedResolvesOnce` | I-rmodel-8 | `C12-14` | when a batch and a cancellation fence both commit, whichever is ordered first wins uniquely (never both consumed and refunded) |
| `NoSuccessAfterCompletion` | I-rmodel-8 | `C12-8` | no old-epoch batch ordered after its slot's barrier is accepted, and none succeeds after saga completion |
| `AllBarriersRecordedBeforeComplete` | I-rmodel-8 | `C12-9` | saga completion requires every slot's exact committed and applied barrier cursor to be recorded in control |
| `UnavailableSlotBlocksCompletion` | I-rmodel-8 | `C12-9` | an unavailable slot without a committed and applied barrier blocks saga completion |
| `JoinerInheritsBarriers` | I-rmodel-8 | `C12-10` | any joining replica that reaches `ready` has inherited at least `slotBarrierEpoch[s]` |
| `ClosingEpochDeniesNewGrants` | I-rmodel-8 | `C12-1` | once a closing epoch starts, `ctrlEpoch > sagaClosingEpoch` and no new reservation is granted for `<= sagaClosingEpoch` |
| `SourcePolicyChangeFencedLikeDeletion` | I-rmodel-8 | `C12-12` | `source_policy_change` completes only through the identical all-slot barrier saga as deletion, rejecting stale-epoch work and fencing joiners |
| `ScheduleExogenousOnly` | I-rmodel-9 | | `sched` records version-2 exogenous composed events only (empty when `Record = FALSE`) |

### Configurations (`models/composed/*.cfg`)

Pinned in `xtask/src/models.rs` (`COMPOSED_REQUIRED`): 1 passing `correct` configuration, 12 single-fault mutants and 8 reachability witnesses. The three mutants marked with `*` set `Record = TRUE` and have committed version-2 schedules in `models/schedules/composed/`.

| configuration | wrong transition | must violate |
|---|---|---|
| `correct` | none | nothing (all 16 cited invariants + `TypeOK` hold) |
| `RefundOnTimeout` | router timeout immediately releases/refunds reservation without fence or evidence | `TimeoutNeverRefunds` |
| `ReleaseWithoutFence` `*` | control releases reservation without committing a cancellation fence; in-flight batch then commits | `NoCommitAfterRelease` |
| `EvidenceBeforeFence` | negative read precedes fence; batch commits between read and fence; release refunds committed batch | `NoRefundOfCommitted` |
| `ReleaseOnPreFenceEvidence` | control releases reservation using evidence read before the cancellation fence | `FenceBeforeEvidence` |
| `EvidenceFromAppliedState` `*` | evidence scans only applied state, missing a committed-but-unapplied batch before the fence | `CancelVersusCommittedUnappliedResolvesOnce` |
| `EvidenceFromFollowerRead` | evidence reads a lagging follower instead of leader ReadIndex, missing a committed batch | `NoRefundOfCommitted` |
| `CompleteWithoutSlotTwo` | control completes barrier saga while `Slot2` is unavailable without its barrier | `UnavailableSlotBlocksCompletion` |
| `ReadyBeforeBarrier` `*` | joining replica transitions to `ready` before inheriting the slot's committed barrier | `JoinerInheritsBarriers` |
| `ConsumeTwice` | slot apply consumes an already-consumed reservation a second time | `ConsumedExactlyOnce` |
| `ApplyStaleEpochAfterBarrier` | slot apply accepts an old-epoch batch ordered after its slot's barrier | `NoSuccessAfterCompletion` |
| `FinalizeWithoutDedup` | control applies a duplicate `(slot, idx, res)` consumption effect without deduplication | `EffectAppliedOnce` |
| `RecordWrongCursor` | control records a wrong barrier cursor index for a slot and completes the saga | `AllBarriersRecordedBeforeComplete` |

**Reachability witnesses (`I-rmodel-9`):** each runs on the unmutated model and expects its `Unreachable_*` action property to be violated:

| configuration | step reached |
|---|---|
| `reach_cancel_vs_unapplied_batch_wins` | cancel races a committed-but-unapplied batch and linearizable evidence sees `batch_won` before apply |
| `reach_cancel_vs_unapplied_fence_wins` | cancel fence precedes batch, evidence proves `fence_won`, control releases, and apply rejects the later batch |
| `reach_ambiguous_proposal_keeps_charge` | timed-out reservation under dropped call and router crash keeps its quota charge |
| `reach_saga_completes_after_heal` | barrier saga blocked while a slot is unavailable completes after the slot heals and commits its barrier |
| `reach_late_replica_inherits_barrier` | late replica joining a slot inherits the committed barrier before becoming ready |
| `reach_source_policy_change_fenced` | `source_policy_change` saga fences both slots, rejects a stale-epoch batch after the barrier, and completes |
| `reach_snapshot_covered_batch_prevents_refund` | snapshot-covered committed batch prevents refund under linearizable ReadIndex evidence |
| `reach_old_epoch_before_barrier_succeeds` | old-epoch batch ordered before its slot's barrier finishes applying and finalizes before saga completion |

### Bounds and results (`TwoSlotControl.tla`)

Recorded by `cargo xtask models check --model composed --workers 14` on a lab build VM (16 cores, TLC 2.19 on Temurin 21.0.13.1, tools jar v1.7.4), model files of the commit that last changed them.

`correct`: `Slot1 = s0`, `Slot2 = s1`, `ResIds = {r1, r2}` (symmetry-reduced via `ResSymmetry == Permutations(ResIds)`), `QuotaCap = 1` (enforcing the quota cap boundary and quota reuse after refund across both reservations, slots and epochs), `MaxLog = 2`, `MaxSagas = 1` (covering both `deletion` and `source_policy_change`), `MaxRouterCrashes = 1`, `MaxSlotDowns = 1`, `MaxDrops = 1`, `MaxDupEffects = 1`, `MaxSnapshots = 1`, `MaxJoins = 1`, `MaxFaults = 1` (exhaustively interleaving every fault class alongside admission, cancellation, snapshots, barrier sagas and late joiners). Mutants and witnesses use the least bounds that reach their target transition.

| configuration | verdict | states generated | distinct states | depth | time (workers) |
|---|---|---|---|---|---|
| `correct` | no violation | 141,569,263 | 31,808,960 | 30 | 201.6 s (14) |
| `ApplyStaleEpochAfterBarrier` | `NoSuccessAfterCompletion` violated | 2,908 | 1,517 | 9 | 1.2 s (14) |
| `CompleteWithoutSlotTwo` | `UnavailableSlotBlocksCompletion` violated | 6,010 | 2,669 | 9 | 1.3 s (14) |
| `ConsumeTwice` | `ConsumedExactlyOnce` violated | 97 | 73 | 9 | 1.0 s (14) |
| `EvidenceBeforeFence` | `NoRefundOfCommitted` violated | 421 | 302 | 11 | 1.0 s (14) |
| `EvidenceFromAppliedState` | `CancelVersusCommittedUnappliedResolvesOnce` violated | 182 | 178 | 8 | 1.0 s (1) |
| `EvidenceFromFollowerRead` | `NoRefundOfCommitted` violated | 382 | 252 | 11 | 1.0 s (14) |
| `FinalizeWithoutDedup` | `EffectAppliedOnce` violated | 105 | 81 | 9 | 0.9 s (14) |
| `ReadyBeforeBarrier` | `JoinerInheritsBarriers` violated | 6,688 | 6,092 | 6 | 1.2 s (1) |
| `RecordWrongCursor` | `AllBarriersRecordedBeforeComplete` violated | 3,925 | 1,740 | 11 | 1.3 s (14) |
| `RefundOnTimeout` | `TimeoutNeverRefunds` violated | 29 | 25 | 7 | 0.9 s (14) |
| `ReleaseOnPreFenceEvidence` | `FenceBeforeEvidence` violated | 151 | 127 | 10 | 1.0 s (14) |
| `ReleaseWithoutFence` | `NoCommitAfterRelease` violated | 54 | 54 | 6 | 0.9 s (1) |
| `reach_ambiguous_proposal_keeps_charge` | `Unreachable_AmbiguousProposalKeepsCharge` violated | 290 | 179 | 8 | 1.0 s (14) |
| `reach_cancel_vs_unapplied_batch_wins` | `Unreachable_CancelVsUnappliedBatchWins` violated | 253 | 173 | 11 | 1.0 s (14) |
| `reach_cancel_vs_unapplied_fence_wins` | `Unreachable_CancelVsUnappliedFenceWins` violated | 261 | 173 | 11 | 0.9 s (14) |
| `reach_late_replica_inherits_barrier` | `Unreachable_LateReplicaInheritsBarrier` violated | 7,486 | 2,656 | 8 | 1.3 s (14) |
| `reach_old_epoch_before_barrier_succeeds` | `Unreachable_OldEpochBeforeBarrierSucceeds` violated | 2,115 | 1,156 | 9 | 1.1 s (14) |
| `reach_saga_completes_after_heal` | `Unreachable_SagaCompletesAfterHeal` violated | 22,372 | 8,228 | 12 | 1.5 s (14) |
| `reach_snapshot_covered_batch_prevents_refund` | `Unreachable_SnapshotCoveredBatchPreventsRefund` violated | 469 | 297 | 12 | 1.0 s (14) |
| `reach_source_policy_change_fenced` | `Unreachable_SourcePolicyChangeFenced` violated | 19,578 | 7,973 | 14 | 1.5 s (14) |

## `erasure/ErasureVoters.tla`: erasure across voters (Task 2.7)

One three-voter data group (`Voters = {v1, v2, v3}`) and the control domain executing per-voter physical erasure for the three Phase 2 modes (`retire_org`, `retire_project`, `historical_range`; D112 PR-12; entity mode is Phase 5, `O110-20`), keyed by `(opId, covEpoch)`. Written before code and paired with its prose specification [`docs/replication/erasure-across-voters.md`](../docs/replication/erasure-across-voters.md).

**Per-voter protocol (D112).** Initial state holds pre-existing committed, replicated and applied matching data at log index 1 on all three voters. Committing a `deny_fence` entry `f` begins the erasure era, captures `covSet` over all current voter incarnations, and hides matching rows immediately at ordered apply on each voter (`LogicalDenyNeverWaits`). Delayed pre-fence matching entries committing after `f` are rejected at ordered apply (no row materialized), yet their WAL payload bytes remain inside the physical erasure proof. Each voter erases its own files: picks local cut `c = vApplied[v] >= f`, seals a filtered snapshot preserving historical receipts and retained rows, carries suffix `(c, vLast[v]]` into `vGen[v] + 1` **only** when every suffix entry is proven free by its pinned header (otherwise deferring `erase_pending -> erase_held` without blocking admission or truncating committed entries), waits for pinned readers to close, reclaims superseded generation files and any staged stale snapshot directory, and emits an ack bound to `(incarnation, generation, cut, installCnt, opId, covEpoch)`. Pre-erasure snapshots arriving after `f` are refused; installing any snapshot withdraws any standing ack and increments `installCnt`; a delayed pre-fence matching entry landing in WAL or a staged stale snapshot invalidates the standing ack. Disk replacement allocates a fresh incarnation that inherits nothing while keeping the retired offline disk in `covSet` until proven gone or acked. Control domain installs during an erasure era require rebuilding a filtered control generation (`ControlScrubAfterInstall`). Receipt issuance re-validates every current voter's ack against its current `(incarnation, generation, cut, installCnt)`, checks every retired disk and control scrub status, and states its read point.

**Not modelled** (stated, not withheld silently): Raft elections and quorum consensus internals (proved by Task 2.3 `ThreeVoter.tla`); byte-level snapshot chunking and disk sector checksums (Tasks 0.10 and 2.4); entity-mode deletion of replay/profile/artifact roots (Phase 5, `O110-20`); full legal-hold lifecycle commands (Phase 5; Phase 2 fail-closed gate tested in Task 2.21, `O110-22`); freed filesystem blocks and pre-deletion backups (`O42-1`, `O110-11`). Exhaustive numbers below hold within the recorded bounds only.

### Invariants (`ErasureVoters.tla`)

Each safety invariant cites `I-rmodel-10` and is checked by `correct`; `ScheduleExogenousOnly` cites `I-rmodel-11` and is also checked by `correct`.

| invariant | row | discharges | statement |
|---|---|---|---|
| `AckedVoterHoldsNoMatchingByte` | I-rmodel-10 | `O110-8`, `O44-1` | no voter with a standing ack holds matching bytes in live WAL, live snapshot/sealed segments, superseded files or staged snapshot dirs |
| `SwitchOnlyWithProvenFreeSuffix` | I-rmodel-10 | `O110-21` | no voter switches generation carrying an unproven or matching suffix entry |
| `NoReintroductionAfterAck` | I-rmodel-10 | `O110-19`, `O35-1` | no post-erasure snapshot carries matching bytes and no snapshot reintroduces matching bytes onto an acked voter incarnation |
| `InstallWithdrawsAck` | I-rmodel-10 | `O35-1` | every snapshot install withdraws any standing ack; every standing ack matches the voter's current `installCnt` and `gen` |
| `ReplacedDiskInheritsNothing` | I-rmodel-10 | `O43-1` | a replaced disk incarnation (`inc > 1`) inherits no prior ack and can hold an ack only after reclaiming its own files in its own incarnation |
| `AckIsAboutOwnFilesOfThatIncarnation` | I-rmodel-10 | `O43-1` | every standing ack binds `(voter, inc, gen, cut, installCnt, opId, covEpoch)` to that voter incarnation's own reclaimed generation |
| `ReceiptWaitsForEveryVoter` | I-rmodel-10 | `O44-1`, `O74-1` | no receipt is issued until every current voter has a re-validated ack and every retired disk in `covSet` is proven gone or acked |
| `ReceiptStatesReadPoint` | I-rmodel-10 | `O44-1`, `O74-1` | every issued receipt states `readPoint >= denyFenceIdx`, `opId` and `covEpoch` |
| `LogicalDenyNeverWaits` | I-rmodel-10 | `D12-3` | once a voter applies `deny_fence`, no matching row remains logically visible regardless of physical erasure progress |
| `ErasureNeverTruncatesCommitted` | I-rmodel-10 | | no erasure generation switch ever drops or truncates committed suffix entries |
| `FilteredSnapshotKeepsReceiptsAndRetainedRows` | I-rmodel-10 | `D12-6` | filtered snapshots and post-switch cuts preserve every historical receipt (including erased rows) and every retained non-matching row |
| `ControlScrubAfterInstall` | I-rmodel-10 | `O41-1` | after a control-domain snapshot install in an erasure era, control is not clean and no receipt issues until a filtered control generation is rebuilt |
| `ScheduleExogenousOnly` | I-rmodel-11 | | `sched` records version-2 exogenous erasure events only (empty when `Record = FALSE`) |

### Configurations (`models/erasure/*.cfg`)

Pinned in `xtask/src/models.rs` (`ERASURE_REQUIRED`): 1 passing `correct` configuration, 9 single-fault mutants and 7 reachability witnesses. The two mutants marked with `*` set `Record = TRUE` and have committed version-2 schedules in `models/schedules/erasure/`.

| configuration | wrong transition | must violate |
|---|---|---|
| `correct` | none | nothing (all 13 cited invariants + `TypeOK` hold) |
| `SwitchIgnoresSuffix` `*` | voter carries an unproven matching suffix across the generation switch into the new WAL | `SwitchOnlyWithProvenFreeSuffix` |
| `SwitchWithoutWaiting` | voter drops/truncates committed suffix entries instead of deferring when a matching entry sits in the suffix | `ErasureNeverTruncatesCommitted` |
| `AckBeforeReclaim` | voter emits its erasure ack after switching while superseded generation files still hold matching bytes | `AckedVoterHoldsNoMatchingByte` |
| `InstallStaleSnapshotNoWithdraw` `*` | voter installs a stale pre-erasure snapshot without withdrawing its standing ack | `InstallWithdrawsAck` |
| `AckSurvivesDiskReplacement` | replaced disk incarnation inherits the old disk's erasure ack | `ReplacedDiskInheritsNothing` |
| `SnapshotBuiltUnfiltered` | post-erasure snapshot is built without filtering out matching bytes | `NoReintroductionAfterAck` |
| `ReceiptBeforeAllAcks` | receipt is issued with a quorum of 2 voters, skipping the 3rd voter or unconfirmed retired disk | `ReceiptWaitsForEveryVoter` |
| `ReceiptWithoutReadPoint` | receipt is issued omitting its read point | `ReceiptStatesReadPoint` |
| `LogicalDenyWaitsForPhysical` | logical deny leaves matching rows visible until physical reclamation completes | `LogicalDenyNeverWaits` |

**Reachability witnesses (`I-rmodel-11`):** each runs on the unmutated model and expects its `Unreachable_*` action property to be violated:

| configuration | step reached |
|---|---|
| `reach_deferred_switch_then_complete` | switch deferred to `erase_held` due to a matching suffix entry, then completed once apply advances past it |
| `reach_stale_snapshot_refused` | in-flight pre-erasure snapshot arriving after `deny_fence` is refused without installing |
| `reach_down_voter_returns_and_completes` | voter down during erasure restarts, completes local erasure and ack, and receipt is issued |
| `reach_install_withdraws_ack` | installing a newer filtered snapshot on an acked voter withdraws its standing ack |
| `reach_retired_offline_disk_held_until_confirmed` | offline voter's replaced disk stays in `covSet` blocking receipt until proven gone, then receipt issues |
| `reach_control_scrub_after_install` | control domain installs a snapshot in an erasure era, rebuilds a filtered generation, and receipt issues |
| `reach_pinned_reader_delays_reclaim_then_acks` | pinned reader holds superseded generation open across switch, closes, and voter reclaims and acks |

### Bounds and results (`ErasureVoters.tla`)

Recorded by `cargo xtask models check --model erasure --workers 14` on a lab build VM (16 cores, TLC 2.19 on Temurin 21.0.13.1, tools jar v1.7.4), model files of the commit that last changed them.

`correct`: `Voters = {v1, v2, v3}`, `EraseModes = {retire_org, retire_project, historical_range}` (symmetry-reduced via `FullSymmetry` over `Permutations(Voters) × Permutations(EraseModes)`), `MaxLog = 3` (index 1 initial matching data plus up to two committed entries covering pre/post-fence retained rows, deny fence and delayed pre-fence matching proposals), `MaxGens = 2`, `MaxSnaps = 1`, `MaxInstalls = 1`, `MaxDowns = 1`, `MaxReplacements = 1`, `MaxReaders = 1`, `MaxCtrlInstalls = 1`, `MaxStaleStages = 1`, `MaxFaults = 1` (bounding `downs + readersOpened + ctrlInstalls + staleStages`, with disk replacement following an offline voter so all 7 witness scenarios interleave exhaustively within the 16-core budget). Mutants and witnesses use the least bounds that reach their target transition.

| configuration | verdict | states generated | distinct states | depth | time (workers) |
|---|---|---|---|---|---|
| `correct` | no violation | 65,714,665 | 12,625,946 | 49 | 261.9 s (14) |
| `AckBeforeReclaim` | `AckedVoterHoldsNoMatchingByte` violated | 155 | 80 | 12 | 1.0 s (14) |
| `AckSurvivesDiskReplacement` | `ReplacedDiskInheritsNothing` violated | 1,652 | 558 | 12 | 1.1 s (14) |
| `InstallStaleSnapshotNoWithdraw` | `InstallWithdrawsAck` violated | 4,905 | 4,742 | 9 | 1.2 s (1) |
| `LogicalDenyWaitsForPhysical` | `LogicalDenyNeverWaits` violated | 11 | 7 | 5 | 0.9 s (14) |
| `ReceiptBeforeAllAcks` | `ReceiptWaitsForEveryVoter` violated | 344 | 119 | 19 | 1.1 s (14) |
| `ReceiptWithoutReadPoint` | `ReceiptStatesReadPoint` violated | 339 | 114 | 19 | 1.0 s (14) |
| `SnapshotBuiltUnfiltered` | `NoReintroductionAfterAck` violated | 156 | 78 | 9 | 1.0 s (14) |
| `SwitchIgnoresSuffix` | `SwitchOnlyWithProvenFreeSuffix` violated | 168 | 127 | 6 | 1.0 s (1) |
| `SwitchWithoutWaiting` | `ErasureNeverTruncatesCommitted` violated | 389 | 196 | 8 | 1.1 s (14) |
| `reach_control_scrub_after_install` | `Unreachable_ControlScrubAfterInstall` violated | 1,240 | 341 | 21 | 1.1 s (14) |
| `reach_deferred_switch_then_complete` | `Unreachable_DeferredSwitchThenComplete` violated | 1,829 | 652 | 12 | 1.2 s (14) |
| `reach_down_voter_returns_and_completes` | `Unreachable_DownVoterReturnsAndCompletes` violated | 2,291 | 637 | 21 | 1.2 s (14) |
| `reach_install_withdraws_ack` | `Unreachable_InstallWithdrawsAck` violated | 26,497 | 7,364 | 13 | 1.5 s (14) |
| `reach_pinned_reader_delays_reclaim_then_acks` | `Unreachable_PinnedReaderDelaysReclaimThenAcks` violated | 582 | 197 | 11 | 1.1 s (14) |
| `reach_retired_offline_disk_held_until_confirmed` | `Unreachable_RetiredOfflineDiskHeldUntilConfirmed` violated | 10,899 | 3,009 | 28 | 1.6 s (14) |
| `reach_stale_snapshot_refused` | `Unreachable_StaleSnapshotRefused` violated | 247 | 99 | 9 | 1.0 s (14) |

## Schedules (`schedules/<name>.json`, `schedules/replica/<name>.json`, `schedules/snapshot/<name>.json`, `schedules/membership/<name>.json`, `schedules/composed/<name>.json`, `schedules/erasure/<name>.json`)

A counterexample of a mutant, reduced to the events the outside world decides. `sp-sim` drives them against the real cores (Task 1.4 `WalCore` replays `tail_as_torn.json`; Task 1.6 `GroupCore` replays `early_ack.json`; Tasks 2.10/2.11 replay `schedules/replica/*.json`; Task 2.13 replays `schedules/snapshot/*.json`; Task 2.14 replays `schedules/membership/*.json`; Task 2.18 replays `schedules/composed/*.json`; Task 2.21 replays `schedules/erasure/*.json`): the cores' own steps (commit advance, publish, release check, restore validation, root CAS, membership apply, reservation release, barrier recording, saga completion, erasure ack re-validation) are derived by the core and are not in the file.

### Version 1 (`schedules/<name>.json`, `WalApplyAck.tla`)

```
{
  "version": 1,
  "name": "early_ack",                       // the configuration; equals "config"
  "model": "models/wal/WalApplyAck.tla",
  "config": "early_ack",
  "violates": "NoReleaseBeforeSync",         // the invariant the mutant breaks and a correct core must keep
  "constants": {"Batches": ["b1", "b2"], "MaxIdx": 2, "SegSize": 1},   // SegSize: frames per WAL segment
  "events": [ {"ev": "propose", "batch": "b1"}, ... ]
}
```

The run starts from a freshly created domain: generation 0, an empty WAL with one segment, both frontier slots written and synced (sequence 0 and 1, index 0), empty metadata, `CURRENT` naming generation 0. Events are applied in order. An event whose operation the core has not issued (a completion it did not ask for) is skipped; **the replay must count the skipped events and assert the boundary the fixture is about** (for `early_ack.json`: no reply before the frontier write and sync have completed, and none is sent at any point of the schedule; for `tail_as_torn.json`: after `reopen` the store is `Corrupt`, or holds the frame, and never serves a log with the frame truncated away), so a schedule whose key operation was skipped fails instead of passing.

`early_ack.json` ends where the model's violation is, at the reply (the unsynced-frontier early acknowledgement needs no crash). `tail_as_torn.json` is the shortest counterexample TLC finds for the stricter recovery check: the frontier write lands (`crash` keeps it, unsynced), a frame inside the proven prefix is damaged, and a recovery that truncates serves a log without it.

`reach_live_certify_then_damage.json` is the live-certified case the plan's `sync_certify_then_damage_the_last_frame_then_reopen_is_corrupt_not_truncated` needs: `propose`, `wal_write`, `wal_sync`, `frontier_write`, `frontier_sync` (the batch is certified by a successful live sync), `crash`, `damage` of the last frame, `reopen`. Its claim is `reaches` (a witness, not a mutant: the unmutated model refuses with `Corrupt`). Task 1.4 must replay it for an `Entry` frame **and** for a `HardState` frame (the model has one abstract frame kind) and assert `Corrupt`, with no truncation, after the reopen; the same assertion holds for the unsynced-survivor fixture above. A fixture has `"violates": <Invariant>` (a mutant) or `"reaches": <Property>` (a witness), exactly one of them.

| event | fields | meaning |
|---|---|---|
| `propose` | `batch` | a client submits the batch with this identity (a retry of an applied batch is the same event) |
| `wal_write` | `gen`, `index`, `ok` | the write of the frame at log index `index` completes (`ok: false`: it fails, it may or may not have landed) |
| `wal_sync` | `ok` | `sync_data` of the WAL completes (`false`: the sync fails, the file latches) |
| `segment_create` | `gen`, `segment` | the next segment file is created (not durable until its directory is synced) |
| `segment_dir_sync` | `gen`, `segment`, `ok` | the directory sync that makes segment `segment` durable completes |
| `frontier_write` | `gen`, `slot`, `seq`, `ok` | the write of frontier slot `slot` with sequence `seq` completes |
| `frontier_sync` | `ok` | `sync_data` of the frontier file completes: the batches it covers are certified |
| `meta_commit` | `cut`, `ok`, `durable` | the metadata transaction applying log index `cut` completes (`ok: false`: unknown outcome, `durable` says which way it went) |
| `stage_write`, `stage_files_sync`, `stage_dirs_sync` | `gen`, (`ok`) | generation `gen` is staged (sealed files, root, frontier, first segment, directory entry); its files, then its directory entries, are synced |
| `current_rename`, `current_dir_sync` | `gen`, `ok` | `CURRENT` is replaced by `gen` (a rename); its directory sync completes |
| `damage` | `file` (`wal`, `frontier`, `root` or `sealed`), `gen`, `n` | media damage: the sector (`n` is the log index of a frame, the slot number, or 0 for a root or sealed file) fails its checksum from now on |
| `crash` | `survive` | power loss; for every sector that had unsynced versions, `survive` lists the one it keeps: `{"sector": {"file", "gen", "n"}, "version": <content>, "kept": "synced" or "unsynced"}`; `file` is `wal` (the content is the batch), `frontier` (a record `{seq, idx, fb, inc, bad}`), `segment` or `generation` (`"present"`/`"absent"`: the directory entry of segment `n`, or of generation `gen`), `current` (the generation number `CURRENT` names), `sealed` (the log prefix) or `root` (a record `{gen, digest}`); a sector not listed keeps its synced version |
| `reopen` | | the process restarts and recovers |

### Version 2 (`schedules/replica/<name>.json`, `ThreeVoter.tla`)

```
{
  "version": 2,
  "name": "FollowerAcksBeforePersist",
  "model": "models/replica/ThreeVoter.tla",
  "config": "FollowerAcksBeforePersist",
  "violates": "FollowerNeverAcksUnpersisted",
  "constants": {"Voters": ["v1", "v2", "v3"], "Batches": ["b1"], "MaxTerms": 1, "MaxEntries": 1},
  "events": [ {"ev": "tick", "node": "v1"}, ... ]
}
```

The five committed fixtures (`FollowerAcksBeforePersist.json`, `LeaderCountsOwnBeforePersist.json`, `AckBeforeApply.json`, `ReadIndexWithoutQuorum.json`, `TruncateCommitted.json`) start from three empty followers at term 0 with no messages in flight. Tasks 2.10/2.11 replay them in `sp-sim`, counting skipped events and asserting the safety boundary each fixture names.

| event | fields | meaning |
|---|---|---|
| `propose` | `batch`, `node` | a client submits (or retries) `batch` at `node` |
| `tick` | `node` | an election-timeout expiry fires on `node` |
| `deliver` | `from`, `kind`, `term`, `to` | deliver an in-flight message of `kind` (`VoteReq`, `VoteResp`, `AppendReq`, `AppendResp`, `HbReq`, `HbResp`) and `term` from `from` to `to` |
| `drop` | `from`, `kind`, `term`, `to` | drop an in-flight message matching `(from, to, kind, term)` |
| `duplicate` | `from`, `kind`, `term`, `to` | duplicate an in-flight message matching `(from, to, kind, term)` |
| `persist_done` | `node`, `ok` | local persistence of `node`'s volatile log/hard state completes (`ok: false` fails and latches `node`) |
| `apply_done` | `cut`, `node` | durable state-machine apply advances `node`'s `applyCut` to `cut` |
| `crash` | `node`, `survive` | power loss on `node`; `survive` lists `{"kept": "synced" | "unsynced", "sector": {"file": "wal" | "hard_state", "n": <index>}}` for each dirty state component |
| `restart` | `node` | `node` restarts from its certified durable state |
| `partition` | `node` | isolate `node` from the other voters, dropping in-flight messages on cut links |
| `heal` | `node` | heal the partition isolating `node` |
| `read` | `node` | a client initiates a linearizable ReadIndex request at `node` |

Fields are exactly those listed and typed by the schema version; `xtask` validates every fixture on export and in its tests (`validate_schedule`, `xtask/tests/models.rs`).

### Version 2 (`schedules/snapshot/<name>.json`, `SnapshotInstall.tla`)

```
{
  "version": 2,
  "name": "InstallInPlace",
  "model": "models/replica/SnapshotInstall.tla",
  "config": "InstallInPlace",
  "violates": "InstallIsAllOrNothing",
  "constants": {"GroupId": "g1", "ForeignGroup": "g2", "MaxIdx": 1, "MaxTerms": 1, "NumChunks": 2},
  "events": [ {"ev": "commit_entry", "idx": 1, "term": 1}, ... ]
}
```

The two committed fixtures (`InstallInPlace.json` and `AckBeforeInstall.json`) are replayed by Task 2.13 (`an_install_is_all_or_nothing_at_every_operation`) against the real snapshot installer under `sp-sim`, counting skipped events and asserting all-or-nothing crash recovery and no ACK before durable root selection.

| event | fields | meaning |
|---|---|---|
| `commit_entry` | `idx`, `term` | leader commits and applies entry `idx` in `term` |
| `leader_cut` | `cut`, `retain_tail` | leader seals a generation at `cut`, keeping (`true`) or dropping (`false`) WAL segments before `cut + 1` |
| `leader_term` | `term` | leader advances to term `term` |
| `deliver_chunk` | `chunk`, `cut`, `group`, `id`, `term` | network delivers snapshot chunk `chunk` of transfer `(group, cut, term, id)` to the follower |
| `drop_chunk` | `chunk`, `id` | network drops chunk `chunk` of transfer `id` |
| `duplicate_chunk` | `chunk`, `id` | network duplicates chunk `chunk` of transfer `id` |
| `inject_stale` | `kind` | exogenous stale/foreign/bad-config transfer arrives (`foreign_group`, `stale_term`, `missing_local_id`) |
| `deliver_append` | `idx`, `term` | network delivers an `AppendEntries` for `idx` in `term` to the follower |
| `deliver_ack` | `cut`, `id`, `inc` | network delivers a `SnapAck` for `(cut, id)` from incarnation `inc` to the leader |
| `stage_files_sync` | `gen`, `ok` | disk sync of staged snapshot files for generation `gen` completes |
| `stage_dirs_sync` | `gen`, `ok` | disk sync of staged directories for generation `gen` completes |
| `root_dir_sync` | `gen`, `ok` | disk sync of `CURRENT`'s parent directory for generation `gen` completes |
| `crash` | `node`, `survive` | power loss / process death on `node`; `survive` lists `{"kept": "synced" | "unsynced", "sector": {"file": "current" | "staged" | "live_gen", "n": <gen>}}` |
| `restart` | `node` | `node` restarts from its durable generation root and WAL |
| `wipe_disk` | `node` | `node`'s disk is completely wiped |
| `rejoin` | `inc`, `node` | wiped `node` attempts to rejoin under incarnation `inc` |

### Version 2 (`schedules/membership/<name>.json`, `Membership.tla`)

```
{
  "version": 2,
  "name": "SkipJointForTwoChanges",
  "model": "models/replica/Membership.tla",
  "config": "SkipJointForTwoChanges",
  "violates": "JointQuorumOverlap",
  "constants": {"Nodes": ["n1", "n2", "n3", "n4"], "PrimarySlot": "s0", "OtherSlot": "s1", "MaxTerms": 1, "MaxLog": 2, "MaxChanges": 1},
  "events": [ {"ev": "add_learner", "inc": 1, "node": "n4", "raft_id": 4, "replace": 1}, ... ]
}
```

The three committed fixtures (`PromoteBeforeCatchUp.json`, `RemoveBeforePromote.json`, `SkipJointForTwoChanges.json`) are replayed by Task 2.14 (`a_joint_change_preserves_quorum_overlap_under_leader_changes_and_partitions`) against the real membership controller under `sp-sim`, counting skipped events and asserting catch-up before promotion/removal and joint-consensus quorum overlap.

| event | fields | meaning |
|---|---|---|
| `add_learner` | `inc`, `node`, `raft_id`, `replace` | control allocates fresh `(node, inc) -> raft_id` as a bootstrapping learner replacing voter `replace` |
| `handshake` | `format`, `raft_id` | member `raft_id` performs handshake declaring format/layout version `format` (`v1` or `old`) |
| `install_snapshot` | `cut`, `raft_id` | bootstrapping learner `raft_id` installs snapshot up to `cut` |
| `propose_data` | `term` | leader proposes a normal data entry in `term` |
| `replicate` | `idx`, `raft_id` | leader replicates log entry `idx` to admitted member `raft_id` |
| `propose_joint` | `new_id`, `old_id` | leader proposes joint transition (or direct swap in mutant) replacing `old_id` with `new_id` |
| `propose_remove` | `old_id` | leader proposes removing voter `old_id` without a caught-up replacement (mutant) |
| `propose_leave` | `term` | leader/controller proposes leaving joint consensus in `term` |
| `step_down` | `leader`, `term` | `leader` steps down in `term` |
| `elect` | `leader`, `term` | `leader` wins election in `term` |
| `wipe_voter` | `raft_id` | voter `raft_id`'s disk is wiped |
| `lag_voter` | `raft_id` | voter `raft_id` experiences ordinary lag |
| `bad_format` | `raft_id` | member `raft_id` presents incompatible format/layout version `old` |
| `local_layout` | `node`, `rev` | `node` publishes node-local layout revision `rev` via local CAS |

### Version 2 (`schedules/composed/<name>.json`, `TwoSlotControl.tla`)

```
{
  "version": 2,
  "name": "EvidenceFromAppliedState",
  "model": "models/composed/TwoSlotControl.tla",
  "config": "EvidenceFromAppliedState",
  "violates": "CancelVersusCommittedUnappliedResolvesOnce",
  "constants": {"Slot1": "s0", "Slot2": "s1", "ResIds": ["r1"], "QuotaCap": 1, "MaxLog": 2, "MaxSagas": 0},
  "events": [ {"ev": "reserve", "epoch": 1, "res": "r1", "slot": "s0"}, ... ]
}
```

The three committed fixtures (`EvidenceFromAppliedState.json`, `ReleaseWithoutFence.json`, `ReadyBeforeBarrier.json`) are replayed by Task 2.18 against the real quota reservation, fence-before-evidence canceller and barrier saga under `sp-sim`, counting skipped events and asserting committed-but-unapplied evidence coverage, fence-before-release and joiner barrier inheritance.

| event | fields | meaning |
|---|---|---|
| `reserve` | `epoch`, `res`, `slot` | router reserves quota on control for `res` targeting `slot` at `epoch` |
| `propose_batch` | `res`, `slot` | router dispatches batch proposal for `res` to `slot` |
| `deliver_proposal` | `res`, `slot` | `slot` receives and commits the batch proposal for `res` |
| `start_cancel` | `res` | cancellation initiated for `res` (dispatches cancellation fence) |
| `deliver_fence` | `res`, `slot` | `slot` receives and commits `cancel_fence` for `res` |
| `read_evidence` | `res`, `slot`, `source` | cancellation evidence read completes (`linearizable`, `applied`, `follower`, or `pre_fence`) |
| `drop_call` | `kind`, `res` | leader call lost (`proposal`, `fence`, or `evidence`) |
| `timeout` | `res` | router/TTL timeout fires for `res` |
| `router_crash` | | router process crashes |
| `router_restart` | | router process restarts |
| `slot_apply` | `idx`, `slot` | `slot` applies committed log entry `idx` |
| `slot_snapshot` | `cut`, `slot` | `slot` compacts applied prefix `1..cut` into a snapshot |
| `deliver_effect` | `idx`, `res`, `slot` | data-to-control consumption effect `(slot, idx, res)` delivered to control |
| `begin_saga` | `epoch`, `kind` | control commits closing `epoch` and barrier saga (`deletion` or `source_policy_change`) |
| `commit_barrier` | `epoch`, `slot` | `slot` commits its barrier entry for `epoch` |
| `slot_down` | `slot` | `slot` loses quorum and becomes unavailable |
| `slot_heal` | `slot` | unavailable `slot` heals and regains quorum |
| `join_start` | `mode`, `slot` | late replica starts joining `slot` by `log` or `snapshot` |
| `join_ready` | `slot` | joining replica transitions to `ready` on `slot` |

### Version 2 (`schedules/erasure/<name>.json`, `ErasureVoters.tla`)

```
{
  "version": 2,
  "name": "SwitchIgnoresSuffix",
  "model": "models/erasure/ErasureVoters.tla",
  "config": "SwitchIgnoresSuffix",
  "violates": "SwitchOnlyWithProvenFreeSuffix",
  "constants": {"Voters": ["v1", "v2", "v3"], "EraseModes": ["retire_org"], "MaxLog": 3, "MaxGens": 1, "MaxSnaps": 0, "MaxInstalls": 0},
  "events": [ {"ev": "append_entry", "idx": 2, "kind": "deny_fence", "mode": "retire_org"}, ... ]
}
```

The two committed fixtures (`SwitchIgnoresSuffix.json` and `InstallStaleSnapshotNoWithdraw.json`) are replayed by Task 2.21 against the real multi-voter erasure protocol under `sp-sim`, counting skipped events and asserting header-proven suffix switching and snapshot-install acknowledgement withdrawal.

| event | fields | meaning |
|---|---|---|
| `append_entry` | `idx`, `kind`, `mode` | committed log entry appended at `idx` (`kind`: `match_data`, `keep_data`, `deny_fence`; `mode`: `none`, `retire_org`, `retire_project`, `historical_range`) |
| `replicate` | `idx`, `voter` | `voter` replicates committed entries up to `idx` into its live WAL |
| `apply` | `idx`, `voter` | `voter` durably applies entry `idx` in order |
| `hold_erase` | `voter` | deferred erasure switch transitions `erase_pending -> erase_held` on `voter` due to an unproven/matching suffix |
| `switch_gen` | `cut`, `gen`, `voter` | `voter` seals a filtered snapshot at `cut` and switches to generation `gen` |
| `reclaim` | `gen`, `voter` | `voter` reclaims superseded generation files (after pinned readers close) |
| `voter_ack` | `cut`, `gen`, `inc`, `voter` | `voter` emits its own-files erasure ack for `(inc, gen, cut)` |
| `open_reader` | `voter` | pinned reader opens on `voter` (blocking reclamation of superseded files) |
| `close_reader` | `voter` | pinned reader closes on `voter` |
| `build_snap` | `cut`, `deny_epoch`, `id`, `voter` | `voter` builds snapshot `id` at `cut` in `deny_epoch` |
| `refuse_snap` | `id`, `voter` | `voter` refuses stale pre-erasure snapshot `id` |
| `stage_stale_snap` | `id`, `voter` | stale snapshot `id` directory staged on `voter`'s disk (invalidating any standing ack) |
| `discard_stale_snap` | `voter` | `voter` discards an uncommitted staged stale snapshot directory |
| `install_snap` | `cut`, `id`, `voter` | `voter` installs snapshot `id` at `cut` |
| `voter_down` | `voter` | `voter` crashes / goes offline |
| `voter_up` | `voter` | offline `voter` restarts from durable state |
| `replace_disk` | `new_inc`, `old_inc`, `voter` | offline `voter`'s disk `old_inc` is replaced by fresh empty incarnation `new_inc` |
| `confirm_disk_gone` | `inc`, `voter` | retired offline disk `(voter, inc)` is proven destroyed/gone |
| `ctrl_install_snap` | | control domain installs a snapshot during an erasure era |
| `ctrl_scrub_gen` | `gen` | control domain rebuilds filtered generation `gen` |
| `issue_receipt` | `read_point` | erasure receipt issued at `read_point` |

## Phase 2 exit combined verification run (Task 2.23 Step 1)

Combined `cargo xtask models check` run across all six active models (`wal`, `replica`, `snapshot`, `membership`, `composed`, `erasure`) on a 16-core Linux lab VM (`JDK 21.0.13.1`, `tla2tools.jar` v1.7.4, `workers auto` for `correct` / non-recording configs, `workers 1` for recording counterexamples): **123 / 123 configurations PASS**, **334,198,673 distinct `correct` states exhaustively checked**, **0 invariant violations on `correct`**, **0 surviving mutants**, **100% witnesses reached**, and every exported schedule replayed against the real Rust cores in the simulator with asserted skipped-event counts (`I-rmodel-12`).

| model | spec | configs (pass/total) | `correct` states generated | `correct` distinct states | depth | `correct` time |
|---|---|---:|---:|---:|---:|---:|
| `wal` | `models/wal/WalApplyAck.tla` | 22 / 22 | 663,160,224 | 170,526,110 | 62 | 1,552.1 s |
| `replica` | `models/replica/ThreeVoter.tla` | 27 / 27 | 658,424,069 | 94,166,742 | 47 | 1,848.8 s |
| `snapshot` | `models/replica/SnapshotInstall.tla` | 18 / 18 | 74,830,910 | 15,302,555 | 38 | 94.0 s |
| `membership` | `models/replica/Membership.tla` | 18 / 18 | 41,946,859 | 9,768,360 | 27 | 71.0 s |
| `composed` | `models/composed/TwoSlotControl.tla` | 21 / 21 | 141,569,263 | 31,808,960 | 30 | 205.7 s |
| `erasure` | `models/erasure/ErasureVoters.tla` | 17 / 17 | 65,714,665 | 12,625,946 | 49 | 275.5 s |
| **Total** | **6 models** | **123 / 123** | **1,645,645,990** | **334,198,673** | — | **4,047.1 s** |

## Adding a model

`xtask/src/models.rs` drives a pinned list of all six models (`MODELS`: `wal` for `models/wal/WalApplyAck.tla`, `replica` for `models/replica/ThreeVoter.tla`, `snapshot` for `models/replica/SnapshotInstall.tla`, `membership` for `models/replica/Membership.tla`, `composed` for `models/composed/TwoSlotControl.tla` and `erasure` for `models/erasure/ErasureVoters.tla`). A future phase model adds its directory, cites an obligation row above every invariant (`\* obligation: <ID>`), states the expectation of each configuration in the first comment lines of its `.cfg`, appends its `ModelSpec` and pinned matrix to `MODELS` in `xtask/src/models.rs`, and records its bounds and TLC figures here.
