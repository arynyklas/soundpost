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

### Bounds and results

Recorded by `cargo xtask models check` on a lab build VM (16 cores, TLC 2.19 on Temurin 21.0.13.1, tools jar v1.7.4), model files of the commit that last changed them.

`correct`: 3 batches (symmetry-reduced), at most 3 log entries, one frame per WAL segment (`SegSize = 1`, so every frame past the first rotates), at most 2 crashes, 1 failed disk operation, 1 media damage and 1 generation switch (`MaxCrashes = 2`, `MaxFails = 1`, `MaxDamage = 1`, `MaxSwitches = 1`; the three damage targets on). The mutants run with 2 batches, 2 entries and 1 crash, other bounds as `correct`, and stop at their first violation; each witness uses the least bounds that reach its step and stops at it.

| configuration | verdict | states generated | distinct states | depth | time (workers) |
|---|---|---|---|---|---|
| `correct` | no violation | 182,805,184 | 44,177,463 | 49 | 287.3 s (14 workers; 294 to 379 s in other runs) |
| `early_ack` | `NoReleaseBeforeSync` violated | 53,223 | 52,278 | 8 | 2.4 s (1) |
| `apply_before_sync` | `ReleasedIsDurable` violated | 4,381 | 4,377 | 6 | 1.1 s (1) |
| `tail_as_torn` | `RecoveryNeverDropsAProvenDurableFrame` violated | 10,642 | 10,638 | 8 | 1.5 s (1) |
| `tail_as_torn_slot` | `RecoveryNeverDropsAProvenDurableFrame` violated | 503 | 503 | 4 | 1.0 s (1) |
| `ignore_older_bad_slot` | `RecoveryNeverDropsAProvenDurableFrame` violated | 503 | 503 | 4 | 0.9 s (1) |
| `serve_before_current_synced` | `OnlyCurrentGenerationServed` violated | 1,686 | 1,686 | 5 | 1.1 s (1) |
| `root_not_synced` | `OnlyCurrentGenerationServed` violated | 20,210 | 20,210 | 7 | 1.6 s (1) |
| `reach_release_after_live_sync` | `Unreachable_ReleaseAfterLiveSync` violated | 16 | 10 | 10 | 0.9 s (1) |
| `reach_release_after_recovery_proof` | `Unreachable_ReleaseAfterRecoveryProof` violated | 116 | 78 | 11 | 0.9 s (1) |
| `reach_replay_after_crash` | `Unreachable_ReplayAfterCrash` violated | 56 | 34 | 10 | 1.0 s (1) |
| `reach_recovery_truncates_tail` | `Unreachable_RecoveryTruncatesTail` violated | 44 | 20 | 5 | 0.9 s (1) |
| `reach_slot_reuse` | `Unreachable_SlotReuse` violated | 10,493 | 2,385 | 17 | 1.2 s (1) |
| `reach_generation_switch_completes` | `Unreachable_GenerationSwitchCompletes` violated | 15 | 11 | 6 | 0.9 s (1) |
| `reach_recovery_on_new_generation` | `Unreachable_RecoveryOnNewGeneration` violated | 488 | 346 | 7 | 1.0 s (1) |
| `reach_refusal_after_damage` | `Unreachable_RefusalAfterDamage` violated | 48 | 24 | 4 | 0.9 s (1) |
| `reach_recovery_proof_after_failed_frontier_write` | `Unreachable_RecoveryProofAfterFailedFrontierWrite` violated | 237 | 237 | 7 | 1.0 s (1) |
| `reach_recovery_proof_after_failed_frontier_sync` | `Unreachable_RecoveryProofAfterFailedFrontierSync` violated | 518 | 516 | 8 | 1.0 s (1) |
| `reach_live_certify_then_damage` | `Unreachable_LiveCertifiedFrameDamagedIsCorrupt` violated | 1,270 | 1,251 | 9 | 1.1 s (1) |

The exhaustive search covers every interleaving within these bounds; it is not a proof for larger ones. State count is not coverage: the witnesses above are the coverage evidence, and the cases still out of the envelope are listed under "Not modelled".

### Running

On a lab VM (no network, nothing is installed; [docs/support/rust-toolchain.md](../docs/support/rust-toolchain.md) says where the JDK and the jar live and pins their sha256):

```
cargo xtask models check [--build-digest <64 lowercase hex>]   # the whole pinned matrix
cargo xtask models check --mutants                             # the mutants and witnesses only (a partial run, no gate evidence)
cargo xtask models check --only early_ack,correct
cargo xtask models export early_ack                            # models/schedules/early_ack.json from the recorded trace
```

`check` parses every `.cfg` by TLC's own grammar (keywords with their arguments, comments and layout aside), so an indented, same-line or continued keyword is seen and refused like any other; it runs TLC once per configuration (always with one worker for a mutant or a witness, whatever `--workers` says, because only the one-worker breadth-first search returns the same shortest counterexample run to run and the committed schedules are compared with it; `correct` uses the workers asked for, all cores by default), judges each run (a pass needs exit status 0, terminal statistics and, for `correct`, at least a million distinct states; a violation needs TLC's violation status, a counterexample of at least two states and, where the schedule is recorded, a `sched` that reads back; any other error line is a failure), and writes `target/models/result.json` (the bounds, states, depth, time and exit status of every configuration, the sha256 of the specification, of each configuration, of each TLC output and of the jar, the build digest, whether the run is complete) and the full output of every run as `target/models/<config>.out.txt`. It exits non-zero when an expectation is not met, when the matrix is not the pinned one, when a required schedule (`early_ack`, `tail_as_torn`, `reach_live_certify_then_damage`) is missing or no longer the counterexample of its configuration, or when the tools are not the pinned ones. The gate's `model` runner treats the record as an index only: it needs a complete record bound to the gate's build digest, made of the files as they are now (exactly the pinned matrix), and it derives every verdict again from the recorded outputs (sha256 checked) and exit statuses with the same judgement, never from a recorded `ok`; the required schedules must be the recorded counterexamples; the invariant must be in `correct`'s list (a cited `Unreachable_*` property is credited by the `reach_*` configuration that violated it).

## Schedules (`schedules/<name>.json`)

A counterexample of a mutant, reduced to the events the outside world decides. `sp-sim` drives them against the real cores (Task 1.4 `WalCore` replays `tail_as_torn.json`; Task 1.6 `GroupCore` replays `early_ack.json`): the cores' own steps (commit advance, apply, publish, release check) are derived by the core and are not in the file.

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

Fields are exactly those listed and typed by the file kind; `xtask` validates a fixture on export and in its tests (`validate_schedule`).

## Adding a model

`xtask/src/models.rs` knows one model, `models/wal/WalApplyAck.tla`. A second model (Phase 2: three-voter commit, snapshot install, membership, erasure across voters) adds its directory, cites an obligation row above every invariant (`\* obligation: <ID>`), states the expectation of each configuration in the first comment lines of its `.cfg`, pins its matrix next to `REQUIRED`, and extends `models.rs` to run and judge it.
