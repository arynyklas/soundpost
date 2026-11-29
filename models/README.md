<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# TLA+ models

Protocols the Go build got wrong are modelled here before their Rust code (decisions D109 to D111). A model is evidence of the kind `model` of the [obligation ledger](../docs/obligations/README.md): each invariant cites its row in a `\* obligation:` comment, and the phase gate (`cargo xtask obligations run --phase N`) accepts it only through the record of `cargo xtask models check`.

Nothing here runs on the owner's Windows PC: TLC runs on a lab build VM with the pinned tools (below).

## `wal/WalApplyAck.tla`: the single-voter write path (Task 0.10)

One write domain with one voter: one group's WAL, its two-slot frontier file, the metadata store, `CURRENT` and the generation switch.

**Milestones** (one action each, in the order the core derives them; plan Global Constraints "Durability", Task 1.6): `Propose` → `WriteFrame` (frames written) → `SyncFrames` (frames synced) → `WriteFrontier` (a frontier slot written, once the directory entry of every segment up to the named frame is durable) → `SyncFrontier` (the frontier synced: the batch is *certified*) → `CommitAdvance` (single voter: what is certified is committed) → `ApplyCommit` (the metadata transaction holding the applied cut and the receipt is durable) → `PublishView` → `Release` (the release check and the reply are one step; `Replay` answers a retried batch from its receipt). `CreateSeg`/`SyncSegDir` rotate the WAL; `SwitchStage`, `SwitchSyncFiles`, `SwitchSyncDirs`, `SwitchRename`, `SwitchDirSync` replace the generation (flush, erasure): stage a complete generation, sync its files and its directory entries, compare-and-swap `CURRENT`, sync its directory, and only then move the readers.

**Faults.** `Crash` may come at any point (even between a write and its sync). The disk follows the `SimDisk` rules (`docs/obligations/infrastructure.md` I-sim-1 to I-sim-3, I-sim-12): every object is a sector with a synced version, a latest write and the unsynced versions; a crash leaves each sector in its synced version or any unsynced one, independently, and a sector write is atomic. A file creation, rename or the `CURRENT` replacement is such a sector too, undone by a crash until its parent directory is synced. Every disk operation can fail (a failed write may or may not have landed; a failed sync leaves the data in any crash state; the store latches `failed` and only a crash and reopen recovers; a failed metadata commit is durable or not). `Damage` is media damage to a durable frame or frontier slot: permanent, it turns the sector into `Bad`.

**Recovery** (`Reopen`, the proven-prefix rule of the plan): both slots must validate, else `Corrupt` (no fallback to the older slot); the slot with the higher sequence is the proven prefix; every frame inside it must validate and the last must match the frame checksum the slot names, else `Corrupt`; frames beyond the prefix are truncated; an applied cut beyond the prefix is `Corrupt`; the generation `CURRENT` names must exist. What recovery proves durable is certified from then on.

**Not modelled** (stated, not hidden): replication (Phase 2 models the three-voter commit, snapshot install and erasure across voters); the term, the hard state and entry kinds (a frame is a batch at an index; the hard state rides on the frontier record and adds no new ordering); several frames per sector or per batch; byte-level frame checksums (a frame is valid or `Bad`); the redb internals (the metadata commit is one atomic durable step, or an unknown outcome on failure); the release check's scope and deny-epoch test (it is the same owner step as the reply, so it adds no state); a concurrent second switcher (the compare-and-swap guard is modelled, the race is not); a switch with writes in flight (the model switches at a quiescent cut: the generation switch waits).

### Invariants

Each invariant cites its row; `correct` checks all of them. `NoReleaseBeforeSync`, `NoReleaseBeforeApplyCut` look at the milestones reached at the release step (`rel`), the others at every state, including those after a recovery.

| invariant | row | statement |
|---|---|---|
| `NoReleaseBeforeSync` | I-model-1, I-model-7 | when a batch is released its frontier sync had completed (its index is inside the certified history) |
| `NoReleaseBeforeApplyCut` | I-model-2 | when a batch is released the apply cut covering it was committed in metadata |
| `ReleasedIsDurable` | I-model-3, I-model-7 | after any crash a serving store holds every released batch at its cursor; a store that refuses service (`Corrupt`) has seen media damage |
| `RecoveryNeverDropsAProvenDurableFrame` | I-model-4, I-model-7 | a serving store's log extends every certified prefix; `Corrupt` only after media damage |
| `ReceiptStable` | I-model-5 | the receipt a batch was answered with is the durable receipt, and its cursor is the batch's position in the log |
| `OnlyCurrentGenerationServed` | I-model-6, I-model-7 | the served generation is the one the durable `CURRENT` names (never one whose `CURRENT` replacement is not durable), never older than one served before, and its directory exists |
| `ScheduleExogenousOnly` | I-model-8 | the recorded schedule holds exogenous events only |

### Configurations

The first comment lines of a `.cfg` state its expectation (`\* expect: pass` or `\* expect: violates <Invariant>`); `cargo xtask models check` fails when TLC reports otherwise. A mutant enables exactly one wrong transition (a constant of the specification), records the schedule and lists only the invariant it must violate.

| configuration | wrong transition | must violate |
|---|---|---|
| `correct` | none | nothing (all invariants hold within the bounds below) |
| `early_ack` | the core treats the prefix as certified when the frames are synced, before the frontier is, so commit, apply, publish and release follow | `NoReleaseBeforeSync` |
| `apply_before_sync` | the apply cut is committed to metadata for written, not certified, frames | `ReleasedIsDurable` |
| `tail_as_torn` | recovery applies the torn-tail rule inside the certified prefix: it truncates at the first failing frame (media damage to a frame) | `RecoveryNeverDropsAProvenDurableFrame` |
| `tail_as_torn_slot` | the same rule for the slot: recovery falls back to the older frontier slot when the newer fails its checksum (media damage to a slot) | `RecoveryNeverDropsAProvenDurableFrame` |
| `serve_before_current_synced` | readers move to the new generation when `CURRENT` is replaced, before its directory is synced | `OnlyCurrentGenerationServed` |

`tail_as_torn_slot` and `serve_before_current_synced` go beyond the three mutants of the plan: the first is the second form of "tail as torn" (the plan's "or falls back to the older slot"), the second keeps `OnlyCurrentGenerationServed` from being vacuous.

### Bounds and results

Recorded by `cargo xtask models check` on a lab build VM (16 cores, TLC 2.19 on Temurin 21.0.13.1, tools jar v1.7.4), model files of the commit that added them.

`correct`: 3 batches (symmetry-reduced), at most 3 log entries, one frame per WAL segment (`SegSize = 1`, so every frame past the first rotates), at most 2 crashes, 1 failed disk operation, 1 media damage and 1 generation switch (`MaxCrashes = 2`, `MaxFails = 1`, `MaxDamage = 1`, `MaxSwitches = 1`; both damage targets on). The mutants run with 2 batches, 2 entries and 1 crash, other bounds as `correct`, and stop at their first violation.

| configuration | verdict | states generated | distinct states | depth | time (workers) |
|---|---|---|---|---|---|
| `correct` | no violation | 40,779,828 | 9,273,710 | 52 | 68.1 s (auto, 16 cores) |
| `early_ack` | `NoReleaseBeforeSync` violated | 26,879 | 26,224 | 8 | 1.5 s (1) |
| `apply_before_sync` | `ReleasedIsDurable` violated | 1,767 | 1,763 | 6 | 1.0 s (1) |
| `tail_as_torn` | `RecoveryNeverDropsAProvenDurableFrame` violated | 40,116 | 40,062 | 9 | 2.0 s (1) |
| `tail_as_torn_slot` | `RecoveryNeverDropsAProvenDurableFrame` violated | 118,742 | 118,675 | 9 | 3.2 s (1) |
| `serve_before_current_synced` | `OnlyCurrentGenerationServed` violated | 624 | 624 | 5 | 0.9 s (1) |

The exhaustive search covers every interleaving within these bounds; it is not a proof for larger ones. A first run of `correct` found a real gap of the model (a frontier write that failed but landed, found valid by recovery, certifies its frames: a release after the reopen was reported as early); `Reopen` now extends the certified history with what recovery proves durable.

### Running

On a lab VM (no network, nothing is installed; [docs/support/rust-toolchain.md](../docs/support/rust-toolchain.md) says where the JDK and the jar live and pins their sha256):

```
cargo xtask models check [--build-digest <64 lowercase hex>]   # every configuration
cargo xtask models check --mutants                             # only the mutants (a partial run, no gate evidence)
cargo xtask models check --only early_ack,correct
cargo xtask models export early_ack                            # models/schedules/early_ack.json from the recorded trace
```

`check` runs TLC once per configuration (one worker for a mutant, so that its trace repeats; all cores for `correct`), compares each verdict with the expectation, and writes `target/models/result.json` (the bounds, states, depth and time of every configuration, the sha256 of the specification, of each configuration and of the jar, the build digest, whether the run is complete) and `target/models/<config>.trace.txt` for each violation. It exits non-zero when an expectation is not met, when a committed schedule is no longer the counterexample of its mutant, or when the tools are not the pinned ones. The gate's `model` runner credits an invariant only for a complete record bound to the gate's build digest, made of the files as they are now, with every expectation met and the invariant in `correct`'s list.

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

The run starts from a freshly created domain: generation 0, an empty WAL with one segment, both frontier slots written and synced (sequence 0 and 1, index 0), empty metadata, `CURRENT` naming generation 0. Events are applied in order; an event whose operation the core has not issued (a completion it did not ask for) is skipped and counted: the file says which outside events happened, the core decides what it does about them.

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
| `stage_write`, `stage_files_sync`, `stage_dirs_sync` | `gen`, (`ok`) | generation `gen` is staged; its files, then its directory entries, are synced |
| `current_rename`, `current_dir_sync` | `gen`, `ok` | `CURRENT` is replaced by `gen` (a rename); its directory sync completes |
| `damage` | `file` (`wal` or `frontier`), `gen`, `n` | media damage: the sector (`n` is the log index of a frame, or the slot number) fails its checksum from now on |
| `crash` | `survive` | power loss; for every sector that had unsynced versions, `survive` lists the one it keeps: `{"sector": {"file", "gen", "n"}, "version": <content>, "kept": "synced" or "unsynced"}`; `file` is `wal`, `frontier`, `segment` (the directory entry of segment `n`), `generation` (of generation `gen`) or `current` (the content is the generation `CURRENT` names); a sector not listed keeps its synced version |
| `reopen` | | the process restarts and recovers |

Fields are exactly those listed; `xtask` validates a fixture on export and in its tests (`validate_schedule`).

## Adding a model

`xtask/src/models.rs` knows one model, `models/wal/WalApplyAck.tla`. A second model (Phase 2: three-voter commit, snapshot install, membership, erasure across voters) adds its directory, cites an obligation row above every invariant (`\* obligation: <ID>`), states the expectation of each configuration in the first comment lines of its `.cfg`, and extends `models.rs` to run and judge it.
