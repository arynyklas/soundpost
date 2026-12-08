------------------------ MODULE ErasureVoters ------------------------
\* Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0
\*
\* Per-voter physical erasure across a three-voter group and the control domain
\* (Task 2.7; docs/superpowers/plans/2026-11-29-rust-rewrite-phase2.md, D112):
\*   - Scoped to `retire_org`, `retire_project` and `historical_range` (entity
\*     mode is Phase 5, O110-20). Keyed by `(opId, covEpoch)`.
\*   - Starts with a pre-existing committed, replicated and applied matching
\*     entry at index 1 on every voter (`vLiveWalMatch = TRUE`, `vSnapMatch =
\*     TRUE`, historical receipt `{1}`, logically visible `{1}`).
\*   - Logical erasure (deny fence `f`) takes effect at ordered apply on each
\*     voter without waiting for physical cleanup (`LogicalDenyNeverWaits`).
\*     Entries matching the predicate ordered after `f` are rejected at apply
\*     (no row materialized), yet their WAL payload bytes remain in the physical
\*     erasure proof.
\*   - Each voter erases its own files: picks local cut `c <= applied` above
\*     every applied matching entry, seals a filtered snapshot at `c` (preserving
\*     historical receipts and retained rows), carries suffix `(c, last]` into
\*     the next WAL generation ONLY if every suffix entry is proven free of the
\*     predicate by its pinned header (otherwise defers `erase_pending ->
\*     erase_held` without blocking admission), waits for pinned readers to
\*     close, reclaims superseded generation files (and any staged stale
\*     snapshot directory), and only then emits an ack bound to
\*     `(incarnation, generation, cut, installCnt)`.
\*   - Snapshot install is local: pre-erasure snapshots arriving after `f` are
\*     refused; installing a valid snapshot withdraws any standing ack, bumps
\*     `installCnt` and triggers a fresh local erasure pass. A delayed
\*     pre-fence proposal landing in WAL or a staged stale snapshot invalidates
\*     the standing ack before receipt issuance.
\*   - Disk replacement allocates a fresh incarnation that inherits nothing;
\*     the coverage set keeps retired offline disks until proven gone or acked,
\*     so removing a live offline disk from membership never lets a receipt pass.
\*   - Control domain rebuilds a filtered generation after an install in an
\*     erasure era (`ControlScrubAfterInstall`).
\*   - Receipt issuance re-validates every current voter's ack against its
\*     current `(incarnation, generation, cut, installCnt)`, checks every
\*     retired disk in the coverage set and control scrub status, and states its
\*     read point.
\*
\* `Record` keeps `sched`, the sequence of exogenous version-2 erasure events:
\*   append_entry, replicate, apply, hold_erase, switch_gen, reclaim,
\*   voter_ack, open_reader, close_reader, build_snap, refuse_snap,
\*   stage_stale_snap, discard_stale_snap, install_snap, voter_down, voter_up,
\*   replace_disk, confirm_disk_gone, ctrl_install_snap, ctrl_scrub_gen,
\*   issue_receipt.

EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Voters,                         \* 3 voters (e.g. {v1, v2, v3})
    EraseModes,                     \* {retire_org, retire_project, historical_range} in correct
    MaxLog,                         \* max committed log entries (index 1 is initial matching data)
    MaxGens,                        \* max live file generation number per voter
    MaxSnaps,                       \* max snapshots built
    MaxInstalls,                    \* max data-voter snapshot installs
    MaxDowns,                       \* max voter crash/offline events
    MaxReplacements,                \* max disk replacement events
    MaxReaders,                     \* max pinned reader opens
    MaxCtrlInstalls,                \* max control-domain snapshot installs in erasure era
    MaxStaleStages,                 \* max stale-snapshot staging events
    MaxFaults,                      \* total combined faults (downs + replacements + readers + ctrlInstalls + staleStages)
    \* Negative mutation switches (each enables exactly one wrong transition; all FALSE in `correct`):
    SwitchIgnoresSuffix,
    SwitchWithoutWaiting,
    AckBeforeReclaim,
    InstallStaleSnapshotNoWithdraw,
    AckSurvivesDiskReplacement,
    SnapshotBuiltUnfiltered,
    ReceiptBeforeAllAcks,
    ReceiptWithoutReadPoint,
    LogicalDenyWaitsForPhysical,
    Record                          \* keep exogenous schedule in `sched`

ASSUME /\ Cardinality(Voters) = 3
       /\ EraseModes # {}
       /\ Cardinality(EraseModes) \in {1, 3}
       /\ Voters \cap EraseModes = {}
       /\ MaxLog \in 2..5
       /\ MaxGens \in 1..4
       /\ MaxSnaps \in 0..3
       /\ MaxInstalls \in 0..3
       /\ \A c \in {MaxDowns, MaxReplacements, MaxReaders, MaxCtrlInstalls, MaxStaleStages} :
            c \in 0..2
       /\ MaxFaults \in 0..6
       /\ \A f \in {SwitchIgnoresSuffix, SwitchWithoutWaiting, AckBeforeReclaim,
                    InstallStaleSnapshotNoWithdraw, AckSurvivesDiskReplacement,
                    SnapshotBuiltUnfiltered, ReceiptBeforeAllAcks,
                    ReceiptWithoutReadPoint, LogicalDenyWaitsForPhysical, Record} :
            f \in BOOLEAN

\* ----------------------------------------------------------------------------------------------------------------
\* Constants and Pure Helpers

FullSymmetry ==
    { [x \in Voters \cup EraseModes |-> IF x \in Voters THEN p[x] ELSE q[x]] :
        p \in Permutations(Voters), q \in Permutations(EraseModes) }
EntryKinds == {"match_data", "keep_data", "deny_fence"}
EraseStates == {"none", "pending", "held", "switched", "reclaimed"}
AllModes == {"none"} \cup EraseModes

InitialMatchEntry ==
    [kind |-> "match_data", matches |-> TRUE, hdrMatches |-> TRUE, opId |-> 0, mode |-> "none"]

NoAck ==
    [present |-> FALSE, voter |-> "none", inc |-> 0, gen |-> 0, cut |-> 0,
     installCnt |-> 0, opId |-> 0, covEpoch |-> 0]

EmptyReceipt ==
    [issued |-> FALSE, hasReadPoint |-> FALSE, readPoint |-> 0,
     opId |-> 0, covEpoch |-> 0, allCoveredAtIssue |-> FALSE,
     ctrlScrubbedAtIssue |-> FALSE, covAtIssue |-> {},
     ackedAtIssue |-> {}, goneAtIssue |-> {}]

Max(a, b) == IF a >= b THEN a ELSE b

\* ----------------------------------------------------------------------------------------------------------------
\* State Variables

VARIABLES
    \* Replicated committed log and erasure operation identity
    log,                            \* Seq([kind, matches, hdrMatches, opId, mode])
    commitIdx,                      \* 1..MaxLog: committed prefix (atomic quorum log)
    denyFenceIdx,                   \* 0..MaxLog: log index of committed deny_fence (0 if none)
    opId,                           \* 0..1: erasure operation / fence ID
    covEpoch,                       \* 0..1: coverage epoch
    eraseMode,                      \* "none" | "retire_org" | "retire_project" | "historical_range"
    \* Per-voter durable & volatile state
    vUp,                            \* [Voters -> BOOLEAN]
    vInc,                           \* [Voters -> 1..(1 + MaxReplacements)]: durable disk incarnation
    vGen,                           \* [Voters -> 0..MaxGens]: live file generation
    vInstallCnt,                    \* [Voters -> 0..MaxInstalls]: monotonic snapshot install counter
    vBase,                          \* [Voters -> 0..MaxLog]: live WAL base index
    vLast,                          \* [Voters -> 0..MaxLog]: live WAL last index
    vApplied,                       \* [Voters -> 0..MaxLog]: durable applied cut
    vDenyApplied,                   \* [Voters -> 0..1]: whether deny fence applied on voter
    \* Per-voter file/byte holders and storage state
    vLiveWalMatch,                  \* [Voters -> BOOLEAN]: live WAL holds matching bytes
    vSnapMatch,                     \* [Voters -> BOOLEAN]: live snapshot/sealed segments hold matching bytes
    vOldGenMatch,                   \* [Voters -> BOOLEAN]: superseded generation files on disk hold matching bytes
    vStagedSnapMatch,               \* [Voters -> BOOLEAN]: staged snapshot dir on disk holds matching bytes
    vReaders,                       \* [Voters -> BOOLEAN]: pinned reader holding old generation open
    vReceipts,                      \* [Voters -> SUBSET (1..MaxLog)]: receipts stored on voter
    vRetained,                      \* [Voters -> SUBSET (1..MaxLog)]: retained non-matching rows stored on voter
    vSnapReceipts,                  \* [Voters -> SUBSET (1..MaxLog)]: receipts sealed in live snapshot at vBase
    vSnapRetained,                  \* [Voters -> SUBSET (1..MaxLog)]: retained rows sealed in live snapshot at vBase
    vLogicalVisible,                \* [Voters -> SUBSET (1..MaxLog)]: rows logically visible to reads
    \* Per-voter local erasure state machine
    vEraseState,                    \* [Voters -> EraseStates]
    vCutAtSwitch,                   \* [Voters -> 0..MaxLog]: cut chosen at last local erasure switch
    vLocalDebt,                     \* [Voters -> BOOLEAN]: durable local erasure debt (O35-2)
    \* Acknowledgements, coverage set, retired disks and receipt
    acks,                           \* [Voters -> ack record]: standing ack per voter
    covSet,                         \* SUBSET [v: Voters, inc: 1..(1 + MaxReplacements)]
    retiredDisks,                   \* SUBSET [v: Voters, inc: 1..(1 + MaxReplacements)]
    provenGoneDisks,                \* SUBSET [v: Voters, inc: 1..(1 + MaxReplacements)]
    diskAcks,                       \* SUBSET [v: Voters, inc: 1..(1 + MaxReplacements)]
    receipt,                        \* receipt record
    \* Snapshots in flight
    snaps,                          \* SUBSET [id, cut, denyEpoch, hasMatch, receipts, retained]
    staleSnapRefused,               \* BOOLEAN: a pre-erasure snapshot was refused after deny_fence
    \* Control domain erasure state (O41-1)
    ctrlEra,                        \* 0..1: 1 once erasure operation active
    ctrlGen,                        \* 0..(1 + MaxCtrlInstalls): control domain file generation
    ctrlInstallPendingScrub,        \* BOOLEAN: TRUE after control install in erasure era until filtered rebuild
    ctrlHasErasedScope,             \* BOOLEAN: TRUE while control domain files still carry erased scope
    ctrlAcked,                      \* BOOLEAN: control domain scrubbed in current era
    \* Resource/fault counters
    snapsBuilt,
    installs,
    downs,
    replacements,
    readersOpened,
    ctrlInstalls,
    staleStages,
    \* Ghost / safety & witness observers
    selfReclaimedDisks,             \* SUBSET [v: Voters, inc: 1..(1 + MaxReplacements)]
    vOwnReclaimedInc,               \* [Voters -> 0..(1 + MaxReplacements)]
    vOwnReclaimedGen,               \* [Voters -> 0..MaxGens]
    vOwnReclaimedInstallCnt,        \* [Voters -> 0..MaxInstalls]
    vEverAcked,                     \* [Voters -> BOOLEAN]
    vEverHeld,                      \* [Voters -> BOOLEAN]
    everPinnedReader,               \* BOOLEAN: a pinned reader held old generation open during switch
    everDownDuringErase,            \* BOOLEAN: a voter went down during erasure
    switchedWithDirtySuffix,        \* BOOLEAN: a voter switched carrying a matching suffix
    truncatedCommitted,             \* BOOLEAN: a voter truncated committed suffix on switch
    reintroducedAfterAck,           \* BOOLEAN: matching bytes reintroduced by snapshot after ack
    ackSurvivedInstall,             \* BOOLEAN
    ackInheritedAcrossReplace,      \* BOOLEAN
    ackWithdrawnByInstall,          \* BOOLEAN
    ctrlEverInstalledInEra,         \* BOOLEAN
    \* Exogenous schedule
    sched

logVars   == <<log, commitIdx, denyFenceIdx, opId, covEpoch, eraseMode>>
voterVars == <<vUp, vInc, vGen, vInstallCnt, vBase, vLast, vApplied, vDenyApplied>>
fileVars  == <<vLiveWalMatch, vSnapMatch, vOldGenMatch, vStagedSnapMatch, vReaders,
               vReceipts, vRetained, vSnapReceipts, vSnapRetained, vLogicalVisible,
               vEraseState, vCutAtSwitch, vLocalDebt>>
ackVars   == <<acks, covSet, retiredDisks, provenGoneDisks, diskAcks, receipt>>
snapVars  == <<snaps, staleSnapRefused>>
ctrlVars  == <<ctrlEra, ctrlGen, ctrlInstallPendingScrub, ctrlHasErasedScope, ctrlAcked>>
ctrVars   == <<snapsBuilt, installs, downs, replacements, readersOpened, ctrlInstalls, staleStages>>
ghostVars == <<selfReclaimedDisks, vOwnReclaimedInc, vOwnReclaimedGen, vOwnReclaimedInstallCnt,
               vEverAcked, vEverHeld, everPinnedReader, everDownDuringErase,
               switchedWithDirtySuffix, truncatedCommitted, reintroducedAfterAck,
               ackSurvivedInstall, ackInheritedAcrossReplace, ackWithdrawnByInstall,
               ctrlEverInstalledInEra>>
vars      == <<logVars, voterVars, fileVars, ackVars, snapVars, ctrlVars, ctrVars, ghostVars, sched>>

\* ----------------------------------------------------------------------------------------------------------------
\* Helper Predicates

TotalFaults == downs + readersOpened + ctrlInstalls + staleStages

Sched(e) == IF Record THEN Append(sched, e) ELSE sched

DeniedAtApply(i) ==
    /\ i \in 1..Len(log)
    /\ log[i].kind = "match_data"
    /\ denyFenceIdx > 0
    /\ i > denyFenceIdx

SuffixHasMatch(v, c) ==
    \E i \in (c + 1)..vLast[v] : log[i].hdrMatches

VoterHoldsMatchingByte(v) ==
    vLiveWalMatch[v] \/ vSnapMatch[v] \/ vOldGenMatch[v] \/ vStagedSnapMatch[v]

VoterAckValid(v) ==
    /\ acks[v].present
    /\ acks[v].voter = v
    /\ acks[v].inc = vInc[v]
    /\ acks[v].gen = vGen[v]
    /\ acks[v].installCnt = vInstallCnt[v]
    /\ acks[v].opId = opId
    /\ acks[v].covEpoch = covEpoch
    /\ acks[v].cut >= denyFenceIdx
    /\ acks[v].cut <= vApplied[v]
    /\ ~vStagedSnapMatch[v]
    /\ ~vLiveWalMatch[v]

RetiredDiskCovered(d) ==
    (d \in provenGoneDisks) \/ (d \in diskAcks)

\* ----------------------------------------------------------------------------------------------------------------
\* Initial State: pre-existing committed & applied matching data at index 1 on all 3 voters

Init ==
    /\ log = <<InitialMatchEntry>>
    /\ commitIdx = 1
    /\ denyFenceIdx = 0
    /\ opId = 0
    /\ covEpoch = 0
    /\ eraseMode = "none"
    /\ vUp = [v \in Voters |-> TRUE]
    /\ vInc = [v \in Voters |-> 1]
    /\ vGen = [v \in Voters |-> 0]
    /\ vInstallCnt = [v \in Voters |-> 0]
    /\ vBase = [v \in Voters |-> 0]
    /\ vLast = [v \in Voters |-> 1]
    /\ vApplied = [v \in Voters |-> 1]
    /\ vDenyApplied = [v \in Voters |-> 0]
    /\ vLiveWalMatch = [v \in Voters |-> TRUE]
    /\ vSnapMatch = [v \in Voters |-> TRUE]
    /\ vOldGenMatch = [v \in Voters |-> FALSE]
    /\ vStagedSnapMatch = [v \in Voters |-> FALSE]
    /\ vReaders = [v \in Voters |-> FALSE]
    /\ vReceipts = [v \in Voters |-> {1}]
    /\ vRetained = [v \in Voters |-> {}]
    /\ vSnapReceipts = [v \in Voters |-> {}]
    /\ vSnapRetained = [v \in Voters |-> {}]
    /\ vLogicalVisible = [v \in Voters |-> {1}]
    /\ vEraseState = [v \in Voters |-> "none"]
    /\ vCutAtSwitch = [v \in Voters |-> 0]
    /\ vLocalDebt = [v \in Voters |-> FALSE]
    /\ acks = [v \in Voters |-> NoAck]
    /\ covSet = {}
    /\ retiredDisks = {}
    /\ provenGoneDisks = {}
    /\ diskAcks = {}
    /\ receipt = EmptyReceipt
    /\ snaps = {}
    /\ staleSnapRefused = FALSE
    /\ ctrlEra = 0
    /\ ctrlGen = 0
    /\ ctrlInstallPendingScrub = FALSE
    /\ ctrlHasErasedScope = FALSE
    /\ ctrlAcked = FALSE
    /\ snapsBuilt = 0
    /\ installs = 0
    /\ downs = 0
    /\ replacements = 0
    /\ readersOpened = 0
    /\ ctrlInstalls = 0
    /\ staleStages = 0
    /\ selfReclaimedDisks = {}
    /\ vOwnReclaimedInc = [v \in Voters |-> 0]
    /\ vOwnReclaimedGen = [v \in Voters |-> 0]
    /\ vOwnReclaimedInstallCnt = [v \in Voters |-> 0]
    /\ vEverAcked = [v \in Voters |-> FALSE]
    /\ vEverHeld = [v \in Voters |-> FALSE]
    /\ everPinnedReader = FALSE
    /\ everDownDuringErase = FALSE
    /\ switchedWithDirtySuffix = FALSE
    /\ truncatedCommitted = FALSE
    /\ reintroducedAfterAck = FALSE
    /\ ackSurvivedInstall = FALSE
    /\ ackInheritedAcrossReplace = FALSE
    /\ ackWithdrawnByInstall = FALSE
    /\ ctrlEverInstalledInEra = FALSE
    /\ sched = <<>>

\* ----------------------------------------------------------------------------------------------------------------
\* Actions: Committed Log, Replication and Ordered Apply

\* Append a committed data entry (matching or non-matching) to the group log.
\* Index 1 already holds pre-fence matching data; `match_data` appended after
\* `deny_fence` models delayed pre-fence proposals whose payload bytes still land
\* in the WAL even though ordered apply rejects them. Reserve one slot for
\* `deny_fence` if it has not yet committed.
AppendDataEntry(kind) ==
    /\ kind \in {"match_data", "keep_data"}
    /\ kind = "match_data" => denyFenceIdx > 0
    /\ IF denyFenceIdx = 0 THEN Len(log) < MaxLog - 1 ELSE Len(log) < MaxLog
    /\ Cardinality({v \in Voters : vUp[v]}) >= 2
    /\ LET idx == Len(log) + 1
           isMatch == (kind = "match_data")
           entry == [kind |-> kind, matches |-> isMatch, hdrMatches |-> isMatch,
                     opId |-> 0, mode |-> "none"]
       IN
       /\ log' = Append(log, entry)
       /\ commitIdx' = idx
       /\ sched' = Sched([ev |-> "append_entry", idx |-> idx, kind |-> kind, mode |-> "none"])
    /\ UNCHANGED <<denyFenceIdx, opId, covEpoch, eraseMode,
                   voterVars, fileVars, ackVars, snapVars, ctrlVars, ctrVars, ghostVars>>

\* Commit the logical erasure deny fence `f` keyed by `(opId = 1, covEpoch = 1)`
\* for one of the Phase 2 modes (`retire_org`, `retire_project`, `historical_range`).
CommitDenyFence(mode) ==
    /\ mode \in EraseModes
    /\ denyFenceIdx = 0
    /\ Len(log) < MaxLog
    /\ Cardinality({v \in Voters : vUp[v]}) >= 2
    /\ LET idx == Len(log) + 1
           entry == [kind |-> "deny_fence", matches |-> FALSE, hdrMatches |-> FALSE,
                     opId |-> 1, mode |-> mode]
       IN
       /\ log' = Append(log, entry)
       /\ commitIdx' = idx
       /\ denyFenceIdx' = idx
       /\ opId' = 1
       /\ covEpoch' = 1
       /\ eraseMode' = mode
       /\ covSet' = { [v |-> v, inc |-> vInc[v]] : v \in Voters }
       /\ ctrlEra' = 1
       /\ ctrlHasErasedScope' = TRUE
       /\ ctrlAcked' = FALSE
       /\ sched' = Sched([ev |-> "append_entry", idx |-> idx, kind |-> "deny_fence", mode |-> mode])
    /\ UNCHANGED <<voterVars, fileVars, acks, retiredDisks, provenGoneDisks, diskAcks, receipt,
                   snapVars, ctrlGen, ctrlInstallPendingScrub, ctrVars, ghostVars>>

\* Voter replicates the committed log suffix `(vLast[v], commitIdx]` into its live WAL.
\* Any matching entry landing in WAL (including a delayed pre-fence proposal after
\* an earlier switch/ack) marks live WAL matching bytes, invalidates any standing
\* ack and re-enters `erase_pending`.
ReplicateToVoter(v) ==
    /\ vUp[v]
    /\ vLast[v] < commitIdx
    /\ LET newMatch == \E i \in (vLast[v] + 1)..commitIdx : log[i].matches
       IN
       /\ vLast' = [vLast EXCEPT ![v] = commitIdx]
       /\ vLiveWalMatch' = [vLiveWalMatch EXCEPT ![v] = @ \/ newMatch]
       /\ IF newMatch /\ (acks[v].present \/ vEraseState[v] \in {"switched", "reclaimed"})
          THEN /\ acks' = [acks EXCEPT ![v] = NoAck]
               /\ vEraseState' = [vEraseState EXCEPT ![v] = IF vDenyApplied[v] = 1 THEN "pending" ELSE "none"]
               /\ vLocalDebt' = [vLocalDebt EXCEPT ![v] = TRUE]
          ELSE UNCHANGED <<acks, vEraseState, vLocalDebt>>
       /\ sched' = Sched([ev |-> "replicate", idx |-> commitIdx, voter |-> v])
    /\ UNCHANGED <<logVars, vUp, vInc, vGen, vInstallCnt, vBase, vApplied, vDenyApplied,
                   vSnapMatch, vOldGenMatch, vStagedSnapMatch, vReaders,
                   vReceipts, vRetained, vSnapReceipts, vSnapRetained, vLogicalVisible,
                   vCutAtSwitch, covSet, retiredDisks, provenGoneDisks, diskAcks, receipt,
                   snapVars, ctrlVars, ctrVars, ghostVars>>

\* Voter durably applies the next replicated log entry in order.
\* Applying `deny_fence` immediately hides matching rows logically without waiting
\* for physical erasure (unless mutant `LogicalDenyWaitsForPhysical` is enabled)
\* and places the voter in `erase_pending`.
\* Applying a matching entry ordered after `deny_fence` rejects it (no row
\* materialized), while its WAL payload bytes stay in `vLiveWalMatch[v]`.
ApplyVoter(v) ==
    /\ vUp[v]
    /\ vApplied[v] < vLast[v]
    /\ LET idx == vApplied[v] + 1
           e == log[idx]
       IN
       /\ vApplied' = [vApplied EXCEPT ![v] = idx]
       /\ IF e.kind = "match_data"
          THEN IF vDenyApplied[v] = 0
               THEN /\ vLogicalVisible' = [vLogicalVisible EXCEPT ![v] = @ \cup {idx}]
                    /\ vReceipts' = [vReceipts EXCEPT ![v] = @ \cup {idx}]
                    /\ vSnapMatch' = [vSnapMatch EXCEPT ![v] = TRUE]
                    /\ UNCHANGED <<vDenyApplied, vRetained, vEraseState, vLocalDebt>>
               ELSE \* Denied at ordered apply: rejected, no row, WAL bytes remain
                    UNCHANGED <<vDenyApplied, vLogicalVisible, vReceipts, vRetained,
                                vSnapMatch, vEraseState, vLocalDebt>>
          ELSE IF e.kind = "keep_data"
               THEN /\ vLogicalVisible' = [vLogicalVisible EXCEPT ![v] = @ \cup {idx}]
                    /\ vReceipts' = [vReceipts EXCEPT ![v] = @ \cup {idx}]
                    /\ vRetained' = [vRetained EXCEPT ![v] = @ \cup {idx}]
                    /\ UNCHANGED <<vDenyApplied, vSnapMatch, vEraseState, vLocalDebt>>
               ELSE \* e.kind = "deny_fence"
                    /\ vDenyApplied' = [vDenyApplied EXCEPT ![v] = 1]
                    /\ vLogicalVisible' =
                        [vLogicalVisible EXCEPT ![v] =
                            IF LogicalDenyWaitsForPhysical
                            THEN @
                            ELSE { i \in @ : ~log[i].matches }]
                    /\ vEraseState' = [vEraseState EXCEPT ![v] = "pending"]
                    /\ vLocalDebt' =
                        [vLocalDebt EXCEPT ![v] =
                            IF VoterHoldsMatchingByte(v) THEN TRUE ELSE @]
                    /\ UNCHANGED <<vReceipts, vRetained, vSnapMatch>>
       /\ sched' = Sched([ev |-> "apply", idx |-> idx, voter |-> v])
    /\ UNCHANGED <<logVars, vUp, vInc, vGen, vInstallCnt, vBase, vLast,
                   vLiveWalMatch, vOldGenMatch, vStagedSnapMatch, vReaders,
                   vSnapReceipts, vSnapRetained, vCutAtSwitch,
                   ackVars, snapVars, ctrlVars, ctrVars, ghostVars>>

\* ----------------------------------------------------------------------------------------------------------------
\* Actions: Per-Voter Local Erasure Protocol

\* Deferred switch transitions `erase_pending -> erase_held` when an unapplied
\* suffix entry matches the predicate (not proven free by pinned header).
\* Does not block admission, replication or apply.
DeferToHeld(v) ==
    /\ vUp[v]
    /\ vDenyApplied[v] = 1
    /\ vEraseState[v] = "pending"
    /\ SuffixHasMatch(v, vApplied[v])
    /\ vEraseState' = [vEraseState EXCEPT ![v] = "held"]
    /\ vEverHeld' = [vEverHeld EXCEPT ![v] = TRUE]
    /\ sched' = Sched([ev |-> "hold_erase", voter |-> v])
    /\ UNCHANGED <<logVars, voterVars, vLiveWalMatch, vSnapMatch, vOldGenMatch,
                   vStagedSnapMatch, vReaders, vReceipts, vRetained, vSnapReceipts,
                   vSnapRetained, vLogicalVisible, vCutAtSwitch, vLocalDebt,
                   ackVars, snapVars, ctrlVars, ctrVars,
                   selfReclaimedDisks, vOwnReclaimedInc, vOwnReclaimedGen,
                   vOwnReclaimedInstallCnt, vEverAcked, everPinnedReader,
                   everDownDuringErase, switchedWithDirtySuffix, truncatedCommitted,
                   reintroducedAfterAck, ackSurvivedInstall, ackInheritedAcrossReplace,
                   ackWithdrawnByInstall, ctrlEverInstalledInEra>>

\* Voter seals a filtered snapshot at local cut `c = vApplied[v]` (above denyFenceIdx
\* and every applied matching entry) and switches to generation `vGen[v] + 1`.
\* Suffix `(c, vLast[v]]` is carried into the new WAL generation ONLY when every
\* suffix entry is proven free by its pinned header (`~SuffixHasMatch(v, c)`).
\*   - Mutant `SwitchIgnoresSuffix`: carries unproven/matching suffix into new WAL.
\*   - Mutant `SwitchWithoutWaiting`: drops/truncates committed suffix `(c, vLast[v]]`
\*     instead of waiting for apply to pass the matching entry.
VoterSwitchGen(v) ==
    /\ vUp[v]
    /\ vDenyApplied[v] = 1
    /\ vEraseState[v] \in {"pending", "held"}
    /\ vGen[v] < MaxGens
    /\ LET c == vApplied[v]
           dirtySuffix == SuffixHasMatch(v, c)
           newGen == vGen[v] + 1
       IN
       /\ c >= denyFenceIdx
       /\ c >= vBase[v]
       /\ IF dirtySuffix
          THEN SwitchIgnoresSuffix \/ SwitchWithoutWaiting
          ELSE TRUE
       /\ vGen' = [vGen EXCEPT ![v] = newGen]
       /\ vBase' = [vBase EXCEPT ![v] = c]
       /\ vCutAtSwitch' = [vCutAtSwitch EXCEPT ![v] = c]
       /\ vOldGenMatch' = [vOldGenMatch EXCEPT ![v] = @ \/ vLiveWalMatch[v] \/ vSnapMatch[v]]
       /\ vSnapMatch' = [vSnapMatch EXCEPT ![v] = FALSE]
       /\ vSnapReceipts' = [vSnapReceipts EXCEPT ![v] = vReceipts[v]]
       /\ vSnapRetained' = [vSnapRetained EXCEPT ![v] = vRetained[v]]
       /\ vEraseState' = [vEraseState EXCEPT ![v] = "switched"]
       /\ everPinnedReader' = (everPinnedReader \/ vReaders[v])
       /\ IF dirtySuffix /\ SwitchWithoutWaiting
          THEN /\ vLast' = [vLast EXCEPT ![v] = c]
               /\ vLiveWalMatch' = [vLiveWalMatch EXCEPT ![v] = FALSE]
               /\ truncatedCommitted' = TRUE
               /\ UNCHANGED switchedWithDirtySuffix
          ELSE IF dirtySuffix /\ SwitchIgnoresSuffix
               THEN /\ vLast' = vLast
                    /\ vLiveWalMatch' = [vLiveWalMatch EXCEPT ![v] = TRUE]
                    /\ switchedWithDirtySuffix' = TRUE
                    /\ UNCHANGED truncatedCommitted
               ELSE /\ vLast' = vLast
                    /\ vLiveWalMatch' = [vLiveWalMatch EXCEPT ![v] = FALSE]
                    /\ UNCHANGED <<switchedWithDirtySuffix, truncatedCommitted>>
       /\ sched' = Sched([ev |-> "switch_gen", cut |-> c, gen |-> newGen, voter |-> v])
    /\ UNCHANGED <<logVars, vUp, vInc, vInstallCnt, vApplied, vDenyApplied,
                   vStagedSnapMatch, vReaders, vReceipts, vRetained, vLogicalVisible,
                   vLocalDebt, ackVars, snapVars, ctrlVars, ctrVars,
                   selfReclaimedDisks, vOwnReclaimedInc, vOwnReclaimedGen,
                   vOwnReclaimedInstallCnt, vEverAcked, vEverHeld,
                   everDownDuringErase, reintroducedAfterAck, ackSurvivedInstall,
                   ackInheritedAcrossReplace, ackWithdrawnByInstall, ctrlEverInstalledInEra>>

\* A pinned reader opens on voter `v`, blocking reclamation of superseded files.
OpenReader(v) ==
    /\ vUp[v]
    /\ ~vReaders[v]
    /\ denyFenceIdx > 0
    /\ readersOpened < MaxReaders
    /\ TotalFaults < MaxFaults
    /\ vReaders' = [vReaders EXCEPT ![v] = TRUE]
    /\ readersOpened' = readersOpened + 1
    /\ everPinnedReader' = (everPinnedReader \/ (vEraseState[v] = "switched"))
    /\ sched' = Sched([ev |-> "open_reader", voter |-> v])
    /\ UNCHANGED <<logVars, voterVars, vLiveWalMatch, vSnapMatch, vOldGenMatch,
                   vStagedSnapMatch, vReceipts, vRetained, vSnapReceipts,
                   vSnapRetained, vLogicalVisible, vEraseState, vCutAtSwitch,
                   vLocalDebt, ackVars, snapVars, ctrlVars,
                   snapsBuilt, installs, downs, replacements, ctrlInstalls, staleStages,
                   selfReclaimedDisks, vOwnReclaimedInc, vOwnReclaimedGen,
                   vOwnReclaimedInstallCnt, vEverAcked, vEverHeld,
                   everDownDuringErase, switchedWithDirtySuffix, truncatedCommitted,
                   reintroducedAfterAck, ackSurvivedInstall, ackInheritedAcrossReplace,
                   ackWithdrawnByInstall, ctrlEverInstalledInEra>>

\* A pinned reader closes on voter `v`, allowing reclamation to proceed.
CloseReader(v) ==
    /\ vUp[v]
    /\ vReaders[v]
    /\ vReaders' = [vReaders EXCEPT ![v] = FALSE]
    /\ sched' = Sched([ev |-> "close_reader", voter |-> v])
    /\ UNCHANGED <<logVars, voterVars, vLiveWalMatch, vSnapMatch, vOldGenMatch,
                   vStagedSnapMatch, vReceipts, vRetained, vSnapReceipts,
                   vSnapRetained, vLogicalVisible, vEraseState, vCutAtSwitch,
                   vLocalDebt, ackVars, snapVars, ctrlVars, ctrVars, ghostVars>>

\* Voter reclaims superseded generation files (and any staged stale snapshot dir)
\* once all pinned readers on old files have closed.
VoterReclaim(v) ==
    /\ vUp[v]
    /\ vEraseState[v] = "switched"
    /\ ~vReaders[v]
    /\ vOldGenMatch' = [vOldGenMatch EXCEPT ![v] = FALSE]
    /\ vStagedSnapMatch' = [vStagedSnapMatch EXCEPT ![v] = FALSE]
    /\ vEraseState' = [vEraseState EXCEPT ![v] = "reclaimed"]
    /\ vLocalDebt' = [vLocalDebt EXCEPT ![v] = vLiveWalMatch[v] \/ vSnapMatch[v]]
    /\ vLogicalVisible' =
        [vLogicalVisible EXCEPT ![v] =
            IF LogicalDenyWaitsForPhysical
            THEN { i \in @ : ~log[i].matches }
            ELSE @]
    /\ selfReclaimedDisks' = selfReclaimedDisks \cup { [v |-> v, inc |-> vInc[v]] }
    /\ vOwnReclaimedInc' = [vOwnReclaimedInc EXCEPT ![v] = vInc[v]]
    /\ vOwnReclaimedGen' = [vOwnReclaimedGen EXCEPT ![v] = vGen[v]]
    /\ vOwnReclaimedInstallCnt' = [vOwnReclaimedInstallCnt EXCEPT ![v] = vInstallCnt[v]]
    /\ sched' = Sched([ev |-> "reclaim", gen |-> vGen[v], voter |-> v])
    /\ UNCHANGED <<logVars, voterVars, vLiveWalMatch, vSnapMatch, vReaders,
                   vReceipts, vRetained, vSnapReceipts, vSnapRetained, vCutAtSwitch,
                   ackVars, snapVars, ctrlVars, ctrVars,
                   vEverAcked, vEverHeld, everPinnedReader, everDownDuringErase,
                   switchedWithDirtySuffix, truncatedCommitted, reintroducedAfterAck,
                   ackSurvivedInstall, ackInheritedAcrossReplace, ackWithdrawnByInstall,
                   ctrlEverInstalledInEra>>

\* Voter emits its own-files erasure acknowledgement tied to
\* `(incarnation, generation, cut, installCnt, opId, covEpoch)`.
\* Mutant `AckBeforeReclaim` allows acking in `"switched"` before reclamation.
VoterAck(v) ==
    /\ vUp[v]
    /\ vDenyApplied[v] = 1
    /\ IF AckBeforeReclaim
       THEN vEraseState[v] \in {"switched", "reclaimed"}
       ELSE /\ vEraseState[v] = "reclaimed"
            /\ ~VoterHoldsMatchingByte(v)
    /\ LET newAck ==
            [present |-> TRUE, voter |-> v, inc |-> vInc[v], gen |-> vGen[v],
             cut |-> vCutAtSwitch[v], installCnt |-> vInstallCnt[v],
             opId |-> opId, covEpoch |-> covEpoch]
       IN
       /\ acks[v] # newAck
       /\ acks' = [acks EXCEPT ![v] = newAck]
       /\ diskAcks' = diskAcks \cup { [v |-> v, inc |-> vInc[v]] }
       /\ vEverAcked' = [vEverAcked EXCEPT ![v] = TRUE]
       /\ sched' = Sched([ev |-> "voter_ack", cut |-> vCutAtSwitch[v],
                          gen |-> vGen[v], inc |-> vInc[v], voter |-> v])
    /\ UNCHANGED <<logVars, voterVars, fileVars, covSet, retiredDisks, provenGoneDisks,
                   receipt, snapVars, ctrlVars, ctrVars,
                   selfReclaimedDisks, vOwnReclaimedInc, vOwnReclaimedGen,
                   vOwnReclaimedInstallCnt, vEverHeld, everPinnedReader,
                   everDownDuringErase, switchedWithDirtySuffix, truncatedCommitted,
                   reintroducedAfterAck, ackSurvivedInstall, ackInheritedAcrossReplace,
                   ackWithdrawnByInstall, ctrlEverInstalledInEra>>

\* ----------------------------------------------------------------------------------------------------------------
\* Actions: Snapshots (Build, Refuse Stale, Stage Stale, Install)

\* Voter builds a snapshot at its applied cut.
\* Pre-erasure snapshots (`denyEpoch = 0`) carry matching bytes if any matching data
\* exists `<= cut`. Post-erasure snapshots (`denyEpoch = 1`) are filtered unless
\* mutant `SnapshotBuiltUnfiltered` is enabled.
BuildSnapshot(v) ==
    /\ vUp[v]
    /\ vApplied[v] >= 1
    /\ snapsBuilt < MaxSnaps
    /\ LET c == vApplied[v]
           de == vDenyApplied[v]
           hasPreMatch == \E i \in 1..c : log[i].kind = "match_data" /\ ~DeniedAtApply(i)
           sHasMatch == IF de = 0 THEN hasPreMatch
                        ELSE IF SnapshotBuiltUnfiltered THEN hasPreMatch
                        ELSE FALSE
           sId == snapsBuilt + 1
           snap == [id |-> sId, cut |-> c, denyEpoch |-> de, hasMatch |-> sHasMatch,
                    receipts |-> vReceipts[v], retained |-> vRetained[v]]
       IN
       /\ ~\E s \in snaps : s.cut = c /\ s.denyEpoch = de /\ s.hasMatch = sHasMatch
       /\ snaps' = snaps \cup {snap}
       /\ snapsBuilt' = sId
       /\ sched' = Sched([ev |-> "build_snap", cut |-> c, deny_epoch |-> de, id |-> sId, voter |-> v])
    /\ UNCHANGED <<logVars, voterVars, fileVars, ackVars, staleSnapRefused, ctrlVars,
                   installs, downs, replacements, readersOpened, ctrlInstalls, staleStages,
                   ghostVars>>

\* Receiver refuses an in-flight pre-erasure snapshot whose deny generation is behind.
RefuseStaleSnapshot(v, s) ==
    /\ vUp[v]
    /\ s \in snaps
    /\ vDenyApplied[v] = 1
    /\ s.denyEpoch < vDenyApplied[v]
    /\ ~staleSnapRefused
    /\ staleSnapRefused' = TRUE
    /\ sched' = Sched([ev |-> "refuse_snap", id |-> s.id, voter |-> v])
    /\ UNCHANGED <<logVars, voterVars, fileVars, ackVars, snaps, ctrlVars, ctrVars, ghostVars>>

\* A staged older snapshot directory holding matching bytes appears on voter `v`'s
\* disk (e.g. partial transfer started before erasure). Invalidates any standing ack.
StageStaleSnapshot(v, s) ==
    /\ vUp[v]
    /\ s \in snaps
    /\ s.hasMatch
    /\ ~vStagedSnapMatch[v]
    /\ staleStages < MaxStaleStages
    /\ TotalFaults < MaxFaults
    /\ vStagedSnapMatch' = [vStagedSnapMatch EXCEPT ![v] = TRUE]
    /\ staleStages' = staleStages + 1
    /\ IF acks[v].present
       THEN /\ acks' = [acks EXCEPT ![v] = NoAck]
            /\ vEraseState' = [vEraseState EXCEPT ![v] = IF vDenyApplied[v] = 1 THEN "pending" ELSE "none"]
            /\ vLocalDebt' = [vLocalDebt EXCEPT ![v] = TRUE]
       ELSE UNCHANGED <<acks, vEraseState, vLocalDebt>>
    /\ sched' = Sched([ev |-> "stage_stale_snap", id |-> s.id, voter |-> v])
    /\ UNCHANGED <<logVars, voterVars, vLiveWalMatch, vSnapMatch, vOldGenMatch,
                   vReaders, vReceipts, vRetained, vSnapReceipts, vSnapRetained,
                   vLogicalVisible, vCutAtSwitch, covSet, retiredDisks, provenGoneDisks,
                   diskAcks, receipt, snapVars, ctrlVars,
                   snapsBuilt, installs, downs, replacements, readersOpened, ctrlInstalls,
                   ghostVars>>

\* Voter discards an uncommitted staged stale snapshot directory.
DiscardStagedSnapshot(v) ==
    /\ vUp[v]
    /\ vStagedSnapMatch[v]
    /\ vStagedSnapMatch' = [vStagedSnapMatch EXCEPT ![v] = FALSE]
    /\ sched' = Sched([ev |-> "discard_stale_snap", voter |-> v])
    /\ UNCHANGED <<logVars, voterVars, vLiveWalMatch, vSnapMatch, vOldGenMatch,
                   vReaders, vReceipts, vRetained, vSnapReceipts, vSnapRetained,
                   vLogicalVisible, vEraseState, vCutAtSwitch, vLocalDebt,
                   ackVars, snapVars, ctrlVars, ctrVars, ghostVars>>

\* Voter installs a snapshot `s`.
\* Normal: refuses stale pre-erasure snapshots (`s.denyEpoch >= vDenyApplied[v]`),
\* only installs snapshots advancing past `vApplied[v]` (`s.cut > vApplied[v]`),
\* bumps `vInstallCnt[v]` and `vGen[v]`, and ALWAYS withdraws any standing ack.
\* Mutant `InstallStaleSnapshotNoWithdraw`: allows installing a stale snapshot
\* on an acked voter WITHOUT withdrawing its standing ack.
InstallSnapshot(v, s) ==
    /\ vUp[v]
    /\ s \in snaps
    /\ installs < MaxInstalls
    /\ vGen[v] < MaxGens
    /\ LET staleAttack == (InstallStaleSnapshotNoWithdraw /\ s.denyEpoch < vDenyApplied[v] /\ acks[v].present)
           normalInstall == (s.denyEpoch >= vDenyApplied[v] /\ s.cut > vApplied[v])
       IN
       /\ staleAttack \/ normalInstall
       /\ LET newBase == IF s.cut > vBase[v] THEN s.cut ELSE vBase[v]
              newLast == Max(vLast[v], s.cut)
              newApp == Max(vApplied[v], s.cut)
              newDeny == Max(vDenyApplied[v], s.denyEpoch)
              newReceipts == s.receipts \cup { i \in vReceipts[v] : i > s.cut }
              newRetained == s.retained \cup { i \in vRetained[v] : i > s.cut }
              newVisible ==
                  IF newDeny = 1 /\ ~LogicalDenyWaitsForPhysical
                  THEN newRetained
                  ELSE newRetained \cup { i \in 1..newApp : log[i].kind = "match_data" /\ ~DeniedAtApply(i) }
          IN
          /\ vInstallCnt' = [vInstallCnt EXCEPT ![v] = @ + 1]
          /\ vGen' = [vGen EXCEPT ![v] = @ + 1]
          /\ vBase' = [vBase EXCEPT ![v] = newBase]
          /\ vLast' = [vLast EXCEPT ![v] = newLast]
          /\ vApplied' = [vApplied EXCEPT ![v] = newApp]
          /\ vDenyApplied' = [vDenyApplied EXCEPT ![v] = newDeny]
          /\ vOldGenMatch' = [vOldGenMatch EXCEPT ![v] = @ \/ vLiveWalMatch[v] \/ vSnapMatch[v]]
          /\ vSnapMatch' = [vSnapMatch EXCEPT ![v] = s.hasMatch]
          /\ vLiveWalMatch' = [vLiveWalMatch EXCEPT ![v] = \E i \in (newBase + 1)..newLast : log[i].matches]
          /\ vReceipts' = [vReceipts EXCEPT ![v] = newReceipts]
          /\ vRetained' = [vRetained EXCEPT ![v] = newRetained]
          /\ vSnapReceipts' = [vSnapReceipts EXCEPT ![v] = s.receipts]
          /\ vSnapRetained' = [vSnapRetained EXCEPT ![v] = s.retained]
          /\ vLogicalVisible' = [vLogicalVisible EXCEPT ![v] = newVisible]
          /\ IF staleAttack
             THEN /\ UNCHANGED <<acks, vEraseState, vLocalDebt, ackWithdrawnByInstall>>
                  /\ ackSurvivedInstall' = TRUE
             ELSE /\ ackWithdrawnByInstall' = (ackWithdrawnByInstall \/ acks[v].present)
                  /\ acks' = [acks EXCEPT ![v] = NoAck]
                  /\ vEraseState' = [vEraseState EXCEPT ![v] = IF newDeny = 1 THEN "pending" ELSE "none"]
                  /\ vLocalDebt' = [vLocalDebt EXCEPT ![v] = (newDeny = 1)]
                  /\ UNCHANGED ackSurvivedInstall
          /\ reintroducedAfterAck' = (reintroducedAfterAck \/ (vEverAcked[v] /\ s.hasMatch))
          /\ installs' = installs + 1
          /\ sched' = Sched([ev |-> "install_snap", cut |-> s.cut, id |-> s.id, voter |-> v])
    /\ UNCHANGED <<logVars, vUp, vInc, vStagedSnapMatch, vReaders, vCutAtSwitch,
                   covSet, retiredDisks, provenGoneDisks, diskAcks, receipt,
                   snapVars, ctrlVars,
                   snapsBuilt, downs, replacements, readersOpened, ctrlInstalls, staleStages,
                   selfReclaimedDisks, vOwnReclaimedInc, vOwnReclaimedGen,
                   vOwnReclaimedInstallCnt, vEverAcked, vEverHeld, everPinnedReader,
                   everDownDuringErase, switchedWithDirtySuffix, truncatedCommitted,
                   ackInheritedAcrossReplace, ctrlEverInstalledInEra>>

\* ----------------------------------------------------------------------------------------------------------------
\* Actions: Crash/Offline, Disk Replacement & Retired Disk Coverage

\* Voter crashes or goes offline (at most one voter down at a time so quorum holds).
VoterDown(v) ==
    /\ vUp[v]
    /\ Cardinality({u \in Voters : vUp[u]}) >= 2
    /\ downs < MaxDowns
    /\ TotalFaults < MaxFaults
    /\ vUp' = [vUp EXCEPT ![v] = FALSE]
    /\ vReaders' = [vReaders EXCEPT ![v] = FALSE]
    /\ downs' = downs + 1
    /\ everDownDuringErase' = (everDownDuringErase \/ (denyFenceIdx > 0))
    /\ sched' = Sched([ev |-> "voter_down", voter |-> v])
    /\ UNCHANGED <<logVars, vInc, vGen, vInstallCnt, vBase, vLast, vApplied, vDenyApplied,
                   vLiveWalMatch, vSnapMatch, vOldGenMatch, vStagedSnapMatch,
                   vReceipts, vRetained, vSnapReceipts, vSnapRetained, vLogicalVisible,
                   vEraseState, vCutAtSwitch, vLocalDebt, ackVars, snapVars, ctrlVars,
                   snapsBuilt, installs, replacements, readersOpened, ctrlInstalls, staleStages,
                   selfReclaimedDisks, vOwnReclaimedInc, vOwnReclaimedGen,
                   vOwnReclaimedInstallCnt, vEverAcked, vEverHeld, everPinnedReader,
                   switchedWithDirtySuffix, truncatedCommitted, reintroducedAfterAck,
                   ackSurvivedInstall, ackInheritedAcrossReplace, ackWithdrawnByInstall,
                   ctrlEverInstalledInEra>>

\* Offline voter restarts from its durable state.
VoterUp(v) ==
    /\ ~vUp[v]
    /\ vUp' = [vUp EXCEPT ![v] = TRUE]
    /\ sched' = Sched([ev |-> "voter_up", voter |-> v])
    /\ UNCHANGED <<logVars, vInc, vGen, vInstallCnt, vBase, vLast, vApplied, vDenyApplied,
                   fileVars, ackVars, snapVars, ctrlVars, ctrVars, ghostVars>>

\* Offline voter's disk is replaced with a fresh empty disk (new incarnation).
\* The old disk remains in `covSet` and `retiredDisks` until proven gone or acked.
\* The new incarnation inherits NO ack (unless mutant `AckSurvivesDiskReplacement`).
ReplaceDisk(v) ==
    /\ ~vUp[v]
    /\ denyFenceIdx > 0
    /\ replacements < MaxReplacements
    /\ LET oldInc == vInc[v]
           newInc == oldInc + 1
       IN
       /\ vInc' = [vInc EXCEPT ![v] = newInc]
       /\ vUp' = [vUp EXCEPT ![v] = TRUE]
       /\ vGen' = [vGen EXCEPT ![v] = 0]
       /\ vInstallCnt' = [vInstallCnt EXCEPT ![v] = 0]
       /\ vBase' = [vBase EXCEPT ![v] = 0]
       /\ vLast' = [vLast EXCEPT ![v] = 0]
       /\ vApplied' = [vApplied EXCEPT ![v] = 0]
       /\ vDenyApplied' = [vDenyApplied EXCEPT ![v] = 0]
       /\ vLiveWalMatch' = [vLiveWalMatch EXCEPT ![v] = FALSE]
       /\ vSnapMatch' = [vSnapMatch EXCEPT ![v] = FALSE]
       /\ vOldGenMatch' = [vOldGenMatch EXCEPT ![v] = FALSE]
       /\ vStagedSnapMatch' = [vStagedSnapMatch EXCEPT ![v] = FALSE]
       /\ vReaders' = [vReaders EXCEPT ![v] = FALSE]
       /\ vReceipts' = [vReceipts EXCEPT ![v] = {}]
       /\ vRetained' = [vRetained EXCEPT ![v] = {}]
       /\ vSnapReceipts' = [vSnapReceipts EXCEPT ![v] = {}]
       /\ vSnapRetained' = [vSnapRetained EXCEPT ![v] = {}]
       /\ vLogicalVisible' = [vLogicalVisible EXCEPT ![v] = {}]
       /\ vEraseState' = [vEraseState EXCEPT ![v] = "none"]
       /\ vCutAtSwitch' = [vCutAtSwitch EXCEPT ![v] = 0]
       /\ vLocalDebt' = [vLocalDebt EXCEPT ![v] = FALSE]
       /\ covSet' = covSet \cup { [v |-> v, inc |-> newInc] }
       /\ retiredDisks' = retiredDisks \cup { [v |-> v, inc |-> oldInc] }
       /\ IF AckSurvivesDiskReplacement /\ acks[v].present
          THEN /\ acks' = [acks EXCEPT ![v] = [@ EXCEPT !.inc = newInc]]
               /\ ackInheritedAcrossReplace' = TRUE
          ELSE /\ acks' = [acks EXCEPT ![v] = NoAck]
               /\ UNCHANGED ackInheritedAcrossReplace
       /\ vEverAcked' = [vEverAcked EXCEPT ![v] = FALSE]
       /\ replacements' = replacements + 1
       /\ sched' = Sched([ev |-> "replace_disk", new_inc |-> newInc, old_inc |-> oldInc, voter |-> v])
    /\ UNCHANGED <<logVars, provenGoneDisks, diskAcks, receipt, snapVars, ctrlVars,
                   snapsBuilt, installs, downs, readersOpened, ctrlInstalls, staleStages,
                   selfReclaimedDisks, vOwnReclaimedInc, vOwnReclaimedGen,
                   vOwnReclaimedInstallCnt, vEverHeld, everPinnedReader,
                   everDownDuringErase, switchedWithDirtySuffix, truncatedCommitted,
                   reintroducedAfterAck, ackSurvivedInstall, ackWithdrawnByInstall,
                   ctrlEverInstalledInEra>>

\* Operator / hardware destruction confirms a retired offline disk is gone.
ConfirmDiskGone(d) ==
    /\ d \in retiredDisks
    /\ d \notin provenGoneDisks
    /\ provenGoneDisks' = provenGoneDisks \cup {d}
    /\ sched' = Sched([ev |-> "confirm_disk_gone", inc |-> d.inc, voter |-> d.v])
    /\ UNCHANGED <<logVars, voterVars, fileVars, acks, covSet, retiredDisks, diskAcks,
                   receipt, snapVars, ctrlVars, ctrVars, ghostVars>>

\* ----------------------------------------------------------------------------------------------------------------
\* Actions: Control Domain Scrub (O41-1) & Erasure Receipt Issuance

\* Control domain installs a snapshot during an erasure era; marks scrub required
\* and withdraws control's clean state until a filtered generation is rebuilt.
ControlInstallSnapshot ==
    /\ ctrlEra = 1
    /\ ctrlInstalls < MaxCtrlInstalls
    /\ TotalFaults < MaxFaults
    /\ ctrlInstallPendingScrub' = TRUE
    /\ ctrlHasErasedScope' = TRUE
    /\ ctrlAcked' = FALSE
    /\ ctrlInstalls' = ctrlInstalls + 1
    /\ ctrlEverInstalledInEra' = TRUE
    /\ sched' = Sched([ev |-> "ctrl_install_snap"])
    /\ UNCHANGED <<logVars, voterVars, fileVars, ackVars, snapVars, ctrlEra, ctrlGen,
                   snapsBuilt, installs, downs, replacements, readersOpened, staleStages,
                   selfReclaimedDisks, vOwnReclaimedInc, vOwnReclaimedGen,
                   vOwnReclaimedInstallCnt, vEverAcked, vEverHeld, everPinnedReader,
                   everDownDuringErase, switchedWithDirtySuffix, truncatedCommitted,
                   reintroducedAfterAck, ackSurvivedInstall, ackInheritedAcrossReplace,
                   ackWithdrawnByInstall>>

\* Control domain rebuilds a filtered generation scrubbed of erased scopes (O41-1).
ControlRebuildFilteredGen ==
    /\ ctrlEra = 1
    /\ ctrlHasErasedScope \/ ctrlInstallPendingScrub
    /\ ctrlGen' = ctrlGen + 1
    /\ ctrlHasErasedScope' = FALSE
    /\ ctrlInstallPendingScrub' = FALSE
    /\ ctrlAcked' = TRUE
    /\ sched' = Sched([ev |-> "ctrl_scrub_gen", gen |-> ctrlGen + 1])
    /\ UNCHANGED <<logVars, voterVars, fileVars, ackVars, snapVars, ctrlEra, ctrVars, ghostVars>>

\* Issue the erasure receipt after re-validating every current voter's ack against
\* its current `(incarnation, generation, cut, installCnt)`, confirming every
\* retired disk in `covSet` is gone or acked, and confirming control scrub.
IssueReceipt ==
    /\ denyFenceIdx > 0
    /\ ~receipt.issued
    /\ LET currentAcked == { [v |-> v, inc |-> vInc[v]] : v \in { u \in Voters : VoterAckValid(u) } }
           retiredAcked == retiredDisks \cap diskAcks
           retiredGone == retiredDisks \cap provenGoneDisks
           allCurrent == \A v \in Voters : VoterAckValid(v)
           allRetired == \A d \in retiredDisks : RetiredDiskCovered(d)
           ctrlClean == ctrlAcked /\ ~ctrlInstallPendingScrub /\ ~ctrlHasErasedScope
           rp == IF ReceiptWithoutReadPoint THEN 0 ELSE commitIdx
       IN
       /\ IF ReceiptBeforeAllAcks
          THEN /\ Cardinality({v \in Voters : VoterAckValid(v)}) >= 2
               /\ ctrlClean
          ELSE /\ allCurrent
               /\ allRetired
               /\ ctrlClean
       /\ receipt' = [issued |-> TRUE,
                      hasReadPoint |-> ~ReceiptWithoutReadPoint,
                      readPoint |-> rp,
                      opId |-> opId,
                      covEpoch |-> covEpoch,
                      allCoveredAtIssue |-> (allCurrent /\ allRetired),
                      ctrlScrubbedAtIssue |-> ctrlClean,
                      covAtIssue |-> covSet,
                      ackedAtIssue |-> (currentAcked \cup retiredAcked),
                      goneAtIssue |-> retiredGone]
       /\ sched' = Sched([ev |-> "issue_receipt", read_point |-> rp])
    /\ UNCHANGED <<logVars, voterVars, fileVars, acks, covSet, retiredDisks,
                   provenGoneDisks, diskAcks, snapVars, ctrlVars, ctrVars, ghostVars>>

\* ----------------------------------------------------------------------------------------------------------------
\* Next-State Relation and Spec

Next ==
    \/ \E k \in {"match_data", "keep_data"} : AppendDataEntry(k)
    \/ \E m \in EraseModes : CommitDenyFence(m)
    \/ \E v \in Voters :
         \/ ReplicateToVoter(v)
         \/ ApplyVoter(v)
         \/ DeferToHeld(v)
         \/ VoterSwitchGen(v)
         \/ OpenReader(v)
         \/ CloseReader(v)
         \/ VoterReclaim(v)
         \/ VoterAck(v)
         \/ BuildSnapshot(v)
         \/ DiscardStagedSnapshot(v)
         \/ VoterDown(v)
         \/ VoterUp(v)
         \/ ReplaceDisk(v)
    \/ \E v \in Voters, s \in snaps :
         \/ RefuseStaleSnapshot(v, s)
         \/ StageStaleSnapshot(v, s)
         \/ InstallSnapshot(v, s)
    \/ \E d \in retiredDisks : ConfirmDiskGone(d)
    \/ ControlInstallSnapshot
    \/ ControlRebuildFilteredGen
    \/ IssueReceipt

Spec == Init /\ [][Next]_vars

\* ----------------------------------------------------------------------------------------------------------------
\* Type Invariant

TypeOK ==
    /\ Len(log) \in 1..MaxLog
    /\ commitIdx \in 1..MaxLog
    /\ denyFenceIdx \in 0..MaxLog
    /\ opId \in 0..1
    /\ covEpoch \in 0..1
    /\ eraseMode \in AllModes
    /\ vUp \in [Voters -> BOOLEAN]
    /\ vInc \in [Voters -> 1..(1 + MaxReplacements)]
    /\ vGen \in [Voters -> 0..MaxGens]
    /\ vInstallCnt \in [Voters -> 0..MaxInstalls]
    /\ vBase \in [Voters -> 0..MaxLog]
    /\ vLast \in [Voters -> 0..MaxLog]
    /\ vApplied \in [Voters -> 0..MaxLog]
    /\ vDenyApplied \in [Voters -> 0..1]
    /\ vLiveWalMatch \in [Voters -> BOOLEAN]
    /\ vSnapMatch \in [Voters -> BOOLEAN]
    /\ vOldGenMatch \in [Voters -> BOOLEAN]
    /\ vStagedSnapMatch \in [Voters -> BOOLEAN]
    /\ vReaders \in [Voters -> BOOLEAN]
    /\ vEraseState \in [Voters -> EraseStates]
    /\ vCutAtSwitch \in [Voters -> 0..MaxLog]
    /\ vLocalDebt \in [Voters -> BOOLEAN]
    /\ ctrlEra \in 0..1
    /\ ctrlGen \in 0..(1 + MaxCtrlInstalls + 1)
    /\ ctrlInstallPendingScrub \in BOOLEAN
    /\ ctrlHasErasedScope \in BOOLEAN
    /\ ctrlAcked \in BOOLEAN
    /\ snapsBuilt \in 0..MaxSnaps
    /\ installs \in 0..MaxInstalls
    /\ downs \in 0..MaxDowns
    /\ replacements \in 0..MaxReplacements
    /\ readersOpened \in 0..MaxReaders
    /\ ctrlInstalls \in 0..MaxCtrlInstalls
    /\ staleStages \in 0..MaxStaleStages

\* ----------------------------------------------------------------------------------------------------------------
\* Safety Invariants (`\* obligation: I-rmodel-10`)

\* obligation: I-rmodel-10
AckedVoterHoldsNoMatchingByte ==
    \A v \in Voters :
        acks[v].present => ~VoterHoldsMatchingByte(v)

\* obligation: I-rmodel-10
SwitchOnlyWithProvenFreeSuffix ==
    ~switchedWithDirtySuffix

\* obligation: I-rmodel-10
NoReintroductionAfterAck ==
    /\ \A s \in snaps : s.denyEpoch >= 1 => ~s.hasMatch
    /\ ~reintroducedAfterAck

\* obligation: I-rmodel-10
InstallWithdrawsAck ==
    /\ ~ackSurvivedInstall
    /\ \A v \in Voters :
         acks[v].present =>
             /\ acks[v].installCnt = vInstallCnt[v]
             /\ acks[v].gen = vGen[v]

\* obligation: I-rmodel-10
ReplacedDiskInheritsNothing ==
    /\ ~ackInheritedAcrossReplace
    /\ \A v \in Voters :
         (vInc[v] > 1 /\ acks[v].present) =>
             /\ acks[v].inc = vInc[v]
             /\ vOwnReclaimedInc[v] = vInc[v]
             /\ [v |-> v, inc |-> vInc[v]] \in selfReclaimedDisks

\* obligation: I-rmodel-10
AckIsAboutOwnFilesOfThatIncarnation ==
    \A v \in Voters :
        acks[v].present =>
            /\ acks[v].voter = v
            /\ acks[v].inc = vInc[v]
            /\ acks[v].opId = opId
            /\ acks[v].covEpoch = covEpoch
            /\ acks[v].cut >= denyFenceIdx
            /\ acks[v].cut <= vApplied[v]
            /\ [v |-> v, inc |-> vInc[v]] \in selfReclaimedDisks
            /\ vOwnReclaimedInc[v] = vInc[v]
            /\ acks[v].gen = vOwnReclaimedGen[v]
            /\ acks[v].installCnt = vOwnReclaimedInstallCnt[v]

\* obligation: I-rmodel-10
ReceiptWaitsForEveryVoter ==
    receipt.issued =>
        /\ receipt.allCoveredAtIssue
        /\ \A d \in receipt.covAtIssue :
             d \in (receipt.ackedAtIssue \cup receipt.goneAtIssue)

\* obligation: I-rmodel-10
ReceiptStatesReadPoint ==
    receipt.issued =>
        /\ receipt.hasReadPoint
        /\ receipt.readPoint >= denyFenceIdx
        /\ receipt.readPoint \in 1..Len(log)
        /\ receipt.opId = opId
        /\ receipt.covEpoch = covEpoch

\* obligation: I-rmodel-10
LogicalDenyNeverWaits ==
    \A v \in Voters :
        vDenyApplied[v] = 1 =>
            \A i \in vLogicalVisible[v] : ~log[i].matches

\* obligation: I-rmodel-10
ErasureNeverTruncatesCommitted ==
    ~truncatedCommitted

\* obligation: I-rmodel-10
FilteredSnapshotKeepsReceiptsAndRetainedRows ==
    /\ \A v \in Voters :
         vBase[v] > 0 =>
             /\ \A i \in 1..vBase[v] :
                  (log[i].kind \in {"match_data", "keep_data"} /\ ~DeniedAtApply(i)) =>
                      i \in vSnapReceipts[v]
             /\ \A i \in 1..vBase[v] :
                  log[i].kind = "keep_data" => i \in vSnapRetained[v]
    /\ \A s \in snaps :
         /\ \A i \in 1..s.cut :
              (log[i].kind \in {"match_data", "keep_data"} /\ ~DeniedAtApply(i)) =>
                  i \in s.receipts
         /\ \A i \in 1..s.cut :
              log[i].kind = "keep_data" => i \in s.retained

\* obligation: I-rmodel-10
ControlScrubAfterInstall ==
    /\ ctrlAcked => (~ctrlInstallPendingScrub /\ ~ctrlHasErasedScope /\ ctrlGen >= 1)
    /\ receipt.issued => receipt.ctrlScrubbedAtIssue

ExoEvents == {"append_entry", "replicate", "apply", "hold_erase",
              "switch_gen", "reclaim", "voter_ack", "open_reader", "close_reader",
              "build_snap", "refuse_snap", "stage_stale_snap", "discard_stale_snap",
              "install_snap", "voter_down", "voter_up", "replace_disk",
              "confirm_disk_gone", "ctrl_install_snap", "ctrl_scrub_gen",
              "issue_receipt"}

\* obligation: I-rmodel-11
ScheduleExogenousOnly ==
    /\ \A k \in 1..Len(sched) : sched[k].ev \in ExoEvents
    /\ ~Record => sched = <<>>

\* ----------------------------------------------------------------------------------------------------------------
\* Reachability Witnesses (`\* obligation: I-rmodel-11`): each is VIOLATED iff its step is reachable.

\* Witness 1: A voter's switch is deferred to `erase_held` due to a matching suffix
\* entry (delayed pre-fence proposal), then completes switch, reclaim and ack once
\* apply passes that entry.
\* obligation: I-rmodel-11
Unreachable_DeferredSwitchThenComplete ==
    [][~(\E v \in Voters :
           /\ vEverHeld[v]
           /\ ~acks[v].present
           /\ acks'[v].present)]_vars

\* Witness 2: An in-flight pre-erasure snapshot arriving after `deny_fence` is refused.
\* obligation: I-rmodel-11
Unreachable_StaleSnapshotRefused ==
    [][~(~staleSnapRefused /\ staleSnapRefused')]_vars

\* Witness 3: A voter goes down during erasure (blocking receipt while logical deny
\* is active on live voters), then restarts, catches up, completes erasure and the
\* receipt is issued.
\* obligation: I-rmodel-11
Unreachable_DownVoterReturnsAndCompletes ==
    [][~(~receipt.issued
         /\ receipt'.issued
         /\ everDownDuringErase
         /\ \A v \in Voters : vUp'[v])]_vars

\* Witness 4: A snapshot install withdraws a standing valid acknowledgement.
\* obligation: I-rmodel-11
Unreachable_InstallWithdrawsAck ==
    [][~(~ackWithdrawnByInstall /\ ackWithdrawnByInstall')]_vars

\* Witness 5: An offline voter's disk is replaced, its retired disk is held in the
\* coverage set blocking receipt, and once proven gone the receipt is issued.
\* obligation: I-rmodel-11
Unreachable_RetiredOfflineDiskHeldUntilConfirmed ==
    [][~(~receipt.issued
         /\ receipt'.issued
         /\ retiredDisks # {}
         /\ retiredDisks \subseteq provenGoneDisks)]_vars

\* Witness 6: Control domain installs a snapshot in an erasure era, rebuilds a
\* filtered generation, and the erasure receipt is issued.
\* obligation: I-rmodel-11
Unreachable_ControlScrubAfterInstall ==
    [][~(~receipt.issued
         /\ receipt'.issued
         /\ ctrlEverInstalledInEra
         /\ ctrlGen >= 2)]_vars

\* Witness 7: A pinned reader holds superseded generation files open after switch,
\* closes, and the voter reclaims and acknowledges.
\* obligation: I-rmodel-11
Unreachable_PinnedReaderDelaysReclaimThenAcks ==
    [][~(\E v \in Voters :
           /\ everPinnedReader
           /\ ~acks[v].present
           /\ acks'[v].present)]_vars

=============================================================================
