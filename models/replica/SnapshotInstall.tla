------------------------- MODULE SnapshotInstall -------------------------
\* Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0
\*
\* Snapshot install, chunked transfer, single-tuple atomic generation select,
\* raft `restore` fast-forward / missing-local-ID refusal, and wiped-disk rejoin
\* under a new incarnation (Task 2.4; docs/superpowers/plans/2026-11-29-rust-rewrite-phase2.md).
\*
\* Single recoverable tuple (Task 2.4 & Task 2.13 amendment):
\*   {gen, walBaseIdx, walBaseTerm, raftTerm, raftCommit, confState, appliedCut,
\*    pubView, dataDigest, receipts, tombstones, denySet, layout, complete}
\* committed atomically by one root compare-and-swap (`CURRENT`) and recovered whole.
\*
\* Milestones:
\*   LeaderCommitEntry -> LeaderCut (seals generation, advances walBase beyond retained tail)
\*   -> StartTransfer (pins verified sealed set + metadata tables + ConfState, streams chunks)
\*   -> DeliverChunk (reordered/duplicated/dropped/stale; stages into new directory)
\*   -> VerifyAndOfferRestore (ignores behind commit; refuses missing local ID in ConfState;
\*      fast-forwards matching WAL with no install; else builds receiver-local layout)
\*   -> SyncStagedFiles -> SyncStagedDirs -> SelectRoot (single root CAS) -> SyncRootDir
\*   -> SendSnapAck -> DeliverSnapAck (leader ignores phantom acks from replaced incarnations)
\*   -> DeliverAppend / ApplyFollowerEntry (suffix catch-up to leader state).
\*
\* Faults:
\*   - CrashFollower at every step (SimDisk unsynced/synced survival for CURRENT and staged files)
\*   - WipeDisk -> RejoinNewIncarnation (new incarnation + never-reused Raft ID) or
\*     AttemptOldIdentityRejoin (refused unless mutant RejoinWithOldIdentityEmpty)
\*   - DropChunk, DuplicateChunk, InjectStale (foreign group, stale term, missing local ID)
\*   - LeaderStepTerm (creates stale in-flight transfers organically).
\*
\* `Record` keeps `sched`, the sequence of exogenous version-2 snapshot events:
\*   commit_entry, leader_cut, leader_term, deliver_chunk, drop_chunk, duplicate_chunk,
\*   inject_stale, deliver_append, deliver_ack, stage_files_sync, stage_dirs_sync,
\*   root_dir_sync, crash, restart, wipe_disk, rejoin.

EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    GroupId,                        \* this Raft group identity (model value)
    ForeignGroup,                   \* foreign Raft group identity (model value)
    MaxIdx,                         \* max committed entries on leader
    MaxTerms,                       \* max leader term
    NumChunks,                      \* chunks per snapshot transfer
    MaxTransfers,                   \* max leader-initiated snapshot transfers
    MaxCrashes,                     \* max follower crashes per behaviour
    MaxWipes,                       \* max follower disk wipes per behaviour
    MaxDrops,                       \* max dropped network chunks per behaviour
    MaxDups,                        \* max duplicated network chunks per behaviour
    MaxStaleInjects,                \* max injected stale/foreign/bad-conf transfers
    MaxFaults,                      \* total combined faults across classes
    \* Negative mutation switches (each enables exactly one wrong transition; all FALSE in `correct`):
    InstallInPlace,
    SelectBeforeSync,
    AckBeforeInstall,
    InstallOlderSnapshot,
    AdoptSenderLayout,
    AcceptStaleTransfer,
    DropReceipts,
    RejoinWithOldIdentityEmpty,
    SnapshotWithoutConfig,
    Record                          \* keep exogenous schedule in `sched`

ASSUME /\ GroupId # ForeignGroup
       /\ MaxIdx \in 1..4
       /\ MaxTerms \in 1..3
       /\ NumChunks \in 1..3
       /\ MaxTransfers \in 1..4
       /\ \A c \in {MaxCrashes, MaxWipes, MaxDrops, MaxDups, MaxStaleInjects} : c \in 0..3
       /\ MaxFaults \in 0..6
       /\ \A f \in {InstallInPlace, SelectBeforeSync, AckBeforeInstall, InstallOlderSnapshot,
                    AdoptSenderLayout, AcceptStaleTransfer, DropReceipts,
                    RejoinWithOldIdentityEmpty, SnapshotWithoutConfig, Record} : f \in BOOLEAN

\* ----------------------------------------------------------------------------------------------------------------
\* Constants and Helpers

LeaderRaftId == 1
InitialFollowerRaftId == 2
ChunkIds == 1..NumChunks

Min(a, b) == IF a <= b THEN a ELSE b
Max(a, b) == IF a >= b THEN a ELSE b

\* Deterministic state digests derived from committed log prefix L[1..k].
DataDigest(L, k) == IF k = 0 THEN <<>> ELSE SubSeq(L, 1, k)
ReceiptsAt(k) == IF k = 0 THEN {} ELSE 1..k
TombstonesAt(k) == {i \in 1..k : i >= 2}
DenyAt(k) == IF k = 0 THEN {} ELSE 1..k

TermAt(L, i) == IF i = 0 \/ i > Len(L) THEN 0 ELSE L[i].term

\* Empty transfer identity sentinel.
NoTid == [group |-> GroupId, cut |-> 0, term |-> 0, digest |-> <<>>, id |-> 0]

\* Build a complete recoverable generation tuple for the follower.
MakeTuple(g, baseIdx, baseTerm, rTerm, rCommit, conf, appCut, pView, dDig, rcpts, tombs, deny, lay, comp) ==
    [gen         |-> g,
     walBaseIdx  |-> baseIdx,
     walBaseTerm |-> baseTerm,
     raftTerm    |-> rTerm,
     raftCommit  |-> rCommit,
     confState   |-> conf,
     appliedCut  |-> appCut,
     pubView     |-> pView,
     dataDigest  |-> dDig,
     receipts    |-> rcpts,
     tombstones  |-> tombs,
     denySet     |-> deny,
     layout      |-> lay,
     complete    |-> comp]

EmptyTuple(conf) ==
    MakeTuple(0, 0, 0, 0, 0, conf, 0, 0, <<>>, {}, {}, {}, "local", TRUE)

\* ----------------------------------------------------------------------------------------------------------------
\* State Variables

VARIABLES
    \* Leader state
    lTerm,                          \* leader term in 1..MaxTerms
    lLog,                           \* committed log: Seq([idx, term])
    lCommit,                        \* leader commit index = Len(lLog)
    lApplied,                       \* leader applied index = Len(lLog)
    lCut,                           \* leader last sealed cut index
    lCutTerm,                       \* term of entry at lCut
    lBase,                          \* leader WAL first_index (1..lCommit+1; > lNextIdx triggers snapshot)
    lGen,                           \* leader generation number
    lConfState,                     \* leader ConfState (set of Raft IDs)
    lTargetInc,                     \* active follower incarnation known to leader
    lTargetRaftId,                  \* active follower Raft ID known to leader
    lNextIdx,                       \* leader next_index for active follower
    lMatchIdx,                      \* leader match_index for active follower
    lNextTid,                       \* next transfer ID to allocate
    \* Follower durable identity & disk state
    fInc,                           \* follower member incarnation (1, 2, ...)
    fRaftId,                        \* follower Raft ID bound to fInc (2, 3, ...; never reused)
    wipedIncs,                      \* set of incarnations whose disk was wiped
    fDiskEmpty,                     \* TRUE immediately after WipeDisk until rejoin/install
    fCurrentGen,                    \* generation number CURRENT points to
    fNextGen,                       \* next unused local generation number
    curTuple,                       \* recoverable tuple of fCurrentGen
    prevTuple,                      \* previous durable tuple (kept while ~fCurrentSynced)
    prevWalLog,                     \* previous generation WAL suffix (kept while ~fCurrentSynced)
    prevDiskEmpty,                  \* previous disk-empty flag (kept while ~fCurrentSynced)
    fCurrentSynced,                 \* TRUE iff CURRENT parent dir sync completed
    curGenFilesSynced,              \* TRUE iff curTuple's staged files+dirs were synced before select
    fInPlaceDirty,                  \* TRUE iff InstallInPlace overwrote live generation mid-transfer
    fWalLog,                        \* follower durable WAL suffix entries above curTuple.walBaseIdx: Seq([idx, term])
    fTerm,                          \* follower durable hard-state term
    fCommit,                        \* follower durable hard-state commit index
    fApplied,                       \* follower durable applied index (curTuple.appliedCut + applied WAL suffix)
    fPubView,                       \* follower published view index
    fDataDigest,                    \* follower current applied data digest
    fReceipts,                      \* follower current applied receipts/dedup set
    fTombstones,                    \* follower current applied tombstones digest
    fDenySet,                       \* follower current applied deny set digest
    fConfState,                     \* follower current applied ConfState
    \* Follower volatile & staging state (lost on crash)
    fStatus,                        \* "up" | "down" | "wiped" | "refused"
    stageState,                     \* "idle" | "receiving" | "verified" | "files_synced" | "dirs_synced" | "selected"
    stageTid,                       \* active transfer identity being staged (or NoTid)
    stageTargetInc,                 \* incarnation the staged transfer targeted
    stageChunks,                    \* SUBSET ChunkIds received for stageTid
    stageTuple,                     \* candidate tuple being staged
    stageFilesSynced,               \* BOOLEAN: staged files synced
    stageDirsSynced,                \* BOOLEAN: staged dirs synced
    stagePendingAck,                \* tid waiting to be acknowledged after SelectRoot/SyncRootDir (or NoTid)
    fMaxSeenTid,                    \* highest valid transfer id seen by this incarnation
    \* Network
    chunkNet,                       \* set of in-flight chunk messages
    dupChunkNet,                    \* set of duplicated chunk messages (bounded by MaxDups)
    appendNet,                      \* set of in-flight AppendEntries messages
    ackNet,                         \* set of in-flight SnapAck messages
    \* Fault counters
    crashes, wipes, drops, dups, staleInjects,
    \* Ghost / verification observers
    fTornInstall,                   \* BOOLEAN: restart found incomplete/torn generation tuple
    ackedBeforeDurable,             \* BOOLEAN: SnapAck sent before durable install or valid restore fast-forward
    installedBehindCommit,          \* BOOLEAN: snapshot installed with cut <= pre-install durable commit
    acceptedStaleTransfer,          \* BOOLEAN: stale or foreign transfer accepted into staging
    phantomAckAccepted,             \* BOOLEAN: leader accepted SnapAck from replaced incarnation
    amnesiaVoterActive,             \* BOOLEAN: wiped empty disk booted active under old incarnation
    \* Exogenous schedule
    sched

leaderVars == <<lTerm, lLog, lCommit, lApplied, lCut, lCutTerm, lBase, lGen, lConfState,
                lTargetInc, lTargetRaftId, lNextIdx, lMatchIdx, lNextTid>>
fDurVars   == <<fInc, fRaftId, wipedIncs, fDiskEmpty, fCurrentGen, fNextGen,
                curTuple, prevTuple, prevWalLog, prevDiskEmpty, fCurrentSynced, curGenFilesSynced, fInPlaceDirty,
                fWalLog, fTerm, fCommit, fApplied, fPubView,
                fDataDigest, fReceipts, fTombstones, fDenySet, fConfState>>
fVolVars   == <<fStatus, stageState, stageTid, stageTargetInc, stageChunks, stageTuple,
                stageFilesSynced, stageDirsSynced, stagePendingAck, fMaxSeenTid>>
netVars    == <<chunkNet, dupChunkNet, appendNet, ackNet>>
ctrVars    == <<crashes, wipes, drops, dups, staleInjects>>
ghostVars  == <<fTornInstall, ackedBeforeDurable, installedBehindCommit,
                acceptedStaleTransfer, phantomAckAccepted, amnesiaVoterActive>>
vars == <<leaderVars, fDurVars, fVolVars, netVars, ctrVars, ghostVars, sched>>

\* ----------------------------------------------------------------------------------------------------------------
\* Helper Predicates

TotalFaults == crashes + wipes + drops + dups + staleInjects

Sched(e) == IF Record THEN Append(sched, e) ELSE sched

\* Highest durable log index currently held on the follower (WAL base + WAL suffix).
FollowerLastIdx == curTuple.walBaseIdx + Len(fWalLog)

\* Term of index `i` in the follower's durable state (base or WAL suffix), or 0 if unavailable.
FollowerTermAt(i) ==
    IF i = 0 THEN 0
    ELSE IF i = curTuple.walBaseIdx THEN curTuple.walBaseTerm
    ELSE IF i > curTuple.walBaseIdx /\ i <= FollowerLastIdx
         THEN fWalLog[i - curTuple.walBaseIdx].term
         ELSE 0

\* Does the follower's existing durable log already match (cut, cutTerm)?
FollowerWalMatches(cut, cutTerm) ==
    cut > 0 /\ cut <= FollowerLastIdx /\ FollowerTermAt(cut) = cutTerm

\* Is incoming chunk `m` stale or foreign relative to the follower's current state?
IsStaleChunk(m) ==
    \/ m.tid.group # GroupId
    \/ m.tid.term < fTerm
    \/ m.targetInc # fInc
    \/ m.tid.id < fMaxSeenTid
    \/ (stageState = "receiving" /\ m.tid # stageTid /\ m.tid.id <= stageTid.id)

\* Remove one copy of chunk `m` from chunkNet or dupChunkNet.
ConsumeChunk(m) ==
    \/ /\ m \in chunkNet /\ chunkNet' = chunkNet \ {m} /\ UNCHANGED dupChunkNet
    \/ /\ m \in dupChunkNet /\ dupChunkNet' = dupChunkNet \ {m} /\ UNCHANGED chunkNet

\* Clear volatile staging state.
ResetStage ==
    /\ stageState' = "idle"
    /\ stageTid' = NoTid
    /\ stageTargetInc' = 0
    /\ stageChunks' = {}
    /\ stageTuple' = EmptyTuple(fConfState)
    /\ stageFilesSynced' = FALSE
    /\ stageDirsSynced' = FALSE
    /\ stagePendingAck' = NoTid

\* Crash survivor annotation for version-2 snapshot schedule.
CrashSurviveRec(curKept, stagedKept) ==
    (IF ~fCurrentSynced
     THEN {[sector |-> [file |-> "current", n |-> fCurrentGen], kept |-> curKept]}
     ELSE {})
    \cup
    (IF fInPlaceDirty
     THEN {[sector |-> [file |-> "live_gen", n |-> fCurrentGen], kept |-> stagedKept]}
     ELSE IF ~curGenFilesSynced
          THEN {[sector |-> [file |-> "staged", n |-> fCurrentGen], kept |-> stagedKept]}
          ELSE {})

\* ----------------------------------------------------------------------------------------------------------------
\* Initial State

Init ==
    /\ lTerm = 1
    /\ lLog = <<>>
    /\ lCommit = 0
    /\ lApplied = 0
    /\ lCut = 0
    /\ lCutTerm = 0
    /\ lBase = 1
    /\ lGen = 0
    /\ lConfState = {LeaderRaftId, InitialFollowerRaftId}
    /\ lTargetInc = 1
    /\ lTargetRaftId = InitialFollowerRaftId
    /\ lNextIdx = 1
    /\ lMatchIdx = 0
    /\ lNextTid = 1
    /\ fInc = 1
    /\ fRaftId = InitialFollowerRaftId
    /\ wipedIncs = {}
    /\ fDiskEmpty = FALSE
    /\ fCurrentGen = 0
    /\ fNextGen = 1
    /\ curTuple = EmptyTuple({LeaderRaftId, InitialFollowerRaftId})
    /\ prevTuple = EmptyTuple({LeaderRaftId, InitialFollowerRaftId})
    /\ prevWalLog = <<>>
    /\ prevDiskEmpty = FALSE
    /\ fCurrentSynced = TRUE
    /\ curGenFilesSynced = TRUE
    /\ fInPlaceDirty = FALSE
    /\ fWalLog = <<>>
    /\ fTerm = 1
    /\ fCommit = 0
    /\ fApplied = 0
    /\ fPubView = 0
    /\ fDataDigest = <<>>
    /\ fReceipts = {}
    /\ fTombstones = {}
    /\ fDenySet = {}
    /\ fConfState = {LeaderRaftId, InitialFollowerRaftId}
    /\ fStatus = "up"
    /\ stageState = "idle"
    /\ stageTid = NoTid
    /\ stageTargetInc = 0
    /\ stageChunks = {}
    /\ stageTuple = EmptyTuple({LeaderRaftId, InitialFollowerRaftId})
    /\ stageFilesSynced = FALSE
    /\ stageDirsSynced = FALSE
    /\ stagePendingAck = NoTid
    /\ fMaxSeenTid = 0
    /\ chunkNet = {}
    /\ dupChunkNet = {}
    /\ appendNet = {}
    /\ ackNet = {}
    /\ crashes = 0 /\ wipes = 0 /\ drops = 0 /\ dups = 0 /\ staleInjects = 0
    /\ fTornInstall = FALSE
    /\ ackedBeforeDurable = FALSE
    /\ installedBehindCommit = FALSE
    /\ acceptedStaleTransfer = FALSE
    /\ phantomAckAccepted = FALSE
    /\ amnesiaVoterActive = FALSE
    /\ sched = <<>>

\* ----------------------------------------------------------------------------------------------------------------
\* Leader Actions: Commit, Cut, StepTerm, SendAppend, StartTransfer, DeliverSnapAck

\* Exogenous: leader commits and applies the next entry (index Len(lLog) + 1) in lTerm.
LeaderCommitEntry ==
    /\ Len(lLog) < MaxIdx
    /\ LET nextI == Len(lLog) + 1
           newEntry == [idx |-> nextI, term |-> lTerm]
           newLog == Append(lLog, newEntry)
       IN /\ lLog' = newLog
          /\ lCommit' = nextI
          /\ lApplied' = nextI
          /\ sched' = Sched([ev |-> "commit_entry", idx |-> nextI, term |-> lTerm])
    /\ UNCHANGED <<lTerm, lCut, lCutTerm, lBase, lGen, lConfState,
                   lTargetInc, lTargetRaftId, lNextIdx, lMatchIdx, lNextTid,
                   fDurVars, fVolVars, netVars, ctrVars, ghostVars>>

\* Exogenous: leader cuts at `cut` (seals generation, optionally drops WAL below cut + 1 beyond retained tail).
LeaderCut(cut, retainTail) ==
    /\ cut > lCut /\ cut <= lApplied
    /\ LET newBase == IF retainTail THEN lBase ELSE cut + 1
           cTerm == lLog[cut].term
       IN /\ lCut' = cut
          /\ lCutTerm' = cTerm
          /\ lBase' = newBase
          /\ lGen' = lGen + 1
          /\ sched' = Sched([ev |-> "leader_cut", cut |-> cut, retain_tail |-> retainTail])
    /\ UNCHANGED <<lTerm, lLog, lCommit, lApplied, lConfState,
                   lTargetInc, lTargetRaftId, lNextIdx, lMatchIdx, lNextTid,
                   fDurVars, fVolVars, netVars, ctrVars, ghostVars>>

\* Exogenous: leader advances to a higher term (makes older in-flight transfers stale by term).
LeaderStepTerm ==
    /\ lCommit > 0
    /\ lTerm < MaxTerms
    /\ lTerm' = lTerm + 1
    /\ sched' = Sched([ev |-> "leader_term", term |-> lTerm + 1])
    /\ UNCHANGED <<lLog, lCommit, lApplied, lCut, lCutTerm, lBase, lGen, lConfState,
                   lTargetInc, lTargetRaftId, lNextIdx, lMatchIdx, lNextTid,
                   fDurVars, fVolVars, netVars, ctrVars, ghostVars>>

\* Leader sends an AppendEntries for `lNextIdx` within its retained WAL [lBase..lCommit].
LeaderSendAppend(advCommit) ==
    /\ appendNet = {}
    /\ lNextIdx >= lBase /\ lNextIdx <= lCommit
    /\ LET idx == lNextIdx
           msg == [idx        |-> idx,
                   term       |-> lTerm,
                   entryTerm  |-> lLog[idx].term,
                   prevIdx    |-> idx - 1,
                   prevTerm   |-> TermAt(lLog, idx - 1),
                   commit     |-> IF advCommit THEN idx ELSE idx - 1,
                   targetInc  |-> lTargetInc]
       IN appendNet' = {msg}
    /\ UNCHANGED <<leaderVars, fDurVars, fVolVars, chunkNet, dupChunkNet, ackNet, ctrVars, ghostVars, sched>>

\* Leader initiates a chunked snapshot transfer at lCut when follower's nextIdx < lBase (compacted away).
StartTransfer ==
    /\ lCut > 0
    /\ lNextIdx < lBase
    /\ lNextTid <= MaxTransfers
    /\ LET tid == [group  |-> GroupId,
                   cut    |-> lCut,
                   term   |-> lTerm,
                   digest |-> DataDigest(lLog, lCut),
                   id     |-> lNextTid]
           snapConf == IF SnapshotWithoutConfig THEN {} ELSE lConfState
           snapRcpts == IF DropReceipts THEN {} ELSE ReceiptsAt(lCut)
           newChunks == {[tid         |-> tid,
                          chunk       |-> k,
                          cutTerm     |-> lCutTerm,
                          targetInc   |-> lTargetInc,
                          conf        |-> snapConf,
                          receipts    |-> snapRcpts,
                          tombstones  |-> TombstonesAt(lCut),
                          denySet     |-> DenyAt(lCut),
                          layout      |-> "sender",
                          afterCutGap |-> (lNextIdx < lBase)] : k \in ChunkIds}
       IN /\ chunkNet' = chunkNet \cup newChunks
          /\ lNextTid' = lNextTid + 1
    /\ UNCHANGED <<lTerm, lLog, lCommit, lApplied, lCut, lCutTerm, lBase, lGen, lConfState,
                   lTargetInc, lTargetRaftId, lNextIdx, lMatchIdx,
                   fDurVars, fVolVars, dupChunkNet, appendNet, ackNet, ctrVars, ghostVars, sched>>

\* Exogenous: network delivers a SnapAck to the leader.
\* Leader ignores phantom acks from replaced incarnations (`NoPhantomAckFromReplacedIncarnation`).
DeliverSnapAck(m) ==
    /\ m \in ackNet
    /\ ackNet' = ackNet \ {m}
    /\ IF m.inc = lTargetInc /\ m.raftId = lTargetRaftId
       THEN /\ lMatchIdx' = Max(lMatchIdx, m.cut)
            /\ lNextIdx' = Max(lNextIdx, m.cut + 1)
       ELSE UNCHANGED <<lMatchIdx, lNextIdx>>
    /\ sched' = Sched([ev |-> "deliver_ack", cut |-> m.cut, id |-> m.id, inc |-> m.inc])
    /\ UNCHANGED <<lTerm, lLog, lCommit, lApplied, lCut, lCutTerm, lBase, lGen, lConfState,
                   lTargetInc, lTargetRaftId, lNextTid,
                   fDurVars, fVolVars, chunkNet, dupChunkNet, appendNet, ctrVars, ghostVars>>

\* ----------------------------------------------------------------------------------------------------------------
\* Follower Log Append & Apply (Retained-Tail Replication and Post-Install Suffix Catch-Up)

\* Exogenous: follower receives AppendEntries from leader, persists to WAL suffix, advances fCommit.
DeliverAppend(m) ==
    /\ m \in appendNet
    /\ fStatus = "up"
    /\ appendNet' = appendNet \ {m}
    /\ IF m.targetInc = fInc /\ m.term >= fTerm
          /\ m.prevIdx = FollowerLastIdx
          /\ m.prevTerm = FollowerTermAt(m.prevIdx)
          /\ ~fDiskEmpty
       THEN /\ fTerm' = Max(fTerm, m.term)
            /\ fWalLog' = Append(fWalLog, [idx |-> m.idx, term |-> m.entryTerm])
            /\ fCommit' = Max(fCommit, Min(m.commit, m.idx))
            /\ UNCHANGED <<curTuple, prevTuple, prevWalLog, prevDiskEmpty>>
       ELSE UNCHANGED <<fTerm, fWalLog, fCommit, curTuple, prevTuple, prevWalLog, prevDiskEmpty>>
    /\ sched' = Sched([ev |-> "deliver_append", idx |-> m.idx, term |-> m.term])
    /\ UNCHANGED <<leaderVars, fInc, fRaftId, wipedIncs, fDiskEmpty, fCurrentGen, fNextGen,
                   fCurrentSynced, curGenFilesSynced, fInPlaceDirty,
                   fApplied, fPubView, fDataDigest, fReceipts, fTombstones, fDenySet, fConfState,
                   fVolVars, chunkNet, dupChunkNet, ackNet, ctrVars, ghostVars>>

\* Follower deterministically applies the next committed WAL suffix entry.
ApplyFollowerEntry ==
    /\ fStatus = "up" /\ ~fDiskEmpty
    /\ fApplied < fCommit /\ fApplied < FollowerLastIdx
    /\ LET nextA == fApplied + 1
           entry == fWalLog[nextA - curTuple.walBaseIdx]
       IN /\ fApplied' = nextA
          /\ fPubView' = nextA
          /\ fDataDigest' = Append(fDataDigest, entry)
          /\ fReceipts' = ReceiptsAt(nextA)
          /\ fTombstones' = TombstonesAt(nextA)
          /\ fDenySet' = DenyAt(nextA)
    /\ UNCHANGED <<leaderVars, fInc, fRaftId, wipedIncs, fDiskEmpty, fCurrentGen, fNextGen,
                   curTuple, prevTuple, prevWalLog, prevDiskEmpty, fCurrentSynced, curGenFilesSynced, fInPlaceDirty,
                   fWalLog, fTerm, fCommit, fConfState, fVolVars, netVars, ctrVars, ghostVars, sched>>

\* ----------------------------------------------------------------------------------------------------------------
\* Follower Snapshot Pipeline: RecvChunk -> VerifyAndOfferRestore -> SyncStagedFiles -> SyncStagedDirs
\*                             -> SelectRoot (CAS) -> SyncRootDir -> SendSnapAck

\* Exogenous: network delivers a snapshot chunk to the follower.
DeliverChunk(m) ==
    /\ m \in chunkNet \cup dupChunkNet
    /\ fStatus = "up"
    /\ ConsumeChunk(m)
    /\ LET stale == IsStaleChunk(m) IN
       IF stale /\ ~AcceptStaleTransfer
       THEN \* Reject stale or foreign chunk; leave staging untouched.
            UNCHANGED <<fDurVars, fVolVars, ghostVars>>
       ELSE \* Accept chunk into staging (either valid or mutant AcceptStaleTransfer).
            /\ stageState \in {"idle", "receiving"}
            /\ LET startingNew == (stageState = "idle" \/ m.tid.id > stageTid.id)
                   newChunks == IF startingNew THEN {m.chunk} ELSE stageChunks \cup {m.chunk}
                   candLayout == IF AdoptSenderLayout THEN m.layout ELSE "local"
                   candGen == IF InstallInPlace THEN fCurrentGen ELSE fNextGen
                   candTuple == MakeTuple(
                                    candGen,
                                    m.tid.cut,
                                    m.cutTerm,
                                    Max(fTerm, m.tid.term),
                                    m.tid.cut,
                                    m.conf,
                                    m.tid.cut,
                                    m.tid.cut,
                                    m.tid.digest,
                                    m.receipts,
                                    m.tombstones,
                                    m.denySet,
                                    candLayout,
                                    TRUE)
               IN /\ stageState' = "receiving"
                  /\ stageTid' = m.tid
                  /\ stageTargetInc' = m.targetInc
                  /\ stageChunks' = newChunks
                  /\ stageTuple' = candTuple
                  /\ stageFilesSynced' = FALSE
                  /\ stageDirsSynced' = FALSE
                  /\ fMaxSeenTid' = IF ~stale THEN Max(fMaxSeenTid, m.tid.id) ELSE fMaxSeenTid
                  /\ IF ~stale THEN fTerm' = Max(fTerm, m.tid.term) ELSE UNCHANGED fTerm
                  /\ acceptedStaleTransfer' = (acceptedStaleTransfer \/ stale)
                  /\ IF InstallInPlace
                     THEN /\ fInPlaceDirty' = TRUE
                          /\ curGenFilesSynced' = FALSE
                     ELSE UNCHANGED <<fInPlaceDirty, curGenFilesSynced>>
                  /\ UNCHANGED <<fInc, fRaftId, wipedIncs, fDiskEmpty, fCurrentGen, fNextGen,
                                 curTuple, prevTuple, prevWalLog, prevDiskEmpty, fCurrentSynced, fWalLog,
                                 fCommit, fApplied, fPubView, fDataDigest, fReceipts, fTombstones,
                                 fDenySet, fConfState, fStatus, stagePendingAck,
                                 fTornInstall, ackedBeforeDurable, installedBehindCommit,
                                 phantomAckAccepted, amnesiaVoterActive>>
    /\ sched' = Sched([ev    |-> "deliver_chunk",
                       chunk |-> m.chunk,
                       cut   |-> m.tid.cut,
                       group |-> m.tid.group,
                       id    |-> m.tid.id,
                       term  |-> m.tid.term])
    /\ UNCHANGED <<leaderVars, appendNet, ackNet, ctrVars>>

\* Verify complete staged chunk set outside the owner loop (Task 2.13 amendment: transfer is
\* authenticated, fully staged and verified before being offered to raft `step` / `restore`).
VerifyStaged ==
    /\ fStatus = "up"
    /\ stageState = "receiving"
    /\ stageChunks = ChunkIds
    /\ stageState' = "verified"
    /\ UNCHANGED <<leaderVars, fDurVars, fStatus, stageTid, stageTargetInc, stageChunks,
                   stageTuple, stageFilesSynced, stageDirsSynced,
                   stagePendingAck, fMaxSeenTid, netVars, ctrVars, ghostVars, sched>>

\* Exogenous disk completion: staged sealed files, metadata tables, WAL base and root file synced.
SyncStagedFiles ==
    /\ fStatus = "up"
    /\ stageState = "verified"
    /\ stageFilesSynced' = TRUE
    /\ stageState' = "files_synced"
    /\ sched' = Sched([ev |-> "stage_files_sync", gen |-> stageTuple.gen, ok |-> TRUE])
    /\ UNCHANGED <<leaderVars, fDurVars, fStatus, stageTid, stageTargetInc, stageChunks,
                   stageTuple, stageDirsSynced, stagePendingAck, fMaxSeenTid,
                   netVars, ctrVars, ghostVars>>

\* Exogenous disk completion: staging directory and parent directory synced.
SyncStagedDirs ==
    /\ fStatus = "up"
    /\ stageState = "files_synced"
    /\ stageDirsSynced' = TRUE
    /\ stageState' = "dirs_synced"
    /\ sched' = Sched([ev |-> "stage_dirs_sync", gen |-> stageTuple.gen, ok |-> TRUE])
    /\ UNCHANGED <<leaderVars, fDurVars, fStatus, stageTid, stageTargetInc, stageChunks,
                   stageTuple, stageFilesSynced, stagePendingAck, fMaxSeenTid,
                   netVars, ctrVars, ghostVars>>

\* Owner-loop raft `restore` + atomic single-tuple root compare-and-swap (`CURRENT` -> stageTuple.gen).
\* Normally requires `stageState = "dirs_synced"`; mutant SelectBeforeSync allows from "verified".
\* Evaluates `restore` preconditions atomically with root selection so concurrent appends cannot race:
\*   1) Ignore if cut <= fCommit (unless mutant InstallOlderSnapshot); no files selected.
\*   2) Refuse if ConfState is empty or missing local fRaftId (unless mutant SnapshotWithoutConfig); no files selected.
\*   3) Fast-forward matching durable WAL with NO generation install if WAL already matches (cut, cutTerm).
\*   4) Otherwise commit the single recoverable tuple via one root compare-and-swap.
SelectRoot ==
    /\ fStatus = "up"
    /\ (stageState = "dirs_synced" \/ (SelectBeforeSync /\ stageState = "verified"))
    /\ LET newGen == stageTuple.gen
           syncedDeps == (stageFilesSynced /\ stageDirsSynced)
           cut == stageTuple.appliedCut
           cutTerm == stageTuple.walBaseTerm
           staleAtSelect == (stageTid.term < fTerm \/ stageTargetInc # fInc)
           behindCommit == (cut <= fCommit)
           confMissingLocal == (fRaftId \notin stageTuple.confState)
           canFastForward == (~behindCommit /\ ~confMissingLocal /\ ~fDiskEmpty
                              /\ ~InstallInPlace /\ ~SelectBeforeSync
                              /\ ~AdoptSenderLayout /\ ~DropReceipts /\ ~SnapshotWithoutConfig
                              /\ FollowerWalMatches(cut, cutTerm))
       IN IF staleAtSelect /\ ~AcceptStaleTransfer
          THEN \* Transfer became stale while staging; discard without selecting files.
               /\ ResetStage
               /\ UNCHANGED <<fDurVars, fStatus, fMaxSeenTid, ackNet, ghostVars>>
          ELSE IF behindCommit /\ ~InstallOlderSnapshot
          THEN \* Snapshot at or below receiver commit is ignored; discard staging without selecting files.
               /\ ResetStage
               /\ UNCHANGED <<fDurVars, fStatus, fMaxSeenTid, ackNet, ghostVars>>
          ELSE IF confMissingLocal /\ ~SnapshotWithoutConfig
               THEN \* Raft restore refuses ConfState without local Raft ID; no files selected.
                    /\ ResetStage
                    /\ UNCHANGED <<fDurVars, fStatus, fMaxSeenTid, ackNet, ghostVars>>
               ELSE IF canFastForward
                    THEN \* Raft restore fast-forwards matching durable log with NO generation install!
                         /\ fCommit' = cut
                         /\ ResetStage
                         /\ ackNet' = ackNet \cup {[cut |-> cut, id |-> stageTid.id,
                                                    inc |-> fInc, raftId |-> fRaftId]}
                         /\ UNCHANGED <<fInc, fRaftId, wipedIncs, fDiskEmpty, fCurrentGen, fNextGen,
                                        curTuple, prevTuple, prevWalLog, prevDiskEmpty, fCurrentSynced,
                                        curGenFilesSynced, fInPlaceDirty, fWalLog, fTerm,
                                        fApplied, fPubView, fDataDigest, fReceipts,
                                        fTombstones, fDenySet, fConfState, fStatus, fMaxSeenTid,
                                        ghostVars>>
                    ELSE /\ prevTuple' = curTuple
                         /\ prevWalLog' = fWalLog
                         /\ prevDiskEmpty' = fDiskEmpty
                         /\ fCurrentGen' = newGen
                         /\ fNextGen' = IF InstallInPlace THEN fNextGen ELSE fNextGen + 1
                         /\ curTuple' = stageTuple
                         /\ fCurrentSynced' = FALSE
                         /\ curGenFilesSynced' = syncedDeps
                         /\ fInPlaceDirty' = FALSE
                         /\ fDiskEmpty' = FALSE
                         /\ fWalLog' = <<>>
                         /\ fTerm' = Max(fTerm, stageTuple.raftTerm)
                         /\ fCommit' = stageTuple.raftCommit
                         /\ fApplied' = cut
                         /\ fPubView' = stageTuple.pubView
                         /\ fDataDigest' = stageTuple.dataDigest
                         /\ fReceipts' = stageTuple.receipts
                         /\ fTombstones' = stageTuple.tombstones
                         /\ fDenySet' = stageTuple.denySet
                         /\ fConfState' = stageTuple.confState
                         /\ stageState' = "selected"
                         /\ stagePendingAck' = stageTid
                         /\ installedBehindCommit' = (installedBehindCommit \/ cut <= fCommit)
                         /\ UNCHANGED <<fInc, fRaftId, wipedIncs,
                                        fStatus, stageTid, stageTargetInc, stageChunks, stageTuple,
                                        stageFilesSynced, stageDirsSynced, fMaxSeenTid, ackNet,
                                        fTornInstall, ackedBeforeDurable, acceptedStaleTransfer,
                                        phantomAckAccepted, amnesiaVoterActive>>
    /\ UNCHANGED <<leaderVars, chunkNet, dupChunkNet, appendNet, ctrVars, sched>>

\* Exogenous disk completion: `CURRENT` parent directory sync completes.
SyncRootDir ==
    /\ fStatus = "up"
    /\ ~fCurrentSynced
    /\ fCurrentSynced' = TRUE
    /\ prevTuple' = curTuple
    /\ prevWalLog' = <<>>
    /\ prevDiskEmpty' = FALSE
    /\ sched' = Sched([ev |-> "root_dir_sync", gen |-> fCurrentGen, ok |-> TRUE])
    /\ UNCHANGED <<leaderVars, fInc, fRaftId, wipedIncs, fDiskEmpty, fCurrentGen, fNextGen,
                   curTuple, curGenFilesSynced, fInPlaceDirty, fWalLog,
                   fTerm, fCommit, fApplied, fPubView, fDataDigest, fReceipts, fTombstones,
                   fDenySet, fConfState, fVolVars, netVars, ctrVars, ghostVars>>

\* Follower sends SnapAck to leader after durable install (or prematurely under mutant AckBeforeInstall).
SendSnapAck ==
    /\ fStatus = "up"
    /\ \/ \* Normal durable ack: root CAS + parent dir sync completed.
          /\ stageState = "selected" /\ fCurrentSynced /\ stagePendingAck # NoTid
          /\ ackNet' = ackNet \cup {[cut |-> stagePendingAck.cut,
                                     id  |-> stagePendingAck.id,
                                     inc |-> fInc,
                                     raftId |-> fRaftId]}
          /\ ackedBeforeDurable' = (ackedBeforeDurable \/ ~curGenFilesSynced \/ ~fCurrentSynced)
          /\ ResetStage
       \/ \* Mutant AckBeforeInstall: acknowledges before durable root CAS + sync complete.
          /\ AckBeforeInstall
          /\ stageState \in {"receiving", "verified", "files_synced", "dirs_synced", "selected"}
          /\ ~(stageState = "selected" /\ fCurrentSynced)
          /\ stageTid # NoTid
          /\ ackNet' = ackNet \cup {[cut |-> stageTid.cut,
                                     id  |-> stageTid.id,
                                     inc |-> fInc,
                                     raftId |-> fRaftId]}
          /\ ackedBeforeDurable' = TRUE
          /\ ResetStage
    /\ UNCHANGED <<leaderVars, fDurVars, fStatus, fMaxSeenTid,
                   chunkNet, dupChunkNet, appendNet, ctrVars,
                   fTornInstall, installedBehindCommit, acceptedStaleTransfer,
                   phantomAckAccepted, amnesiaVoterActive, sched>>

\* ----------------------------------------------------------------------------------------------------------------
\* Faults: Crash, Restart, WipeDisk, Rejoin, Network Drop/Dup, InjectStale

\* Exogenous: follower crashes / process dies at ANY step.
CrashFollower ==
    /\ fStatus = "up"
    /\ crashes < MaxCrashes /\ TotalFaults < MaxFaults
    /\ crashes' = crashes + 1
    /\ fStatus' = "down"
    /\ ResetStage
    /\ \/ \* Case A: unsynced CURRENT reverts to previous synced generation (or CURRENT was already synced).
          /\ IF ~fCurrentSynced
             THEN /\ curTuple' = prevTuple
                  /\ fCurrentGen' = prevTuple.gen
                  /\ fWalLog' = prevWalLog
                  /\ prevWalLog' = <<>>
                  /\ fDiskEmpty' = prevDiskEmpty
                  /\ prevDiskEmpty' = FALSE
                  /\ fCurrentSynced' = TRUE
                  /\ curGenFilesSynced' = TRUE
                  /\ fInPlaceDirty' = FALSE
                  /\ sched' = Sched([ev |-> "crash", node |-> "follower",
                                     survive |-> CrashSurviveRec("synced", "synced")])
                  /\ UNCHANGED prevTuple
             ELSE IF fInPlaceDirty \/ ~curGenFilesSynced
                  THEN \* Live generation files were dirty/unsynced: crash tears the generation!
                       /\ curTuple' = [curTuple EXCEPT !.complete = FALSE]
                       /\ fInPlaceDirty' = FALSE
                       /\ sched' = Sched([ev |-> "crash", node |-> "follower",
                                          survive |-> CrashSurviveRec("synced", "unsynced")])
                       /\ UNCHANGED <<prevTuple, fWalLog, prevWalLog, fDiskEmpty, prevDiskEmpty,
                                      fCurrentGen, fCurrentSynced, curGenFilesSynced>>
                  ELSE \* Clean durable generation survives intact.
                       /\ sched' = Sched([ev |-> "crash", node |-> "follower",
                                          survive |-> {}])
                       /\ UNCHANGED <<curTuple, prevTuple, fWalLog, prevWalLog, fDiskEmpty, prevDiskEmpty,
                                      fCurrentGen, fCurrentSynced, curGenFilesSynced, fInPlaceDirty>>
       \/ \* Case B: unsynced CURRENT survives crash (SelectRoot happened before SyncRootDir).
          /\ ~fCurrentSynced
          /\ fCurrentSynced' = TRUE
          /\ prevTuple' = curTuple
          /\ prevWalLog' = <<>>
          /\ prevDiskEmpty' = FALSE
          /\ IF ~curGenFilesSynced
             THEN \* Unsynced staged files lost while CURRENT survived -> torn generation!
                  /\ curTuple' = [curTuple EXCEPT !.complete = FALSE]
                  /\ sched' = Sched([ev |-> "crash", node |-> "follower",
                                     survive |-> CrashSurviveRec("unsynced", "unsynced")])
             ELSE \* Staged files and dirs were already synced before SelectRoot -> clean new generation!
                  /\ UNCHANGED curTuple
                  /\ sched' = Sched([ev |-> "crash", node |-> "follower",
                                     survive |-> CrashSurviveRec("unsynced", "synced")])
          /\ UNCHANGED <<fWalLog, fDiskEmpty, fCurrentGen, curGenFilesSynced, fInPlaceDirty>>
    /\ UNCHANGED <<leaderVars, fInc, fRaftId, wipedIncs, fNextGen,
                   fTerm, fCommit, fApplied, fPubView,
                   fDataDigest, fReceipts, fTombstones, fDenySet, fConfState, fMaxSeenTid,
                   netVars, wipes, drops, dups, staleInjects, ghostVars>>

\* Exogenous: follower restarts and recovers whole from curTuple + fWalLog.
RestartFollower ==
    /\ fStatus = "down"
    /\ fStatus' = "up"
    /\ IF ~curTuple.complete
       THEN /\ fTornInstall' = TRUE
            /\ UNCHANGED <<fCommit, fApplied, fPubView, fDataDigest, fReceipts, fTombstones, fDenySet, fConfState>>
       ELSE /\ fTornInstall' = fTornInstall
            /\ fCommit' = Max(curTuple.raftCommit, Min(fCommit, FollowerLastIdx))
            /\ fApplied' = curTuple.appliedCut
            /\ fPubView' = curTuple.pubView
            /\ fDataDigest' = curTuple.dataDigest
            /\ fReceipts' = curTuple.receipts
            /\ fTombstones' = curTuple.tombstones
            /\ fDenySet' = curTuple.denySet
            /\ fConfState' = curTuple.confState
    /\ sched' = Sched([ev |-> "restart", node |-> "follower"])
    /\ UNCHANGED <<leaderVars, fInc, fRaftId, wipedIncs, fDiskEmpty, fCurrentGen, fNextGen,
                   curTuple, prevTuple, prevWalLog, prevDiskEmpty, fCurrentSynced, curGenFilesSynced, fInPlaceDirty,
                   fWalLog, fTerm,
                   stageState, stageTid, stageTargetInc, stageChunks, stageTuple,
                   stageFilesSynced, stageDirsSynced, stagePendingAck, fMaxSeenTid,
                   netVars, ctrVars,
                   ackedBeforeDurable, installedBehindCommit, acceptedStaleTransfer,
                   phantomAckAccepted, amnesiaVoterActive>>

\* Exogenous: follower disk is completely wiped.
WipeDisk ==
    /\ fStatus \in {"up", "down"}
    /\ wipes < MaxWipes /\ TotalFaults < MaxFaults
    /\ wipes' = wipes + 1
    /\ wipedIncs' = wipedIncs \cup {fInc}
    /\ fDiskEmpty' = TRUE
    /\ fStatus' = "wiped"
    /\ fCurrentGen' = 0
    /\ fNextGen' = 1
    /\ curTuple' = EmptyTuple({})
    /\ prevTuple' = EmptyTuple({})
    /\ prevWalLog' = <<>>
    /\ prevDiskEmpty' = TRUE
    /\ fCurrentSynced' = TRUE
    /\ curGenFilesSynced' = TRUE
    /\ fInPlaceDirty' = FALSE
    /\ fWalLog' = <<>>
    /\ fTerm' = 0
    /\ fCommit' = 0
    /\ fApplied' = 0
    /\ fPubView' = 0
    /\ fDataDigest' = <<>>
    /\ fReceipts' = {}
    /\ fTombstones' = {}
    /\ fDenySet' = {}
    /\ fConfState' = {}
    /\ fMaxSeenTid' = 0
    /\ ResetStage
    /\ sched' = Sched([ev |-> "wipe_disk", node |-> "follower"])
    /\ UNCHANGED <<leaderVars, fInc, fRaftId, netVars, crashes, drops, dups, staleInjects, ghostVars>>

\* Exogenous: wiped node rejoins as a NEW incarnation with a never-reused Raft ID.
RejoinNewIncarnation ==
    /\ fStatus \in {"wiped", "refused"}
    /\ LET newInc == fInc + 1
           newRaftId == fRaftId + 1
           newConf == {LeaderRaftId, newRaftId}
       IN /\ fInc' = newInc
          /\ fRaftId' = newRaftId
          /\ fStatus' = "up"
          /\ curTuple' = EmptyTuple(newConf)
          /\ prevTuple' = EmptyTuple(newConf)
          /\ prevWalLog' = <<>>
          /\ prevDiskEmpty' = TRUE
          /\ fConfState' = newConf
          /\ lConfState' = newConf
          /\ lTargetInc' = newInc
          /\ lTargetRaftId' = newRaftId
          /\ lNextIdx' = 1
          /\ lMatchIdx' = 0
          /\ sched' = Sched([ev |-> "rejoin", inc |-> newInc, node |-> "follower"])
    /\ UNCHANGED <<lTerm, lLog, lCommit, lApplied, lCut, lCutTerm, lBase, lGen, lNextTid,
                   wipedIncs, fDiskEmpty, fCurrentGen, fNextGen, fCurrentSynced, curGenFilesSynced,
                   fInPlaceDirty, fWalLog, fTerm, fCommit, fApplied, fPubView,
                   fDataDigest, fReceipts, fTombstones, fDenySet,
                   stageState, stageTid, stageTargetInc, stageChunks, stageTuple,
                   stageFilesSynced, stageDirsSynced, stagePendingAck, fMaxSeenTid,
                   netVars, ctrVars, ghostVars>>

\* Exogenous: wiped empty disk attempts to boot under its OLD incarnation/identity.
\* Normally refused (`NoAmnesiaVoter`); mutant RejoinWithOldIdentityEmpty lets it boot as an active voter!
AttemptOldIdentityRejoin ==
    /\ fStatus = "wiped"
    /\ fInc \in wipedIncs
    /\ IF RejoinWithOldIdentityEmpty
       THEN /\ fStatus' = "up"
            /\ amnesiaVoterActive' = TRUE
       ELSE /\ fStatus' = "refused"
            /\ UNCHANGED amnesiaVoterActive
    /\ sched' = Sched([ev |-> "rejoin", inc |-> fInc, node |-> "follower"])
    /\ UNCHANGED <<leaderVars, fDurVars,
                   stageState, stageTid, stageTargetInc, stageChunks, stageTuple,
                   stageFilesSynced, stageDirsSynced, stagePendingAck, fMaxSeenTid,
                   netVars, ctrVars,
                   fTornInstall, ackedBeforeDurable, installedBehindCommit,
                   acceptedStaleTransfer, phantomAckAccepted>>

\* Exogenous: network drops an in-flight chunk.
DropChunk(m) ==
    /\ m \in chunkNet \cup dupChunkNet
    /\ drops < MaxDrops /\ TotalFaults < MaxFaults
    /\ ConsumeChunk(m)
    /\ drops' = drops + 1
    /\ sched' = Sched([ev |-> "drop_chunk", chunk |-> m.chunk, id |-> m.tid.id])
    /\ UNCHANGED <<leaderVars, fDurVars, fVolVars, appendNet, ackNet,
                   crashes, wipes, dups, staleInjects, ghostVars>>

\* Exogenous: network duplicates an in-flight chunk.
DuplicateChunk(m) ==
    /\ m \in chunkNet /\ m \notin dupChunkNet
    /\ dups < MaxDups /\ TotalFaults < MaxFaults
    /\ dupChunkNet' = dupChunkNet \cup {m}
    /\ dups' = dups + 1
    /\ sched' = Sched([ev |-> "duplicate_chunk", chunk |-> m.chunk, id |-> m.tid.id])
    /\ UNCHANGED <<leaderVars, fDurVars, fVolVars, chunkNet, appendNet, ackNet,
                   crashes, wipes, drops, staleInjects, ghostVars>>

\* Exogenous: inject a stale/foreign transfer or a snapshot missing the local Raft ID.
InjectStale(kind) ==
    /\ fStatus = "up"
    /\ staleInjects < MaxStaleInjects /\ TotalFaults < MaxFaults
    /\ lCut > 0
    /\ staleInjects' = staleInjects + 1
    /\ LET badGroup == IF kind = "foreign_group" THEN ForeignGroup ELSE GroupId
           badTerm  == IF kind = "stale_term" THEN 0 ELSE lTerm
           badConf  == IF kind = "missing_local_id" THEN {LeaderRaftId} ELSE lConfState
           injId    == IF kind = "missing_local_id" THEN MaxTransfers + staleInjects + 1 ELSE 0
           tid      == [group  |-> badGroup,
                        cut    |-> lCut,
                        term   |-> badTerm,
                        digest |-> DataDigest(lLog, lCut),
                        id     |-> injId]
           chunks   == IF kind = "missing_local_id" THEN ChunkIds ELSE {1}
           newChunks == {[tid         |-> tid,
                          chunk       |-> k,
                          cutTerm     |-> lCutTerm,
                          targetInc   |-> fInc,
                          conf        |-> badConf,
                          receipts    |-> ReceiptsAt(lCut),
                          tombstones  |-> TombstonesAt(lCut),
                          denySet     |-> DenyAt(lCut),
                          layout      |-> "sender",
                          afterCutGap |-> FALSE] : k \in chunks}
       IN chunkNet' = chunkNet \cup newChunks
    /\ sched' = Sched([ev |-> "inject_stale", kind |-> kind])
    /\ UNCHANGED <<leaderVars, fDurVars, fVolVars, dupChunkNet, appendNet, ackNet,
                   crashes, wipes, drops, dups, ghostVars>>

\* ----------------------------------------------------------------------------------------------------------------
\* Next-State Relation & Specification

Next ==
    \/ LeaderCommitEntry
    \/ \E cut \in (lCut + 1)..lApplied, retain \in BOOLEAN : LeaderCut(cut, retain)
    \/ LeaderStepTerm
    \/ \E adv \in BOOLEAN : LeaderSendAppend(adv)
    \/ StartTransfer
    \/ \E m \in ackNet : DeliverSnapAck(m)
    \/ \E m \in appendNet : DeliverAppend(m)
    \/ ApplyFollowerEntry
    \/ \E m \in chunkNet \cup dupChunkNet : DeliverChunk(m) \/ DropChunk(m)
    \/ \E m \in chunkNet : DuplicateChunk(m)
    \/ VerifyStaged
    \/ SyncStagedFiles
    \/ SyncStagedDirs
    \/ SelectRoot
    \/ SyncRootDir
    \/ SendSnapAck
    \/ CrashFollower
    \/ RestartFollower
    \/ WipeDisk
    \/ RejoinNewIncarnation
    \/ AttemptOldIdentityRejoin
    \/ \E k \in {"foreign_group", "stale_term", "missing_local_id"} : InjectStale(k)

Spec == Init /\ [][Next]_vars

\* ----------------------------------------------------------------------------------------------------------------
\* Invariants (`\* obligation: I-rmodel-4` and `I-rmodel-5`)

TypeOK ==
    /\ lTerm \in 1..MaxTerms
    /\ Len(lLog) <= MaxIdx
    /\ lCommit = Len(lLog) /\ lApplied = Len(lLog)
    /\ lCut \in 0..MaxIdx /\ lBase \in 1..(MaxIdx + 1)
    /\ fStatus \in {"up", "down", "wiped", "refused"}
    /\ stageState \in {"idle", "receiving", "verified", "files_synced", "dirs_synced", "selected"}
    /\ fInc >= 1 /\ fRaftId >= InitialFollowerRaftId
    /\ fCommit \in 0..MaxIdx /\ fApplied \in 0..MaxIdx /\ fPubView \in 0..MaxIdx
    /\ fCurrentSynced \in BOOLEAN /\ curGenFilesSynced \in BOOLEAN

\* obligation: I-rmodel-4
InstallIsAllOrNothing ==
    /\ ~fTornInstall
    /\ (fStatus = "up" => curTuple.complete)
    /\ (fStatus = "up" /\ fCurrentGen > 0 =>
            /\ curTuple.walBaseIdx = curTuple.appliedCut
            /\ curTuple.pubView = curTuple.appliedCut
            /\ curTuple.raftCommit = curTuple.appliedCut
            /\ curTuple.appliedCut <= Len(lLog)
            /\ curTuple.walBaseTerm = TermAt(lLog, curTuple.appliedCut))

\* obligation: I-rmodel-4
ReceiverAcksOnlyAfterDurableInstall == ~ackedBeforeDurable

\* obligation: I-rmodel-4
NeverInstallBehindCommit == ~installedBehindCommit

\* obligation: I-rmodel-4
InstalledStateEqualsLeaderStateAtCut ==
    (fStatus = "up" /\ fCurrentGen > 0) =>
        LET c == curTuple.appliedCut IN
        /\ c > 0 /\ c <= Len(lLog)
        /\ curTuple.walBaseIdx = c
        /\ curTuple.walBaseTerm = TermAt(lLog, c)
        /\ curTuple.dataDigest = DataDigest(lLog, c)
        /\ curTuple.receipts = ReceiptsAt(c)
        /\ curTuple.tombstones = TombstonesAt(c)
        /\ curTuple.denySet = DenyAt(c)
        /\ curTuple.confState = lConfState

\* obligation: I-rmodel-4
InstallPreservesReceiptsAndDedup ==
    (fStatus = "up" /\ fCurrentGen > 0) =>
        curTuple.receipts = ReceiptsAt(curTuple.appliedCut)

\* obligation: I-rmodel-4
ConfigTravelsWithSnapshot ==
    (fStatus = "up" /\ fCurrentGen > 0) =>
        /\ curTuple.confState # {}
        /\ fRaftId \in curTuple.confState
        /\ LeaderRaftId \in curTuple.confState

\* obligation: I-rmodel-4
LocalLayoutNeverAdopted ==
    curTuple.layout = "local"

\* obligation: I-rmodel-4
StaleTransferRejected == ~acceptedStaleTransfer

\* obligation: I-rmodel-4
RejoinReachesLeaderState ==
    (fStatus = "up" /\ ~fDiskEmpty /\ fApplied = lApplied /\ lApplied > 0) =>
        /\ fDataDigest = DataDigest(lLog, lApplied)
        /\ fReceipts = ReceiptsAt(lApplied)
        /\ fTombstones = TombstonesAt(lApplied)
        /\ fDenySet = DenyAt(lApplied)
        /\ fConfState = lConfState

\* obligation: I-rmodel-4
NoPhantomAckFromReplacedIncarnation ==
    /\ ~phantomAckAccepted
    /\ (fStatus = "up" /\ fInc = lTargetInc /\ fDiskEmpty => lMatchIdx = 0)

\* obligation: I-rmodel-4
NoAmnesiaVoter ==
    /\ ~amnesiaVoterActive
    /\ (fStatus = "up" => fInc \notin wipedIncs)

ExoEvents == {"commit_entry", "leader_cut", "leader_term", "deliver_chunk",
              "drop_chunk", "duplicate_chunk", "inject_stale", "deliver_append",
              "deliver_ack", "stage_files_sync", "stage_dirs_sync", "root_dir_sync",
              "crash", "restart", "wipe_disk", "rejoin"}

\* obligation: I-rmodel-5
ScheduleExogenousOnly ==
    /\ \A k \in 1..Len(sched) : sched[k].ev \in ExoEvents
    /\ ~Record => sched = <<>>

\* ----------------------------------------------------------------------------------------------------------------
\* Reachability Witnesses (`\* obligation: I-rmodel-5`): each is VIOLATED iff its step is reachable.

\* obligation: I-rmodel-5
Unreachable_InstallAfterCut ==
    [][~(fStatus = "up" /\ stageState = "selected" /\ fCurrentSynced
         /\ stagePendingAck # NoTid /\ stageState' = "idle"
         /\ curTuple.appliedCut > 0 /\ lBase > 1)]_vars

\* obligation: I-rmodel-5
Unreachable_StaleTransferRejected ==
    [][~(fStatus = "up" /\ fStatus' = "up"
         /\ \E m \in chunkNet \cup dupChunkNet :
                IsStaleChunk(m) /\ ~(m \in chunkNet' \cup dupChunkNet')
                /\ drops' = drops /\ stageState' = stageState
                /\ stageChunks' = stageChunks /\ ~acceptedStaleTransfer')]_vars

\* obligation: I-rmodel-5
Unreachable_CrashAfterSelectBeforeAck ==
    [][~(fStatus = "up" /\ fStatus' = "down"
         /\ stageState = "selected" /\ stagePendingAck # NoTid)]_vars

\* obligation: I-rmodel-5
Unreachable_WipedRejoinNewIncarnation ==
    [][~(fStatus' = "up" /\ fInc' > 1 /\ fCurrentGen' > 0 /\ fApplied' > 0
         /\ fApplied' = curTuple'.appliedCut)]_vars

\* obligation: I-rmodel-5
Unreachable_RejoinReachesLeaderState ==
    [][~(fStatus' = "up" /\ fInc' > 1 /\ fCurrentGen' > 0
         /\ curTuple'.appliedCut < lApplied'
         /\ fApplied' = lApplied'
         /\ fDataDigest' = DataDigest(lLog', lApplied')
         /\ fReceipts' = ReceiptsAt(lApplied')
         /\ fTombstones' = TombstonesAt(lApplied')
         /\ fDenySet' = DenyAt(lApplied')
         /\ fConfState' = lConfState')]_vars

\* obligation: I-rmodel-5
Unreachable_RestoreFastForward ==
    [][~(fStatus = "up" /\ stageState = "dirs_synced" /\ stageState' = "idle"
         /\ fCurrentGen' = fCurrentGen /\ fCommit' > fCommit)]_vars

\* obligation: I-rmodel-5
Unreachable_ConfStateMissingLocalIdRefused ==
    [][~(fStatus = "up" /\ stageState = "dirs_synced"
         /\ fRaftId \notin stageTuple.confState
         /\ stageState' = "idle" /\ fCurrentGen' = fCurrentGen)]_vars

\* obligation: I-rmodel-5
Unreachable_PhantomAckIgnored ==
    [][~(\E m \in ackNet :
             m \notin ackNet' /\ (m.inc # lTargetInc \/ m.raftId # lTargetRaftId))]_vars

=============================================================================
