--------------------------- MODULE Membership ---------------------------
\* Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0
\*
\* Membership transitions through the log (joint consensus, learners, leave,
\* replace-node), placement intent vs actual membership across slots and control,
\* never-reused Raft IDs per `(node ID, member incarnation)`, bootstrapping learner
\* admission via control membership record (not snapshot ConfState), node-local
\* layout guard (never replicated), and member handshake (format/layout version
\* and incarnation; ordinary lag is not refusal).
\* (Task 2.5; docs/superpowers/plans/2026-11-29-rust-rewrite-phase2.md).
\*
\* Amendments bound here:
\*   - A voter is a durable `(node ID, member incarnation)` bound to a never-reused
\*     Raft ID allocated by control (old and new incarnations of one node differ).
\*   - A bootstrapping learner is admitted by the control membership record, not by
\*     the snapshot's ConfState.
\*   - Ordinary lag is not refusal.
\*   - `OrphanJointIsLeft` is both a liveness-free safety check that after a leader
\*     change a controller can propose the leave (`I-rmodel-6`) and a leave-after-
\*     step-down recovery witness (`Unreachable_OrphanJointLeft`, `I-rmodel-7`).
\*   - Placement intent is distinct from actual membership.
\*
\* `Record` keeps `sched`, the sequence of exogenous version-2 membership events:
\*   propose_data, add_learner, handshake, install_snapshot, replicate,
\*   propose_joint, propose_remove, propose_leave, step_down, elect,
\*   wipe_voter, lag_voter, bad_format, local_layout.

EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Nodes,                          \* physical nodes (e.g. {n1, n2, n3, n4})
    InitNode1,                      \* initial voter 1 physical node
    InitNode2,                      \* initial voter 2 physical node
    InitNode3,                      \* initial voter 3 physical node
    PrimarySlot,                    \* slot undergoing Raft log membership changes
    OtherSlot,                      \* second fixed slot (for SlotIdentityFixed / placement)
    Key1,                           \* accepted record key routed to PrimarySlot
    Key2,                           \* accepted record key routed to OtherSlot
    MaxTerms,                       \* max leadership term
    MaxLog,                         \* max entries in group log
    MaxData,                        \* max data proposals
    MaxChanges,                     \* max control add-learner / replace-node workflows
    MaxWipes,                       \* max voter disk wipes
    MaxLags,                        \* max ordinary-lag events
    MaxBadFormat,                   \* max incompatible format/layout handshake events
    MaxLocalPublishes,              \* max node-local layout CAS publishes
    MaxStepDowns,                   \* max leader step-downs
    MaxFaults,                      \* total combined faults (wipes + lags + badFormats + stepDowns)
    \* Negative mutation switches (each enables exactly one wrong transition; all FALSE in `correct`):
    PromoteBeforeCatchUp,
    RemoveBeforePromote,
    TwoChangesInFlight,
    SkipJointForTwoChanges,
    PlaceTwoVotersOnOneNode,
    RehashOnMove,
    AdmitOldFormatMember,
    ReplicateLayout,
    VoteWithEmptyState,
    Record                          \* keep exogenous schedule in `sched`

ASSUME /\ {InitNode1, InitNode2, InitNode3} \subseteq Nodes
       /\ Cardinality({InitNode1, InitNode2, InitNode3}) = 3
       /\ Cardinality(Nodes) >= 4
       /\ PrimarySlot # OtherSlot
       /\ Key1 # Key2
       /\ MaxTerms \in 1..4
       /\ MaxLog \in 1..6
       /\ MaxData \in 0..3
       /\ MaxChanges \in 0..3
       /\ \A c \in {MaxWipes, MaxLags, MaxBadFormat, MaxLocalPublishes, MaxStepDowns} : c \in 0..3
       /\ MaxFaults \in 0..6
       /\ \A f \in {PromoteBeforeCatchUp, RemoveBeforePromote, TwoChangesInFlight,
                    SkipJointForTwoChanges, PlaceTwoVotersOnOneNode, RehashOnMove,
                    AdmitOldFormatMember, ReplicateLayout, VoteWithEmptyState, Record} :
            f \in BOOLEAN

\* ----------------------------------------------------------------------------------------------------------------
\* Constants and Helpers

Slots == {PrimarySlot, OtherSlot}
Keys == {Key1, Key2}
InitialKeySlot(k) == IF k = Key1 THEN PrimarySlot ELSE OtherSlot

Min(a, b) == IF a <= b THEN a ELSE b

IsMajority(Q, S) ==
    /\ S # {}
    /\ 2 * Cardinality(Q \cap S) > Cardinality(S)

\* Index of the first unapplied configuration change entry in `L` above `app`, or 0 if none.
PendingConfIn(L, app) ==
    LET idxs == {i \in (app + 1)..Len(L) : L[i].kind # "data"}
    IN IF idxs = {} THEN 0 ELSE CHOOSE i \in idxs : \A j \in idxs : i <= j

\* ----------------------------------------------------------------------------------------------------------------
\* State Variables

VARIABLES
    \* Control & identity registry
    nextRaftId,                     \* strictly monotonic never-reused Raft ID allocator (starts at 4)
    nextInc,                        \* [Nodes -> Nat]: next unused member incarnation per physical node
    memberMeta,                     \* [RaftId -> [node, inc, formatVer, diskState]]
    handshake,                      \* [RaftId -> "pending" | "admitted" | "refused"]
    ctrlLearners,                   \* set of Raft IDs authorized as bootstrapping learners by control record
    snapConfState,                  \* latest snapshot ConfState (does NOT authorize bootstrapping learners)
    placementIntent,                \* [Slots -> SUBSET Nodes]: control's desired placement (distinct from membership)
    slotPlacement,                  \* [Slots -> SUBSET Nodes]: actual applied voter nodes per slot
    ctrlPlacement,                  \* SUBSET Nodes: control group's 3 distinct voter nodes
    keySlot,                        \* [Keys -> Slots]: slot hash identity of accepted records (immutable)
    localLayout,                    \* [Nodes -> [rev: Nat, owner: Nodes]]: node-local layout (never replicated)
    \* Group Raft log, leadership & membership
    leader,                         \* current leader Raft ID (0 = no leader)
    leaderTerm,                     \* current leadership term (1..MaxTerms)
    cOld,                           \* active primary voter set (C_old)
    cNew,                           \* active target voter set during joint consensus (C_new, {} when not joint)
    inJoint,                        \* BOOLEAN: currently in joint consensus (C_old, C_new)
    orphanJoint,                    \* BOOLEAN: leader stepped down (or changed) while in joint state
    learners,                       \* active group learners (not yet voters)
    log,                            \* Seq([term, kind, cNew, target, hasLayout])
    commitIdx,                      \* committed log index
    appliedIdx,                     \* applied log index (configuration changes take effect at apply)
    pendingConfIdx,                 \* index of unapplied conf change in flight (0 if none)
    durIdx,                         \* [RaftId -> 0..MaxLog]: durable log prefix index per member
    unjoinedTransition,             \* <<oldC, newC>> after SkipJointForTwoChanges direct swap, else <<>>
    committedConfs,                 \* ghost append-only sequence of committed conf changes
    wipedRaftIds,                   \* set of Raft IDs whose disk was wiped / amnesia hazard
    \* Counters
    dataProposed,
    changesStarted,
    wipes,
    lags,
    badFormats,
    localPublishes,
    stepDowns,
    \* Safety violation observers (FALSE in every reachable state of `correct`)
    quorumOverlapBroken,
    removedBeforeCaughtUp,
    twoChangesProposed,
    refusedVoted,
    layoutReplicated,
    amnesiaVoted,
    \* Exogenous schedule
    sched

ctrlVars  == <<nextRaftId, nextInc, memberMeta, handshake, ctrlLearners, snapConfState,
               placementIntent, slotPlacement, ctrlPlacement, keySlot, localLayout>>
groupVars == <<leader, leaderTerm, cOld, cNew, inJoint, orphanJoint, learners,
               log, commitIdx, appliedIdx, pendingConfIdx, durIdx,
               unjoinedTransition, committedConfs, wipedRaftIds>>
ctrVars   == <<dataProposed, changesStarted, wipes, lags, badFormats, localPublishes, stepDowns>>
ghostVars == <<quorumOverlapBroken, removedBeforeCaughtUp, twoChangesProposed,
               refusedVoted, layoutReplicated, amnesiaVoted>>
vars      == <<ctrlVars, groupVars, ctrVars, ghostVars, sched>>

\* ----------------------------------------------------------------------------------------------------------------
\* Helper Predicates

ActiveIds == DOMAIN memberMeta

TotalFaults == wipes + lags + badFormats + stepDowns

Sched(e) == IF Record THEN Append(sched, e) ELSE sched

\* Every pair of distinct Raft IDs in voter set `S` sits on distinct physical nodes.
DistinctNodes(S) ==
    \A r1, r2 \in S : r1 # r2 => memberMeta[r1].node # memberMeta[r2].node

\* Set of physical nodes hosting voter set `S`.
NodesOf(S) == {memberMeta[r].node : r \in S}

\* Members of `S` eligible to vote / count in a quorum (normal vs VoteWithEmptyState).
EligibleVoters(S) ==
    {r \in S : \/ (handshake[r] = "admitted" /\ r \notin wipedRaftIds)
               \/ (VoteWithEmptyState /\ r \in wipedRaftIds /\ handshake[r] = "admitted")}

\* Is `Q` a valid quorum of the currently active configuration?
IsActiveQuorum(Q) ==
    IF inJoint
    THEN Q \subseteq EligibleVoters(cOld \cup cNew) /\ IsMajority(Q, cOld) /\ IsMajority(Q, cNew)
    ELSE Q \subseteq EligibleVoters(cOld) /\ IsMajority(Q, cOld)

\* Is a `leave_joint` entry already present in the unapplied log suffix?
LeaveInUnappliedLog ==
    \E i \in (appliedIdx + 1)..Len(log) : log[i].kind = "leave_joint"

\* Does quorum `Q` violate quorum overlap across an unjointed transition?
BreaksTransitionOverlap(Q) ==
    /\ unjoinedTransition # <<>>
    /\ ~(IsMajority(Q, unjoinedTransition[1]) /\ IsMajority(Q, unjoinedTransition[2]))

\* ----------------------------------------------------------------------------------------------------------------
\* Initial State

Init ==
    /\ nextRaftId = 4
    /\ nextInc = [n \in Nodes |-> IF n \in {InitNode1, InitNode2, InitNode3} THEN 2 ELSE 1]
    /\ memberMeta =
         (1 :> [node |-> InitNode1, inc |-> 1, formatVer |-> "v1", diskState |-> "valid"])
         @@ (2 :> [node |-> InitNode2, inc |-> 1, formatVer |-> "v1", diskState |-> "valid"])
         @@ (3 :> [node |-> InitNode3, inc |-> 1, formatVer |-> "v1", diskState |-> "valid"])
    /\ handshake = (1 :> "admitted") @@ (2 :> "admitted") @@ (3 :> "admitted")
    /\ ctrlLearners = {}
    /\ snapConfState = {1, 2, 3}
    /\ placementIntent = [s \in Slots |-> {InitNode1, InitNode2, InitNode3}]
    /\ slotPlacement = [s \in Slots |-> {InitNode1, InitNode2, InitNode3}]
    /\ ctrlPlacement = {InitNode1, InitNode2, InitNode3}
    /\ keySlot = [k \in Keys |-> InitialKeySlot(k)]
    /\ localLayout = [n \in Nodes |-> [rev |-> 1, owner |-> n]]
    /\ leader = 1
    /\ leaderTerm = 1
    /\ cOld = {1, 2, 3}
    /\ cNew = {}
    /\ inJoint = FALSE
    /\ orphanJoint = FALSE
    /\ learners = {}
    /\ log = <<>>
    /\ commitIdx = 0
    /\ appliedIdx = 0
    /\ pendingConfIdx = 0
    /\ durIdx = (1 :> 0) @@ (2 :> 0) @@ (3 :> 0)
    /\ unjoinedTransition = <<>>
    /\ committedConfs = <<>>
    /\ wipedRaftIds = {}
    /\ dataProposed = 0
    /\ changesStarted = 0
    /\ wipes = 0
    /\ lags = 0
    /\ badFormats = 0
    /\ localPublishes = 0
    /\ stepDowns = 0
    /\ quorumOverlapBroken = FALSE
    /\ removedBeforeCaughtUp = FALSE
    /\ twoChangesProposed = FALSE
    /\ refusedVoted = FALSE
    /\ layoutReplicated = FALSE
    /\ amnesiaVoted = FALSE
    /\ sched = <<>>

\* ----------------------------------------------------------------------------------------------------------------
\* Control Plane: Placement Intent & Bootstrapping Learner Record

\* Exogenous: control allocates a fresh never-reused Raft ID and fresh member incarnation
\* for a bootstrapping learner replacing `replaceVoter` on `targetNode`, recording it in
\* `ctrlLearners` (control membership record) and updating `placementIntent` (distinct from
\* actual Raft membership `cOld`).
ControlAddLearner(targetNode, replaceVoter) ==
    /\ changesStarted < MaxChanges
    /\ ~inJoint
    /\ learners = {}
    /\ replaceVoter \in cOld
    /\ targetNode \in Nodes
    /\ LET keptNodes == NodesOf(cOld \ {replaceVoter})
           distinctOk == targetNode \notin keptNodes
       IN /\ (distinctOk \/ (PlaceTwoVotersOnOneNode /\ ~distinctOk))
          /\ LET newId == nextRaftId
                 newInc == nextInc[targetNode]
                 newMeta == [node |-> targetNode, inc |-> newInc, formatVer |-> "v1", diskState |-> "empty"]
             IN /\ nextRaftId' = nextRaftId + 1
                /\ nextInc' = [nextInc EXCEPT ![targetNode] = newInc + 1]
                /\ memberMeta' = memberMeta @@ (newId :> newMeta)
                /\ handshake' = handshake @@ (newId :> "pending")
                /\ ctrlLearners' = ctrlLearners \cup {newId}
                /\ placementIntent' = [placementIntent EXCEPT ![PrimarySlot] = keptNodes \cup {targetNode}]
                /\ learners' = learners \cup {newId}
                /\ durIdx' = durIdx @@ (newId :> 0)
                /\ changesStarted' = changesStarted + 1
                /\ sched' = Sched([ev      |-> "add_learner",
                                   inc     |-> newInc,
                                   node    |-> targetNode,
                                   raft_id |-> newId,
                                   replace |-> replaceVoter])
    /\ UNCHANGED <<snapConfState, slotPlacement, ctrlPlacement, keySlot, localLayout,
                   leader, leaderTerm, cOld, cNew, inJoint, orphanJoint,
                   log, commitIdx, appliedIdx, pendingConfIdx, unjoinedTransition, committedConfs, wipedRaftIds,
                   dataProposed, wipes, lags, badFormats, localPublishes, stepDowns, ghostVars>>

\* ----------------------------------------------------------------------------------------------------------------
\* Member Handshake (Format/Layout Version, Incarnation, Ordinary Lag, Bootstrapping Learner)

\* Exogenous: member `r` executes handshake declaring its format/layout version and incarnation.
\* - Incompatible format/layout version -> refused (unless mutant AdmitOldFormatMember).
\* - Wiped/foreign state under old voter incarnation -> refused (unless mutant VoteWithEmptyState).
\* - Bootstrapping learner -> admitted by control membership record `ctrlLearners` (not snapConfState).
\* - Ordinary lag -> admitted (ordinary lag is NOT refusal).
HandshakeMember(r) ==
    /\ r \in ActiveIds
    /\ handshake[r] = "pending"
    /\ LET m == memberMeta[r]
           badFmt == m.formatVer # "v1"
           amnesia == r \in wipedRaftIds \/ (m.diskState \in {"empty", "foreign"} /\ r \notin ctrlLearners)
           bootLearner == r \in ctrlLearners /\ ~badFmt /\ r \notin wipedRaftIds
           outcome ==
               IF badFmt THEN (IF AdmitOldFormatMember THEN "admitted" ELSE "refused")
               ELSE IF amnesia THEN (IF VoteWithEmptyState THEN "admitted" ELSE "refused")
               ELSE IF bootLearner THEN "admitted"
               ELSE "admitted"
       IN /\ handshake' = [handshake EXCEPT ![r] = outcome]
          /\ sched' = Sched([ev |-> "handshake", format |-> m.formatVer, raft_id |-> r])
    /\ UNCHANGED <<nextRaftId, nextInc, memberMeta, ctrlLearners, snapConfState,
                   placementIntent, slotPlacement, ctrlPlacement, keySlot, localLayout,
                   groupVars, ctrVars, ghostVars>>

\* ----------------------------------------------------------------------------------------------------------------
\* Group Log Proposals, Replication, Snapshot Catch-Up, Commit and Apply

\* Exogenous: leader proposes a normal data entry.
ProposeData ==
    /\ leader # 0
    /\ Len(log) < MaxLog
    /\ dataProposed < MaxData
    /\ LET entry == [term      |-> leaderTerm,
                     kind      |-> "data",
                     cNew      |-> {},
                     target    |-> 0,
                     hasLayout |-> ReplicateLayout]
           newIdx == Len(log) + 1
       IN /\ log' = Append(log, entry)
          /\ durIdx' = [durIdx EXCEPT ![leader] = newIdx]
          /\ dataProposed' = dataProposed + 1
          /\ layoutReplicated' = (layoutReplicated \/ ReplicateLayout)
          /\ sched' = Sched([ev |-> "propose_data", term |-> leaderTerm])
    /\ UNCHANGED <<ctrlVars, leader, leaderTerm, cOld, cNew, inJoint, orphanJoint, learners,
                   commitIdx, appliedIdx, pendingConfIdx, unjoinedTransition, committedConfs, wipedRaftIds,
                   changesStarted, wipes, lags, badFormats, localPublishes, stepDowns,
                   quorumOverlapBroken, removedBeforeCaughtUp, twoChangesProposed, refusedVoted, amnesiaVoted>>

\* Exogenous: bootstrapping learner catches up to `commitIdx` via snapshot install.
InstallSnapshotToLearner(r) ==
    /\ leader # 0
    /\ r \in learners
    /\ handshake[r] = "admitted"
    /\ r \notin wipedRaftIds
    /\ memberMeta[r].diskState = "empty"
    /\ durIdx' = [durIdx EXCEPT ![r] = commitIdx]
    /\ memberMeta' = [memberMeta EXCEPT ![r].diskState = "valid"]
    /\ sched' = Sched([ev |-> "install_snapshot", cut |-> commitIdx, raft_id |-> r])
    /\ UNCHANGED <<nextRaftId, nextInc, handshake, ctrlLearners, snapConfState,
                   placementIntent, slotPlacement, ctrlPlacement, keySlot, localLayout,
                   leader, leaderTerm, cOld, cNew, inJoint, orphanJoint, learners,
                   log, commitIdx, appliedIdx, pendingConfIdx, unjoinedTransition, committedConfs, wipedRaftIds,
                   ctrVars, ghostVars>>

\* Exogenous: leader replicates the next log entry to an admitted peer (follower or learner).
ReplicateToMember(r) ==
    /\ leader # 0
    /\ r \in ActiveIds /\ r # leader
    /\ handshake[r] = "admitted"
    /\ r \notin wipedRaftIds
    /\ durIdx[r] < Len(log)
    /\ LET nextI == durIdx[r] + 1
           entry == log[nextI]
           caughtUp == nextI >= commitIdx
           newDisk == IF caughtUp /\ memberMeta[r].diskState \in {"empty", "lagging"}
                      THEN "valid" ELSE memberMeta[r].diskState
       IN /\ durIdx' = [durIdx EXCEPT ![r] = nextI]
          /\ memberMeta' = [memberMeta EXCEPT ![r].diskState = newDisk]
          /\ IF entry.hasLayout
             THEN /\ localLayout' = [localLayout EXCEPT ![memberMeta[r].node].owner = memberMeta[leader].node]
                  /\ layoutReplicated' = TRUE
             ELSE UNCHANGED <<localLayout, layoutReplicated>>
          /\ sched' = Sched([ev |-> "replicate", idx |-> nextI, raft_id |-> r])
    /\ UNCHANGED <<nextRaftId, nextInc, handshake, ctrlLearners, snapConfState,
                   placementIntent, slotPlacement, ctrlPlacement, keySlot,
                   leader, leaderTerm, cOld, cNew, inJoint, orphanJoint, learners,
                   log, commitIdx, appliedIdx, pendingConfIdx, unjoinedTransition, committedConfs, wipedRaftIds,
                   ctrVars,
                   quorumOverlapBroken, removedBeforeCaughtUp, twoChangesProposed, refusedVoted, amnesiaVoted>>

\* Exogenous: leader proposes entering joint consensus replacing `oldV` with caught-up learner `newR`.
ProposeEnterJoint(oldV, newR) ==
    /\ leader # 0
    /\ Len(log) < MaxLog
    /\ oldV \in cOld
    /\ newR \in learners
    /\ handshake[newR] = "admitted"
    /\ LET inFlight == (inJoint \/ pendingConfIdx # 0)
           caughtUp == (durIdx[newR] >= commitIdx /\ memberMeta[newR].diskState = "valid")
           newConf == (cOld \ {oldV}) \cup {newR}
           distinctOk == DistinctNodes(newConf)
           newIdx == Len(log) + 1
       IN /\ (~inFlight \/ TwoChangesInFlight)
          /\ (caughtUp \/ (PromoteBeforeCatchUp /\ ~caughtUp))
          /\ (distinctOk \/ (PlaceTwoVotersOnOneNode /\ ~distinctOk))
          /\ log' = Append(log, [term      |-> leaderTerm,
                                 kind      |-> "enter_joint",
                                 cNew      |-> newConf,
                                 target    |-> newR,
                                 hasLayout |-> FALSE])
          /\ durIdx' = [durIdx EXCEPT ![leader] = newIdx]
          /\ pendingConfIdx' = IF pendingConfIdx = 0 THEN newIdx ELSE pendingConfIdx
          /\ removedBeforeCaughtUp' = (removedBeforeCaughtUp \/ ~caughtUp)
          /\ twoChangesProposed' = (twoChangesProposed \/ inFlight)
          /\ sched' = Sched([ev |-> "propose_joint", new_id |-> newR, old_id |-> oldV])
    /\ UNCHANGED <<ctrlVars, leader, leaderTerm, cOld, cNew, inJoint, orphanJoint, learners,
                   commitIdx, appliedIdx, unjoinedTransition, committedConfs, wipedRaftIds,
                   ctrVars, quorumOverlapBroken, refusedVoted, layoutReplicated, amnesiaVoted>>

\* Mutant-only (`SkipJointForTwoChanges`): leader swaps `-oldV +newR` directly without joint consensus.
ProposeDirectSwap(oldV, newR) ==
    /\ SkipJointForTwoChanges
    /\ leader # 0
    /\ Len(log) < MaxLog
    /\ ~inJoint /\ pendingConfIdx = 0
    /\ oldV \in cOld /\ newR \in learners
    /\ handshake[newR] = "admitted"
    /\ durIdx[newR] >= commitIdx /\ memberMeta[newR].diskState = "valid"
    /\ LET newConf == (cOld \ {oldV}) \cup {newR}
           newIdx == Len(log) + 1
       IN /\ DistinctNodes(newConf)
          /\ log' = Append(log, [term      |-> leaderTerm,
                                 kind      |-> "direct_swap",
                                 cNew      |-> newConf,
                                 target    |-> newR,
                                 hasLayout |-> FALSE])
          /\ durIdx' = [durIdx EXCEPT ![leader] = newIdx]
          /\ pendingConfIdx' = newIdx
          /\ sched' = Sched([ev |-> "propose_joint", new_id |-> newR, old_id |-> oldV])
    /\ UNCHANGED <<ctrlVars, leader, leaderTerm, cOld, cNew, inJoint, orphanJoint, learners,
                   commitIdx, appliedIdx, unjoinedTransition, committedConfs, wipedRaftIds,
                   ctrVars, ghostVars>>

\* Mutant-only (`RemoveBeforePromote`): leader proposes removing voter `oldV` before any replacement caught up.
ProposeRemoveBeforePromote(oldV) ==
    /\ RemoveBeforePromote
    /\ leader # 0
    /\ Len(log) < MaxLog
    /\ ~inJoint /\ pendingConfIdx = 0
    /\ oldV \in cOld /\ oldV # leader
    /\ LET newConf == cOld \ {oldV}
           newIdx == Len(log) + 1
       IN /\ log' = Append(log, [term      |-> leaderTerm,
                                 kind      |-> "enter_joint",
                                 cNew      |-> newConf,
                                 target    |-> oldV,
                                 hasLayout |-> FALSE])
          /\ durIdx' = [durIdx EXCEPT ![leader] = newIdx]
          /\ pendingConfIdx' = newIdx
          /\ removedBeforeCaughtUp' = TRUE
          /\ sched' = Sched([ev |-> "propose_remove", old_id |-> oldV])
    /\ UNCHANGED <<ctrlVars, leader, leaderTerm, cOld, cNew, inJoint, orphanJoint, learners,
                   commitIdx, appliedIdx, unjoinedTransition, committedConfs, wipedRaftIds,
                   ctrVars, quorumOverlapBroken, twoChangesProposed, refusedVoted, layoutReplicated, amnesiaVoted>>

\* Exogenous: leader/controller proposes leaving joint consensus (including orphan-joint recovery after failover).
ProposeLeaveJoint ==
    /\ leader # 0
    /\ Len(log) < MaxLog
    /\ inJoint
    /\ pendingConfIdx = 0
    /\ ~LeaveInUnappliedLog
    /\ LET newIdx == Len(log) + 1
       IN /\ log' = Append(log, [term      |-> leaderTerm,
                                 kind      |-> "leave_joint",
                                 cNew      |-> cNew,
                                 target    |-> 0,
                                 hasLayout |-> FALSE])
          /\ durIdx' = [durIdx EXCEPT ![leader] = newIdx]
          /\ pendingConfIdx' = newIdx
          /\ sched' = Sched([ev |-> "propose_leave", term |-> leaderTerm])
    /\ UNCHANGED <<ctrlVars, leader, leaderTerm, cOld, cNew, inJoint, orphanJoint, learners,
                   commitIdx, appliedIdx, unjoinedTransition, committedConfs, wipedRaftIds,
                   ctrVars, ghostVars>>

\* Internal core step: commit the next log entry `commitIdx + 1` once a valid quorum `Q` holds it durably.
CommitLog(Q) ==
    /\ leader # 0
    /\ commitIdx < Len(log)
    /\ LET idx == commitIdx + 1
           e == log[idx]
       IN /\ IsActiveQuorum(Q)
          /\ \A v \in Q : durIdx[v] >= idx \/ (VoteWithEmptyState /\ v \in wipedRaftIds)
          /\ commitIdx' = idx
          /\ committedConfs' =
               IF e.kind # "data"
               THEN Append(committedConfs, [idx |-> idx, term |-> e.term, kind |-> e.kind, cNew |-> e.cNew])
               ELSE committedConfs
          /\ quorumOverlapBroken' = (quorumOverlapBroken \/ BreaksTransitionOverlap(Q))
          /\ refusedVoted' = (refusedVoted \/ (\E v \in Q : memberMeta[v].formatVer # "v1" \/ handshake[v] = "refused"))
          /\ amnesiaVoted' = (amnesiaVoted \/ (\E v \in Q : v \in wipedRaftIds))
    /\ UNCHANGED <<ctrlVars, leader, leaderTerm, cOld, cNew, inJoint, orphanJoint, learners,
                   log, appliedIdx, pendingConfIdx, durIdx, unjoinedTransition, wipedRaftIds,
                   ctrVars, removedBeforeCaughtUp, twoChangesProposed, layoutReplicated, sched>>

\* Internal core step: apply the next committed entry (configuration changes take effect at apply).
ApplyLog ==
    /\ appliedIdx < commitIdx
    /\ LET idx == appliedIdx + 1
           e == log[idx]
       IN /\ appliedIdx' = idx
          /\ pendingConfIdx' = PendingConfIn(log, idx)
          /\ IF e.kind = "data"
             THEN UNCHANGED <<cOld, cNew, inJoint, orphanJoint, learners, unjoinedTransition,
                              slotPlacement, keySlot>>
             ELSE IF e.kind = "enter_joint"
             THEN /\ inJoint' = TRUE
                  /\ cNew' = e.cNew
                  /\ learners' = learners \ e.cNew
                  /\ orphanJoint' = (orphanJoint \/ leader = 0 \/ e.term < leaderTerm)
                  /\ UNCHANGED <<cOld, unjoinedTransition, slotPlacement, keySlot>>
             ELSE IF e.kind = "leave_joint"
             THEN /\ cOld' = cNew
                  /\ cNew' = {}
                  /\ inJoint' = FALSE
                  /\ orphanJoint' = FALSE
                  /\ slotPlacement' = [slotPlacement EXCEPT ![PrimarySlot] = NodesOf(cNew)]
                  /\ keySlot' = IF RehashOnMove
                                THEN [keySlot EXCEPT ![Key1] = OtherSlot]
                                ELSE keySlot
                  /\ UNCHANGED <<learners, unjoinedTransition>>
             ELSE \* direct_swap (SkipJointForTwoChanges mutant)
                  /\ unjoinedTransition' = <<cOld, e.cNew>>
                  /\ cOld' = e.cNew
                  /\ cNew' = {}
                  /\ inJoint' = FALSE
                  /\ learners' = learners \ e.cNew
                  /\ slotPlacement' = [slotPlacement EXCEPT ![PrimarySlot] = NodesOf(e.cNew)]
                  /\ UNCHANGED <<orphanJoint, keySlot>>
    /\ UNCHANGED <<nextRaftId, nextInc, memberMeta, handshake, ctrlLearners, snapConfState,
                   placementIntent, ctrlPlacement, localLayout,
                   leader, leaderTerm, log, commitIdx, durIdx, committedConfs, wipedRaftIds,
                   ctrVars, ghostVars, sched>>

\* ----------------------------------------------------------------------------------------------------------------
\* Leader Step-Down & Re-election

\* Exogenous: current leader steps down / loses leadership (may leave an orphan joint configuration).
StepDown ==
    /\ leader # 0
    /\ stepDowns < MaxStepDowns
    /\ TotalFaults < MaxFaults
    /\ leader' = 0
    /\ orphanJoint' = (orphanJoint \/ inJoint)
    /\ stepDowns' = stepDowns + 1
    /\ sched' = Sched([ev |-> "step_down", leader |-> leader, term |-> leaderTerm])
    /\ UNCHANGED <<ctrlVars, leaderTerm, cOld, cNew, inJoint, learners,
                   log, commitIdx, appliedIdx, pendingConfIdx, durIdx, unjoinedTransition,
                   committedConfs, wipedRaftIds,
                   dataProposed, changesStarted, wipes, lags, badFormats, localPublishes, ghostVars>>

\* Exogenous: a new leader `cand` wins election in `leaderTerm + 1` via quorum `Q`.
\* Uses genuine Raft log-up-to-date check (`durIdx[cand] >= durIdx[v]` for all `v \in Q`)
\* and truncates any uncommitted log tail above `durIdx[cand]`.
ElectLeader(cand, Q) ==
    /\ leader = 0
    /\ leaderTerm < MaxTerms
    /\ IsActiveQuorum(Q)
    /\ cand \in Q
    /\ \A v \in Q : durIdx[cand] >= durIdx[v]
    /\ LET newLen == durIdx[cand]
           newLog == SubSeq(log, 1, newLen)
       IN /\ leader' = cand
          /\ leaderTerm' = leaderTerm + 1
          /\ log' = newLog
          /\ durIdx' = [r \in ActiveIds |-> Min(durIdx[r], newLen)]
          /\ pendingConfIdx' = PendingConfIn(newLog, appliedIdx)
          /\ quorumOverlapBroken' = (quorumOverlapBroken \/ BreaksTransitionOverlap(Q))
          /\ refusedVoted' = (refusedVoted \/ (\E v \in Q : memberMeta[v].formatVer # "v1" \/ handshake[v] = "refused"))
          /\ amnesiaVoted' = (amnesiaVoted \/ (\E v \in Q : v \in wipedRaftIds))
          /\ sched' = Sched([ev |-> "elect", leader |-> cand, term |-> leaderTerm + 1])
    /\ UNCHANGED <<ctrlVars, cOld, cNew, inJoint, orphanJoint, learners,
                   commitIdx, appliedIdx, unjoinedTransition, committedConfs, wipedRaftIds,
                   ctrVars, removedBeforeCaughtUp, twoChangesProposed, layoutReplicated>>

\* ----------------------------------------------------------------------------------------------------------------
\* Node Faults & Node-Local Layout Publish

\* Exogenous: non-leader voter's disk is wiped (empty state under old incarnation; must be refused on handshake).
WipeVoterDisk(r) ==
    /\ wipes < MaxWipes
    /\ TotalFaults < MaxFaults
    /\ r \in cOld /\ r # leader
    /\ r \notin wipedRaftIds
    /\ wipes' = wipes + 1
    /\ wipedRaftIds' = wipedRaftIds \cup {r}
    /\ memberMeta' = [memberMeta EXCEPT ![r].diskState = "empty"]
    /\ durIdx' = [durIdx EXCEPT ![r] = 0]
    /\ handshake' = [handshake EXCEPT ![r] = "pending"]
    /\ sched' = Sched([ev |-> "wipe_voter", raft_id |-> r])
    /\ UNCHANGED <<nextRaftId, nextInc, ctrlLearners, snapConfState,
                   placementIntent, slotPlacement, ctrlPlacement, keySlot, localLayout,
                   leader, leaderTerm, cOld, cNew, inJoint, orphanJoint, learners,
                   log, commitIdx, appliedIdx, pendingConfIdx, unjoinedTransition, committedConfs,
                   dataProposed, changesStarted, lags, badFormats, localPublishes, stepDowns, ghostVars>>

\* Exogenous: non-leader voter experiences ordinary lag (must NOT be refused on handshake).
LagVoter(r) ==
    /\ lags < MaxLags
    /\ TotalFaults < MaxFaults
    /\ r \in cOld /\ r # leader
    /\ r \notin wipedRaftIds
    /\ handshake[r] = "admitted"
    /\ memberMeta[r].formatVer = "v1"
    /\ memberMeta[r].diskState = "valid"
    /\ lags' = lags + 1
    /\ memberMeta' = [memberMeta EXCEPT ![r].diskState = "lagging"]
    /\ handshake' = [handshake EXCEPT ![r] = "pending"]
    /\ sched' = Sched([ev |-> "lag_voter", raft_id |-> r])
    /\ UNCHANGED <<nextRaftId, nextInc, ctrlLearners, snapConfState,
                   placementIntent, slotPlacement, ctrlPlacement, keySlot, localLayout,
                   groupVars,
                   dataProposed, changesStarted, wipes, badFormats, localPublishes, stepDowns, ghostVars>>

\* Exogenous: non-leader member presents an incompatible/old format or layout version at handshake.
BadFormatPeer(r) ==
    /\ badFormats < MaxBadFormat
    /\ TotalFaults < MaxFaults
    /\ r \in cOld /\ r # leader
    /\ r \notin wipedRaftIds
    /\ memberMeta[r].formatVer = "v1"
    /\ badFormats' = badFormats + 1
    /\ memberMeta' = [memberMeta EXCEPT ![r].formatVer = "old"]
    /\ handshake' = [handshake EXCEPT ![r] = "pending"]
    /\ sched' = Sched([ev |-> "bad_format", raft_id |-> r])
    /\ UNCHANGED <<nextRaftId, nextInc, ctrlLearners, snapConfState,
                   placementIntent, slotPlacement, ctrlPlacement, keySlot, localLayout,
                   groupVars,
                   dataProposed, changesStarted, wipes, lags, localPublishes, stepDowns, ghostVars>>

\* Exogenous: any node publishes its own node-local layout via local revision CAS
\* (needs no leader term or quorum read; never replicated to peers; O12-1, C05-5).
LocalLayoutPublish(n) ==
    /\ localPublishes < MaxLocalPublishes
    /\ n \in Nodes
    /\ LET nextRev == localLayout[n].rev + 1
       IN /\ localLayout' = [localLayout EXCEPT ![n] = [rev |-> nextRev, owner |-> n]]
          /\ localPublishes' = localPublishes + 1
          /\ sched' = Sched([ev |-> "local_layout", node |-> n, rev |-> nextRev])
    /\ UNCHANGED <<nextRaftId, nextInc, memberMeta, handshake, ctrlLearners, snapConfState,
                   placementIntent, slotPlacement, ctrlPlacement, keySlot,
                   groupVars,
                   dataProposed, changesStarted, wipes, lags, badFormats, stepDowns, ghostVars>>

\* ----------------------------------------------------------------------------------------------------------------
\* Next-State Relation & Specification

ActivePool == IF inJoint THEN cOld \cup cNew ELSE cOld

Next ==
    \/ \E n \in Nodes, v \in cOld : ControlAddLearner(n, v)
    \/ \E r \in ActiveIds : HandshakeMember(r)
    \/ ProposeData
    \/ \E r \in learners : InstallSnapshotToLearner(r)
    \/ \E r \in ActiveIds : ReplicateToMember(r)
    \/ \E oldV \in cOld, newR \in learners : ProposeEnterJoint(oldV, newR)
    \/ \E oldV \in cOld, newR \in learners : ProposeDirectSwap(oldV, newR)
    \/ \E oldV \in cOld : ProposeRemoveBeforePromote(oldV)
    \/ ProposeLeaveJoint
    \/ \E Q \in SUBSET EligibleVoters(ActivePool) : CommitLog(Q)
    \/ ApplyLog
    \/ StepDown
    \/ \E Q \in SUBSET EligibleVoters(ActivePool) : \E cand \in Q : ElectLeader(cand, Q)
    \/ \E r \in cOld : WipeVoterDisk(r)
    \/ \E r \in cOld : LagVoter(r)
    \/ \E r \in cOld : BadFormatPeer(r)
    \/ \E n \in Nodes : LocalLayoutPublish(n)

Spec == Init /\ [][Next]_vars

\* ----------------------------------------------------------------------------------------------------------------
\* Invariants (`\* obligation: I-rmodel-6` and `I-rmodel-7`)

TypeOK ==
    /\ nextRaftId >= 4
    /\ \A r \in ActiveIds :
         /\ memberMeta[r].node \in Nodes
         /\ memberMeta[r].inc >= 1
         /\ memberMeta[r].formatVer \in {"v1", "old"}
         /\ memberMeta[r].diskState \in {"valid", "empty", "foreign", "lagging"}
         /\ handshake[r] \in {"pending", "admitted", "refused"}
         /\ durIdx[r] \in 0..MaxLog
    /\ leader \in ({0} \cup ActiveIds)
    /\ leaderTerm \in 1..MaxTerms
    /\ cOld \subseteq ActiveIds
    /\ cNew \subseteq ActiveIds
    /\ inJoint \in BOOLEAN
    /\ orphanJoint \in BOOLEAN
    /\ appliedIdx \in 0..commitIdx
    /\ commitIdx \in 0..Len(log)
    /\ Len(log) <= MaxLog

\* obligation: I-rmodel-6
JointQuorumOverlap ==
    /\ ~quorumOverlapBroken
    /\ (inJoint =>
          /\ cOld # {} /\ cNew # {}
          /\ \A Q \in SUBSET (cOld \cup cNew) :
                 (IsMajority(Q, cOld) /\ IsMajority(Q, cNew)) =>
                     /\ (\A Q1 \in SUBSET cOld : IsMajority(Q1, cOld) => Q \cap Q1 # {})
                     /\ (\A Q2 \in SUBSET cNew : IsMajority(Q2, cNew) => Q \cap Q2 # {}))

\* obligation: I-rmodel-6
NoRemoveBeforeCaughtUp ==
    /\ ~removedBeforeCaughtUp
    /\ Cardinality(cOld) = 3
    /\ (inJoint => Cardinality(cNew) = 3)

\* obligation: I-rmodel-6
SingleChangeInFlight ==
    /\ ~twoChangesProposed
    /\ Cardinality({i \in (appliedIdx + 1)..Len(log) : log[i].kind # "data"}) <= 1

\* obligation: I-rmodel-6
DistinctNodePlacement ==
    /\ DistinctNodes(cOld)
    /\ (inJoint => DistinctNodes(cNew))
    /\ \A i \in 1..Len(log) :
         log[i].kind \in {"enter_joint", "direct_swap"} => DistinctNodes(log[i].cNew)
    /\ \A s \in Slots : Cardinality(slotPlacement[s]) = 3
    /\ Cardinality(ctrlPlacement) = 3

\* obligation: I-rmodel-6
SlotIdentityFixed ==
    \A k \in Keys : keySlot[k] = InitialKeySlot(k)

\* obligation: I-rmodel-6
RefusedMemberNeverVotes ==
    /\ ~refusedVoted
    /\ \A r \in ActiveIds :
         (memberMeta[r].formatVer # "v1" => handshake[r] # "admitted")
    /\ \A r \in ActiveIds :
         (memberMeta[r].formatVer = "v1"
          /\ memberMeta[r].diskState = "lagging"
          /\ r \notin wipedRaftIds)
         => handshake[r] # "refused"

\* obligation: I-rmodel-6
LocalLayoutNeverReplicated ==
    /\ ~layoutReplicated
    /\ \A n \in Nodes : localLayout[n].owner = n
    /\ \A i \in 1..Len(log) : ~log[i].hasLayout

\* obligation: I-rmodel-6
NoAmnesiaVoter ==
    /\ ~amnesiaVoted
    /\ \A r \in ActiveIds :
         (r \in wipedRaftIds
          \/ (memberMeta[r].diskState \in {"empty", "foreign"} /\ r \notin ctrlLearners))
         => handshake[r] # "admitted"
    /\ \A r1, r2 \in ActiveIds :
         r1 # r2 => (memberMeta[r1].node # memberMeta[r2].node \/ memberMeta[r1].inc # memberMeta[r2].inc)

\* obligation: I-rmodel-6
OrphanJointIsLeft ==
    (inJoint /\ leader # 0) =>
        /\ cNew # {}
        /\ (LeaveInUnappliedLog \/ pendingConfIdx = 0)
        /\ (orphanJoint =>
              /\ leader \in (cOld \cup cNew)
              /\ handshake[leader] = "admitted")

\* obligation: I-rmodel-6
ChangeSurvivesLeaderChange ==
    \A k \in 1..Len(committedConfs) :
        LET cc == committedConfs[k] IN
        /\ cc.idx <= Len(log)
        /\ cc.idx <= commitIdx
        /\ log[cc.idx].term = cc.term
        /\ log[cc.idx].kind = cc.kind
        /\ log[cc.idx].cNew = cc.cNew

ExoEvents == {"propose_data", "add_learner", "handshake", "install_snapshot",
              "replicate", "propose_joint", "propose_remove", "propose_leave",
              "step_down", "elect", "wipe_voter", "lag_voter", "bad_format", "local_layout"}

\* obligation: I-rmodel-7
ScheduleExogenousOnly ==
    /\ \A k \in 1..Len(sched) : sched[k].ev \in ExoEvents
    /\ ~Record => sched = <<>>

\* ----------------------------------------------------------------------------------------------------------------
\* Reachability Witnesses (`\* obligation: I-rmodel-7`): each is VIOLATED iff its step is reachable.

\* obligation: I-rmodel-7
Unreachable_ReplaceNodeEndToEnd ==
    [][~(inJoint /\ ~inJoint'
         /\ \E r \in cOld' : r >= 4
         /\ wipedRaftIds # {}
         /\ (cOld' \cap wipedRaftIds) = {}
         /\ Cardinality(cOld') = 3
         /\ DistinctNodes(cOld'))]_vars

\* obligation: I-rmodel-7
Unreachable_OrphanJointLeft ==
    [][~(inJoint /\ orphanJoint /\ leader # 0 /\ leaderTerm >= 2
         /\ ~inJoint' /\ ~orphanJoint' /\ appliedIdx' > appliedIdx)]_vars

\* obligation: I-rmodel-7
Unreachable_RefusedMember ==
    [][~(\E r \in ActiveIds :
           memberMeta[r].formatVer = "old"
           /\ handshake[r] = "pending"
           /\ handshake'[r] = "refused")]_vars

\* obligation: I-rmodel-7
Unreachable_BootstrappingLearnerAdmitted ==
    [][~(\E r \in ActiveIds :
           r \in ctrlLearners
           /\ r \notin snapConfState
           /\ memberMeta[r].diskState = "empty"
           /\ handshake[r] = "pending"
           /\ handshake'[r] = "admitted")]_vars

\* obligation: I-rmodel-7
Unreachable_LaggingMemberNotRefused ==
    [][~(\E r \in ActiveIds :
           memberMeta[r].diskState = "lagging"
           /\ memberMeta[r].formatVer = "v1"
           /\ handshake[r] = "pending"
           /\ handshake'[r] = "admitted")]_vars

\* obligation: I-rmodel-7
Unreachable_LocalLayoutPublishByFollower ==
    [][~(\E n \in Nodes :
           (leader = 0 \/ memberMeta[leader].node # n)
           /\ localLayout'[n].rev > localLayout[n].rev
           /\ localLayout'[n].owner = n)]_vars

\* obligation: I-rmodel-7
Unreachable_ChangeSurvivesLeaderChange ==
    [][~(leader = 0 /\ leader' # 0 /\ leaderTerm' > leaderTerm
         /\ Len(committedConfs) >= 1
         /\ Len(committedConfs') = Len(committedConfs))]_vars

\* obligation: I-rmodel-7
Unreachable_AmnesiaVoterRefused ==
    [][~(\E r \in ActiveIds :
           r \in wipedRaftIds
           /\ memberMeta[r].diskState = "empty"
           /\ handshake[r] = "pending"
           /\ handshake'[r] = "refused")]_vars

=============================================================================
