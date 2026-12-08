------------------------ MODULE TwoSlotControl ------------------------
\* Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0
\*
\* Composed model of the control group and two data slots (Task 2.6;
\* docs/superpowers/plans/2026-11-29-rust-rewrite-phase2.md):
\*   - Control group and two data slots (Slot1, Slot2), each modelled as an atomic
\*     append-only committed log (replication safety and linearizable ReadIndex per
\*     group are proved by Task 2.3 ThreeVoter.tla; this model states that
\*     assumption and composes cross-group protocols on top).
\*   - Router with crashes/restarts and timeouts; leader calls (batch proposals,
\*     cancellation fences, cancellation evidence reads) that can be dropped/lost.
\*   - Hard quota reservations `{id, slot, bytes, epoch, state}` (init, reserved,
\*     cancelling, consumed, released), data-to-control consumption effects
\*     `(slot, index, reservation)` applied once under duplicate delivery.
\*   - Amendment C12-14 (fence-before-evidence): cancellation commits a
\*     cancellation fence to the owner slot FIRST, then reads linearizable
\*     owner-group evidence under a ReadIndex round at or after the fence cursor,
\*     evaluating every preceding committed entry (snapshot-covered, live applied,
\*     and committed-but-unapplied). Release/refund is allowed ONLY if the fence
\*     won and the evidence is tied to the exact fence cursor and slot; if the
\*     batch won, it is finalized once; lost/unknown fence or evidence keeps the
\*     charge.
\*   - Barrier saga (deletion and source policy change, C12-1, C12-8..C12-12):
\*     control commits closing epoch and operation (denying new grants under the
\*     closing epoch), each slot drains prior work and commits its barrier
\*     (rejecting old-epoch proposals ordered after it), control records every
\*     barrier cursor and completes; an unavailable slot blocks completion; a
\*     joining replica (log or snapshot) inherits current barriers before ready.
\*
\* `Record` keeps `sched`, the sequence of exogenous version-2 composed events:
\*   reserve, propose_batch, deliver_proposal, start_cancel, deliver_fence,
\*   read_evidence, drop_call, timeout, router_crash, router_restart,
\*   slot_apply, slot_snapshot, deliver_effect, begin_saga, commit_barrier,
\*   slot_down, slot_heal, join_start, join_ready.

EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Slot1,                          \* first data slot (e.g. s0)
    Slot2,                          \* second data slot (e.g. s1)
    ResIds,                         \* finite set of reservation IDs (e.g. {r1, r2})
    QuotaCap,                       \* hard quota capacity (units of 1 per reservation)
    MaxLog,                         \* max committed log entries per data slot
    MaxSagas,                       \* max barrier sagas
    MaxRouterCrashes,               \* max router crash faults
    MaxSlotDowns,                   \* max slot unavailability faults
    MaxDrops,                       \* max dropped leader calls
    MaxDupEffects,                  \* max duplicate data-to-control effect deliveries
    MaxSnapshots,                   \* max slot snapshot compactions
    MaxJoins,                       \* max late-replica joins
    MaxFaults,                      \* total combined faults (routerCrashes + slotDowns + drops + dupEffects)
    \* Negative mutation switches (each enables exactly one wrong transition; all FALSE in `correct`):
    RefundOnTimeout,
    ReleaseWithoutFence,
    EvidenceBeforeFence,
    ReleaseOnPreFenceEvidence,
    EvidenceFromAppliedState,
    EvidenceFromFollowerRead,
    CompleteWithoutSlotTwo,
    ReadyBeforeBarrier,
    ConsumeTwice,
    ApplyStaleEpochAfterBarrier,
    FinalizeWithoutDedup,
    RecordWrongCursor,
    Record                          \* keep exogenous schedule in `sched`

ASSUME /\ Slot1 # Slot2
       /\ ResIds # {}
       /\ QuotaCap \in 1..4
       /\ MaxLog \in 1..5
       /\ MaxSagas \in 0..2
       /\ \A c \in {MaxRouterCrashes, MaxSlotDowns, MaxDrops, MaxDupEffects, MaxSnapshots, MaxJoins} :
            c \in 0..3
       /\ MaxFaults \in 0..6
       /\ \A f \in {RefundOnTimeout, ReleaseWithoutFence, EvidenceBeforeFence,
                    ReleaseOnPreFenceEvidence, EvidenceFromAppliedState,
                    EvidenceFromFollowerRead, CompleteWithoutSlotTwo,
                    ReadyBeforeBarrier, ConsumeTwice, ApplyStaleEpochAfterBarrier,
                    FinalizeWithoutDedup, RecordWrongCursor, Record} :
            f \in BOOLEAN

\* ----------------------------------------------------------------------------------------------------------------
\* Constants and Pure Helpers

Slots == {Slot1, Slot2}
ResSymmetry == Permutations(ResIds)
SagaKinds == {"deletion", "source_policy_change"}
JoinModes == {"log", "snapshot"}
EmptyEvidence ==
    [present |-> FALSE, slot |-> "none", fenceIdx |-> 0, readIdx |-> 0,
     outcome |-> "none", source |-> "none"]

Min(a, b) == IF a <= b THEN a ELSE b

\* Does a cancellation fence for `r` appear in `L` at some index strictly before `idx`?
FenceBefore(L, idx, r) ==
    \E j \in 1..(idx - 1) : L[j].kind = "cancel_fence" /\ L[j].res = r

\* Does an epoch barrier closing epoch `>= e` appear in `L` strictly before `idx`?
BarrierBefore(L, idx, e) ==
    \E j \in 1..(idx - 1) : L[j].kind = "barrier" /\ L[j].epoch >= e

\* Does a batch entry for `r` appear in `L` at some index strictly before `idx`?
BatchBefore(L, idx, r) ==
    \E j \in 1..(idx - 1) : L[j].kind = "batch" /\ L[j].res = r

\* Does `L` contain any batch entry for `r`?
HasBatch(L, r) ==
    \E i \in 1..Len(L) : L[i].kind = "batch" /\ L[i].res = r

\* Does `L` contain a batch entry for `r` NOT preceded by a cancellation fence for `r`?
HasWinningCommittedBatch(L, r) ==
    \E i \in 1..Len(L) :
        /\ L[i].kind = "batch"
        /\ L[i].res = r
        /\ ~FenceBefore(L, i, r)

\* Does `L` contain a cancellation fence for `r`?
HasFence(L, r) ==
    \E i \in 1..Len(L) : L[i].kind = "cancel_fence" /\ L[i].res = r

\* Index of the committed cancellation fence for `r` in `L` (requires HasFence(L, r)).
FenceIndex(L, r) ==
    CHOOSE i \in 1..Len(L) : L[i].kind = "cancel_fence" /\ L[i].res = r

\* Does `L` contain a barrier entry for closing epoch `e`?
HasBarrier(L, e) ==
    \E i \in 1..Len(L) : L[i].kind = "barrier" /\ L[i].epoch = e

\* Index of the barrier entry for closing epoch `e` in `L` (requires HasBarrier(L, e)).
BarrierIndex(L, e) ==
    CHOOSE i \in 1..Len(L) : L[i].kind = "barrier" /\ L[i].epoch = e

\* ----------------------------------------------------------------------------------------------------------------
\* State Variables

VARIABLES
    \* Control group state
    ctrlEpoch,                      \* active policy epoch (starts at 1; bumped when a closing epoch starts)
    quotaUsed,                      \* current quota charge held by control
    res,                            \* [ResIds -> [state, slot, epoch, bytes, createdAfterClose, releaseReason]]
    appliedEffects,                 \* set of [slot, idx, res] already applied by control (C05-17 dedup)
    sagaState,                      \* "idle" | "fencing" | "complete"
    sagaKind,                       \* "none" | "deletion" | "source_policy_change"
    sagaClosingEpoch,               \* 0..MaxSagas: epoch closed by active/completed saga
    sagaRecorded,                   \* [Slots -> 0..(MaxLog + 1)]: barrier cursor recorded by control per slot
    \* Router, network & cancellation evidence
    routerAlive,                    \* BOOLEAN: router process up or crashed
    propSent,                       \* [ResIds -> BOOLEAN]: router sent batch proposal for r
    propInFlight,                   \* SUBSET ResIds: batch proposals in flight to owner slot
    timedOut,                       \* [ResIds -> BOOLEAN]: router/TTL timeout fired on r
    fenceInFlight,                  \* SUBSET ResIds: cancellation fence calls in flight to owner slot
    cancelEv,                       \* [ResIds -> evidence record]: owner-group cancellation evidence
    preFenceRead,                   \* [ResIds -> [present, slot, readIdx]]: pre-fence negative read (mutants only)
    pendingEffects,                 \* SUBSET [slot, idx, res]: effects emitted by slot apply for control
    \* Two data slots
    slotUp,                         \* [Slots -> BOOLEAN]: slot quorum available
    slotLog,                        \* [Slots -> Seq([kind, res, epoch, sagaKind])]: atomic committed log
    slotApplied,                    \* [Slots -> 0..MaxLog]: applied index per slot
    slotSnapCut,                    \* [Slots -> 0..MaxLog]: snapshot-covered prefix (<= slotApplied)
    slotSnapBatches,                \* [Slots -> SUBSET ResIds]: reservations with batch <= slotSnapCut
    slotBarrierCommitted,           \* [Slots -> 0..MaxSagas]: highest barrier epoch committed in slotLog
    slotBarrierEpoch,               \* [Slots -> 0..MaxSagas]: highest barrier epoch applied on slot
    \* Joining replica per slot
    joinerState,                    \* [Slots -> "none" | "joining" | "ready"]
    joinerBarrierEpoch,             \* [Slots -> 0..MaxSagas]: highest barrier epoch inherited by joiner
    \* Counters
    sagasStarted,
    routerCrashes,
    slotDowns,
    drops,
    dupEffects,
    snapshots,
    joins,
    \* Ghost / safety observers (stay clean in `correct`)
    consumeCount,                   \* [ResIds -> 0..2]: times slot apply consumed r
    finalizeCount,                  \* [ResIds -> 0..2]: times control finalized r
    staleAcceptedAfterBarrier,      \* BOOLEAN: slot apply accepted old-epoch batch after barrier
    oldEpochAcceptedAfterComplete,  \* BOOLEAN: old-epoch batch accepted while sagaState = "complete"
    grantedInClosingEpoch,          \* BOOLEAN: reservation granted for epoch <= sagaClosingEpoch after close
    sagaCompletedWithDownSlot,      \* BOOLEAN: saga completed while a slot was unavailable without barrier
    everSlotDownDuringSaga,         \* BOOLEAN: witness helper for heal-after-unavailable saga completion
    \* Exogenous schedule
    sched

ctrlVars  == <<ctrlEpoch, quotaUsed, res, appliedEffects,
               sagaState, sagaKind, sagaClosingEpoch, sagaRecorded>>
netVars   == <<routerAlive, propSent, propInFlight, timedOut, fenceInFlight,
               cancelEv, preFenceRead, pendingEffects>>
slotVars  == <<slotUp, slotLog, slotApplied, slotSnapCut, slotSnapBatches,
               slotBarrierCommitted, slotBarrierEpoch,
               joinerState, joinerBarrierEpoch>>
ctrVars   == <<sagasStarted, routerCrashes, slotDowns, drops, dupEffects, snapshots, joins>>
ghostVars == <<consumeCount, finalizeCount, staleAcceptedAfterBarrier,
               oldEpochAcceptedAfterComplete, grantedInClosingEpoch,
               sagaCompletedWithDownSlot, everSlotDownDuringSaga>>
vars      == <<ctrlVars, netVars, slotVars, ctrVars, ghostVars, sched>>

\* ----------------------------------------------------------------------------------------------------------------
\* Helper Predicates

TotalFaults == routerCrashes + slotDowns + drops + dupEffects

Sched(e) == IF Record THEN Append(sched, e) ELSE sched

ValidFenceCursor(s, r, idx) ==
    /\ s \in Slots
    /\ idx \in 1..Len(slotLog[s])
    /\ slotLog[s][idx].kind = "cancel_fence"
    /\ slotLog[s][idx].res = r

\* ----------------------------------------------------------------------------------------------------------------
\* Initial State

Init ==
    /\ ctrlEpoch = 1
    /\ quotaUsed = 0
    /\ res = [r \in ResIds |->
                [state |-> "init", slot |-> "none", epoch |-> 0, bytes |-> 0,
                 createdAfterClose |-> FALSE, releaseReason |-> "none"]]
    /\ appliedEffects = {}
    /\ sagaState = "idle"
    /\ sagaKind = "none"
    /\ sagaClosingEpoch = 0
    /\ sagaRecorded = [s \in Slots |-> 0]
    /\ routerAlive = TRUE
    /\ propSent = [r \in ResIds |-> FALSE]
    /\ propInFlight = {}
    /\ timedOut = [r \in ResIds |-> FALSE]
    /\ fenceInFlight = {}
    /\ cancelEv = [r \in ResIds |-> EmptyEvidence]
    /\ preFenceRead = [r \in ResIds |-> [present |-> FALSE, slot |-> "none", readIdx |-> 0]]
    /\ pendingEffects = {}
    /\ slotUp = [s \in Slots |-> TRUE]
    /\ slotLog = [s \in Slots |-> <<>>]
    /\ slotApplied = [s \in Slots |-> 0]
    /\ slotSnapCut = [s \in Slots |-> 0]
    /\ slotSnapBatches = [s \in Slots |-> {}]
    /\ slotBarrierCommitted = [s \in Slots |-> 0]
    /\ slotBarrierEpoch = [s \in Slots |-> 0]
    /\ joinerState = [s \in Slots |-> "none"]
    /\ joinerBarrierEpoch = [s \in Slots |-> 0]
    /\ sagasStarted = 0
    /\ routerCrashes = 0
    /\ slotDowns = 0
    /\ drops = 0
    /\ dupEffects = 0
    /\ snapshots = 0
    /\ joins = 0
    /\ consumeCount = [r \in ResIds |-> 0]
    /\ finalizeCount = [r \in ResIds |-> 0]
    /\ staleAcceptedAfterBarrier = FALSE
    /\ oldEpochAcceptedAfterComplete = FALSE
    /\ grantedInClosingEpoch = FALSE
    /\ sagaCompletedWithDownSlot = FALSE
    /\ everSlotDownDuringSaga = FALSE
    /\ sched = <<>>

\* ----------------------------------------------------------------------------------------------------------------
\* Admission: Reserve -> Propose -> Slot Commit -> Slot Apply -> Control Finalize

\* Exogenous: router reserves quota on control for reservation `r` targeting `s` at active `ctrlEpoch`.
\* Closing epoch grants (`epoch <= sagaClosingEpoch`) are denied by construction (C12-1).
ControlReserve(r, s) ==
    /\ routerAlive
    /\ res[r].state = "init"
    /\ quotaUsed + 1 <= QuotaCap
    /\ (sagaState # "idle" => ctrlEpoch > sagaClosingEpoch)
    /\ quotaUsed' = quotaUsed + 1
    /\ res' = [res EXCEPT ![r] =
                [state |-> "reserved", slot |-> s, epoch |-> ctrlEpoch, bytes |-> 1,
                 createdAfterClose |-> (sagaState # "idle"), releaseReason |-> "none"]]
    /\ sched' = Sched([ev |-> "reserve", epoch |-> ctrlEpoch, res |-> r, slot |-> s])
    /\ UNCHANGED <<ctrlEpoch, appliedEffects, sagaState, sagaKind, sagaClosingEpoch, sagaRecorded,
                   netVars, slotVars, ctrVars, ghostVars>>

\* Exogenous: router sends batch proposal for reserved `r` to its owner slot `res[r].slot`.
RouterProposeBatch(r) ==
    /\ routerAlive
    /\ res[r].state = "reserved"
    /\ ~propSent[r]
    /\ propSent' = [propSent EXCEPT ![r] = TRUE]
    /\ propInFlight' = propInFlight \cup {r}
    /\ sched' = Sched([ev |-> "propose_batch", res |-> r, slot |-> res[r].slot])
    /\ UNCHANGED <<ctrlVars, routerAlive, timedOut, fenceInFlight,
                   cancelEv, preFenceRead, pendingEffects, slotVars, ctrVars, ghostVars>>

\* Exogenous: owner slot receives in-flight batch proposal for `r` and commits it to `slotLog[s]`.
\* Note: may arrive even after router crash, timeout, cancellation start, or (in ReleaseWithoutFence) release!
SlotCommitBatch(r) ==
    /\ r \in propInFlight
    /\ LET s == res[r].slot IN
       /\ slotUp[s]
       /\ Len(slotLog[s]) < MaxLog
       /\ propInFlight' = propInFlight \ {r}
       /\ slotLog' = [slotLog EXCEPT ![s] =
                        Append(@, [kind |-> "batch", res |-> r, epoch |-> res[r].epoch, sagaKind |-> "none"])]
       /\ sched' = Sched([ev |-> "deliver_proposal", res |-> r, slot |-> s])
    /\ UNCHANGED <<ctrlVars, routerAlive, propSent, timedOut, fenceInFlight,
                   cancelEv, preFenceRead, pendingEffects,
                   slotUp, slotApplied, slotSnapCut, slotSnapBatches,
                   slotBarrierCommitted, slotBarrierEpoch,
                   joinerState, joinerBarrierEpoch, ctrVars, ghostVars>>

\* Exogenous: router/TTL timeout fires on a reserved (sent or unsent) reservation.
\* Never refunds in `correct`; Mutant `RefundOnTimeout` erroneously refunds immediately!
RouterTimeout(r) ==
    /\ res[r].state = "reserved"
    /\ propSent[r]
    /\ ~timedOut[r]
    /\ timedOut' = [timedOut EXCEPT ![r] = TRUE]
    /\ IF RefundOnTimeout
       THEN /\ quotaUsed' = quotaUsed - res[r].bytes
            /\ res' = [res EXCEPT ![r].state = "released", ![r].releaseReason = "timeout"]
       ELSE UNCHANGED <<quotaUsed, res>>
    /\ sched' = Sched([ev |-> "timeout", res |-> r])
    /\ UNCHANGED <<ctrlEpoch, appliedEffects, sagaState, sagaKind, sagaClosingEpoch, sagaRecorded,
                   routerAlive, propSent, propInFlight, fenceInFlight,
                   cancelEv, preFenceRead, pendingEffects, slotVars, ctrVars, ghostVars>>

\* Exogenous: router crashes (caller dies; in-flight proposals stay in flight, charge stays held).
RouterCrash ==
    /\ routerAlive
    /\ routerCrashes < MaxRouterCrashes
    /\ TotalFaults < MaxFaults
    /\ routerAlive' = FALSE
    /\ routerCrashes' = routerCrashes + 1
    /\ sched' = Sched([ev |-> "router_crash"])
    /\ UNCHANGED <<ctrlVars, propSent, propInFlight, timedOut, fenceInFlight,
                   cancelEv, preFenceRead, pendingEffects, slotVars,
                   sagasStarted, slotDowns, drops, dupEffects, snapshots, joins, ghostVars>>

\* Exogenous: router restarts after crash.
RouterRestart ==
    /\ ~routerAlive
    /\ routerAlive' = TRUE
    /\ sched' = Sched([ev |-> "router_restart"])
    /\ UNCHANGED <<ctrlVars, propSent, propInFlight, timedOut, fenceInFlight,
                   cancelEv, preFenceRead, pendingEffects, slotVars, ctrVars, ghostVars>>

\* Exogenous: network drops an in-flight proposal or fence leader call (or loses an evidence reply).
DropLeaderCall(kind, r) ==
    /\ drops < MaxDrops
    /\ TotalFaults < MaxFaults
    /\ \/ (kind = "proposal"
           /\ r \in propInFlight
           /\ propInFlight' = propInFlight \ {r}
           /\ UNCHANGED <<fenceInFlight, cancelEv>>)
       \/ (kind = "fence"
           /\ r \in fenceInFlight
           /\ fenceInFlight' = fenceInFlight \ {r}
           /\ UNCHANGED <<propInFlight, cancelEv>>)
       \/ (kind = "evidence"
           /\ cancelEv[r].present
           /\ res[r].state = "cancelling"
           /\ cancelEv' = [cancelEv EXCEPT ![r] = EmptyEvidence]
           /\ UNCHANGED <<propInFlight, fenceInFlight>>)
    /\ drops' = drops + 1
    /\ sched' = Sched([ev |-> "drop_call", kind |-> kind, res |-> r])
    /\ UNCHANGED <<ctrlVars, routerAlive, propSent, timedOut, preFenceRead, pendingEffects,
                   slotVars, sagasStarted, routerCrashes, slotDowns, dupEffects, snapshots, joins,
                   ghostVars>>

\* ----------------------------------------------------------------------------------------------------------------
\* Cancellation Protocol (Amendment C12-14: Strictly Fence-Before-Evidence)

\* Exogenous: operator/reconciler begins cancelling a reserved reservation `r`.
\* Moves state to "cancelling" (charge stays held) and dispatches a cancellation fence call to owner slot.
ControlStartCancel(r) ==
    /\ res[r].state = "reserved"
    /\ res' = [res EXCEPT ![r].state = "cancelling"]
    /\ fenceInFlight' = fenceInFlight \cup {r}
    /\ sched' = Sched([ev |-> "start_cancel", res |-> r])
    /\ UNCHANGED <<ctrlEpoch, quotaUsed, appliedEffects, sagaState, sagaKind, sagaClosingEpoch, sagaRecorded,
                   routerAlive, propSent, propInFlight, timedOut,
                   cancelEv, preFenceRead, pendingEffects, slotVars, ctrVars, ghostVars>>

\* Exogenous: owner slot receives in-flight cancellation fence for `r` and commits it to `slotLog[s]`.
SlotCommitCancelFence(r) ==
    /\ r \in fenceInFlight
    /\ LET s == res[r].slot IN
       /\ slotUp[s]
       /\ ~HasFence(slotLog[s], r)
       /\ Len(slotLog[s]) < MaxLog
       /\ fenceInFlight' = fenceInFlight \ {r}
       /\ slotLog' = [slotLog EXCEPT ![s] =
                        Append(@, [kind |-> "cancel_fence", res |-> r, epoch |-> 0, sagaKind |-> "none"])]
       /\ sched' = Sched([ev |-> "deliver_fence", res |-> r, slot |-> s])
    /\ UNCHANGED <<ctrlVars, routerAlive, propSent, propInFlight, timedOut,
                   cancelEv, preFenceRead, pendingEffects,
                   slotUp, slotApplied, slotSnapCut, slotSnapBatches,
                   slotBarrierCommitted, slotBarrierEpoch,
                   joinerState, joinerBarrierEpoch, ctrVars, ghostVars>>

\* Exogenous: owner-group linearizable ReadIndex round at or after the committed cancellation fence.
\* Evaluates EVERY preceding committed entry 1..(fenceIdx - 1), including:
\*   - snapshot-covered entries (r \in slotSnapBatches[s]),
\*   - live applied entries ((slotSnapCut[s]+1)..Min(slotApplied[s], fenceIdx-1)),
\*   - committed-but-unapplied entries ((slotApplied[s]+1)..(fenceIdx-1)).
ReadCancelEvidenceLinearizable(r) ==
    /\ res[r].state = "cancelling"
    /\ ~cancelEv[r].present
    /\ LET s == res[r].slot IN
       /\ slotUp[s]
       /\ HasFence(slotLog[s], r)
       /\ LET fIdx == FenceIndex(slotLog[s], r)
              rIdx == Len(slotLog[s])
              inSnap == (r \in slotSnapBatches[s]) /\ (\E i \in 1..Min(slotSnapCut[s], fIdx - 1) :
                          slotLog[s][i].kind = "batch" /\ slotLog[s][i].res = r)
              inApplied == \E i \in (slotSnapCut[s] + 1)..Min(slotApplied[s], fIdx - 1) :
                             slotLog[s][i].kind = "batch" /\ slotLog[s][i].res = r
              inUnapplied == \E i \in (slotApplied[s] + 1)..(fIdx - 1) :
                               slotLog[s][i].kind = "batch" /\ slotLog[s][i].res = r
              won == IF (inSnap \/ inApplied \/ inUnapplied) THEN "batch_won" ELSE "fence_won"
          IN cancelEv' = [cancelEv EXCEPT ![r] =
                            [present |-> TRUE, slot |-> s, fenceIdx |-> fIdx,
                             readIdx |-> rIdx, outcome |-> won, source |-> "linearizable"]]
       /\ sched' = Sched([ev |-> "read_evidence", res |-> r, slot |-> s, source |-> "linearizable"])
    /\ UNCHANGED <<ctrlVars, routerAlive, propSent, propInFlight, timedOut, fenceInFlight,
                   preFenceRead, pendingEffects, slotVars, ctrVars, ghostVars>>

\* Mutant `EvidenceFromAppliedState`: reads ONLY applied state 1..Min(slotApplied[s], fIdx - 1),
\* ignoring committed-but-unapplied entries in (slotApplied[s]+1)..(fIdx - 1)!
MutantReadEvidenceFromAppliedState(r) ==
    /\ EvidenceFromAppliedState
    /\ res[r].state = "cancelling"
    /\ ~cancelEv[r].present
    /\ LET s == res[r].slot IN
       /\ slotUp[s]
       /\ HasFence(slotLog[s], r)
       /\ LET fIdx == FenceIndex(slotLog[s], r)
              rIdx == Len(slotLog[s])
              seenApplied == \E i \in 1..Min(slotApplied[s], fIdx - 1) :
                               slotLog[s][i].kind = "batch" /\ slotLog[s][i].res = r
              won == IF seenApplied THEN "batch_won" ELSE "fence_won"
          IN cancelEv' = [cancelEv EXCEPT ![r] =
                            [present |-> TRUE, slot |-> s, fenceIdx |-> fIdx,
                             readIdx |-> rIdx, outcome |-> won, source |-> "applied"]]
       /\ sched' = Sched([ev |-> "read_evidence", res |-> r, slot |-> s, source |-> "applied"])
    /\ UNCHANGED <<ctrlVars, routerAlive, propSent, propInFlight, timedOut, fenceInFlight,
                   preFenceRead, pendingEffects, slotVars, ctrVars, ghostVars>>

\* Mutant `EvidenceFromFollowerRead`: reads from a lagging follower at index fLag < fIdx (missing
\* committed entries above fLag) without a leader ReadIndex round!
MutantReadEvidenceFromFollower(r) ==
    /\ EvidenceFromFollowerRead
    /\ res[r].state = "cancelling"
    /\ ~cancelEv[r].present
    /\ LET s == res[r].slot IN
       /\ slotUp[s]
       /\ HasFence(slotLog[s], r)
       /\ LET fIdx == FenceIndex(slotLog[s], r) IN
          \E fLag \in 0..(fIdx - 1) :
            LET seenFollower == \E i \in 1..fLag :
                                  slotLog[s][i].kind = "batch" /\ slotLog[s][i].res = r
                won == IF seenFollower THEN "batch_won" ELSE "fence_won"
            IN cancelEv' = [cancelEv EXCEPT ![r] =
                              [present |-> TRUE, slot |-> s, fenceIdx |-> fIdx,
                               readIdx |-> fLag, outcome |-> won, source |-> "follower"]]
       /\ sched' = Sched([ev |-> "read_evidence", res |-> r, slot |-> s, source |-> "follower"])
    /\ UNCHANGED <<ctrlVars, routerAlive, propSent, propInFlight, timedOut, fenceInFlight,
                   preFenceRead, pendingEffects, slotVars, ctrVars, ghostVars>>

\* Mutants `EvidenceBeforeFence` and `ReleaseOnPreFenceEvidence`: reads negative evidence BEFORE
\* committing the cancellation fence!
MutantReadPreFenceEvidence(r) ==
    /\ (EvidenceBeforeFence \/ ReleaseOnPreFenceEvidence)
    /\ res[r].state = "cancelling"
    /\ ~preFenceRead[r].present
    /\ LET s == res[r].slot IN
       /\ slotUp[s]
       /\ ~HasFence(slotLog[s], r)
       /\ ~HasBatch(slotLog[s], r)
       /\ preFenceRead' = [preFenceRead EXCEPT ![r] =
                             [present |-> TRUE, slot |-> s, readIdx |-> Len(slotLog[s])]]
       /\ sched' = Sched([ev |-> "read_evidence", res |-> r, slot |-> s, source |-> "pre_fence"])
    /\ UNCHANGED <<ctrlVars, routerAlive, propSent, propInFlight, timedOut, fenceInFlight,
                   cancelEv, pendingEffects, slotVars, ctrVars, ghostVars>>

\* Internal control step: release reservation `r` and refund quota ONLY when fence won and
\* linearizable post-fence evidence matches `(res[r].slot, fenceIdx)`.
ControlRelease(r) ==
    /\ res[r].state = "cancelling"
    /\ LET s == res[r].slot IN
       \/ \* Normal correct release: fence committed first, linearizable ReadIndex at/after fence, fence won.
          (/\ cancelEv[r].present
           /\ cancelEv[r].slot = s
           /\ cancelEv[r].outcome = "fence_won"
           /\ cancelEv[r].source = "linearizable"
           /\ ValidFenceCursor(s, r, cancelEv[r].fenceIdx)
           /\ cancelEv[r].readIdx >= cancelEv[r].fenceIdx
           /\ res' = [res EXCEPT ![r].state = "released", ![r].releaseReason = "fence_evidence"])
       \/ \* Mutant `EvidenceFromAppliedState` / `EvidenceFromFollowerRead`: trusts non-linearizable evidence.
          (/\ (EvidenceFromAppliedState \/ EvidenceFromFollowerRead)
           /\ cancelEv[r].present
           /\ cancelEv[r].slot = s
           /\ cancelEv[r].outcome = "fence_won"
           /\ cancelEv[r].source \in {"applied", "follower"}
           /\ ValidFenceCursor(s, r, cancelEv[r].fenceIdx)
           /\ res' = [res EXCEPT ![r].state = "released", ![r].releaseReason = "fence_evidence"])
       \/ \* Mutant `ReleaseWithoutFence`: releases without committing a fence while no batch is yet committed.
          (/\ ReleaseWithoutFence
           /\ ~HasFence(slotLog[s], r)
           /\ ~HasBatch(slotLog[s], r)
           /\ res' = [res EXCEPT ![r].state = "released", ![r].releaseReason = "no_fence"])
       \/ \* Mutant `EvidenceBeforeFence` / `ReleaseOnPreFenceEvidence`: releases using stale pre-fence read
          \* after fence commits (even if a batch committed between the negative read and the fence!).
          (/\ (EvidenceBeforeFence \/ ReleaseOnPreFenceEvidence)
           /\ preFenceRead[r].present
           /\ preFenceRead[r].slot = s
           /\ HasFence(slotLog[s], r)
           /\ res' = [res EXCEPT ![r].state = "released", ![r].releaseReason = "pre_fence"])
    /\ quotaUsed' = quotaUsed - res[r].bytes
    /\ UNCHANGED <<ctrlEpoch, appliedEffects, sagaState, sagaKind, sagaClosingEpoch, sagaRecorded,
                   netVars, slotVars, ctrVars, ghostVars, sched>>

\* ----------------------------------------------------------------------------------------------------------------
\* Slot Apply, Snapshot Compaction & Data-to-Control Effect Pump

\* Exogenous: slot `s` applies the next committed log entry `idx = slotApplied[s] + 1`.
SlotApply(s) ==
    /\ slotUp[s]
    /\ slotApplied[s] < Len(slotLog[s])
    /\ LET idx == slotApplied[s] + 1
           e   == slotLog[s][idx]
       IN
       /\ slotApplied' = [slotApplied EXCEPT ![s] = idx]
       /\ IF e.kind = "batch" THEN
             LET r == e.res IN
             IF FenceBefore(slotLog[s], idx, r) THEN
                \* Cancellation fence preceded this batch: applied-and-rejected, no consumption/effect.
                /\ UNCHANGED <<pendingEffects, slotBarrierEpoch, joinerBarrierEpoch,
                               consumeCount, staleAcceptedAfterBarrier,
                               oldEpochAcceptedAfterComplete>>
             ELSE IF e.epoch <= slotBarrierEpoch[s] THEN
                \* Old-epoch batch ordered after this slot's barrier: rejected in `correct`.
                IF ApplyStaleEpochAfterBarrier THEN
                   /\ consumeCount' = [consumeCount EXCEPT ![r] = Min(@ + 1, 2)]
                   /\ pendingEffects' = pendingEffects \cup {[slot |-> s, idx |-> idx, res |-> r]}
                   /\ staleAcceptedAfterBarrier' = TRUE
                   /\ oldEpochAcceptedAfterComplete' =
                        (oldEpochAcceptedAfterComplete \/ (sagaState = "complete" /\ e.epoch <= sagaClosingEpoch))
                   /\ UNCHANGED <<slotBarrierEpoch, joinerBarrierEpoch>>
                ELSE
                   /\ UNCHANGED <<pendingEffects, slotBarrierEpoch, joinerBarrierEpoch,
                                  consumeCount, staleAcceptedAfterBarrier,
                                  oldEpochAcceptedAfterComplete>>
             ELSE
                \* Valid batch: consume reservation once and emit data-to-control effect `(s, idx, r)`.
                /\ consumeCount' = [consumeCount EXCEPT ![r] = IF @ = 0 THEN 1 ELSE @]
                /\ pendingEffects' = pendingEffects \cup {[slot |-> s, idx |-> idx, res |-> r]}
                /\ oldEpochAcceptedAfterComplete' =
                     (oldEpochAcceptedAfterComplete \/ (sagaState = "complete" /\ e.epoch <= sagaClosingEpoch))
                /\ UNCHANGED <<slotBarrierEpoch, joinerBarrierEpoch, staleAcceptedAfterBarrier>>
          ELSE IF e.kind = "barrier" THEN
             LET newEp == IF e.epoch > slotBarrierEpoch[s] THEN e.epoch ELSE slotBarrierEpoch[s] IN
             /\ slotBarrierEpoch' = [slotBarrierEpoch EXCEPT ![s] = newEp]
             /\ joinerBarrierEpoch' =
                  IF joinerState[s] = "ready"
                  THEN [joinerBarrierEpoch EXCEPT ![s] = newEp]
                  ELSE joinerBarrierEpoch
             /\ UNCHANGED <<pendingEffects, consumeCount, staleAcceptedAfterBarrier,
                            oldEpochAcceptedAfterComplete>>
          ELSE
             \* `cancel_fence` applied cleanly.
             /\ UNCHANGED <<pendingEffects, slotBarrierEpoch, joinerBarrierEpoch,
                            consumeCount, staleAcceptedAfterBarrier,
                            oldEpochAcceptedAfterComplete>>
       /\ sched' = Sched([ev |-> "slot_apply", idx |-> idx, slot |-> s])
    /\ UNCHANGED <<ctrlVars, routerAlive, propSent, propInFlight, timedOut, fenceInFlight,
                   cancelEv, preFenceRead,
                   slotUp, slotLog, slotSnapCut, slotSnapBatches, slotBarrierCommitted,
                   joinerState, ctrVars,
                   finalizeCount, grantedInClosingEpoch, sagaCompletedWithDownSlot,
                   everSlotDownDuringSaga>>

\* Mutant `ConsumeTwice`: slot apply erroneously consumes an already-consumed reservation a second time.
MutantSlotConsumeTwice(s, r) ==
    /\ ConsumeTwice
    /\ slotUp[s]
    /\ consumeCount[r] = 1
    /\ res[r].slot = s
    /\ \E i \in 1..slotApplied[s] : slotLog[s][i].kind = "batch" /\ slotLog[s][i].res = r
    /\ consumeCount' = [consumeCount EXCEPT ![r] = 2]
    /\ sched' = Sched([ev |-> "slot_apply", idx |-> slotApplied[s], slot |-> s])
    /\ UNCHANGED <<ctrlVars, netVars, slotVars, ctrVars,
                   finalizeCount, staleAcceptedAfterBarrier, oldEpochAcceptedAfterComplete,
                   grantedInClosingEpoch, sagaCompletedWithDownSlot, everSlotDownDuringSaga>>

\* Exogenous: slot `s` compacts applied entries `1..slotApplied[s]` into a snapshot, preserving
\* reservation consumption proof in `slotSnapBatches[s]`.
SlotSnapshot(s) ==
    /\ snapshots < MaxSnapshots
    /\ slotUp[s]
    /\ slotApplied[s] > slotSnapCut[s]
    /\ slotSnapCut' = [slotSnapCut EXCEPT ![s] = slotApplied[s]]
    /\ slotSnapBatches' = [slotSnapBatches EXCEPT ![s] =
                             @ \cup {slotLog[s][i].res :
                                       i \in {j \in (slotSnapCut[s] + 1)..slotApplied[s] :
                                                slotLog[s][j].kind = "batch"}}]
    /\ snapshots' = snapshots + 1
    /\ sched' = Sched([ev |-> "slot_snapshot", cut |-> slotApplied[s], slot |-> s])
    /\ UNCHANGED <<ctrlVars, netVars, slotUp, slotLog, slotApplied,
                   slotBarrierCommitted, slotBarrierEpoch,
                   joinerState, joinerBarrierEpoch,
                   sagasStarted, routerCrashes, slotDowns, drops, dupEffects, joins, ghostVars>>

\* Exogenous: data-to-control effect `(s, idx, r)` is delivered to control (first delivery OR
\* duplicate delivery under MaxDupEffects). Control applies each effect at most once (C05-17).
DeliverEffectToControl(eff) ==
    /\ eff \in pendingEffects
    /\ LET isDup == (eff \in appliedEffects) IN
       /\ isDup => (dupEffects < MaxDupEffects /\ TotalFaults < MaxFaults)
       /\ dupEffects' = IF isDup THEN dupEffects + 1 ELSE dupEffects
       /\ IF ~isDup THEN
             /\ appliedEffects' = appliedEffects \cup {eff}
             /\ finalizeCount' = [finalizeCount EXCEPT ![eff.res] = Min(@ + 1, 2)]
             /\ res' = IF res[eff.res].state \in {"reserved", "cancelling"}
                       THEN [res EXCEPT ![eff.res].state = "consumed"]
                       ELSE res
          ELSE IF FinalizeWithoutDedup THEN
             \* Mutant: re-applies duplicate effect without deduplicating by `(slot, idx, res)`!
             /\ finalizeCount' = [finalizeCount EXCEPT ![eff.res] = Min(@ + 1, 2)]
             /\ UNCHANGED <<appliedEffects, res>>
          ELSE
             \* Correct idempotency: duplicate delivery is a no-op.
             /\ UNCHANGED <<appliedEffects, finalizeCount, res>>
       /\ sched' = Sched([ev |-> "deliver_effect", idx |-> eff.idx, res |-> eff.res, slot |-> eff.slot])
    /\ UNCHANGED <<ctrlEpoch, quotaUsed, sagaState, sagaKind, sagaClosingEpoch, sagaRecorded,
                   netVars, slotVars,
                   sagasStarted, routerCrashes, slotDowns, drops, snapshots, joins,
                   consumeCount, staleAcceptedAfterBarrier, oldEpochAcceptedAfterComplete,
                   grantedInClosingEpoch, sagaCompletedWithDownSlot, everSlotDownDuringSaga>>

\* ----------------------------------------------------------------------------------------------------------------
\* Barrier Saga (C12-1, C12-8..C12-12): Deletion & Source Policy Change

\* Exogenous: control commits a closing epoch and barrier saga operation (`deletion` or `source_policy_change`).
\* Immediately advances `ctrlEpoch` so no new grants can be issued in `closingEpoch`.
ControlBeginBarrierSaga(kind) ==
    /\ sagasStarted < MaxSagas
    /\ sagaState = "idle"
    /\ kind \in SagaKinds
    /\ sagaState' = "fencing"
    /\ sagaKind' = kind
    /\ sagaClosingEpoch' = ctrlEpoch
    /\ ctrlEpoch' = ctrlEpoch + 1
    /\ sagaRecorded' = [s \in Slots |-> 0]
    /\ sagasStarted' = sagasStarted + 1
    /\ everSlotDownDuringSaga' = (everSlotDownDuringSaga \/ \E s \in Slots : ~slotUp[s])
    /\ sched' = Sched([ev |-> "begin_saga", epoch |-> ctrlEpoch, kind |-> kind])
    /\ UNCHANGED <<quotaUsed, res, appliedEffects, netVars, slotVars,
                   routerCrashes, slotDowns, drops, dupEffects, snapshots, joins,
                   consumeCount, finalizeCount, staleAcceptedAfterBarrier,
                   oldEpochAcceptedAfterComplete, grantedInClosingEpoch,
                   sagaCompletedWithDownSlot>>

\* Exogenous: available slot `s` commits its barrier entry for `sagaClosingEpoch`.
SlotCommitBarrier(s) ==
    /\ sagaState = "fencing"
    /\ slotUp[s]
    /\ slotBarrierCommitted[s] < sagaClosingEpoch
    /\ Len(slotLog[s]) < MaxLog
    /\ slotLog' = [slotLog EXCEPT ![s] =
                     Append(@, [kind |-> "barrier", res |-> "none",
                                epoch |-> sagaClosingEpoch, sagaKind |-> sagaKind])]
    /\ slotBarrierCommitted' = [slotBarrierCommitted EXCEPT ![s] = sagaClosingEpoch]
    /\ sched' = Sched([ev |-> "commit_barrier", epoch |-> sagaClosingEpoch, slot |-> s])
    /\ UNCHANGED <<ctrlVars, netVars, slotUp, slotApplied, slotSnapCut, slotSnapBatches,
                   slotBarrierEpoch, joinerState, joinerBarrierEpoch,
                   ctrVars, ghostVars>>

\* Internal control step: record slot `s`'s barrier cursor once `s` has committed and applied its barrier
\* (draining all work ordered before the barrier on `s`).
ControlRecordBarrier(s) ==
    /\ sagaState = "fencing"
    /\ sagaRecorded[s] = 0
    /\ slotUp[s]
    /\ HasBarrier(slotLog[s], sagaClosingEpoch)
    /\ LET bIdx == BarrierIndex(slotLog[s], sagaClosingEpoch) IN
       /\ slotApplied[s] >= bIdx
       /\ IF RecordWrongCursor
          THEN \* Mutant: records a wrong cursor index (bIdx + 1) instead of `bIdx`!
               sagaRecorded' = [sagaRecorded EXCEPT ![s] = bIdx + 1]
          ELSE sagaRecorded' = [sagaRecorded EXCEPT ![s] = bIdx]
    /\ UNCHANGED <<ctrlEpoch, quotaUsed, res, appliedEffects, sagaState, sagaKind, sagaClosingEpoch,
                   netVars, slotVars, ctrVars, ghostVars, sched>>

\* Internal control step: complete the barrier saga once EVERY slot's barrier cursor is recorded.
\* An unavailable slot blocks completion in `correct`; Mutant `CompleteWithoutSlotTwo` skips Slot2!
ControlCompleteSaga ==
    /\ sagaState = "fencing"
    /\ \/ (\A s \in Slots : sagaRecorded[s] > 0)
       \/ (CompleteWithoutSlotTwo
           /\ sagaRecorded[Slot1] > 0
           /\ sagaRecorded[Slot2] = 0
           /\ ~slotUp[Slot2])
    /\ sagaState' = "complete"
    /\ sagaCompletedWithDownSlot' =
         (sagaCompletedWithDownSlot \/ \E s \in Slots : ~slotUp[s] /\ slotBarrierEpoch[s] < sagaClosingEpoch)
    /\ UNCHANGED <<ctrlEpoch, quotaUsed, res, appliedEffects, sagaKind, sagaClosingEpoch, sagaRecorded,
                   netVars, slotVars, ctrVars,
                   consumeCount, finalizeCount, staleAcceptedAfterBarrier,
                   oldEpochAcceptedAfterComplete, grantedInClosingEpoch,
                   everSlotDownDuringSaga, sched>>

\* Exogenous: slot `s` loses quorum and becomes unavailable.
SlotGoDown(s) ==
    /\ slotUp[s]
    /\ slotDowns < MaxSlotDowns
    /\ TotalFaults < MaxFaults
    /\ slotUp' = [slotUp EXCEPT ![s] = FALSE]
    /\ slotDowns' = slotDowns + 1
    /\ everSlotDownDuringSaga' = (everSlotDownDuringSaga \/ sagaState = "fencing")
    /\ sched' = Sched([ev |-> "slot_down", slot |-> s])
    /\ UNCHANGED <<ctrlVars, netVars, slotLog, slotApplied, slotSnapCut, slotSnapBatches,
                   slotBarrierCommitted, slotBarrierEpoch,
                   joinerState, joinerBarrierEpoch,
                   sagasStarted, routerCrashes, drops, dupEffects, snapshots, joins,
                   consumeCount, finalizeCount, staleAcceptedAfterBarrier,
                   oldEpochAcceptedAfterComplete, grantedInClosingEpoch,
                   sagaCompletedWithDownSlot>>

\* Exogenous: unavailable slot `s` heals and regains quorum.
SlotHeal(s) ==
    /\ ~slotUp[s]
    /\ slotUp' = [slotUp EXCEPT ![s] = TRUE]
    /\ sched' = Sched([ev |-> "slot_heal", slot |-> s])
    /\ UNCHANGED <<ctrlVars, netVars, slotLog, slotApplied, slotSnapCut, slotSnapBatches,
                   slotBarrierCommitted, slotBarrierEpoch,
                   joinerState, joinerBarrierEpoch, ctrVars, ghostVars>>

\* ----------------------------------------------------------------------------------------------------------------
\* Late Joining Replica (C12-10: Inherits Barriers Before Readiness)

\* Exogenous: a new replica starts joining slot `s` by log replay or snapshot install.
JoinStart(s, mode) ==
    /\ joins < MaxJoins
    /\ joinerState[s] = "none"
    /\ slotUp[s]
    /\ mode \in JoinModes
    /\ joinerState' = [joinerState EXCEPT ![s] = "joining"]
    /\ joinerBarrierEpoch' = [joinerBarrierEpoch EXCEPT ![s] = 0]
    /\ joins' = joins + 1
    /\ sched' = Sched([ev |-> "join_start", mode |-> mode, slot |-> s])
    /\ UNCHANGED <<ctrlVars, netVars, slotUp, slotLog, slotApplied, slotSnapCut, slotSnapBatches,
                   slotBarrierCommitted, slotBarrierEpoch,
                   sagasStarted, routerCrashes, slotDowns, drops, dupEffects, snapshots, ghostVars>>

\* Internal step: joining replica on `s` inherits the slot's current applied barriers (via log or snapshot).
JoinInheritBarriers(s) ==
    /\ joinerState[s] = "joining"
    /\ slotUp[s]
    /\ joinerBarrierEpoch[s] < slotBarrierEpoch[s]
    /\ joinerBarrierEpoch' = [joinerBarrierEpoch EXCEPT ![s] = slotBarrierEpoch[s]]
    /\ UNCHANGED <<ctrlVars, netVars, slotUp, slotLog, slotApplied, slotSnapCut, slotSnapBatches,
                   slotBarrierCommitted, slotBarrierEpoch, joinerState,
                   ctrVars, ghostVars, sched>>

\* Exogenous: joining replica on `s` transitions to ready.
\* In `correct`, requires inheriting all current barriers on `s`; Mutant `ReadyBeforeBarrier` skips that check!
JoinBecomeReady(s) ==
    /\ joinerState[s] = "joining"
    /\ slotUp[s]
    /\ (ReadyBeforeBarrier \/ (joinerBarrierEpoch[s] >= slotBarrierEpoch[s]
                               /\ slotBarrierEpoch[s] = slotBarrierCommitted[s]))
    /\ joinerState' = [joinerState EXCEPT ![s] = "ready"]
    /\ sched' = Sched([ev |-> "join_ready", slot |-> s])
    /\ UNCHANGED <<ctrlVars, netVars, slotUp, slotLog, slotApplied, slotSnapCut, slotSnapBatches,
                   slotBarrierCommitted, slotBarrierEpoch, joinerBarrierEpoch,
                   ctrVars, ghostVars>>

\* ----------------------------------------------------------------------------------------------------------------
\* Next-State Relation

Next ==
    \/ \E r \in ResIds, s \in Slots : ControlReserve(r, s)
    \/ \E r \in ResIds : RouterProposeBatch(r)
    \/ \E r \in ResIds : SlotCommitBatch(r)
    \/ \E r \in ResIds : RouterTimeout(r)
    \/ RouterCrash
    \/ RouterRestart
    \/ \E kind \in {"proposal", "fence", "evidence"}, r \in ResIds : DropLeaderCall(kind, r)
    \/ \E r \in ResIds : ControlStartCancel(r)
    \/ \E r \in ResIds : SlotCommitCancelFence(r)
    \/ \E r \in ResIds : ReadCancelEvidenceLinearizable(r)
    \/ \E r \in ResIds : MutantReadEvidenceFromAppliedState(r)
    \/ \E r \in ResIds : MutantReadEvidenceFromFollower(r)
    \/ \E r \in ResIds : MutantReadPreFenceEvidence(r)
    \/ \E r \in ResIds : ControlRelease(r)
    \/ \E s \in Slots : SlotApply(s)
    \/ \E s \in Slots, r \in ResIds : MutantSlotConsumeTwice(s, r)
    \/ \E s \in Slots : SlotSnapshot(s)
    \/ \E eff \in pendingEffects : DeliverEffectToControl(eff)
    \/ \E kind \in SagaKinds : ControlBeginBarrierSaga(kind)
    \/ \E s \in Slots : SlotCommitBarrier(s)
    \/ \E s \in Slots : ControlRecordBarrier(s)
    \/ ControlCompleteSaga
    \/ \E s \in Slots : SlotGoDown(s)
    \/ \E s \in Slots : SlotHeal(s)
    \/ \E s \in Slots, mode \in JoinModes : JoinStart(s, mode)
    \/ \E s \in Slots : JoinInheritBarriers(s)
    \/ \E s \in Slots : JoinBecomeReady(s)

Spec == Init /\ [][Next]_vars

\* ----------------------------------------------------------------------------------------------------------------
\* Invariants (`\* obligation: I-rmodel-8` and `I-rmodel-9`)

TypeOK ==
    /\ ctrlEpoch \in 1..(MaxSagas + 1)
    /\ quotaUsed \in 0..(QuotaCap + Cardinality(ResIds))
    /\ \A r \in ResIds :
         /\ res[r].state \in {"init", "reserved", "cancelling", "consumed", "released"}
         /\ res[r].slot \in (Slots \cup {"none"})
         /\ res[r].epoch \in 0..(MaxSagas + 1)
         /\ res[r].bytes \in 0..1
         /\ res[r].createdAfterClose \in BOOLEAN
         /\ res[r].releaseReason \in {"none", "fence_evidence", "timeout", "no_fence", "pre_fence"}
         /\ propSent[r] \in BOOLEAN
         /\ timedOut[r] \in BOOLEAN
         /\ cancelEv[r].present \in BOOLEAN
         /\ cancelEv[r].slot \in (Slots \cup {"none"})
         /\ cancelEv[r].fenceIdx \in 0..MaxLog
         /\ cancelEv[r].readIdx \in 0..MaxLog
         /\ cancelEv[r].outcome \in {"none", "fence_won", "batch_won"}
         /\ cancelEv[r].source \in {"none", "linearizable", "applied", "follower", "pre_fence"}
         /\ consumeCount[r] \in 0..2
         /\ finalizeCount[r] \in 0..2
    /\ sagaState \in {"idle", "fencing", "complete"}
    /\ sagaKind \in ({"none"} \cup SagaKinds)
    /\ sagaClosingEpoch \in 0..MaxSagas
    /\ routerAlive \in BOOLEAN
    /\ propInFlight \subseteq ResIds
    /\ fenceInFlight \subseteq ResIds
    /\ \A s \in Slots :
         /\ slotUp[s] \in BOOLEAN
         /\ Len(slotLog[s]) <= MaxLog
         /\ slotApplied[s] \in 0..Len(slotLog[s])
         /\ slotSnapCut[s] \in 0..slotApplied[s]
         /\ slotSnapBatches[s] \subseteq ResIds
         /\ slotBarrierCommitted[s] \in 0..MaxSagas
         /\ slotBarrierEpoch[s] \in 0..slotBarrierCommitted[s]
         /\ sagaRecorded[s] \in 0..(MaxLog + 1)
         /\ joinerState[s] \in {"none", "joining", "ready"}
         /\ joinerBarrierEpoch[s] \in 0..MaxSagas

\* obligation: I-rmodel-8
ChargeConservation ==
    /\ quotaUsed = Cardinality({r \in ResIds : res[r].state \in {"reserved", "cancelling", "consumed"}})
    /\ quotaUsed <= QuotaCap

\* obligation: I-rmodel-8
ConsumedExactlyOnce ==
    \A r \in ResIds :
        /\ consumeCount[r] <= 1
        /\ (consumeCount[r] = 1 =>
              /\ res[r].slot \in Slots
              /\ \E i \in 1..slotApplied[res[r].slot] :
                   /\ slotLog[res[r].slot][i].kind = "batch"
                   /\ slotLog[res[r].slot][i].res = r
                   /\ ~FenceBefore(slotLog[res[r].slot], i, r))

\* obligation: I-rmodel-8
EffectAppliedOnce ==
    \A r \in ResIds :
        /\ finalizeCount[r] <= 1
        /\ (finalizeCount[r] = 1 => res[r].state = "consumed" /\ consumeCount[r] >= 1)
        /\ Cardinality({e \in appliedEffects : e.res = r}) = finalizeCount[r]

\* obligation: I-rmodel-8
NoRefundOfCommitted ==
    \A r \in ResIds :
        res[r].state = "released" =>
            /\ res[r].slot \in Slots
            /\ ~HasWinningCommittedBatch(slotLog[res[r].slot], r)
            /\ consumeCount[r] = 0
            /\ finalizeCount[r] = 0

\* obligation: I-rmodel-8
NoCommitAfterRelease ==
    \A r \in ResIds :
        res[r].state = "released" =>
            /\ res[r].slot \in Slots
            /\ ~HasWinningCommittedBatch(slotLog[res[r].slot], r)
            /\ consumeCount[r] = 0

\* obligation: I-rmodel-8
AmbiguityKeepsCharge ==
    \A r \in ResIds :
        res[r].state = "released" =>
            /\ cancelEv[r].present
            /\ cancelEv[r].slot = res[r].slot
            /\ cancelEv[r].outcome = "fence_won"
            /\ cancelEv[r].source = "linearizable"
            /\ ValidFenceCursor(res[r].slot, r, cancelEv[r].fenceIdx)
            /\ cancelEv[r].readIdx >= cancelEv[r].fenceIdx

\* obligation: I-rmodel-8
TimeoutNeverRefunds ==
    /\ \A r \in ResIds : res[r].releaseReason # "timeout"
    /\ \A r \in ResIds :
         (timedOut[r] /\ res[r].state = "released") =>
             /\ cancelEv[r].present
             /\ cancelEv[r].slot = res[r].slot
             /\ cancelEv[r].outcome = "fence_won"
             /\ cancelEv[r].source = "linearizable"
             /\ ValidFenceCursor(res[r].slot, r, cancelEv[r].fenceIdx)
             /\ cancelEv[r].readIdx >= cancelEv[r].fenceIdx

\* obligation: I-rmodel-8
FenceBeforeEvidence ==
    /\ \A r \in ResIds :
         cancelEv[r].present =>
             /\ cancelEv[r].slot = res[r].slot
             /\ ValidFenceCursor(cancelEv[r].slot, r, cancelEv[r].fenceIdx)
             /\ cancelEv[r].readIdx >= cancelEv[r].fenceIdx
             /\ cancelEv[r].source = "linearizable"
    /\ \A r \in ResIds :
         res[r].state = "released" =>
             /\ res[r].releaseReason = "fence_evidence"
             /\ cancelEv[r].present
             /\ cancelEv[r].slot = res[r].slot
             /\ ValidFenceCursor(res[r].slot, r, cancelEv[r].fenceIdx)
             /\ cancelEv[r].readIdx >= cancelEv[r].fenceIdx
             /\ cancelEv[r].source = "linearizable"

\* obligation: I-rmodel-8
CancelVersusCommittedUnappliedResolvesOnce ==
    \A r \in ResIds :
        res[r].slot \in Slots =>
            LET L == slotLog[res[r].slot] IN
            /\ ~(res[r].state = "released" /\ (consumeCount[r] > 0 \/ finalizeCount[r] > 0))
            /\ (\E bIdx, fIdx \in 1..Len(L) :
                  L[bIdx].kind = "batch" /\ L[bIdx].res = r
                  /\ L[fIdx].kind = "cancel_fence" /\ L[fIdx].res = r) =>
                 IF \E bIdx, fIdx \in 1..Len(L) :
                      L[bIdx].kind = "batch" /\ L[bIdx].res = r
                      /\ L[fIdx].kind = "cancel_fence" /\ L[fIdx].res = r
                      /\ bIdx < fIdx
                 THEN res[r].state # "released" /\ consumeCount[r] <= 1 /\ finalizeCount[r] <= 1
                 ELSE consumeCount[r] = 0 /\ finalizeCount[r] = 0

\* obligation: I-rmodel-8
NoSuccessAfterCompletion ==
    /\ ~staleAcceptedAfterBarrier
    /\ ~oldEpochAcceptedAfterComplete
    /\ (sagaState = "complete" =>
          \A s \in Slots :
            /\ slotBarrierEpoch[s] >= sagaClosingEpoch
            /\ \A i \in 1..slotApplied[s] :
                 (slotLog[s][i].kind = "batch"
                  /\ slotLog[s][i].epoch <= sagaClosingEpoch
                  /\ BarrierBefore(slotLog[s], i, slotLog[s][i].epoch))
                 => consumeCount[slotLog[s][i].res] = 0)

\* obligation: I-rmodel-8
AllBarriersRecordedBeforeComplete ==
    sagaState = "complete" =>
        \A s \in Slots :
            /\ sagaRecorded[s] \in 1..Len(slotLog[s])
            /\ slotLog[s][sagaRecorded[s]].kind = "barrier"
            /\ slotLog[s][sagaRecorded[s]].epoch = sagaClosingEpoch
            /\ slotApplied[s] >= sagaRecorded[s]

\* obligation: I-rmodel-8
UnavailableSlotBlocksCompletion ==
    /\ ~sagaCompletedWithDownSlot
    /\ (sagaState = "complete" =>
          \A s \in Slots :
            /\ slotBarrierCommitted[s] >= sagaClosingEpoch
            /\ slotBarrierEpoch[s] >= sagaClosingEpoch)

\* obligation: I-rmodel-8
JoinerInheritsBarriers ==
    \A s \in Slots :
        joinerState[s] = "ready" => joinerBarrierEpoch[s] >= slotBarrierEpoch[s]

\* obligation: I-rmodel-8
ClosingEpochDeniesNewGrants ==
    /\ ~grantedInClosingEpoch
    /\ (sagaState # "idle" => ctrlEpoch > sagaClosingEpoch)
    /\ \A r \in ResIds :
         (res[r].state # "init" /\ res[r].createdAfterClose) => res[r].epoch > sagaClosingEpoch

\* obligation: I-rmodel-8
SourcePolicyChangeFencedLikeDeletion ==
    (sagaKind = "source_policy_change" /\ sagaState = "complete") =>
        /\ \A s \in Slots :
             /\ sagaRecorded[s] \in 1..Len(slotLog[s])
             /\ slotLog[s][sagaRecorded[s]].kind = "barrier"
             /\ slotLog[s][sagaRecorded[s]].epoch = sagaClosingEpoch
             /\ slotLog[s][sagaRecorded[s]].sagaKind = "source_policy_change"
             /\ slotApplied[s] >= sagaRecorded[s]
        /\ ~staleAcceptedAfterBarrier
        /\ ~oldEpochAcceptedAfterComplete
        /\ \A s \in Slots :
             joinerState[s] = "ready" => joinerBarrierEpoch[s] >= sagaClosingEpoch

ExoEvents == {"reserve", "propose_batch", "deliver_proposal", "start_cancel",
              "deliver_fence", "read_evidence", "drop_call", "timeout",
              "router_crash", "router_restart", "slot_apply", "slot_snapshot",
              "deliver_effect", "begin_saga", "commit_barrier",
              "slot_down", "slot_heal", "join_start", "join_ready"}

\* obligation: I-rmodel-9
ScheduleExogenousOnly ==
    /\ \A k \in 1..Len(sched) : sched[k].ev \in ExoEvents
    /\ ~Record => sched = <<>>

\* ----------------------------------------------------------------------------------------------------------------
\* Reachability Witnesses (`\* obligation: I-rmodel-9`): each is VIOLATED iff its step is reachable.

\* Witness 1: Cancel races a committed-but-unapplied batch and the BATCH WINS (evidence observes
\* the unapplied committed batch before the fence, no refund occurs, batch is applied and finalized once).
\* obligation: I-rmodel-9
Unreachable_CancelVsUnappliedBatchWins ==
    [][~(\E r \in ResIds :
           /\ ~cancelEv[r].present
           /\ cancelEv'[r].present
           /\ cancelEv'[r].outcome = "batch_won"
           /\ cancelEv'[r].source = "linearizable"
           /\ res[r].slot \in Slots
           /\ \E bIdx \in (slotApplied[res[r].slot] + 1)..(cancelEv'[r].fenceIdx - 1) :
                slotLog[res[r].slot][bIdx].kind = "batch"
                /\ slotLog[res[r].slot][bIdx].res = r)]_vars

\* Witness 2: Cancel races a batch and the FENCE WINS (fence precedes batch, evidence observes
\* fence_won, control releases/refunds r, and applying the later batch rejects it without consuming).
\* obligation: I-rmodel-9
Unreachable_CancelVsUnappliedFenceWins ==
    [][~(\E r \in ResIds :
           /\ res[r].state = "released"
           /\ consumeCount'[r] = 0
           /\ res[r].slot \in Slots
           /\ LET s == res[r].slot IN
              /\ slotApplied'[s] = slotApplied[s] + 1
              /\ slotLog[s][slotApplied'[s]].kind = "batch"
              /\ slotLog[s][slotApplied'[s]].res = r
              /\ FenceBefore(slotLog[s], slotApplied'[s], r))]_vars

\* Witness 3: Ambiguous proposal (router timeout + dropped call / router crash) keeps its quota charge.
\* obligation: I-rmodel-9
Unreachable_AmbiguousProposalKeepsCharge ==
    [][~(\E r \in ResIds :
           /\ res'[r].state \in {"reserved", "cancelling"}
           /\ timedOut'[r]
           /\ drops' >= 1
           /\ ~routerAlive'
           /\ quotaUsed' >= 1)]_vars

\* Witness 4: Barrier saga blocked while a slot is unavailable completes once the slot heals.
\* obligation: I-rmodel-9
Unreachable_SagaCompletesAfterHeal ==
    [][~(sagaState = "fencing"
         /\ sagaState' = "complete"
         /\ everSlotDownDuringSaga
         /\ \A s \in Slots : slotUp'[s] /\ sagaRecorded'[s] > 0)]_vars

\* Witness 5: Late replica joining a slot inherits the committed barrier epoch before becoming ready.
\* obligation: I-rmodel-9
Unreachable_LateReplicaInheritsBarrier ==
    [][~(\E s \in Slots :
           /\ joinerState[s] = "joining"
           /\ joinerState'[s] = "ready"
           /\ slotBarrierEpoch[s] >= 1
           /\ joinerBarrierEpoch'[s] >= slotBarrierEpoch[s])]_vars

\* Witness 6: Source policy change runs through the exact same barrier saga as deletion,
\* rejects a stale-epoch batch ordered after the barrier, and completes across both slots.
\* obligation: I-rmodel-9
Unreachable_SourcePolicyChangeFenced ==
    [][~(sagaKind = "source_policy_change"
         /\ sagaState = "fencing"
         /\ sagaState' = "complete"
         /\ (\E s \in Slots : \E i \in 1..slotApplied[s] :
               slotLog[s][i].kind = "batch"
               /\ slotLog[s][i].epoch <= sagaClosingEpoch
               /\ BarrierBefore(slotLog[s], i, slotLog[s][i].epoch)
               /\ consumeCount[slotLog[s][i].res] = 0)
         /\ \A s \in Slots : sagaRecorded'[s] > 0)]_vars

\* Witness 7: A batch already compacted into a slot snapshot prevents refund under ReadIndex evidence.
\* obligation: I-rmodel-9
Unreachable_SnapshotCoveredBatchPreventsRefund ==
    [][~(\E r \in ResIds :
           /\ ~cancelEv[r].present
           /\ cancelEv'[r].present
           /\ cancelEv'[r].outcome = "batch_won"
           /\ cancelEv'[r].source = "linearizable"
           /\ res[r].slot \in Slots
           /\ r \in slotSnapBatches[res[r].slot]
           /\ slotSnapCut[res[r].slot] >= 1)]_vars

\* Witness 8: An old-epoch batch ordered before its slot's barrier finishes applying and finalizes
\* under the old policy before saga completion.
\* obligation: I-rmodel-9
Unreachable_OldEpochBeforeBarrierSucceeds ==
    [][~(\E r \in ResIds :
           /\ sagaState = "fencing"
           /\ res[r].epoch = sagaClosingEpoch
           /\ res[r].state = "reserved"
           /\ res'[r].state = "consumed"
           /\ res[r].slot \in Slots
           /\ HasBarrier(slotLog[res[r].slot], sagaClosingEpoch))]_vars

=============================================================================
