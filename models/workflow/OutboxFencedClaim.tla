------------------------ MODULE OutboxFencedClaim ------------------------
\* Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0
\*
\* Scoped, leader-fenced durable outbox (Phase 5, Task 5.1; obligations C05-7,
\* C08-2, C08-4, D7.2-5, D11-6, O36-1, O110-9).
\*
\* Models:
\* - Idempotent control-transaction intent submission keyed by
\*   (org, policy, entity, impact_rev, delivery_kind, recipient), abstracted as
\*   Keys. Submitting the same key twice never creates a duplicate delivery.
\* - Leader election with monotonic fence terms (1..MaxTerm). Only the active
\*   leader holding the current fence term may claim or complete attempts.
\* - Fenced claim and completion by (deliveryId, attempt, leaseTerm). A deposed
\*   worker whose lease term is stale cannot commit a completion.
\* - External provider delivery outside control transactions with outcomes
\*   accepted | retry | terminal | unknown. Unknown stays visible while keeping
\*   the exact same deliveryId; HTTP 408/5xx retry reuses deliveryId.
\* - Worker crash / lease expiry after provider acceptance may cause a new
\*   leader to re-claim and re-deliver (witnessing O110-9 / D7.2-5: delivery is
\*   durable at-least-once with fenced attempts, never falsely claimed
\*   exactly-once).
\* - Bounded retry budget (at most MaxAttempts attempts) and immutable terminal
\*   deliveries (accepted or terminal never reopened).
\*
\* Mutations (CONSTANTS; all FALSE in `correct.cfg`):
\*   CompleteWithoutFence    a worker completes an attempt without validating
\*                           that its lease matches the active leader fence
\*   DropUnknownOutcome      an unknown delivery outcome drops or hides the
\*                           delivery / loses its deliveryId instead of keeping
\*                           it visible with the same deliveryId
\*   DuplicateIntentOnRetry  re-submitting an existing intent key creates a
\*                           second delivery record instead of returning
\*                           idempotently
\*   ReopenTerminalDelivery  a delivery already in a terminal phase can be
\*                           re-claimed and attempted again

EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Keys,                   \* Intent keys (model values)
    Workers,                \* Outbox worker nodes (model values)
    MaxTerm,                \* Highest leadership fence term
    MaxAttempts,            \* Maximum attempts per delivery (retry budget)
    MaxSubmits,             \* Bound on submit actions (including retries)
    MaxCrashes,             \* Bound on worker crashes / lease expirations
    CompleteWithoutFence,   \* Mutant 1
    DropUnknownOutcome,     \* Mutant 2
    DuplicateIntentOnRetry, \* Mutant 3
    ReopenTerminalDelivery, \* Mutant 4
    None                    \* Sentinel model value

ASSUME /\ MaxTerm \in 1..5
       /\ MaxAttempts \in 1..5
       /\ MaxSubmits \in 1..6
       /\ MaxCrashes \in 0..4
       /\ \A m \in {CompleteWithoutFence, DropUnknownOutcome,
                    DuplicateIntentOnRetry, ReopenTerminalDelivery} : m \in BOOLEAN

MaxIds == MaxSubmits + 1
DeliveryIds == 1..MaxIds
Terms == 1..MaxTerm
Phases == {"pending", "claimed", "accepted", "terminal", "unknown"}
Outcomes == {"none", "accepted", "retry", "terminal", "unknown"}

VARIABLES
    leaderTerm,         \* Active control leader fence term
    leaderWorker,       \* Worker holding the active leader lease
    nextId,             \* Next delivery ID to allocate
    deliveries,         \* [DeliveryIds -> delivery record]
    submittedKeys,      \* Set of keys durably committed by Submit
    workerState,        \* [Workers -> in-flight external send state]
    completions,        \* Set of committed completion audit records
    submits,            \* Count of Submit actions taken
    crashes,            \* Count of worker crash / lease expiry events
    deposedBlocked,     \* Witness flag: a deposed worker's completion was fenced
    idempotentResubmit  \* Witness flag: a duplicate Submit returned existing intent

vars == <<leaderTerm, leaderWorker, nextId, deliveries, submittedKeys,
          workerState, completions, submits, crashes,
          deposedBlocked, idempotentResubmit>>

EmptyDelivery ==
    [exists |-> FALSE,
     key |-> None,
     deliveryId |-> 0,
     phase |-> "pending",
     attempts |-> 0,
     claimWorker |-> None,
     claimTerm |-> 0,
     claimAttempt |-> 0,
     providerAccepted |-> FALSE,
     providerDeliveries |-> 0,
     wasUnknown |-> FALSE,
     unknownId |-> 0,
     visible |-> FALSE,
     reopenedAfterTerminal |-> FALSE]

IdleWorker ==
    [busy |-> FALSE,
     deliveryId |-> 0,
     attempt |-> 0,
     leaseTerm |-> 0,
     outcome |-> "none"]

Init ==
    /\ leaderTerm = 1
    /\ leaderWorker = CHOOSE w \in Workers : TRUE
    /\ nextId = 1
    /\ deliveries = [id \in DeliveryIds |-> EmptyDelivery]
    /\ submittedKeys = {}
    /\ workerState = [w \in Workers |-> IdleWorker]
    /\ completions = {}
    /\ submits = 0
    /\ crashes = 0
    /\ deposedBlocked = FALSE
    /\ idempotentResubmit = FALSE

\* ---------------------------------------------------------------------------
\* Helpers

ExistingIds == {id \in DeliveryIds : deliveries[id].exists}
IdsForKey(k) == {id \in ExistingIds : deliveries[id].key = k}

\* ---------------------------------------------------------------------------
\* Actions

\* 1. Control transaction submits an intent key.
\*    Idempotent when key already exists unless DuplicateIntentOnRetry is TRUE.
SubmitIntent(k) ==
    /\ submits < MaxSubmits
    /\ nextId <= MaxIds
    /\ IF IdsForKey(k) # {} /\ ~DuplicateIntentOnRetry
       THEN /\ idempotentResubmit' = TRUE
            /\ submits' = submits + 1
            /\ UNCHANGED <<leaderTerm, leaderWorker, nextId, deliveries,
                           submittedKeys, workerState, completions, crashes,
                           deposedBlocked>>
       ELSE /\ deliveries' = [deliveries EXCEPT ![nextId] =
                [exists |-> TRUE,
                 key |-> k,
                 deliveryId |-> nextId,
                 phase |-> "pending",
                 attempts |-> 0,
                 claimWorker |-> None,
                 claimTerm |-> 0,
                 claimAttempt |-> 0,
                 providerAccepted |-> FALSE,
                 providerDeliveries |-> 0,
                 wasUnknown |-> FALSE,
                 unknownId |-> 0,
                 visible |-> TRUE,
                 reopenedAfterTerminal |-> FALSE]]
            /\ nextId' = nextId + 1
            /\ submittedKeys' = submittedKeys \cup {k}
            /\ submits' = submits + 1
            /\ UNCHANGED <<leaderTerm, leaderWorker, workerState, completions,
                           crashes, deposedBlocked, idempotentResubmit>>

\* 2. Leadership change advances monotonic fence term.
\*    Old leader may still have an in-flight provider send with the stale term.
ElectLeader(w) ==
    /\ leaderTerm < MaxTerm
    /\ leaderTerm' = leaderTerm + 1
    /\ leaderWorker' = w
    /\ UNCHANGED <<nextId, deliveries, submittedKeys, workerState, completions,
                   submits, crashes, deposedBlocked, idempotentResubmit>>

\* 3. Active leader claims a due pending delivery (or a terminal delivery under
\*    the ReopenTerminalDelivery mutant) under its current fence term.
ClaimDelivery(id) ==
    /\ id \in ExistingIds
    /\ ~workerState[leaderWorker].busy
    /\ LET d == deliveries[id]
           canClaimNormal == d.phase = "pending" /\ d.attempts < MaxAttempts
           canClaimMutant == ReopenTerminalDelivery /\ d.phase \in {"accepted", "terminal"}
       IN
       /\ (canClaimNormal \/ canClaimMutant)
       /\ LET nextAttempt == d.attempts + 1
              reopened == d.phase \in {"accepted", "terminal"}
          IN
          /\ deliveries' = [deliveries EXCEPT ![id] =
                [@ EXCEPT !.phase = "claimed",
                          !.attempts = nextAttempt,
                          !.claimWorker = leaderWorker,
                          !.claimTerm = leaderTerm,
                          !.claimAttempt = nextAttempt,
                          !.reopenedAfterTerminal = @ \/ reopened]]
          /\ workerState' = [workerState EXCEPT ![leaderWorker] =
                [busy |-> TRUE,
                 deliveryId |-> id,
                 attempt |-> nextAttempt,
                 leaseTerm |-> leaderTerm,
                 outcome |-> "none"]]
    /\ UNCHANGED <<leaderTerm, leaderWorker, nextId, submittedKeys, completions,
                   submits, crashes, deposedBlocked, idempotentResubmit>>

\* 4. Worker executes external provider send outside control transactions.
\*    Possible outcomes:
\*      - "accepted": provider accepted the message
\*      - "retry":    HTTP 408/5xx/429 (provider did not accept; reuse deliveryId)
\*      - "terminal": permanent 4xx / invalid destination
\*      - "unknown":  transport cut after write (may or may not have been accepted)
ProviderSend(w, outcome, acceptedOnWire) ==
    /\ workerState[w].busy
    /\ workerState[w].outcome = "none"
    /\ outcome \in {"accepted", "retry", "terminal", "unknown"}
    /\ (outcome = "accepted" => acceptedOnWire = TRUE)
    /\ (outcome \in {"retry", "terminal"} => acceptedOnWire = FALSE)
    /\ LET id == workerState[w].deliveryId IN
       /\ workerState' = [workerState EXCEPT ![w].outcome = outcome]
       /\ IF acceptedOnWire
          THEN deliveries' = [deliveries EXCEPT ![id] =
                  [@ EXCEPT !.providerAccepted = TRUE,
                            !.providerDeliveries = @ + 1]]
          ELSE UNCHANGED deliveries
    /\ UNCHANGED <<leaderTerm, leaderWorker, nextId, submittedKeys, completions,
                   submits, crashes, deposedBlocked, idempotentResubmit>>

\* 5. Worker attempts to commit completion of its claimed attempt.
\*    Fenced by (worker == leaderWorker, leaseTerm == leaderTerm,
\*    attempt == claimAttempt, leaseTerm == claimTerm) unless
\*    CompleteWithoutFence is TRUE.
CompleteAttempt(w) ==
    /\ workerState[w].busy
    /\ workerState[w].outcome # "none"
    /\ LET ws == workerState[w]
           id == ws.deliveryId
           d == deliveries[id]
           fenceValid == /\ w = leaderWorker
                         /\ ws.leaseTerm = leaderTerm
                         /\ d.phase = "claimed"
                         /\ d.claimWorker = w
                         /\ d.claimTerm = ws.leaseTerm
                         /\ d.claimAttempt = ws.attempt
       IN
       IF ~fenceValid /\ ~CompleteWithoutFence
       THEN \* Deposed or stale worker is rejected by fence; worker drops in-flight buffer.
            /\ deposedBlocked' = TRUE
            /\ workerState' = [workerState EXCEPT ![w] = IdleWorker]
            /\ UNCHANGED <<leaderTerm, leaderWorker, nextId, deliveries,
                           submittedKeys, completions, submits, crashes,
                           idempotentResubmit>>
       ELSE \* Commit completion (valid under fence, or illegal under CompleteWithoutFence)
            /\ LET out == ws.outcome
                   nextPhase ==
                       IF out = "accepted" THEN "accepted"
                       ELSE IF out = "terminal" THEN "terminal"
                       ELSE IF out = "retry" THEN
                           IF d.attempts >= MaxAttempts THEN "terminal" ELSE "pending"
                       ELSE \* out = "unknown"
                           IF DropUnknownOutcome THEN "terminal" ELSE "unknown"
                   nextVisible ==
                       IF out = "unknown" /\ DropUnknownOutcome THEN FALSE ELSE TRUE
                   nextDeliveryId ==
                       IF out = "unknown" /\ DropUnknownOutcome THEN 0 ELSE d.deliveryId
                   rec == [id |-> id,
                           worker |-> w,
                           attempt |-> ws.attempt,
                           leaseTerm |-> ws.leaseTerm,
                           activeTerm |-> leaderTerm,
                           fenceValid |-> fenceValid,
                           outcome |-> out]
               IN
               /\ deliveries' = [deliveries EXCEPT ![id] =
                     [@ EXCEPT !.phase = nextPhase,
                               !.claimWorker = None,
                               !.claimTerm = 0,
                               !.claimAttempt = 0,
                               !.wasUnknown = @ \/ (out = "unknown"),
                               !.unknownId = IF out = "unknown" /\ @ = 0 THEN d.deliveryId ELSE @,
                               !.visible = nextVisible,
                               !.deliveryId = nextDeliveryId]]
               /\ completions' = completions \cup {rec}
               /\ workerState' = [workerState EXCEPT ![w] = IdleWorker]
            /\ UNCHANGED <<leaderTerm, leaderWorker, nextId, submittedKeys,
                           submits, crashes, deposedBlocked, idempotentResubmit>>

\* 6. Lease expires or worker crashes while holding a claim:
\*    Control reclaims the expired claim back to pending (if retry budget
\*    remains) or terminal (if budget exhausted). Note: the crashed worker may
\*    still be unaware and try to complete later (if not reset), OR reset.
\*    Here we model lease expiry where control releases the claim so a new
\*    leader can re-claim, while the deposed worker may still try to finish.
LeaseExpire(id) ==
    /\ crashes < MaxCrashes
    /\ id \in ExistingIds
    /\ deliveries[id].phase = "claimed"
    /\ LET d == deliveries[id]
           nextPhase == IF d.attempts >= MaxAttempts THEN "terminal" ELSE "pending"
       IN
       /\ deliveries' = [deliveries EXCEPT ![id] =
             [@ EXCEPT !.phase = nextPhase,
                       !.claimWorker = None,
                       !.claimTerm = 0,
                       !.claimAttempt = 0]]
       /\ crashes' = crashes + 1
    /\ UNCHANGED <<leaderTerm, leaderWorker, nextId, submittedKeys, workerState,
                   completions, submits, deposedBlocked, idempotentResubmit>>

\* 7. Operator/worker explicitly clears a stalled worker buffer after crash.
WorkerReset(w) ==
    /\ crashes < MaxCrashes
    /\ workerState[w].busy
    /\ workerState' = [workerState EXCEPT ![w] = IdleWorker]
    /\ crashes' = crashes + 1
    /\ UNCHANGED <<leaderTerm, leaderWorker, nextId, deliveries, submittedKeys,
                   completions, submits, deposedBlocked, idempotentResubmit>>

Next ==
    \/ \E k \in Keys : SubmitIntent(k)
    \/ \E w \in Workers : ElectLeader(w)
    \/ \E id \in DeliveryIds : ClaimDelivery(id)
    \/ \E w \in Workers, o \in {"accepted", "retry", "terminal", "unknown"}, a \in BOOLEAN :
          ProviderSend(w, o, a)
    \/ \E w \in Workers : CompleteAttempt(w)
    \/ \E id \in DeliveryIds : LeaseExpire(id)
    \/ \E w \in Workers : WorkerReset(w)

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants

TypeOK ==
    /\ leaderTerm \in Terms
    /\ leaderWorker \in Workers
    /\ nextId \in 1..(MaxIds + 1)
    /\ submittedKeys \subseteq Keys
    /\ submits \in 0..MaxSubmits
    /\ crashes \in 0..MaxCrashes
    /\ deposedBlocked \in BOOLEAN
    /\ idempotentResubmit \in BOOLEAN
    /\ \A id \in DeliveryIds :
          /\ deliveries[id].exists \in BOOLEAN
          /\ deliveries[id].phase \in Phases
          /\ deliveries[id].attempts \in 0..(MaxAttempts + 2)
          /\ deliveries[id].visible \in BOOLEAN
          /\ deliveries[id].reopenedAfterTerminal \in BOOLEAN

\* No completion may commit without a valid active fence matching the claim.
\* obligation: C05-7, C08-2, D7.2-5, O110-9
NoUnfencedCompletion ==
    \A r \in completions : r.fenceValid

\* A deposed worker (leaseTerm < activeTerm at commit) can never commit completion.
\* obligation: C08-2, D7.2-5
DeposedWorkerCannotComplete ==
    \A r \in completions : r.leaseTerm = r.activeTerm

\* Every durably submitted intent key remains present and visible in the outbox.
\* obligation: C05-7, O110-9
DurableIntentNeverLost ==
    \A k \in submittedKeys :
        \E id \in ExistingIds : deliveries[id].key = k /\ deliveries[id].visible

\* Any delivery that reaches an unknown outcome stays visibly in "unknown"
\* phase with the exact same deliveryId (never silently dropped or re-ID'd).
\* obligation: C08-2
UnknownStaysVisibleWithSameDeliveryId ==
    \A id \in ExistingIds :
        deliveries[id].wasUnknown =>
            /\ deliveries[id].phase = "unknown"
            /\ deliveries[id].visible
            /\ deliveries[id].deliveryId = deliveries[id].unknownId
            /\ deliveries[id].deliveryId = id

\* Retry attempts never exceed MaxAttempts and terminal deliveries are never reopened.
\* obligation: C08-2
RetryBudgetBounded ==
    \A id \in ExistingIds :
        /\ deliveries[id].attempts <= MaxAttempts
        /\ ~deliveries[id].reopenedAfterTerminal

\* Submitting the same intent key multiple times never creates duplicate deliveries.
\* obligation: C05-7, O110-9
IdempotentSubmitNoDuplicateIntent ==
    \A k \in Keys : Cardinality(IdsForKey(k)) <= 1

\* ---------------------------------------------------------------------------
\* Reachability Witnesses (each action property is VIOLATED when the step is reachable)

Unreachable_FencedAccepted ==
    [][~(\E id \in DeliveryIds :
            deliveries[id].phase # "accepted" /\ deliveries'[id].phase = "accepted")]_vars

Unreachable_DeposedWorkerBlocked ==
    [][~(~deposedBlocked /\ deposedBlocked')]_vars

Unreachable_UnknownOutcomeVisible ==
    [][~(\E id \in DeliveryIds :
            deliveries[id].phase # "unknown"
            /\ deliveries'[id].phase = "unknown"
            /\ deliveries'[id].visible)]_vars

Unreachable_RetryExhaustedTerminal ==
    [][~(\E id \in DeliveryIds :
            deliveries[id].phase # "terminal"
            /\ deliveries'[id].phase = "terminal"
            /\ deliveries'[id].attempts = MaxAttempts)]_vars

\* obligation: D7.2-5, O110-9
Unreachable_RepeatAfterProviderAccept ==
    [][~(\E id \in DeliveryIds :
            deliveries[id].providerDeliveries < 2
            /\ deliveries'[id].providerDeliveries >= 2)]_vars

Unreachable_IdempotentResubmit ==
    [][~(~idempotentResubmit /\ idempotentResubmit')]_vars

=============================================================================
