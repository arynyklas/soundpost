---------------------------- MODULE ThreeVoter ----------------------------
\* Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0
\*
\* Three-voter Raft replication, durability milestones, linearizable reads and ACK release
\* (Task 2.3; docs/superpowers/plans/2026-11-29-rust-rewrite-phase2.md).
\*
\* Strict PR-2 (owner decision D112): no Ready message (leader's included) leaves a voter before its
\* certified local dependency (entries and hard state) is durable. There is no leader-send-before-persist
\* configuration mode; `SendBeforeSync` is strictly a negative mutant verifying `NoSendBeforePersist`.
\*
\* Milestones:
\*   Propose (volatile append) -> PersistDone (certifies durable log & hard state, then emits certified Ready
\*   messages under strict PR-2) -> DeliverAppendReq (follower volatile append / conflict truncation) ->
\*   PersistDone (follower certifies log & hard state, then emits AppendResp) -> DeliverAppendResp (durable
\*   current-term acks only; advances commitIdx when two durable copies of three hold a current-term entry) ->
\*   PersistDone (certifies commit-only hard state) -> Apply (durable apply cut) -> PublishView -> Reply
\*   (ACK release check requiring commit, durable apply, published view and current-term quorum observation).
\*
\* Faults:
\*   - Network delivers, drops (up to MaxDrops), duplicates (up to MaxDups), reorders and partitions
\*     (isolating one voter from the other two, dropping in-flight messages on cut links, up to MaxPartitions).
\*   - Crash (up to MaxCrashes): volatile state is lost; certified durable state (durTerm, durVote, durLog,
\*     durCommit, applyCut) survives; uncertified writes either stay synced or land unsynced.
\*   - Persist failure (up to MaxFails): unknown outcome (either kept synced or landed unsynced); the voter
\*     latches (`status = "latched"`) and only Crash + Restart recovers it.
\*
\* Ghost history:
\*   `commitHist` is an append-only committed-prefix history independent of every voter's mutable log.
\*   Safety invariants assert against `commitHist` and per-step witness flags so no later overwrite or catch-up
\*   can mask an earlier violation.
\*
\* `Record` keeps `sched`, the sequence of exogenous version-2 events:
\*   propose, tick, deliver, drop, duplicate, persist_done, apply_done, crash, restart, partition, heal, read.

EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Voters,                         \* the three voters (model values, symmetry-reduced)
    Batches,                        \* client batch identities (model values)
    NoVoter,                        \* sentinel not in Voters
    NoBatch,                        \* sentinel not in Batches
    MaxTerms,                       \* highest term reachable
    MaxTimeouts,                    \* election timeouts across the cluster per behaviour
    MaxEntries,                     \* longest log length
    MaxCrashes,                     \* crashes per behaviour
    MaxFails,                       \* failed persists per behaviour
    MaxDups,                        \* duplicated messages per behaviour
    MaxDrops,                       \* dropped messages per behaviour
    MaxPartitions,                  \* partition events per behaviour
    MaxFaults,                      \* total combined faults (crashes + fails + dups + drops + parts)
    MaxReads,                       \* client ReadIndex starts per behaviour
    \* Negative mutation switches (each enables exactly one wrong transition; all FALSE in `correct`):
    FollowerAcksBeforePersist,
    LeaderCountsOwnBeforePersist,
    CommitPreviousTermByCount,
    AckBeforeApply,
    AckBeforeView,
    ApplyBeforeCommit,
    VoteBeforePersist,
    AcceptStaleTermAppend,
    TruncateCommitted,
    ReadIndexWithoutQuorum,
    ReadIndexBeforeCommitInTerm,
    CountStaleTermAck,
    SendBeforeSync,
    CommitOnlyHardStateLoss,
    DelayedOldReadIndex,
    AckWithoutQuorumObservation,
    Record                          \* keep exogenous schedule in `sched`

ASSUME /\ Cardinality(Voters) = 3
       /\ MaxTerms \in 1..4 /\ MaxTimeouts \in 1..6 /\ MaxEntries \in 1..4
       /\ \A c \in {MaxCrashes, MaxFails, MaxDups, MaxDrops, MaxPartitions, MaxReads} : c \in 0..3
       /\ MaxFaults \in 0..8
       /\ \A f \in {FollowerAcksBeforePersist, LeaderCountsOwnBeforePersist, CommitPreviousTermByCount,
                    AckBeforeApply, AckBeforeView, ApplyBeforeCommit, VoteBeforePersist,
                    AcceptStaleTermAppend, TruncateCommitted, ReadIndexWithoutQuorum,
                    ReadIndexBeforeCommitInTerm, CountStaleTermAck, SendBeforeSync,
                    CommitOnlyHardStateLoss, DelayedOldReadIndex, AckWithoutQuorumObservation,
                    Record} : f \in BOOLEAN

\* ----------------------------------------------------------------------------------------------------------------
\* State

VARIABLES
    \* Durable state per voter (survives crash)
    durTerm,                        \* [Voters -> 0..MaxTerms]
    durVote,                        \* [Voters -> Voters \cup {NoVoter}]
    durLog,                         \* [Voters -> Seq([term, batch])]
    durCommit,                      \* [Voters -> 0..MaxEntries]
    applyCut,                       \* [Voters -> 0..MaxEntries]
    \* Volatile state per voter (lost on crash)
    status,                         \* [Voters -> {"up", "latched", "down"}]
    role,                           \* [Voters -> {"follower", "candidate", "leader"}]
    term,                           \* [Voters -> 0..MaxTerms]
    votedFor,                       \* [Voters -> Voters \cup {NoVoter}]
    log,                            \* [Voters -> Seq([term, batch])]
    commitIdx,                      \* [Voters -> 0..MaxEntries]
    view,                           \* [Voters -> 0..MaxEntries]
    votes,                          \* [Voters -> SUBSET Voters]
    voteReqSent,                    \* [Voters -> BOOLEAN]
    voteRespPend,                   \* [Voters -> SUBSET [to, term, granted]]
    appendRespPend,                 \* [Voters -> SUBSET [to, term, ok, match]]
    nextIdx,                        \* [Voters -> [Voters -> 1..(MaxEntries + 1)]]
    matchIdx,                       \* [Voters -> [Voters -> 0..MaxEntries]]
    ackTerm,                        \* [Voters -> [Voters -> 0..MaxTerms]]
    sentLen,                        \* [Voters -> [Voters -> 0..MaxEntries]]
    sentCommit,                     \* [Voters -> [Voters -> 0..MaxEntries]]
    readRound,                      \* [Voters -> ReadIndex round record]
    \* Network and client state
    msgs,                           \* set of primary in-flight messages
    dupMsgs,                        \* set of duplicated in-flight messages (bounded by MaxDups)
    isolated,                       \* NoVoter or the single voter partitioned from the other two
    pendingClient,                  \* SUBSET Batches waiting for ACK
    \* Fault counters
    timeouts, crashes, fails, dups, drops, parts, readsStarted,
    \* Ghost history and verification observers
    commitHist,                     \* append-only Seq([term, batch]) committed prefix
    everLeaders,                    \* [1..MaxTerms -> SUBSET Voters]
    votesSent,                      \* [Voters -> [1..MaxTerms -> SUBSET Voters]]
    acked,                          \* [Batches -> ACK witness record]
    firstReceipt,                   \* [Batches -> 0..MaxEntries]
    receiptMismatch,                \* BOOLEAN
    replacedEntries,                \* SUBSET [idx, term, batch]
    sentUpTo,                       \* [Voters -> 0..MaxEntries]
    unpersistedAckSent,             \* BOOLEAN
    sentBeforePersist,              \* BOOLEAN
    truncatedCommitted,             \* BOOLEAN
    badCommitRule,                  \* BOOLEAN
    readSeesAckOK,                  \* BOOLEAN
    readProofOK,                    \* BOOLEAN
    \* Exogenous schedule
    sched

durVars == <<durTerm, durVote, durLog, durCommit, applyCut>>
volVars == <<status, role, term, votedFor, log, commitIdx, view,
             votes, voteReqSent, voteRespPend, appendRespPend,
             nextIdx, matchIdx, ackTerm, sentLen, sentCommit, readRound>>
netVars == <<msgs, dupMsgs, isolated, pendingClient>>
ctrVars == <<timeouts, crashes, fails, dups, drops, parts, readsStarted>>
ghostVars == <<commitHist, everLeaders, votesSent, acked, firstReceipt, receiptMismatch,
               replacedEntries, sentUpTo, unpersistedAckSent, sentBeforePersist,
               truncatedCommitted, badCommitRule, readSeesAckOK, readProofOK>>
vars == <<durVars, volVars, netVars, ctrVars, ghostVars, sched>>

\* ----------------------------------------------------------------------------------------------------------------
\* Helpers

Min(a, b) == IF a <= b THEN a ELSE b
Max(a, b) == IF a >= b THEN a ELSE b
LastTerm(L) == IF Len(L) = 0 THEN 0 ELSE L[Len(L)].term
TermAt(L, i) == IF i = 0 \/ i > Len(L) THEN 0 ELSE L[i].term

UpToDate(cLastTerm, cLastIdx, myLog) ==
    \/ cLastTerm > LastTerm(myLog)
    \/ (cLastTerm = LastTerm(myLog) /\ cLastIdx >= Len(myLog))

Connected(a, b) == isolated = NoVoter \/ (a # isolated /\ b # isolated) \/ a = b

TotalFaults == crashes + fails + dups + drops + parts

Dirty(v) ==
    \/ durTerm[v] # term[v]
    \/ durVote[v] # votedFor[v]
    \/ durLog[v] # log[v]
    \/ durCommit[v] # commitIdx[v]

HasCommittedInTerm(v) ==
    /\ durCommit[v] > 0
    /\ durCommit[v] <= Len(durLog[v])
    /\ durLog[v][durCommit[v]].term = term[v]

\* A leader can observe a current-term quorum iff at least one connected peer is up and has not advanced past term[v].
HasQuorumPeer(v) ==
    /\ durTerm[v] = term[v]
    /\ \E w \in Voters \ {v} : Connected(v, w) /\ status[w] = "up" /\ term[w] <= term[v]

IdleRound ==
    [active |-> FALSE, term |-> 0, readIdx |-> 0,
     committedInTerm |-> FALSE, confirmed |-> FALSE, snapAcked |-> {}]

EmptyAck ==
    [idx |-> 0, term |-> 0, leader |-> NoVoter, quorumDur |-> FALSE,
     applied |-> FALSE, viewed |-> FALSE, quorumObs |-> FALSE, retried |-> FALSE]

Sched(e) == IF Record THEN Append(sched, e) ELSE sched

InSeqBatch(L, b) == \E i \in 1..Len(L) : L[i].batch = b
IdxOfBatch(L, b) == CHOOSE i \in 1..Len(L) : L[i].batch = b

QuorumDurAt(i, entry) ==
    Cardinality({w \in Voters : Len(durLog[w]) >= i /\ durLog[w][i] = entry}) >= 2

\* Remove one copy of message `m` from either `msgs` or `dupMsgs`.
ConsumeMsg(m) ==
    \/ /\ m \in msgs /\ msgs' = msgs \ {m} /\ UNCHANGED dupMsgs
    \/ /\ m \in dupMsgs /\ dupMsgs' = dupMsgs \ {m} /\ UNCHANGED msgs

\* Surviving sectors recorded on crash (version-2 crash event).
CrashSurvive(v, kept) ==
    IF ~Dirty(v) THEN {}
    ELSE (IF durLog[v] # log[v]
          THEN {[sector |-> [file |-> "wal", n |-> Max(Len(durLog[v]), Len(log[v]))], kept |-> kept]}
          ELSE {})
         \cup
         (IF durTerm[v] # term[v] \/ durVote[v] # votedFor[v] \/ durCommit[v] # commitIdx[v]
          THEN {[sector |-> [file |-> "hard_state", n |-> 0], kept |-> kept]}
          ELSE {})

\* Ready messages emitted once local persistence completes (strict PR-2).
ReadyVoteReqs(v, t, srcLog) ==
    IF role[v] = "candidate" /\ ~voteReqSent[v]
    THEN {[type |-> "VoteReq", term |-> t, src |-> v, dst |-> d,
           lastIdx |-> Len(srcLog), lastTerm |-> LastTerm(srcLog)] :
          d \in {w \in Voters \ {v} : Connected(v, w)}}
    ELSE {}

ReadyVoteResps(v) ==
    {[type |-> "VoteResp", term |-> p.term, src |-> v, dst |-> p.to, granted |-> p.granted] :
     p \in {q \in voteRespPend[v] : Connected(v, q.to)}}

ReadyAppendResps(v) ==
    {[type |-> "AppendResp", term |-> p.term, src |-> v, dst |-> p.to, ok |-> p.ok, match |-> p.match] :
     p \in {q \in appendRespPend[v] : Connected(v, q.to)}}

LeaderAppendTargets(v, srcLog, srcCommit) ==
    IF role[v] = "leader"
    THEN {d \in Voters \ {v} :
              Connected(v, d)
              /\ ((Len(srcLog) > 0 /\ sentLen[v][d] < Len(srcLog))
                  \/ sentCommit[v][d] < srcCommit)}
    ELSE {}

ReadyAppendReqs(v, t, srcLog, srcCommit) ==
    {[type |-> "AppendReq", term |-> t, src |-> v, dst |-> d,
      prevIdx |-> nextIdx[v][d] - 1,
      prevTerm |-> TermAt(srcLog, nextIdx[v][d] - 1),
      entries |-> IF nextIdx[v][d] <= Len(srcLog) THEN SubSeq(srcLog, nextIdx[v][d], Len(srcLog)) ELSE <<>>,
      commit |-> srcCommit] :
     d \in LeaderAppendTargets(v, srcLog, srcCommit)}

MaxAppendRespMatch(v) ==
    LET ms == {p.match : p \in {q \in appendRespPend[v] : q.ok}}
    IN IF ms = {} THEN 0 ELSE CHOOSE x \in ms : \A y \in ms : x >= y

\* Highest commitable index on leader `v` given updated `newMatch` (and `ownLog`).
CommitableIndices(v, ownLog, newMatch) ==
    {c \in (commitIdx[v] + 1)..Len(ownLog) :
        /\ (ownLog[c].term = term[v] \/ CommitPreviousTermByCount)
        /\ Cardinality({w \in Voters \ {v} : newMatch[w] >= c}) + 1 >= 2}

MaxCommitable(v, ownLog, newMatch) ==
    LET cs == CommitableIndices(v, ownLog, newMatch)
    IN IF cs = {} THEN commitIdx[v] ELSE CHOOSE c \in cs : \A d \in cs : c >= d

\* ----------------------------------------------------------------------------------------------------------------
\* Initial state

Init ==
    /\ durTerm = [v \in Voters |-> 0]
    /\ durVote = [v \in Voters |-> NoVoter]
    /\ durLog = [v \in Voters |-> <<>>]
    /\ durCommit = [v \in Voters |-> 0]
    /\ applyCut = [v \in Voters |-> 0]
    /\ status = [v \in Voters |-> "up"]
    /\ role = [v \in Voters |-> "follower"]
    /\ term = [v \in Voters |-> 0]
    /\ votedFor = [v \in Voters |-> NoVoter]
    /\ log = [v \in Voters |-> <<>>]
    /\ commitIdx = [v \in Voters |-> 0]
    /\ view = [v \in Voters |-> 0]
    /\ votes = [v \in Voters |-> {}]
    /\ voteReqSent = [v \in Voters |-> FALSE]
    /\ voteRespPend = [v \in Voters |-> {}]
    /\ appendRespPend = [v \in Voters |-> {}]
    /\ nextIdx = [v \in Voters |-> [w \in Voters |-> 1]]
    /\ matchIdx = [v \in Voters |-> [w \in Voters |-> 0]]
    /\ ackTerm = [v \in Voters |-> [w \in Voters |-> 0]]
    /\ sentLen = [v \in Voters |-> [w \in Voters |-> 0]]
    /\ sentCommit = [v \in Voters |-> [w \in Voters |-> 0]]
    /\ readRound = [v \in Voters |-> IdleRound]
    /\ msgs = {}
    /\ dupMsgs = {}
    /\ isolated = NoVoter
    /\ pendingClient = {}
    /\ timeouts = 0 /\ crashes = 0 /\ fails = 0 /\ dups = 0 /\ drops = 0 /\ parts = 0 /\ readsStarted = 0
    /\ commitHist = <<>>
    /\ everLeaders = [t \in 1..MaxTerms |-> {}]
    /\ votesSent = [v \in Voters |-> [t \in 1..MaxTerms |-> {}]]
    /\ acked = [b \in Batches |-> EmptyAck]
    /\ firstReceipt = [b \in Batches |-> 0]
    /\ receiptMismatch = FALSE
    /\ replacedEntries = {}
    /\ sentUpTo = [v \in Voters |-> 0]
    /\ unpersistedAckSent = FALSE
    /\ sentBeforePersist = FALSE
    /\ truncatedCommitted = FALSE
    /\ badCommitRule = FALSE
    /\ readSeesAckOK = TRUE
    /\ readProofOK = TRUE
    /\ sched = <<>>

\* ----------------------------------------------------------------------------------------------------------------
\* Elections: Timeout, DeliverVoteReq, DeliverVoteResp

\* Reset dead candidate/leader-only volatile state when stepping down to follower.
ClearLeaderState(v) ==
    /\ votes' = [votes EXCEPT ![v] = {}]
    /\ voteReqSent' = [voteReqSent EXCEPT ![v] = FALSE]
    /\ nextIdx' = [nextIdx EXCEPT ![v] = [w \in Voters |-> 1]]
    /\ matchIdx' = [matchIdx EXCEPT ![v] = [w \in Voters |-> 0]]
    /\ ackTerm' = [ackTerm EXCEPT ![v] = [w \in Voters |-> 0]]
    /\ sentLen' = [sentLen EXCEPT ![v] = [w \in Voters |-> 0]]
    /\ sentCommit' = [sentCommit EXCEPT ![v] = [w \in Voters |-> 0]]

\* Exogenous election timeout on a follower or candidate -> campaigns in term + 1 (volatile until PersistDone).
Timeout(v) ==
    /\ status[v] = "up"
    /\ role[v] \in {"follower", "candidate"}
    /\ (role[v] = "follower" \/ voteReqSent[v])
    /\ term[v] < MaxTerms /\ timeouts < MaxTimeouts
    /\ timeouts' = timeouts + 1
    /\ LET t == term[v] + 1 IN
       /\ term' = [term EXCEPT ![v] = t]
       /\ role' = [role EXCEPT ![v] = "candidate"]
       /\ votedFor' = [votedFor EXCEPT ![v] = v]
       /\ votes' = [votes EXCEPT ![v] = {v}]
       /\ voteReqSent' = [voteReqSent EXCEPT ![v] = FALSE]
       /\ voteRespPend' = [voteRespPend EXCEPT ![v] = {}]
       /\ appendRespPend' = [appendRespPend EXCEPT ![v] = {}]
       /\ IF readRound[v].active /\ ~DelayedOldReadIndex
          THEN readRound' = [readRound EXCEPT ![v] = IdleRound]
          ELSE UNCHANGED readRound
    /\ sched' = Sched([ev |-> "tick", node |-> v])
    /\ UNCHANGED <<durVars, status, log, commitIdx, view, nextIdx, matchIdx, ackTerm, sentLen, sentCommit,
                   netVars, crashes, fails, dups, drops, parts, readsStarted, ghostVars>>

\* Voter receives VoteReq, decides grant/deny (volatile; hard state persisted before VoteResp leaves).
DeliverVoteReq(m) ==
    /\ m \in msgs \cup dupMsgs /\ m.type = "VoteReq"
    /\ LET v == m.dst IN
       /\ status[v] = "up"
       /\ LET higher == m.term > term[v]
              newTerm == IF higher THEN m.term ELSE term[v]
              curVote == IF higher THEN NoVoter ELSE votedFor[v]
              canGrant == /\ m.term >= term[v]
                          /\ (curVote = NoVoter \/ curVote = m.src)
                          /\ UpToDate(m.lastTerm, m.lastIdx, durLog[v])
              newVote == IF canGrant THEN m.src ELSE curVote
              newRole == IF higher THEN "follower" ELSE role[v]
              needReply == canGrant
              alreadyCert == durTerm[v] >= newTerm /\ (~canGrant \/ (durTerm[v] = newTerm /\ durVote[v] = m.src))
              resp == [type |-> "VoteResp", term |-> newTerm, src |-> v, dst |-> m.src, granted |-> canGrant]
              basePend == IF higher THEN {} ELSE voteRespPend[v]
          IN /\ term' = [term EXCEPT ![v] = newTerm]
             /\ role' = [role EXCEPT ![v] = newRole]
             /\ votedFor' = [votedFor EXCEPT ![v] = newVote]
             /\ IF higher
                THEN /\ appendRespPend' = [appendRespPend EXCEPT ![v] = {}]
                     /\ ClearLeaderState(v)
                ELSE UNCHANGED <<appendRespPend, votes, voteReqSent, nextIdx, matchIdx, ackTerm, sentLen, sentCommit>>
             /\ IF higher /\ readRound[v].active /\ ~DelayedOldReadIndex
                THEN readRound' = [readRound EXCEPT ![v] = IdleRound]
                ELSE UNCHANGED readRound
             /\ IF needReply
                THEN IF alreadyCert /\ ~Dirty(v) /\ Connected(v, m.src)
                     THEN /\ IF m \in msgs
                             THEN /\ msgs' = (msgs \ {m}) \cup {resp} /\ UNCHANGED dupMsgs
                             ELSE /\ dupMsgs' = dupMsgs \ {m} /\ msgs' = msgs \cup {resp}
                          /\ voteRespPend' = [voteRespPend EXCEPT ![v] = basePend]
                     ELSE /\ ConsumeMsg(m)
                          /\ voteRespPend' = [voteRespPend EXCEPT ![v] =
                                 basePend \cup {[to |-> m.src, term |-> newTerm, granted |-> canGrant]}]
                ELSE /\ ConsumeMsg(m)
                     /\ voteRespPend' = [voteRespPend EXCEPT ![v] = basePend]
       /\ sched' = Sched([ev |-> "deliver", from |-> m.src, to |-> v, kind |-> "VoteReq", term |-> m.term])
    /\ UNCHANGED <<durVars, status, log, commitIdx, view,
                   isolated, pendingClient, ctrVars, ghostVars>>

\* Candidate receives VoteResp; if higher term, steps down; if quorum reached in current term, becomes leader.
DeliverVoteResp(m) ==
    /\ m \in msgs \cup dupMsgs /\ m.type = "VoteResp"
    /\ LET v == m.dst IN
       /\ status[v] = "up"
       /\ ConsumeMsg(m)
       /\ IF m.term > term[v]
          THEN /\ term' = [term EXCEPT ![v] = m.term]
               /\ role' = [role EXCEPT ![v] = "follower"]
               /\ votedFor' = [votedFor EXCEPT ![v] = NoVoter]
               /\ voteRespPend' = [voteRespPend EXCEPT ![v] = {}]
               /\ appendRespPend' = [appendRespPend EXCEPT ![v] = {}]
               /\ IF readRound[v].active /\ ~DelayedOldReadIndex
                  THEN readRound' = [readRound EXCEPT ![v] = IdleRound]
                  ELSE UNCHANGED readRound
               /\ ClearLeaderState(v)
               /\ UNCHANGED everLeaders
          ELSE IF role[v] = "candidate" /\ m.term = term[v] /\ m.granted
               THEN LET newVotes == votes[v] \cup {m.src}
                        elected == Cardinality(newVotes) >= 2 /\ ((durTerm[v] = term[v] /\ durVote[v] = v) \/ SendBeforeSync)
                    IN /\ IF elected
                          THEN /\ role' = [role EXCEPT ![v] = "leader"]
                               /\ votes' = [votes EXCEPT ![v] = {}]
                               /\ voteReqSent' = [voteReqSent EXCEPT ![v] = FALSE]
                               /\ nextIdx' = [nextIdx EXCEPT ![v] = [w \in Voters |-> Len(log[v]) + 1]]
                               /\ matchIdx' = [matchIdx EXCEPT ![v] = [w \in Voters |-> 0]]
                               /\ ackTerm' = [ackTerm EXCEPT ![v] = [w \in Voters |-> 0]]
                               /\ sentLen' = [sentLen EXCEPT ![v] = [w \in Voters |-> 0]]
                               /\ sentCommit' = [sentCommit EXCEPT ![v] = [w \in Voters |-> 0]]
                               /\ everLeaders' = [everLeaders EXCEPT ![term[v]] = @ \cup {v}]
                          ELSE /\ votes' = [votes EXCEPT ![v] = newVotes]
                               /\ UNCHANGED <<role, voteReqSent, nextIdx, matchIdx, ackTerm, sentLen, sentCommit, everLeaders>>
                       /\ UNCHANGED <<term, votedFor, voteRespPend, appendRespPend, readRound>>
               ELSE UNCHANGED <<term, role, votedFor, votes, voteReqSent, voteRespPend, appendRespPend,
                                nextIdx, matchIdx, ackTerm, sentLen, sentCommit, readRound, everLeaders>>
       /\ sched' = Sched([ev |-> "deliver", from |-> m.src, to |-> v, kind |-> "VoteResp", term |-> m.term])
    /\ UNCHANGED <<durVars, status, log, commitIdx, view,
                   isolated, pendingClient, ctrVars,
                   commitHist, votesSent, acked, firstReceipt, receiptMismatch, replacedEntries,
                   sentUpTo, unpersistedAckSent, sentBeforePersist, truncatedCommitted, badCommitRule,
                   readSeesAckOK, readProofOK>>

\* ----------------------------------------------------------------------------------------------------------------
\* Proposals (volatile leader append)

\* Client submits a new batch to a leader, appending it to the leader's volatile log (unpersisted until PersistDone).
Propose(v, b) ==
    /\ status[v] = "up" /\ role[v] = "leader"
    /\ ~InSeqBatch(log[v], b) /\ Len(log[v]) < MaxEntries
    /\ acked[b].idx = 0
    /\ log' = [log EXCEPT ![v] = Append(@, [term |-> term[v], batch |-> b])]
    /\ pendingClient' = pendingClient \cup {b}
    /\ sched' = Sched([ev |-> "propose", node |-> v, batch |-> b])
    /\ UNCHANGED <<durVars, status, role, term, votedFor, commitIdx, view,
                   votes, voteReqSent, voteRespPend, appendRespPend,
                   nextIdx, matchIdx, ackTerm, sentLen, sentCommit, readRound,
                   msgs, dupMsgs, isolated, ctrVars, ghostVars>>

\* ----------------------------------------------------------------------------------------------------------------
\* Persistence and Ready-message emission (strict PR-2)

\* PersistDone certifies the voter's volatile log and hard state (or fails and latches the voter).
\* On success, all Ready messages whose dependencies are now certified are emitted (strict PR-2).
PersistDone(v) ==
    /\ status[v] = "up" /\ Dirty(v)
    /\ \/ \* Successful persist: certify durable state and emit all certified Ready messages.
          /\ durTerm' = [durTerm EXCEPT ![v] = term[v]]
          /\ durVote' = [durVote EXCEPT ![v] = votedFor[v]]
          /\ durLog' = [durLog EXCEPT ![v] = log[v]]
          /\ durCommit' = [durCommit EXCEPT ![v] = commitIdx[v]]
          /\ LET newMsgs == ReadyVoteReqs(v, term[v], log[v])
                            \cup ReadyVoteResps(v)
                            \cup ReadyAppendReqs(v, term[v], log[v], commitIdx[v])
                            \cup ReadyAppendResps(v)
                 appTargets == LeaderAppendTargets(v, log[v], commitIdx[v])
                 maxSent == Max(IF appTargets # {} THEN Len(log[v]) ELSE 0, MaxAppendRespMatch(v))
             IN /\ msgs' = msgs \cup newMsgs
                /\ voteReqSent' = [voteReqSent EXCEPT ![v] = IF role[v] = "candidate" THEN TRUE ELSE @]
                /\ voteRespPend' = [voteRespPend EXCEPT ![v] = {}]
                /\ appendRespPend' = [appendRespPend EXCEPT ![v] = {}]
                /\ sentLen' = [sentLen EXCEPT ![v] =
                       [w \in Voters |-> IF w \in appTargets THEN Max(@[w], Len(log[v])) ELSE @[w]]]
                /\ sentCommit' = [sentCommit EXCEPT ![v] =
                       [w \in Voters |-> IF w \in appTargets THEN Max(@[w], commitIdx[v]) ELSE @[w]]]
                /\ sentUpTo' = [sentUpTo EXCEPT ![v] = Max(@, maxSent)]
                /\ IF term[v] > 0 /\ votedFor[v] # NoVoter
                   THEN votesSent' = [votesSent EXCEPT ![v][term[v]] = @ \cup {votedFor[v]}]
                   ELSE UNCHANGED votesSent
          /\ sched' = Sched([ev |-> "persist_done", node |-> v, ok |-> TRUE])
          /\ UNCHANGED <<status, fails>>
       \/ \* Failed persist: unknown outcome (either landed or did not); voter latches until Crash + Restart.
          /\ fails < MaxFails /\ TotalFaults < MaxFaults
          /\ status' = [status EXCEPT ![v] = "latched"]
          /\ fails' = fails + 1
          /\ \/ UNCHANGED <<durTerm, durVote, durLog, durCommit, votesSent>>
             \/ /\ durTerm' = [durTerm EXCEPT ![v] = term[v]]
                /\ durVote' = [durVote EXCEPT ![v] = votedFor[v]]
                /\ durLog' = [durLog EXCEPT ![v] = log[v]]
                /\ durCommit' = [durCommit EXCEPT ![v] = commitIdx[v]]
                /\ IF term[v] > 0 /\ votedFor[v] # NoVoter
                   THEN votesSent' = [votesSent EXCEPT ![v][term[v]] = @ \cup {votedFor[v]}]
                   ELSE UNCHANGED votesSent
          /\ sched' = Sched([ev |-> "persist_done", node |-> v, ok |-> FALSE])
          /\ UNCHANGED <<msgs, voteReqSent, voteRespPend, appendRespPend, sentLen, sentCommit, sentUpTo>>
    /\ UNCHANGED <<applyCut, role, term, votedFor, log, commitIdx, view, votes,
                   nextIdx, matchIdx, ackTerm, readRound, dupMsgs, isolated, pendingClient,
                   timeouts, crashes, dups, drops, parts, readsStarted,
                   commitHist, everLeaders, acked, firstReceipt, receiptMismatch, replacedEntries,
                   unpersistedAckSent, sentBeforePersist, truncatedCommitted, badCommitRule,
                   readSeesAckOK, readProofOK>>

\* Certified leader sends AppendReq when already clean (e.g., after election, nextIdx decrement, or heal).
SendCertifiedAppend(v) ==
    /\ status[v] = "up" /\ role[v] = "leader" /\ durTerm[v] = term[v]
    /\ LET targets == LeaderAppendTargets(v, durLog[v], durCommit[v])
           newMsgs == ReadyAppendReqs(v, term[v], durLog[v], durCommit[v])
       IN /\ targets # {}
          /\ newMsgs \ msgs # {}
          /\ msgs' = msgs \cup newMsgs
          /\ sentLen' = [sentLen EXCEPT ![v] =
                 [w \in Voters |-> IF w \in targets THEN Max(@[w], Len(durLog[v])) ELSE @[w]]]
          /\ sentCommit' = [sentCommit EXCEPT ![v] =
                 [w \in Voters |-> IF w \in targets THEN Max(@[w], durCommit[v]) ELSE @[w]]]
          /\ sentUpTo' = [sentUpTo EXCEPT ![v] = Max(@, Len(durLog[v]))]
    /\ UNCHANGED <<durVars, status, role, term, votedFor, log, commitIdx, view,
                   votes, voteReqSent, voteRespPend, appendRespPend,
                   nextIdx, matchIdx, ackTerm, readRound, dupMsgs, isolated, pendingClient,
                   ctrVars, commitHist, everLeaders, votesSent, acked, firstReceipt,
                   receiptMismatch, replacedEntries, unpersistedAckSent, sentBeforePersist,
                   truncatedCommitted, badCommitRule, readSeesAckOK, readProofOK, sched>>

\* Mutant-only uncertified Ready send transitions (disabled when all corresponding mutant flags are FALSE).
SendUncertified(v) ==
    /\ status[v] = "up" /\ Dirty(v)
    /\ \/ \* SendBeforeSync: candidate sends VoteReq before persisting term/self-vote
          /\ SendBeforeSync /\ role[v] = "candidate" /\ ~voteReqSent[v]
          /\ msgs' = msgs \cup ReadyVoteReqs(v, term[v], log[v])
          /\ voteReqSent' = [voteReqSent EXCEPT ![v] = TRUE]
          /\ votesSent' = [votesSent EXCEPT ![v][term[v]] = @ \cup {v}]
          /\ sentBeforePersist' = TRUE
          /\ UNCHANGED <<voteRespPend, appendRespPend, sentLen, sentCommit, sentUpTo, unpersistedAckSent>>
       \/ \* VoteBeforePersist or SendBeforeSync: voter sends VoteResp before persisting term/vote
          /\ (VoteBeforePersist \/ SendBeforeSync) /\ voteRespPend[v] # {}
          /\ LET grantedVotes == {p.to : p \in {q \in voteRespPend[v] : q.granted}} IN
             /\ msgs' = msgs \cup ReadyVoteResps(v)
             /\ voteRespPend' = [voteRespPend EXCEPT ![v] = {}]
             /\ IF term[v] > 0 /\ grantedVotes # {}
                THEN votesSent' = [votesSent EXCEPT ![v][term[v]] = @ \cup grantedVotes]
                ELSE UNCHANGED votesSent
             /\ sentBeforePersist' = TRUE
             /\ UNCHANGED <<voteReqSent, appendRespPend, sentLen, sentCommit, sentUpTo, unpersistedAckSent>>
       \/ \* FollowerAcksBeforePersist or SendBeforeSync: follower sends AppendResp before persisting log
          /\ (FollowerAcksBeforePersist \/ SendBeforeSync) /\ appendRespPend[v] # {}
          /\ \E p \in appendRespPend[v] : p.ok
          /\ msgs' = msgs \cup ReadyAppendResps(v)
          /\ appendRespPend' = [appendRespPend EXCEPT ![v] = {}]
          /\ sentUpTo' = [sentUpTo EXCEPT ![v] = Max(@, MaxAppendRespMatch(v))]
          /\ unpersistedAckSent' = TRUE
          /\ sentBeforePersist' = TRUE
          /\ UNCHANGED <<voteReqSent, voteRespPend, sentLen, sentCommit, votesSent>>
       \/ \* LeaderCountsOwnBeforePersist or SendBeforeSync: leader sends volatile AppendReq before persisting
          /\ (LeaderCountsOwnBeforePersist \/ SendBeforeSync) /\ role[v] = "leader"
          /\ LET targets == LeaderAppendTargets(v, log[v], commitIdx[v])
                 newMsgs == ReadyAppendReqs(v, term[v], log[v], commitIdx[v])
             IN /\ targets # {} /\ newMsgs \ msgs # {}
                /\ msgs' = msgs \cup newMsgs
                /\ sentLen' = [sentLen EXCEPT ![v] =
                       [w \in Voters |-> IF w \in targets THEN Max(@[w], Len(log[v])) ELSE @[w]]]
                /\ sentCommit' = [sentCommit EXCEPT ![v] =
                       [w \in Voters |-> IF w \in targets THEN Max(@[w], commitIdx[v]) ELSE @[w]]]
                /\ sentUpTo' = [sentUpTo EXCEPT ![v] = Max(@, Len(log[v]))]
                /\ sentBeforePersist' = TRUE
                /\ UNCHANGED <<voteReqSent, voteRespPend, appendRespPend, votesSent, unpersistedAckSent>>
    /\ UNCHANGED <<durVars, status, role, term, votedFor, log, commitIdx, view, votes,
                   nextIdx, matchIdx, ackTerm, readRound, dupMsgs, isolated, pendingClient, ctrVars,
                   commitHist, everLeaders, acked, firstReceipt, receiptMismatch, replacedEntries,
                   truncatedCommitted, badCommitRule, readSeesAckOK, readProofOK, sched>>

\* ----------------------------------------------------------------------------------------------------------------
\* Replication: DeliverAppendReq, DeliverAppendResp (with Commit)

\* Helper: merge incoming entries `es` starting at `pi + 1` into `curLog` with Raft conflict truncation.
MergeLog(curLog, pi, es) ==
    LET endIdx == pi + Len(es)
        conflicts == {k \in 1..Len(es) : (pi + k) <= Len(curLog) /\ curLog[pi + k].term # es[k].term}
    IN IF TruncateCommitted /\ pi < Len(curLog)
       THEN [log |-> SubSeq(curLog, 1, pi) \o es, truncFrom |-> pi + 1]
       ELSE IF conflicts # {}
            THEN LET firstK == CHOOSE k \in conflicts : \A j \in conflicts : k <= j
                     tFrom == pi + firstK
                 IN [log |-> SubSeq(curLog, 1, tFrom - 1) \o SubSeq(es, firstK, Len(es)), truncFrom |-> tFrom]
            ELSE IF endIdx > Len(curLog)
                 THEN [log |-> curLog \o SubSeq(es, Len(curLog) - pi + 1, Len(es)), truncFrom |-> 0]
                 ELSE [log |-> curLog, truncFrom |-> 0]

\* Follower receives AppendReq: checks term, prevIdx/prevTerm, appends/truncates volatile log, learns commit.
DeliverAppendReq(m) ==
    /\ m \in msgs \cup dupMsgs /\ m.type = "AppendReq"
    /\ LET v == m.dst IN
       /\ status[v] = "up"
       /\ IF m.term < term[v] /\ ~AcceptStaleTermAppend
          THEN /\ ConsumeMsg(m)
               /\ UNCHANGED <<role, term, votedFor, log, commitIdx, voteRespPend, appendRespPend, readRound,
                              votes, voteReqSent, nextIdx, matchIdx, ackTerm, sentLen, sentCommit,
                              replacedEntries, truncatedCommitted>>
          ELSE LET higher == m.term > term[v]
                   stepDown == m.term >= term[v] /\ role[v] # "follower"
                   newTerm == IF higher THEN m.term ELSE term[v]
                   newVote == IF higher THEN NoVoter ELSE votedFor[v]
                   prevOK == m.prevIdx = 0 \/ (m.prevIdx <= Len(log[v]) /\ log[v][m.prevIdx].term = m.prevTerm)
                   baseAppPend == IF higher THEN {} ELSE appendRespPend[v]
               IN /\ term' = [term EXCEPT ![v] = newTerm]
                  /\ role' = [role EXCEPT ![v] = IF m.term >= term[v] THEN "follower" ELSE role[v]]
                  /\ votedFor' = [votedFor EXCEPT ![v] = newVote]
                  /\ IF stepDown THEN ClearLeaderState(v)
                     ELSE UNCHANGED <<votes, voteReqSent, nextIdx, matchIdx, ackTerm, sentLen, sentCommit>>
                  /\ IF higher THEN voteRespPend' = [voteRespPend EXCEPT ![v] = {}]
                     ELSE UNCHANGED voteRespPend
                  /\ IF higher /\ readRound[v].active /\ ~DelayedOldReadIndex
                     THEN readRound' = [readRound EXCEPT ![v] = IdleRound]
                     ELSE UNCHANGED readRound
                  /\ IF ~prevOK
                     THEN /\ LET resp == [type |-> "AppendResp", term |-> newTerm, src |-> v, dst |-> m.src, ok |-> FALSE, match |-> 0] IN
                             IF durTerm[v] >= newTerm /\ Connected(v, m.src)
                             THEN /\ IF m \in msgs
                                     THEN /\ msgs' = (msgs \ {m}) \cup {resp} /\ UNCHANGED dupMsgs
                                     ELSE /\ dupMsgs' = dupMsgs \ {m} /\ msgs' = msgs \cup {resp}
                                  /\ appendRespPend' = [appendRespPend EXCEPT ![v] = baseAppPend]
                             ELSE /\ ConsumeMsg(m)
                                  /\ appendRespPend' = [appendRespPend EXCEPT ![v] =
                                         baseAppPend \cup {[to |-> m.src, term |-> newTerm, ok |-> FALSE, match |-> 0]}]
                          /\ UNCHANGED <<log, commitIdx, replacedEntries, truncatedCommitted>>
                     ELSE LET merged == MergeLog(log[v], m.prevIdx, m.entries)
                              newLog == merged.log
                              tf == merged.truncFrom
                              newCommit == Max(commitIdx[v], Min(m.commit, Len(newLog)))
                              removed == IF tf > 0 /\ tf <= Len(log[v])
                                         THEN {[idx |-> i, term |-> log[v][i].term, batch |-> log[v][i].batch] : i \in tf..Len(log[v])}
                                         ELSE {}
                              hitCommit == tf > 0 /\ \E i \in tf..Len(log[v]) :
                                               i <= commitIdx[v] \/ i <= durCommit[v]
                                               \/ (i <= Len(commitHist) /\ log[v][i] = commitHist[i])
                              mMatch == m.prevIdx + Len(m.entries)
                              alreadyCert == /\ durTerm[v] >= newTerm
                                             /\ mMatch <= Len(durLog[v])
                                             /\ SubSeq(durLog[v], 1, mMatch) = SubSeq(newLog, 1, mMatch)
                                             /\ durCommit[v] >= newCommit
                              needAck == Len(m.entries) > 0
                              resp == [type |-> "AppendResp", term |-> newTerm, src |-> v, dst |-> m.src, ok |-> TRUE, match |-> mMatch]
                          IN /\ log' = [log EXCEPT ![v] = newLog]
                             /\ commitIdx' = [commitIdx EXCEPT ![v] = IF hitCommit THEN Min(newCommit, Len(newLog)) ELSE newCommit]
                             /\ replacedEntries' = replacedEntries \cup removed
                             /\ truncatedCommitted' = (truncatedCommitted \/ hitCommit)
                             /\ IF ~needAck
                                THEN /\ ConsumeMsg(m)
                                     /\ appendRespPend' = [appendRespPend EXCEPT ![v] = baseAppPend]
                                ELSE IF alreadyCert /\ Connected(v, m.src)
                                     THEN /\ IF m \in msgs
                                             THEN /\ msgs' = (msgs \ {m}) \cup {resp} /\ UNCHANGED dupMsgs
                                             ELSE /\ dupMsgs' = dupMsgs \ {m} /\ msgs' = msgs \cup {resp}
                                          /\ appendRespPend' = [appendRespPend EXCEPT ![v] = baseAppPend]
                                     ELSE /\ ConsumeMsg(m)
                                          /\ appendRespPend' = [appendRespPend EXCEPT ![v] =
                                                 baseAppPend \cup {[to |-> m.src, term |-> newTerm, ok |-> TRUE, match |-> mMatch]}]
       /\ sched' = Sched([ev |-> "deliver", from |-> m.src, to |-> v, kind |-> "AppendReq", term |-> m.term])
    /\ UNCHANGED <<durVars, status, view, isolated, pendingClient, ctrVars,
                   commitHist, everLeaders, votesSent, acked, firstReceipt, receiptMismatch,
                   sentUpTo, unpersistedAckSent, sentBeforePersist, badCommitRule,
                   readSeesAckOK, readProofOK>>

\* Leader handles AppendResp (durable acks in current term only, unless CountStaleTermAck) and advances commitIdx
\* when a majority (2 of 3) durably hold a current-term entry (unless LeaderCountsOwnBeforePersist or CommitPreviousTermByCount).
DeliverAppendResp(m) ==
    /\ m \in msgs \cup dupMsgs /\ m.type = "AppendResp"
    /\ LET v == m.dst IN
       /\ status[v] = "up"
       /\ ConsumeMsg(m)
       /\ IF m.term > term[v]
          THEN /\ term' = [term EXCEPT ![v] = m.term]
               /\ role' = [role EXCEPT ![v] = "follower"]
               /\ votedFor' = [votedFor EXCEPT ![v] = NoVoter]
               /\ voteRespPend' = [voteRespPend EXCEPT ![v] = {}]
               /\ appendRespPend' = [appendRespPend EXCEPT ![v] = {}]
               /\ IF readRound[v].active /\ ~DelayedOldReadIndex
                  THEN readRound' = [readRound EXCEPT ![v] = IdleRound]
                  ELSE UNCHANGED readRound
               /\ ClearLeaderState(v)
               /\ UNCHANGED <<commitIdx, commitHist, badCommitRule>>
          ELSE /\ IF role[v] = "leader" /\ (m.term = term[v] \/ (CountStaleTermAck /\ m.term < term[v] /\ m.ok))
                  THEN IF m.ok
                       THEN LET newMatch == [matchIdx[v] EXCEPT ![m.src] = Max(@, m.match)]
                                newAckTerm == [ackTerm[v] EXCEPT ![m.src] = IF m.match >= matchIdx[v][m.src] THEN m.term ELSE @]
                                ownLog == IF LeaderCountsOwnBeforePersist THEN log[v] ELSE durLog[v]
                                newC == MaxCommitable(v, ownLog, newMatch)
                                advanced == newC > commitIdx[v]
                                curTermPeers == {w \in Voters \ {v} : newMatch[w] >= newC /\ newAckTerm[w] = term[v]}
                            IN /\ matchIdx' = [matchIdx EXCEPT ![v] = newMatch]
                               /\ ackTerm' = [ackTerm EXCEPT ![v] = newAckTerm]
                               /\ nextIdx' = [nextIdx EXCEPT ![v][m.src] = Max(@, m.match + 1)]
                               /\ commitIdx' = [commitIdx EXCEPT ![v] = newC]
                               /\ IF advanced /\ newC > Len(commitHist)
                                  THEN commitHist' = SubSeq(ownLog, 1, newC)
                                  ELSE UNCHANGED commitHist
                               /\ badCommitRule' = (badCommitRule
                                                    \/ (advanced /\ (ownLog[newC].term # term[v]
                                                                     \/ Cardinality(curTermPeers) + 1 < 2
                                                                     \/ newC > Len(durLog[v]))))
                               /\ UNCHANGED sentLen
                       ELSE /\ nextIdx' = [nextIdx EXCEPT ![v][m.src] = Max(1, @ - 1)]
                            /\ sentLen' = [sentLen EXCEPT ![v][m.src] = 0]
                            /\ UNCHANGED <<commitIdx, matchIdx, ackTerm, commitHist, badCommitRule>>
                  ELSE UNCHANGED <<commitIdx, nextIdx, matchIdx, ackTerm, sentLen, commitHist, badCommitRule>>
               /\ UNCHANGED <<term, role, votedFor, votes, voteReqSent, sentCommit, voteRespPend, appendRespPend, readRound>>
       /\ sched' = Sched([ev |-> "deliver", from |-> m.src, to |-> v, kind |-> "AppendResp", term |-> m.term])
    /\ UNCHANGED <<durVars, status, log, view,
                   isolated, pendingClient, ctrVars,
                   everLeaders, votesSent, acked, firstReceipt, receiptMismatch, replacedEntries,
                   sentUpTo, unpersistedAckSent, sentBeforePersist, truncatedCommitted,
                   readSeesAckOK, readProofOK>>

\* ----------------------------------------------------------------------------------------------------------------
\* Durable Apply and View Publication

\* Durable apply advances applyCut by one entry. Normally requires entry <= durCommit (certified hard state),
\* unless ApplyBeforeCommit or CommitOnlyHardStateLoss is enabled.
\* On a leader, view publication is a separate step (`PublishView`) so ACK/read-vs-view ordering is checked;
\* on a follower/candidate (which serves neither client ACKs nor linearizable reads), view tracks applyCut.
Apply(v) ==
    /\ status[v] = "up"
    /\ LET limit == IF ApplyBeforeCommit THEN Len(durLog[v])
                    ELSE IF CommitOnlyHardStateLoss THEN Min(commitIdx[v], Len(durLog[v]))
                    ELSE Min(durCommit[v], Len(durLog[v]))
       IN /\ applyCut[v] < limit
          /\ LET nextCut == applyCut[v] + 1 IN
             /\ applyCut' = [applyCut EXCEPT ![v] = nextCut]
             /\ IF role[v] = "leader"
                THEN UNCHANGED view
                ELSE view' = [view EXCEPT ![v] = nextCut]
             /\ sched' = Sched([ev |-> "apply_done", node |-> v, cut |-> nextCut])
    /\ UNCHANGED <<durTerm, durVote, durLog, durCommit, status, role, term, votedFor, log, commitIdx,
                   votes, voteReqSent, voteRespPend, appendRespPend,
                   nextIdx, matchIdx, ackTerm, sentLen, sentCommit, readRound,
                   netVars, ctrVars, ghostVars>>

\* Publish view up to durable applyCut.
PublishView(v) ==
    /\ status[v] = "up"
    /\ view[v] < applyCut[v]
    /\ view' = [view EXCEPT ![v] = applyCut[v]]
    /\ UNCHANGED <<durVars, status, role, term, votedFor, log, commitIdx,
                   votes, voteReqSent, voteRespPend, appendRespPend,
                   nextIdx, matchIdx, ackTerm, sentLen, sentCommit, readRound,
                   netVars, ctrVars, ghostVars, sched>>

\* ----------------------------------------------------------------------------------------------------------------
\* Linearizable ReadIndex (Safe ReadIndex: quorum heartbeat confirmation in leader's current term)

\* Exogenous client linearizable ReadIndex request at a leader.
StartRead(v) ==
    /\ status[v] = "up" /\ role[v] = "leader"
    /\ ~readRound[v].active /\ readsStarted < MaxReads
    /\ (durTerm[v] = term[v] \/ SendBeforeSync)
    /\ (HasCommittedInTerm(v) \/ ReadIndexBeforeCommitInTerm)
    /\ readRound' = [readRound EXCEPT ![v] =
            [active |-> TRUE, term |-> term[v],
             readIdx |-> durCommit[v], committedInTerm |-> HasCommittedInTerm(v),
             confirmed |-> FALSE,
             snapAcked |-> {b \in Batches : acked[b].idx > 0}]]
    /\ sentBeforePersist' = (sentBeforePersist \/ durTerm[v] # term[v])
    /\ readsStarted' = readsStarted + 1
    /\ sched' = Sched([ev |-> "read", node |-> v])
    /\ UNCHANGED <<durVars, status, role, term, votedFor, log, commitIdx, view,
                   votes, voteReqSent, voteRespPend, appendRespPend,
                   nextIdx, matchIdx, ackTerm, sentLen, sentCommit,
                   netVars, timeouts, crashes, fails, dups, drops, parts,
                   commitHist, everLeaders, votesSent, acked, firstReceipt, receiptMismatch,
                   replacedEntries, sentUpTo, unpersistedAckSent, truncatedCommitted, badCommitRule,
                   readSeesAckOK, readProofOK>>

\* Quorum heartbeat confirmation for an active ReadIndex round: requires a connected up peer with term <= leader term.
ConfirmReadQuorum(v) ==
    /\ status[v] = "up" /\ role[v] = "leader"
    /\ readRound[v].active /\ ~readRound[v].confirmed /\ readRound[v].term = term[v]
    /\ HasQuorumPeer(v)
    /\ readRound' = [readRound EXCEPT ![v].confirmed = TRUE]
    /\ UNCHANGED <<durVars, status, role, term, votedFor, log, commitIdx, view,
                   votes, voteReqSent, voteRespPend, appendRespPend,
                   nextIdx, matchIdx, ackTerm, sentLen, sentCommit, netVars, ctrVars, ghostVars, sched>>

\* Complete a ReadIndex read after quorum confirmation and apply (unless ReadIndexWithoutQuorum or DelayedOldReadIndex).
CompleteRead(v) ==
    /\ status[v] = "up" /\ readRound[v].active
    /\ LET r == readRound[v]
           quorumOK == r.confirmed
           stillLeader == (role[v] = "leader" /\ term[v] = r.term)
       IN /\ (stillLeader \/ DelayedOldReadIndex)
          /\ (quorumOK \/ ReadIndexWithoutQuorum)
          /\ applyCut[v] >= r.readIdx
          /\ view[v] >= r.readIdx
          /\ LET seesAll == \A b \in r.snapAcked :
                                /\ acked[b].idx > 0
                                /\ acked[b].idx <= applyCut[v]
                                /\ acked[b].idx <= Len(durLog[v])
                                /\ durLog[v][acked[b].idx].batch = b
                 proofOK == (r.term = term[v] /\ stillLeader /\ quorumOK /\ r.committedInTerm /\ applyCut[v] >= r.readIdx)
             IN /\ readSeesAckOK' = (readSeesAckOK /\ seesAll)
                /\ readProofOK' = (readProofOK /\ proofOK)
          /\ readRound' = [readRound EXCEPT ![v] = IdleRound]
    /\ UNCHANGED <<durVars, status, role, term, votedFor, log, commitIdx, view,
                   votes, voteReqSent, voteRespPend, appendRespPend,
                   nextIdx, matchIdx, ackTerm, sentLen, sentCommit, netVars, ctrVars,
                   commitHist, everLeaders, votesSent, acked, firstReceipt, receiptMismatch,
                   replacedEntries, sentUpTo, unpersistedAckSent, sentBeforePersist,
                   truncatedCommitted, badCommitRule, sched>>

\* ----------------------------------------------------------------------------------------------------------------
\* Reply (ACK) and Retry

\* Leader releases ACK for a pending batch. Requires commit, durable apply, published view, and current-term
\* quorum observation (unless AckBeforeApply, AckBeforeView, or AckWithoutQuorumObservation is enabled).
Reply(v, b) ==
    /\ status[v] = "up" /\ role[v] = "leader" /\ b \in pendingClient
    /\ InSeqBatch(durLog[v], b)
    /\ LET i == IdxOfBatch(durLog[v], b)
           hasQuorumObs == HasQuorumPeer(v) /\ HasCommittedInTerm(v)
       IN /\ i <= durCommit[v]
          /\ (i <= applyCut[v] \/ AckBeforeApply)
          /\ (i <= view[v] \/ AckBeforeView \/ AckBeforeApply)
          /\ (hasQuorumObs \/ AckWithoutQuorumObservation)
          /\ LET qDur == (i <= Len(commitHist) /\ QuorumDurAt(i, commitHist[i]) /\ commitHist[i].batch = b)
             IN /\ acked' = [acked EXCEPT ![b] =
                       [idx |-> i, term |-> durLog[v][i].term, leader |-> v,
                        quorumDur |-> qDur, applied |-> (i <= applyCut[v]),
                        viewed |-> (i <= view[v]), quorumObs |-> hasQuorumObs,
                        retried |-> FALSE]]
                /\ firstReceipt' = [firstReceipt EXCEPT ![b] = IF @ = 0 THEN i ELSE @]
                /\ receiptMismatch' = (receiptMismatch \/ (firstReceipt[b] > 0 /\ firstReceipt[b] # i))
          /\ pendingClient' = pendingClient \ {b}
    /\ UNCHANGED <<durVars, volVars, msgs, dupMsgs, isolated, ctrVars,
                   commitHist, everLeaders, votesSent, replacedEntries, sentUpTo,
                   unpersistedAckSent, sentBeforePersist, truncatedCommitted, badCommitRule,
                   readSeesAckOK, readProofOK, sched>>

\* Retried batch (already applied on leader with view published) answers with its stored receipt.
Retry(v, b) ==
    /\ status[v] = "up" /\ role[v] = "leader"
    /\ b \notin pendingClient
    /\ acked[b].idx > 0 /\ ~acked[b].retried
    /\ InSeqBatch(durLog[v], b)
    /\ LET i == IdxOfBatch(durLog[v], b) IN
       /\ i <= applyCut[v] /\ i <= view[v]
       /\ firstReceipt[b] > 0
       /\ receiptMismatch' = (receiptMismatch \/ firstReceipt[b] # i)
    /\ acked' = [acked EXCEPT ![b].retried = TRUE]
    /\ sched' = Sched([ev |-> "propose", node |-> v, batch |-> b])
    /\ UNCHANGED <<durVars, volVars, netVars, ctrVars,
                   commitHist, everLeaders, votesSent, firstReceipt, replacedEntries,
                   sentUpTo, unpersistedAckSent, sentBeforePersist, truncatedCommitted, badCommitRule,
                   readSeesAckOK, readProofOK>>

\* ----------------------------------------------------------------------------------------------------------------
\* Faults: Crash, Restart, Drop, Duplicate, Partition, Heal

Crash(v) ==
    /\ status[v] \in {"up", "latched"} /\ crashes < MaxCrashes /\ TotalFaults < MaxFaults
    /\ crashes' = crashes + 1
    /\ status' = [status EXCEPT ![v] = "down"]
    /\ role' = [role EXCEPT ![v] = "follower"]
    /\ term' = [term EXCEPT ![v] = 0]
    /\ votedFor' = [votedFor EXCEPT ![v] = NoVoter]
    /\ log' = [log EXCEPT ![v] = <<>>]
    /\ commitIdx' = [commitIdx EXCEPT ![v] = 0]
    /\ view' = [view EXCEPT ![v] = 0]
    /\ votes' = [votes EXCEPT ![v] = {}]
    /\ voteReqSent' = [voteReqSent EXCEPT ![v] = FALSE]
    /\ voteRespPend' = [voteRespPend EXCEPT ![v] = {}]
    /\ appendRespPend' = [appendRespPend EXCEPT ![v] = {}]
    /\ nextIdx' = [nextIdx EXCEPT ![v] = [w \in Voters |-> 1]]
    /\ matchIdx' = [matchIdx EXCEPT ![v] = [w \in Voters |-> 0]]
    /\ ackTerm' = [ackTerm EXCEPT ![v] = [w \in Voters |-> 0]]
    /\ sentLen' = [sentLen EXCEPT ![v] = [w \in Voters |-> 0]]
    /\ sentCommit' = [sentCommit EXCEPT ![v] = [w \in Voters |-> 0]]
    /\ readRound' = [readRound EXCEPT ![v] = IdleRound]
    /\ \/ \* Uncertified writes lost (durable state stays synced)
          /\ UNCHANGED <<durTerm, durVote, durLog, durCommit, votesSent>>
          /\ sched' = Sched([ev |-> "crash", node |-> v, survive |-> CrashSurvive(v, "synced")])
       \/ \* Uncertified writes landed before power loss
          /\ Dirty(v) /\ status[v] = "up"
          /\ durTerm' = [durTerm EXCEPT ![v] = term[v]]
          /\ durVote' = [durVote EXCEPT ![v] = votedFor[v]]
          /\ durLog' = [durLog EXCEPT ![v] = log[v]]
          /\ durCommit' = [durCommit EXCEPT ![v] = commitIdx[v]]
          /\ IF term[v] > 0 /\ votedFor[v] # NoVoter
             THEN votesSent' = [votesSent EXCEPT ![v][term[v]] = @ \cup {votedFor[v]}]
             ELSE UNCHANGED votesSent
          /\ sched' = Sched([ev |-> "crash", node |-> v, survive |-> CrashSurvive(v, "unsynced")])
    /\ UNCHANGED <<applyCut, netVars, timeouts, fails, dups, drops, parts, readsStarted,
                   commitHist, everLeaders, acked, firstReceipt, receiptMismatch, replacedEntries,
                   sentUpTo, unpersistedAckSent, sentBeforePersist, truncatedCommitted, badCommitRule,
                   readSeesAckOK, readProofOK>>

Restart(v) ==
    /\ status[v] = "down"
    /\ status' = [status EXCEPT ![v] = "up"]
    /\ role' = [role EXCEPT ![v] = "follower"]
    /\ term' = [term EXCEPT ![v] = durTerm[v]]
    /\ votedFor' = [votedFor EXCEPT ![v] = durVote[v]]
    /\ log' = [log EXCEPT ![v] = durLog[v]]
    /\ commitIdx' = [commitIdx EXCEPT ![v] = durCommit[v]]
    /\ view' = [view EXCEPT ![v] = applyCut[v]]
    /\ sentLen' = [u \in Voters |-> [w \in Voters |-> IF w = v THEN 0 ELSE sentLen[u][w]]]
    /\ sentCommit' = [u \in Voters |-> [w \in Voters |-> IF w = v THEN 0 ELSE sentCommit[u][w]]]
    /\ sched' = Sched([ev |-> "restart", node |-> v])
    /\ UNCHANGED <<durVars, votes, voteReqSent, voteRespPend, appendRespPend,
                   nextIdx, matchIdx, ackTerm, readRound,
                   netVars, ctrVars, ghostVars>>

DropMsg(m) ==
    /\ m \in msgs \cup dupMsgs /\ drops < MaxDrops /\ TotalFaults < MaxFaults
    /\ ConsumeMsg(m)
    /\ drops' = drops + 1
    /\ IF m.type = "AppendReq"
       THEN /\ sentLen' = [sentLen EXCEPT ![m.src][m.dst] = 0]
            /\ sentCommit' = [sentCommit EXCEPT ![m.src][m.dst] = 0]
       ELSE IF m.type = "AppendResp"
            THEN /\ sentLen' = [sentLen EXCEPT ![m.dst][m.src] = 0]
                 /\ sentCommit' = [sentCommit EXCEPT ![m.dst][m.src] = 0]
            ELSE UNCHANGED <<sentLen, sentCommit>>
    /\ sched' = Sched([ev |-> "drop", from |-> m.src, to |-> m.dst, kind |-> m.type, term |-> m.term])
    /\ UNCHANGED <<durVars, status, role, term, votedFor, log, commitIdx, view,
                   votes, voteReqSent, voteRespPend, appendRespPend,
                   nextIdx, matchIdx, ackTerm, readRound,
                   isolated, pendingClient, timeouts, crashes, fails, dups, parts, readsStarted,
                   ghostVars>>

\* Duplicate an in-flight message so it may be delivered twice (bounded by MaxDups).
DuplicateMsg(m) ==
    /\ m \in msgs /\ m \notin dupMsgs /\ dups < MaxDups /\ TotalFaults < MaxFaults
    /\ dupMsgs' = dupMsgs \cup {m}
    /\ dups' = dups + 1
    /\ sched' = Sched([ev |-> "duplicate", from |-> m.src, to |-> m.dst, kind |-> m.type, term |-> m.term])
    /\ UNCHANGED <<durVars, volVars, msgs, isolated, pendingClient, timeouts, crashes, fails, drops, parts, readsStarted,
                   ghostVars>>

\* Isolate voter `v` from the other two voters; messages in flight on cut links are dropped (I-sim-9).
Partition(v) ==
    /\ isolated = NoVoter /\ parts < MaxPartitions /\ TotalFaults < MaxFaults
    /\ isolated' = v
    /\ parts' = parts + 1
    /\ msgs' = {m \in msgs : m.src # v /\ m.dst # v}
    /\ dupMsgs' = {m \in dupMsgs : m.src # v /\ m.dst # v}
    /\ sentLen' = [u \in Voters |-> [w \in Voters |-> IF u = v \/ w = v THEN 0 ELSE sentLen[u][w]]]
    /\ sentCommit' = [u \in Voters |-> [w \in Voters |-> IF u = v \/ w = v THEN 0 ELSE sentCommit[u][w]]]
    /\ sched' = Sched([ev |-> "partition", node |-> v])
    /\ UNCHANGED <<durVars, status, role, term, votedFor, log, commitIdx, view,
                   votes, voteReqSent, voteRespPend, appendRespPend,
                   nextIdx, matchIdx, ackTerm, readRound,
                   pendingClient, timeouts, crashes, fails, dups, drops, readsStarted,
                   ghostVars>>

Heal ==
    /\ isolated # NoVoter
    /\ LET v == isolated IN
       /\ isolated' = NoVoter
       /\ sched' = Sched([ev |-> "heal", node |-> v])
    /\ UNCHANGED <<durVars, volVars, msgs, dupMsgs, pendingClient, ctrVars, ghostVars>>

\* ----------------------------------------------------------------------------------------------------------------
\* Specification

Next ==
    \/ \E v \in Voters :
         \/ Timeout(v)
         \/ PersistDone(v)
         \/ SendCertifiedAppend(v)
         \/ SendUncertified(v)
         \/ Apply(v)
         \/ PublishView(v)
         \/ StartRead(v)
         \/ ConfirmReadQuorum(v)
         \/ CompleteRead(v)
         \/ Crash(v)
         \/ Restart(v)
         \/ Partition(v)
         \/ \E b \in Batches : Propose(v, b) \/ Reply(v, b) \/ Retry(v, b)
    \/ \E m \in msgs \cup dupMsgs :
         \/ DeliverVoteReq(m)
         \/ DeliverVoteResp(m)
         \/ DeliverAppendReq(m)
         \/ DeliverAppendResp(m)
         \/ DropMsg(m)
    \/ \E m \in msgs : DuplicateMsg(m)
    \/ Heal

Spec == Init /\ [][Next]_vars

\* ----------------------------------------------------------------------------------------------------------------
\* Symmetry (no operator above breaks voter symmetry)

VoterSymmetry == Permutations(Voters)

\* ----------------------------------------------------------------------------------------------------------------
\* Invariants

TypeOK ==
    /\ \A v \in Voters :
         /\ durTerm[v] \in 0..MaxTerms /\ term[v] \in 0..MaxTerms
         /\ durVote[v] \in Voters \cup {NoVoter} /\ votedFor[v] \in Voters \cup {NoVoter}
         /\ Len(durLog[v]) <= MaxEntries /\ Len(log[v]) <= MaxEntries
         /\ durCommit[v] \in 0..MaxEntries /\ commitIdx[v] \in 0..MaxEntries
         /\ applyCut[v] \in 0..MaxEntries /\ view[v] \in 0..MaxEntries
         /\ status[v] \in {"up", "latched", "down"}
         /\ role[v] \in {"follower", "candidate", "leader"}
    /\ isolated \in Voters \cup {NoVoter}
    /\ Len(commitHist) <= MaxEntries

\* obligation: I-rmodel-2
ElectionSafety ==
    \A t \in 1..MaxTerms : Cardinality(everLeaders[t]) <= 1

LogPairMatches(L1, L2) ==
    \A i \in 1..Min(Len(L1), Len(L2)) :
        L1[i].term = L2[i].term => SubSeq(L1, 1, i) = SubSeq(L2, 1, i)

LogMonotonic(L) ==
    \A i \in 1..(Len(L) - 1) : L[i].term <= L[i + 1].term

\* obligation: I-rmodel-2
LogMatching ==
    /\ \A v1, v2 \in Voters :
         /\ LogPairMatches(durLog[v1], durLog[v2])
         /\ (status[v1] # "down" /\ status[v2] # "down") => LogPairMatches(log[v1], log[v2])
         /\ status[v1] # "down" => LogPairMatches(log[v1], durLog[v2])
    /\ \A v \in Voters : LogMonotonic(durLog[v]) /\ (status[v] # "down" => LogMonotonic(log[v]))

\* obligation: I-rmodel-2
LeaderCompleteness ==
    \A v \in Voters :
        (role[v] = "leader" /\ status[v] # "down") =>
            \A i \in 1..Len(commitHist) :
                commitHist[i].term <= term[v] =>
                    /\ i <= Len(durLog[v]) /\ durLog[v][i] = commitHist[i]
                    /\ i <= Len(log[v]) /\ log[v][i] = commitHist[i]

\* obligation: I-rmodel-2
CommittedOnTwoDurable ==
    \A i \in 1..Len(commitHist) : QuorumDurAt(i, commitHist[i])

\* obligation: I-rmodel-2
NoAckBeforeQuorumDurable ==
    \A b \in Batches :
        acked[b].idx > 0 =>
            /\ acked[b].quorumDur
            /\ acked[b].idx <= Len(commitHist)
            /\ commitHist[acked[b].idx].batch = b

\* obligation: I-rmodel-2
NoAckBeforeApply ==
    \A b \in Batches :
        acked[b].idx > 0 => (acked[b].applied /\ acked[b].viewed)

\* obligation: I-rmodel-2
AckedSurvivesAnySingleNodeLoss ==
    \A b \in Batches :
        acked[b].idx > 0 =>
            \A lost \in Voters :
                \E w \in Voters \ {lost} :
                    /\ acked[b].idx <= Len(durLog[w])
                    /\ durLog[w][acked[b].idx].batch = b
                    /\ acked[b].idx <= Len(commitHist)
                    /\ durLog[w][acked[b].idx] = commitHist[acked[b].idx]

\* obligation: I-rmodel-2
StateMachineSafety ==
    \A v \in Voters :
        /\ applyCut[v] <= Len(commitHist)
        /\ applyCut[v] <= Len(durLog[v])
        /\ SubSeq(durLog[v], 1, applyCut[v]) = SubSeq(commitHist, 1, applyCut[v])

\* obligation: I-rmodel-2
FollowerNeverAcksUnpersisted == ~unpersistedAckSent

\* obligation: I-rmodel-2
NoDoubleVote ==
    \A v \in Voters, t \in 1..MaxTerms : Cardinality(votesSent[v][t]) <= 1

\* obligation: I-rmodel-2
TruncationNeverCommitted ==
    /\ ~truncatedCommitted
    /\ \A v \in Voters :
         /\ durCommit[v] <= Len(durLog[v])
         /\ status[v] # "down" => commitIdx[v] <= Len(log[v])

\* obligation: I-rmodel-2
ReplacedEntryNeverAcked ==
    \A r \in replacedEntries :
        acked[r.batch].idx = 0 \/ acked[r.batch].idx # r.idx \/ acked[r.batch].term # r.term

\* obligation: I-rmodel-2
ReceiptStable ==
    /\ ~receiptMismatch
    /\ \A b \in Batches :
         firstReceipt[b] > 0 =>
             (firstReceipt[b] <= Len(commitHist) /\ commitHist[firstReceipt[b]].batch = b)
    /\ \A b1, b2 \in Batches :
         (firstReceipt[b1] > 0 /\ firstReceipt[b1] = firstReceipt[b2]) => b1 = b2

\* obligation: I-rmodel-2
ReadSeesEveryEarlierAck == readSeesAckOK

\* obligation: I-rmodel-2
NoAckByLeaderWithoutQuorumObservation ==
    \A b \in Batches : acked[b].idx > 0 => acked[b].quorumObs

\* Direct amendment invariants (plan2#task-2.3):

\* obligation: I-rmodel-2
DurableApplyAtMostCommit ==
    \A v \in Voters :
        /\ applyCut[v] <= Len(commitHist)
        /\ applyCut[v] <= durCommit[v]
        /\ applyCut[v] <= Len(durLog[v])
        /\ status[v] = "up" => (applyCut[v] <= commitIdx[v] /\ view[v] <= applyCut[v])

\* obligation: I-rmodel-2
LeaderAdvancesByCurrentTermMatch ==
    /\ ~badCommitRule
    /\ \A v \in Voters :
         (role[v] = "leader" /\ status[v] = "up") =>
             \A w \in Voters \ {v} : matchIdx[v][w] > 0 => ackTerm[v][w] = term[v]

\* obligation: I-rmodel-2
ReadResultCarriesCurrentTermProof == readProofOK

\* Strict PR-2 (D112): every Ready message class is sent only after its certified dependency.
\* obligation: I-rmodel-2
NoSendBeforePersist == ~sentBeforePersist

ExoEvents == {"propose", "tick", "deliver", "drop", "duplicate", "persist_done",
              "apply_done", "crash", "restart", "partition", "heal", "read"}

\* obligation: I-rmodel-3
ScheduleExogenousOnly ==
    /\ \A k \in 1..Len(sched) : sched[k].ev \in ExoEvents
    /\ ~Record => sched = <<>>

\* ----------------------------------------------------------------------------------------------------------------
\* Reachability witnesses: each is VIOLATED exactly when its step is reachable in the unmutated model.

\* obligation: I-rmodel-3
Unreachable_AckAfterLeaderChange ==
    [][~(\E b \in Batches :
            acked[b].idx = 0 /\ acked'[b].idx > 0 /\ acked'[b].term >= 2 /\ everLeaders[1] # {})]_vars

\* obligation: I-rmodel-3
Unreachable_ConflictSuffixReplaced ==
    [][~(replacedEntries' # replacedEntries)]_vars

\* obligation: I-rmodel-3
Unreachable_RetryAnsweredFromReceipt ==
    [][~(\E b \in Batches : ~acked[b].retried /\ acked'[b].retried)]_vars

\* obligation: I-rmodel-3
Unreachable_ReadByNewLeader ==
    [][~(\E v \in Voters :
            readRound[v].active /\ ~readRound'[v].active
            /\ role[v] = "leader" /\ term[v] = readRound[v].term
            /\ readRound[v].confirmed /\ term[v] >= 2 /\ readRound[v].snapAcked # {})]_vars

\* obligation: I-rmodel-3
Unreachable_LeaderCrashAfterAckKept ==
    [][~(\E v \in Voters :
            role[v] = "candidate" /\ role'[v] = "leader"
            /\ \E b \in Batches :
                 /\ acked[b].idx > 0
                 /\ acked[b].leader # v
                 /\ status[acked[b].leader] = "down"
                 /\ acked[b].idx <= Len(durLog[v])
                 /\ durLog[v][acked[b].idx].batch = b)]_vars

\* obligation: I-rmodel-3
Unreachable_RestartWithLongerPersistedSuffix ==
    [][~(\E v \in Voters : status[v] = "down" /\ status'[v] = "up" /\ Len(durLog[v]) > sentUpTo[v])]_vars

\* obligation: I-rmodel-3
Unreachable_ViewPublishedAfterApply ==
    [][~(\E v \in Voters : status[v] = "up" /\ applyCut[v] > 0 /\ view[v] < applyCut[v] /\ view'[v] = applyCut[v])]_vars

\* obligation: I-rmodel-3
Unreachable_CommitOnlyHardStatePersisted ==
    [][~(\E v \in Voters :
            status[v] = "up" /\ status'[v] = "up"
            /\ durLog[v] = log[v] /\ durTerm[v] = term[v] /\ durVote[v] = votedFor[v]
            /\ durCommit[v] < durCommit'[v])]_vars

\* obligation: I-rmodel-3
Unreachable_DelayedReadIndexDiscarded ==
    [][~(\E v \in Voters :
            readRound[v].active /\ ~readRound'[v].active
            /\ (role'[v] # "leader" \/ term'[v] # readRound[v].term))]_vars

\* obligation: I-rmodel-3
Unreachable_FailedPersistLatchesAndRestarts ==
    [][~(\E v \in Voters : status[v] = "down" /\ status'[v] = "up" /\ fails >= 1)]_vars

=============================================================================
