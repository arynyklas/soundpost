---------------------------- MODULE WalApplyAck ----------------------------
\* Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0
\*
\* The single-voter write path of one write domain (Task 0.10; plan: Global Constraints "Durability", Format
\* baseline, Tasks 1.4 and 1.6). One group, one voter, one WAL with a two-slot one-sector frontier, one metadata store,
\* and the generation switch through CURRENT.
\*
\* The milestones, in the order the core derives them (each is one action below):
\*   propose -> WriteFrame (frames written) -> SyncFrames (frames synced) -> WriteFrontier (a slot written) ->
\*   SyncFrontier (the frontier synced: the batch is CERTIFIED by a successful live sync) -> CommitAdvance (single
\*   voter: commit follows certification) -> ApplyCommit (the metadata transaction holding the applied cut and the
\*   receipt is durable) -> PublishView -> Release (the release check and the reply are one step).
\* A batch can also be certified by RECOVERY: after a crash, the proven prefix that Reopen validates on the disk may
\* be longer than any successful live sync reported (a failed frontier write or sync may have landed). That is a
\* different evidence and it is kept apart: `lh` is the prefix certified by successful live syncs, `rp` the prefix
\* certified by a validated recovery proof after power loss, and a release records which one covered it.
\* Every WAL, frontier, metadata and CURRENT operation may fail (a failed write or sync latches the store: status
\* "failed", nothing that depends on it is sent, only a crash and reopen recovers). Segment creation, the staging
\* writes and the staging directory syncs do not fail in this model (a failure there is a crash at that point).
\*
\* Disk (SimDisk loss rules, docs/obligations I-sim-1..3, I-sim-12): every object is a sector with a synced version
\* `b`, the latest write `l` and the unsynced versions `p`. A crash leaves each sector in its synced version or in any
\* unsynced version, independently per sector; one sector write is atomic. A file creation or rename (the segment
\* files, the generation directory, CURRENT) is a sector holding "present"/"absent" or the generation number whose
\* unsynced versions MAY be undone by a crash until its parent directory is synced. Media damage (a flipped bit) is
\* permanent: a frame, a root or a sealed file becomes Bad; a frontier slot keeps its sequence and gets its `bad`
\* flag (the sequence of a damaged slot is only used by the mutation IgnoreOlderBadSlot to say which slot is older).
\*
\* Generation root (Format baseline): the sealed files of generation g are the sector Sealed(g) (the log prefix it
\* holds); Root(g) is its root, naming the generation and the digest of the sealed content; the mutable files
\* (frontier slots) carry the incarnation of their generation. Open validates all of it: a missing or damaged root or
\* sealed file, a root that does not name the sealed content, a slot of another incarnation, a missing directory
\* entry is Corrupt, never silently replaced by an older generation.
\*
\* Recovery (plan, Durability): both frontier slots must validate (a failing slot is Corrupt, never a fallback); the
\* slot with the higher sequence is the proven prefix; every frame inside it must validate (else Corrupt); frames
\* beyond it are truncated; an applied cut beyond the proven prefix is Corrupt. `PlanMustRefuse` states that rule once
\* more, without the mutation switches, on the disk as Reopen found it; `openChk` records it with the decision taken.
\*
\* Mutations (CONSTANTS, each enables one wrong transition; the `correct` configuration enables none):
\*   EarlyAck                 the core treats the prefix as certified when the frames are synced, before the frontier
\*   ApplyBeforeSync          the apply cut is committed to metadata for written, not certified, frames
\*   TailAsTorn               recovery treats a failing frame or slot of the certified prefix as a torn tail
\*   IgnoreOlderBadSlot       recovery ignores a failing frontier slot that is older than the valid one
\*   ServeBeforeCurrentSynced readers move to the new generation when CURRENT is replaced, before its directory sync
\*   RootNotSynced            CURRENT is replaced without syncing the sealed files and the root of the new generation
\*   RecoveryIgnoresTruncate  recovery ignores the durable Truncate record and serves the replaced suffix
\*   TruncateNotCertifiedBeforeAppend replacement frames and frontier are certified without syncing the Truncate record
\*
\* `Record` keeps `sched`, the sequence of exogenous events of the behaviour (proposal IDs, disk completions and
\* failures, crashes with the surviving versions, reopen), which `xtask models export` turns into a schedule fixture.
\*
\* The `Unreachable_*` properties at the end are reachability witnesses: each is VIOLATED exactly when the risky step
\* it names is reachable, and the `reach_*` configurations expect that violation, so that no invariant passes
\* because its antecedent can never happen.

EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Batches,          \* proposal identities (model values)
    MaxIdx,           \* the longest log (entries) of a behaviour
    SegSize,          \* frames per WAL segment
    MaxCrashes,       \* crashes per behaviour
    MaxFails,         \* failed disk operations per behaviour
    MaxDamage,        \* media damage events per behaviour
    MaxSwitches,      \* generation switches per behaviour
    MaxTruncs,        \* suffix truncations per behaviour (Task 2.8)
    DamageFrames,     \* media damage may hit a frame sector
    DamageSlots,      \* media damage may hit a frontier slot
    DamageRoots,      \* media damage may hit a generation root or a sealed file
    EarlyAck, ApplyBeforeSync, TailAsTorn, IgnoreOlderBadSlot, ServeBeforeCurrentSynced, RootNotSynced,
    RecoveryIgnoresTruncate, TruncateNotCertifiedBeforeAppend,
    Record,           \* keep the exogenous schedule in `sched`
    Zero,             \* a never-written (zero) sector
    Bad               \* a sector that fails its checksum or position check (media damage)

ASSUME /\ MaxIdx \in 1..4 /\ SegSize \in 1..4
       /\ \A c \in {MaxCrashes, MaxFails, MaxDamage, MaxSwitches, MaxTruncs} : c \in 0..3
       /\ \A f \in {DamageFrames, DamageSlots, DamageRoots, EarlyAck, ApplyBeforeSync, TailAsTorn,
                    IgnoreOlderBadSlot, ServeBeforeCurrentSynced, RootNotSynced,
                    RecoveryIgnoresTruncate, TruncateNotCertifiedBeforeAppend, Record} : f \in BOOLEAN

Gens == 0..MaxSwitches
Idxs == 1..MaxIdx

\* ----------------------------------------------------------------------------------------------------------------
\* State

VARIABLES
    S,            \* the disk: [Ids -> sector]
    sealed,       \* sealed[g]: what the core knows of the sealed files of generation g (the disk is Sealed(g))
    metaCut,      \* the durable applied cut of the metadata store
    metaRc,       \* the durable receipts: batch -> cursor (the log index), 0 = none
    st,           \* "up" | "failed" | "down" | "corrupt"
    gen,          \* the generation the readers are served from
    log,          \* the core's log (sealed prefix, then the frames)
    wrote, fsynced, fwrote, fsdone, cert, commit, view,
    fseq,         \* the sequence of the last frontier slot written
    segs,         \* WAL segment files created in this generation
    pend,         \* batches whose client waits for a reply
    sw,           \* generation switch stage: 0 idle, 1 staged, 2 staged files synced, 3 staged dirs synced, 4 CURRENT replaced
    trFrom,       \* 0 if no suffix truncation in this generation, else first replaced index
    trWrote,      \* whether the durable Truncate record was written in this generation
    trSynced,     \* whether the durable Truncate record was synced in this generation
    crashes, fails, dmg, switches, truncs,
    rel,          \* the last release of each batch, with the milestones reached at that step
    seen,         \* the receipt cursor each batch was FIRST answered with (0 none)
    lh,           \* the prefix certified by successful live frontier syncs
    lhPos,        \* <<gen, seq>> of `lh`
    rp,           \* the prefix certified by a validated recovery proof after power loss
    rpPos,        \* <<gen, seq>> of `rp`
    maxServed,    \* the highest generation ever served
    openChk,      \* the last open: what the plan's rule demanded and what recovery did
    sched

core == <<gen, log, wrote, fsynced, fwrote, fsdone, cert, commit, view, fseq, segs, pend, sw, trFrom, trWrote, trSynced>>
ctrs == <<crashes, fails, dmg, switches, truncs>>
hst == <<rel, seen, lh, lhPos, rp, rpPos, maxServed, openChk>>
vars == <<S, sealed, metaCut, metaRc, st, core, ctrs, hst, sched>>

\* ----------------------------------------------------------------------------------------------------------------
\* Sectors

Sec(c) == [b |-> c, l |-> c, p |-> {}]
Wr(s, c) == [b |-> s.b, l |-> c, p |-> s.p \cup {c}]          \* a write: visible now, not durable
FailWr(s, c) == [s EXCEPT !.p = s.p \cup {c}]                  \* a failed write: it may or may not have landed
Sy(s) == [b |-> s.l, l |-> s.l, p |-> {}]                      \* a sync of the file or directory

Wal(g, i) == [file |-> "wal", gen |-> g, n |-> i]
Trunc(g) == [file |-> "trunc", gen |-> g, n |-> 0]             \* durable Truncate{from_index} frame
Repl(g, i) == [file |-> "repl", gen |-> g, n |-> i]            \* replacement frame written after Trunc(g)
Fro(g, k) == [file |-> "frontier", gen |-> g, n |-> k]
Seg(g, s) == [file |-> "segment", gen |-> g, n |-> s]          \* the directory entry of WAL segment s
GDir(g) == [file |-> "generation", gen |-> g, n |-> 0]         \* the directory entry of generation g
Sealed(g) == [file |-> "sealed", gen |-> g, n |-> 0]           \* the sealed files of generation g (a log prefix)
Root(g) == [file |-> "root", gen |-> g, n |-> 0]               \* the generation root of g
Cur == [file |-> "current", gen |-> 0, n |-> 0]

TruncIds == IF MaxTruncs > 0
            THEN {Trunc(g) : g \in Gens} \cup {Repl(g, i) : g \in Gens, i \in Idxs}
            ELSE {}

Ids == {Wal(g, i) : g \in Gens, i \in Idxs} \cup {Fro(g, k) : g \in Gens, k \in 0..1}
       \cup {Seg(g, s) : g \in Gens, s \in Idxs} \cup {GDir(g) : g \in Gens}
       \cup {Sealed(g) : g \in Gens} \cup {Root(g) : g \in Gens} \cup {Cur}
       \cup TruncIds

Slot(n, i, inc) == [seq |-> n, idx |-> i, fb |-> Zero, inc |-> inc, bad |-> FALSE]
RootRec(g, prefix) == [gen |-> g, digest |-> prefix]
SlotOK(x) == IF x = Zero THEN FALSE ELSE ~x.bad

Init0 == [d \in Ids |->
    IF d.file = "frontier" /\ d.gen = 0 THEN Sec(Slot(d.n, 0, 0))
    ELSE IF (d.file = "segment" /\ d.gen = 0 /\ d.n = 1) \/ (d.file = "generation" /\ d.gen = 0) THEN Sec("present")
    ELSE IF d.file = "segment" \/ d.file = "generation" THEN Sec("absent")
    ELSE IF d.file = "sealed" /\ d.gen = 0 THEN Sec(<<>>)
    ELSE IF d.file = "root" /\ d.gen = 0 THEN Sec(RootRec(0, <<>>))
    ELSE IF d.file = "current" THEN Sec(0)
    ELSE Sec(Zero)]

\* ----------------------------------------------------------------------------------------------------------------
\* Helpers

Base(g) == Len(sealed[g])
SegAt(b, i) == (i - b - 1) \div SegSize + 1                    \* the WAL segment of log index i above base b
SegOf(g, i) == SegAt(Base(g), i)
Sched(e) == IF Record THEN Append(sched, e) ELSE sched
InLog(b) == \E i \in 1..Len(log) : log[i] = b
IdxOf(b) == CHOOSE i \in 1..Len(log) : log[i] = b
PosGt(a, b) == a[1] > b[1] \/ (a[1] = b[1] /\ a[2] > b[2])
Hist == IF PosGt(rpPos, lhPos) THEN rp ELSE lh                 \* everything certified, by either evidence
Quiescent == /\ pend = {} /\ metaCut = Len(log)
             /\ wrote = Len(log) /\ fsynced = Len(log) /\ fwrote = Len(log) /\ fsdone = Len(log)
             /\ cert = Len(log) /\ commit = Len(log) /\ view = Len(log)
             /\ (trFrom = 0 \/ trSynced)

\* Every way a crash can leave the sectors with unsynced versions (SimDisk: each sector keeps its synced version or
\* any unsynced one, independently).
Pending == {d \in Ids : S[d].p # {}}
RECURSIVE Outs(_, _)
Outs(ids, acc) ==
    IF ids = {} THEN {acc}
    ELSE LET d == CHOOSE x \in ids : TRUE
         IN UNION {Outs(ids \ {d}, [acc EXCEPT ![d] = Sec(c)]) : c \in S[d].p \cup {S[d].b}}
Survivors(nd) == {[sector |-> d, version |-> nd[d].b, kept |-> IF nd[d].b = S[d].b THEN "synced" ELSE "unsynced"] : d \in Pending}

\* ----------------------------------------------------------------------------------------------------------------
\* Initial state

Init ==
    /\ S = Init0
    /\ sealed = [g \in Gens |-> <<>>]
    /\ metaCut = 0 /\ metaRc = [b \in Batches |-> 0]
    /\ st = "up" /\ gen = 0 /\ log = <<>>
    /\ wrote = 0 /\ fsynced = 0 /\ fwrote = 0 /\ fsdone = 0 /\ cert = 0 /\ commit = 0 /\ view = 0
    /\ fseq = 1 /\ segs = 1 /\ pend = {} /\ sw = 0
    /\ trFrom = 0 /\ trWrote = FALSE /\ trSynced = FALSE
    /\ crashes = 0 /\ fails = 0 /\ dmg = 0 /\ switches = 0 /\ truncs = 0
    /\ rel = [b \in Batches |-> [c |-> 0, cut |-> FALSE, live |-> FALSE, proof |-> FALSE, view |-> FALSE, cr |-> FALSE]]
    /\ seen = [b \in Batches |-> 0]
    /\ lh = <<>> /\ lhPos = <<0, 1>> /\ rp = <<>> /\ rpPos = <<0, 1>> /\ maxServed = 0
    /\ openChk = [refuse |-> FALSE, took |-> FALSE]
    /\ sched = <<>>

\* ----------------------------------------------------------------------------------------------------------------
\* The write path

\* A client proposal. A batch that has a receipt is answered by Replay; one already in the log joins the waiters.
Propose(b) ==
    /\ st = "up" /\ sw = 0 /\ metaRc[b] = 0
    /\ (trFrom = 0 \/ fsdone = Len(log))
    /\ \/ /\ InLog(b)
          /\ UNCHANGED log
       \/ /\ ~InLog(b) /\ Len(log) < MaxIdx
          /\ log' = Append(log, b)
    /\ pend' = pend \cup {b}
    /\ sched' = Sched([ev |-> "propose", batch |-> b])
    /\ UNCHANGED <<S, sealed, metaCut, metaRc, st, ctrs, hst>>
    /\ UNCHANGED <<gen, wrote, fsynced, fwrote, fsdone, cert, commit, view, fseq, segs, sw, trFrom, trWrote, trSynced>>

\* Suffix replacement (Task 2.8, PR-7, D7.1-23): replace an uncommitted certified suffix starting at `from` with a
\* replacement batch `b`. Truncating at or below `commit` or `Base(gen)` is never enabled (refused as fatal).
TruncateFrom(from, b) ==
    /\ MaxTruncs > 0
    /\ st = "up" /\ sw = 0 /\ truncs < MaxTruncs /\ trFrom = 0
    /\ from \in Idxs /\ from > Base(gen) /\ from > commit /\ from <= cert
    /\ wrote = Len(log) /\ fsynced = Len(log) /\ fwrote = Len(log) /\ fsdone = Len(log)
    /\ b \in Batches /\ ~InLog(b) /\ metaRc[b] = 0
    /\ log' = SubSeq(log, 1, from - 1) \o <<b>>
    /\ wrote' = from - 1 /\ fsynced' = from - 1 /\ fwrote' = from - 1 /\ fsdone' = from - 1 /\ cert' = from - 1
    /\ trFrom' = from /\ trWrote' = FALSE /\ trSynced' = FALSE /\ truncs' = truncs + 1
    /\ pend' = {p \in pend : IdxOf(p) < from} \cup {b}
    /\ sched' = Sched([ev |-> "truncate_from", from |-> from, batch |-> b])
    /\ UNCHANGED <<S, sealed, metaCut, metaRc, st, hst>>
    /\ UNCHANGED <<gen, commit, view, fseq, segs, sw>>
    /\ UNCHANGED <<crashes, fails, dmg, switches>>

\* The durable Truncate{from_index} frame written before the replacement entries.
WriteTruncate ==
    /\ MaxTruncs > 0
    /\ st = "up" /\ sw = 0 /\ trFrom > 0 /\ ~trWrote
    /\ LET rec == [from |-> trFrom, seq |-> fseq + 1] IN
       \/ /\ S' = [S EXCEPT ![Trunc(gen)] = Wr(@, rec)]
          /\ trWrote' = TRUE
          /\ sched' = Sched([ev |-> "wal_truncate", gen |-> gen, from |-> trFrom, ok |-> TRUE])
          /\ UNCHANGED <<st, fails>>
       \/ /\ fails < MaxFails
          /\ S' = [S EXCEPT ![Trunc(gen)] = FailWr(@, rec)]
          /\ st' = "failed" /\ fails' = fails + 1
          /\ sched' = Sched([ev |-> "wal_truncate", gen |-> gen, from |-> trFrom, ok |-> FALSE])
          /\ UNCHANGED trWrote
    /\ UNCHANGED <<sealed, metaCut, metaRc, hst>>
    /\ UNCHANGED <<gen, log, wrote, fsynced, fwrote, fsdone, cert, commit, view, fseq, segs, pend, sw, trFrom, trSynced>>
    /\ UNCHANGED <<crashes, dmg, switches, truncs>>

\* The next WAL segment file is created; its directory entry is not durable until SyncSegDir.
CreateSeg ==
    /\ st = "up" /\ sw = 0 /\ wrote < Len(log) /\ SegOf(gen, wrote + 1) > segs
    /\ S' = [S EXCEPT ![Seg(gen, segs + 1)] = Wr(@, "present")]
    /\ segs' = segs + 1
    /\ sched' = Sched([ev |-> "segment_create", gen |-> gen, segment |-> segs + 1])
    /\ UNCHANGED <<sealed, metaCut, metaRc, st, ctrs, hst>>
    /\ UNCHANGED <<gen, log, wrote, fsynced, fwrote, fsdone, cert, commit, view, fseq, pend, sw, trFrom, trWrote, trSynced>>

SyncSegDir ==
    /\ st = "up" /\ sw = 0
    /\ \E s \in 1..segs :
         /\ S[Seg(gen, s)].b # S[Seg(gen, s)].l
         /\ S' = [S EXCEPT ![Seg(gen, s)] = Sy(@)]
         /\ sched' = Sched([ev |-> "segment_dir_sync", gen |-> gen, segment |-> s, ok |-> TRUE])
    /\ UNCHANGED <<sealed, metaCut, metaRc, st, core, ctrs, hst>>

WriteFrame ==
    /\ st = "up" /\ sw = 0 /\ wrote < Len(log)
    /\ (trFrom = 0 \/ trWrote \/ TruncateNotCertifiedBeforeAppend)
    /\ LET i == wrote + 1
           tgt == IF trFrom > 0 /\ i >= trFrom THEN Repl(gen, i) ELSE Wal(gen, i)
       IN
       /\ SegOf(gen, i) <= segs
       /\ \/ /\ S' = [S EXCEPT ![tgt] = Wr(@, log[i])]
             /\ wrote' = i
             /\ sched' = Sched([ev |-> "wal_write", gen |-> gen, index |-> i, ok |-> TRUE])
             /\ UNCHANGED <<st, fails>>
          \/ /\ fails < MaxFails
             /\ S' = [S EXCEPT ![tgt] = FailWr(@, log[i])]
             /\ st' = "failed" /\ fails' = fails + 1
             /\ sched' = Sched([ev |-> "wal_write", gen |-> gen, index |-> i, ok |-> FALSE])
             /\ UNCHANGED wrote
    /\ UNCHANGED <<sealed, metaCut, metaRc, hst>>
    /\ UNCHANGED <<gen, log, fsynced, fwrote, fsdone, cert, commit, view, fseq, segs, pend, sw, trFrom, trWrote, trSynced>>
    /\ UNCHANGED <<crashes, dmg, switches, truncs>>

\* sync_data of the WAL: this model syncs every WAL sector of the generation (not one file).
\* Mutant TruncateNotCertifiedBeforeAppend omits syncing Trunc(gen).
SyncFrames ==
    /\ st = "up" /\ sw = 0 /\ fsynced < wrote
    /\ \/ /\ S' = [d \in Ids |->
                     IF d.gen = gen /\ (d.file \in {"wal", "repl"}
                                        \/ (d.file = "trunc" /\ ~TruncateNotCertifiedBeforeAppend))
                     THEN Sy(S[d]) ELSE S[d]]
          /\ fsynced' = wrote
          /\ trSynced' = IF trFrom > 0 /\ trWrote /\ ~TruncateNotCertifiedBeforeAppend THEN TRUE ELSE trSynced
          /\ cert' = IF EarlyAck THEN wrote ELSE cert
          /\ sched' = Sched([ev |-> "wal_sync", ok |-> TRUE])
          /\ UNCHANGED <<st, fails>>
       \/ /\ fails < MaxFails
          /\ st' = "failed" /\ fails' = fails + 1
          /\ sched' = Sched([ev |-> "wal_sync", ok |-> FALSE])
          /\ UNCHANGED <<S, fsynced, trSynced, cert>>
    /\ UNCHANGED <<sealed, metaCut, metaRc, hst>>
    /\ UNCHANGED <<gen, log, wrote, fwrote, fsdone, commit, view, fseq, segs, pend, sw, trFrom, trWrote>>
    /\ UNCHANGED <<crashes, dmg, switches, truncs>>

\* A frontier record naming the last synced frame goes to the slot the sequence selects; a segment's directory entry
\* must be durable before any frame in it is named.
WriteFrontier ==
    /\ st = "up" /\ sw = 0 /\ fsynced > fwrote
    /\ (trFrom = 0 \/ trSynced \/ TruncateNotCertifiedBeforeAppend)
    /\ \A s \in 1..SegOf(gen, fsynced) : S[Seg(gen, s)].b = "present"
    /\ LET n == fseq + 1
           k == n % 2
           rec == [seq |-> n, idx |-> fsynced, fb |-> log[fsynced], inc |-> gen, bad |-> FALSE]
       IN \/ /\ S' = [S EXCEPT ![Fro(gen, k)] = Wr(@, rec)]
             /\ fwrote' = fsynced /\ fseq' = n
             /\ sched' = Sched([ev |-> "frontier_write", gen |-> gen, slot |-> k, seq |-> n, ok |-> TRUE])
             /\ UNCHANGED <<st, fails>>
          \/ /\ fails < MaxFails
             /\ S' = [S EXCEPT ![Fro(gen, k)] = FailWr(@, rec)]
             /\ st' = "failed" /\ fails' = fails + 1
             /\ sched' = Sched([ev |-> "frontier_write", gen |-> gen, slot |-> k, seq |-> n, ok |-> FALSE])
             /\ UNCHANGED <<fwrote, fseq>>
    /\ UNCHANGED <<sealed, metaCut, metaRc, hst>>
    /\ UNCHANGED <<gen, log, wrote, fsynced, fsdone, cert, commit, view, segs, pend, sw, trFrom, trWrote, trSynced>>
    /\ UNCHANGED <<crashes, dmg, switches, truncs>>

\* The frontier synced: the batch is certified by a successful live sync.
SyncFrontier ==
    /\ st = "up" /\ sw = 0 /\ fsdone < fwrote
    /\ LET curPos == <<gen, fseq>> IN
       \/ /\ S' = [d \in Ids |-> IF d.file = "frontier" /\ d.gen = gen THEN Sy(S[d]) ELSE S[d]]
          /\ fsdone' = fwrote
          /\ cert' = IF cert < fwrote THEN fwrote ELSE cert
          /\ lh' = IF PosGt(curPos, lhPos) THEN SubSeq(log, 1, fwrote) ELSE lh
          /\ lhPos' = IF PosGt(curPos, lhPos) THEN curPos ELSE lhPos
          /\ sched' = Sched([ev |-> "frontier_sync", ok |-> TRUE])
          /\ UNCHANGED <<st, fails>>
       \/ /\ fails < MaxFails
          /\ st' = "failed" /\ fails' = fails + 1
          /\ sched' = Sched([ev |-> "frontier_sync", ok |-> FALSE])
          /\ UNCHANGED <<S, fsdone, cert, lh, lhPos>>
    /\ UNCHANGED <<sealed, metaCut, metaRc, rel, seen, rp, rpPos, maxServed, openChk>>
    /\ UNCHANGED <<gen, log, wrote, fsynced, fwrote, commit, view, fseq, segs, pend, sw, trFrom, trWrote, trSynced>>
    /\ UNCHANGED <<crashes, dmg, switches, truncs>>

\* Single-voter authority: what is certified is committed.
CommitAdvance ==
    /\ st = "up" /\ commit < cert
    /\ commit' = cert
    /\ UNCHANGED <<S, sealed, metaCut, metaRc, st, ctrs, hst, sched>>
    /\ UNCHANGED <<gen, log, wrote, fsynced, fwrote, fsdone, cert, view, fseq, segs, pend, sw, trFrom, trWrote, trSynced>>

\* The metadata transaction holding the applied cut and the receipt. A failed commit has an unknown outcome: it is
\* durable or not, and the store latches.
ApplyCommit ==
    /\ st = "up" /\ sw = 0
    /\ metaCut < (IF ApplyBeforeSync THEN wrote ELSE commit)
    /\ LET c == metaCut + 1 IN
       \/ /\ metaCut' = c /\ metaRc' = [metaRc EXCEPT ![log[c]] = c]
          /\ sched' = Sched([ev |-> "meta_commit", cut |-> c, ok |-> TRUE, durable |-> TRUE])
          /\ UNCHANGED <<st, fails>>
       \/ /\ fails < MaxFails /\ st' = "failed" /\ fails' = fails + 1
          /\ \/ /\ metaCut' = c /\ metaRc' = [metaRc EXCEPT ![log[c]] = c]
                /\ sched' = Sched([ev |-> "meta_commit", cut |-> c, ok |-> FALSE, durable |-> TRUE])
             \/ /\ UNCHANGED <<metaCut, metaRc>>
                /\ sched' = Sched([ev |-> "meta_commit", cut |-> c, ok |-> FALSE, durable |-> FALSE])
    /\ UNCHANGED <<S, sealed, hst>>
    /\ UNCHANGED <<core, crashes, dmg, switches, truncs>>

PublishView ==
    /\ st = "up" /\ view < metaCut
    /\ view' = metaCut
    /\ UNCHANGED <<S, sealed, metaCut, metaRc, st, ctrs, hst, sched>>
    /\ UNCHANGED <<gen, log, wrote, fsynced, fwrote, fsdone, cert, commit, fseq, segs, pend, sw, trFrom, trWrote, trSynced>>

\* The release check (scope, published deny epoch) and the reply are one step in the owner's order. The observer
\* keeps the first receipt a batch was answered with (`seen`) and, for this reply, which milestones covered it:
\* the apply cut, the published view, a successful live frontier sync (`live`), a recovery proof (`proof`), and
\* whether a crash had happened (`cr`).
Reply(c) == [c |-> c, cut |-> c <= metaCut,
             live |-> c <= Len(lh) /\ lh[c] = log[c],
             proof |-> c <= Len(rp) /\ rp[c] = log[c],
             view |-> c <= view, cr |-> crashes >= 1]

Release(b) ==
    /\ st = "up" /\ b \in pend
    /\ LET c == IdxOf(b) IN
       /\ c <= view /\ metaRc[b] = c
       /\ rel' = [rel EXCEPT ![b] = Reply(c)]
       /\ seen' = [seen EXCEPT ![b] = IF @ = 0 THEN c ELSE @]
    /\ pend' = pend \ {b}
    /\ UNCHANGED <<S, sealed, metaCut, metaRc, st, ctrs, sched, lh, lhPos, rp, rpPos, maxServed, openChk>>
    /\ UNCHANGED <<gen, log, wrote, fsynced, fwrote, fsdone, cert, commit, view, fseq, segs, sw, trFrom, trWrote, trSynced>>

\* A retried batch that has a receipt is answered with it (receipt lookup or replay), without a new write.
Replay(b) ==
    /\ st = "up" /\ metaRc[b] > 0 /\ metaRc[b] <= view
    /\ rel' = [rel EXCEPT ![b] = Reply(metaRc[b])]
    /\ seen' = [seen EXCEPT ![b] = IF @ = 0 THEN metaRc[b] ELSE @]
    /\ sched' = Sched([ev |-> "propose", batch |-> b])
    /\ UNCHANGED <<S, sealed, metaCut, metaRc, st, core, ctrs, lh, lhPos, rp, rpPos, maxServed, openChk>>

\* ----------------------------------------------------------------------------------------------------------------
\* Generation switch (flush, erasure): stage a complete new generation, then compare-and-swap CURRENT.

Cutover(g1) ==
    /\ gen' = g1 /\ fseq' = 1 /\ segs' = 1 /\ switches' = switches + 1 /\ maxServed' = g1
    /\ trFrom' = 0 /\ trWrote' = FALSE /\ trSynced' = FALSE

\* The new generation: its sealed files, its root naming them, its frontier (seeded with the snapshot base), its
\* first segment and its directory entry. Nothing of it is durable yet.
SwitchStage ==
    /\ st = "up" /\ sw = 0 /\ switches < MaxSwitches /\ gen + 1 \in Gens /\ Quiescent
    /\ S[Cur].l = gen                                              \* the expected current generation
    /\ LET g1 == gen + 1 IN
       /\ S' = [S EXCEPT ![Fro(g1, 0)] = Wr(@, Slot(0, Len(log), g1)), ![Fro(g1, 1)] = Wr(@, Slot(1, Len(log), g1)),
                         ![Sealed(g1)] = Wr(@, log), ![Root(g1)] = Wr(@, RootRec(g1, log)),
                         ![GDir(g1)] = Wr(@, "present"), ![Seg(g1, 1)] = Wr(@, "present")]
       /\ sealed' = [sealed EXCEPT ![g1] = log]
    /\ sw' = 1
    /\ sched' = Sched([ev |-> "stage_write", gen |-> gen + 1])
    /\ UNCHANGED <<metaCut, metaRc, st, ctrs, hst>>
    /\ UNCHANGED <<gen, log, wrote, fsynced, fwrote, fsdone, cert, commit, view, fseq, segs, pend, trFrom, trWrote, trSynced>>

\* sync_data of the staged files: the frontier slots, the sealed files and the root (RootNotSynced skips the last two).
SwitchSyncFiles ==
    /\ st = "up" /\ sw = 1
    /\ S' = [d \in Ids |-> IF d.gen = gen + 1 /\ (d.file = "frontier" \/ (~RootNotSynced /\ d.file \in {"sealed", "root"}))
                           THEN Sy(S[d]) ELSE S[d]]
    /\ sw' = 2
    /\ sched' = Sched([ev |-> "stage_files_sync", gen |-> gen + 1, ok |-> TRUE])
    /\ UNCHANGED <<sealed, metaCut, metaRc, st, ctrs, hst>>
    /\ UNCHANGED <<gen, log, wrote, fsynced, fwrote, fsdone, cert, commit, view, fseq, segs, pend, trFrom, trWrote, trSynced>>

SwitchSyncDirs ==
    /\ st = "up" /\ sw = 2
    /\ S' = [S EXCEPT ![GDir(gen + 1)] = Sy(@), ![Seg(gen + 1, 1)] = Sy(@)]
    /\ sw' = 3
    /\ sched' = Sched([ev |-> "stage_dirs_sync", gen |-> gen + 1, ok |-> TRUE])
    /\ UNCHANGED <<sealed, metaCut, metaRc, st, ctrs, hst>>
    /\ UNCHANGED <<gen, log, wrote, fsynced, fwrote, fsdone, cert, commit, view, fseq, segs, pend, trFrom, trWrote, trSynced>>

\* CURRENT is replaced atomically (a rename); the new name is durable only after the directory is synced. A failed
\* replacement is uncertain: the store latches and reopen decides it.
SwitchRename ==
    /\ st = "up" /\ sw = 3 /\ S[Cur].l = gen
    /\ \/ /\ S' = [S EXCEPT ![Cur] = Wr(@, gen + 1)]
          /\ sw' = 4
          /\ IF ServeBeforeCurrentSynced THEN Cutover(gen + 1)
             ELSE UNCHANGED <<gen, fseq, segs, switches, maxServed, trFrom, trWrote, trSynced>>
          /\ sched' = Sched([ev |-> "current_rename", gen |-> gen + 1, ok |-> TRUE])
          /\ UNCHANGED <<st, fails>>
       \/ /\ fails < MaxFails
          /\ S' = [S EXCEPT ![Cur] = FailWr(@, gen + 1)]
          /\ st' = "failed" /\ fails' = fails + 1
          /\ sched' = Sched([ev |-> "current_rename", gen |-> gen + 1, ok |-> FALSE])
          /\ UNCHANGED <<sw, gen, fseq, segs, switches, maxServed, trFrom, trWrote, trSynced>>
    /\ UNCHANGED <<sealed, metaCut, metaRc, rel, seen, lh, lhPos, rp, rpPos, openChk>>
    /\ UNCHANGED <<log, wrote, fsynced, fwrote, fsdone, cert, commit, view, pend>>
    /\ UNCHANGED <<crashes, dmg, truncs>>

SwitchDirSync ==
    /\ st = "up" /\ sw = 4
    /\ \/ /\ S' = [S EXCEPT ![Cur] = Sy(@)]
          /\ sw' = 0
          /\ IF ServeBeforeCurrentSynced
             THEN UNCHANGED <<gen, fseq, segs, switches, maxServed, trFrom, trWrote, trSynced>>
             ELSE Cutover(gen + 1)
          /\ sched' = Sched([ev |-> "current_dir_sync", ok |-> TRUE])
          /\ UNCHANGED <<st, fails>>
       \/ /\ fails < MaxFails
          /\ st' = "failed" /\ fails' = fails + 1
          /\ sched' = Sched([ev |-> "current_dir_sync", ok |-> FALSE])
          /\ UNCHANGED <<S, sw, gen, fseq, segs, switches, maxServed, trFrom, trWrote, trSynced>>
    /\ UNCHANGED <<sealed, metaCut, metaRc, rel, seen, lh, lhPos, rp, rpPos, openChk>>
    /\ UNCHANGED <<log, wrote, fsynced, fwrote, fsdone, cert, commit, view, pend>>
    /\ UNCHANGED <<crashes, dmg, truncs>>

\* ----------------------------------------------------------------------------------------------------------------
\* Crash, media damage, reopen

\* Power loss: every sector with unsynced versions keeps its synced version or any unsynced one. The process state is
\* gone (the model forgets it so that crashed states merge); only disk, metadata and the observers remain.
Crash ==
    /\ st \in {"up", "failed"} /\ crashes < MaxCrashes
    /\ \E nd \in Outs(Pending, S) :
         /\ S' = nd
         /\ sched' = Sched([ev |-> "crash", survive |-> Survivors(nd)])
    /\ st' = "down" /\ crashes' = crashes + 1
    /\ gen' = 0 /\ log' = <<>> /\ wrote' = 0 /\ fsynced' = 0 /\ fwrote' = 0 /\ fsdone' = 0 /\ cert' = 0
    /\ commit' = 0 /\ view' = 0 /\ fseq' = 1 /\ segs' = 1 /\ pend' = {} /\ sw' = 0
    /\ trFrom' = 0 /\ trWrote' = FALSE /\ trSynced' = FALSE
    /\ UNCHANGED <<sealed, metaCut, metaRc, fails, dmg, switches, truncs, hst>>

\* A flipped bit in a durable frame, frontier slot, generation root or sealed file of the generation in service
\* (media damage outlives crashes).
Damage ==
    /\ st \in {"up", "down"} /\ dmg < MaxDamage
    /\ LET g == IF st = "down" THEN S[Cur].b ELSE gen IN
       \E d \in Ids :
         /\ d.gen = g /\ S[d].p = {}
         /\ \/ DamageFrames /\ d.file \in {"wal", "repl"} /\ S[d].b \in Batches
            \/ DamageFrames /\ d.file = "trunc" /\ S[d].b # Zero /\ S[d].b # Bad
            \/ DamageSlots /\ d.file = "frontier" /\ SlotOK(S[d].b)
            \/ DamageRoots /\ d.file \in {"root", "sealed"} /\ S[d].b # Zero /\ S[d].b # Bad
         /\ S' = [S EXCEPT ![d] = IF d.file = "frontier" THEN Sec([S[d].b EXCEPT !.bad = TRUE]) ELSE Sec(Bad)]
         /\ sched' = Sched([ev |-> "damage", file |-> d.file, gen |-> d.gen, n |-> d.n])
    /\ dmg' = dmg + 1
    /\ UNCHANGED <<sealed, metaCut, metaRc, st, core, crashes, fails, switches, truncs, hst>>

\* Recovery of the generation CURRENT names.
CurG == S[Cur].b
RootC == S[Root(CurG)].b
SealC == S[Sealed(CurG)].b
\* The definitions below are total: TLC evaluates every disjunct of an action, so none may fail on a disk that
\* another disjunct has already refused.
RootValid == IF RootC = Zero \/ RootC = Bad \/ SealC = Zero \/ SealC = Bad THEN FALSE
             ELSE RootC.gen = CurG /\ RootC.digest = SealC
B0 == IF SealC = Zero \/ SealC = Bad THEN 0 ELSE Len(SealC)
Slots == {S[Fro(CurG, 0)].b, S[Fro(CurG, 1)].b}
ValidSlots == {x \in Slots : SlotOK(x)}
Prov == CHOOSE x \in ValidSlots : \A y \in ValidSlots : x.seq >= y.seq   \* the valid slot with the highest sequence
K0 == IF ValidSlots = {} THEN 0 ELSE Prov.idx
TruncC == IF MaxTruncs > 0 THEN S[Trunc(CurG)].b ELSE Zero
TruncLive == IF TruncC = Zero \/ TruncC = Bad \/ ValidSlots = {} THEN FALSE ELSE TruncC.seq <= Prov.seq
TruncBad == TruncC = Bad
EffTrunc == IF TruncLive /\ ~RecoveryIgnoresTruncate THEN TruncC.from ELSE 0
FrameAt(i) ==
    IF S[Seg(CurG, SegAt(B0, i))].b = "present"
    THEN IF EffTrunc > 0 /\ i >= EffTrunc THEN S[Repl(CurG, i)].b ELSE S[Wal(CurG, i)].b
    ELSE Zero
FrameOK(i) == /\ FrameAt(i) \in Batches
              /\ (i = K0 => FrameAt(i) = Prov.fb)
BadFrames == {i \in (B0 + 1)..K0 : ~FrameOK(i)}
FirstBad == CHOOSE i \in BadFrames : \A j \in BadFrames : i <= j
\* The torn-tail rule applied to the certified prefix (the mutation) cuts at the first failing frame.
K1 == IF TailAsTorn /\ BadFrames # {} THEN FirstBad - 1 ELSE K0
SlotsRefused ==
    IF TailAsTorn THEN ValidSlots = {}
    ELSE IF IgnoreOlderBadSlot
         THEN IF ValidSlots = {} THEN TRUE ELSE \E x \in Slots : x # Zero /\ x.bad /\ x.seq > Prov.seq
         ELSE ValidSlots # Slots
CorruptOnOpen ==
    IF S[GDir(CurG)].b # "present" \/ ~RootValid THEN TRUE
    ELSE IF SlotsRefused THEN TRUE
    ELSE IF \E x \in ValidSlots : x.inc # CurG THEN TRUE
    ELSE IF ~TailAsTorn /\ (TruncBad \/ BadFrames # {}) THEN TRUE
    ELSE metaCut > K1

\* The plan's recovery rule on the disk Reopen found, written without the mutation switches: refuse service (Corrupt)
\* when the generation directory, the root or the sealed files fail, when either frontier slot fails or belongs to
\* another incarnation, when a frame inside the proven prefix (the valid slot with the higher sequence, replaying any
\* durable Truncate record covered by it) fails or is not the frame that slot names, or when the applied cut lies
\* beyond that prefix; otherwise serve.
PlanMustRefuse ==
    IF S[GDir(CurG)].b # "present" \/ ~RootValid THEN TRUE
    ELSE IF \E k \in 0..1 : ~SlotOK(S[Fro(CurG, k)].b) THEN TRUE
    ELSE IF \E k \in 0..1 : S[Fro(CurG, k)].b.inc # CurG THEN TRUE
    ELSE IF TruncBad THEN TRUE
    ELSE LET s0 == S[Fro(CurG, 0)].b
             s1 == S[Fro(CurG, 1)].b
             P == IF s0.seq > s1.seq THEN s0 ELSE s1
             pTr == IF TruncC # Zero /\ TruncC.seq <= P.seq THEN TruncC.from ELSE 0
             pFrame(i) == IF S[Seg(CurG, SegAt(B0, i))].b = "present"
                          THEN IF pTr > 0 /\ i >= pTr THEN S[Repl(CurG, i)].b ELSE S[Wal(CurG, i)].b
                          ELSE Zero
         IN IF metaCut > P.idx THEN TRUE
            ELSE \E i \in (B0 + 1)..P.idx : ~(pFrame(i) \in Batches) \/ (i = P.idx /\ pFrame(i) # P.fb)

Reopen ==
    /\ st = "down"
    /\ \/ /\ CorruptOnOpen
          /\ st' = "corrupt"
          /\ UNCHANGED <<S, sealed, core, rp, rpPos>>
       \/ /\ ~CorruptOnOpen
          /\ st' = "up"
          /\ S' = [d \in Ids |->
                     IF d.gen = CurG /\ d.file = "wal" /\ d.n > K1 THEN Sec(Zero)
                     ELSE IF d.gen = CurG /\ d.file = "trunc" /\ ~TruncLive THEN Sec(Zero)
                     ELSE IF d.gen = CurG /\ d.file = "repl" /\ (~TruncLive \/ d.n > K1) THEN Sec(Zero)
                     ELSE S[d]]
          /\ sealed' = [sealed EXCEPT ![CurG] = SealC]
          /\ gen' = CurG
          /\ log' = SealC \o [j \in 1..(K1 - B0) |-> FrameAt(B0 + j)]
          /\ wrote' = K1 /\ fsynced' = K1 /\ fwrote' = K1 /\ fsdone' = K1 /\ cert' = K1 /\ commit' = K1
          /\ view' = metaCut /\ fseq' = Prov.seq /\ pend' = {} /\ sw' = 0
          /\ trFrom' = EffTrunc /\ trWrote' = (EffTrunc > 0) /\ trSynced' = (EffTrunc > 0)
          /\ segs' = IF K1 <= B0 THEN 1 ELSE SegAt(B0, K1)
          \* what recovery proves durable after power loss is certified from now on, as a recovery proof (a frontier
          \* write or sync that failed may have landed): it is not a successful live sync and is recorded apart
          /\ LET curPos == <<CurG, Prov.seq>> IN
             /\ rp' = IF PosGt(curPos, lhPos) /\ PosGt(curPos, rpPos) THEN SubSeq(log', 1, K1) ELSE rp
             /\ rpPos' = IF PosGt(curPos, lhPos) /\ PosGt(curPos, rpPos) THEN curPos ELSE rpPos
    /\ maxServed' = IF st' = "up" /\ CurG > maxServed THEN CurG ELSE maxServed
    /\ openChk' = [refuse |-> PlanMustRefuse, took |-> (st' = "corrupt")]
    /\ sched' = Sched([ev |-> "reopen"])
    /\ UNCHANGED <<metaCut, metaRc, ctrs, rel, seen, lh, lhPos>>

\* ----------------------------------------------------------------------------------------------------------------
\* Specification

Next ==
    \/ \E b \in Batches : Propose(b) \/ Release(b) \/ Replay(b)
    \/ \E from \in Idxs, b \in Batches : TruncateFrom(from, b)
    \/ WriteTruncate
    \/ CreateSeg \/ SyncSegDir \/ WriteFrame \/ SyncFrames \/ WriteFrontier \/ SyncFrontier
    \/ CommitAdvance \/ ApplyCommit \/ PublishView
    \/ SwitchStage \/ SwitchSyncFiles \/ SwitchSyncDirs \/ SwitchRename \/ SwitchDirSync
    \/ Crash \/ Damage \/ Reopen

Spec == Init /\ [][Next]_vars

\* ----------------------------------------------------------------------------------------------------------------
\* Invariants

TypeOK ==
    /\ st \in {"up", "failed", "down", "corrupt"}
    /\ gen \in Gens /\ maxServed \in Gens
    /\ metaCut \in 0..MaxIdx /\ view \in 0..MaxIdx
    /\ \A b \in Batches : metaRc[b] \in 0..MaxIdx /\ seen[b] \in 0..MaxIdx
    /\ Len(log) <= MaxIdx
    /\ trFrom \in 0..MaxIdx /\ trWrote \in BOOLEAN /\ trSynced \in BOOLEAN /\ truncs \in 0..MaxTruncs

\* A reply is sent only for a batch certified either by a successful live frontier sync (`live`) or by a validated
\* recovery proof made before the reply (`proof`); a frame that is only written or synced never is.
\* obligation: I-model-1, I-model-7
NoReleaseBeforeSync == \A b \in Batches : rel[b].c > 0 => (rel[b].live \/ rel[b].proof)

\* The two certifications are distinct: a reply that no successful live sync covered rests on a recovery proof, and a
\* recovery proof exists only after power loss and only for what the disk proves.
\* obligation: I-model-11
RecoveryProofOnlyAfterPowerLoss ==
    /\ \A b \in Batches : (rel[b].c > 0 /\ ~rel[b].live) => (rel[b].cr /\ rel[b].proof)
    /\ PosGt(rpPos, lhPos) => crashes >= 1

\* obligation: I-model-2
NoReleaseBeforeApplyCut == \A b \in Batches : rel[b].c > 0 => (rel[b].cut /\ rel[b].view)

\* obligation: I-model-3, I-model-7
ReleasedIsDurable ==
    /\ st = "up" => \A b \in Batches : rel[b].c > 0 => (rel[b].c <= Len(log) /\ log[rel[b].c] = b)
    /\ st = "corrupt" => dmg > 0

\* Recovery decides as the plan's rule demands on the disk it found (`openChk`: refuse exactly when a slot, a frame
\* inside the proven prefix, the cut or the root fails; damage beyond the proven prefix is no reason to refuse), and a
\* serving store keeps every certified frame (modulo valid uncommitted suffix replacements).
\* obligation: I-model-4, I-model-7
RecoveryNeverDropsAProvenDurableFrame ==
    /\ st = "up" => ((trFrom > 0 /\ fsdone < Len(log))
                     \/ (Len(Hist) <= Len(log) /\ SubSeq(log, 1, Len(Hist)) = Hist))
    /\ openChk.refuse = openChk.took
    /\ st = "corrupt" => dmg > 0

\* obligation: I-model-5
ReceiptStable ==
    /\ \A b \in Batches : seen[b] > 0 => (metaRc[b] = seen[b] /\ (rel[b].c > 0 => rel[b].c = seen[b]))
    /\ st = "up" => \A b \in Batches : metaRc[b] > 0 => (metaRc[b] <= Len(log) /\ log[metaRc[b]] = b)

\* obligation: I-model-6, I-model-7
OnlyCurrentGenerationServed ==
    /\ st = "up" => /\ gen = S[Cur].b /\ gen >= maxServed /\ S[GDir(gen)].b = "present"
    /\ st = "corrupt" => dmg > 0          \* an honest crash never makes a switch unrecoverable

ExoEvents == {"propose", "truncate_from", "wal_truncate", "wal_write", "wal_sync", "segment_create",
              "segment_dir_sync", "frontier_write", "frontier_sync", "meta_commit", "stage_write",
              "stage_files_sync", "stage_dirs_sync", "current_rename", "current_dir_sync", "damage",
              "crash", "reopen"}

\* Event content is checked by the exporter and by the checked-in fixtures; here, in the configurations that record
\* the schedule, only that every recorded event is an exogenous one.
\* obligation: I-model-8
ScheduleExogenousOnly ==
    /\ \A k \in 1..Len(sched) : sched[k].ev \in ExoEvents
    /\ ~Record => sched = <<>>

BatchSymmetry == Permutations(Batches)

\* ----------------------------------------------------------------------------------------------------------------
\* Reachability witnesses: each is violated exactly when the step it names is reachable.

FailedFrontier(ev) == \E k \in 1..Len(sched) : sched[k].ev = ev /\ sched[k].ok = FALSE

\* obligation: I-model-12
Unreachable_ReleaseAfterLiveSync ==
    [][~(\E b \in Batches : Release(b) /\ IdxOf(b) <= Len(lh) /\ lh[IdxOf(b)] = b)]_vars

\* obligation: I-model-12
Unreachable_ReleaseAfterRecoveryProof ==
    [][~(\E b \in Batches : Release(b) /\ ~(IdxOf(b) <= Len(lh) /\ lh[IdxOf(b)] = b)
                                       /\ IdxOf(b) <= Len(rp) /\ rp[IdxOf(b)] = b)]_vars

\* obligation: I-model-12
Unreachable_ReplayAfterCrash ==
    [][~(\E b \in Batches : Replay(b) /\ crashes >= 1)]_vars

\* obligation: I-model-12
Unreachable_RecoveryTruncatesTail ==
    [][~(Reopen /\ st' = "up" /\ \E i \in Idxs : i > K1 /\ S[Wal(CurG, i)].b \in Batches)]_vars

\* obligation: I-model-12
Unreachable_SlotReuse ==
    [][~(WriteFrontier /\ st' = "up" /\ fseq >= 3)]_vars

\* obligation: I-model-12
Unreachable_GenerationSwitchCompletes ==
    [][~(SwitchDirSync /\ gen' = gen + 1)]_vars

\* obligation: I-model-12
Unreachable_RecoveryOnNewGeneration ==
    [][~(Reopen /\ st' = "up" /\ CurG = 1)]_vars

\* obligation: I-model-12
Unreachable_RefusalAfterDamage ==
    [][~(Reopen /\ st' = "corrupt")]_vars

\* obligation: I-model-12
Unreachable_RecoveryProofAfterFailedFrontierWrite ==
    [][~(Reopen /\ st' = "up" /\ K1 > Len(Hist) /\ FailedFrontier("frontier_write"))]_vars

\* obligation: I-model-12
Unreachable_RecoveryProofAfterFailedFrontierSync ==
    [][~(Reopen /\ st' = "up" /\ K1 > Len(Hist) /\ FailedFrontier("frontier_sync"))]_vars

\* The live-certified last frame is damaged and recovery refuses: a frame certified by a successful live frontier sync
\* (inside `lh`) is found failing at open, and the store answers Corrupt, never a truncated log.
\* obligation: I-model-12
Unreachable_LiveCertifiedFrameDamagedIsCorrupt ==
    [][~(Reopen /\ st' = "corrupt" /\ \E i \in 1..Len(lh) : S[Wal(CurG, i)].b = Bad)]_vars

\* A durable Truncate record replaces an uncommitted certified suffix and recovery serves the replacement (Task 2.8).
\* obligation: I-model-12
Unreachable_TruncateReplacesSuffix ==
    [][~(Reopen /\ st' = "up" /\ trFrom' > 0 /\ K1 >= trFrom')]_vars

=============================================================================
