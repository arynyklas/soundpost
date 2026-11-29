---------------------------- MODULE WalApplyAck ----------------------------
\* Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0
\*
\* The single-voter write path of one write domain (Task 0.10; plan: Global Constraints "Durability", Format
\* baseline, Tasks 1.4 and 1.6). One group, one voter, one WAL with a two-slot one-sector frontier, one metadata store,
\* and the generation switch through CURRENT.
\*
\* The milestones, in the order the core derives them (each is one action below):
\*   propose -> WriteFrame (frames written) -> SyncFrames (frames synced) -> WriteFrontier (a slot written) ->
\*   SyncFrontier (the frontier synced: the batch is CERTIFIED) -> CommitAdvance (single voter: commit follows
\*   certification) -> ApplyCommit (the metadata transaction holding the applied cut and the receipt is durable) ->
\*   PublishView -> Release (the release check and the reply are one step).
\* Every disk operation may fail (a failed write or sync latches the store: status "failed", nothing that depends on it
\* is sent, only a crash and reopen recovers). A crash may come before any step.
\*
\* Disk (SimDisk loss rules, docs/obligations I-sim-1..3, I-sim-12): every object is a sector with a synced version
\* `b`, the latest write `l` and the unsynced versions `p`. A crash leaves each sector in its synced version or in any
\* unsynced version, independently per sector; one sector write is atomic. A file creation or rename (the segment
\* files, the generation directory, CURRENT) is a sector holding "present"/"absent" or the generation number whose
\* unsynced versions are undone by a crash unless its parent directory is synced. Media damage (a flipped bit) is
\* permanent and turns a sector into Bad.
\*
\* Recovery (plan, Durability): both frontier slots must validate (a failing slot is Corrupt, never a fallback); the
\* slot with the higher sequence is the proven prefix; every frame inside it must validate (else Corrupt); frames
\* beyond it are truncated; an applied cut beyond the proven prefix is Corrupt.
\*
\* Mutations (CONSTANTS, each enables one wrong transition; the `correct` configuration enables none):
\*   EarlyAck                 the core treats the prefix as certified when the frames are synced, before the frontier
\*   ApplyBeforeSync          the apply cut is committed to metadata for written, not certified, frames
\*   TailAsTorn               recovery treats a failing frame or slot of the certified prefix as a torn tail
\*   ServeBeforeCurrentSynced readers move to the new generation when CURRENT is replaced, before its directory sync
\*
\* `Record` keeps `sched`, the sequence of exogenous events of the behaviour (proposal IDs, disk completions and
\* failures, crashes with the surviving versions, reopen), which `xtask models export` turns into a schedule fixture.

EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Batches,          \* proposal identities (model values)
    MaxIdx,           \* the longest log (entries) of a behaviour
    SegSize,          \* frames per WAL segment
    MaxCrashes,       \* crashes per behaviour
    MaxFails,         \* failed disk operations per behaviour
    MaxDamage,        \* media damage events per behaviour
    MaxSwitches,      \* generation switches per behaviour
    DamageFrames,     \* media damage may hit a frame sector
    DamageSlots,      \* media damage may hit a frontier slot
    EarlyAck, ApplyBeforeSync, TailAsTorn, ServeBeforeCurrentSynced,
    Record,           \* keep the exogenous schedule in `sched`
    Zero,             \* a never-written (zero) sector
    Bad               \* a sector that fails its checksum or position check (media damage)

ASSUME /\ MaxIdx \in 1..4 /\ SegSize \in 1..4
       /\ \A c \in {MaxCrashes, MaxFails, MaxDamage, MaxSwitches} : c \in 0..3
       /\ \A f \in {DamageFrames, DamageSlots, EarlyAck, ApplyBeforeSync, TailAsTorn,
                    ServeBeforeCurrentSynced, Record} : f \in BOOLEAN

Gens == 0..MaxSwitches
Idxs == 1..MaxIdx

\* ----------------------------------------------------------------------------------------------------------------
\* State

VARIABLES
    S,            \* the disk: [Ids -> sector]
    sealed,       \* sealed[g]: the log prefix the sealed files of generation g hold (staged before CURRENT names g)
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
    crashes, fails, dmg, switches,
    rel,          \* the last release of each batch, with the milestones reached at that step
    seen,         \* the receipt cursor each batch was last answered with (0 none)
    hist,         \* the certified prefix: the log as it was when the last frontier sync completed
    maxServed,    \* the highest generation ever served
    sched

core == <<gen, log, wrote, fsynced, fwrote, fsdone, cert, commit, view, fseq, segs, pend, sw>>
ctrs == <<crashes, fails, dmg, switches>>
hst == <<rel, seen, hist, maxServed>>
vars == <<S, sealed, metaCut, metaRc, st, core, ctrs, hst, sched>>

\* ----------------------------------------------------------------------------------------------------------------
\* Sectors

Sec(c) == [b |-> c, l |-> c, p |-> {}]
Wr(s, c) == [b |-> s.b, l |-> c, p |-> s.p \cup {c}]          \* a write: visible now, not durable
FailWr(s, c) == [s EXCEPT !.p = s.p \cup {c}]                  \* a failed write: it may or may not have landed
Sy(s) == [b |-> s.l, l |-> s.l, p |-> {}]                      \* a sync of the file or directory

Wal(g, i) == [file |-> "wal", gen |-> g, n |-> i]
Fro(g, k) == [file |-> "frontier", gen |-> g, n |-> k]
Seg(g, s) == [file |-> "segment", gen |-> g, n |-> s]          \* the directory entry of WAL segment s
GDir(g) == [file |-> "generation", gen |-> g, n |-> 0]         \* the directory entry of generation g
Cur == [file |-> "current", gen |-> 0, n |-> 0]

Ids == {Wal(g, i) : g \in Gens, i \in Idxs} \cup {Fro(g, k) : g \in Gens, k \in 0..1}
       \cup {Seg(g, s) : g \in Gens, s \in Idxs} \cup {GDir(g) : g \in Gens} \cup {Cur}

Slot(n, i) == [seq |-> n, idx |-> i, fb |-> Zero]

Init0 == [d \in Ids |->
    IF d.file = "frontier" /\ d.gen = 0 THEN Sec(Slot(d.n, 0))
    ELSE IF (d.file = "segment" /\ d.gen = 0 /\ d.n = 1) \/ (d.file = "generation" /\ d.gen = 0) THEN Sec("present")
    ELSE IF d.file = "segment" \/ d.file = "generation" THEN Sec("absent")
    ELSE IF d.file = "current" THEN Sec(0)
    ELSE Sec(Zero)]

\* ----------------------------------------------------------------------------------------------------------------
\* Helpers

Base(g) == Len(sealed[g])
SegOf(g, i) == (i - Base(g) - 1) \div SegSize + 1             \* the WAL segment of log index i (i > Base(g))
Sched(e) == IF Record THEN Append(sched, e) ELSE sched
InLog(b) == \E i \in 1..Len(log) : log[i] = b
IdxOf(b) == CHOOSE i \in 1..Len(log) : log[i] = b
Quiescent == /\ pend = {} /\ metaCut = Len(log)
             /\ wrote = Len(log) /\ fsynced = Len(log) /\ fwrote = Len(log) /\ fsdone = Len(log)
             /\ cert = Len(log) /\ commit = Len(log) /\ view = Len(log)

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
    /\ crashes = 0 /\ fails = 0 /\ dmg = 0 /\ switches = 0
    /\ rel = [b \in Batches |-> [c |-> 0, cut |-> 0, hist |-> 0]]
    /\ seen = [b \in Batches |-> 0]
    /\ hist = <<>> /\ maxServed = 0
    /\ sched = <<>>

\* ----------------------------------------------------------------------------------------------------------------
\* The write path

\* A client proposal. A batch that has a receipt is answered by Replay; one already in the log joins the waiters.
Propose(b) ==
    /\ st = "up" /\ sw = 0 /\ metaRc[b] = 0
    /\ \/ /\ InLog(b)
          /\ UNCHANGED log
       \/ /\ ~InLog(b) /\ Len(log) < MaxIdx
          /\ log' = Append(log, b)
    /\ pend' = pend \cup {b}
    /\ sched' = Sched([ev |-> "propose", batch |-> b])
    /\ UNCHANGED <<S, sealed, metaCut, metaRc, st, ctrs, hst>>
    /\ UNCHANGED <<gen, wrote, fsynced, fwrote, fsdone, cert, commit, view, fseq, segs, sw>>

\* The next WAL segment file is created; its directory entry is not durable until SyncSegDir.
CreateSeg ==
    /\ st = "up" /\ sw = 0 /\ wrote < Len(log) /\ SegOf(gen, wrote + 1) > segs
    /\ S' = [S EXCEPT ![Seg(gen, segs + 1)] = Wr(@, "present")]
    /\ segs' = segs + 1
    /\ sched' = Sched([ev |-> "segment_create", gen |-> gen, segment |-> segs + 1])
    /\ UNCHANGED <<sealed, metaCut, metaRc, st, ctrs, hst>>
    /\ UNCHANGED <<gen, log, wrote, fsynced, fwrote, fsdone, cert, commit, view, fseq, pend, sw>>

SyncSegDir ==
    /\ st = "up" /\ sw = 0
    /\ \E s \in 1..segs :
         /\ S[Seg(gen, s)].b # S[Seg(gen, s)].l
         /\ S' = [S EXCEPT ![Seg(gen, s)] = Sy(@)]
         /\ sched' = Sched([ev |-> "segment_dir_sync", gen |-> gen, segment |-> s, ok |-> TRUE])
    /\ UNCHANGED <<sealed, metaCut, metaRc, st, core, ctrs, hst>>

WriteFrame ==
    /\ st = "up" /\ sw = 0 /\ wrote < Len(log)
    /\ LET i == wrote + 1 IN
       /\ SegOf(gen, i) <= segs
       /\ \/ /\ S' = [S EXCEPT ![Wal(gen, i)] = Wr(@, log[i])]
             /\ wrote' = i
             /\ sched' = Sched([ev |-> "wal_write", gen |-> gen, index |-> i, ok |-> TRUE])
             /\ UNCHANGED <<st, fails>>
          \/ /\ fails < MaxFails
             /\ S' = [S EXCEPT ![Wal(gen, i)] = FailWr(@, log[i])]
             /\ st' = "failed" /\ fails' = fails + 1
             /\ sched' = Sched([ev |-> "wal_write", gen |-> gen, index |-> i, ok |-> FALSE])
             /\ UNCHANGED wrote
    /\ UNCHANGED <<sealed, metaCut, metaRc, hst>>
    /\ UNCHANGED <<gen, log, fsynced, fwrote, fsdone, cert, commit, view, fseq, segs, pend, sw>>
    /\ UNCHANGED <<crashes, dmg, switches>>

SyncFrames ==
    /\ st = "up" /\ sw = 0 /\ fsynced < wrote
    /\ \/ /\ S' = [d \in Ids |-> IF d.file = "wal" /\ d.gen = gen THEN Sy(S[d]) ELSE S[d]]
          /\ fsynced' = wrote
          /\ cert' = IF EarlyAck THEN wrote ELSE cert
          /\ sched' = Sched([ev |-> "wal_sync", ok |-> TRUE])
          /\ UNCHANGED <<st, fails>>
       \/ /\ fails < MaxFails
          /\ st' = "failed" /\ fails' = fails + 1
          /\ sched' = Sched([ev |-> "wal_sync", ok |-> FALSE])
          /\ UNCHANGED <<S, fsynced, cert>>
    /\ UNCHANGED <<sealed, metaCut, metaRc, hst>>
    /\ UNCHANGED <<gen, log, wrote, fwrote, fsdone, commit, view, fseq, segs, pend, sw>>
    /\ UNCHANGED <<crashes, dmg, switches>>

\* A frontier record naming the last synced frame goes to the slot the sequence selects; a segment's directory entry
\* must be durable before any frame in it is named.
WriteFrontier ==
    /\ st = "up" /\ sw = 0 /\ fsynced > fwrote
    /\ \A s \in 1..SegOf(gen, fsynced) : S[Seg(gen, s)].b = "present"
    /\ LET n == fseq + 1
           k == n % 2
           rec == [seq |-> n, idx |-> fsynced, fb |-> log[fsynced]]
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
    /\ UNCHANGED <<gen, log, wrote, fsynced, fsdone, cert, commit, view, segs, pend, sw>>
    /\ UNCHANGED <<crashes, dmg, switches>>

\* The frontier synced: the batch is certified.
SyncFrontier ==
    /\ st = "up" /\ sw = 0 /\ fsdone < fwrote
    /\ \/ /\ S' = [d \in Ids |-> IF d.file = "frontier" /\ d.gen = gen THEN Sy(S[d]) ELSE S[d]]
          /\ fsdone' = fwrote
          /\ cert' = IF cert < fwrote THEN fwrote ELSE cert
          /\ hist' = IF Len(hist) < fwrote THEN SubSeq(log, 1, fwrote) ELSE hist
          /\ sched' = Sched([ev |-> "frontier_sync", ok |-> TRUE])
          /\ UNCHANGED <<st, fails>>
       \/ /\ fails < MaxFails
          /\ st' = "failed" /\ fails' = fails + 1
          /\ sched' = Sched([ev |-> "frontier_sync", ok |-> FALSE])
          /\ UNCHANGED <<S, fsdone, cert, hist>>
    /\ UNCHANGED <<sealed, metaCut, metaRc, rel, seen, maxServed>>
    /\ UNCHANGED <<gen, log, wrote, fsynced, fwrote, commit, view, fseq, segs, pend, sw>>
    /\ UNCHANGED <<crashes, dmg, switches>>

\* Single-voter authority: what is certified is committed.
CommitAdvance ==
    /\ st = "up" /\ commit < cert
    /\ commit' = cert
    /\ UNCHANGED <<S, sealed, metaCut, metaRc, st, ctrs, hst, sched>>
    /\ UNCHANGED <<gen, log, wrote, fsynced, fwrote, fsdone, cert, view, fseq, segs, pend, sw>>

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
    /\ UNCHANGED <<core, crashes, dmg, switches>>

PublishView ==
    /\ st = "up" /\ view < metaCut
    /\ view' = metaCut
    /\ UNCHANGED <<S, sealed, metaCut, metaRc, st, ctrs, hst, sched>>
    /\ UNCHANGED <<gen, log, wrote, fsynced, fwrote, fsdone, cert, commit, fseq, segs, pend, sw>>

\* The release check (scope, published deny epoch) and the reply are one step in the owner's order.
Release(b) ==
    /\ st = "up" /\ b \in pend
    /\ LET c == IdxOf(b) IN
       /\ c <= view /\ metaRc[b] = c
       /\ rel' = [rel EXCEPT ![b] = [c |-> c, cut |-> metaCut, hist |-> Len(hist)]]
       /\ seen' = [seen EXCEPT ![b] = c]
    /\ pend' = pend \ {b}
    /\ UNCHANGED <<S, sealed, metaCut, metaRc, st, ctrs, sched, hist, maxServed>>
    /\ UNCHANGED <<gen, log, wrote, fsynced, fwrote, fsdone, cert, commit, view, fseq, segs, sw>>

\* A retried batch that has a receipt is answered with it (receipt lookup or replay), without a new write.
Replay(b) ==
    /\ st = "up" /\ metaRc[b] > 0 /\ metaRc[b] <= view
    /\ rel' = [rel EXCEPT ![b] = [c |-> metaRc[b], cut |-> metaCut, hist |-> Len(hist)]]
    /\ seen' = [seen EXCEPT ![b] = metaRc[b]]
    /\ sched' = Sched([ev |-> "propose", batch |-> b])
    /\ UNCHANGED <<S, sealed, metaCut, metaRc, st, core, ctrs, hist, maxServed>>

\* ----------------------------------------------------------------------------------------------------------------
\* Generation switch (flush, erasure): stage a complete new generation, then compare-and-swap CURRENT.

Cutover(g1) ==
    /\ gen' = g1 /\ fseq' = 1 /\ segs' = 1 /\ switches' = switches + 1 /\ maxServed' = g1

SwitchStage ==
    /\ st = "up" /\ sw = 0 /\ switches < MaxSwitches /\ gen + 1 \in Gens /\ Quiescent
    /\ S[Cur].l = gen                                              \* the expected current generation
    /\ LET g1 == gen + 1 IN
       /\ S' = [S EXCEPT ![Fro(g1, 0)] = Wr(@, Slot(0, Len(log))), ![Fro(g1, 1)] = Wr(@, Slot(1, Len(log))),
                         ![GDir(g1)] = Wr(@, "present"), ![Seg(g1, 1)] = Wr(@, "present")]
       /\ sealed' = [sealed EXCEPT ![g1] = log]
    /\ sw' = 1
    /\ sched' = Sched([ev |-> "stage_write", gen |-> gen + 1])
    /\ UNCHANGED <<metaCut, metaRc, st, ctrs, hst>>
    /\ UNCHANGED <<gen, log, wrote, fsynced, fwrote, fsdone, cert, commit, view, fseq, segs, pend>>

SwitchSyncFiles ==
    /\ st = "up" /\ sw = 1
    /\ S' = [d \in Ids |-> IF d.file = "frontier" /\ d.gen = gen + 1 THEN Sy(S[d]) ELSE S[d]]
    /\ sw' = 2
    /\ sched' = Sched([ev |-> "stage_files_sync", gen |-> gen + 1, ok |-> TRUE])
    /\ UNCHANGED <<sealed, metaCut, metaRc, st, ctrs, hst>>
    /\ UNCHANGED <<gen, log, wrote, fsynced, fwrote, fsdone, cert, commit, view, fseq, segs, pend>>

SwitchSyncDirs ==
    /\ st = "up" /\ sw = 2
    /\ S' = [S EXCEPT ![GDir(gen + 1)] = Sy(@), ![Seg(gen + 1, 1)] = Sy(@)]
    /\ sw' = 3
    /\ sched' = Sched([ev |-> "stage_dirs_sync", gen |-> gen + 1, ok |-> TRUE])
    /\ UNCHANGED <<sealed, metaCut, metaRc, st, ctrs, hst>>
    /\ UNCHANGED <<gen, log, wrote, fsynced, fwrote, fsdone, cert, commit, view, fseq, segs, pend>>

\* CURRENT is replaced atomically (a rename); the new name is durable only after the directory is synced. A failed
\* replacement is uncertain: the store latches and reopen decides it.
SwitchRename ==
    /\ st = "up" /\ sw = 3 /\ S[Cur].l = gen
    /\ \/ /\ S' = [S EXCEPT ![Cur] = Wr(@, gen + 1)]
          /\ sw' = 4
          /\ IF ServeBeforeCurrentSynced THEN Cutover(gen + 1) ELSE UNCHANGED <<gen, fseq, segs, switches, maxServed>>
          /\ sched' = Sched([ev |-> "current_rename", gen |-> gen + 1, ok |-> TRUE])
          /\ UNCHANGED <<st, fails>>
       \/ /\ fails < MaxFails
          /\ S' = [S EXCEPT ![Cur] = FailWr(@, gen + 1)]
          /\ st' = "failed" /\ fails' = fails + 1
          /\ sched' = Sched([ev |-> "current_rename", gen |-> gen + 1, ok |-> FALSE])
          /\ UNCHANGED <<sw, gen, fseq, segs, switches, maxServed>>
    /\ UNCHANGED <<sealed, metaCut, metaRc, rel, seen, hist>>
    /\ UNCHANGED <<log, wrote, fsynced, fwrote, fsdone, cert, commit, view, pend>>
    /\ UNCHANGED <<crashes, dmg>>

SwitchDirSync ==
    /\ st = "up" /\ sw = 4
    /\ \/ /\ S' = [S EXCEPT ![Cur] = Sy(@)]
          /\ sw' = 0
          /\ IF ServeBeforeCurrentSynced THEN UNCHANGED <<gen, fseq, segs, switches, maxServed>> ELSE Cutover(gen + 1)
          /\ sched' = Sched([ev |-> "current_dir_sync", ok |-> TRUE])
          /\ UNCHANGED <<st, fails>>
       \/ /\ fails < MaxFails
          /\ st' = "failed" /\ fails' = fails + 1
          /\ sched' = Sched([ev |-> "current_dir_sync", ok |-> FALSE])
          /\ UNCHANGED <<S, sw, gen, fseq, segs, switches, maxServed>>
    /\ UNCHANGED <<sealed, metaCut, metaRc, rel, seen, hist>>
    /\ UNCHANGED <<log, wrote, fsynced, fwrote, fsdone, cert, commit, view, pend>>
    /\ UNCHANGED <<crashes, dmg>>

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
    /\ UNCHANGED <<sealed, metaCut, metaRc, fails, dmg, switches, hst>>

\* A flipped bit in a durable frame or frontier slot of the generation in service (media damage outlives crashes).
Damage ==
    /\ st \in {"up", "down"} /\ dmg < MaxDamage
    /\ LET g == IF st = "down" THEN S[Cur].b ELSE gen IN
       \E d \in Ids :
         /\ d.gen = g /\ S[d].p = {}
         /\ \/ DamageFrames /\ d.file = "wal" /\ S[d].b \in Batches
            \/ DamageSlots /\ d.file = "frontier" /\ S[d].b # Zero /\ S[d].b # Bad
         /\ S' = [S EXCEPT ![d] = Sec(Bad)]
         /\ sched' = Sched([ev |-> "damage", file |-> d.file, gen |-> d.gen, n |-> d.n])
    /\ dmg' = dmg + 1
    /\ UNCHANGED <<sealed, metaCut, metaRc, st, core, crashes, fails, switches, hst>>

\* Recovery of the generation CURRENT names.
CurG == S[Cur].b
FrameAt(g, i) == IF S[Seg(g, SegOf(g, i))].b = "present" THEN S[Wal(g, i)].b ELSE Zero
Slots == {S[Fro(CurG, 0)].b, S[Fro(CurG, 1)].b}
ValidSlots == {x \in Slots : x # Zero /\ x # Bad}
Prov == CHOOSE x \in ValidSlots : \A y \in ValidSlots : x.seq >= y.seq   \* the valid slot with the highest sequence
K0 == Prov.idx
B0 == Base(CurG)
FrameOK(i) == /\ FrameAt(CurG, i) \in Batches
              /\ (i = K0 => FrameAt(CurG, i) = Prov.fb)
BadFrames == {i \in (B0 + 1)..K0 : ~FrameOK(i)}
FirstBad == CHOOSE i \in BadFrames : \A j \in BadFrames : i <= j
\* The torn-tail rule applied to the certified prefix (the mutation) cuts at the first failing frame.
K1 == IF TailAsTorn /\ BadFrames # {} THEN FirstBad - 1 ELSE K0
CorruptOnOpen ==
    \/ S[GDir(CurG)].b # "present"
    \/ IF TailAsTorn THEN ValidSlots = {} ELSE ValidSlots # Slots
    \/ (ValidSlots # {} /\ ~TailAsTorn /\ BadFrames # {})
    \/ (ValidSlots # {} /\ metaCut > K1)

Reopen ==
    /\ st = "down"
    /\ \/ /\ CorruptOnOpen
          /\ st' = "corrupt"
          /\ UNCHANGED <<S, core, hist>>
       \/ /\ ~CorruptOnOpen
          /\ st' = "up"
          /\ S' = [d \in Ids |-> IF d.file = "wal" /\ d.gen = CurG /\ d.n > K1 THEN Sec(Zero) ELSE S[d]]
          /\ gen' = CurG
          /\ log' = sealed[CurG] \o [j \in 1..(K1 - B0) |-> FrameAt(CurG, B0 + j)]
          /\ wrote' = K1 /\ fsynced' = K1 /\ fwrote' = K1 /\ fsdone' = K1 /\ cert' = K1 /\ commit' = K1
          /\ view' = metaCut /\ fseq' = Prov.seq /\ pend' = {} /\ sw' = 0
          /\ segs' = IF K1 <= B0 THEN 1 ELSE SegOf(CurG, K1)
          \* what recovery proves durable is certified from now on (a frontier write that landed before the crash)
          /\ hist' = IF Len(hist) < K1 THEN SubSeq(log', 1, K1) ELSE hist
    /\ maxServed' = IF st' = "up" /\ CurG > maxServed THEN CurG ELSE maxServed
    /\ sched' = Sched([ev |-> "reopen"])
    /\ UNCHANGED <<sealed, metaCut, metaRc, ctrs, rel, seen>>

\* ----------------------------------------------------------------------------------------------------------------
\* Specification

Next ==
    \/ \E b \in Batches : Propose(b) \/ Release(b) \/ Replay(b)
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

\* obligation: I-model-1, I-model-7
NoReleaseBeforeSync == \A b \in Batches : rel[b].c > 0 => rel[b].c <= rel[b].hist

\* obligation: I-model-2
NoReleaseBeforeApplyCut == \A b \in Batches : rel[b].c > 0 => rel[b].c <= rel[b].cut

\* obligation: I-model-3, I-model-7
ReleasedIsDurable ==
    /\ st = "up" => \A b \in Batches : rel[b].c > 0 => (rel[b].c <= Len(log) /\ log[rel[b].c] = b)
    /\ st = "corrupt" => dmg > 0

\* obligation: I-model-4, I-model-7
RecoveryNeverDropsAProvenDurableFrame ==
    /\ st = "up" => (Len(hist) <= Len(log) /\ SubSeq(log, 1, Len(hist)) = hist)
    /\ st = "corrupt" => dmg > 0

\* obligation: I-model-5
ReceiptStable ==
    /\ \A b \in Batches : seen[b] > 0 => metaRc[b] = seen[b]
    /\ st = "up" => \A b \in Batches : metaRc[b] > 0 => (metaRc[b] <= Len(log) /\ log[metaRc[b]] = b)

\* obligation: I-model-6, I-model-7
OnlyCurrentGenerationServed ==
    st = "up" => /\ gen = S[Cur].b /\ gen >= maxServed /\ S[GDir(gen)].b = "present"

ExoEvents == {"propose", "wal_write", "wal_sync", "segment_create", "segment_dir_sync", "frontier_write",
              "frontier_sync", "meta_commit", "stage_write", "stage_files_sync", "stage_dirs_sync",
              "current_rename", "current_dir_sync", "damage", "crash", "reopen"}

\* obligation: I-model-8
ScheduleExogenousOnly ==
    /\ \A k \in 1..Len(sched) : sched[k].ev \in ExoEvents
    /\ ~Record => sched = <<>>

BatchSymmetry == Permutations(Batches)

=============================================================================
