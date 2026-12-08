<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Owned storage format v1

Fresh on-disk format, version 1, of the Rust build (decision D109: no data compatibility with the Go build, no import
tool, no mixed cluster). The Go build's document of its own format stays on the `go-reference` branch.

This document grows with the storage tasks of Phase 1. It specifies, today, the per-group write-ahead log (its frames,
its frontier file, the rule by which a log is proven on open, and the assumption about the device on which that rule
rests), the write-domain directory, and the metadata store (six fixed-width tables on `redb`, with the protocol that
makes a commit durable and a creation atomic). The sealed segments and pages, the generation root files and the applied
cut are specified by the tasks that land them.

All integers are little-endian unless a section says otherwise. Authority: the plan's Global Constraints "Durability"
and "Format baseline", design §7.1, decisions D83 and D89, controller rulings R-1 and R-13 to R-19, and the TLA+ model
`models/wal/WalApplyAck.tla` (schedules `models/schedules/tail_as_torn.json` and
`reach_live_certify_then_damage.json`, replayed against the code).

## The WAL

One WAL per group and file generation. It holds hard state and Raft entries (the entry payload is the batch, D110),
in a directory of the write domain:

```text
frontier        the frontier file: a header and two alternating slots
seg-<n>         segment n, <n> in 20 decimal digits; frames back to back from offset 0
```

Segment 0 and the frontier file are created together, with a new generation. A new generation's WAL is empty and its
frontier is seeded with the snapshot base: the index and term of the cut it starts after (0, 0 for the first
generation) and the hard state at the cut. The first entry appended is `base index + 1`. WAL files are never rewritten
after a snapshot cut: they are reclaimed only after a verified generation covers them and every handle on them is
closed.

### Frames

A frame is a 64-byte header, the payload, and zero padding up to a multiple of the device's atomic write unit `U`
(below). Frames are sector-aligned: a frame starts at a multiple of `U` in its segment and never shares a sector with
another. A frame never spans segments; a new frame starts a new segment (offset 0) when it would end beyond the
configured segment size of a non-empty segment, and a frame larger than a whole segment is alone in its segment.

```text
 0  4  magic "SPWF"
 4  1  kind: 1 = Entry, 2 = HardState, 3 = Truncate
 5  3  reserved, zero
 8  4  checksum: CRC-32C (Castagnoli, as iSCSI, RFC 3720) over the header, this field read as zero, then the payload
12  4  length of the payload in bytes, at most 16 MiB (24 for HardState, 8 for Truncate)
16  8  group
24  8  generation
32  8  segment number
40  8  offset of the frame in the segment
48  8  index  (Entry: the entry's index. HardState: the index of the last entry before it, the base if none. Truncate: from_index - 1)
56  8  term   (Entry/HardState: likewise. Truncate: term(from_index - 1))
64  8  ordinal: the number of frames before this one in the log, from 0
72  .. payload, then zero padding up to a multiple of the frame alignment
```

The checksum covers group, generation, segment, offset, index, term, kind, length and the bytes, and the header repeats
the position: a valid frame found at another offset, segment, generation or group is rejected as a frame of another
position, not read as a frame of its new place. A length above 16 MiB is refused from the header alone, before anything is
allocated or read for it; so is a length that does not fit in the file. The padding is not covered by the checksum
but must be zero, so that a change of any byte of a frame is detected. A `HardState` payload is three words: term, vote,
commit. A `Truncate` payload is one 8-byte little-endian `u64`, `from_index` (`>= 1`), which logically removes every
uncommitted entry at index `>= from_index` so that replacement entries starting at `from_index` follow in the same
atomic group commit (`truncate_and_append`). Truncating at or below the certified or queued commit index (or below the
available anchor) is refused before any I/O as a fatal fault (`AppendError::TruncatesCommitted`). Entry indexes are
contiguous from `base index + 1` (or from `from_index` immediately after a `Truncate` frame); a `HardState` frame
carries the index and term of the entry before it, and a `Truncate` frame carries `index = from_index - 1` and
`term = term(from_index - 1)`.

### The frontier file

```text
offset 0       header region, 4 KiB, written once at creation and never again
offset 4096    slot 0 region, 4 KiB
offset 8192    slot 1 region, 4 KiB
```

Every record is 128 bytes at the start of its region, and the region is zero after it; the CRC-32C of the record's first
124 bytes is at bytes 124 to 128. A record with a bad checksum, or a non-zero byte anywhere else in its region, is
corrupt. Offsets in the record (little-endian):

```text
header                                   slot
 0  4  magic "SPWH"                       0  4  magic "SPWS"
 4  4  version, 1                         4  1  slot number, 0 or 1
 8  4  logical block size, 0 = unknown    5  1  flags, bit 0: a frame is certified; other bits zero
12  4  reserved, zero                     6  2  reserved, zero
16  8  group                              8  8  seq
24  8  generation                        16  8  group
32  8  base index                        24  8  generation
40  8  base term                         32  8  base index
48  8  hard state at the cut: term       40  8  base term
56  8  hard state at the cut: vote       48  8  segment    |
64  8  hard state at the cut: commit     56  8  offset     | the last certified frame,
72 52  reserved, zero                     64  8  index      | all zero when none is certified
124 4  checksum                          72  8  term       |
                                         80  4  frame checksum
                                         84  4  frame payload length
                                         88  8  hard state: term
                                         96  8  hard state: vote
                                        104  8  hard state: commit
                                        112  8  ordinal of the last certified frame, zero when none
                                        120  4  reserved, zero
                                        124  4  checksum
```

Slot `s` holds the sequences congruent to `s` modulo 2. Creation writes sequence 0 to slot 0 and sequence 1 to slot 1,
both with no frame certified (the **initial empty representation**: segment 0 exists and is empty, the hard state is
the seed, the last entry is the base), and syncs the file and the directory chain. A frontier with sequence `n` goes to
slot `n mod 2`, so the slot written is never the one holding the last certified record.

**Logical end of a segment.** A segment has no terminator: the end of the file is the end of its frames, and the
authenticated length of the log is the frame ordinal. Every frame carries the number of frames before it in the log; the
frontier records the ordinal of the last certified frame; recovery requires the ordinals to count up from 0 without a
gap across every segment boundary, so a segment that lost frames (to a shortened or replaced file) is corruption, not a
shorter log. Entry indexes cannot reach `u64::MAX` (an append that would is refused before any I/O), and the frontier
sequence is checked the same way.

### The atomic write unit (controller ruling R-17)

**Assumption.** A write of 512 bytes at a 4 KiB-aligned offset is atomic on the device: after power loss the sector
holds all of the old bytes or all of the new bytes, never a mix. The frontier rests on it, and it is an assumption on
the qualified hardware and file-system stack, which the Phase 8 power-cut drill qualifies; nothing in the file layout
proves it. The layout does the following to keep the assumption small:

* each slot is a 4 KiB-aligned region whose record sits in its first 512 bytes, the rest is written (zeros) at
  creation and **never again**, and every frontier update writes exactly the first 512 bytes: one sector on a device
  with 512-byte sectors, inside the one atomic block on a device with 4 KiB sectors;
* a device with a unit between the two is the same case as a 4 KiB one; the probe is therefore **information, not
  a promise**, and correctness never depends on it.

* **Probe.** `DurableDisk::logical_block_size` of `sp-durablefs`: on Linux, the logical block size of the block device of
  the file system, read from sysfs (`/sys/dev/block/<major>:<minor>/queue/logical_block_size`, the whole disk's queue
  for a partition). When it cannot be determined (an anonymous device such as tmpfs or an overlay, a container without
  `/sys`) the answer is `None`: nothing is guessed, the header records 0 ("unknown"), and creation proceeds under the
  512-byte rule. Frames are aligned to the recorded size (512 when unknown), a layout choice, not a durability argument:
  a torn frame is never certified. The simulator answers its sector size.
* **Refusal.** Creation refuses a device that reports a size above 4096 (`UnitTooLarge`) or not a power of two of at
  least 512 (`UnitInvalid`), and creates no WAL files. The owner object takes the in-process lock of the WAL directory
  first; the domain's lock file lives in the domain directory (`Domain::open`), not in the WAL's.
* **Open.** An open on a device that now reports a size above 4096 refuses (`UnitTooLarge`), changing nothing. Any other
  reported size is accepted: the file is read with the layout alone.
* **Fail-closed consequence.** If a device tears a slot despite the assumption, the slot fails its checksum and
  recovery refuses service (`Corrupt`): it never rolls back to the other slot, never ignores the failing slot and never
  serves an older state. The refusal is safe; it is not a repair.
* **Drills that check it.** The simulator tears sectors on demand (`DiskConfig::tear_within_sector`), and the tests
  `a_corrupt_frontier_slot_refuses_service_and_never_rolls_back` and
  `every_certified_frame_survives_a_crash_at_any_operation` assert the refusal. Until the Phase 8 drill passes for a
  device and file system, the assumption is stated, not proven, for them.
* **Guest power-loss drill (Task 1.9 Step 5; `drills/power-loss/`).** `echo b > /proc/sysrq-trigger` (an immediate
  reboot: no sync, no unmount) under the design §13 single-host load (50 batches per second, 2,000 records per second over
  the 64 groups), two series of 10 cycles on a KVM guest (ext4 on a virtual disk with 512-byte logical and physical
  blocks), every ACKed receipt recorded on another host. After every cycle both slots of all 64 frontier files decode, and
  every ACKed record is read back by receipt and by scan: 0 failed slots, 0 missing records. What the reboot drops is the
  guest's page cache; it does not drop the hypervisor's or the device's cache, so it qualifies the sync order of the
  write path, not the atomic write unit on the medium. That is what the 10 hypervisor hard stops (`qm stop` of the guest,
  restart 30 s later, 6 minutes apart, unattended `drills/power-loss/autoloop.sh`) add: after each, both slots of all 64
  frontier files decoded and all ACKed records (up to 133,342 batches, 5.3 million rows) were read back, 0 failed slots, 0
  missing. This is one virtual disk of one platform, not the Phase 8 power-cut drill of a physical device. A build that
  leaves out the frontier sync failed the one cycle it was given (the open refused `corrupt`): the drill detects a missing sync.

### Descriptor ceiling (controller ruling R-34)

A store holds a bounded number of file descriptors: per group up to `MAX_OPEN_HANDLES` (16) sealed-segment handles and
`MAX_OPEN_READERS` (16) WAL read handles, plus about 8 files of its write domain (WAL segment, frontier, metadata
database and lock, domain lock and identity, a generation being staged), and 512 for the rest of the process:
`engine::descriptor_ceiling(64)` = 3,072. `Engine::open` reads `RLIMIT_NOFILE`, raises the soft limit up to the lower of the
hard limit and that ceiling when it is below it (in process, by `rustix::process::setrlimit`: no subprocess, no `PATH`,
no `unsafe`), and refuses with `unsupported` when the hard limit is below it. A deployment sets `LimitNOFILE` of the service
(for example `LimitNOFILE=65536`) at least that high. A refused open of a file because the limit is reached is
`DiskError::Exhausted` and a retryable `unavailable` for the read; it is never `corrupt`.

### Certification

A batch of frames (entries and hard state) is certified, and may be sent, replicated or acknowledged, only after:

1. every segment the batch starts has been created, synced, and its directory entry synced;
2. the frames are written and synced;
3. the frontier record naming the last frame of the batch and the hard state has been written to the slot its
   sequence selects, and the frontier file synced.

The frontier is written only after 1 and 2. Nothing is certified by the writes alone. A write or sync that fails is an
unknown persistence outcome: the WAL latches, nothing that depends on it is certified, sent or released, the sync is
never retried to certify the old write, and the WAL is reopened by recovery. A completion from before a crash, a
duplicate, or an answer to nothing certifies nothing.

### Recovery

1. The header region and **both** slot regions must validate: checksum, zero padding (the whole region), slot number,
   group, generation, base equal to the header's, sequence belonging to the slot, a certified frame at an aligned
   position, and the two sequences exactly one apart. A slot that fails is media corruption, not a torn update: the
   store refuses service. There is no fallback to the other slot.
2. The slot with the higher sequence is the proven prefix. An empty slot (nothing certified) has sequence 0 or 1 and the
   header's seed hard state; a slot that certifies a frame has sequence 2 or more. The older slot must name an earlier
   frame (a smaller ordinal), and it is checked against the log as well: the frame at the position it names must be the
   frame it describes, and its hard state must equal the hard state of the scanned log right after that frame.
3. Every frame from the start of the log to the frame the slot names must validate: checksum, zero padding, position,
   contiguous offsets and segments, ordinals counting up from 0 without a gap, indexes one after the other (with
   `Kind::Truncate { from_index }` logically discarding every earlier entry at `index >= from_index` so a later frame
   at an index wins and replaced frames are never served or counted), hard-state frames at the last entry; the last
   frame must be the one the slot describes, and the last hard-state frame must equal the slot's hard state. A certified
   hard state whose `commit` exceeds the certified `last_index` is corruption (`Corruption::CommitBeyondLog`). Any
   failure inside the proven prefix is corruption, never a torn tail (controller ruling R-1).
4. Everything beyond the proven prefix was never certified and nothing released depended on it: the tail of the segment
   holding the last certified frame is cut off, synced, and every later segment is removed and the directory synced
   (even a complete frame with a bad checksum, or a good one). The result names the proven prefix and the truncated
   ranges.

The proven prefix may be longer than any live sync reported: a frontier write whose sync failed, or never returned,
may have landed, and recovery then proves the longer prefix (it is a recovery proof, the model's `rp`, not a live
sync). That is sound only if the prefix is durable, and a process restart cannot tell: a kill right after a frontier
write leaves the newer slot (and the frames it names) possibly only in the page cache. So the owner object
(`GroupWal::recover`) runs the **restart barrier** (controller ruling R-18) before it exposes anything: `sync_data` of
every segment up to the proven prefix and of the frontier file, then the directory chain. fsync makes the cached data
durable or fails, and a failure latches the domain; only then are the certified locator and hard state reported. One
extra sync per start, none per acknowledgement. The raw `open` (testing only) validates and truncates but does not
establish the barrier.

### Reading a frame

A reader holds a locator `{group, generation, segment, offset, index, term}` and reads the frame with its own file
handle: it verifies the checksum, the zero padding and that the frame was written at exactly that position, and that the
index and term are the locator's. `GroupWal::read_frame` runs it inline on the owner (`&mut self`, through the
domain's one disk handle); an off-loop reader is a later integration and is not implemented here.

## The write-domain directory

A write domain is one directory. Its own files: `LOCK` (the lifetime `flock`, taken once per process), `DOMAIN` (the
identity file, written durably at creation; content `soundpost write domain v1`), `UNCERTAIN` (the marker after a
failed sync or acknowledgement, best effort), the generation-root files (`CURRENT`, `VERIFIED`, `root-<n>`,
`BURNED-<n>`, `gen-<n>/` staging directories), and one child directory per WAL (`wal-...`, one validated level).
Domains cannot nest or overlap (controller ruling R-19): opening a root is refused when any ancestor directory up to `/`
holds a `DOMAIN` file or any directory under the root (other than `gen-*`) does, whether or not the other domain's
owner is alive. Member paths are used without following symbolic links, so no second name can alias a member directory.

### The generation root and the manifest (Task 1.6b, controller ruling R-23)

Every file below is little endian, begins with a four-byte magic and a `u32` format version (1), carries strings and byte
strings with a `u32` length, and ends with the SHA-256 of everything before it; a document that fails its checksum, is
malformed or is of another version is not read.

```text
CURRENT        "SPGC" | version | generation u64 | root digest [32] | domain
root-<n>       "SPGR" | version | domain | generation u64 | parent flag u8, parent root digest [32] | cut u64 |
               deny generation u64 | segment count u32, per manifest segment: {generation u64, level u32,
               entries u32, length u64, SHA-256 [32]} | mutable count u32, per mutable file: {name, incarnation
               u128, format version u32, initial state}
gen-<n>/MANIFEST  "SPGM" | version | add count u32, per file: {path, length u64, SHA-256 [32]} | removal count u32,
               per path: path        (both lists strictly ascending by path)
VERIFIED       "SPVR" | version | domain | root digest [32] | cut u64 | time of the last full pass u64 |
               count u32, per manifest segment: SHA-256 [32]
```

The root does not list the sealed files: it references **manifest segments**, immutable sealed files (`gen-<g>/MANIFEST`,
their length and SHA-256 are in the root and each carries its own checksum) that name sealed files with their digests and
the files they removed again. The sealed files of a generation are the adds of its segments, oldest first, less the
removals; a removal names a file an older segment added, an add names a file nobody added before, and a segment that
breaks either rule makes the open `corrupt` (never an older generation). A commit of generation `n` hands the disk the
files it staged in `gen-<n>/`, **at most one** new manifest segment (`gen-<n>/MANIFEST`, level 0: the files it adds and
the files `Publication::remove` removes; none when there is nothing to add or remove, as for the cut of a window that
made no row), the root, `CURRENT` and `VERIFIED`: nothing in it depends on the number of files sealed before, except
that the root lists at most a bounded number of segments (about 56 bytes each). `MANIFEST` is a reserved name: a
staged file cannot have it. The crash point `manifest_written` follows the segment's write and the sync of its
directory entry; the segment is durable before the root that names it is written (`root_written`), and `CURRENT` names
the root last.

**Merges keep the number of segments bounded.** `GenerationRoot::merge_manifest(n, expected)` is a generation of its own
(the cut, deny generation, mutable files and sealed files of the generation it follows) that stages no file and whose
root references one segment in place of `MANIFEST_FANOUT` (4) neighbours of one level: tiered, a binary counter of
base 4, so a root holds at most three segments per level and `log4` levels. The merged segment (one level above its
inputs) holds the adds of its inputs less the files a later input removes, and the removals that reach an older segment
than the first input; the inputs are read back and checked against the digests the root records. A merge reads and
writes at most `MERGE_BUDGET_ENTRIES` (2,048) entries and never combines a verified with an unverified segment;
neighbours whose entries do not fit stay as they are. A cut is never refused for the capacity (ruling R-24): when the
root holds more than half of `MAX_MANIFEST_SEGMENTS` (64) the cut first runs tiered merges without the budget (each of
`MANIFEST_FANOUT` segments of one level and one verified status, the cheapest pair of one status as a last resort) until
it is at or below half the bound, before it publishes, and the cost is amortized, a tiered merge rewriting each entry once
per level. A store also runs at most one ordinary merge after each cut, accounted
apart from the cut's own bytes. A merge that fails is a fault of the domain (a failed sync latches it, R-14; another
failed disk call latches it; damage found in the inputs fails the root closed); the generation number it burned is
skipped by the next cut after the acknowledgement (`next_generation`). A failed update of the verified-set record is
reported in the cut's report (`record_error`) and, when it was a sync, has latched the domain. Merged-away segment
files stay on disk: removing them belongs to Task 1.8. The background pass reads every manifest segment again before
the files they name.

**The verified-set record (R-2, R-23)** lists manifest segments, not files: a segment names its files with their digests
and cannot change without its digest changing, so the digest of a segment stands for every file it adds. The record is
bound to the digest of the root (or of the generation it replaced, for the window between a commit and the record
update after it). Open reads every manifest segment (they are the manifest), checks it against the root, and verifies
the content of the files of every segment the record does not list; the length of every file is checked. A commit carries
the record over for the segments that stay; its own segment is unlisted, so its files are read at the next open. A merge
lists the merged segment when all its inputs were listed, so it never makes verified files be read again, and a merge
only combines segments of one verified status (an unverified segment is never merged into verified neighbours) for the
same reason; a record that is absent, unreadable, corrupt, foreign or bound to another root forces full verification.
The background pass re-reads every file of every segment at each start and daily.

## The metadata store

The small typed metadata of a write domain: the applied position of each group, the idempotency receipts, the terminal
outcome of each entry applied since the last cut, the tombstone fences and the deny fences of the deletion saga (C12).
It is **not** where payloads or index bodies live
(a batch's bytes are in the group's WAL, decision D110; per-record index bodies are in segments and pages, decision D89)
and it holds no string a caller can ask to delete: every key and every value below is a fixed-width array of
identifiers, hashes and integers, and no constructor of `sp_storage::meta` takes anything else. Generation roots stay
in `sp_durablefs::GenerationRoot`.

### The database file

One `redb` database (`redb` 5.0.0, file format 3, 4 KiB pages, page checksums XXH3-128) in the child directory of the
domain that `MetaStore::open(handle, child)` names (one validated level, like a WAL's):

```text
<domain root>/<child>/meta.redb        the database
<domain root>/<child>/meta.redb.new    the database while it is being created; a stale one is removed, never reused
```

The child directory has no `LOCK` file either: the owner takes the in-process lock of the directory, as every member
does (controller ruling R-16), so a store and a WAL cannot share a child name. The file lock is the domain's.

**Creation is atomic.** A missing database is built in `meta.redb.new` (`redb` initialises it and a first commit creates
the six tables, so a reader never meets a missing table), the file is synced as a whole, renamed over `meta.redb`, and
the directory, its parent and every ancestor up to the root of the disk are synced (crash point `meta_created`), all
before the store is used. A crash anywhere leaves no `meta.redb` (the next open creates it again) or a complete one. An
existing but empty `meta.redb` is refused as corrupt, not initialised in place.

**A commit is durable when it returns, and published in two phases.** A commit runs in one `redb` write transaction with
immediate durability and `redb`'s two-phase publication (`WriteTransaction::set_two_phase_commit(true)`, set on every
write transaction of the store, the schema bootstrap included; the commit `redb` makes when it shuts down is two-phase
too): the dirty pages and the inactive commit slot are written and the file is synced, and only then the
selector (the primary bit of the "god byte" of the 512-byte super-header at the start of the file, together with the
two-phase flag) is written and the file synced again; there is no deferred sync, so a commit costs two `sync_data` calls.
Every page carries the checksum of its children.

**Fail closed.** The one-phase protocol (`redb`'s default for this mode) writes the slot and flips the selector with one
flush, so after a crash it cannot tell an incomplete attempt from damage: when the selected slot or tree fails its
checksum it falls back to the other slot, silently serving the previous commit. With the two-phase flag intact in the
selected slot, `redb` instead refuses (`Corrupted`: "Primary is corrupted despite 2-phase commit") when the selected
commit slot's checksum or any page of the selected tree fails; the store reports it as `MetaError::Corrupt` and serves
nothing. A crash before the selector is written leaves the previous commit selected and valid, and a crash after it
leaves the new one valid (the first sync made its pages durable), so a fresh open sees all of the old state or all of the
new state of the last commit, and the commits that returned. **Not covered (controller ruling R-20):** `redb` does not
detect a single-bit flip of the selector itself (the primary bit of the god byte, which no checksum covers): with A then
B returned, flipping only that bit selects the older, valid slot A and `redb` serves it without an error, and the
two-phase flag stays set. The ruling accepts this because the metadata file is not the authority for the certified
history: Task 1.6's open replays the certified WAL tail beyond the metadata's applied cut, and apply is deterministic,
so receipts, applied cursors and every other row are restored identically. Task 1.6 must test exactly that (row
`I-meta-15`: flip the selector after a committed cut, reopen, assert identical receipts and cursors).

**Assumption (the same kind as the frontier's).** The slot switch is a write inside the first 512-byte sector of the
file, and it relies on such a write being atomic (a device with 4 KiB sectors writes it as a whole block). The
simulator's sector is atomic by default and tears on demand (`DiskConfig::tear_within_sector`); the metadata crash,
sync-error and creation sweeps enable the tear in a third of their seeds, and every one of them passes (the checksums
and the slot fallback of `redb` absorb a torn sector in those runs): evidence about `redb`'s protocol on the simulator's
model, not a proof about a device. The assumption, and the checksums' limit (XXH3 is not collision resistant: it guards
against media faults and torn writes, not against an attacker who can write the file), are qualified by the Phase 8
power-cut drill, not proven here. A damaged file never silently becomes an older one: see "Fail closed" above. A
rollback of the metadata by whole commits could still follow a damaged file that is replaced by an older copy of itself
(which nothing here can tell); it is repaired by replaying the committed unapplied WAL entries (design §7.1: apply may
reconstruct from the committed WAL), which is why the applied cursor, not the metadata file, decides where replay
starts (Task 1.6 makes that a test).

**Open.** `redb` verifies the checksum tree on every open (`set_check_integrity_on_open`): a damaged file is a typed
error, not a panic, and the allocator state is rebuilt after an unclean shutdown (a full walk of the tree: the cost of a
restart is proportional to the size of the metadata, which is small by construction). After `redb` opened the file the
store runs the **restart barrier** (controller ruling R-18): `sync_data` of the file, then `sync_dir` of the child
directory and every ancestor up to the root of the disk, before anything is served, because a process that was killed
can leave its newest commit only in the page cache. One extra sync per start, none per commit.

**A failure latches.** Every call that `redb` makes on its storage backend goes through the domain's disk mutex
(`DomainDisk`: the latch and the owner epoch are checked and the operation performed in one step). The store's handle
takes the latch policy `LatchPolicy::AnyError` before its first call (the owner lock included); a policy can only be
tightened, never weakened, so nobody who holds the handle can opt out. An error of any call (a failed write, resize,
sync, read, length query, open or creation step) and a failed path (confinement) check, of a call or of the owner lock,
latches the whole domain **inside the critical section of the failing call, under the same acquisition of the
domain's mutex**, and writes the `UNCERTAIN` marker (best effort) before the error is returned, so no other member can
run between a failure and its latch; the adapter latches itself and `redb` marks its database failed. A missing
database file or stale temporary file is an answer only for the two probes (`open_if_exists`, `remove_if_exists`), which
latch on any other failure; a refused path (a link, a path outside the domain) is validation, not I/O, and does not
latch. The commit that was running reports an ambiguous, latched fault (never retryable); it is not retried to certify
the old write, and a sync that took effect on the medium and then reported failure is reported as a failure, never as
success (`I-meta-14`). From then on every call of the store and of every other member refuses, and the adapter refuses
every disk operation `redb` still attempts, including the writes and syncs of its shutdown, so a dropped or closed
store writes nothing. The way on is `Domain::acknowledge_uncertain` after a host reboot and a new open (the epoch
changes, so the old store refuses for good). A commit or a read reports its result only after it has read the shared
latch and the owner epoch once more under the domain's mutex.

**One thread.** `redb`'s `StorageBackend` is `Send + Sync`, and the disk sits behind the adapter's mutex (taken before
the domain's, never the other way round). In production each write domain has one ordered logical metadata worker on a
bounded shared metadata pool that owns the database and executes the commits, and the domain owner allows one metadata
database per write domain; in simulation the executor runs them inline on the simulated disk, so no cross-thread wait
exists. Only the inline form is implemented in this task: the worker, the pool and the per-domain singleton are built
with the Task 1.6 driver (controller ruling; row `I-meta-12`). Until then `&mut self` serialises the calls of one store
and nothing stops two children of a domain from each creating a database.

### The six tables

Keys and values are `[u8; N]` arrays (`redb` keeps no length arrays for fixed-width types, so `stored_bytes` of a table
is exactly entries x (key + value)). An ID is 16 bytes and never all zero; a stored entry that does not decode (a zero
ID, an unknown version or signal, a slot above 63) is `corrupt`.

```text
applied      key 16:  0 16 group ID
             value 24: 0 8 applied index | 8 8 term | 16 8 file generation

receipts     key 81:  0 16 org | 16 16 project | 32 16 source | 48 16 producer | 64 1 route slot (0 to 63) | 65 16 batch ID
             value 153: 0 1 version (1) | 1 32 batch hash (SHA-256 of the canonical received batch)
                        | 33 16 cursor group | 49 8 cursor index | 57 8 minimum retain_until_ns
                        | 65 80 signal deadlines: ten u64, one per kind, 0 = no record of that kind
                        | 145 8 dedup_until_ns

outcomes     key 24:  0 16 group ID | 16 8 entry index (BIG endian: a group's outcomes sort by entry)
             value 243: 0 1 version (1) | 1 1 kind (1 admitted, 2 replayed, 3 conflict, 4 invalid route, 5 invalid batch)
                        | 2 8 WAL segment | 10 8 frame offset | 18 8 term
                        | 26 64 row bitmap: bit i (little-endian bit order within a byte) is record i of the batch
                        | 90 153 receipt (the receipt layout above; all zero for a rejection)

tombstones   key 57:  0 16 org | 16 16 project | 32 1 signal | 33 8 start_ns (BIG endian: keys sort by time)
                      | 41 16 operation ID
             value 24: 0 8 end_ns | 8 8 epoch | 16 8 fence index

deny         key 32:  0 16 org | 16 16 project
             value 16: 0 8 deny generation | 8 8 fence index

org_epochs   key 16:  0 16 org
             value 16: 0 8 the newest policy epoch a fence of the organization carried | 8 8 fence index
```

The signals, in the order of their one-byte code and of the receipt's deadline array: `metric`, `log`, `span`, `error`,
`job_attempt`, `replay_chunk`, `profile_chunk`, `capability`, `loss`, `condition` (the kinds of the ingestion protocol).
A receipt is keyed by the dedup identity `(org, project, source, producer, slot, batch)` and holds every field the
ingestion protocol says a receipt persists (version, hash, cursor, minimum `retain_until_ns`, per-kind
`signal_deadlines`, `dedup_until_ns`); it lives until its `dedup_until` (controller ruling R-7), which the lifecycle work
of a later task enforces; this task stores and removes receipts, it does not sweep them. An `outcomes` row is the
terminal outcome of one entry of the log, written in the transaction that applies the entry (and the applied cut) and
removed in a metadata transaction of its own that the cut that sealed the entry makes right after it publishes the new
generation (an ACK never carries the removal); a crash in between leaves the rows, which the next cut removes with its
own (an open that replayed entries at or below the cut removes theirs too). The table therefore holds the entries of the
window, and the bytes of an ACK do not grow with the history behind the window. The 64-byte bitmap is wide enough for
the 512 records a batch may hold.

### The write-set bound

A commit writes one root-to-leaf path of each table it writes (copy-on-write: `tree_height` pages) plus a constant
(the system tree's path, the freed-page record, the allocator bookkeeping and the commit slot, 4 to 5 pages): decision
D83. Nothing else grows with the history. Measured through the simulator with 1,000 and with 100,000 prior receipts
(random slots and 128-bit batch IDs, one pinned reader that keeps every superseded page alive), a commit of one receipt
and the applied cursor hands the backend about 33,600 and 38,200 bytes on average (8.2 and 9.3 pages; the receipts tree is
3 and 4 pages high) and syncs the database file twice (a commit that grows the file sometimes a third time), a ratio of
1.14; `crates/sp-storage/tests/meta_bounds.rs` asserts a ratio below 1.25 and the bound above for each size. The whole
append to ACK path is measured in Task 1.6.

## The group: entries, apply, windows, segments, receipts (Task 1.6)

A single-voter group is one write domain `<dir>/g<slot>` holding `wal/` (the WAL above), `meta/` (the metadata database)
and the generation root (`CURRENT`, `root-<n>`, `gen-<n>/`). The group identity is fixed by the slot (`sp-group` plus the
slot plus one, big-endian, in the low eight bytes, which the WAL records as its group number). The metadata database
belongs to the domain: one per write domain, enforced by a domain-wide in-process lock (`I-meta-12`); each domain has one
ordered metadata worker on a bounded pool shared by all domains.

### The WAL entry (`SPBE`, version 1) and replicated entry kinds (Task 2.9, `D6-18`)

A data-group WAL carries three replicated entry kinds, each identified by its four-byte magic and `u16` version (`1`),
all integers little-endian, bounded by `MAX_ENTRY = 4,214,784` bytes (strictly below `MAX_PAYLOAD = 16 MiB`; derivation
and derived Raft/transport limits in `docs/replication/peer-v1.md`):

* **Batch (`SPBE`, version 1):** fixed **232-byte header** followed by `record_count` records: magic `SPBE` (4),
  version `1` (2), route slot (2, below 64), org, project, source, producer and batch IDs (16 each), canonical hash of
  the received input (32), admission policy epoch (8), policy hash (32), source class (1), reserved zero byte (1),
  **pinned erasure probe summary** (`signals` 10-bit `u16` bitmask, `min_time_ns` signed 8, `max_time_ns` signed 8),
  **quota consumption fields** (`reservation_id` 16 nonzero ID, `admitted_bytes` 8, `new_series_count` 8, replacing the
  Phase 1 opaque token), admission time (8), dedup deadline (8), and record count (4, at most 512), then each record:
  kind (1), owner key (4-byte length and bytes), time (8, signed), admission time (8), retention deadline (8), payload
  tag (1: float bits, 2: counter, 3: body) and payload (8 bytes, 8 bytes, or a 4-byte length and bytes).
  `decode_probe` reads the pinned erasure probe (`org`, `project`, `source`, `signals`, `min_time_ns`, `max_time_ns`,
  `policy_epoch`) strictly from the 232-byte header without decoding records; `decode_batch` cross-checks the pinned
  probe against the decoded records (`Cause::Corrupt` on discrepancy) and refuses buffers above `MAX_ENTRY` before
  decode (`Cause::TooLarge`, non-retryable). Routing, payload-against-kind and quota consumption consistency
  (`admitted_bytes` equals canonical record bytes, `new_series_count` bounded between unseen series at apply and
  distinct metric series in the batch, reservation not cancelled) are checked at ordered apply; a mismatch is an
  ordered durable rejection (`AppliedRejected`, never WAL corruption). The payload is written once, in the WAL.
* **Deny fence (`SPDN`, version 1):** 64-byte fixed header plus 1..=64 predicates (see "The deny fence entry" below).
* **Cancellation fence (`SPCF`, version 1):** fixed 24-byte entry: magic `SPCF` (4), version `1` (2), reserved zero
  (2), nonzero 128-bit `reservation` ID (16). Ordered apply marks the reservation cancelled so any later `Batch`
  carrying it is durably rejected (`AppliedRejected`, `OutcomeKind::Denied`).

Proposals exceeding `MAX_ENTRY` are refused before proposal with non-retryable `Cause::TooLarge`. The pinned erasure
probe covers the three Phase 2 deletion modes (`retire_org`, `retire_project`, `historical_range`); entity-mode
predicates (replay, profile, artifact roots; Phase 5, `O110-20`) are refused with typed non-retryable `Unsupported`.

### Apply and the receipt

Apply is a pure function of the log: entries are applied in log order against the state at their position (dedup
identity: org, project, source, producer, slot, batch ID; equal-time metric samples of one series with the same type and
value collapse; a conflicting sample or changed content under one identity is an ordered rejection). One metadata
transaction commits per apply cohort: the applied cut `{index, term, generation}`; for each admitted batch its
receipt keyed by the dedup identity, holding the original hash, cursor, minimum retain deadline, the per-kind deadlines
and the dedup deadline; and, for every entry of the cohort whatever its outcome, the **terminal outcome** (`outcomes`
table: admitted, replay of an applied batch with the original receipt, or the cause of an ordered rejection; the WAL
frame; which records became rows; the receipt answered with). `ApplyCommitted` means exactly that transaction: an entry
is decided once, and what was decided is durable with the cut. A replay returns the stored receipt unchanged. Expiry is
judged lazily against the receipt's own dedup deadline at lookup and, at apply, against the entry's admission time.

### The window and the segments

A window is an immutable chain of rows `{org, project, kind, owner key, entry index, batch, source, source class, record
ordinal, locator}`; a row references its WAL frame by locator (group, generation, segment, offset, index, term), never copies the payload.
Readers hold an `Arc` of the view (window, sealed segments, cut) and a publish never waits for a reader. A cut seals the
entries since the last cut: their rows go into segment files in a new generation (staged, then published by the
generation root with a compare-and-swap; every file of the earlier generations stays live and is named by the root's
manifest segments, see above), so the bytes a cut writes depend on the new commands only. A window that made no row
(replays, ordered rejections, invalid batches, admissions whose samples all collapse) is sealed all the same, by a
generation without segment files, and the outcomes of its entries are removed with the cut: the cadence counts entries,
the rows of the outcome table, so a workload that makes no row cannot make the table grow without bound (review finding
O81-1). A manifest merge, when one is due, follows the cut as a generation of its own. A segment file is
`<org><project>-<kind>-d<day>-c<class>-p<policy epoch>-<ordinal>.seg`:

```text
  0  4  magic "SPSG"            4  4  version, 1
  8 16  org                    24 16  project
 40  1  kind                   41  1  source class      42  1  encoding (1: rows v1, 2: pages v1, 3: pages+zstd v1)   43  5  zero
 48  8  policy revision        56  8  least time        64  8  greatest time (signed ns)
 72  8  row count             80  8  first entry index 88  8  last entry index
 96  4  CRC-32C of all row bytes   100 4 zero   104 4 CRC-32C of header bytes 0..104   108 20 zero
```

Rows follow: `{length (4), CRC-32C of the body (4), body}`, the body being entry index (8), batch ID (16), the source ID of the
batch (16, what a restricted-raw reader grant is judged against, ruling R-28), the record's ordinal in its batch (2) and the
record in the entry form above. Every byte is covered by a checksum, a zero check or a length, so a flipped, truncated or
extended file never decodes. Every key and name begins with the org and the project.

### Reads, open and the metadata as derived state

Reads by locator use a handle of their own and check the domain's latch and owner epoch before and after the positional
read, outside the disk mutex (ruling R-21); a latch or an acknowledgement in between discards the read. An open creates
or recovers the domain and does not return until the applied cut reaches the certified commit point: entries the log
commits and the metadata has not applied are decided in cohorts and committed (their outcomes with them), and entries
the metadata applied above the cut of the live generation are **served from their stored outcomes**: the window rows
and the metric samples are rebuilt from the records each outcome says became rows, the WAL frame, the derived receipt
and the receipt table are checked against it (anything else is `corrupt`), and nothing is decided again, which a later
change of the state (an identity reused after its dedup window, a cut that sealed the original) could turn into
another outcome. The metadata database is derived state (rulings R-20 and R-22). An open that finds the database
damaged deletes and rebuilds it only from a complete source: the whole WAL while it starts at index 0, else the
snapshot of the live generation plus the certified suffix (see "Erasure by file generations"); with neither it refuses
with `corrupt` and deletes nothing. A flipped commit-slot selector is served as the older commit it names when `redb`
can verify it (the tail beyond it is replayed) and is otherwise handled by the same rules. A
database written before the `outcomes` table existed has no such table and is not migrated: format v1 is not frozen and
no such file was ever deployed.

## Fence entries, scans and live subscriptions (Task 1.7)

### The deny fence entry (`SPDN`, version 1)

A deny is an entry of each group's own log, ordered with the writes. Little-endian: magic `SPDN` (instead of the `SPBE`
of a batch), version (2), the number of predicates (2, one to 64), organization, principal and operation IDs (16 each),
the policy epoch of the capability (8), then each predicate: a tag (1: project, 2: range), the project ID (16) and, for
a range, the signal (1) and the start and the end of `[start, end)` (8 each, signed times with the sign bit flipped so
that they sort as unsigned numbers). A decode checks structure only; the log is certified, so a payload that does not
decode is `corrupt`.

Apply decides a fence at its position in the log: a project predicate writes the `deny` row `(org, project)` (the
generation is the policy epoch, the fence index is the entry's index), a range predicate the `tombstones` row
`(org, project, signal, start, operation)` (end, epoch, fence index). The outcome of the entry is `Fenced` (kind 6; it
is answered with a receipt whose cursor is the fence entry and whose hash and deadlines are zero; nothing is stored in
the `receipts` table). A batch ordered after a fence that holds a record the fence denies (a denied project, or a time
inside a denied range of its signal) is an ordered, durable rejection with the cause `forbidden`, outcome `Denied`
(kind 7): nothing is stored but the outcome. A replay of a batch admitted before the fence is still answered with its
original receipt (ruling R-7). A batch ordered before the fence is admitted under the old policy.

The owner publishes the resulting immutable deny set into the group's published deny epoch in the step that learns of
the metadata commit, before it releases anything of that cohort (row `I-meta-17`). An open rebuilds the set from the two
tables and the entries it replays, and publishes it before the group serves (row `D12-13`).

The policy epoch of an organization only goes up. Every fence also writes the **high-water mark** of its organization
into the `org_epochs` table, a key space of its own that no project or retirement key can equal (the first design kept it
as a `deny` row whose project was the organization's own ID, which a project with the organization's identifier aliased:
its retirement was lost across a reopen). A project row or tombstone keeps the highest epoch it was written with, and an
open sets the organization's epoch to the highest of the stored `org_epochs` rows, the project rows, the tombstones and
the replayed fences, so a reopen never serves a scope of an older epoch than before it. A batch ordered after a fence
whose policy epoch is older than the organization's is an ordered rejection (`Denied`), whatever its project.

Everything that hands data or progress over (a scan page, a live page or gap, a receipt lookup, a `ViewHandle` read) goes
through one delivery step: the scope, the policy epoch, the published deny epoch of every group involved and the domain
latch are checked against one snapshot of the published epochs, the answer is filtered against that same snapshot
(retention at the wall clock of the handoff), and the snapshot is verified still published before the answer is returned;
a publication in between runs the step again. Watermarks, gaps and progress records are computed over the entries that
hold a row of a project the scope may read, never over a group's other traffic.

### Scans, live subscriptions, slots and handles

A scan pins the applied view of every open group (`Arc` of an immutable view, no lock) and selects rows from the window
and from the indexes of the sealed segments; it reads records by locator or segment row off the owner loop. The deny
epoch, the scope's policy epoch and the domain are checked at the handoff of every page, after it is built. A pin has an
age budget (60 s) and a byte budget (256 MiB read through it); past either the next page is a `stale` fault and the pin
is dropped. Pins (a scan's, and the rows a live feed staged) are registered with the engine's reaper, a thread that
retires every pin older than the budget on the engine's clock whether or not anyone calls again. A request selects at most
128 projects and takes one scan slot for each; the pool is `MaxConcurrent x MaxProjects` = 16 x 128 = 2,048 slots
(`docs/queries/admission.md`, ruling R-9), a request waits for its turn first come first served within its context, and
live subscriptions have a pool of their own (32). A live feed is woken by the owner's publication of a view and re-reads
the committed rows it has not delivered from the published view. It keeps two cursors: an internal one that passes the
commits that hold nothing its scope may read silently, and the exported progress (`through`, the progress records, a
gap's range, the lag and its age counted from the publication of the oldest commit the scope may read) which is made of
the commits the scope may read that no deny hides, inside the delivery step, so unrelated traffic moves none of it and
cannot make a row skipped. Past the lag limit (4,096 commits or 30 s) it announces the exact range it skips and resumes
at the tail; the internal cursor moves only after the announcement was delivered. The rows of a commit already given are
not given again when the staging expired (the feed remembers the last row it passed). A scan's watermarks are recomputed
at every call, through the delivery step, from the views the scan pinned (a deny of the same policy epoch that hides the
row one stood on moves it); a scan that let go of its pin answers from its last result until a deny touching its
projects is published, then with the retryable `stale`. The handles of segment files, of the sealed segments and of the WAL, are
held by leases of one read each; at most 16 of each are open per group, counted as open handles (not as entries of a
cache), a read that finds all of them leased is refused (retryable), and reclamation drains them. The wait for a raw
group cursor (`read_at_least`) and the per-series `ViewHandle` exist only in test builds (feature `testing`): a
production read is a scan or a feed. A scan's `ReadFence` (read-your-ACK) is answered in the terms of the scope: a cursor
is reached when the last commit the scope may read of the requested projects, no deny hiding it, is at or past it, never
from the commit count of the group, so a fence at another project's commit or beyond the group is not told apart from any
cursor the scope has not reached (both wait, then `stale`, or serve partially when allowed). Readiness is judged again on
the snapshot of the delivery step that admits the pins, so a deny or a publication in between cannot admit a scan below
its fence. A commit that made no row (an admission whose samples all collapsed, a replay) is not a cursor a fence can wait
for in Phase 1 (controller ruling R-26: `stale` until a later readable commit; Phase 3 satisfies it from the authenticated
own receipt, row `C05-11`). A feed is pull-only: the periodic call
that revalidates an unpolled feed within 5 s is the stream owner's duty (controller ruling R-25, row `C05-10`).

## Erasure by file generations (Task 1.8)

A deny hides rows at once; **physical erasure** replaces files, never rewrites an entry in place. A **file generation**
`f` (the first is 1) is a WAL, a metadata database and the sealed segments they start from. Its directories are `wal`
and `meta` for `f = 1` and `wal-<f>`, `meta-<f>` after; the generation root names `wal-<f>/frontier` and
`meta-<f>/meta.redb` as its mutable files, so one root commit moves the WAL, the database and the sealed files together.

An erasure runs in a quiet group (admission stopped, nothing in flight, the applied cut is the certified last entry
`L`, which covers every payload-bearing entry of the WAL, rejected payloads included). It seals the retained rows
(the window's rows and every sealed segment minus the rows the predicate removes) into new segment files, writes the
**snapshot**, creates the next WAL empty with its frontier seeded with `L`, the term of `L` and the hard state the old WAL
certified, builds the next database from the snapshot, commits the root by compare-and-swap against the live
generation (adding the new sealed files and the snapshot, removing the superseded ones) and installs it. Named steps:
`snapshot_sealed`, `generation_staged`, `root_committed`, `reclaimed`. A crash before the commit leaves the old generation
live (the next erasure discards what was staged); a crash after leaves the new one, the old files on disk.

### The snapshot (`gen-<n>/snapshot.spsn`, `SPSN`, version 1)

```text
  0  4  magic "SPSN"          4  4  format version, 1
  8 16  group                24  8  file generation it starts
 32  8  base index           40  8  base term (the entry the new WAL starts after)
 48 24  hard state at the cut (term, vote, commit)
 72  4  receipts   76  4  denies   80  4  tombstones   84  4  organization epochs   88  4  segments   92  4  zero
 96 ..  receipts, denies, tombstones, epochs (each key and value as the metadata store holds it, strictly ascending by the
        key's bytes), then the segments (strictly ascending by path): path length u16, the path, rows u64, first entry
        u64, last entry u64
 ..  4  CRC-32C of everything before it
```

It holds no record payload (every table value is identifiers, hashes and integers) and is one of the sealed files of
the generation (length and SHA-256 in the root). A decode checks every length and count against the bytes left, every
key and value with the metadata store's decoders, that every table is in the order above (an entry out of order or
repeated makes the file `corrupt`, as does a damaged checksum), and refuses a trailing byte; a file that decodes
encodes back to the same bytes.

### Open after an erasure, and the rebuild (ruling R-22)

An open at file generation above 1 loads the snapshot (the only sealed file of that name, of this group and file
generation, naming the WAL's base index and term) and refuses with `corrupt` when it is missing or does not match.
The metadata database is rebuilt, from the snapshot plus the certified WAL suffix, when it is damaged or older than the
WAL's base (nothing can replay what the WAL no longer holds); before anything is deleted the open checks the source
is complete (the WAL starts at index 0, or the snapshot's base is the WAL's base) and otherwise refuses with `corrupt`
and deletes nothing. A flipped commit-slot selector is not special-cased: observed on the simulator with the vendored
`redb`, after an erasure and up to four commits, the open found the database as written (redb's own repair
left the newest commit selected); with five commits redb reported the file as damaged (it shrank) and the open
rebuilt it from the snapshot. Receipts and cursors are identical on every path (`a_flipped_selector_after_an_erasure_...`).

### Reclamation, the guard and the residual report

The superseded files (every file of the domain's own listing that the live root does not need) are removed after the
readers of the replaced generation closed their handles (cancellable leases: a lease still out when the context ends
keeps its file) and only if the caller's `EraseGuard` does not veto the file; a veto or a lease keeps the bytes and the
report says why. The guard is consulted at the removal only: staging creates files and removes none. A view of a
replaced file generation reads no more (`stale`, by the era of the readers). `Engine::residual` lists every file of
every write domain by generation with its class, whether it is live and why a superseded one is held. The erase report
names what it cannot guarantee: freed blocks of removed files keep their content until reused and a backup taken before
the deletion holds the data (`O42-1`).

The readers of the replaced generation are **retired for good** when the new one is installed: from then on their file
tables open and lease nothing, whichever job (one queued on the read pool before the swap included) still holds them. The
check is made under the table's own mutex, the one every open and lease takes, so an open either began before (it is
listed in the held paths, counted in the handles, and a drain waits until it resolves) or is refused (`stale`). The engine
tracks the retired readers until they have released every handle and every open: a reclamation that fails (an unlink or a
sync, which latches the domain) leaves the tracked set as it was, and `ResidualReport::leased` reports it also when the
domain cannot be listed. The era of the files an answer was built from is checked in `handoff::deliver`, before the build
and again before the verification, so a page built from a superseded generation is never handed over (`stale`,
retryable). A manual cut asked for while an erasure holds the group is refused at the owner (retryable).

## In-memory log index and bounded retained WAL tail (Task 2.8, PR-7, rows `D7.1-23`, `D7.1-24`)

### `LogIndex`

`LogIndex` indexes the canonical certified log in memory across retained read-only WAL segments and the live WAL,
rebuilt on open from the certified prefix and maintained on every certified append, truncation and cut:

* `term_at(index)` answers in O(1) from compressed `TermRun`s without disk I/O for `first_index - 1..=last_index`,
  preserving `term(first_index - 1)` across cuts and compaction.
* `locator_of(index)` answers in O(1) for `first_index..=last_index`; replaced frames are discarded immediately on
  `Kind::Truncate` and holes are never admitted or served (`LogIndexError::Hole`).

### Retained WAL tail (`gen-<n>/retained.sprt`, `SPRT`, version 1)

At a WAL-rotating cut (`MetaSide::cut_retained_with_wal`, `Engine::cut_retained_now`), only `wal_generation` advances
(`wal-<w+1>/` starts empty at `(live_last_index, live_last_term, certified_hard_state)`, while `meta_generation` stays
unchanged so no metadata copy or snapshot write runs). No WAL entry is ever rewritten: superseded WAL segments covering
`retain_from = min(apply_cut, slowest_connected_voter_match + 1)` (clamped by `retain_cap`, default
`DEFAULT_RETAIN_CAP_SEGMENTS = 16` segments and `DEFAULT_RETAIN_CAP_BYTES = 256 MiB`, never dropping uncommitted entries
above `apply_cut`) stay read-only on disk and are adopted into the generation root's manifest (`GenerationRoot::adopt_sealed`)
on their first cut. Segments carried across subsequent cuts stay in `held.live` and are **not** re-read or rehashed on
the write path; R-2 incremental verification and the background pass re-verify every retained segment by its pinned
SHA-256 digest.

The canonical provenance of the retained tail lives in the sealed file `gen-<n>/retained.sprt`:

```text
  0  4  magic "SPRT"          4  4  format version, 1
  8 16  group                24  8  live_wal_generation
 32  8  retain_from          40  8  predecessor_term (= term(retain_from - 1))
 48  4  max_segments         52  8  max_bytes
 60  4  segment_count
 64 ..  per retained segment, in strictly ascending (wal_generation, segment) order:
        path_len u16, path (e.g. "wal/seg-00000000000000000000"),
        wal_generation u64, segment u64, unit u32,
        certified_len u64, certified_frontier_offset u64, certified_frontier_ordinal u64,
        certified_frontier_checksum u32, has_entries u8,
        first_index u64, first_term u64, last_index u64, last_term u64,
        predecessor_index u64, predecessor_term u64,
        trunc_count u32, truncations [u64; trunc_count],
        sha256 [32]
 ..  4  CRC-32C of everything before it
```

On open, `GroupStore::open` cross-checks every `RetainedSegmentMeta` bijectively against `generation.sealed` (`len` and
`sha256`), replays the retained segments in chronological order verifying every frame, truncation ancestry, segment and
ordinal contiguity, and strict contiguity into `(live_base_index, live_base_term)`, clamps `LogIndex` to `retain_from`,
and then recovers the live WAL seeded with that index (so a `Kind::Truncate` crossing the retained/live boundary
verifies cleanly). Any missing segment, hole, ordinal gap, mismatch or bit-rot fails closed (`Cause::Corrupt`).
Retained segments are removed from the manifest on the first cut when no connected voter needs them, when `retain_cap`
is exceeded, and unconditionally on erasure (because they hold payload bytes).

## Snapshot transfer and atomic receiver installation (Task 2.13, rows `D7.1-19`, `D7.1-26`, `D7.1-28`, `C05-5`)

### Raft `ConfState` sibling file (`gen-<n>/conf_state.spcs`, `SPCS`, version 1)

`GenerationSnapshot` (`gen-<n>/snapshot.spsn`, `SPSN` v1) keeps its Task 1.8 96-byte header unchanged. When a generation is installed from a replicated snapshot, the complete Raft `ConfState` is sealed alongside it in `gen-<n>/conf_state.spcs` within the same generation root commit:

```text
  0  4  magic "SPCS"          4  4  format version (u32; 1)
  8  1  auto_leave (0 or 1)   9  3  reserved (0, 0, 0)
 12 ..  four length-prefixed lists in order (voters, learners, voters_outgoing, learners_next):
          each list is `count u32` (<= 4096) followed by `count` unique nonzero little-endian `u64` IDs
 ..  4  CRC-32C of everything before it
```

`GroupStore::open` decodes `conf_state.spcs` when present in the live generation's sealed set (`OpenReport::conf_state`), and `MetaSide::erase` preserves `conf_state.spcs` across physical erasures (it carries only Raft node IDs and zero telemetry payloads).

### Off-owner snapshot pinning and derivation (`D7.1-28`)

`MetaSide::capture_snapshot_pin` briefly pins the applied cut `C <= self.applied`, an MVCC `MetaStore::snapshot()` at `C`, the live sealed segment paths covering `<= C`, any unsealed window rows `<= C`, and a `SnapshotPinGuard` tracked by `SnapshotPinTracker`. Any request for `C > self.applied` is refused (`SnapshotBuildError::BeyondCapturedCut`) with zero leaked pins. Once captured, the owner loop resumes accepting proposals, applies, cuts, and reads immediately; `CapturedCut::build_plan` reads and hashes the pinned segments, filters all metadata tables strictly to `<= C`, and produces a `PinnedSnapshotPlan` off-owner. Dropping the guard or plan (including on error or transfer cancellation) releases the pin immediately while leaving the owner's prior state untouched.

### Atomic single-tuple receiver installation (`D7.1-19`, `C05-5`)

`SnapshotReceiver` accepts validated `SPSC` v1 chunks (dropping foreign, stale, or mismatched-incarnation transfers) and stages the installation into a fresh receiver-local generation (`gen-<next>/`, `wal-<f>/`, `meta-<f>/`):

1. Verifies `present_tables_mask == REQUIRED_TABLES_MASK` (refusing any missing table, `D7.1-26`), non-empty `ConfState` containing the receiver's local Raft ID, and the SHA-256 digest of every received sealed segment (ruling R-2).
2. Builds the receiver's **own** sealed files, `snapshot.spsn`, `conf_state.spcs`, empty `wal-<f>/` seeded at `(cut, cut_term, hard_state)`, `meta-<f>/meta.redb` populated with the cut, receipts (with original deadlines), denies, tombstones, and org epochs, and syncs all staged files and parent directories before touching `CURRENT`. The receiver never adopts or copies the sender's `CURRENT`, manifest segments, or `root-<n>` (`C05-5`).
3. `MetaSide::commit_snapshot_install` publishes the complete recoverable tuple `{generation, WAL base index/term, raft frontier + hard state, complete ConfState, applied cut, published view}` via a single `GenerationRoot::commit` compare-and-swap on `CURRENT` (removing all superseded sealed paths in the same manifest segment). Raft `Ready` certification (and thus `MsgAppendResponse`) is permitted only after this CAS returns.
4. Named crash points (`SNAPSHOT_INSTALL_POINTS`, verified by `snap-install-kill` via `KillHarness` on Linux ext4): `chunk_received`, `staged`, `files_synced`, `dirs_synced`, `selected`, `acked`. A crash before `selected` recovers the whole old tuple; a crash at or after `selected` recovers the whole new tuple.

## Sealed page codecs and local compaction (Task 2.20, obligations `D7.3-2`, `D7.3-5`, `D7.3-10`)

### Native histogram record payload (`SPBE` v1 tag 4)

In `SPBE` v1 entries and `RowsV1` segment bodies, metric records accept payload tag `4` (`Value::Histogram(Box<NativeHistogram>)`) alongside tag `1` (`Float` exact IEEE-754 `u64` bits), tag `2` (`Count` 64-bit unsigned integer), and tag `3` (`Body` bytes for non-metric signals). A `NativeHistogram` preserves without precision narrowing: `flavor` (`0 = Integer`, `1 = Float`), `reset_hint` (`0 = Unknown`, `1 = Reset`, `2 = NotReset`, `3 = Gauge`), `stale` flag (`0` or `1`, kept strictly distinct from `sum_bits == STALE_NAN_BITS` `0x7ff0_0000_0000_0002`), `schema: i32` (including custom-bounds schema `-53`), `zero_threshold_bits: u64`, `sum_bits: u64`, `positive_spans` and `negative_spans` (`{offset: i32, length: u32}`), `custom_bounds_bits: Vec<u64>`, and flavor-specific counts (`Integer`: `count: u64`, `zero_count: u64`, `Delta(Vec<i64>)` or `Absolute(Vec<u64>)` buckets; `Float`: `count_bits: u64`, `zero_count_bits: u64`, `Vec<u64>` IEEE-754 bit patterns for positive and negative buckets).

### Sealed segment encodings (`SPSG` v1 header byte 42)

Header byte 42 of an `SPSG` v1 segment selects the body encoding:

* `1` (`ENCODING_ROWS_V1`): Phase 1 row-by-row framing (`{length, crc32c, body}`).
* `2` (`ENCODING_PAGES_V1`): Back-to-back `SPPG` v1 typed sealed pages without zstd compression (adaptively chunked by both `page_rows` and `DEFAULT_PAGE_BYTES = 4 MiB` so large log/replay/profile/histogram records never exceed `MAX_DECODED_PAGE_BYTES = 16 MiB`).
* `3` (`ENCODING_PAGES_ZSTD_V1`): Back-to-back `SPPG` v1 typed sealed pages (same adaptive chunking) with optional RFC 8878 zstd compression (`ZstdIfSmaller`: compressed when strictly smaller than the uncompressed typed payload, raw typed payload otherwise).

Segment header fields `first_index` and `last_index` record the exact minimum and maximum `entry_index` across all rows in the segment (preserving safe index-range pruning even when out-of-order samples appear).

### Typed sealed page envelope (`SPPG`, version 1)

Each page in an `ENCODING_PAGES_V1` or `ENCODING_PAGES_ZSTD_V1` segment is a 28-byte little-endian header followed by `payload_len` bytes:

```text
  0  4  magic "SPPG"
  4  1  version (1)
  5  1  flags: bit 0 = RFC 8878 zstd frame (0 = raw typed payload, 1 = zstd); bits 1..7 = 0
  6  1  signal kind code (0..10; must match segment header kind)
  7  1  reserved (0)
  8  4  row_count (u32, <= MAX_PAGE_ROWS = 65,536; default 1,024 rows/page)
 12  4  uncompressed_len (u32, <= MAX_DECODED_PAGE_BYTES = 16 MiB)
 16  4  payload_len (u32, exact byte length of payload following this 28-byte header)
 20  4  uncompressed_crc32c (CRC-32C of the uncompressed typed payload)
 24  4  wire_crc32c (CRC-32C of header bytes 0..24 concatenated with on-wire payload)
 28 ..  payload (payload_len bytes)
```

Every byte of the page header and on-wire payload is authenticated by `wire_crc32c` **before** zstd decompression, and the decompressed typed payload is independently verified against `uncompressed_len` and `uncompressed_crc32c`. When bit 0 of `flags` is set, decompression (`ruzstd` 0.9.1) validates the RFC 8878 frame header (magic `0xFD2FB528`, reserved bit 0, no external dictionary, sliding window `<= 16 MiB`, declared `Frame_Content_Size <= uncompressed_len`) before allocating any ring buffer, caps streaming output via `Read::take(uncompressed_len + 1)`, and requires frame completion with zero trailing bytes.

Inside the uncompressed typed payload:

* **Metadata columns:** `entry_indexes` (`u64`), `record_nos` (`u16` as `u64`), `admitted_ns` (`u64`), `retain_until_ns` (`u64`), and signed `time_ns` (`i64`) use overflow-safe modular (`wrapping_sub`/`wrapping_add` in `Z / 2^64 Z`) ZigZag + 64-value block bit-packing (selecting raw, delta, or delta-of-delta deterministically by smallest byte size, safe across `i64::MIN`/`i64::MAX` jumps and out-of-order negative deltas). `batches`, `sources`, and `owner_keys` use deterministic lexicographically sorted dictionaries with bit-packed indices (decoding enforces strict ascending order, bounded entry/byte caps checked against remaining input before allocation, `MAX_DICT_OUTPUT_BYTES = 16 MiB` total materialized byte cap against dictionary amplification bombs, and canonical non-overlong LEB128 varints).
* **Metric values (`Signal::Metric`):** 2-bit packed value tags (`0 = Float`, `1 = Count`, `2 = NativeHistogram`), followed by bit-exact IEEE-754 float bit patterns (bit-reversed XOR 64-value block bit-packing or raw 64-bit words, preserving every NaN payload, `-0.0` vs `+0.0`, subnormals, infinities, and `STALE_NAN_BITS`), 64-bit unsigned counter delta/bit-packed values (no `f64` narrowing above `2^53`), and typed `NativeHistogram` columns preserving flavor, schema, zero threshold, sum bits, reset hint, spans, custom bounds, bucket counts, and stale flag verbatim (enforcing `encoded_len <= MAX_BODY` per histogram and aggregate `<= 16 MiB` before allocating per-histogram bucket vectors).
* **Non-metric bodies (all other 9 signals):** deterministically selects raw length-prefixed bodies or dictionary-coded bodies by smallest byte length.

Measured release-mode compression ratios and throughput (`1,024` rows/page, Linux x86_64 single core, `ruzstd` 0.9.1 `CompressionLevel::Fastest`): metrics `19.80x` (`PagesV1`) / `41.20x` (`PagesZstdV1`, 471.9 MiB/s encode, 573.1 MiB/s decode); native histograms `12.90x` / `109.96x` (461.5 MiB/s encode, 371.7 MiB/s decode); structured JSON logs `1.73x` / `16.86x` (130.3 MiB/s encode, 275.4 MiB/s decode); replay chunks `1.36x` / `9.78x` (107.6 MiB/s encode, 227.5 MiB/s decode). Full table in `docs/support/rust-dependencies.md`.

### Local compaction generation semantics (`compact.rs`)

Local compaction merges sealed segments of a single voter into a new node-local generation without any leader term or quorum read (`C05-5`):

1. **Deterministic merge (`D7.3-5`):** Deduplicates **only** by replication identity `(entry_index, record_no)` and batch identity `(source_id, batch_id, record_no)` (`D6-5`, failing closed with `Cause::Corrupt` if identical identities carry divergent bit-exact record bytes; distinct sources sharing a `batch_id` remain distinct). Legitimate duplicate logs with distinct record identities, out-of-order samples, counter resets, native histogram flavors/resets/stale flags, and replay dependency checkpoints are preserved verbatim. Output rows are canonically ordered by `(owner_key, time_ns, entry_index, record_no, batch_id)` so every compaction schedule produces identical logical rows and identical compacted segment bytes.
2. **Two-phase non-blocking execution (`D7.3-10`):** Phase 1 (`plan_compaction` + `build_compaction_off_owner`) snapshots the immutable `View` and published `DenySet`, reads input segments through the bounded positional-reader lease table outside the domain disk mutex (ruling R-21), merges, and encodes pages completely off the owner loop without pausing admission or holding `slot.meta`. Phase 2 (`MetaSide::publish_compaction`) verifies `era` and all input paths are still live (returning `Superseded` if a concurrent erasure or compaction replaced them), re-filters against the latest `ApplyState` deny set so compaction never stages an erased byte, discards any unpublished staging directories from an earlier crash, stages and reads back the compacted segments (`O110-15`, crash point `compact_staged`), commits via a single `GenerationRoot::commit` CAS preserving the WAL, metadata database (and all Task 2.18 metadata tables), sealed cut, uncompacted segments, snapshots, `conf_state.spcs`, and `retained.sprt` (crash point `compact_committed`), and atomically swaps the segments into the live `View` while keeping `era` unchanged (`compact_view_published`).
3. **Crash atomicity and deferred reclamation:** A crash at any disk operation leaves either the intact old generation or the intact new generation. Superseded segment files are tracked by `Weak<Segment>` references on the current `era` and unlinked (with directory fsync) only after all active pinned scans drop their `Arc<Segment>`, idle read handles close, and `EraseGuard` permits removal.
