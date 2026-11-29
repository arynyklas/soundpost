<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Owned storage format v1

Fresh on-disk format, version 1, of the Rust build (decision D109: no data compatibility with the Go build, no import
tool, no mixed cluster). The Go build's document of its own format stays on the `go-reference` branch.

This document grows with the storage tasks of Phase 1. It specifies, today, the per-group write-ahead log: its frames,
its frontier file, the rule by which a log is proven on open, and the assumption about the device on which that rule
rests. Task 1.5 extends it with the metadata store, the sealed segments, the generation root and the applied cut.

All integers are little-endian. Authority: the plan's Global Constraints "Durability" and "Format baseline", design
§7.1, controller rulings R-1 and R-13 to R-15, and the TLA+ model `models/wal/WalApplyAck.tla` (schedules
`models/schedules/tail_as_torn.json` and `reach_live_certify_then_damage.json`, replayed against the code).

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
 4  1  kind: 1 = Entry, 2 = HardState
 5  3  reserved, zero
 8  4  checksum: CRC-32C (Castagnoli, as iSCSI, RFC 3720) over the header, this field read as zero, then the payload
12  4  length of the payload in bytes, at most 16 MiB
16  8  group
24  8  generation
32  8  segment number
40  8  offset of the frame in the segment
48  8  index  (Entry: the entry's index. HardState: the index of the last entry before it, the base if none)
56  8  term   (likewise)
64  8  ordinal: the number of frames before this one in the log, from 0
72  .. payload, then zero padding up to a multiple of the frame alignment
```

The checksum covers group, generation, segment, offset, index, term, kind, length and the bytes, and the header repeats
the position: a valid frame found at another offset, segment, generation or group is rejected as a frame of another
position, not read as a frame of its new place. A length above 16 MiB is refused from the header alone, before anything is
allocated or read for it; so is a length that does not fit in the file. The padding is not covered by the checksum
but must be zero, so that a change of any byte of a frame is detected. A HardState payload is three words: term, vote,
commit. Entry indexes are contiguous from `base index + 1`; a HardState frame carries the index and term of the entry
before it.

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
   contiguous offsets and segments, ordinals counting up from 0 without a gap, indexes one after the other, hard-state
   frames at the last entry; the last frame must be the one the slot describes, and the last hard-state frame must
   equal the slot's hard state. Any failure inside the proven prefix is corruption, never a torn tail (controller
   ruling R-1).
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

## Not yet specified

The metadata store, the sealed segments and pages, the generation root, the applied cut and the receipts are specified
by the tasks that land them (Task 1.5 and later).
