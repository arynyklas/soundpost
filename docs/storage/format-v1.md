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
64  .. payload, then zero padding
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
offset 0       header: one atomic write unit, written once at creation and never again
offset 4096    slot 0: one atomic write unit
offset 8192    slot 1: one atomic write unit
```

Every record is 128 bytes followed by zero padding to `U`; the CRC-32C of its first 124 bytes is at bytes 124 to 128;
a record with a bad checksum or a non-zero padding byte is corrupt. The slots sit one 4 KiB region apart whatever `U`
is, so that two slots never share a physical sector (a read-modify-write of one cannot tear the other on a device whose
logical block is smaller than its physical block).

Header: magic `SPWH`, version 1, `U`, group, generation, base index, base term, the hard state at the cut.

Slot: magic `SPWS`, its slot number, a flag that a frame is certified, `seq`, group, generation, base index, base
term, and, when a frame is certified, the last certified frame `{segment, offset, index, term, frame checksum, payload
length}`, and the certified hard state `{term, vote, commit}`.

Slot `s` holds the sequences congruent to `s` modulo 2. Creation writes sequence 0 to slot 0 and sequence 1 to slot 1,
both with no frame certified, and syncs the file and its directory entry. A frontier with sequence `n` goes to slot
`n mod 2`, so the slot written is never the one holding the last certified record.

### The atomic write unit

**Assumption.** A write of exactly `U` bytes at an offset that is a multiple of `U` is atomic on the device: after
power loss the sector holds all of the old bytes or all of the new bytes, never a mix. The frontier rests on it: a slot is
one such write. `U` is the device's logical block size, **probed at creation** and **recorded in the frontier header**.

* **Probe.** `DurableDisk::atomic_write_unit` of `sp-durablefs`: on Linux, the logical block size of the block device of
  the file system, read from sysfs (`/sys/dev/block/<major>:<minor>/queue/logical_block_size`, the whole disk's queue
  for a partition). When it cannot be determined (an anonymous device such as tmpfs or an overlay, a container without
  `/sys`) the answer is the fallback 4096, the largest unit a WAL accepts. The simulator answers its sector size.
* **Refusal.** Creation refuses a device whose unit is above 4096 (`UnitTooLarge`) or not a power of two of at least
  512 (`UnitInvalid`), and creates nothing.
* **Open.** The recorded `U` is what the file is read with. An open on a device that now reports a larger unit than the
  one recorded refuses (`UnitChanged`), changing nothing: its slots would no longer be one atomic write. A smaller or
  equal reported unit is accepted.
* **Fail-closed consequence.** If a device tears a slot despite its reported unit, the slot fails its checksum and
  recovery refuses service (`Corrupt`): it never rolls back to the other slot, never ignores the failing slot and never
  serves an older state. The refusal is safe; it is not a repair.
* **Drills that check it.** The simulator tears sectors on demand (`DiskConfig::tear_within_sector`), and the tests
  `a_corrupt_frontier_slot_refuses_service_and_never_rolls_back` and
  `every_certified_frame_survives_a_crash_at_any_operation` assert the refusal. The hardware is qualified by the
  Phase 8 power-cut drill (sysrq and hypervisor power cuts on the supported file systems and devices, with a WAL
  under load and a check on every reopen); until that drill passes for a device and file system, the assumption is
  stated, not proven, for them.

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

1. The header and **both** slots must validate: checksum, zero padding, slot number, group, generation, base equal to
   the header's, sequence belonging to the slot, and the two sequences exactly one apart. A slot that fails is media
   corruption, not a torn update: the store refuses service. There is no fallback to the other slot.
2. The slot with the higher sequence is the proven prefix.
3. Every frame from the start of the log to the frame the slot names must validate: checksum, zero padding, position,
   contiguous offsets and segments, indexes one after the other, hard-state frames at the last entry; the last frame must
   be the one the slot describes, and the last hard-state frame must equal the slot's hard state. Any failure inside the
   proven prefix is corruption, never a torn tail (controller ruling R-1).
4. Everything beyond the proven prefix was never certified and nothing released depended on it: the tail of the segment
   holding the last certified frame is cut off, synced, and every later segment is removed and the directory synced
   (even a complete frame with a bad checksum, or a good one). The result names the proven prefix and the truncated
   ranges.

The proven prefix may be longer than any live sync reported: a frontier write whose sync failed, or never returned,
may have landed, and recovery then proves the longer prefix (it is a recovery proof, the model's `rp`, not a live
sync). That is sound because a frontier is written only after the frames and directory entries it names are durable.

### Reading a frame

A reader holds a locator `{group, generation, segment, offset, index, term}` and reads the frame with its own file
handle, off the owner loop: it verifies the checksum, the zero padding and that the frame was written at exactly that
position, and that the index and term are the locator's.

## Not yet specified

The metadata store, the sealed segments and pages, the generation root, the applied cut and the receipts are specified
by the tasks that land them (Task 1.5 and later).
