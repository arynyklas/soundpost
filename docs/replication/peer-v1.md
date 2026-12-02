<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Peer Wire Format and Replicated Entry Limits (v1)

Fresh peer and replicated-entry specification, version 1, for the Rust build (decision D109: no mixed Go/Rust cluster, no wire compatibility with the Go build). Authority: design §6 and §7.1, contracts C03 and C12, decisions D110 and D112, controller rulings R-41 (PR-12), obligations `D6-17`, `D6-18`, `O110-20` and `O110-21`.

This document specifies the replicated data-group entry kinds, the exact mathematical derivation of `MAX_ENTRY` and its derived Raft and transport limits (Task 2.9). The peer transport handshake, mTLS authentication, framing and flow control sections are completed in Task 2.12, and snapshot transfer chunks in Task 2.13.

All integers are little-endian unless noted otherwise.

## 1. Replicated Data-Group Entry Kinds

Every Raft entry payload committed to a data group's WAL begins with a four-byte ASCII magic and a `u16` format version (`1`). Three entry kinds exist:

### 1.1 Batch (`SPBE`, version 1)

Carries one single-slot `NormalizedBatch`, its durable quota-reservation consumption fields (`QuotaConsumption`), and its pinned **erasure probe** in a fixed **232-byte header** (`BATCH_HEADER_LEN = 232`):

```text
Offset  Len  Field
  0      4   magic "SPBE"
  4      2   version (1)
  6      2   route slot (0..64)
  8     16   org (nonzero 128-bit ID)
 24     16   project (nonzero 128-bit ID)
 40     16   source (nonzero 128-bit ID)
 56     16   producer (nonzero 128-bit ID)
 72     16   batch (nonzero 128-bit ID)
 88     32   canonical hash of the received JSON input (SHA-256, R-12)
120      8   policy_epoch (admission policy epoch)
128     32   policy_hash
160      1   source_class
161      1   reserved (must be 0)
162      2   signals bitmask (u16; bit i = 1 << Signal::code(), bits 10..16 must be 0)
164      8   min_time_ns (i64; minimum record time_ns; 0 when record_count == 0)
172      8   max_time_ns (i64; maximum record time_ns; 0 when record_count == 0)
180     16   consumption.reservation_id (nonzero 128-bit ID)
196      8   consumption.admitted_bytes (u64)
204      8   consumption.new_series_count (u64)
212      8   admitted_ns (u64)
220      8   dedup_until_ns (u64)
228      4   record_count (u32, 0..=512)
232     ..   records[0..record_count]
```

Each record encodes as:

```text
  kind (1) | owner_key_len (4) | owner_key (K_i bytes)
  | time_ns (8, i64) | admitted_ns (8, u64) | retain_until_ns (8, u64)
  | payload_tag (1: 1 = float bits, 2 = counter, 3 = body)
  | payload:
      tag 1 or 2: 8 bytes (u64 bits or counter)
      tag 3:      body_len (4) | body (B_i bytes)
```

**Quota consumption validation (`D6-18`).** `consumption` replaces the Phase 1 opaque 16-byte token with `{reservation_id, admitted_bytes, new_series_count}`:

- Structurally, `decode_batch` verifies nonzero `reservation_id` and exact wire framing.
- Semantically, ordered apply (`ApplyState::run`) validates:
  1. `consumption.admitted_bytes` equals the batch's canonical admitted bytes $\sum_i (K_i + P_i)$, where $P_i = 16$ for metric samples and $P_i = B_i$ for body records;
  2. `consumption.new_series_count` does not exceed the number of distinct metric series (`owner_key`s among `Signal::Metric` records) in the batch;
  3. `consumption.new_series_count` is at least the number of unseen canonical metric series introduced by the batch at its position in log order; and
  4. `consumption.reservation_id` is not under a committed `CancelFence` ordered before the batch.

A consumption mismatch is an **ordered durable rejection** (`AppliedRejected`, non-retryable, `OutcomeKind::InvalidBatch` or `OutcomeKind::Denied`), never WAL corruption.

### 1.2 Deny Fence and Barrier (`SPDN`, version 1)

Carries a capability-authorized deny fence / barrier (64-byte fixed header followed by 1..=64 predicates; maximum encoded size `64 + 64 * 34 = 2,240` bytes). Layout is defined in `docs/storage/format-v1.md` ("The deny fence entry").

### 1.3 Reservation Cancellation Fence (`SPCF`, version 1)

Fixed **24-byte** entry (`CANCEL_FENCE_LEN = 24`) ordering cancellation of a quota reservation in the data-group log (`C12-2`, `C12-14`, `D6-18`):

```text
Offset  Len  Field
  0      4   magic "SPCF"
  4      2   version (1)
  6      2   reserved (must be 0)
  8     16   reservation ID (nonzero 128-bit ID)
```

Ordered apply records the reservation as cancelled so any subsequent `Batch` carrying the same `reservation_id` is durably rejected (`AppliedRejected`, `OutcomeKind::Denied`).

## 2. Pinned Erasure Probe (`D6-18`, `O110-20`, `O110-21`)

Every `SPBE` entry pins its erasure probe in its fixed 232-byte header:

- `org`, `project`, `source`
- `signals` (10-bit `SignalMask` covering every `Signal` present in `records`)
- `min_time_ns`, `max_time_ns` (exact minimum and maximum record observation times)
- `policy_epoch` (admission policy epoch) and `record_count`

`decode_probe(bytes)` inspects **only the fixed header** (`232` bytes for `SPBE`, `64` bytes for `SPDN`, `24` bytes for `SPCF`) without reading or decoding any record or predicate bytes. `decode_batch` cross-checks that `(signals, min_time_ns, max_time_ns)` in the header equals the exact summary of the decoded records, failing closed with `Cause::Corrupt` on any discrepancy so a forged header can never hide matching records.

### Phase 2 vs. Phase 5 Deletion Modes (D112 PR-12)

The pinned erasure probe evaluates the three Phase 2 deletion modes (`EntryProbe::may_match`):

| Mode | Probe decision for `Batch` | Probe decision for `Fence` / `CancelFence` |
|---|---|---|
| `retire_org(org)` | `probe.org == org` | `false` |
| `retire_project(org, project)` | `probe.org == org && probe.project == project` | `false` |
| `historical_range(org, project, signal, [start, end))` | `probe.org == org && probe.project == project && probe.record_count > 0 && probe.signals.contains(signal) && probe.min_time_ns < end && probe.max_time_ns >= start` | `false` |
| `entity(org, project, Replay \| Profile \| Artifact, entity_id)` | **Refused** with typed non-retryable `Cause::Unsupported` (Phase 5, row `O110-20`) | **Refused** with typed non-retryable `Cause::Unsupported` |

Soundness invariant (`D6-18`): for every Phase 2 mode, if any record in the entry matches the predicate, `may_match` is guaranteed to return `Ok(true)`. `Fence` and `CancelFence` entries hold no telemetry record payloads and never match a Phase 2 deletion predicate.

## 3. Exact Derivation of `MAX_ENTRY` and Derived Limits

`MAX_ENTRY` is derived mathematically from design §6 and the exact `SPBE` v1 binary layout (`crates/sp-storage/src/entry.rs`), never guessed.

### 3.1 Input Bounds (Design §6 and `sp-model`)

- Maximum records per batch: `MAX_RECORDS = 512`
- Maximum body per record: `MAX_BODY = 256 KiB = 262,144` bytes
- Maximum owner key per record: `MAX_OWNER_KEY = 64 KiB = 65,536` bytes
- Maximum aggregate canonical batch payload (rendered log lines, bodies, sample weights, and owner keys combined): `MAX_BATCH_BYTES = 4 MiB = 4,194,304` bytes
  - Canonical contribution per record: $C_i = K_i + 16$ for metric samples, $C_i = K_i + B_i$ for body records, subject to $\sum_{i=1}^{N} C_i \le 4\,194\,304$.

### 3.2 Exact Maximum Encoded Entry Size (`MAX_BATCH_ENTRY_LEN`)

1. Fixed `SPBE` v1 header (including the 32-byte `QuotaConsumption` reservation fields and 18-byte pinned probe summary):
   $$\text{BATCH\_HEADER\_LEN} = 232 \text{ bytes}$$
2. Per-record binary framing overhead beyond $C_i$:
   - Body record: `kind(1) + key_len(4) + K_i + time(8) + admitted(8) + retain(8) + tag(1) + body_len(4) + B_i = 34 + C_i` → overhead $= 34$ bytes.
   - Sample record: `kind(1) + key_len(4) + K_i + time(8) + admitted(8) + retain(8) + tag(1) + value(8) = 38 + K_i = 22 + C_i` → overhead $= 22$ bytes.
   - Worst-case per-record overhead: $\text{RECORD\_FRAME\_OVERHEAD} = \max(34, 22) = 34$ bytes.
3. Exact tight supremum over all valid `NormalizedBatch` instances:
   $$\text{MAX\_BATCH\_ENTRY\_LEN} = 232 + 4\,194\,304 + 512 \times 34 = 4\,211\,944 \text{ bytes}$$
   Achieved exactly by 512 body records with $K_i + B_i = 8\,192$ bytes each ($512 \times 8\,192 = 4\,194\,304$).
4. Other entry kinds are strictly smaller: `Fence` $\le 2\,240$ bytes, `CancelFence` $= 24$ bytes.

### 3.3 `MAX_ENTRY` and Derived Raft / Transport Constants

Rounding `MAX_BATCH_ENTRY_LEN` up to a 4 KiB page boundary yields `MAX_ENTRY` with 2,840 bytes of page-alignment headroom (so the largest legal normalized batch encodes strictly below `MAX_ENTRY`), while remaining far below the WAL frame limit `MAX_PAYLOAD = 16 MiB`:

| Constant | Formula | Value (bytes) | Role |
|---|---|---|---|
| `MAX_BATCH_ENTRY_LEN` | `232 + 4_194_304 + 512 * 34` | `4,211,944` | Exact tight maximum of any legal `SPBE` v1 batch |
| `MAX_ENTRY` | `ceil_4k(MAX_BATCH_ENTRY_LEN)` | `4,214,784` (`4 MiB + 20 KiB`) | Hard proposal & entry decode ceiling (`TooLarge`, non-retryable above this) |
| `RAFT_MAX_SIZE_PER_MSG` | `MAX_ENTRY` | `4,214,784` | `raft::Config::max_size_per_msg` (a single maximal entry always fits in one `MsgAppend`; smaller entries pack up to `MAX_ENTRY`) |
| `RAFT_MAX_UNCOMMITTED_SIZE` | `4 * MAX_ENTRY` | `16,859,136` | `raft::Config::max_uncommitted_size` ($\ge 1$ maximal entry; pipelines up to 4 maximal entries) |
| `RAFT_MAX_COMMITTED_SIZE_PER_READY` | `4 * MAX_ENTRY` | `16,859,136` | `raft::Config::max_committed_size_per_ready` ($\ge 1$ maximal entry) |
| `PEER_FRAME_HEADER_LEN` | fixed v1 peer frame header | `32` | `version(2) + kind(1) + flags(1) + group(16) + length(4) + crc32c(4) + reserved(4)` |
| `PEER_MSG_OVERHEAD` | `(MAX_ENTRY / 2) + 4_096` | `2,111,488` | Proven protobuf / call envelope headroom: every `eraftpb::Entry` carries at least `term` and `index` ($\ge 4$ B), so repeated `Message.entries` framing adds at most $2/4 = 50\%$ of `RAFT_MAX_SIZE_PER_MSG` (even for empty election no-op entries), plus 4 KiB for scalar/call headers |
| `MAX_PEER_MESSAGE_LEN` | `MAX_ENTRY + PEER_MSG_OVERHEAD` | `6,326,272` | Hard peer message ceiling enforced before allocation or decode (`TooLarge`, non-retryable) |
| `MAX_TRANSPORT_FRAME_LEN` | `PEER_FRAME_HEADER_LEN + MAX_PEER_MESSAGE_LEN` | `6,326,304` | Maximum total peer frame size on the wire (strictly `< WAL MAX_PAYLOAD = 16,777,216`) |

### 3.4 Refusal Rules

1. **Before `propose`:** `Engine::append`, `GroupRt::propose_entry`, and the Raft proposal adapter check `encoded_batch_len(batch) <= MAX_ENTRY` (and `payload.len() <= MAX_ENTRY` / `check_entry_bound`) **before** allocating, encoding, or writing to the WAL. An oversized command is refused immediately as `Outcome::NotCommitted(Cause::TooLarge)` (non-retryable).
2. **Before decode:** All entry decoders (`decode_entry`, `decode_batch`, `decode_cancel_fence`, `decode_fence`, `decode_probe`) check `len <= MAX_ENTRY` before decoding, and the peer transport (Task 2.12) checks `frame.length <= MAX_PEER_MESSAGE_LEN` (`check_peer_message_bound`) before allocating any buffer or decoding any message.
3. **Never split:** One-slot atomic admission is never split across multiple entries (`D6-17`).
