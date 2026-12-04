<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Peer Wire Format and Replicated Entry Limits (v1)

Fresh peer and replicated-entry specification, version 1, for the Rust build (decision D109: no mixed Go/Rust cluster, no wire compatibility with the Go build). Authority: design §6 and §7.1, contracts C03 and C12, decisions D110 and D112, controller rulings R-41 (PR-12), obligations `D6-17`, `D6-18`, `O110-20` and `O110-21`.

This document specifies the replicated data-group entry kinds, the exact mathematical derivation of `MAX_ENTRY` and its derived Raft and transport limits (Task 2.9), the mutual-TLS peer transport authentication, handshake, framing, and per-peer flow control contract (Task 2.12), the snapshot transfer token, chunk framing, manifest payload, sender target authorization, and atomic receiver install contract (Task 2.13), and the member identity, handshake admission, joint membership, placement, and node-local layout guard rules (Task 2.14).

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

## 4. Mutual-TLS 1.3 Authentication and Role-Bound Endpoints (`D3-3`)

Internal peer RPC runs exclusively over **TLS 1.3 mutual TLS** (`rustls` with the D111-selected `ring` crypto provider; no TLS 1.2 fallback, no unauthenticated plaintext mode).

### 4.1 Certificate Identity Format (SPIFFE SAN URI)

Every server node presents an X.509 v3 leaf certificate issued by the installation CA carrying:

- `basicConstraints`: `CA=false` (critical), `keyUsage`: `digitalSignature` (critical), `extKeyUsage`: `serverAuth` and `clientAuth`;
- `subjectAltName`: **exactly one** Soundpost SPIFFE URI of the canonical form:
  ```text
  spiffe://soundpost.internal/inst/<installation>/role/<role>/node/<node_id>
  ```
  where:
  - `<installation>` is 1..=64 ASCII alphanumeric / `-` / `_` characters identifying the installation;
  - `<role>` is one of `peer`, `ingest`, `query`, `control`, `agent`;
  - `<node_id>` is a canonical nonzero decimal `u64` (no leading zeros).

Zero or multiple `spiffe://soundpost.internal/` SAN URIs are rejected fail-closed (`MissingIdentitySan` / `AmbiguousIdentitySan`). Extraction uses an owned, zero-unsafe, fuzzed strict-DER X.509 reader (`crates/sp-replica/src/net/x509.rs`) enforcing canonical DER lengths and zero trailing bytes.

### 4.2 Pre-Frame Verification Invariant

Verification runs **inside the TLS 1.3 handshake** (`PeerClientVerifier` / `PeerServerVerifier`) before any application byte or wire frame is read or decoded:

1. `rustls-webpki` + `ring` verifies the certificate chain against the installation CA root store, signature validity, and `notBefore`..`notAfter` validity window (rejecting foreign CAs and expired certificates).
2. `x509::extract_peer_identity` extracts `(installation, role, node_id)` directly from the verified leaf certificate — never from sender-supplied handshake or message fields.
3. The verifier rejects any connection whose `installation` differs from this installation, whose `role` differs from the endpoint's bound expected role (a `peer` certificate is refused on any non-peer endpoint and the reverse), or whose `node_id` is absent from the authorized membership set.

## 5. Handshake v1 (`SPPH`, 32 bytes)

Immediately after mTLS completes, the initiator sends a fixed **32-byte** handshake record and the acceptor replies with its own 32-byte handshake record:

```text
Offset  Len  Field
  0      4   magic "SPPH"
  4      2   format_version (u16; must be 1)
  6      2   layout_version (u16; must be 1)
  8      8   node_id (u64, nonzero; MUST equal verified certificate node_id)
 16      8   incarnation (u64, nonzero)
 24      1   role (u8: 1=Peer, 2=Ingest, 3=Query, 4=Control, 5=Agent; MUST equal verified certificate role)
 25      1   lane (u8: 0=Control, 1=Snapshot)
 26      2   reserved (u16; must be 0)
 28      4   crc32c (u32, Castagnoli RFC 3720 over bytes 0..28)
```

Refusal rules (all enforced before any wire frame is decoded):

- Any length other than 32 bytes, bad magic, CRC-32C mismatch, nonzero reserved bytes, unknown role or lane, or zero `node_id`/`incarnation` closes the connection immediately.
- Any `format_version != 1` (`UnsupportedFormatVersion`) or `layout_version != 1` (`UnsupportedLayoutVersion`) is refused immediately.
- Any disagreement between `(handshake.node_id, handshake.role)` and the verified TLS certificate's `(cert.node_id, cert.role)` is refused immediately (`IdentityMismatch`).

## 6. Wire Frame v1 (32-byte Header + Payload)

Every message after the handshake travels as a length-delimited, CRC-32C-verified frame:

```text
Offset  Len  Field
  0      2   version (u16; must be 1)
  2      1   kind (u8: 1=Raft, 2=SnapshotChunk, 3=LeaderCall, 4=LeaderReply, 5=Ping)
  3      1   flags (u8: bit 0 = FLAG_URGENT; bits 1..8 must be 0)
  4     16   group (u128; 64-bit group IDs zero-extended in low 8 bytes)
 20      4   length (u32; must be <= MAX_PEER_MESSAGE_LEN = 6,326,272)
 24      4   crc32c (u32; over header[0..24] || 0u32 || header[28..32] || payload)
 28      4   reserved (u32; must be 0)
 32     ..   payload (length bytes)
```

- Receivers read and validate the 32-byte header via `decode_frame_header` **before** allocating any payload buffer. Any `length > MAX_PEER_MESSAGE_LEN`, unsupported version, unknown kind, undefined flag bit, or nonzero reserved field closes the connection with zero payload allocation and zero decoded frames.
- For `FrameKind::Raft`, `decode_raft_message` additionally checks `payload.len() <= MAX_PEER_MESSAGE_LEN` before protobuf decoding and verifies every `Entry.data.len() <= MAX_ENTRY` (`4,214,784` bytes).
- Every wire decoder (`decode_handshake`, `decode_frame_header`, `decode_frame`, `decode_raft_message`, `extract_peer_identity`) returns typed `Err` on malformed input and never panics (covered by `fuzz/fuzz_targets/{peer_wire,peer_x509}.rs`).

## 7. Two-Lane Flow Control, Priority Scheduling, and Isolation (`I-rep-4`, `I-rep-6`, `I-rep-7`)

Both the simulated transport (`SimPeerNetwork`, `SimNet` adapter) and the production tokio shell (`PeerTransport`) implement `trait PeerNet` over the same sans-IO `PeerScheduler` and `InboundDispatcher` (`crates/sp-replica/src/net/flow.rs`):

1. **Two independent mTLS lanes per peer (`I-rep-4`):** `ChannelLane::Control` carries `Raft`, `LeaderCall`, `LeaderReply`, and `Ping`; `ChannelLane::Snapshot` carries `SnapshotChunk` on its own TCP+mTLS stream with a dedicated sub-quota (`max_snapshot_queued_bytes`, `max_snapshot_queued_msgs`) strictly below the peer's total cap so snapshot saturation never blocks or evicts heartbeats or votes.
2. **Per-peer bounded flow control (`I-rep-4`, `I-rep-7`):** Every peer tracks `queued_bytes`, `queued_msgs`, `inflight_bytes`, and `inflight_msgs` across all groups, enforcing `queued + inflight <= max_total`. Overflow immediately returns `SendStatus::Unreachable(QueueFull)` and emits a `NetNotice::Unreachable` to `ReplicaCore` without growing past its bound. `shutdown()` marks the scheduler closed and wakes all blocked `send_or_wait` waiters so close never hangs.
3. **Per-group isolation (`I-rep-6`):** Outbound scheduling uses per-group fair round-robin queues with per-group caps (`max_group_queued_bytes`, `max_group_queued_msgs`), and inbound delivery dispatches non-blockingly into per-group bounded mailboxes (`InboundDispatcher`). A stalled receiving handler or noisy append stream on one group delays or drops only that group's frames — never other groups' heartbeats or votes on the same peer connection.
4. **Heartbeat supersession and read-fence priority (`I-rep-6`):**
   - `MsgHeartbeat` with empty `context` (`IdleHeartbeat`) supersedes any older queued idle heartbeat for the same `(peer, group)` in-place without growing the queue.
   - `MsgHeartbeat` with non-empty `context` (`ReadFenceHeartbeat`), votes, pre-votes, heartbeat responses, and `Ping` carry `Priority::Urgent`: they are never superseded by idle heartbeats and flush immediately with zero idle-batching-window delay.
5. **Safe contiguous append merging and duplicate suppression (`I-rep-7`):** Consecutive queued `MsgAppend` frames for the same `(peer, group)` are merged only when they share `(from, to, term)`, have strictly contiguous entry indices (`next.index == prev_last.index`, `next.log_term == prev_last.term`, `next.entries[0].index == prev_last.index + 1`), keep a nondecreasing commit frontier (`max(prev.commit, next.commit)`), and fit within `max_frame_payload <= MAX_PEER_MESSAGE_LEN` and peer byte caps. Exact repeated appends are suppressed while preserving `max(commit)`.
6. **Seeded reconnect backoff:** Disconnected outbound lanes back off exponentially with jitter drawn from a seeded `sp_sim::SimRng` (`ReconnectBackoff`), resetting on successful handshake.

## 8. Snapshot Transfer Token, Chunk Framing, Authorization, and Install (`D7.1-19`, `D7.1-25`–`D7.1-28`, `C05-5`)

Snapshots separate the compact Raft control-lane token from bulk sealed-segment streaming on `ChannelLane::Snapshot` so consensus heartbeats, votes, and ticks are never delayed by snapshot traffic.

### 8.1 Compact Transfer Token (`SPTK`, version 1, 132 bytes)

Carried inside `eraftpb::Snapshot.data` once an off-owner pinned snapshot plan is ready (`Storage::snapshot` returns `SnapshotTemporarilyUnavailable` until `Event::SnapshotPlanReady` supplies the peer's token; `Event::SnapshotStatus` calls `report_snapshot` and releases the transfer slot):

```text
Offset  Len  Field
  0      4   magic "SPTK"
  4      2   version (u16; must be 1)
  6      2   reserved (u16; must be 0)
  8     16   group (nonzero 128-bit ID)
 24      8   cut (u64; applied cut index covered by the snapshot)
 32      8   cut_term (u64; Raft term of `cut`)
 40      8   term (u64; sender Raft term when transfer started)
 48     32   digest (SHA-256 over the canonical `SPSM` v1 manifest bytes)
 80      8   transfer_id (u64; nonzero sender-local transfer identifier)
 88      4   total_chunks (u32; >= 1)
 92      8   total_bytes (u64)
100      8   sender_id (u64; nonzero)
108      8   target_id (u64; nonzero)
116      8   target_incarnation (u64; nonzero)
124      2   format_version (u16; must equal PEER_WIRE_VERSION_V1 = 1)
126      2   layout_version (u16; must equal PEER_LAYOUT_VERSION_V1 = 1)
128      4   crc32c (u32; Castagnoli RFC 3720 over bytes 0..128)
```

### 8.2 Out-of-Band Snapshot Chunk (`SPSC`, version 1)

Streamed inside `FrameKind::SnapshotChunk` on `ChannelLane::Snapshot`. Every chunk binds the transfer identity `{group, cut, term, digest, id}` plus `target_incarnation` in a fixed **112-byte** header and carries its own trailing CRC-32C:

```text
Offset  Len  Field
  0      4   magic "SPSC"
  4      2   version (u16; must be 1)
  6      1   kind (u8: 1=Manifest, 2=SegmentData)
  7      1   reserved (must be 0)
  8     16   group (nonzero 128-bit ID)
 24      8   cut (u64)
 32      8   term (u64)
 40     32   digest (SHA-256)
 72      8   transfer_id (u64; nonzero)
 80      8   target_incarnation (u64; nonzero)
 88      4   chunk_index (u32; 0..total_chunks)
 92      4   total_chunks (u32; 1..=65_536)
 96      4   segment_index (u32; must be 0 for Manifest)
100      8   segment_offset (u64; must be 0 for Manifest)
108      4   payload_len (u32; <= 1_048_576)
112     ..   payload (payload_len bytes)
 ..      4   crc32c (u32; over bytes 0..112+payload_len)
```

- Leading `kind = 1` chunks carry the serialized `SnapshotManifestPayload` (`SPSM` v1). Subsequent `kind = 2` chunks carry contiguous, non-overlapping byte slices of sealed segment `segment_index` at `segment_offset`.
- Receivers drop any chunk with a foreign `group`, mismatched `target_incarnation`, zero `transfer_id` or `target_incarnation`, stale `term < local_term`, `cut <= local_commit`, stale `(term, transfer_id)` pair, out-of-range index, or bad CRC-32C without mutating live state. A strictly newer `(term, transfer_id)` (including a new leader in a higher term whose sender-local `transfer_id` restarts at `1`) supersedes incomplete staging cleanly.

### 8.3 Snapshot Manifest Payload (`SPSM`, version 1) and Required Tables (`D7.1-26`)

```text
  0  4  magic "SPSM"   4  2  version (1)   6  2  present_tables (u16)
  8 16  group         24 24  hard_state (term u64, vote u64, commit u64)
 48 ..  table blocks controlled by `present_tables` (in encoding order below;
        each table's keys must be strictly ascending and unique):
          bit 0 (0x0001): TABLE_APPLIED_CUT  (cut u64, cut_term u64)
          bit 1 (0x0002): TABLE_RECEIPTS     (count u32, strictly ascending ReceiptKey + meta::Receipt)
          bit 3 (0x0008): TABLE_DENIES       (count u32, strictly ascending DenyKey + Deny)
          bit 2 (0x0004): TABLE_TOMBSTONES   (count u32, strictly ascending TombstoneKey + Tombstone)
          bit 4 (0x0010): TABLE_ORG_EPOCHS   (count u32, strictly ascending Id + OrgEpoch)
          bit 5 (0x0020): TABLE_CONF_STATE   (len u32, canonical `SPCS` v1 bytes)
 ..  4  segment_count (u32)
 .. ..  segments[0..segment_count] (strictly ascending unique flat `.seg` names):
          { name_len u16, name, len u64, sha256 [32], rows u64, first_index u64, last_index u64 }
 ..  4  crc32c (over all preceding bytes)
```

`REQUIRED_TABLES_MASK = 0x003F`. Any manifest omitting any of the six tables, containing non-ascending/duplicate keys or segment names, carrying `hard_state.commit > cut` or any record/metadata entry above `cut`, or carrying an empty/invalid `ConfState` or omitting the receiver's local Raft ID is refused (`MissingMetadataTable` / `LocalIdMissingFromConfState` / `BeyondCut` / `Corrupt`) before touching live state.

### 8.4 Target Authorization, Concurrency Bound, Retained Tail, and Install Rules

1. **Sender target authorization (`D7.1-27`):** Before beginning a transfer (`SnapshotTransferManager::try_begin_send` / `authorize_snapshot_target`), the sender checks the group's control membership record (`ControlMembership`) for the target Raft ID, incarnation, format version (`PEER_WIRE_VERSION_V1`), and layout version (`PEER_LAYOUT_VERSION_V1`). Any unauthorized member or version mismatch is refused with a typed error naming the refused `target_raft_id`. A `BootstrappingLearner` is authorized by its control membership record, never solely by the snapshot's `ConfState`.
2. **Per-node concurrent snapshot cap (`D7.1-19`):** `SnapshotTransferManager` enforces a bounded number of concurrent outgoing snapshots per node (`DEFAULT_MAX_CONCURRENT_SNAPSHOTS = 2` by default) across all groups, releasing the slot on `on_report_snapshot` (finish or failure).
3. **Retained tail vs. snapshot (`D7.1-25`):** A lagging follower whose `next_index >= first_index` (inside the retained WAL tail, PR-7) is caught up by normal `MsgAppend` entries; one behind `first_index` is caught up by a pinned snapshot.
4. **Receiver safety checks (`D7.1-19`, `C05-5`):**
   - Snapshots at or below the receiver's `commit` index are ignored (`ReplicaCore::ignored_snapshots`).
   - Snapshots whose `ConfState` omits the local Raft ID are refused (`ReplicaCore::refused_snapshots`).
   - When `raft::restore` matches `(metadata.index, metadata.term)` in the local log, `ReplicaCore` fast-forwards `commit` with zero disk snapshot installation (`ReplicaCore::restore_fast_forwards`).
   - Otherwise, the receiver verifies every sealed segment's SHA-256 digest (R-2), builds its own local manifest, file generation, and generation root (never adopting the sender's `CURRENT` or `root-<n>`), syncs all staged files and parent directories, commits the complete tuple via one atomic `CURRENT` CAS, and certifies the Raft `Ready` only afterwards so no `MsgAppendResponse` leaves before durable selection.

## 9. Member Identity, Handshake Admission, Joint Membership, Placement, and Layout Guard (`D3-1`, `D3-4`, `D3-5`, `D3-8`, `D7.2-9`, `D7.2-10`, `C05-14`, `O12-1`)

### 9.1 Durable Member Identity (`MEMBER_ID`, `"SPID"` v1)

When a node initializes its first write domain it atomically persists `<domain>/MEMBER_ID` (`crates/sp-replica/src/identity.rs`):

```text
Offset  Len   Field
  0      4    magic "SPID"
  4      2    record version (1)
  6      2    format_version (u16; must equal PEER_WIRE_VERSION_V1 = 1)
  8      2    layout_version (u16; must equal PEER_LAYOUT_VERSION_V1 = 1)
 10      2    storage_identity_len (u16; 1..=128)
 12     16    cluster_id (nonzero 128-bit ID)
 28      8    node_id (u64, nonzero)
 36      8    incarnation (u64, nonzero, strictly increasing across replacements)
 44     ..    storage_identity (ASCII bytes, physical disk/storage identity)
 ..      4    crc32c (over all preceding bytes)
```

### 9.2 Open and Handshake Admission Rules (`D3-5`, D86)

Every member open (`ReplicaCore::open_guarded` / `verify_member_open`), peer handshake (`verify_peer_handshake` and `PeerTransport::set_expected_incarnation`), and message gate (`IdentityGate`) enforces:

1. **Format and layout compatibility:** Any `format_version != 1` or `layout_version != 1` is refused before decoding frames or opening `SeamedNode`; a refused member never votes.
2. **No amnesia voter (`D3-5`):** A voter over an empty, shorter/truncated, or foreign state (different `cluster_id`, `node_id`, or `incarnation`, or a `ReplicaStorage` shorter than the verified disk state) is refused with a typed `IdentityRefusal` directing the operator to `replace-node or restore` (D86) and never votes. `IdentityGate` filters peer traffic fail-closed: neither refused nor unadmitted members may exchange votes.
3. **Bootstrapping learner admission:** A newly added or replacement learner over an empty disk is admitted strictly by its `ControlMembership` record (`MemberRole::BootstrappingLearner`, never solely by a snapshot `ConfState`) and cannot vote until promoted.
4. **Ordinary lag is not refusal:** A valid voter whose durable log lags behind the leader's commit is admitted normally.

### 9.3 Joint Membership Lifecycle, Atomic Configuration Metadata, and Safe Leader Transfer (`D3-1`, `D7.2-9`, `D7.2-10`, R-40)

1. **Learner-first replacement:** `MembershipController` and `ReplicaCore` enforce strictly one change in flight (`has_pending_conf` and `is_in_joint`, audit F5), add a fresh never-reused `RaftId` as a learner, require durable catch-up (`peer_match_index >= commit_index`, by log inside retained tail or snapshot beyond it) before proposing joint consensus (`AddNode(new) + RemoveNode(old)`), and refuse any voter removal before a replacement caught up (`D7.2-9`).
2. **Orphan joint recovery (R-40 / F4):** Every leader transition in `ReplicaCore::check_state_transitions` invokes `SeamedNode::leave_joint_if_stuck` and tracks the election log horizon across `handle_applied` so an orphan joint configuration (even one whose `EnterJoint` entry was not yet applied at election time) is always closed by the new leader. If a leader removes itself upon leaving joint consensus, `ReplicaCore` refuses further client proposals, conf changes, and `ReadIndex` rounds with `NoLeader`, and proactively transfers leadership to a reachable active voter (rotating across targets on retry).
3. **Atomic configuration metadata (`"SPAC"` v1):** `AppliedConfMeta` atomically persists `(applied_index, applied_term, conf_revision, conf_state)` with CRC-32C (`APPLIED_CONF`, write-temp + sync + rename + sync-dir) alongside the applied cut so restarts recover the exact configuration and PR-8 `conf_revision`.
4. **Leader transfer guard (`D3-1`, R-42 `G-P2-14`):** `LeaderTransferGuard` refuses unavailable, latched, stale-contact, or lagging targets and enforces a cooldown against repeated unnecessary transfer cycles.
5. **Placement (`sp-control::layout`, `D3-1`, `D3-4`, `D3-8`):** 64 fixed data slots plus 1 control group (`65` groups), three voters selected deterministically via rendezvous hashing requiring **3 distinct `node_id`s, 3 distinct declared `failure_domain`s, and 3 unique physical `storage_identity` values**; placement intent is stored separately from applied membership; `RaftId`s are monotonically allocated and never reused (retired IDs are rejected); slot hash identity (`RouteSlot::owner`) never changes across moves; `replace-node` rebuilds every hosted group through `ReplaceNodeScheduler` with bounded concurrent snapshot installs.

### 9.4 Node-Local Layout Guard (`C05-14`, `O12-1`)

Node-local generation roots, manifests, `CURRENT`, `VERIFIED`, and `MEMBER_ID` records are never replicated through Raft (`validate_replicated_payload` refuses `sp-durablefs` magic prefixes `SPGC`, `SPGR`, `SPGM`, `SPVR`, and `SPID` before proposal, distinct from valid replicated entry headers `SPBE`, `SPDN`, `SPCF`) and never adopted from peers. `LocalLayoutState::publish_cas` advances local layout by revision compare-and-swap without any leader term or quorum read, allowing a follower that leads no group to cut, flush, and compact freely.
