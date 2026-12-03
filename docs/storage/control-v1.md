<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Control-plane storage and state format v1 (`sp-control`)

Format version 1 of the Rust control domain (`sp-control`), fresh under decision D109 (no Go state
compatibility, no importer, no mixed cluster). All integers are little-endian unless explicitly
marked big-endian (`BE`) for B-tree ordering.

Authority: design §4, §7.1; contracts §C05; decisions D4, D32, D84, D85, D86, D102, D107, D108,
D109, D110, D112; controller rulings R-11, R-13 to R-18, R-24, R-41, R-42; Phase 2 plan (`plan2`)
rulings PR-3, PR-4, PR-5, and PR-9.

## 1. Control Write Domain and Resource Isolation (`D7.1-22`, `I-ctl-2`)

The control group (`CONTROL_GROUP_ID = 65`) owns its own isolated `sp_durablefs::Domain`,
generation root (`GenerationRoot`), group-committed WAL (`GroupWal`), two-phase `redb` state store,
sans-IO owner loop (`ControlOwnerLoop`), and reserved-capacity I/O pools (`ControlPools`):

```text
<control-domain>/
  LOCK               exclusive domain lifetime lock (R-13)
  DOMAIN             write-domain identity marker (R-19)
  CONTROL_ID         atomic identity record ("SPCI" v1, 56 bytes)
  CURRENT            atomic generation root pointer (R-14..R-16)
  VERIFIED           verified-set record (R-2, R-23)
  root-<n>           generation root n (20 decimal digits)
  gen-<n>/
    MANIFEST         incremental manifest segment (R-23)
    CUT_META         compact sealed cut pointer ("SPCM" v1)
  wal-<n>/           active generation WAL (frontier + seg-<k>)
  ctl-<m>/
    control.redb     two-phase immediate-durability redb state store
```

- **Dedicated pools (`ControlPoolConfig` defaults):**
  - WAL pool: 1 reserved thread, queue cap 128 jobs / 16 MiB
  - Ordered apply lane: 1 reserved thread, queue cap 128 jobs / 16 MiB
  - Read pool: 2 reserved threads, queue cap 256 jobs / 32 MiB
- Control pools are never shared with any of the 64 data groups' pools; a stalled data-group disk or
  saturated data intake does not delay control commits (`I-ctl-2`).

### Identity File (`CONTROL_ID`) and Missing/Mismatched Refusal (`O86-1`)

`CONTROL_ID` is a 56-byte record: `magic = "SPCI"` (4 B), `format_version = 1` (u16),
`layout_version = 1` (u16), `cluster_id` (16 B), `node_id` (u64), `incarnation` (u64),
`control_group` (16 B).

Opening an existing control voter checks `CONTROL_ID`, the live `GenerationRoot` generation,
`CUT_META`, and the `redb` database with `set_check_integrity_on_open(true)` and an R-18 restart
sync barrier. A missing or mismatched state store is refused with a typed non-retryable error
(`ControlStoreError::MissingStateStore` / `MismatchedStateStore`) explicitly directing the operator
to `replace-node` or `restore`.

## 2. Named Per-Record Ledger Tables (`O84-1`, `I-ctl-1`, D84, D85, D86, D108)

Every control table sits behind the narrow `LedgerTable` cost/bounds trait (no generic
`Table<K, V>`). Commits write ONLY the exact keys mutated by the command (`WriteDelta`) inside a
single `redb` two-phase commit (`Durability::Immediate`, `set_two_phase_commit(true)`), plus the
80-byte `control_meta["header"]` row.

| Table (`redb` name) | Key layout | Max key (B) | Value layout | Max value (B) |
|---|---|---:|---|---:|
| `admission_ledger` | `reservation_id` (16 B) | 16 | fixed header + quota fields + version | 128 |
| `settlement_ledger` | `window_id` (u64 BE) \|\| `scope` (16 B) | 24 | window totals + version | 128 |
| `retry_table` | `admission_seq` (u64 BE) | 8 | `command_id`, `admitted_at_ns`, `content_digest`, compact outcome (NO command payload) | 512 |
| `book_ledger` | `org` (16 B) \|\| `book_id` (16 B) | 32 | `version` (u64) + bounded value (`<= 1,024` B) | 1,088 |
| `instance_ledger` | UTF-8 key (`1..=128` B) | 128 | key + `version` + bounded value (`<= 512` B) | 660 |
| `login_ledger` | `principal` (16 B) \|\| `session_id` (16 B) | 32 | `expires_at_ns`, `state_tag`, `version` | 64 |
| `layout_ledger` | tag (1 B) + entity ID (u64 BE) | 16 | per-node, per-group, or per-RaftId record | 512 |
| `authority_ledger` | tag (1 B) + org/project IDs | 34 | org epoch/closing, project closing, or barrier | 64 |
| `outbox_ledger` | `seq` (u64 BE) | 8 | closed `ControlEffect` outbox record | 256 |

- `book_ledger` omits its 32-byte key from the stored value (`version` + length-prefixed payload).
- `retry_table` is keyed by monotonic big-endian `admission_seq` (8 B), keeping every append on the
  rightmost B-tree leaf and every bounded FIFO prune contiguous on 1–2 leftmost leaves.
- Instance-scope (`PutInstanceRecord`) and login (`RecordLogin`) commands enforce read-record
  preconditions only and reject `Precondition::Global` (`O102-1`).
- PR-9 layout-intent commands (`AddNode`, `RemoveNode`, `ReplaceNode`, `SetLayout`) require
  `CommandScope::ClusterLayout`, keep placement intent separate from applied Raft membership, and
  forbid node-local filesystem paths (`C05-20`).

## 3. PR-3 Command-ID Retry Window and Exclusion Floor (`O4-1`, `I-ctl-4`)

- **Retention bounds:** `DEFAULT_RETRY_WINDOW_NS = 24 hours` (`86_400_000_000_000` ns) or
  `DEFAULT_RETRY_MAX_ENTRIES = 100,000` entries, whichever bounds first.
- **Evaluation order in pure apply:**
  1. Lookup `command.id` in `RetryTable` first. If present and `content_digest` matches (computed
     over `(scope, precondition, body)`, excluding client `issued_at_ns`), return the stored
     original outcome without mutating state. If present and `content_digest` differs, return
     `Outcome::AppliedRejected(Cause::Conflict)`.
  2. Otherwise check `entry.admission_seq == 0 || entry.admission_seq <= exclusion_floor`. If true,
     refuse as `Outcome::AppliedRejected(Cause::ReadBehind)` (`Code::Stale`, non-retryable) and
     never re-apply.
  3. Ordering uses strictly the leader-assigned `admission_seq`, never wall clock or a restamped
     client timestamp.
- **Bounded pruning:** Each command prunes at most `DEFAULT_MAX_PRUNE_PER_COMMAND = 64` oldest
  entries (age- or count-triggered). Every pruned identity monotonically advances
  `exclusion_floor = max(exclusion_floor, pruned.admission_seq)`, which is persisted in
  `control_meta` and carried in every control snapshot.
- **Compactness (`I-ctl-4`):** `RetryRecord` stores only `(command_id, admitted_at_ns,
  content_digest, CompactOutcome)` (~80–120 bytes) and never retains command payload bytes.

## 4. Control Snapshot Format (`SPCS` / `SPCK` v1, `O86-1`, `I-ctl-4`)

Control snapshots transfer only live table records plus compact retry metadata (zero historical WAL
command payloads) and are chunked strictly below the record limit:

- **Constants:**
  - `CONTROL_SNAPSHOT_RECORD_LIMIT = 64 KiB` (`65,536` bytes — strictly below the 256 KiB design §6
    record limit)
  - `CONTROL_SNAPSHOT_CHUNK_TARGET = 32 KiB` (`32,768` bytes default)
  - `CHUNK_ENVELOPE_OVERHEAD = 82` bytes
- **Manifest (`SPCS` v1, 182 bytes):**
  - `magic = "SPCS"` (4 B), `version = 1` (u16)
  - `cluster_id` (16 B), `control_group` (16 B), `generation` (u64)
  - `applied_term` (u64), `applied_index` (u64), `revision` (u64)
  - `exclusion_floor` (u64), `last_admission_seq` (u64), `last_admitted_at_ns` (i64),
    `next_outbox_seq` (u64)
  - `total_chunks` (u32), `total_records` (u64)
  - `state_digest` (32 B, canonical SHA-256 over metadata + all 9 tables)
  - `manifest_digest` (32 B, SHA-256 over `identity_digest || total_chunks || total_records ||
    chunk_digest[0..total_chunks]`)
- **Chunk (`SPCK` v1, `<= chunk_limit <= 64 KiB`):**
  - `magic = "SPCK"` (4 B), `version = 1` (u16)
  - `snapshot_digest` (32 B, `manifest.identity_digest()`)
  - `chunk_index` (u32), `total_chunks` (u32), `payload_len` (u32)
  - `payload`: packed sequence of `(table_tag: u8, key_len: u16, key, val_len: u32, val)`
  - `chunk_digest` (32 B, SHA-256 over header + payload)
- **Atomic select (`ControlDomain::install_snapshot`):**
  1. Validates `cluster_id`, `control_group`, every chunk's magic/version/index/`snapshot_digest`/
     `chunk_digest`, `manifest_digest`, record count, and reconstructed `state_digest`. Any error
     aborts with zero modification to the active generation.
  2. Builds a fresh `ctl-<next>/control.redb` (2PC) and fresh `wal-<next>` anchored at
     `(applied_index, applied_term)` and stages `gen-<next>/CUT_META`.
  3. Publishes atomically via `GenerationRoot::commit` (CAS on `CURRENT`).
  4. Resets `AuthorityPublisher` to unpublished (`on_snapshot_install()`, PR-5).

## 5. PR-4 Control Cut Cadence and Measured Open-to-Ready (`O32-1`)

A control cut seals a compact `CUT_META` marker via `GenerationRoot::commit` (retaining the
persistent `redb` database in place without rewriting untouched state) and rotates to a fresh WAL
anchored at `(applied_index, applied_term)`.

- **Recorded thresholds:**
  - `DEFAULT_CUT_COMMANDS = 2,048` commands
  - `DEFAULT_CUT_BYTES = 4 MiB` (`4,194,304` bytes)
  - Whichever threshold is reached first triggers a cut.
- **Measured open-to-ready (`crates/sp-control/tests/cadence.rs`, single Linux lab VM, debug
  profile, `SimDisk`):**
  - **Fixture:** 5,000 prior live `BookLedger` + `RetryTable` records persisted across a control
    cut, plus the worst-case retained WAL tail of **2,048** certified unapplied entries.
  - **Measured open-to-ready time:** **131.7 ms** (budget: `<= 1,000 ms`, ~7.6× headroom).

## 6. Write-Set Cost Bound (`I-ctl-1`, `O84-1`)

Measured by `crates/sp-control/tests/tables.rs::bytes_per_control_commit_do_not_depend_on_total_state`
using actual `Disk::bytes_submitted()` (WAL frame + frontier slot + `redb` 2PC metadata + cut
amortization over 160 commits including 1 full control cut) with a **pinned `redb` read
transaction** held open throughout (opaque 128-bit IDs, single Linux lab VM):

| Prior fixture records (`BookLedger` + `RetryTable`) | Samples | Cuts amortized | Total bytes submitted | Average B / commit | Ratio vs 1,000 |
|---:|---:|---:|---:|---:|---:|
| 1,000 | 160 | 1 | 7,046,407 | 44,040 B | 1.000 |
| 100,000 | 160 | 1 | 8,406,279 | 52,539 B | **1.193** (`<= 1.25`) |

## 7. PR-5 Authority View (`D4-8`) and Writer Fairness (`O107-1`, `C05-18`)

- **`AuthorityPublisher` / `AuthorityCell`:** Immutable cell carrying `AuthorityWatermark
  { control_group, term, applied_index }`, per-org policy epochs, closing orgs/projects, and
  barriers/tombstones. Contains zero wall-clock or heartbeat contact time; starts empty after
  creation, restart, or snapshot install (refusing retryable `Code::Stale`); fresh heartbeats never
  publish or refresh a stale image; closing epochs hide affected reads immediately (`Code::Forbidden`).
- **`WriterFairnessScheduler`:** On proposal drop, re-judges the command's original read-record
  preconditions (aborting immediately with `Cause::Conflict` if any read record changed, while
  unrelated commits never invalidate it) and promotes repeatedly dropped writers into a bounded FIFO
  reserved lane capped at `duty_cap_reserved / duty_window` (default `1 / 4` = 25% duty cap) so
  bounded completion holds while other work continues.
