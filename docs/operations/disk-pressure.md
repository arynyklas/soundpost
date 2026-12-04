<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Disk Pressure and Reserved Capacity

This document specifies Soundpost's disk-pressure classes, hysteresis rules, meter-failure policy, reserved capacity guarantees, typed status visibility, and retention invariants (design §7.1, §12; owner decision D112 / PR-11; obligations `D12-2`, `D12-15`, `D12-16`, `D7.1-13`).

## 1. Pressure Classes and Hysteresis (PR-11)

Disk utilization is computed from exact integer filesystem capacity (`total_bytes`, `available_bytes` — unprivileged `f_bavail * f_frsize` via `statvfs(2)` on Linux, through `sp_durablefs::LinuxPressureMeter` using `rustix::fs::statvfs`, or `sp_sim::SimPressureMeter` in simulation). No floating-point rounding enters threshold comparisons: `used / total >= enter_pct / 100` and `used / total <= exit_pct / 100` use exact `u128` cross-multiplication (`sp_storage::pressure::next_pressure_class`).

| Class | Enter threshold | Exit threshold (2-point hysteresis) | Effect on admission | Visible status |
|---|---|---|---|---|
| `Normal` | `< 80%` | — | All telemetry and reserved traffic admitted | `capacity_warning = false`, `intake_loss = none` |
| `Warn` | `>= 80%` | `<= 78%` | All telemetry admitted; capacity warning emitted | `capacity_warning = true`, `intake_loss = none`, `warn_entries` incremented |
| `DenyLow` | `>= 90%` (or first meter failure) | `<= 88%` | New low-priority telemetry denied (`replay_chunk`, `profile_chunk`, `span`); standard telemetry and reserved traffic admitted | `capacity_warning = true`, `intake_loss = low_priority_denied`, `deny_low_entries` / `low_priority_denied` incremented |
| `DenyAll` | `>= 95%` | `<= 93%` | All telemetry admissions hard-denied before the consensus and audit reserve is exhausted; reserved traffic continues | `capacity_warning = true`, `intake_loss = all_telemetry_denied`, `deny_all_entries` / `all_telemetry_denied` incremented |

### Multi-band transitions

- **Step-up is immediate:** jumping directly from `Normal` to `90%` enters `DenyLow` immediately; jumping to `95%` enters `DenyAll` immediately.
- **Step-down respects every band's 2-point hysteresis boundary:** dropping from `DenyAll`:
  - `93.01%..94.99%` stays `DenyAll`;
  - `88.01%..93.00%` drops to `DenyLow`;
  - `78.01%..88.00%` drops to `Warn`;
  - `<= 78.00%` drops to `Normal`.

## 2. Signal Classification (PR-11)

Every variant of `sp_model::Signal` is classified exhaustively (`sp_storage::pressure::signal_priority`):

- **Low-priority telemetry (denied at `DenyLow`, 90%):**
  - `replay_chunk`
  - `profile_chunk`
  - `span`
- **Standard telemetry (allowed at `DenyLow`, denied at `DenyAll`, 95%):**
  - `metric`, `log`, `error`, `job_attempt`, `capability`, `loss`, `condition`
- **Reserved traffic (allowed under `Warn`, `DenyLow`, and `DenyAll` until reserve exhaustion):**
  - Control-plane commands (authority, policy, layout, cancellation fences, barrier sagas)
  - Audit ledger commits
  - Historical receipt lookups (read-only)
  - Raft consensus traffic (heartbeats, log replication, hard-state persistence, Safe ReadIndex)

Because telemetry admission is atomic per batch (`D6-2`), a batch containing any low-priority record is classified as low-priority and refused whole at `DenyLow` before any quota charge or WAL append.

## 3. Fail-Closed Meter Failure Policy (PR-11)

A failing disk-pressure meter never persists a false safe reading:

1. On the **very first** probe error (`MeterError::Io`, `MeterError::Unavailable`, `MeterError::InvalidReading` such as `total_bytes == 0` or `available_bytes > total_bytes`, or an injected fault):
   - Any previously cached safe `DiskSpace` reading is **cleared** (`usage = None`, `used_bps = None`, `used_percent = None`).
   - The effective class becomes `max(current_class, PressureClass::DenyLow)`: a healthy or warning node immediately enters the 90% deny class, and a node already at `DenyAll` (95%) is **never** downgraded to `DenyLow`.
   - `meter_failed = true` and `last_error = Some(err)` are latched into `PressureStatus`, and `counters.meter_failures` increments.
   - Node readiness (`Engine::readiness()` and `ReplicatedNode::readiness()`) reports `Readiness::Unready { domains: [], reason: UnreadyReason::PressureMeterFailed }`.
2. When a subsequent probe returns a valid `DiskSpace` reading, `meter_failed` clears, normal hysteresis applies from the current class, and node readiness returns to `Ready` (provided no write domain is latched and the engine is not closing).
3. Engines and control domains take an initial meter sample during open/attach so a broken meter never begins serving from an unverified `Normal` assumption.

## 4. Reserved Capacity and Full-Disk Failure (`D12-15`, `D7.1-13`)

- The 5% filesystem headroom above the 95% telemetry hard-deny line (`RESERVE_PCT = 5`, or an explicit `reserve_bytes` configuration) is reserved for consensus, control, audit, and receipt lookups.
- While telemetry reservations (`ControlDomain::commit_telemetry_reservation`, `validate_reservation_for_proposal_with_pressure`) and data appends (`Engine::append`, `ReplicatedNode::propose_batch`) are hard-denied at `DenyAll`, control commits, control deletion fences (`Engine::deny`), audit commits, consensus operations, and historical receipt lookups (`Engine::lookup_receipt`) continue using the reserve until the reserve is exhausted (`available_bytes < required_bytes`, refused with `PressureRefusal::ReserveExhausted`).
- If an actual write or `fsync` fails due to a full disk (`ENOSPC` / `DiskError::DiskLost` / `DiskError::SyncFailed`), Soundpost never acknowledges the operation, latches the affected write domain (`R-14`, `R-39`), and immediately reports `Readiness::Unready { domains: [...], reason: UnreadyReason::Latched }` (`D7.1-13`).

## 5. Visible Typed Status and Retention Invariant (`D12-16`)

- **Visible typed statuses:**
  - `PressureStatus` exposes `class`, `usage`, `used_bps`, `used_percent`, `meter_failed`, `last_error`, `capacity_warning`, `intake_loss`, `reserve_bytes`, `reserve_remaining_bytes`, `reserve_exhausted`, and monotonic `PressureCounters`.
  - Refusals carry typed `PressureRefusal` (`LowPriorityDenied`, `AllTelemetryDenied`, `ReserveExhausted`) and map at the public operation boundary to `Outcome::NotCommitted(Cause::RetryableRefusal(Refusal::Overloaded))` (retryable `503`) for telemetry denials or `Cause::FailedClosed` when reserved capacity is exhausted.
- **Retention is never silently shortened:**
  - Disk pressure never modifies per-signal `retain_until_ns` or `dedup_until_ns` deadlines on admitted batches or stored receipts.
  - Entering `Warn`, `DenyLow`, or `DenyAll` never triggers `erase_expired` or evicts existing acknowledged records before their declared retention deadlines.
