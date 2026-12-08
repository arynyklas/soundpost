// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Exact 64 MiB native memory cap, 8 KiB correlator slot charge, FD accounting, and capture
//! admission (`C10-1`, `O40-1`, `O52-1`, `O53-1`).
//!
//! One capture MUST fit inside [`MAX_MEMORY_BYTES`] (64 MiB). The correlator receives ONLY the
//! remainder after all perf rings, per-target buffers, helper/export RSS, and working sets
//! (mapping, assembly, export) are charged. Admission refuses any capture that cannot fit with
//! [`NativeError::ResourceBudget`] (wire code `"resource_limit"`) — it NEVER silently omits CPUs
//! while advertising complete coverage (`C10-1`, `O40-1`).

use core::time::Duration;
use serde::{Deserialize, Serialize};

use crate::types::{CaptureMode, FIXED_CPU_HZ, MAX_CALLCHAIN_FRAMES, NativeError};

/// Hard aggregate memory ceiling for one native capture session: 64 MiB (`C10-1`, `O40-1`, `O53-1`).
pub const MAX_MEMORY_BYTES: u64 = 64 << 20;

/// Fixed file-descriptor ceiling for one capture session, further bounded by `RLIMIT_NOFILE - 32`.
pub const MAX_SESSION_FDS: u64 = 256;

/// Reserved descriptor headroom kept below `RLIMIT_NOFILE`.
pub const FD_SAFETY_HEADROOM: u64 = 32;

/// Pinned per-slot correlator memory charge: 8 KiB (`O52-1`).
/// Covers worst-case owned event (with 128-entry callchain) + heap/map slack.
/// Acceptance harnesses yield their own admission rather than lowering this constant.
pub const CORRELATION_SLOT_BYTES: u64 = 8 << 10;

/// Fixed base memory overhead of one [`crate::correlate::Correlator`] instance (16 KiB).
pub const CORRELATION_BASE_BYTES: u64 = 16 << 10;

/// Per-CPU state charge inside the correlator (256 B).
pub const CORRELATION_CPU_BYTES: u64 = 256;

/// Minimum correlator reservation required for admission (64 KiB).
pub const CORRELATION_MIN_BYTES: u64 = 64 << 10;

/// Maximum number of online CPUs supported by one off-CPU capture session.
pub const CORRELATION_MAX_CPUS: usize = 256;

/// Default perf ring data area size (256 KiB).
pub const DEFAULT_RING_BYTES: u64 = 256 << 10;

/// Minimum perf ring data area size (4 KiB).
pub const MIN_RING_BYTES: u64 = 4096;

/// Fixed reorder window duration (100 ms).
pub const DEFAULT_REORDER_WINDOW: Duration = Duration::from_millis(100);

/// Fixed reorder window in nanoseconds (100_000_000 ns).
pub const DEFAULT_REORDER_WINDOW_NS: u64 = 100_000_000;

/// Capture configuration validated as an upper bound against signed policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureConfig {
    pub cpu_hz: u32,
    pub max_frames: u32,
    pub ring_bytes: u64,
    pub reorder_window_ns: u64,
    pub max_memory: u64,
    pub policy_revision: u64,
}

impl CaptureConfig {
    pub const fn default_for(policy_revision: u64) -> Self {
        Self {
            cpu_hz: FIXED_CPU_HZ,
            max_frames: MAX_CALLCHAIN_FRAMES as u32,
            ring_bytes: DEFAULT_RING_BYTES,
            reorder_window_ns: DEFAULT_REORDER_WINDOW_NS,
            max_memory: MAX_MEMORY_BYTES,
            policy_revision,
        }
    }

    pub fn validate(&self) -> Result<(), NativeError> {
        if self.max_memory > MAX_MEMORY_BYTES
            || self.ring_bytes > MAX_MEMORY_BYTES
            || self.ring_bytes > self.max_memory
        {
            return Err(NativeError::ResourceBudget);
        }
        if self.cpu_hz != FIXED_CPU_HZ
            || self.max_frames == 0
            || self.max_frames > MAX_CALLCHAIN_FRAMES as u32
            || self.ring_bytes < MIN_RING_BYTES
            || !self.ring_bytes.is_power_of_two()
            || self.reorder_window_ns != DEFAULT_REORDER_WINDOW_NS
            || self.max_memory == 0
            || self.policy_revision == 0
        {
            return Err(NativeError::Invalid);
        }
        Ok(())
    }

    /// Checks active rings, metadata pages, export bytes, and FD ceiling against this config.
    pub fn check_resources(
        &self,
        rings: u64,
        metadata_page: u64,
        export_bytes: u64,
        fd_limit: u64,
    ) -> Result<(), NativeError> {
        self.validate()?;
        if rings == 0 || metadata_page == 0 {
            return Err(NativeError::Invalid);
        }
        if rings > fd_limit || metadata_page > self.max_memory - self.ring_bytes {
            return Err(NativeError::ResourceBudget);
        }
        let per = self.ring_bytes + metadata_page;
        if export_bytes > self.max_memory || rings > (self.max_memory - export_bytes) / per {
            return Err(NativeError::ResourceBudget);
        }
        Ok(())
    }
}

/// Host topology and kernel resource limits measured before capture admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostTopology {
    pub cpus: u64,
    pub fd_limit: u64,
    pub open_fds: u64,
    pub page_bytes: u64,
    /// Per-user perf mmap lock ceiling (`0` means unbounded).
    pub lock_bytes: u64,
}

/// Actual resident sizes of the privileged helper and its exporting peer (`O53-1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryUsage {
    pub helper_rss: u64,
    pub export_rss: u64,
}

/// Number of perf rings mapped by one capture: 1 per target, plus 3 per online CPU in off-CPU mode.
pub const fn capture_rings(off_cpu: bool, targets: u64, cpus: u64) -> u64 {
    if off_cpu {
        targets.saturating_add(3u64.saturating_mul(cpus))
    } else {
        targets
    }
}

/// Fixed protocol/socket buffers plus per-target decode/export tables.
pub const fn capture_overhead(targets: u64) -> u64 {
    (1u64 << 20).saturating_add(targets.saturating_mul(256 << 10))
}

/// Working-set bytes for `(mapping, assembly, export)` leases of a profile capture (`O40-1`).
pub const fn profile_working_bytes(targets: u64) -> (u64, u64, u64) {
    let mapping = targets.saturating_mul(1 << 20);
    let assembly = 4 << 20;
    let export = 2 << 20;
    (mapping, assembly, export)
}

/// Exact memory charge of one capture against `cfg.max_memory` (`O40-1`, `O53-1`).
pub fn capture_charge(
    off_cpu: bool,
    targets: u64,
    cpus: u64,
    cfg: &CaptureConfig,
    page_bytes: u64,
    usage: MemoryUsage,
) -> Result<u64, NativeError> {
    cfg.validate()?;
    let rings = capture_rings(off_cpu, targets, cpus);
    if rings == 0 || page_bytes == 0 || page_bytes > cfg.max_memory - cfg.ring_bytes {
        return Err(NativeError::ResourceBudget);
    }
    let per = cfg.ring_bytes + page_bytes;
    if rings > cfg.max_memory / per {
        return Err(NativeError::ResourceBudget);
    }
    let mut memory = rings * per;
    for component in [
        capture_overhead(targets),
        usage.helper_rss,
        usage.export_rss,
    ] {
        if component > cfg.max_memory - memory {
            return Err(NativeError::ResourceBudget);
        }
        memory += component;
    }
    Ok(memory)
}

/// Computes the exact number of correlator slots (both event heap slots and task-state slots)
/// that fit inside `remaining_bytes` using the pinned 8 KiB [`CORRELATION_SLOT_BYTES`] (`O52-1`).
pub fn correlator_slot_capacity(
    cpu_count: usize,
    remaining_bytes: u64,
    max_memory: u64,
) -> Result<usize, NativeError> {
    if cpu_count == 0 {
        return Err(NativeError::Invalid);
    }
    if cpu_count > CORRELATION_MAX_CPUS {
        return Err(NativeError::ResourceBudget);
    }
    if remaining_bytes > max_memory || remaining_bytes < CORRELATION_MIN_BYTES {
        return Err(NativeError::ResourceBudget);
    }
    let base = CORRELATION_BASE_BYTES + (cpu_count as u64) * CORRELATION_CPU_BYTES;
    if remaining_bytes <= base + 2 * CORRELATION_SLOT_BYTES {
        return Err(NativeError::ResourceBudget);
    }
    let slots = (remaining_bytes - base) / (2 * CORRELATION_SLOT_BYTES);
    Ok(slots as usize)
}

/// Active resource accounting ledger enforcing the aggregate 64 MiB memory cap and FD cap.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceBudget {
    memory: u64,
    fds: u64,
}

/// One admitted capture reservation drawn from [`ResourceBudget`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub memory: u64,
    pub fds: u64,
    pub cpu_rings: u64,
    pub sched_rings: u64,
    pub fd_ceiling: u64,
    pub working_limit: u64,
    pub lock_bytes: u64,
    pub active: bool,
}

/// Working-set sub-lease charged against an active [`Reservation`] (never a separate budget).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkingLease {
    pub memory: u64,
    pub fds: u64,
    pub active: bool,
}

impl ResourceBudget {
    pub const fn new() -> Self {
        Self { memory: 0, fds: 0 }
    }

    pub const fn used_memory(&self) -> u64 {
        self.memory
    }

    pub const fn used_fds(&self) -> u64 {
        self.fds
    }

    /// Reserves rings, target FDs, socket FDs, buffers, and helper/export RSS.
    /// Refuses captures that exceed `cfg.max_memory`, `MAX_SESSION_FDS`, `RLIMIT_NOFILE - 32`,
    /// `lock_bytes`, or `CORRELATION_MAX_CPUS` with [`NativeError::ResourceBudget`].
    pub fn reserve(
        &mut self,
        mode: CaptureMode,
        target_count: u64,
        cfg: &CaptureConfig,
        topology: HostTopology,
        usage: MemoryUsage,
    ) -> Result<Reservation, NativeError> {
        if cfg.validate().is_err()
            || target_count == 0
            || topology.cpus == 0
            || topology.page_bytes == 0
            || topology.fd_limit <= FD_SAFETY_HEADROOM
            || topology.open_fds > topology.fd_limit - FD_SAFETY_HEADROOM
        {
            return Err(NativeError::ResourceBudget);
        }
        let off_cpu = mode == CaptureMode::CpuOffCpu;
        if off_cpu && topology.cpus > CORRELATION_MAX_CPUS as u64 {
            return Err(NativeError::ResourceBudget);
        }
        let rings = capture_rings(off_cpu, target_count, topology.cpus);
        // pidfd + proc dir + exe per target (3 * targets) + listener/connection (2) + ring FDs.
        let fds = rings
            .checked_add(3u64.saturating_mul(target_count))
            .and_then(|v| v.checked_add(2))
            .ok_or(NativeError::ResourceBudget)?;
        let ceiling =
            (topology.fd_limit - FD_SAFETY_HEADROOM - topology.open_fds).min(MAX_SESSION_FDS);
        if fds > ceiling
            || cfg.ring_bytes > cfg.max_memory
            || topology.page_bytes > cfg.max_memory - cfg.ring_bytes
        {
            return Err(NativeError::ResourceBudget);
        }
        let per = cfg.ring_bytes + topology.page_bytes;
        if rings > cfg.max_memory / per
            || (topology.lock_bytes != 0 && rings > topology.lock_bytes / per)
        {
            return Err(NativeError::ResourceBudget);
        }
        let memory = capture_charge(
            off_cpu,
            target_count,
            topology.cpus,
            cfg,
            topology.page_bytes,
            usage,
        )?;
        if self.memory > cfg.max_memory - memory || self.fds > ceiling - fds {
            return Err(NativeError::ResourceBudget);
        }
        self.memory += memory;
        self.fds += fds;
        Ok(Reservation {
            memory,
            fds,
            cpu_rings: target_count,
            sched_rings: if off_cpu {
                3u64.saturating_mul(topology.cpus)
            } else {
                0
            },
            fd_ceiling: ceiling,
            working_limit: cfg.max_memory,
            lock_bytes: topology.lock_bytes,
            active: true,
        })
    }

    /// Extends a reservation's baseline one-ring-per-target lease to cover `total_cpu_rings`
    /// threads before any thread perf FD or mmap is opened.
    pub fn reserve_cpu_rings(
        &mut self,
        res: &mut Reservation,
        total_cpu_rings: u64,
        cfg: &CaptureConfig,
        page_bytes: u64,
        open_fds: u64,
        fd_limit: u64,
    ) -> Result<u64, NativeError> {
        if !res.active
            || cfg.validate().is_err()
            || page_bytes == 0
            || cfg.ring_bytes < page_bytes
            || !cfg.ring_bytes.is_multiple_of(page_bytes)
            || total_cpu_rings == 0
            || total_cpu_rings > MAX_SESSION_FDS
            || total_cpu_rings < res.cpu_rings
            || fd_limit < FD_SAFETY_HEADROOM
            || open_fds.saturating_add(total_cpu_rings) > fd_limit - FD_SAFETY_HEADROOM
        {
            return Err(NativeError::ResourceBudget);
        }
        let extra = total_cpu_rings - res.cpu_rings;
        let per = cfg.ring_bytes + page_bytes;
        let total_locked_rings = total_cpu_rings.saturating_add(res.sched_rings);
        if extra > cfg.max_memory / per
            || (res.lock_bytes != 0 && total_locked_rings > res.lock_bytes / per)
        {
            return Err(NativeError::ResourceBudget);
        }
        let extra_mem = extra * per;
        if res.memory > cfg.max_memory
            || extra_mem > cfg.max_memory - res.memory
            || res.fds > res.fd_ceiling
            || extra > res.fd_ceiling - res.fds
            || self.memory > cfg.max_memory - extra_mem
            || self.fds > res.fd_ceiling
            || extra > res.fd_ceiling - self.fds
        {
            return Err(NativeError::ResourceBudget);
        }
        self.memory += extra_mem;
        self.fds += extra;
        res.memory += extra_mem;
        res.fds += extra;
        res.cpu_rings = total_cpu_rings;
        Ok(extra_mem)
    }

    /// Charges a working-set lease (mapping, assembly, export) against the SAME 64 MiB cap (`O40-1`).
    pub fn reserve_working(
        &mut self,
        res: &mut Reservation,
        memory: u64,
        fds: u64,
    ) -> Result<WorkingLease, NativeError> {
        if !res.active
            || memory == 0
            || res.working_limit == 0
            || res.working_limit > MAX_MEMORY_BYTES
            || res.memory > res.working_limit
            || memory > res.working_limit - res.memory
            || res.fds > res.fd_ceiling
            || fds > res.fd_ceiling - res.fds
            || self.memory > res.working_limit
            || memory > res.working_limit - self.memory
            || self.fds > res.fd_ceiling
            || fds > res.fd_ceiling - self.fds
        {
            return Err(NativeError::ResourceBudget);
        }
        self.memory += memory;
        self.fds += fds;
        res.memory += memory;
        res.fds += fds;
        Ok(WorkingLease {
            memory,
            fds,
            active: true,
        })
    }

    /// Releases a working lease idempotently.
    pub fn release_working(&mut self, res: &mut Reservation, lease: &mut WorkingLease) {
        if !lease.active {
            return;
        }
        lease.active = false;
        if !res.active {
            return;
        }
        res.memory = res.memory.saturating_sub(lease.memory);
        res.fds = res.fds.saturating_sub(lease.fds);
        self.memory = self.memory.saturating_sub(lease.memory);
        self.fds = self.fds.saturating_sub(lease.fds);
    }

    /// Releases an entire capture reservation idempotently.
    pub fn release(&mut self, res: &mut Reservation) {
        if !res.active {
            return;
        }
        res.active = false;
        self.memory = self.memory.saturating_sub(res.memory);
        self.fds = self.fds.saturating_sub(res.fds);
    }

    /// Remaining memory available for the correlator after all active leases (`O40-1`).
    pub fn remaining_for_correlator(&self, max_memory: u64) -> u64 {
        max_memory.saturating_sub(self.memory)
    }
}

/// Replays the exact product admission arithmetic (capture rings + per-target buffers + helper/export
/// RSS + mapping/assembly/export working leases) and returns the remaining headroom for the
/// correlator, or `NativeError::ResourceBudget` (`"resource_limit"`) when it cannot fit (`C10-1`,
/// `O40-1`, `O52-1`).
pub fn profile_admission_headroom(
    cfg: &CaptureConfig,
    off_cpu: bool,
    targets: u64,
    cpus: u64,
    page_bytes: u64,
    usage: MemoryUsage,
) -> Result<u64, NativeError> {
    if targets == 0 || targets > 256 {
        return Err(NativeError::Invalid);
    }
    let mode = if off_cpu {
        CaptureMode::CpuOffCpu
    } else {
        CaptureMode::Cpu
    };
    let mut budget = ResourceBudget::new();
    let mut res = budget.reserve(
        mode,
        targets,
        cfg,
        HostTopology {
            cpus,
            fd_limit: 1024,
            open_fds: 8,
            page_bytes,
            lock_bytes: 0,
        },
        usage,
    )?;
    let (mapping, assembly, export) = profile_working_bytes(targets);
    for (mem, fds) in [
        (mapping, targets.saturating_mul(3).saturating_add(6)),
        (assembly, 0),
        (export, 0),
    ] {
        let _ = budget.reserve_working(&mut res, mem, fds)?;
    }
    let remaining = budget.remaining_for_correlator(cfg.max_memory);
    // Verify at least the minimum correlator footprint fits using the pinned 8 KiB slot charge.
    let _ = correlator_slot_capacity(cpus as usize, remaining, cfg.max_memory)?;
    budget.release(&mut res);
    Ok(remaining)
}

/// Acceptance-harness admission outcome (`O52-1`).
/// When an acceptance harness competes with the product's 64 MiB cap, the harness yields its own
/// admission rather than reducing [`CORRELATION_SLOT_BYTES`] below 8 KiB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcceptanceAdmission {
    Admitted {
        correlator_bytes: u64,
        correlator_slots: usize,
        slot_charge_bytes: u64,
    },
    Yielded {
        reason: &'static str,
        slot_charge_bytes: u64,
    },
}

/// Evaluates acceptance-harness admission using the unchanged product 8 KiB slot charge (`O52-1`).
pub fn evaluate_acceptance_admission(
    cfg: &CaptureConfig,
    off_cpu: bool,
    targets: u64,
    cpus: u64,
    page_bytes: u64,
    usage: MemoryUsage,
    min_required_slots: usize,
) -> AcceptanceAdmission {
    match profile_admission_headroom(cfg, off_cpu, targets, cpus, page_bytes, usage) {
        Ok(correlator_bytes) => {
            match correlator_slot_capacity(cpus as usize, correlator_bytes, cfg.max_memory) {
                Ok(slots) if slots >= min_required_slots => AcceptanceAdmission::Admitted {
                    correlator_bytes,
                    correlator_slots: slots,
                    slot_charge_bytes: CORRELATION_SLOT_BYTES,
                },
                _ => AcceptanceAdmission::Yielded {
                    reason: "resource_limit",
                    slot_charge_bytes: CORRELATION_SLOT_BYTES,
                },
            }
        }
        Err(_) => AcceptanceAdmission::Yielded {
            reason: "resource_limit",
            slot_charge_bytes: CORRELATION_SLOT_BYTES,
        },
    }
}
