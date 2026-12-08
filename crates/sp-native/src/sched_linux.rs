// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Linux tracefs scheduler parser, live `perf_event_open` capability probe, CPU sampling session,
//! and coupled CPU+scheduler acquisition session (`C10-2`, `O39-1`, `O79-1`).
//!
//! On non-Linux targets, exposes safe [`probe_native`] returning a typed
//! [`crate::capability::NativeCapabilities::unsupported_platform`] record.

use crate::capability::NativeCapabilities;
use crate::types::{NativeError, Target};

/// Probes native profiling capabilities on the current platform (`C10-2`, `D10.2-1`, `O79-1`).
/// On non-Linux targets, always returns a typed `CapabilityStatus::Unsupported` record with
/// `Reason::PlatformUnsupported`.
pub fn probe_native(targets: &[Target]) -> Result<NativeCapabilities, NativeError> {
    #[cfg(target_os = "linux")]
    {
        linux_sched::probe_linux(targets)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = targets;
        Ok(NativeCapabilities::unsupported_platform(
            std::env::consts::OS,
            std::env::consts::ARCH,
        ))
    }
}

#[cfg(target_os = "linux")]
mod linux_sched {
    use std::io::Read;
    use std::path::Path;

    use crate::budget::CaptureConfig;
    use crate::capability::{
        CapabilityStatus, Coverage, NativeCapabilities, PermissionFailureReason, Permissions,
        classify_perf_errno, classify_tracefs_failure, probe_paranoid_level3,
    };
    use crate::correlate::SCHEDULER_PROGRESS_INTERVAL_NS;
    use crate::elf::{
        PERF_RECORD_LOST, PERF_RECORD_LOST_SAMPLES, PERF_RECORD_SAMPLE, PERF_RECORD_THROTTLE,
        PERF_RECORD_UNTHROTTLE, decode_cpu_loss, decode_scheduler_record,
    };
    use crate::kernel_table::{NumericLayout, PinnedKernel, SchedulerKind, parse_trace_format};
    use crate::perf_ring::PerfRing;
    use crate::policy_linux::{
        AuthorizedTargets, IdentityRecheckCadence, is_init_pid_namespace, local_clock_domain,
        online_cpus, resolve_local_target,
    };
    use crate::syscall::{
        PERF_COUNT_SW_CPU_CLOCK, PERF_FLAG_FD_CLOEXEC, PERF_TYPE_SOFTWARE, PERF_TYPE_TRACEPOINT,
        PerfEventAttr, clock_monotonic_ns, open_readonly_cloexec, perf_event_open,
        read_to_string_openat,
    };
    use crate::types::{
        AcquisitionItem, AcquisitionProof, NativeClockDomain, NativeError, Reason, SamplingMethod,
        SanitizedEvent, SanitizedPayload, Target, TaskKey, validate_targets,
    };

    const TRACEFS_ROOTS: [&str; 2] = [
        "/sys/kernel/tracing/events/sched/",
        "/sys/kernel/debug/tracing/events/sched/",
    ];

    fn read_bounded_file(path: &str, limit: usize) -> Result<Vec<u8>, std::io::Error> {
        let mut f =
            open_readonly_cloexec(Path::new(path)).map_err(std::io::Error::from_raw_os_error)?;
        let mut buf = Vec::new();
        (&mut f).take((limit + 1) as u64).read_to_end(&mut buf)?;
        if buf.len() > limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "metadata exceeds limit",
            ));
        }
        Ok(buf)
    }

    /// Reads tracepoint numeric ID from tracefs, preserving `EACCES`/`EPERM` vs `ENOENT`
    /// (`D10.2-1`, `permission-cases.json` `tracefs-dac-denied`).
    pub fn read_tracepoint_id(
        event: &str,
    ) -> Result<u64, (CapabilityStatus, Reason, PermissionFailureReason)> {
        let mut saw_perm_denied = false;
        for root in TRACEFS_ROOTS {
            let path = format!("{root}{event}/id");
            match read_bounded_file(&path, 64) {
                Ok(bytes) => {
                    if let Ok(s) = core::str::from_utf8(&bytes)
                        && let Ok(id) = s.trim().parse::<u64>()
                        && id > 0
                    {
                        return Ok(id);
                    }
                }
                Err(e) => {
                    if matches!(e.raw_os_error(), Some(libc::EACCES) | Some(libc::EPERM)) {
                        saw_perm_denied = true;
                    }
                }
            }
        }
        Err(classify_tracefs_failure(saw_perm_denied))
    }

    /// Reads and validates the pinned Linux 6.1/6.6 tracefs format files for `sched_switch`,
    /// `sched_wakeup`, and `sched_wakeup_new`.
    pub fn load_scheduler_layouts(max_frames: u16) -> Result<Vec<NumericLayout>, NativeError> {
        if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
            return Err(NativeError::PlatformUnsupported);
        }
        let release_bytes = read_bounded_file("/proc/sys/kernel/osrelease", 256)
            .map_err(|_| NativeError::EventUnavailable)?;
        let release = core::str::from_utf8(&release_bytes).map_err(|_| NativeError::Invalid)?;
        let kernel = PinnedKernel::from_osrelease(release);
        if !kernel.is_supported() {
            return Err(NativeError::Capability {
                status: CapabilityStatus::Unsupported,
                reason: Reason::EventUnavailable,
            });
        }
        let mut layouts = Vec::with_capacity(3);
        for kind in SchedulerKind::ALL {
            let mut saw_perm_denied = false;
            let mut content: Option<Vec<u8>> = None;
            for root in TRACEFS_ROOTS {
                let path = format!("{root}{}/format", kind.as_str());
                match read_bounded_file(&path, 65_536) {
                    Ok(bytes) => {
                        content = Some(bytes);
                        break;
                    }
                    Err(e) => {
                        if matches!(e.raw_os_error(), Some(libc::EACCES) | Some(libc::EPERM)) {
                            saw_perm_denied = true;
                        }
                    }
                }
            }
            let Some(bytes) = content else {
                let (status, reason, _) = classify_tracefs_failure(saw_perm_denied);
                return Err(NativeError::Capability { status, reason });
            };
            let mut layout =
                parse_trace_format(kind, kernel, &bytes).map_err(|_| NativeError::Capability {
                    status: CapabilityStatus::Unsupported,
                    reason: Reason::EventUnavailable,
                })?;
            layout.max_frames = max_frames.min(127);
            layouts.push(layout);
        }
        Ok(layouts)
    }

    /// Probes `perf_event_open`, `/proc/sys/kernel/perf_event_paranoid` (including honest level-3
    /// check `O79-1`), `CapEff`, init-PID-namespace visibility, and tracefs permissions (`C10-2`,
    /// `D10.2-1`).
    pub fn probe_linux(targets: &[Target]) -> Result<NativeCapabilities, NativeError> {
        validate_targets(targets)?;
        let kernel = read_to_string_openat(Path::new("/proc/sys/kernel/osrelease"), 256)
            .unwrap_or_default()
            .trim()
            .to_owned();
        let paranoid = read_to_string_openat(Path::new("/proc/sys/kernel/perf_event_paranoid"), 64)
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok());
        let cap_eff = read_to_string_openat(Path::new("/proc/self/status"), 65_536)
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("CapEff:").map(|v| v.trim().to_owned()))
            });

        let mut cpu_status = CapabilityStatus::Supported;
        let mut cpu_detail = None;
        let mut reasons = vec![Reason::CoverageUnmeasured];
        let mut cpu_denied_for_paranoid = None;

        for t in targets {
            let actual = resolve_local_target(t.tgid)?;
            if actual.pid_namespace != t.pid_namespace
                || actual.process_start_ns != t.process_start_ns
            {
                return Err(NativeError::Invalid);
            }
            let attr = PerfEventAttr::for_probe(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_CPU_CLOCK);
            match perf_event_open(&attr, t.tgid as i32, -1, -1, PERF_FLAG_FD_CLOEXEC) {
                Ok(_fd) => {
                    cpu_denied_for_paranoid = Some(false);
                }
                Err(errno) => {
                    let (st, r) = classify_perf_errno(errno);
                    cpu_status = st;
                    reasons.push(r);
                    if st == CapabilityStatus::Denied {
                        cpu_denied_for_paranoid = Some(true);
                        cpu_detail = Some(if paranoid.is_some_and(|p| p >= 3) {
                            PermissionFailureReason::PerfEventParanoidDenied
                        } else {
                            PermissionFailureReason::UnknownPermissionDenied
                        });
                    }
                    break;
                }
            }
        }

        let level3 = probe_paranoid_level3(paranoid, cpu_denied_for_paranoid);

        let mut off_cpu_status = CapabilityStatus::Supported;
        let mut sched_detail = None;
        if !is_init_pid_namespace() {
            off_cpu_status = CapabilityStatus::Unsupported;
            reasons.push(Reason::EventUnavailable);
        }
        if off_cpu_status == CapabilityStatus::Supported {
            for kind in SchedulerKind::ALL {
                match read_tracepoint_id(kind.as_str()) {
                    Ok(id) => {
                        let attr = PerfEventAttr::for_probe(PERF_TYPE_TRACEPOINT, id);
                        if let Err(errno) = perf_event_open(&attr, -1, 0, -1, PERF_FLAG_FD_CLOEXEC)
                        {
                            let (st, r) = classify_perf_errno(errno);
                            off_cpu_status = st;
                            reasons.push(r);
                            if st == CapabilityStatus::Denied {
                                sched_detail = Some(PermissionFailureReason::HostCapabilityDenied);
                            }
                            break;
                        }
                    }
                    Err((st, r, detail)) => {
                        off_cpu_status = st;
                        reasons.push(r);
                        sched_detail = Some(detail);
                        break;
                    }
                }
            }
        }

        let scope = if off_cpu_status == CapabilityStatus::Supported {
            "system_wide_scheduler_read_operator_authorized"
        } else {
            "target_only"
        };

        Ok(NativeCapabilities {
            kernel,
            config: "unmeasured".to_owned(),
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            permissions: Permissions {
                perf_event_paranoid: paranoid,
                effective_capabilities: cap_eff,
                cpu_event_open: cpu_status,
                scheduler_event_open: off_cpu_status,
                cpu_failure_detail: cpu_detail,
                scheduler_failure_detail: sched_detail,
                level3_enforcement: level3,
            },
            frame_coverage: Coverage::unmeasured(),
            thread_coverage: Coverage::unmeasured(),
            cpu: cpu_status,
            off_cpu: off_cpu_status,
            runqueue_split: off_cpu_status,
            reasons,
            acquisition_scope: Some(scope.to_owned()),
        })
    }

    /// Live task-scoped CPU sampling session (`PERF_COUNT_SW_CPU_CLOCK` or explicit
    /// `PERF_COUNT_HW_CPU_CYCLES`, NO silent fallback).
    pub struct LiveCpuSession {
        domain: NativeClockDomain,
        rings: Vec<PerfRing>,
        cadence: IdentityRecheckCadence,
        sequence: u64,
        stopped: bool,
    }

    impl LiveCpuSession {
        /// Opens and enables one CPU sampling ring per authorized task with shared approved builds.
        pub fn start(
            tasks: &[TaskKey],
            cfg: &CaptureConfig,
            method: SamplingMethod,
            approved_builds: &[String],
        ) -> Result<Self, NativeError> {
            Self::start_with_builds(tasks, cfg, method, |_| approved_builds.to_vec())
        }

        /// Opens and enables one CPU sampling ring per authorized task, binding each task to its
        /// own target process's approved GNU build IDs.
        pub fn start_authorized(
            authorized: &AuthorizedTargets,
            cfg: &CaptureConfig,
            method: SamplingMethod,
        ) -> Result<Self, NativeError> {
            Self::start_with_builds(authorized.authorized_tasks(), cfg, method, |task| {
                authorized.approved_builds(task.tgid)
            })
        }

        fn start_with_builds<F>(
            tasks: &[TaskKey],
            cfg: &CaptureConfig,
            method: SamplingMethod,
            mut builds_for: F,
        ) -> Result<Self, NativeError>
        where
            F: FnMut(&TaskKey) -> Vec<String>,
        {
            cfg.validate()?;
            if tasks.is_empty() {
                return Err(NativeError::TargetIdentity);
            }
            let domain = local_clock_domain()?;
            let mut rings = Vec::with_capacity(tasks.len());
            for task in tasks {
                if !task.valid(&domain) {
                    return Err(NativeError::TargetIdentity);
                }
                let builds = builds_for(task);
                let ring = PerfRing::open_thread_cpu(
                    task.clone(),
                    cfg.ring_bytes,
                    cfg.max_frames as u16,
                    method,
                    builds,
                )?;
                rings.push(ring);
            }
            for ring in &mut rings {
                ring.enable()?;
            }
            let now_ns = clock_monotonic_ns().map_err(|_| NativeError::AcquisitionFailed)?;
            let mut cadence = IdentityRecheckCadence::new();
            cadence.record_recheck_success(now_ns);
            Ok(Self {
                domain,
                rings,
                cadence,
                sequence: 0,
                stopped: false,
            })
        }

        pub fn domain(&self) -> &NativeClockDomain {
            &self.domain
        }

        pub fn proven_through_ns(&self) -> u64 {
            self.cadence.proven_through_ns()
        }

        /// Drains all currently available sanitized events from all rings, enforcing the
        /// `<= 100 ms` CPU stream identity/liveness recheck cadence (`O39-1`).
        pub fn drain_available(
            &mut self,
            max_events: usize,
        ) -> Result<Vec<SanitizedEvent>, NativeError> {
            if !self.stopped {
                let now_ns = clock_monotonic_ns().map_err(|_| NativeError::AcquisitionFailed)?;
                if self.cadence.needs_cpu_recheck(now_ns) {
                    for ring in &self.rings {
                        if ring.exited()? {
                            return Err(NativeError::ThreadCoverageChanged);
                        }
                    }
                    self.cadence.record_recheck_success(now_ns);
                }
            }
            let mut out = Vec::new();
            for ring in &mut self.rings {
                while out.len() < max_events {
                    let before_tail = ring.tail();
                    if let Some(mut ev) = ring.drain_cpu_event(&self.domain)? {
                        self.sequence += 1;
                        ev.sequence = self.sequence;
                        ev.validate()?;
                        out.push(ev);
                    }
                    if ring.tail() == before_tail {
                        break;
                    }
                }
            }
            Ok(out)
        }

        pub fn stop(&mut self) -> Result<(), NativeError> {
            if self.stopped {
                return Ok(());
            }
            for ring in &mut self.rings {
                ring.disable()?;
            }
            self.stopped = true;
            Ok(())
        }
    }

    struct SchedulerRing {
        ring: PerfRing,
        layout: NumericLayout,
        cpu: u32,
    }

    /// Coupled per-CPU scheduler tracepoint + per-thread CPU acquisition session (`C10-2`, `O39-1`).
    pub struct LiveSchedulerSession {
        domain: NativeClockDomain,
        cpus: Vec<u32>,
        sched_rings: Vec<SchedulerRing>,
        cpu_rings: Vec<PerfRing>,
        authorized: AuthorizedTargets,
        cadence: IdentityRecheckCadence,
        start_ns: u64,
        last_progress_ns: u64,
        end_ns: Option<u64>,
        sequence: u64,
        topology_sent: bool,
        final_sent: bool,
        next_cpu_idx: usize,
        next_sched_idx: usize,
    }

    impl LiveSchedulerSession {
        pub fn start(
            authorized: AuthorizedTargets,
            cfg: &CaptureConfig,
            cpu_method: SamplingMethod,
        ) -> Result<Self, NativeError> {
            cfg.validate()?;
            if !is_init_pid_namespace() {
                return Err(NativeError::Capability {
                    status: CapabilityStatus::Unsupported,
                    reason: Reason::EventUnavailable,
                });
            }
            let layouts = load_scheduler_layouts(cfg.max_frames as u16)?;
            let cpus = online_cpus()?;
            let domain = local_clock_domain()?;
            let tasks = authorized.authorized_tasks().to_vec();
            if tasks.is_empty() {
                return Err(NativeError::TargetIdentity);
            }
            let mut sched_rings = Vec::with_capacity(cpus.len() * layouts.len());
            for &cpu in &cpus {
                for &layout in &layouts {
                    let ring = PerfRing::open_scheduler_cpu(
                        cpu,
                        layout.event_id,
                        cfg.ring_bytes,
                        layout.max_frames,
                    )?;
                    sched_rings.push(SchedulerRing { ring, layout, cpu });
                }
            }
            let mut cpu_rings = Vec::with_capacity(tasks.len());
            for task in &tasks {
                let builds = authorized.approved_builds(task.tgid);
                let ring = PerfRing::open_thread_cpu(
                    task.clone(),
                    cfg.ring_bytes,
                    cfg.max_frames as u16,
                    cpu_method,
                    builds,
                )?;
                cpu_rings.push(ring);
            }
            for sr in &mut sched_rings {
                sr.ring.enable()?;
            }
            for cr in &mut cpu_rings {
                cr.enable()?;
            }
            let start_ns = clock_monotonic_ns().map_err(|_| NativeError::AcquisitionFailed)?;
            let mut cadence = IdentityRecheckCadence::new();
            cadence.record_recheck_success(start_ns);
            Ok(Self {
                domain,
                cpus,
                sched_rings,
                cpu_rings,
                authorized,
                cadence,
                start_ns,
                last_progress_ns: start_ns,
                end_ns: None,
                sequence: 0,
                topology_sent: false,
                final_sent: false,
                next_cpu_idx: 0,
                next_sched_idx: 0,
            })
        }

        pub fn proven_through_ns(&self) -> u64 {
            self.cadence.proven_through_ns()
        }

        /// Polls one batch of items (topology proof, sanitized events filtered to authorized tasks
        /// BEFORE buffering, periodic drained-prefix progress proofs, or final proof).
        pub fn poll_items(
            &mut self,
            max_items: usize,
        ) -> Result<Vec<AcquisitionItem>, NativeError> {
            let mut items = Vec::new();
            if !self.topology_sent {
                self.topology_sent = true;
                items.push(AcquisitionItem::Proof(AcquisitionProof {
                    domain: self.domain.clone(),
                    cpus: self.cpus.clone(),
                    through_ns: self.start_ns,
                    final_proof: false,
                    progress: false,
                }));
            }
            let now_ns = clock_monotonic_ns().map_err(|_| NativeError::AcquisitionFailed)?;
            if self.end_ns.is_none() && self.cadence.needs_scheduler_recheck(now_ns) {
                for ring in &self.cpu_rings {
                    if ring.exited()? {
                        return Err(NativeError::ThreadCoverageChanged);
                    }
                }
                let current_cpus = online_cpus()?;
                if current_cpus != self.cpus {
                    return Err(NativeError::TopologyChanged);
                }
                self.cadence.record_recheck_success(now_ns);
            }

            let want_progress = self.end_ns.is_none()
                && now_ns.saturating_sub(self.last_progress_ns) >= SCHEDULER_PROGRESS_INTERVAL_NS;
            let pass_start_ns = if want_progress {
                clock_monotonic_ns().map_err(|_| NativeError::AcquisitionFailed)?
            } else {
                0
            };

            let authorized_tasks = self.authorized.authorized_tasks().to_vec();
            let domain = self.domain.clone();
            let mut had_record = false;
            let mut all_rings_emptied = true;

            // Drain per-thread CPU rings first (round-robin) so `PERF_RECORD_COMM` (execve),
            // `PERF_RECORD_FORK`/`EXIT`, and CPU samples are never starved by scheduler bursts.
            let cpu_len = self.cpu_rings.len();
            let cpu_start = if cpu_len > 0 {
                self.next_cpu_idx % cpu_len
            } else {
                0
            };
            for step in 0..cpu_len {
                let idx = (cpu_start + step) % cpu_len;
                let cr = &mut self.cpu_rings[idx];
                loop {
                    if items.len() >= max_items {
                        all_rings_emptied = false;
                        self.next_cpu_idx = (idx + 1) % cpu_len;
                        break;
                    }
                    let before = cr.tail();
                    if let Some(mut ev) = cr.drain_cpu_event(&domain)? {
                        had_record = true;
                        if matches!(ev.payload, SanitizedPayload::Loss(_)) {
                            if let Some(end) = self.end_ns
                                && ev.time_ns > end
                            {
                                ev.time_ns = end;
                            }
                        } else if ev.time_ns < self.start_ns
                            || self.end_ns.is_some_and(|e| ev.time_ns > e)
                        {
                            continue;
                        }
                        self.sequence += 1;
                        ev.sequence = self.sequence;
                        ev.validate()?;
                        items.push(AcquisitionItem::Event(ev));
                    }
                    if cr.tail() == before {
                        break;
                    }
                    had_record = true;
                }
                if !all_rings_emptied {
                    break;
                }
            }

            // Drain per-CPU scheduler rings round-robin so a busy CPU never starves other CPUs.
            let sched_len = self.sched_rings.len();
            let sched_start = if sched_len > 0 {
                self.next_sched_idx % sched_len
            } else {
                0
            };
            if all_rings_emptied {
                for step in 0..sched_len {
                    let idx = (sched_start + step) % sched_len;
                    let sr = &mut self.sched_rings[idx];
                    loop {
                        if items.len() >= max_items {
                            all_rings_emptied = false;
                            self.next_sched_idx = (idx + 1) % sched_len;
                            break;
                        }
                        let mut produced: Option<SanitizedEvent> = None;
                        let consumed = sr.ring.consume(|view| {
                            let rec_type = view.u32_at(0).unwrap_or(0);
                            if rec_type == PERF_RECORD_SAMPLE {
                                if view.len() < 32 || view.u32_at(24) != Some(sr.cpu) {
                                    return Err(NativeError::RingMalformed);
                                }
                                produced = decode_scheduler_record(
                                    view,
                                    &sr.layout,
                                    &domain,
                                    &authorized_tasks,
                                )?;
                                Ok(())
                            } else if matches!(
                                rec_type,
                                PERF_RECORD_LOST
                                    | PERF_RECORD_LOST_SAMPLES
                                    | PERF_RECORD_THROTTLE
                                    | PERF_RECORD_UNTHROTTLE
                            ) {
                                let (loss, t) = decode_cpu_loss(view)?;
                                produced = Some(SanitizedEvent {
                                    time_ns: t,
                                    cpu: sr.cpu,
                                    sequence: 0,
                                    domain: domain.clone(),
                                    task: None,
                                    payload: SanitizedPayload::Loss(loss),
                                });
                                Ok(())
                            } else {
                                Err(NativeError::RingMalformed)
                            }
                        })?;
                        if !consumed {
                            break;
                        }
                        had_record = true;
                        if let Some(mut ev) = produced {
                            if matches!(ev.payload, SanitizedPayload::Loss(_)) {
                                if let Some(end) = self.end_ns
                                    && ev.time_ns > end
                                {
                                    ev.time_ns = end;
                                }
                            } else if ev.time_ns < self.start_ns
                                || self.end_ns.is_some_and(|e| ev.time_ns > e)
                            {
                                continue;
                            }
                            self.sequence += 1;
                            ev.sequence = self.sequence;
                            ev.validate()?;
                            items.push(AcquisitionItem::Event(ev));
                        }
                    }
                    if !all_rings_emptied {
                        break;
                    }
                }
            }

            if all_rings_emptied
                && want_progress
                && pass_start_ns > self.start_ns
                && pass_start_ns > self.last_progress_ns
            {
                self.last_progress_ns = pass_start_ns;
                items.push(AcquisitionItem::Proof(AcquisitionProof {
                    domain: self.domain.clone(),
                    cpus: self.cpus.clone(),
                    through_ns: pass_start_ns,
                    final_proof: false,
                    progress: true,
                }));
            }

            if let Some(end) = self.end_ns
                && !had_record
                && items.is_empty()
                && !self.final_sent
            {
                self.final_sent = true;
                items.push(AcquisitionItem::Proof(AcquisitionProof {
                    domain: self.domain.clone(),
                    cpus: self.cpus.clone(),
                    through_ns: end,
                    final_proof: true,
                    progress: false,
                }));
            }
            Ok(items)
        }

        pub fn stop(&mut self) -> Result<(), NativeError> {
            if self.end_ns.is_some() {
                return Ok(());
            }
            let cutoff = clock_monotonic_ns().map_err(|_| NativeError::AcquisitionFailed)?;
            for sr in &mut self.sched_rings {
                sr.ring.disable()?;
            }
            for cr in &mut self.cpu_rings {
                cr.disable()?;
            }
            self.end_ns = Some(cutoff);
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_sched::*;
