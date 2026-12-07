// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Closed sanitized numeric event union, target identities, and interval contracts for native
//! Linux CPU and off-CPU profiling (`C10-2`, `D10.2-1`, `R08-1`).
//!
//! # Privacy & Field Disposition Boundary (`C10-2`, `D10.2-1`, `R08-1`)
//!
//! Native acquisition reads ONLY allowlisted numeric offsets from kernel ring records and `/proc`
//! metadata. Raw perf records are NEVER persisted or transmitted, and command names (`comm`),
//! command lines (`/proc/<pid>/cmdline`), process environments (`/proc/<pid>/environ`), raw stack
//! memory bytes, heap bytes, local variables, or CPU register dumps are NEVER copied, logged,
//! stored, or emitted.
//!
//! See [`FIELD_DISPOSITIONS`] for the authoritative table distinguishing fields read temporarily
//! in memory from fields that may be persisted or transmitted.

use core::fmt;
use serde::{Deserialize, Serialize};

/// Maximum strict JSON wire payload size for a single [`SanitizedEvent`] (64 KiB).
pub const MAX_SANITIZED_EVENT_JSON_BYTES: usize = 64 << 10;

/// Maximum number of targets per native capture request.
pub const MAX_TARGETS: usize = 64;

/// Maximum number of approved GNU build IDs per target.
pub const MAX_ALLOWED_BUILD_IDS: usize = 256;

/// Maximum callchain depth allowed in a sanitized CPU sample or switch-out record.
pub const MAX_CALLCHAIN_FRAMES: usize = 128;

/// Fixed CPU sampling frequency (99 Hz).
pub const FIXED_CPU_HZ: u32 = 99;

/// Upper exclusive bound of canonical 64-bit user-space instruction pointers (`1 << 56`).
pub const USER_SPACE_END: u64 = 1u64 << 56;

/// Lowest `PERF_CONTEXT_*` sentinel value (`u64::MAX - 4094`). Instruction pointers at or above
/// this threshold are kernel context sentinels, never valid user addresses.
pub const PERF_CONTEXT_FLOOR: u64 = u64::MAX - 4094;

/// Whether a kernel/proc field is read transiently in-process, never read at all, or permitted in
/// persisted/transmitted sanitized records (`R08-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    /// Read only transiently in the helper/collector to verify identity or resolve offsets;
    /// immediately discarded and never copied into events, logs, or exported batches.
    TemporaryReadOnly,
    /// Never opened or read by native acquisition or host/agent collectors.
    NeverRead,
    /// Allowlisted numeric or opaque identity permitted in sanitized events and C04 exports.
    PersistedOrTransmitted,
}

/// Auditable row documenting one field's privacy disposition (`R08-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldDisposition {
    pub source: &'static str,
    pub field: &'static str,
    pub disposition: Disposition,
    pub rationale: &'static str,
}

/// Authoritative privacy boundary table distinguishing temporary-read, never-read, and
/// persisted/transmitted fields (`C10-2`, `D10.2-1`, `R08-1`).
pub const FIELD_DISPOSITIONS: &[FieldDisposition] = &[
    FieldDisposition {
        source: "perf_event_sample",
        field: "ip, callchain_user_ips, time_ns, cpu, period, tgid, tid",
        disposition: Disposition::PersistedOrTransmitted,
        rationale: "Allowlisted numeric sampling fields after user-space IP filtering and target authorization.",
    },
    FieldDisposition {
        source: "tracefs:sched_switch",
        field: "prev_pid, next_pid, prev_state",
        disposition: Disposition::PersistedOrTransmitted,
        rationale: "Mapped to authorized TaskKey + pinned Linux 6.1/6.6 prev_state classification; foreign tasks dropped before buffering.",
    },
    FieldDisposition {
        source: "tracefs:sched_switch",
        field: "prev_comm, next_comm",
        disposition: Disposition::NeverRead,
        rationale: "Command names are never read from the tracepoint payload or exported.",
    },
    FieldDisposition {
        source: "perf_record_mmap2",
        field: "addr, len, pgoff, prot, build_id",
        disposition: Disposition::PersistedOrTransmitted,
        rationale: "Emitted only as approved GNU build ID + file-relative offset or closed FrameReason.",
    },
    FieldDisposition {
        source: "perf_record_mmap2",
        field: "filename, dev_major, dev_minor, ino",
        disposition: Disposition::TemporaryReadOnly,
        rationale: "Filename is skipped by reading the fixed trailer from record end; dev/ino distinguish anonymous memory from files and are never exported.",
    },
    FieldDisposition {
        source: "procfs",
        field: "/proc/<pid>/stat starttime, /proc/<pid>/status Tgid+NSpid, /proc/<pid>/ns/pid, /proc/<pid>/cgroup, /proc/<pid>/exe build-id",
        disposition: Disposition::TemporaryReadOnly,
        rationale: "Read transiently to bind and recheck process/thread identity; comm in /proc/<pid>/stat is skipped in place and /proc/<pid>/exe path is never exported.",
    },
    FieldDisposition {
        source: "procfs",
        field: "/proc/<pid>/cmdline, /proc/<pid>/environ, /proc/<pid>/mem, /proc/<pid>/maps paths",
        disposition: Disposition::NeverRead,
        rationale: "Command lines, environments, process heap/locals, and raw paths are strictly excluded.",
    },
    FieldDisposition {
        source: "perf_event_sample",
        field: "PERF_SAMPLE_STACK_USER, PERF_SAMPLE_REGS_USER, PERF_SAMPLE_REGS_INTR, raw ring bytes",
        disposition: Disposition::NeverRead,
        rationale: "Never requested in perf_event_attr and raw perf ring records are never persisted.",
    },
];

/// Typed, content-free error taxonomy for native profiling and helper IPC.
/// Never carries file paths, command lines, PIDs, or raw errno strings across protocol boundaries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativeError {
    Invalid,
    TooManyTargets,
    ResourceBudget,
    TargetIdentity,
    AuthorizationDenied,
    PermissionDenied,
    EventUnavailable,
    TracefsUnavailable,
    PlatformUnsupported,
    RingMalformed,
    RingOverwrite,
    AcquisitionClosed,
    AcquisitionFailed,
    AcquisitionPending,
    ThreadCoverageChanged,
    TopologyChanged,
    ProgressRequired,
    SourceComplete,
    CorrelationLate,
    CorrelationClock,
    PidNamespaceUnproven,
    Capability {
        status: crate::capability::CapabilityStatus,
        reason: Reason,
    },
}

impl NativeError {
    /// Maps an error to the closed, content-free helper IPC error code vocabulary.
    pub const fn helper_error_code(&self) -> &'static str {
        match self {
            NativeError::AuthorizationDenied => "authorization_denied",
            NativeError::TopologyChanged => "topology_changed",
            NativeError::ResourceBudget => "resource_limit",
            NativeError::ThreadCoverageChanged => "thread_coverage_changed",
            NativeError::TargetIdentity | NativeError::PidNamespaceUnproven => "generation_changed",
            NativeError::RingOverwrite => "loss",
            NativeError::AcquisitionPending | NativeError::EventUnavailable => "event_unavailable",
            NativeError::TracefsUnavailable => "tracefs_unavailable",
            NativeError::PermissionDenied => "permission_denied",
            NativeError::PlatformUnsupported => "platform_unsupported",
            NativeError::Capability { status, .. } => match status {
                crate::capability::CapabilityStatus::Denied => "permission_denied",
                crate::capability::CapabilityStatus::Unsupported => "event_unavailable",
                crate::capability::CapabilityStatus::Supported
                | crate::capability::CapabilityStatus::Error => "acquisition_failed",
            },
            NativeError::Invalid
            | NativeError::TooManyTargets
            | NativeError::RingMalformed
            | NativeError::AcquisitionClosed
            | NativeError::AcquisitionFailed
            | NativeError::ProgressRequired
            | NativeError::SourceComplete
            | NativeError::CorrelationLate
            | NativeError::CorrelationClock => "acquisition_failed",
        }
    }

    /// Reconstructs a typed error from a helper IPC error code.
    pub fn from_helper_error_code(code: &str) -> Self {
        match code {
            "authorization_denied" => NativeError::AuthorizationDenied,
            "topology_changed" => NativeError::TopologyChanged,
            "resource_limit" => NativeError::ResourceBudget,
            "permission_denied" => NativeError::PermissionDenied,
            "event_unavailable" => NativeError::EventUnavailable,
            "tracefs_unavailable" => NativeError::TracefsUnavailable,
            "platform_unsupported" => NativeError::PlatformUnsupported,
            "generation_changed" => NativeError::TargetIdentity,
            "thread_coverage_changed" => NativeError::ThreadCoverageChanged,
            "loss" => NativeError::RingOverwrite,
            _ => NativeError::AcquisitionFailed,
        }
    }
}

impl fmt::Display for NativeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NativeError::Invalid => f.write_str("invalid native record"),
            NativeError::TooManyTargets => f.write_str("native target count exceeded"),
            NativeError::ResourceBudget => f.write_str("native resource budget exceeded"),
            NativeError::TargetIdentity => f.write_str("invalid native target identity"),
            NativeError::AuthorizationDenied => {
                f.write_str("native profiling: local operator authorization denied")
            }
            NativeError::PermissionDenied => f.write_str("native profiling: permission denied"),
            NativeError::EventUnavailable => f.write_str("native profiling: event unavailable"),
            NativeError::TracefsUnavailable => f.write_str("native profiling: tracefs unavailable"),
            NativeError::PlatformUnsupported => {
                f.write_str("native profiling: platform unsupported")
            }
            NativeError::RingMalformed => f.write_str("native profiling: malformed perf ring"),
            NativeError::RingOverwrite => f.write_str("native profiling: perf ring overwritten"),
            NativeError::AcquisitionClosed => f.write_str("native profiling: acquisition closed"),
            NativeError::AcquisitionFailed => f.write_str("native profiling: acquisition failed"),
            NativeError::AcquisitionPending => f.write_str("native profiling: acquisition pending"),
            NativeError::ThreadCoverageChanged => {
                f.write_str("native profiling: thread topology changed; restart capture")
            }
            NativeError::TopologyChanged => {
                f.write_str("native profiling: CPU topology changed; restart capture")
            }
            NativeError::ProgressRequired => {
                f.write_str("native profiling: explicit acquisition progress consumer required")
            }
            NativeError::SourceComplete => {
                f.write_str("native profiling: stopped source completely drained")
            }
            NativeError::CorrelationLate => {
                f.write_str("native correlation record outside committed prefix")
            }
            NativeError::CorrelationClock => f.write_str("native correlation clock mismatch"),
            NativeError::PidNamespaceUnproven => {
                f.write_str("invalid native target identity: /proc PID namespace unproven")
            }
            NativeError::Capability { status, reason } => {
                write!(
                    f,
                    "native profiling: {}: {}",
                    status.as_str(),
                    reason.as_str()
                )
            }
        }
    }
}

impl std::error::Error for NativeError {}

/// An identity/topology failure from a running acquisition carrying the event-clock instant
/// (`proven_through_ns`) at which identity was last proven (0 if never proven).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityError {
    pub error: NativeError,
    pub proven_through_ns: u64,
}

impl IdentityError {
    pub const fn new(error: NativeError, proven_through_ns: u64) -> Self {
        Self {
            error,
            proven_through_ns,
        }
    }
}

/// Returns whether `s` is a valid lowercase hexadecimal GNU build ID (2..=128 even hex chars).
pub fn valid_build_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 2 || bytes.len() > 128 || !bytes.len().is_multiple_of(2) {
        return false;
    }
    bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns whether `s` is a safe opaque identifier (`1..=128` ASCII `[A-Za-z0-9-]`).
pub fn safe_identity(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-'))
}

/// Returns whether `ip` is a canonical non-zero user-space instruction pointer.
pub const fn safe_user_ip(ip: u64) -> bool {
    ip != 0 && ip < USER_SPACE_END && ip < PERF_CONTEXT_FLOOR
}

/// Native acquisition target descriptor (`C10-1`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub cgroup_id: u64,
    pub pid_namespace: u64,
    pub tgid: u32,
    pub process_start_ns: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_build_ids: Vec<String>,
}

impl Target {
    pub fn validate(&self) -> Result<(), NativeError> {
        if self.pid_namespace == 0
            || self.tgid == 0
            || self.process_start_ns == 0
            || self.allowed_build_ids.len() > MAX_ALLOWED_BUILD_IDS
        {
            return Err(NativeError::TargetIdentity);
        }
        for id in &self.allowed_build_ids {
            if !valid_build_id(id) {
                return Err(NativeError::Invalid);
            }
        }
        Ok(())
    }
}

/// Validates a target list (`1..=64` valid targets).
pub fn validate_targets(targets: &[Target]) -> Result<(), NativeError> {
    if targets.is_empty() {
        return Err(NativeError::TargetIdentity);
    }
    if targets.len() > MAX_TARGETS {
        return Err(NativeError::TooManyTargets);
    }
    for t in targets {
        t.validate()?;
    }
    Ok(())
}

/// Host + boot clock domain for native acquisition streams (`C10-3`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeClockDomain {
    pub host_id: String,
    pub boot_id: String,
}

impl NativeClockDomain {
    pub fn valid(&self) -> bool {
        safe_identity(&self.host_id) && safe_identity(&self.boot_id)
    }
}

/// Authorized task identity keyed on `(boot_id, pid_namespace, tgid, tid, process_start_ns, generation)` (`C10-3`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskKey {
    pub boot_id: String,
    pub pid_namespace: u64,
    pub tgid: u32,
    pub tid: u32,
    pub process_start_ns: u64,
    pub generation: u64,
}

impl TaskKey {
    pub fn valid(&self, domain: &NativeClockDomain) -> bool {
        self.boot_id == domain.boot_id
            && self.pid_namespace != 0
            && self.tgid != 0
            && self.tid != 0
            && self.process_start_ns != 0
            && self.generation != 0
    }

    pub fn process_key(&self) -> ProcessKey {
        ProcessKey {
            boot_id: self.boot_id.clone(),
            pid_namespace: self.pid_namespace,
            tgid: self.tgid,
            process_start_ns: self.process_start_ns,
            generation: self.generation,
        }
    }
}

/// Process-scoped key binding mappings without inventing a thread identity.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessKey {
    pub boot_id: String,
    pub pid_namespace: u64,
    pub tgid: u32,
    pub process_start_ns: u64,
    pub generation: u64,
}

impl ProcessKey {
    pub fn valid(&self, domain: &NativeClockDomain) -> bool {
        self.boot_id == domain.boot_id
            && self.pid_namespace != 0
            && self.tgid != 0
            && self.process_start_ns != 0
            && self.generation != 0
    }
}

/// Capture mode authorized by operator policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CaptureMode {
    #[serde(rename = "cpu")]
    Cpu,
    #[serde(rename = "cpu_offcpu")]
    CpuOffCpu,
}

impl CaptureMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            CaptureMode::Cpu => "cpu",
            CaptureMode::CpuOffCpu => "cpu_offcpu",
        }
    }
}

/// CPU sampling method. No silent fallback between hardware cycles and software CPU clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SamplingMethod {
    #[serde(rename = "software_cpu_clock")]
    SoftwareCpuClock,
    #[serde(rename = "hardware_cycles")]
    HardwareCycles,
}

impl SamplingMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            SamplingMethod::SoftwareCpuClock => "software_cpu_clock",
            SamplingMethod::HardwareCycles => "hardware_cycles",
        }
    }

    pub const fn expected_unit(self) -> Unit {
        match self {
            SamplingMethod::SoftwareCpuClock => Unit::CpuClockNanoseconds,
            SamplingMethod::HardwareCycles => Unit::HardwareCycles,
        }
    }
}

/// Closed measurement unit vocabulary (`C10-3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Unit {
    #[serde(rename = "engine_samples")]
    EngineSamples,
    #[serde(rename = "native_samples")]
    NativeSamples,
    #[serde(rename = "nanoseconds")]
    Nanoseconds,
    #[serde(rename = "cpu_clock_nanoseconds")]
    CpuClockNanoseconds,
    #[serde(rename = "hardware_cycles")]
    HardwareCycles,
}

impl Unit {
    pub const fn as_str(self) -> &'static str {
        match self {
            Unit::EngineSamples => "engine_samples",
            Unit::NativeSamples => "native_samples",
            Unit::Nanoseconds => "nanoseconds",
            Unit::CpuClockNanoseconds => "cpu_clock_nanoseconds",
            Unit::HardwareCycles => "hardware_cycles",
        }
    }

    pub const fn is_summable(self) -> bool {
        matches!(
            self,
            Unit::EngineSamples | Unit::NativeSamples | Unit::Nanoseconds
        )
    }
}

/// Typed measurement value paired with its unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Measure {
    pub unit: Unit,
    pub value: u64,
}

impl Measure {
    pub const fn new(unit: Unit, value: u64) -> Self {
        Self { unit, value }
    }

    /// Checked addition of two compatible, summable measures.
    pub fn checked_add(self, rhs: Measure) -> Result<Measure, NativeError> {
        if self.unit != rhs.unit || !self.unit.is_summable() {
            return Err(NativeError::Invalid);
        }
        let value = self
            .value
            .checked_add(rhs.value)
            .ok_or(NativeError::Invalid)?;
        Ok(Measure {
            unit: self.unit,
            value,
        })
    }
}

/// Closed callchain privilege-context marker translated from Linux `PERF_CONTEXT_*` sentinels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CallchainContext {
    #[serde(rename = "hypervisor")]
    Hypervisor,
    #[serde(rename = "kernel")]
    Kernel,
    #[serde(rename = "user")]
    User,
    #[serde(rename = "guest")]
    Guest,
    #[serde(rename = "guest_kernel")]
    GuestKernel,
    #[serde(rename = "guest_user")]
    GuestUser,
}

/// Closed callchain element: either a sanitized user-space IP or a context marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallchainEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<CallchainContext>,
}

impl CallchainEntry {
    pub const fn from_ip(ip: u64) -> Self {
        Self {
            ip: Some(ip),
            context: None,
        }
    }

    pub const fn from_context(ctx: CallchainContext) -> Self {
        Self {
            ip: None,
            context: Some(ctx),
        }
    }

    pub fn valid(&self) -> bool {
        match (self.ip, self.context) {
            (None, Some(_)) => true,
            (Some(ip), None) => ip != 0 && ip < PERF_CONTEXT_FLOOR,
            _ => false,
        }
    }
}

/// Closed acquisition, coverage, loss, and callchain reason vocabulary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Reason {
    #[serde(rename = "platform_unsupported")]
    PlatformUnsupported,
    #[serde(rename = "permission_denied")]
    PermissionDenied,
    #[serde(rename = "tracefs_unavailable")]
    TracefsUnavailable,
    #[serde(rename = "event_unavailable")]
    EventUnavailable,
    #[serde(rename = "coverage_unmeasured")]
    CoverageUnmeasured,
    #[serde(rename = "acquisition_pending")]
    AcquisitionPending,
    #[serde(rename = "callchain_truncated")]
    CallchainTruncated,
    #[serde(rename = "records_lost")]
    RecordsLost,
    #[serde(rename = "generation_changed")]
    GenerationChanged,
    #[serde(rename = "clock_uncertain")]
    ClockUncertain,
    #[serde(rename = "frame_unresolved")]
    FrameUnresolved,
    #[serde(rename = "missing_switch_callchain")]
    MissingSwitchCallchain,
    #[serde(rename = "missing_callchain")]
    MissingCallchain,
    #[serde(rename = "throttled")]
    Throttled,
    #[serde(rename = "unthrottled")]
    Unthrottled,
    #[serde(rename = "samples_lost")]
    SamplesLost,
}

impl Reason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Reason::PlatformUnsupported => "platform_unsupported",
            Reason::PermissionDenied => "permission_denied",
            Reason::TracefsUnavailable => "tracefs_unavailable",
            Reason::EventUnavailable => "event_unavailable",
            Reason::CoverageUnmeasured => "coverage_unmeasured",
            Reason::AcquisitionPending => "acquisition_pending",
            Reason::CallchainTruncated => "callchain_truncated",
            Reason::RecordsLost => "records_lost",
            Reason::GenerationChanged => "generation_changed",
            Reason::ClockUncertain => "clock_uncertain",
            Reason::FrameUnresolved => "frame_unresolved",
            Reason::MissingSwitchCallchain => "missing_switch_callchain",
            Reason::MissingCallchain => "missing_callchain",
            Reason::Throttled => "throttled",
            Reason::Unthrottled => "unthrottled",
            Reason::SamplesLost => "samples_lost",
        }
    }

    pub const fn is_callchain_reason(self) -> bool {
        matches!(
            self,
            Reason::CallchainTruncated
                | Reason::FrameUnresolved
                | Reason::MissingSwitchCallchain
                | Reason::MissingCallchain
        )
    }
}

/// Frame-level symbolication/mapping reason (distinct from acquisition [`Reason`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FrameReason {
    #[serde(rename = "frame_unresolved")]
    FrameUnresolved,
    #[serde(rename = "missing_frame_pointer_or_callchain")]
    MissingFramePointerOrCallchain,
    #[serde(rename = "callchain_truncated")]
    CallchainTruncated,
    #[serde(rename = "build_not_approved")]
    BuildNotApproved,
    #[serde(rename = "deleted_executable")]
    DeletedExecutable,
    #[serde(rename = "generation_changed")]
    GenerationChanged,
    #[serde(rename = "jit_or_anonymous_map_unavailable")]
    JitOrAnonymousMapUnavailable,
    #[serde(rename = "jit_map_expired")]
    JitMapExpired,
    #[serde(rename = "artifact_unavailable")]
    ArtifactUnavailable,
    #[serde(rename = "artifact_denied")]
    ArtifactDenied,
    #[serde(rename = "invalid_elf_artifact")]
    InvalidElfArtifact,
}

impl FrameReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            FrameReason::FrameUnresolved => "frame_unresolved",
            FrameReason::MissingFramePointerOrCallchain => "missing_frame_pointer_or_callchain",
            FrameReason::CallchainTruncated => "callchain_truncated",
            FrameReason::BuildNotApproved => "build_not_approved",
            FrameReason::DeletedExecutable => "deleted_executable",
            FrameReason::GenerationChanged => "generation_changed",
            FrameReason::JitOrAnonymousMapUnavailable => "jit_or_anonymous_map_unavailable",
            FrameReason::JitMapExpired => "jit_map_expired",
            FrameReason::ArtifactUnavailable => "artifact_unavailable",
            FrameReason::ArtifactDenied => "artifact_denied",
            FrameReason::InvalidElfArtifact => "invalid_elf_artifact",
        }
    }
}

/// Throttle / unthrottle kernel evidence attached to a loss or sample record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThrottleEvidence {
    pub reason: Reason,
    pub event_id: u64,
    pub stream_id: u64,
}

impl ThrottleEvidence {
    pub fn valid(&self) -> bool {
        matches!(self.reason, Reason::Throttled | Reason::Unthrottled)
            && self.event_id != 0
            && self.stream_id != 0
    }
}

/// Sanitized numeric CPU sample (`C10-2`, `D10.2-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CpuSample {
    pub ip: u64,
    pub callchain: Vec<CallchainEntry>,
    pub method: SamplingMethod,
    pub unit: Unit,
    pub requested_hz: u32,
    pub period: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<Reason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throttle: Option<ThrottleEvidence>,
}

impl CpuSample {
    pub fn valid(&self) -> bool {
        if self.ip == 0
            || self.ip >= PERF_CONTEXT_FLOOR
            || self.callchain.len() > MAX_CALLCHAIN_FRAMES
            || self.requested_hz != FIXED_CPU_HZ
            || self.period == 0
            || self.unit != self.method.expected_unit()
        {
            return false;
        }
        if let Some(tr) = self.truncated
            && (!tr.is_callchain_reason() || tr == Reason::MissingSwitchCallchain)
        {
            return false;
        }
        if self.callchain.is_empty() && self.truncated.is_none() {
            return false;
        }
        if !self.callchain.iter().all(CallchainEntry::valid) {
            return false;
        }
        self.throttle.as_ref().is_none_or(ThrottleEvidence::valid)
    }
}

/// Sanitized scheduler switch record. `None` participants are idle/foreign and carry zero identity.
/// NEVER carries `comm`, `cmdline`, `env`, raw stack bytes, or register bytes (`C10-2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulerSwitch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<TaskKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<TaskKey>,
    pub previous_state: u64,
    #[serde(default)]
    pub previous_state_unknown: bool,
    pub preempted: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub switch_out_callchain: Vec<CallchainEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing_callchain: Option<Reason>,
}

/// Sanitized scheduler wakeup record (`sched_wakeup` / `sched_wakeup_new`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulerWakeup {
    pub target: TaskKey,
    pub target_cpu: u32,
}

/// Process-scoped executable mapping update or reconciliation snapshot row.
/// Carries NO file path, device, or inode: only address range, file offset, and approved build ID
/// or closed [`FrameReason`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappingUpdate {
    pub process: ProcessKey,
    pub start: u64,
    pub end: u64,
    pub file_offset: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<FrameReason>,
    #[serde(default)]
    pub snapshot: bool,
    #[serde(default)]
    pub since_ns: u64,
    #[serde(default)]
    pub confirm: bool,
}

impl MappingUpdate {
    pub fn valid(&self, domain: &NativeClockDomain, at_ns: u64) -> bool {
        if self.confirm {
            return self.process.valid(domain)
                && self.snapshot
                && self.start == 0
                && self.end == 0
                && self.file_offset == 0
                && self.build_id.is_none()
                && self.reason.is_none()
                && self.since_ns != 0
                && self.since_ns <= at_ns;
        }
        if !self.process.valid(domain)
            || self.end <= self.start
            || self.end > USER_SPACE_END
            || self.file_offset > u64::MAX - (self.end - self.start)
        {
            return false;
        }
        match (&self.build_id, self.reason) {
            (Some(id), None) => {
                if !valid_build_id(id) {
                    return false;
                }
            }
            (None, Some(_)) => {
                if self.file_offset != 0 {
                    return false;
                }
            }
            _ => return false,
        }
        if !self.snapshot {
            self.since_ns == 0
        } else {
            self.since_ns != 0 && self.since_ns <= at_ns
        }
    }
}

/// Explicit non-additive coverage correction event (`C10-2`, `C10-3`, `O38-1`).
/// `task == None` is domain-wide; `task == Some(k)` scopes the correction to a single task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageCorrectionEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<TaskKey>,
    pub start_ns: u64,
    pub end_ns: u64,
    pub reason: Reason,
}

impl CoverageCorrectionEvent {
    pub fn valid(&self, domain: &NativeClockDomain) -> bool {
        self.end_ns >= self.start_ns && self.task.as_ref().is_none_or(|t| t.valid(domain))
    }
}

/// Sanitized ring loss / throttle record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LossEvent {
    pub count: u64,
    pub reason: Reason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throttle: Option<ThrottleEvidence>,
}

impl LossEvent {
    pub fn valid(&self) -> bool {
        match self.reason {
            Reason::RecordsLost | Reason::SamplesLost => self.count > 0 && self.throttle.is_none(),
            Reason::Throttled | Reason::Unthrottled => {
                self.count == 0
                    && self
                        .throttle
                        .is_some_and(|t| t.valid() && t.reason == self.reason)
            }
            _ => false,
        }
    }
}

/// Target generation transition notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetGeneration {
    pub previous: u64,
    pub current: u64,
}

/// Closed union of sanitized native profiling payloads (`C10-2`, `D10.2-1`, `R08-1`).
///
/// Only these 7 numeric/opaque variants can ever be constructed or emitted:
/// - `CpuSample`
/// - `SchedulerSwitch`
/// - `SchedulerWakeup`
/// - `MappingUpdate`
/// - `CoverageCorrection`
/// - `Loss`
/// - `TargetGeneration`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "payload", rename_all = "snake_case")]
pub enum SanitizedPayload {
    CpuSample(CpuSample),
    SchedulerSwitch(SchedulerSwitch),
    SchedulerWakeup(SchedulerWakeup),
    MappingUpdate(MappingUpdate),
    CoverageCorrection(CoverageCorrectionEvent),
    Loss(LossEvent),
    TargetGeneration(TargetGeneration),
}

/// Single validated sanitized event on the native acquisition stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SanitizedEvent {
    pub time_ns: u64,
    pub cpu: u32,
    pub sequence: u64,
    pub domain: NativeClockDomain,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<TaskKey>,
    #[serde(flatten)]
    pub payload: SanitizedPayload,
}

/// Strict deserialization helper avoiding the `serde` `deny_unknown_fields` + `flatten`
/// incompatibility so unknown fields (e.g. `comm`, `cmdline`, `environ`) are ALWAYS rejected.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSanitizedEvent {
    time_ns: u64,
    cpu: u32,
    sequence: u64,
    domain: NativeClockDomain,
    #[serde(default)]
    task: Option<TaskKey>,
    kind: String,
    payload: serde_json::Value,
}

impl<'de> Deserialize<'de> for SanitizedEvent {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawSanitizedEvent::deserialize(deserializer)?;
        let payload = match raw.kind.as_str() {
            "cpu_sample" => SanitizedPayload::CpuSample(
                serde_json::from_value(raw.payload).map_err(serde::de::Error::custom)?,
            ),
            "scheduler_switch" => SanitizedPayload::SchedulerSwitch(
                serde_json::from_value(raw.payload).map_err(serde::de::Error::custom)?,
            ),
            "scheduler_wakeup" => SanitizedPayload::SchedulerWakeup(
                serde_json::from_value(raw.payload).map_err(serde::de::Error::custom)?,
            ),
            "mapping_update" => SanitizedPayload::MappingUpdate(
                serde_json::from_value(raw.payload).map_err(serde::de::Error::custom)?,
            ),
            "coverage_correction" => SanitizedPayload::CoverageCorrection(
                serde_json::from_value(raw.payload).map_err(serde::de::Error::custom)?,
            ),
            "loss" => SanitizedPayload::Loss(
                serde_json::from_value(raw.payload).map_err(serde::de::Error::custom)?,
            ),
            "target_generation" => SanitizedPayload::TargetGeneration(
                serde_json::from_value(raw.payload).map_err(serde::de::Error::custom)?,
            ),
            other => {
                return Err(serde::de::Error::unknown_variant(
                    other,
                    &[
                        "cpu_sample",
                        "scheduler_switch",
                        "scheduler_wakeup",
                        "mapping_update",
                        "coverage_correction",
                        "loss",
                        "target_generation",
                    ],
                ));
            }
        };
        Ok(SanitizedEvent {
            time_ns: raw.time_ns,
            cpu: raw.cpu,
            sequence: raw.sequence,
            domain: raw.domain,
            task: raw.task,
            payload,
        })
    }
}

impl SanitizedEvent {
    /// Strictly validates every invariant of the closed event union.
    pub fn validate(&self) -> Result<(), NativeError> {
        if self.sequence == 0 || !self.domain.valid() {
            return Err(NativeError::Invalid);
        }
        match &self.payload {
            SanitizedPayload::CpuSample(s) => {
                let Some(ref task) = self.task else {
                    return Err(NativeError::Invalid);
                };
                if !task.valid(&self.domain) || !s.valid() {
                    return Err(NativeError::Invalid);
                }
            }
            SanitizedPayload::SchedulerSwitch(sw) => {
                if self.task.is_some()
                    || (sw.previous.is_none() && sw.next.is_none())
                    || (sw.preempted && sw.previous_state_unknown)
                    || sw.previous.as_ref().is_some_and(|p| !p.valid(&self.domain))
                    || sw.next.as_ref().is_some_and(|n| !n.valid(&self.domain))
                {
                    return Err(NativeError::Invalid);
                }
                if sw.switch_out_callchain.len() > MAX_CALLCHAIN_FRAMES
                    || sw
                        .missing_callchain
                        .is_some_and(|r| !r.is_callchain_reason())
                {
                    return Err(NativeError::Invalid);
                }
                if sw.previous.is_none()
                    && (!sw.switch_out_callchain.is_empty()
                        || sw.missing_callchain.is_some()
                        || sw.previous_state != 0
                        || sw.preempted
                        || sw.previous_state_unknown)
                {
                    return Err(NativeError::Invalid);
                }
                if sw.previous.is_some()
                    && sw.switch_out_callchain.is_empty()
                    && sw.missing_callchain != Some(Reason::MissingSwitchCallchain)
                {
                    return Err(NativeError::Invalid);
                }
                if !sw.switch_out_callchain.is_empty()
                    && sw.missing_callchain == Some(Reason::MissingSwitchCallchain)
                {
                    return Err(NativeError::Invalid);
                }
                if !sw.switch_out_callchain.iter().all(CallchainEntry::valid) {
                    return Err(NativeError::Invalid);
                }
            }
            SanitizedPayload::SchedulerWakeup(w) => {
                let Some(ref task) = self.task else {
                    return Err(NativeError::Invalid);
                };
                if !task.valid(&self.domain) || &w.target != task {
                    return Err(NativeError::Invalid);
                }
            }
            SanitizedPayload::MappingUpdate(m) => {
                if self.task.is_some() || !m.valid(&self.domain, self.time_ns) {
                    return Err(NativeError::Invalid);
                }
            }
            SanitizedPayload::CoverageCorrection(cc) => {
                if self.task.is_some() || !cc.valid(&self.domain) {
                    return Err(NativeError::Invalid);
                }
            }
            SanitizedPayload::Loss(l) => {
                if self.task.is_some() || !l.valid() {
                    return Err(NativeError::Invalid);
                }
            }
            SanitizedPayload::TargetGeneration(g) => {
                let Some(ref task) = self.task else {
                    return Err(NativeError::Invalid);
                };
                if !task.valid(&self.domain)
                    || g.current != task.generation
                    || g.current <= g.previous
                {
                    return Err(NativeError::Invalid);
                }
            }
        }
        Ok(())
    }

    /// Strictly decodes a [`SanitizedEvent`] from bounded JSON bytes (rejects unknown fields,
    /// trailing bytes, and inputs over 64 KiB).
    pub fn from_json_strict(bytes: &[u8]) -> Result<Self, NativeError> {
        if bytes.len() > MAX_SANITIZED_EVENT_JSON_BYTES {
            return Err(NativeError::Invalid);
        }
        let event: Self = serde_json::from_slice(bytes).map_err(|_| NativeError::Invalid)?;
        event.validate()?;
        Ok(event)
    }
}

/// Kind of correlated interval (`C10-3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IntervalKind {
    #[serde(rename = "sampled_on_cpu")]
    SampledOnCpu,
    #[serde(rename = "blocked")]
    Blocked,
    #[serde(rename = "runnable_delay")]
    RunnableDelay,
    #[serde(rename = "unknown_split")]
    UnknownSplit,
    #[serde(rename = "censored")]
    Censored,
}

impl IntervalKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            IntervalKind::SampledOnCpu => "sampled_on_cpu",
            IntervalKind::Blocked => "blocked",
            IntervalKind::RunnableDelay => "runnable_delay",
            IntervalKind::UnknownSplit => "unknown_split",
            IntervalKind::Censored => "censored",
        }
    }
}

/// Correlated interval or non-additive coverage replacement emitted by [`crate::correlate::Correlator`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interval {
    pub kind: IntervalKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<TaskKey>,
    pub domain: NativeClockDomain,
    pub start_ns: u64,
    pub end_ns: u64,
    pub measure: Measure,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub switch_out_callchain: Vec<CallchainEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing_callchain: Option<Reason>,
    /// `true` marks a NON-ADDITIVE coverage replacement for `[start_ns, end_ns)`.
    /// `task == None` invalidates the entire domain; `task == Some(k)` invalidates only task `k`.
    /// Consumers MUST invalidate/split overlapping scheduler intervals and NEVER sum this span
    /// as measured time (`C10-3`, `O38-1`).
    #[serde(default)]
    pub correction: bool,
}

impl Interval {
    pub fn validate(&self) -> Result<(), NativeError> {
        if !self.domain.valid() || self.end_ns < self.start_ns {
            return Err(NativeError::Invalid);
        }
        let span = self.end_ns - self.start_ns;
        if self.correction {
            if self.task.as_ref().is_some_and(|t| !t.valid(&self.domain))
                || self.kind != IntervalKind::UnknownSplit
                || self.reason.is_none()
                || self.measure.unit != Unit::Nanoseconds
                || self.measure.value != span
                || !self.switch_out_callchain.is_empty()
                || self.missing_callchain.is_some()
            {
                return Err(NativeError::Invalid);
            }
            return Ok(());
        }
        let Some(ref task) = self.task else {
            return Err(NativeError::Invalid);
        };
        if !task.valid(&self.domain)
            || self.switch_out_callchain.len() > MAX_CALLCHAIN_FRAMES
            || self
                .missing_callchain
                .is_some_and(|r| !r.is_callchain_reason())
        {
            return Err(NativeError::Invalid);
        }
        if self.switch_out_callchain.is_empty()
            && self
                .missing_callchain
                .is_some_and(|r| r != Reason::MissingSwitchCallchain)
        {
            return Err(NativeError::Invalid);
        }
        if !self.switch_out_callchain.is_empty()
            && self.missing_callchain == Some(Reason::MissingSwitchCallchain)
        {
            return Err(NativeError::Invalid);
        }
        if !self.switch_out_callchain.iter().all(CallchainEntry::valid) {
            return Err(NativeError::Invalid);
        }
        match self.kind {
            IntervalKind::SampledOnCpu => {
                if self.measure.unit != Unit::NativeSamples
                    || self.measure.value == 0
                    || !self.switch_out_callchain.is_empty()
                    || self.missing_callchain.is_some()
                {
                    return Err(NativeError::Invalid);
                }
            }
            IntervalKind::Blocked | IntervalKind::RunnableDelay => {
                if self.measure.unit != Unit::Nanoseconds || self.measure.value != span {
                    return Err(NativeError::Invalid);
                }
            }
            IntervalKind::UnknownSplit | IntervalKind::Censored => {
                if self.measure.unit != Unit::Nanoseconds
                    || self.measure.value != span
                    || self.reason.is_none()
                {
                    return Err(NativeError::Invalid);
                }
            }
        }
        Ok(())
    }
}

/// Explicit, never-inferred drained-prefix / topology / final barrier proof on the acquisition stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcquisitionProof {
    pub domain: NativeClockDomain,
    pub cpus: Vec<u32>,
    pub through_ns: u64,
    #[serde(default)]
    pub final_proof: bool,
    #[serde(default)]
    pub progress: bool,
}

impl AcquisitionProof {
    pub fn valid(&self) -> bool {
        if !self.domain.valid()
            || self.cpus.is_empty()
            || self.cpus.len() > 256
            || self.through_ns == 0
            || (self.progress && self.final_proof)
        {
            return false;
        }
        for i in 1..self.cpus.len() {
            if self.cpus[i] <= self.cpus[i - 1] {
                return false;
            }
        }
        true
    }
}

/// Explicit bounded stream item union emitted by an acquisition session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcquisitionItem {
    Event(SanitizedEvent),
    Proof(AcquisitionProof),
}
