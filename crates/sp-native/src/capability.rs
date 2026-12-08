// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Typed capability records, distinct permission-failure classification, `perf_event_paranoid`
//! level-3 enforcement probing, browser deployment flag, and runtime/browser supplement coverage
//! (`C10-2`, `D10.2-1`, `D10.3-1`, `O6-5`, `O79-1`, `R09-1`).

use serde::{Deserialize, Serialize};
use sp_model::{
    AcquisitionScope, Capability as WireCapability, CapabilityStatus as WireCapabilityStatus,
    ClockDomain as WireClockDomain, Id, Signal,
};

use crate::types::{NativeError, Reason};

/// Closed capability status vocabulary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityStatus {
    Supported,
    Denied,
    Unsupported,
    Error,
}

impl CapabilityStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            CapabilityStatus::Supported => "supported",
            CapabilityStatus::Denied => "denied",
            CapabilityStatus::Unsupported => "unsupported",
            CapabilityStatus::Error => "error",
        }
    }

    pub const fn to_wire(self) -> WireCapabilityStatus {
        match self {
            CapabilityStatus::Supported => WireCapabilityStatus::Supported,
            CapabilityStatus::Denied => WireCapabilityStatus::Denied,
            CapabilityStatus::Unsupported => WireCapabilityStatus::Unsupported,
            CapabilityStatus::Error => WireCapabilityStatus::Error,
        }
    }
}

/// Distinct permission-failure reasons matching `fixtures/nativeperf/permission-cases.json`
/// (`D10.2-1`). Generic `EPERM`/`EACCES` alone never fabricates a specific layer; a specific
/// layer is reported only when operator/kernel evidence establishes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionFailureReason {
    SeccompDenied,
    HostCapabilityDenied,
    LsmDenied,
    TracefsDacDenied,
    TracefsAbsent,
    TargetVisibilityDenied,
    TargetDacPtraceDenied,
    HidepidDenied,
    PerfEventParanoidDenied,
    UnknownPermissionDenied,
}

impl PermissionFailureReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            PermissionFailureReason::SeccompDenied => "seccomp_denied",
            PermissionFailureReason::HostCapabilityDenied => "host_capability_denied",
            PermissionFailureReason::LsmDenied => "lsm_denied",
            PermissionFailureReason::TracefsDacDenied => "tracefs_dac_denied",
            PermissionFailureReason::TracefsAbsent => "tracefs_unavailable",
            PermissionFailureReason::TargetVisibilityDenied => "target_visibility_denied",
            PermissionFailureReason::TargetDacPtraceDenied => "target_dac_ptrace_denied",
            PermissionFailureReason::HidepidDenied => "hidepid_denied",
            PermissionFailureReason::PerfEventParanoidDenied => "perf_event_paranoid_denied",
            PermissionFailureReason::UnknownPermissionDenied => "permission_denied",
        }
    }

    /// Maps a distinct permission failure to the coarse capability status and reason code.
    pub const fn to_status_reason(self) -> (CapabilityStatus, Reason) {
        match self {
            PermissionFailureReason::TracefsAbsent => {
                (CapabilityStatus::Unsupported, Reason::TracefsUnavailable)
            }
            PermissionFailureReason::TargetVisibilityDenied => {
                (CapabilityStatus::Unsupported, Reason::EventUnavailable)
            }
            PermissionFailureReason::SeccompDenied
            | PermissionFailureReason::HostCapabilityDenied
            | PermissionFailureReason::LsmDenied
            | PermissionFailureReason::TracefsDacDenied
            | PermissionFailureReason::TargetDacPtraceDenied
            | PermissionFailureReason::HidepidDenied
            | PermissionFailureReason::PerfEventParanoidDenied
            | PermissionFailureReason::UnknownPermissionDenied => {
                (CapabilityStatus::Denied, Reason::PermissionDenied)
            }
        }
    }
}

/// Classifies a Linux `perf_event_open(2)` errno into `(CapabilityStatus, Reason)` (`D10.2-1`).
/// Standard Linux errno numbers: EPERM=1, ENOENT=2, EACCES=13, ENODEV=19, EINVAL=22,
/// ENOSYS=38, EOPNOTSUPP=95.
pub const fn classify_perf_errno(errno: i32) -> (CapabilityStatus, Reason) {
    match errno {
        0 => (CapabilityStatus::Supported, Reason::CoverageUnmeasured),
        1 | 13 => (CapabilityStatus::Denied, Reason::PermissionDenied),
        2 | 19 | 22 | 38 | 95 => (CapabilityStatus::Unsupported, Reason::EventUnavailable),
        _ => (CapabilityStatus::Error, Reason::EventUnavailable),
    }
}

/// Classifies tracefs lookup failure: an observed permission refusal (`EACCES`/`EPERM`) always
/// takes precedence over `ENOENT` so an operator DAC denial is never misreported as absent
/// tracefs (`D10.2-1`, `permission-cases.json` `tracefs-dac-denied`).
pub const fn classify_tracefs_failure(
    saw_permission_denied: bool,
) -> (CapabilityStatus, Reason, PermissionFailureReason) {
    if saw_permission_denied {
        (
            CapabilityStatus::Denied,
            Reason::PermissionDenied,
            PermissionFailureReason::TracefsDacDenied,
        )
    } else {
        (
            CapabilityStatus::Unsupported,
            Reason::TracefsUnavailable,
            PermissionFailureReason::TracefsAbsent,
        )
    }
}

/// Outcome of probing whether `perf_event_paranoid` level 3 is enforced on the host (`O79-1`).
///
/// Mainline upstream Linux defines levels `-1..=2`; level `3` is a distribution patch (e.g.
/// Debian). Where level 3 is NOT enforced (either `perf_event_paranoid < 3`, unreadable, or an
/// unprivileged open is not denied at level 3), level-3 scenarios MUST be reported as
/// [`ParanoidLevel3Status::NotExercised`] — NEVER as `passed`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ParanoidLevel3Status {
    /// Host is actively enforcing `perf_event_paranoid >= 3` and unprivileged open was denied.
    Enforced { observed_level: i32 },
    /// Level-3 enforcement is not active or could not be exercised; NEVER reported as passed.
    NotExercised {
        observed_level: Option<i32>,
        reason: String,
    },
}

impl ParanoidLevel3Status {
    pub const fn as_outcome_str(&self) -> &'static str {
        match self {
            ParanoidLevel3Status::Enforced { .. } => "enforced",
            ParanoidLevel3Status::NotExercised { .. } => "not_exercised",
        }
    }

    pub const fn is_enforced(&self) -> bool {
        matches!(self, ParanoidLevel3Status::Enforced { .. })
    }
}

/// Evaluates `perf_event_paranoid` level-3 enforcement honestly (`O79-1`).
pub fn probe_paranoid_level3(
    observed_level: Option<i32>,
    unprivileged_open_denied: Option<bool>,
) -> ParanoidLevel3Status {
    match (observed_level, unprivileged_open_denied) {
        (Some(lvl), Some(true)) if lvl >= 3 => ParanoidLevel3Status::Enforced {
            observed_level: lvl,
        },
        (Some(lvl), Some(false)) if lvl >= 3 => ParanoidLevel3Status::NotExercised {
            observed_level: Some(lvl),
            reason: "level_3_configured_but_not_enforced".to_owned(),
        },
        (Some(lvl), None) if lvl >= 3 => ParanoidLevel3Status::NotExercised {
            observed_level: Some(lvl),
            reason: "level_3_enforcement_probe_not_run".to_owned(),
        },
        (Some(lvl), _) => ParanoidLevel3Status::NotExercised {
            observed_level: Some(lvl),
            reason: "host_paranoid_below_level_3".to_owned(),
        },
        (None, _) => ParanoidLevel3Status::NotExercised {
            observed_level: None,
            reason: "perf_event_paranoid_unreadable".to_owned(),
        },
    }
}

/// Measured vs unmeasured coverage ratio (`C10-2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub measured: bool,
    pub observed: u64,
    pub eligible: u64,
    pub reasons: Vec<Reason>,
}

impl Coverage {
    pub fn unmeasured() -> Self {
        Self {
            measured: false,
            observed: 0,
            eligible: 0,
            reasons: vec![Reason::CoverageUnmeasured],
        }
    }

    pub fn measured(observed: u64, eligible: u64, reasons: Vec<Reason>) -> Self {
        Self {
            measured: true,
            observed,
            eligible,
            reasons,
        }
    }

    pub fn validate(&self) -> Result<(), NativeError> {
        if self.reasons.len() > 16
            || (!self.measured && (self.observed != 0 || self.eligible != 0))
            || (self.measured && self.observed > self.eligible)
        {
            return Err(NativeError::Invalid);
        }
        let has_unmeasured = self.reasons.contains(&Reason::CoverageUnmeasured);
        if has_unmeasured == self.measured {
            return Err(NativeError::Invalid);
        }
        Ok(())
    }

    pub fn wire_label(&self) -> &'static str {
        if !self.measured {
            "unknown"
        } else if self.observed == self.eligible {
            "complete"
        } else {
            "partial"
        }
    }
}

/// Permission probe snapshot for native profiling (`C10-2`, `D10.2-1`, `O79-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permissions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perf_event_paranoid: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_capabilities: Option<String>,
    pub cpu_event_open: CapabilityStatus,
    pub scheduler_event_open: CapabilityStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_failure_detail: Option<PermissionFailureReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduler_failure_detail: Option<PermissionFailureReason>,
    pub level3_enforcement: ParanoidLevel3Status,
}

/// Complete native profiling capability probe record (`C10-2`, `D10.2-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCapabilities {
    pub kernel: String,
    pub config: String,
    pub os: String,
    pub arch: String,
    pub permissions: Permissions,
    pub frame_coverage: Coverage,
    pub thread_coverage: Coverage,
    pub cpu: CapabilityStatus,
    pub off_cpu: CapabilityStatus,
    pub runqueue_split: CapabilityStatus,
    pub reasons: Vec<Reason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acquisition_scope: Option<String>,
}

impl NativeCapabilities {
    /// Returns a typed capability record for non-Linux or unsupported architectures (`C10-2`).
    pub fn unsupported_platform(os: impl Into<String>, arch: impl Into<String>) -> Self {
        Self {
            kernel: String::new(),
            config: "unmeasured".to_owned(),
            os: os.into(),
            arch: arch.into(),
            permissions: Permissions {
                perf_event_paranoid: None,
                effective_capabilities: None,
                cpu_event_open: CapabilityStatus::Unsupported,
                scheduler_event_open: CapabilityStatus::Unsupported,
                cpu_failure_detail: None,
                scheduler_failure_detail: None,
                level3_enforcement: ParanoidLevel3Status::NotExercised {
                    observed_level: None,
                    reason: "platform_unsupported".to_owned(),
                },
            },
            frame_coverage: Coverage::unmeasured(),
            thread_coverage: Coverage::unmeasured(),
            cpu: CapabilityStatus::Unsupported,
            off_cpu: CapabilityStatus::Unsupported,
            runqueue_split: CapabilityStatus::Unsupported,
            reasons: vec![Reason::PlatformUnsupported],
            acquisition_scope: Some(AcquisitionScope::TargetOnly.as_str().to_owned()),
        }
    }

    pub fn validate(&self) -> Result<(), NativeError> {
        self.frame_coverage.validate()?;
        self.thread_coverage.validate()?;
        if self.reasons.len() > 16 {
            return Err(NativeError::Invalid);
        }
        if self.runqueue_split == CapabilityStatus::Supported
            && self.off_cpu != CapabilityStatus::Supported
        {
            return Err(NativeError::Invalid);
        }
        if let Some(ref scope) = self.acquisition_scope {
            match scope.as_str() {
                "target_only" => {}
                "system_wide_scheduler_read_operator_authorized" => {
                    if self.off_cpu != CapabilityStatus::Supported {
                        return Err(NativeError::Invalid);
                    }
                }
                _ => return Err(NativeError::Invalid),
            }
        }
        Ok(())
    }
}

/// Deployment-only toggle for browser profiling (`O6-5`).
///
/// Browser profiling stays strictly behind a local deployment flag and NEVER has a signed-policy
/// flag (it is absent from `OperatorPolicy` and `StartAuthorization`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserProfilingDeploymentConfig {
    #[serde(default)]
    pub enabled: bool,
}

/// Runtime or browser profiling supplement family (`D10.3-1`, `R09-1`).
/// Strictly separate from [`NativeCapabilities`] and NEVER satisfies the native engine gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupplementRuntime {
    Python,
    Node,
    Bun,
    Browser,
}

impl SupplementRuntime {
    pub const fn as_str(self) -> &'static str {
        match self {
            SupplementRuntime::Python => "python",
            SupplementRuntime::Node => "node",
            SupplementRuntime::Bun => "bun",
            SupplementRuntime::Browser => "browser",
        }
    }
}

/// Measurement kind reported by a runtime or browser supplement (`R09-1`).
/// Timing spans and long tasks are NEVER equated with sampled CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupplementKind {
    SampledCpu,
    TimingSpans,
    LongTasks,
}

impl SupplementKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            SupplementKind::SampledCpu => "sampled_cpu",
            SupplementKind::TimingSpans => "timing_spans",
            SupplementKind::LongTasks => "long_tasks",
        }
    }
}

mod id_serde {
    use serde::{Deserializer, Serializer, de};
    use sp_model::Id;

    pub fn serialize<S: Serializer>(id: &Id, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&id.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Id, D::Error> {
        let raw: String = serde::Deserialize::deserialize(d)?;
        raw.parse::<Id>().map_err(de::Error::custom)
    }
}

/// Truthful capability statement for a runtime or browser profiling supplement (`D10.3-1`, `R09-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupplementCapability {
    pub runtime: SupplementRuntime,
    pub version: String,
    pub os: String,
    pub arch: String,
    #[serde(with = "id_serde")]
    pub build_id: Id,
    pub kind: SupplementKind,
    pub status: CapabilityStatus,
    pub reason_code: String,
    pub frame_coverage: String,
    pub thread_coverage: String,
    /// `true` ONLY when actual CPU sampling is supported; ALWAYS `false` for timing spans,
    /// long tasks, or unsupported runtimes.
    pub sampled_cpu_available: bool,
    /// ALWAYS `false`: runtime/browser supplements NEVER satisfy the native-engine gate (`D10.3-1`).
    pub satisfies_native_gate: bool,
}

impl SupplementCapability {
    /// Builds a truthful Python supplement capability record (`R09-1`).
    pub fn python(
        version: impl Into<String>,
        os: impl Into<String>,
        arch: impl Into<String>,
        build_id: Id,
        sampling_supported: bool,
        reason: Option<&str>,
    ) -> Self {
        let (status, reason_code, cov) = if sampling_supported {
            (
                CapabilityStatus::Supported,
                reason.unwrap_or("ok").to_owned(),
                "partial".to_owned(),
            )
        } else {
            (
                CapabilityStatus::Unsupported,
                reason.unwrap_or("python_sampling_unsupported").to_owned(),
                "unknown".to_owned(),
            )
        };
        Self {
            runtime: SupplementRuntime::Python,
            version: version.into(),
            os: os.into(),
            arch: arch.into(),
            build_id,
            kind: SupplementKind::SampledCpu,
            status,
            reason_code,
            frame_coverage: cov.clone(),
            thread_coverage: cov,
            sampled_cpu_available: sampling_supported,
            satisfies_native_gate: false,
        }
    }

    /// Builds a truthful Node.js supplement capability record (`R09-1`).
    pub fn node(
        version: impl Into<String>,
        os: impl Into<String>,
        arch: impl Into<String>,
        build_id: Id,
        v8_cpu_profiler_supported: bool,
        reason: Option<&str>,
    ) -> Self {
        let (status, reason_code, cov) = if v8_cpu_profiler_supported {
            (
                CapabilityStatus::Supported,
                reason.unwrap_or("ok").to_owned(),
                "partial".to_owned(),
            )
        } else {
            (
                CapabilityStatus::Unsupported,
                reason.unwrap_or("node_sampling_unsupported").to_owned(),
                "unknown".to_owned(),
            )
        };
        Self {
            runtime: SupplementRuntime::Node,
            version: version.into(),
            os: os.into(),
            arch: arch.into(),
            build_id,
            kind: SupplementKind::SampledCpu,
            status,
            reason_code,
            frame_coverage: cov.clone(),
            thread_coverage: cov,
            sampled_cpu_available: v8_cpu_profiler_supported,
            satisfies_native_gate: false,
        }
    }

    /// Builds an explicitly tested Bun supplement capability record (`R09-1`).
    /// Where Bun CPU sampling is unsupported, reports `CapabilityStatus::Unsupported` with a
    /// first-class reason code — NEVER zero activity!
    pub fn bun(
        version: impl Into<String>,
        os: impl Into<String>,
        arch: impl Into<String>,
        build_id: Id,
        sampling_supported: bool,
        reason: Option<&str>,
    ) -> Self {
        let (status, reason_code, cov) = if sampling_supported {
            (
                CapabilityStatus::Supported,
                reason.unwrap_or("ok").to_owned(),
                "partial".to_owned(),
            )
        } else {
            (
                CapabilityStatus::Unsupported,
                reason.unwrap_or("bun_sampling_unsupported").to_owned(),
                "unknown".to_owned(),
            )
        };
        Self {
            runtime: SupplementRuntime::Bun,
            version: version.into(),
            os: os.into(),
            arch: arch.into(),
            build_id,
            kind: SupplementKind::SampledCpu,
            status,
            reason_code,
            frame_coverage: cov.clone(),
            thread_coverage: cov,
            sampled_cpu_available: sampling_supported,
            satisfies_native_gate: false,
        }
    }

    /// Builds a truthful browser supplement capability record gated by the deployment flag
    /// (`O6-5`, `D10.3-1`, `R09-1`). Timing spans and long tasks NEVER claim `sampled_cpu_available`.
    pub fn browser(
        deployment: BrowserProfilingDeploymentConfig,
        version: impl Into<String>,
        os: impl Into<String>,
        arch: impl Into<String>,
        build_id: Id,
        kind: SupplementKind,
        js_self_profiling_supported: bool,
    ) -> Self {
        if !deployment.enabled {
            return Self {
                runtime: SupplementRuntime::Browser,
                version: version.into(),
                os: os.into(),
                arch: arch.into(),
                build_id,
                kind,
                status: CapabilityStatus::Denied,
                reason_code: "browser_deployment_flag_disabled".to_owned(),
                frame_coverage: "unknown".to_owned(),
                thread_coverage: "unknown".to_owned(),
                sampled_cpu_available: false,
                satisfies_native_gate: false,
            };
        }
        match kind {
            SupplementKind::SampledCpu => {
                if js_self_profiling_supported {
                    Self {
                        runtime: SupplementRuntime::Browser,
                        version: version.into(),
                        os: os.into(),
                        arch: arch.into(),
                        build_id,
                        kind,
                        status: CapabilityStatus::Supported,
                        reason_code: "ok".to_owned(),
                        frame_coverage: "partial".to_owned(),
                        thread_coverage: "partial".to_owned(),
                        sampled_cpu_available: true,
                        satisfies_native_gate: false,
                    }
                } else {
                    Self {
                        runtime: SupplementRuntime::Browser,
                        version: version.into(),
                        os: os.into(),
                        arch: arch.into(),
                        build_id,
                        kind,
                        status: CapabilityStatus::Unsupported,
                        reason_code: "browser_js_self_profiling_unsupported".to_owned(),
                        frame_coverage: "unknown".to_owned(),
                        thread_coverage: "unknown".to_owned(),
                        sampled_cpu_available: false,
                        satisfies_native_gate: false,
                    }
                }
            }
            SupplementKind::TimingSpans | SupplementKind::LongTasks => Self {
                runtime: SupplementRuntime::Browser,
                version: version.into(),
                os: os.into(),
                arch: arch.into(),
                build_id,
                kind,
                status: CapabilityStatus::Supported,
                reason_code: "not_sampled_cpu".to_owned(),
                frame_coverage: "none".to_owned(),
                thread_coverage: "none".to_owned(),
                sampled_cpu_available: false,
                satisfies_native_gate: false,
            },
        }
    }

    pub fn validate(&self) -> Result<(), NativeError> {
        if self.satisfies_native_gate {
            return Err(NativeError::Invalid);
        }
        if matches!(
            self.kind,
            SupplementKind::TimingSpans | SupplementKind::LongTasks
        ) && self.sampled_cpu_available
        {
            return Err(NativeError::Invalid);
        }
        if self.status != CapabilityStatus::Supported && self.sampled_cpu_available {
            return Err(NativeError::Invalid);
        }
        if self.version.is_empty()
            || self.os.is_empty()
            || self.arch.is_empty()
            || self.reason_code.is_empty()
        {
            return Err(NativeError::Invalid);
        }
        Ok(())
    }

    /// Converts this supplement capability into a closed C04 [`sp_model::Capability`] record.
    pub fn to_wire_capability(
        &self,
        clock_domain: WireClockDomain,
        expires_ns: i64,
    ) -> Result<WireCapability, NativeError> {
        self.validate()?;
        Ok(WireCapability {
            runtime: self.runtime.as_str().to_owned(),
            version: self.version.clone(),
            build_id: self.build_id,
            os: self.os.clone(),
            arch: self.arch.clone(),
            signal: Signal::ProfileChunk,
            method: format!(
                "supplement:{}:{}",
                self.runtime.as_str(),
                self.kind.as_str()
            ),
            status: self.status.to_wire(),
            reason_code: self.reason_code.clone(),
            frame_coverage: self.frame_coverage.clone(),
            thread_coverage: self.thread_coverage.clone(),
            clock_domain,
            expires_ns,
            acquisition_scope: Some(AcquisitionScope::TargetOnly),
        })
    }
}
