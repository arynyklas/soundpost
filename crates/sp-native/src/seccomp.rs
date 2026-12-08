// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Seccomp profile compatibility validator (`deploy/seccomp/soundpost-perf.json`, `rseq`
//! allowlist, `PR_SET_THP_DISABLE`, `PERF_FLAG_FD_CLOEXEC`) and unprivileged Kubernetes
//! native-profiler pod security posture verifier (`C10-2`, `O53-1`, `O98-1`, `I-g6-2`).

#![allow(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::syscall::{PERF_FLAG_FD_CLOEXEC, PR_SET_THP_DISABLE};
use crate::types::NativeError;

/// OCI/Linux seccomp argument comparison rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeccompArgRule {
    pub index: u32,
    pub value: u64,
    #[serde(default)]
    pub value_two: u64,
    pub op: String,
}

/// One syscall rule inside an OCI seccomp profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeccompSyscallRule {
    pub names: Vec<String>,
    pub action: String,
    #[serde(default)]
    pub errno_ret: Option<u32>,
    #[serde(default)]
    pub args: Vec<SeccompArgRule>,
}

/// Architecture mapping entry inside an OCI seccomp profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeccompArchMap {
    pub architecture: String,
    #[serde(default)]
    pub sub_architectures: Vec<String>,
}

/// Parsed OCI seccomp JSON profile (`deploy/seccomp/soundpost-perf.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeccompProfile {
    pub default_action: String,
    #[serde(default)]
    pub default_errno_ret: Option<u32>,
    #[serde(default)]
    pub arch_map: Vec<SeccompArchMap>,
    #[serde(default)]
    pub syscalls: Vec<SeccompSyscallRule>,
}

/// Dangerous syscalls that MUST NEVER appear in the helper's allowlist (`I-g6-2`).
pub const FORBIDDEN_HELPER_SYSCALLS: &[&str] = &[
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "bpf",
    "mount",
    "umount2",
    "setuid",
    "setgid",
    "setreuid",
    "setregid",
    "setresuid",
    "setresgid",
    "init_module",
    "finit_module",
    "delete_module",
    "kexec_load",
    "kexec_file_load",
    "chroot",
    "pivot_root",
    "unshare",
    "setns",
    "userfaultfd",
    "io_uring_setup",
];

/// Required helper syscalls that must be allowlisted (including `rseq` for modern glibc/Rust
/// thread startup, `I-g6-2`).
pub const REQUIRED_HELPER_SYSCALLS: &[&str] = &[
    "read",
    "write",
    "close",
    "openat",
    "fstat",
    "ioctl",
    "mmap",
    "munmap",
    "futex",
    "clock_gettime",
    "rseq",
    "getpid",
    "geteuid",
    "getrlimit",
    "exit_group",
];

impl SeccompProfile {
    /// Parses a seccomp JSON profile from UTF-8 bytes.
    pub fn from_json(bytes: &[u8]) -> Result<Self, NativeError> {
        serde_json::from_slice(bytes).map_err(|_| NativeError::Invalid)
    }

    fn find_all_rules(&self, syscall_name: &str) -> Vec<&SeccompSyscallRule> {
        self.syscalls
            .iter()
            .filter(|r| r.names.iter().any(|n| n == syscall_name))
            .collect()
    }

    /// Validates that this profile satisfies every narrow-helper seccomp contract (`C10-2`,
    /// `O53-1`, `O98-1`, `I-g6-2`):
    /// - default-deny (`SCMP_ACT_ERRNO`, `defaultErrnoRet == 1`)
    /// - `SCMP_ARCH_X86_64` and `SCMP_ARCH_AARCH64` mapped
    /// - `rseq` and core helper syscalls allowlisted
    /// - `perf_event_open` restricted to `flags == PERF_FLAG_FD_CLOEXEC (8)` across ALL rules
    /// - `prctl` restricted to `PR_SET_THP_DISABLE (41)` with `arg1 == 1` across ALL rules
    /// - `socket` restricted to `AF_UNIX (1)` (no IP networking) across ALL rules
    /// - `pidfd_open` and `pidfd_send_signal` restricted to `arg1 == 0` across ALL rules
    /// - `ppoll` restricted to `nfds == 1`, `sigmask == 0` across ALL rules
    /// - `clone3` returns `ENOSYS (38)` across ALL rules
    /// - ZERO forbidden privileged/escape syscalls allowlisted in ANY rule
    pub fn validate_helper_contract(&self) -> Result<(), String> {
        if self.default_action != "SCMP_ACT_ERRNO" || self.default_errno_ret != Some(1) {
            return Err("defaultAction must be SCMP_ACT_ERRNO with defaultErrnoRet=1".to_owned());
        }
        for arch in ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"] {
            if !self.arch_map.iter().any(|a| a.architecture == arch) {
                return Err(format!("missing required archMap entry {arch}"));
            }
        }
        for &req in REQUIRED_HELPER_SYSCALLS {
            let rules = self.find_all_rules(req);
            if !rules.iter().any(|r| r.action == "SCMP_ACT_ALLOW") {
                return Err(format!("required syscall {req} must have SCMP_ACT_ALLOW"));
            }
        }
        for &forbidden in FORBIDDEN_HELPER_SYSCALLS {
            if self
                .find_all_rules(forbidden)
                .iter()
                .any(|r| r.action == "SCMP_ACT_ALLOW")
            {
                return Err(format!("forbidden syscall {forbidden} is allowlisted"));
            }
        }
        // perf_event_open restricted to flags == 8 (PERF_FLAG_FD_CLOEXEC) across every matching rule.
        let perf_rules = self.find_all_rules("perf_event_open");
        if perf_rules.is_empty()
            || !perf_rules.iter().all(|r| {
                r.action == "SCMP_ACT_ALLOW"
                    && r.args.iter().any(|a| {
                        a.index == 4 && a.value == PERF_FLAG_FD_CLOEXEC && a.op == "SCMP_CMP_EQ"
                    })
            })
        {
            return Err(
                "perf_event_open must require flags == PERF_FLAG_FD_CLOEXEC (8)".to_owned(),
            );
        }
        // prctl restricted to PR_SET_THP_DISABLE (41), arg1 == 1 across every matching rule.
        let prctl_rules = self.find_all_rules("prctl");
        if prctl_rules.is_empty()
            || !prctl_rules.iter().all(|r| {
                r.action == "SCMP_ACT_ALLOW"
                    && r.args.iter().any(|a| {
                        a.index == 0
                            && a.value == PR_SET_THP_DISABLE as u64
                            && a.op == "SCMP_CMP_EQ"
                    })
                    && r.args
                        .iter()
                        .any(|a| a.index == 1 && a.value == 1 && a.op == "SCMP_CMP_EQ")
            })
        {
            return Err("prctl must be restricted to PR_SET_THP_DISABLE (41, 1)".to_owned());
        }
        // socket restricted to AF_UNIX (1) across every matching rule.
        let sock_rules = self.find_all_rules("socket");
        if sock_rules.is_empty()
            || !sock_rules.iter().all(|r| {
                r.action == "SCMP_ACT_ALLOW"
                    && r.args
                        .iter()
                        .any(|a| a.index == 0 && a.value == 1 && a.op == "SCMP_CMP_EQ")
            })
        {
            return Err("socket must be restricted to AF_UNIX (domain == 1)".to_owned());
        }
        // pidfd_open and pidfd_send_signal restricted to arg1 == 0 across every matching rule.
        for name in ["pidfd_open", "pidfd_send_signal"] {
            let rules = self.find_all_rules(name);
            if rules.is_empty()
                || !rules.iter().all(|r| {
                    r.action == "SCMP_ACT_ALLOW"
                        && r.args
                            .iter()
                            .any(|a| a.index == 1 && a.value == 0 && a.op == "SCMP_CMP_EQ")
                })
            {
                return Err(format!("{name} must restrict arg1 == 0"));
            }
        }
        // ppoll restricted to nfds == 1 and sigmask == 0 across every matching rule.
        let ppoll_rules = self.find_all_rules("ppoll");
        if ppoll_rules.is_empty()
            || !ppoll_rules.iter().all(|r| {
                r.action == "SCMP_ACT_ALLOW"
                    && r.args
                        .iter()
                        .any(|a| a.index == 1 && a.value == 1 && a.op == "SCMP_CMP_EQ")
                    && r.args
                        .iter()
                        .any(|a| a.index == 3 && a.value == 0 && a.op == "SCMP_CMP_EQ")
            })
        {
            return Err("ppoll must restrict nfds == 1 and sigmask == 0".to_owned());
        }
        // poll (when present for Rust std pre-main sanitize_standard_fds) must restrict nfds == 3 and timeout == 0.
        let poll_rules = self.find_all_rules("poll");
        if !poll_rules.is_empty()
            && !poll_rules.iter().all(|r| {
                r.action == "SCMP_ACT_ALLOW"
                    && r.args
                        .iter()
                        .any(|a| a.index == 1 && a.value == 3 && a.op == "SCMP_CMP_EQ")
                    && r.args
                        .iter()
                        .any(|a| a.index == 2 && a.value == 0 && a.op == "SCMP_CMP_EQ")
            })
        {
            return Err("poll must restrict nfds == 3 and timeout == 0".to_owned());
        }
        // clone3 returns ENOSYS (38) across every matching rule so glibc falls back to filtered clone.
        let clone3_rules = self.find_all_rules("clone3");
        if clone3_rules.is_empty()
            || !clone3_rules
                .iter()
                .all(|r| r.action == "SCMP_ACT_ERRNO" && r.errno_ret == Some(38))
        {
            return Err("clone3 must return SCMP_ACT_ERRNO with errnoRet=38 (ENOSYS)".to_owned());
        }
        Ok(())
    }
}

/// Unprivileged Kubernetes native-profiler pod security posture specification (`O98-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sNativePodSpec {
    pub host_pid: bool,
    pub privileged: bool,
    pub allow_privilege_escalation: bool,
    pub run_as_non_root: bool,
    pub drop_capabilities: Vec<String>,
    pub add_capabilities: Vec<String>,
    pub seccomp_profile_type: String,
    pub seccomp_localhost_profile: Option<String>,
    pub cgroup_mount_read_only: bool,
    pub host_network: bool,
}

/// Result of checking whether a Kubernetes native-profiler pod recipe meets `O98-1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum K8sPodPostureOutcome {
    Compliant,
    Blocked { reason: String },
}

impl K8sNativePodSpec {
    /// Verifies `O98-1`: unprivileged pod with `hostPID`, `drop: ["ALL"]`, `add: ["CAP_PERFMON"]`
    /// only, `allowPrivilegeEscalation: false`, `runAsNonRoot: true`, `hostNetwork: false`,
    /// `Localhost` shipped seccomp profile, and read-only cgroup mount. Otherwise returns
    /// `Blocked { reason }`.
    pub fn verify_o98(&self, profile: &SeccompProfile) -> K8sPodPostureOutcome {
        if self.privileged {
            return K8sPodPostureOutcome::Blocked {
                reason: "privileged_pod_forbidden".to_owned(),
            };
        }
        if self.allow_privilege_escalation {
            return K8sPodPostureOutcome::Blocked {
                reason: "privilege_escalation_forbidden".to_owned(),
            };
        }
        if !self.run_as_non_root {
            return K8sPodPostureOutcome::Blocked {
                reason: "must_run_as_non_root".to_owned(),
            };
        }
        if !self.host_pid {
            return K8sPodPostureOutcome::Blocked {
                reason: "host_pid_required_for_target_visibility".to_owned(),
            };
        }
        if self.host_network {
            return K8sPodPostureOutcome::Blocked {
                reason: "host_network_forbidden".to_owned(),
            };
        }
        if !self.drop_capabilities.iter().any(|c| c == "ALL") {
            return K8sPodPostureOutcome::Blocked {
                reason: "must_drop_all_capabilities".to_owned(),
            };
        }
        let only_perfmon = self.add_capabilities.len() == 1
            && matches!(self.add_capabilities[0].as_str(), "PERFMON" | "CAP_PERFMON");
        if !only_perfmon {
            return K8sPodPostureOutcome::Blocked {
                reason: "must_add_only_cap_perfmon".to_owned(),
            };
        }
        if self.seccomp_profile_type != "Localhost"
            || self
                .seccomp_localhost_profile
                .as_deref()
                .is_none_or(str::is_empty)
        {
            return K8sPodPostureOutcome::Blocked {
                reason: "shipped_localhost_seccomp_profile_required".to_owned(),
            };
        }
        if let Err(reason) = profile.validate_helper_contract() {
            return K8sPodPostureOutcome::Blocked {
                reason: format!("seccomp_contract_invalid:{reason}"),
            };
        }
        if !self.cgroup_mount_read_only {
            return K8sPodPostureOutcome::Blocked {
                reason: "read_only_cgroup_mount_required".to_owned(),
            };
        }
        K8sPodPostureOutcome::Compliant
    }
}

/// Reads the current process's seccomp mode (`0=disabled, 1=strict, 2=filter`) on Linux.
#[cfg(target_os = "linux")]
pub fn current_seccomp_mode() -> Option<u32> {
    // SAFETY: `PR_GET_SECCOMP` (21) is a read-only process attribute query taking no pointers.
    let rc = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };
    if rc >= 0 {
        return Some(rc as u32);
    }
    // Fallback to `/proc/self/status` via `openat` if `PR_GET_SECCOMP` is blocked by an outer filter.
    let status =
        crate::syscall::read_to_string_openat(std::path::Path::new("/proc/self/status"), 65_536)
            .ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Seccomp:") {
            return rest.trim().parse().ok();
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
pub fn current_seccomp_mode() -> Option<u32> {
    None
}
