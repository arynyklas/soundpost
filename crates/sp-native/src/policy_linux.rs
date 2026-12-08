// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Local operator policy loading, target authorization binding `(cgroup, exe, process_start, boot_id)`,
//! init-PID-namespace verification, and identity recheck cadences (`C10-2`, `O39-1`, `O6-5`).
//!
//! Notice (`O6-5`): Neither [`OperatorPolicy`] nor [`StartAuthorization`] contains any browser
//! profiling flag; browser profiling is strictly a local deployment flag in
//! [`crate::capability::BrowserProfilingDeploymentConfig`].

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::budget::CaptureConfig;
use crate::correlate::{CPU_IDENTITY_RECHECK_NS, SCHEDULER_IDENTITY_RECHECK_NS};
use crate::syscall::PeerCredential;
use crate::types::{
    CaptureMode, NativeClockDomain, NativeError, Target, TaskKey, validate_targets,
};

/// Default operator policy path read by `soundpost-perf-acquire`.
pub const DEFAULT_POLICY_PATH: &str = "/etc/soundpost/perf-policy.json";

/// Maximum policy file size accepted (64 KiB).
pub const MAX_POLICY_FILE_BYTES: usize = 65_536;

/// `PROC_PID_INIT_INO`: Linux initial PID namespace inode number.
pub const INIT_PID_NAMESPACE_INODE: u64 = 0xEFFF_FFFC;

/// Maximum signed authorization lifetime (24 hours).
pub const MAX_AUTHORIZATION_LIFETIME_SECS: i64 = 24 * 3600;

/// Root-owned operator policy loaded from `/etc/soundpost/perf-policy.json`.
/// Has NO browser profiling flag (`O6-5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorPolicy {
    pub installation: String,
    /// Base64-encoded 32-byte operator verification key.
    pub public_key: String,
    pub uid: u32,
    pub revision: u64,
    pub allowlist: Vec<Target>,
}

/// Signed capture start authorization presented by the local peer over the private Unix socket.
/// Has NO browser profiling flag (`O6-5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartAuthorization {
    pub installation: String,
    pub uid: u32,
    pub revision: u64,
    pub expires: i64,
    pub targets: Vec<Target>,
    pub config: CaptureConfig,
    pub mode: CaptureMode,
    #[serde(default)]
    pub signature: String,
}

impl StartAuthorization {
    /// Canonical unsigned payload bytes covered by [`Self::signature`].
    pub fn signing_message(&self) -> Result<Vec<u8>, NativeError> {
        let mut unsigned = self.clone();
        unsigned.signature.clear();
        serde_json::to_vec(&unsigned).map_err(|_| NativeError::Invalid)
    }

    /// Signs this authorization with a 32-byte operator key using HMAC-SHA256 (RFC 2104).
    pub fn sign_hmac_sha256(&mut self, key: &[u8]) -> Result<(), NativeError> {
        if key.len() != 32 {
            return Err(NativeError::AuthorizationDenied);
        }
        let msg = self.signing_message()?;
        let tag = hmac_sha256(key, &msg);
        self.signature = BASE64_STANDARD.encode(tag);
        Ok(())
    }

    /// Verifies [`Self::signature`] in constant time against the 32-byte key in `key_b64`.
    pub fn verify_hmac_sha256(&self, key_b64: &str) -> bool {
        let Ok(key) = BASE64_STANDARD.decode(key_b64) else {
            return false;
        };
        if key.len() != 32 {
            return false;
        }
        let Ok(sig) = BASE64_STANDARD.decode(&self.signature) else {
            return false;
        };
        if sig.len() != 32 {
            return false;
        }
        let Ok(msg) = self.signing_message() else {
            return false;
        };
        let expected = hmac_sha256(&key, &msg);
        constant_time_eq(&expected, &sig)
    }
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        k[..32].copy_from_slice(&digest);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&out);
    tag
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Request sent by the local exporter over the Unix socket to start a capture session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureRequest {
    pub authorization: StartAuthorization,
    pub targets: Vec<Target>,
    pub config: CaptureConfig,
    pub mode: CaptureMode,
}

/// Verified, immutable target set produced only by [`authorize_local`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedTargets {
    targets: Vec<Target>,
    mode: CaptureMode,
    authorized_tasks: Vec<TaskKey>,
}

impl AuthorizedTargets {
    pub fn targets(&self) -> &[Target] {
        &self.targets
    }

    pub const fn mode(&self) -> CaptureMode {
        self.mode
    }

    pub fn approved_builds(&self, tgid: u32) -> Vec<String> {
        self.targets
            .iter()
            .find(|t| t.tgid == tgid)
            .map(|t| t.allowed_build_ids.clone())
            .unwrap_or_default()
    }

    pub fn set_authorized_tasks(&mut self, tasks: Vec<TaskKey>) {
        self.authorized_tasks = tasks;
    }

    pub fn authorized_tasks(&self) -> &[TaskKey] {
        &self.authorized_tasks
    }

    /// Filters a raw thread ID against the authorized task set BEFORE buffering (`O39-1`).
    pub fn filter_authorized_tid(&self, tid: u32) -> Option<&TaskKey> {
        if tid == 0 || tid > i32::MAX as u32 {
            return None;
        }
        self.authorized_tasks.iter().find(|t| t.tid == tid)
    }
}

/// Authorizes a local [`CaptureRequest`] against `SO_PEERCRED` and root-owned [`OperatorPolicy`].
/// Enforces:
/// - `peer.uid == policy.uid` and `auth.uid == peer.uid`
/// - `auth.installation == policy.installation` (non-empty)
/// - `auth.revision == policy.revision == req.config.policy_revision`
/// - `now_unix_secs < auth.expires <= now_unix_secs + 24h`
/// - valid constant-time signature over unsigned authorization payload
/// - `req.targets == auth.targets`, each with nonzero `cgroup_id`, non-empty `allowed_build_ids`,
///   and exact membership in `policy.allowlist`
/// - `req.config` bounded by signed `auth.config` upper bounds and `req.mode == auth.mode`.
pub fn authorize_local(
    peer: PeerCredential,
    req: &CaptureRequest,
    policy: &OperatorPolicy,
    now_unix_secs: i64,
) -> Result<AuthorizedTargets, NativeError> {
    let auth = &req.authorization;
    if policy.installation.is_empty()
        || auth.installation != policy.installation
        || peer.uid != policy.uid
        || auth.uid != peer.uid
        || auth.revision != policy.revision
        || req.config.policy_revision != policy.revision
        || auth.expires <= now_unix_secs
        || auth.expires > now_unix_secs.saturating_add(MAX_AUTHORIZATION_LIFETIME_SECS)
        || !auth.verify_hmac_sha256(&policy.public_key)
        || validate_targets(&req.targets).is_err()
        || req.config.validate().is_err()
        || auth.config.validate().is_err()
        || req.mode != auth.mode
        || req.targets != auth.targets
    {
        return Err(NativeError::AuthorizationDenied);
    }
    // Signed config acts strictly as an upper bound.
    let c = &req.config;
    let m = &auth.config;
    if c.cpu_hz > m.cpu_hz
        || c.max_frames > m.max_frames
        || c.ring_bytes > m.ring_bytes
        || c.max_memory > m.max_memory
        || c.reorder_window_ns != m.reorder_window_ns
    {
        return Err(NativeError::AuthorizationDenied);
    }
    for t in &req.targets {
        if t.cgroup_id == 0 || t.allowed_build_ids.is_empty() {
            return Err(NativeError::AuthorizationDenied);
        }
        if !policy.allowlist.iter().any(|allowed| allowed == t) {
            return Err(NativeError::AuthorizationDenied);
        }
    }
    Ok(AuthorizedTargets {
        targets: req.targets.clone(),
        mode: req.mode,
        authorized_tasks: Vec::new(),
    })
}

/// Deterministic identity recheck cadence tracker enforcing `O39-1`:
/// - Scheduler source rechecks at most every `10 ms` (`SCHEDULER_IDENTITY_RECHECK_NS`)
/// - CPU stream and capture loop recheck at most every `100 ms` (`CPU_IDENTITY_RECHECK_NS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityRecheckCadence {
    last_sched_check_ns: Option<u64>,
    last_cpu_check_ns: Option<u64>,
    proven_through_ns: u64,
}

impl IdentityRecheckCadence {
    pub const fn new() -> Self {
        Self {
            last_sched_check_ns: None,
            last_cpu_check_ns: None,
            proven_through_ns: 0,
        }
    }

    pub const fn needs_scheduler_recheck(&self, now_ns: u64) -> bool {
        match self.last_sched_check_ns {
            None => true,
            Some(prev) => now_ns.saturating_sub(prev) >= SCHEDULER_IDENTITY_RECHECK_NS,
        }
    }

    pub const fn needs_cpu_recheck(&self, now_ns: u64) -> bool {
        match self.last_cpu_check_ns {
            None => true,
            Some(prev) => now_ns.saturating_sub(prev) >= CPU_IDENTITY_RECHECK_NS,
        }
    }

    pub fn record_recheck_success(&mut self, now_ns: u64) {
        self.last_sched_check_ns = Some(now_ns);
        self.last_cpu_check_ns = Some(now_ns);
        if now_ns > self.proven_through_ns {
            self.proven_through_ns = now_ns;
        }
    }

    pub const fn proven_through_ns(&self) -> u64 {
        self.proven_through_ns
    }
}

impl Default for IdentityRecheckCadence {
    fn default() -> Self {
        Self::new()
    }
}

/// Parses `/proc/<pid>/stat` skipping `comm` in place (using the last `')'`) and returns
/// `starttime` in USER_HZ (100 Hz) ticks. Never copies or returns `comm` (`C10-2`, `R08-1`).
pub fn parse_proc_stat_starttime_ticks(
    stat_bytes: &[u8],
    expected_pid: u32,
) -> Result<u64, NativeError> {
    if stat_bytes.len() > 4096 {
        return Err(NativeError::TargetIdentity);
    }
    let space = stat_bytes
        .iter()
        .position(|&b| b == b' ')
        .ok_or(NativeError::TargetIdentity)?;
    let end = stat_bytes
        .iter()
        .rposition(|&b| b == b')')
        .ok_or(NativeError::TargetIdentity)?;
    if space < 1 || end <= space || space + 1 >= stat_bytes.len() || stat_bytes[space + 1] != b'(' {
        return Err(NativeError::TargetIdentity);
    }
    let pid_str =
        core::str::from_utf8(&stat_bytes[..space]).map_err(|_| NativeError::TargetIdentity)?;
    let parsed_pid: u32 = pid_str.parse().map_err(|_| NativeError::TargetIdentity)?;
    if parsed_pid != expected_pid {
        return Err(NativeError::TargetIdentity);
    }
    let rest =
        core::str::from_utf8(&stat_bytes[end + 1..]).map_err(|_| NativeError::TargetIdentity)?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    if fields.len() < 20 {
        return Err(NativeError::TargetIdentity);
    }
    let ticks: u64 = fields[19]
        .parse()
        .map_err(|_| NativeError::TargetIdentity)?;
    if ticks == 0 || ticks > u64::MAX / 10_000_000 {
        return Err(NativeError::TargetIdentity);
    }
    Ok(ticks)
}

/// Parses `Tgid:` from `/proc/<pid>/status`.
pub fn parse_status_tgid(status: &[u8]) -> Result<u32, NativeError> {
    let text = core::str::from_utf8(status).map_err(|_| NativeError::TargetIdentity)?;
    let mut found: Option<u32> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Tgid:") {
            if found.is_some() {
                return Err(NativeError::TargetIdentity);
            }
            let n: u32 = rest
                .trim()
                .parse()
                .map_err(|_| NativeError::TargetIdentity)?;
            if n == 0 {
                return Err(NativeError::TargetIdentity);
            }
            found = Some(n);
        }
    }
    found.ok_or(NativeError::TargetIdentity)
}

/// Parses the `NSpid:` chain from `/proc/<pid>/status`.
pub fn parse_status_nspid(status: &[u8]) -> Option<Vec<u32>> {
    let text = core::str::from_utf8(status).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("NSpid:") {
            let mut out = Vec::new();
            for f in rest.split_whitespace() {
                let n: u32 = f.parse().ok()?;
                if n == 0 || out.len() >= 32 {
                    return None;
                }
                out.push(n);
            }
            return Some(out);
        }
    }
    None
}

/// Verifies that the target's `NSpid` chain agrees with its PID namespace inode against our own.
pub fn nspid_proves(nspid: &[u32], tgid: u32, target_ns: u64, own_ns: u64) -> bool {
    if nspid.is_empty() || nspid[0] != tgid {
        return false;
    }
    (nspid.len() == 1) == (target_ns == own_ns)
}

/// Parses `/sys/devices/system/cpu/online` range syntax (e.g. `"0-3,8,10-11"`) into sorted unique
/// CPU IDs (max 256 CPUs).
pub fn parse_online_cpus_list(text: &str) -> Result<Vec<u32>, NativeError> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 {
        return Err(NativeError::ResourceBudget);
    }
    let mut out = Vec::new();
    let mut previous: Option<u32> = None;
    for part in trimmed.split(',') {
        let mut pieces = part.split('-');
        let first_s = pieces.next().ok_or(NativeError::ResourceBudget)?;
        let second_s = pieces.next();
        if pieces.next().is_some() {
            return Err(NativeError::ResourceBudget);
        }
        let first: u32 = first_s.parse().map_err(|_| NativeError::ResourceBudget)?;
        if let Some(prev) = previous
            && first <= prev
        {
            return Err(NativeError::ResourceBudget);
        }
        let last = match second_s {
            Some(s) => {
                let l: u32 = s.parse().map_err(|_| NativeError::ResourceBudget)?;
                if l < first {
                    return Err(NativeError::ResourceBudget);
                }
                l
            }
            None => first,
        };
        if last > (1 << 20)
            || (last - first) >= 256
            || out.len() + (last - first) as usize + 1 > 256
        {
            return Err(NativeError::ResourceBudget);
        }
        for cpu in first..=last {
            out.push(cpu);
        }
        previous = Some(last);
    }
    if out.is_empty() {
        return Err(NativeError::ResourceBudget);
    }
    Ok(out)
}

/// Deterministic 64-bit non-zero generation fingerprint for task identity binding.
pub fn task_identity_digest(
    namespace: u64,
    tgid: u32,
    tid: u32,
    proc_start_ticks: u64,
    thread_start_ticks: u64,
    dev: u64,
    ino: u64,
) -> u64 {
    let mut h = Sha256::new();
    for v in [
        namespace,
        u64::from(tgid),
        u64::from(tid),
        proc_start_ticks,
        thread_start_ticks,
        dev,
        ino,
    ] {
        h.update(v.to_le_bytes());
    }
    let sum = h.finalize();
    let out = u64::from_le_bytes([
        sum[0], sum[1], sum[2], sum[3], sum[4], sum[5], sum[6], sum[7],
    ]);
    if out == 0 { 1 } else { out }
}

/// Checks whether two `fstat` `(dev, ino)` pairs describe the exact same executable file.
pub const fn same_file(first: (u64, u64), second: (u64, u64)) -> bool {
    first.0 == second.0 && first.1 == second.1
}

/// Checks whether two `/proc` metadata reads returned identical bytes.
pub fn same_metadata(first: &[u8], second: &[u8]) -> bool {
    first == second
}

/// Checks whether two target resolutions name the same process identity.
pub const fn same_process(before: &Target, after: &Target) -> bool {
    before.pid_namespace == after.pid_namespace
        && before.process_start_ns == after.process_start_ns
        && before.tgid == after.tgid
}

#[cfg(target_os = "linux")]
mod linux_policy {
    use super::*;
    use std::fs::{self, File};
    use std::io::Read;
    use std::os::fd::{AsFd, OwnedFd};
    use std::path::Path;

    use crate::elf::{MAX_ELF_BYTES, read_elf_build_id};
    use crate::syscall::{
        fstat_meta, geteuid, open_dir_nofollow_cloexec, open_readonly_cloexec,
        open_readonly_nofollow_cloexec, openat_readonly, page_size, pidfd_check_alive, pidfd_open,
        read_dir_names_openat, read_file_openat, read_to_string_openat,
    };

    /// Loads `/etc/soundpost/perf-policy.json` enforcing:
    /// - `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`
    /// - regular file owned by root (`uid == 0`)
    /// - `mode & 0o022 == 0` (not group/world writable)
    /// - strict JSON (`deny_unknown_fields`, bounded <= 64 KiB)
    /// - `policy.uid == geteuid()`.
    pub fn load_operator_policy(path: &Path) -> Result<OperatorPolicy, NativeError> {
        load_operator_policy_with_checks(path, 0, geteuid())
    }

    /// Policy loader with explicit `expected_owner_uid` and `expected_euid` for hermetic testing
    /// without requiring root privileges.
    pub fn load_operator_policy_with_checks(
        path: &Path,
        expected_owner_uid: u32,
        expected_euid: u32,
    ) -> Result<OperatorPolicy, NativeError> {
        let mut file =
            open_readonly_nofollow_cloexec(path).map_err(|_| NativeError::AuthorizationDenied)?;
        let (_dev, _ino, uid, mode, _size) =
            fstat_meta(&file).map_err(|_| NativeError::AuthorizationDenied)?;
        let is_reg = (mode & libc::S_IFMT) == libc::S_IFREG;
        let perms = mode & 0o7777;
        if !is_reg || (perms & 0o022) != 0 || uid != expected_owner_uid {
            return Err(NativeError::AuthorizationDenied);
        }
        let mut buf = Vec::new();
        let mut limited = (&mut file).take((MAX_POLICY_FILE_BYTES + 1) as u64);
        limited
            .read_to_end(&mut buf)
            .map_err(|_| NativeError::AuthorizationDenied)?;
        if buf.len() > MAX_POLICY_FILE_BYTES {
            return Err(NativeError::AuthorizationDenied);
        }
        let policy: OperatorPolicy =
            serde_json::from_slice(&buf).map_err(|_| NativeError::AuthorizationDenied)?;
        let key_ok = BASE64_STANDARD
            .decode(&policy.public_key)
            .is_ok_and(|k| k.len() == 32);
        let allowlist_ok = policy.allowlist.iter().all(|t| t.validate().is_ok());
        if policy.uid != expected_euid
            || policy.installation.is_empty()
            || policy.revision == 0
            || !key_ok
            || !allowlist_ok
        {
            return Err(NativeError::AuthorizationDenied);
        }
        Ok(policy)
    }

    /// Returns `true` iff this process runs in the initial Linux PID namespace (`PROC_PID_INIT_INO`).
    pub fn is_init_pid_namespace() -> bool {
        let Ok(file) = open_readonly_cloexec(Path::new("/proc/self/ns/pid")) else {
            return false;
        };
        let Ok((_dev, ino, _uid, _mode, _sz)) = fstat_meta(&file) else {
            return false;
        };
        ino == INIT_PID_NAMESPACE_INODE
    }

    /// Proves `/proc` belongs to this process's own PID namespace (`/proc/self` link equals `getpid`).
    pub fn proc_view_is_own() -> Result<(), NativeError> {
        let link = fs::read_link("/proc/self").map_err(|_| NativeError::PidNamespaceUnproven)?;
        let pid = std::process::id().to_string();
        if link.to_str() != Some(pid.as_str()) {
            return Err(NativeError::PidNamespaceUnproven);
        }
        Ok(())
    }

    /// Reads the local host/boot clock domain from `/etc/machine-id` (or fallback) and
    /// `/proc/sys/kernel/random/boot_id`.
    pub fn local_clock_domain() -> Result<NativeClockDomain, NativeError> {
        let boot_raw = read_to_string_openat(Path::new("/proc/sys/kernel/random/boot_id"), 256)
            .map_err(|_| NativeError::AcquisitionFailed)?;
        let boot_id = boot_raw.trim().to_owned();
        let host_id = read_to_string_openat(Path::new("/etc/machine-id"), 256)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| boot_id.clone());
        let domain = NativeClockDomain { host_id, boot_id };
        if !domain.valid() {
            return Err(NativeError::AcquisitionFailed);
        }
        Ok(domain)
    }

    /// Reads online CPUs from `/sys/devices/system/cpu/online`.
    pub fn online_cpus() -> Result<Vec<u32>, NativeError> {
        let buf = read_to_string_openat(Path::new("/sys/devices/system/cpu/online"), 4096)
            .map_err(|_| NativeError::ResourceBudget)?;
        parse_online_cpus_list(&buf)
    }

    /// Reads resident set size (bytes) of `pid` from `/proc/<pid>/statm`.
    pub fn process_rss(pid: i32) -> Result<u64, NativeError> {
        if pid <= 0 {
            return Err(NativeError::ResourceBudget);
        }
        let text = read_to_string_openat(Path::new(&format!("/proc/{pid}/statm")), 4096)
            .map_err(|_| NativeError::ResourceBudget)?;
        let mut fields = text.split_whitespace();
        let _size = fields.next().ok_or(NativeError::ResourceBudget)?;
        let resident: u64 = fields
            .next()
            .ok_or(NativeError::ResourceBudget)?
            .parse()
            .map_err(|_| NativeError::ResourceBudget)?;
        let pg = page_size() as u64;
        resident.checked_mul(pg).ok_or(NativeError::ResourceBudget)
    }

    /// Counts open file descriptors of the current process via `/proc/self/fd`.
    pub fn open_fd_count() -> Result<u64, NativeError> {
        let entries = read_dir_names_openat(Path::new("/proc/self/fd"), 4096)
            .map_err(|_| NativeError::ResourceBudget)?;
        Ok(entries.len() as u64)
    }

    /// Resolves local process identity metadata ONLY (`/proc/<pid>/ns/pid`, `/proc/<pid>/stat`
    /// starttime ticks, `/proc/<pid>/status` Tgid & NSpid, `/proc/<pid>/cgroup` inode).
    /// NEVER reads `cmdline`, `environ`, `mem`, or exports `comm` (`C10-2`, `R08-1`).
    pub fn resolve_local_target(pid: u32) -> Result<Target, NativeError> {
        if pid == 0 {
            return Err(NativeError::Invalid);
        }
        proc_view_is_own()?;
        if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
            return Err(NativeError::PlatformUnsupported);
        }
        let base = format!("/proc/{pid}");
        let link = fs::read_link(format!("{base}/ns/pid")).map_err(|e| {
            if matches!(e.raw_os_error(), Some(libc::EACCES) | Some(libc::EPERM)) {
                NativeError::PermissionDenied
            } else {
                NativeError::Invalid
            }
        })?;
        let link_str = link.to_str().ok_or(NativeError::Invalid)?;
        let inner = link_str
            .strip_prefix("pid:[")
            .and_then(|s| s.strip_suffix(']'))
            .ok_or(NativeError::Invalid)?;
        let pid_namespace: u64 = inner.parse().map_err(|_| NativeError::Invalid)?;

        let stat_bytes =
            read_file_openat(Path::new(&format!("{base}/stat")), 4096).map_err(|errno| {
                if errno == libc::EACCES || errno == libc::EPERM {
                    NativeError::PermissionDenied
                } else {
                    NativeError::Invalid
                }
            })?;
        let ticks = parse_proc_stat_starttime_ticks(&stat_bytes, pid)?;
        let status_bytes = read_file_openat(Path::new(&format!("{base}/status")), 65_536)
            .map_err(|_| NativeError::Invalid)?;
        let tgid = parse_status_tgid(&status_bytes)?;
        if tgid != pid {
            return Err(NativeError::Invalid);
        }
        let self_ns_file = open_readonly_cloexec(Path::new("/proc/self/ns/pid"))
            .map_err(|_| NativeError::PidNamespaceUnproven)?;
        let (_d, own_ns, _u, _m, _s) =
            fstat_meta(&self_ns_file).map_err(|_| NativeError::PidNamespaceUnproven)?;
        let nspid = parse_status_nspid(&status_bytes).ok_or(NativeError::PidNamespaceUnproven)?;
        if !nspid_proves(&nspid, tgid, pid_namespace, own_ns) {
            return Err(NativeError::PidNamespaceUnproven);
        }
        let cgroup_bytes =
            read_file_openat(Path::new(&format!("{base}/cgroup")), 65_536).unwrap_or_default();
        let cgroup_id = cgroup_inode_from_proc(&cgroup_bytes).unwrap_or(0);
        let target = Target {
            cgroup_id,
            pid_namespace,
            tgid,
            process_start_ns: ticks * 10_000_000,
            allowed_build_ids: Vec::new(),
        };
        target.validate()?;
        Ok(target)
    }

    /// Resolves a task's full [`TaskKey`] for the current process's boot domain.
    pub fn resolve_local_task(tgid: u32, tid: u32) -> Result<TaskKey, NativeError> {
        let target = resolve_local_target(tgid)?;
        let domain = local_clock_domain()?;
        let stat_bytes =
            read_file_openat(Path::new(&format!("/proc/{tgid}/task/{tid}/stat")), 4096)
                .map_err(|_| NativeError::TargetIdentity)?;
        let _thread_ticks = parse_proc_stat_starttime_ticks(&stat_bytes, tid)?;
        let exe = open_readonly_cloexec(Path::new(&format!("/proc/{tgid}/exe")))
            .map_err(|_| NativeError::TargetIdentity)?;
        let (dev, ino, _u, _m, _s) = fstat_meta(&exe).map_err(|_| NativeError::TargetIdentity)?;
        // Process execution generation is shared across all threads of the same `(pid_namespace,
        // tgid, process_start_ticks, exe dev/ino)` so multi-threaded processes map to one
        // `ProcessKey` in `Correlator` and `MappingEpochs` while still changing on `exec`/PID reuse.
        let proc_ticks = target.process_start_ns / 10_000_000;
        let generation = task_identity_digest(
            target.pid_namespace,
            tgid,
            tgid,
            proc_ticks,
            proc_ticks,
            dev,
            ino,
        );
        Ok(TaskKey {
            boot_id: domain.boot_id,
            pid_namespace: target.pid_namespace,
            tgid,
            tid,
            process_start_ns: target.process_start_ns,
            generation,
        })
    }

    /// Resolves all live threads of process `tgid` by reading numeric `/proc/<tgid>/task/` names.
    pub fn resolve_process_tasks(tgid: u32) -> Result<Vec<TaskKey>, NativeError> {
        let entries = read_dir_names_openat(Path::new(&format!("/proc/{tgid}/task")), 4096)
            .map_err(|_| NativeError::TargetIdentity)?;
        let mut tids = Vec::new();
        for name in entries {
            if let Ok(tid) = name.parse::<u32>()
                && tid > 0
            {
                tids.push(tid);
            }
        }
        tids.sort_unstable();
        if tids.is_empty() {
            return Err(NativeError::TargetIdentity);
        }
        let mut tasks = Vec::with_capacity(tids.len());
        for tid in tids {
            tasks.push(resolve_local_task(tgid, tid)?);
        }
        Ok(tasks)
    }

    /// Resolves the cgroup v2 directory inode from `/proc/<pid>/cgroup` content.
    pub fn cgroup_inode_from_proc(cgroup_bytes: &[u8]) -> Result<u64, NativeError> {
        let text =
            core::str::from_utf8(cgroup_bytes).map_err(|_| NativeError::AuthorizationDenied)?;
        let rel = text
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .ok_or(NativeError::AuthorizationDenied)?;
        if rel.is_empty() || !rel.starts_with('/') {
            return Err(NativeError::AuthorizationDenied);
        }
        let mut dir_fd = open_dir_nofollow_cloexec(Path::new("/sys/fs/cgroup"))
            .map_err(|_| NativeError::AuthorizationDenied)?;
        for part in rel.trim_start_matches('/').split('/') {
            if part.is_empty() {
                continue;
            }
            if part == "." || part == ".." {
                return Err(NativeError::AuthorizationDenied);
            }
            let next_file = openat_readonly(dir_fd.as_fd(), part, true, true)
                .map_err(|_| NativeError::AuthorizationDenied)?;
            dir_fd = OwnedFd::from(next_file);
        }
        let dir_file = File::from(dir_fd);
        let (_dev, ino, _uid, _mode, _sz) =
            fstat_meta(&dir_file).map_err(|_| NativeError::AuthorizationDenied)?;
        Ok(ino)
    }

    /// Pinned target handle holding `pidfd`, `/proc/<tgid>` directory fd, and checked executable fd.
    pub struct TargetHandle {
        pub pidfd: OwnedFd,
        pub proc_dir: OwnedFd,
        pub exe: File,
        pub target: Target,
    }

    fn read_proc_at(dir: std::os::fd::BorrowedFd<'_>, name: &str) -> Result<Vec<u8>, NativeError> {
        let mut f =
            openat_readonly(dir, name, true, false).map_err(|_| NativeError::TargetIdentity)?;
        let mut out = Vec::new();
        (&mut f)
            .take(65_537)
            .read_to_end(&mut out)
            .map_err(|_| NativeError::TargetIdentity)?;
        if out.len() > 65_536 {
            return Err(NativeError::Invalid);
        }
        Ok(out)
    }

    /// Opens and pins a target verifying `(pidfd, pid_namespace, process_start, exe build-id, cgroup)`
    /// with bracketing TOCTOU checks (`same_file`, `same_metadata`, `same_process`, `pidfd_check_alive`).
    pub fn open_checked_target(target: &Target) -> Result<TargetHandle, NativeError> {
        target.validate()?;
        if target.allowed_build_ids.is_empty() {
            return Err(NativeError::TargetIdentity);
        }
        let pidfd = pidfd_open(target.tgid).map_err(|_| NativeError::TargetIdentity)?;
        let proc_path = format!("/proc/{}", target.tgid);
        let proc_dir = open_dir_nofollow_cloexec(Path::new(&proc_path))
            .map_err(|_| NativeError::TargetIdentity)?;

        let before = resolve_local_target(target.tgid)?;
        if before.pid_namespace != target.pid_namespace
            || before.process_start_ns != target.process_start_ns
        {
            return Err(NativeError::TargetIdentity);
        }
        let mut exe = openat_readonly(proc_dir.as_fd(), "exe", false, false).map_err(|errno| {
            if errno == libc::EACCES || errno == libc::EPERM {
                NativeError::PermissionDenied
            } else {
                NativeError::TargetIdentity
            }
        })?;
        let mut exe_bytes = Vec::new();
        (&mut exe)
            .take((MAX_ELF_BYTES + 1) as u64)
            .read_to_end(&mut exe_bytes)
            .map_err(|_| NativeError::TargetIdentity)?;
        let build_id = read_elf_build_id(&exe_bytes).map_err(|_| NativeError::TargetIdentity)?;
        if !target.allowed_build_ids.iter().any(|b| b == &build_id) {
            return Err(NativeError::TargetIdentity);
        }
        let cgroup_1 = read_proc_at(proc_dir.as_fd(), "cgroup")?;
        let cg_ino = cgroup_inode_from_proc(&cgroup_1).map_err(|_| NativeError::TargetIdentity)?;
        if cg_ino != target.cgroup_id {
            return Err(NativeError::TargetIdentity);
        }
        let exe_again = openat_readonly(proc_dir.as_fd(), "exe", false, false)
            .map_err(|_| NativeError::TargetIdentity)?;
        let (d1, i1, _, _, _) = fstat_meta(&exe).map_err(|_| NativeError::TargetIdentity)?;
        let (d2, i2, _, _, _) = fstat_meta(&exe_again).map_err(|_| NativeError::TargetIdentity)?;
        if !same_file((d1, i1), (d2, i2)) {
            return Err(NativeError::TargetIdentity);
        }
        let cgroup_2 = read_proc_at(proc_dir.as_fd(), "cgroup")?;
        if !same_metadata(&cgroup_1, &cgroup_2) {
            return Err(NativeError::TargetIdentity);
        }
        let after = resolve_local_target(target.tgid)?;
        if !same_process(&before, &after) {
            return Err(NativeError::TargetIdentity);
        }
        pidfd_check_alive(pidfd.as_fd()).map_err(|_| NativeError::TargetIdentity)?;
        Ok(TargetHandle {
            pidfd,
            proc_dir,
            exe,
            target: target.clone(),
        })
    }
}

#[cfg(target_os = "linux")]
pub use linux_policy::*;
