// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Policy-approved `/proc` and `/sys` host metric & bounded log collectors (`D10.2-1`, `R08-1`).
//!
//! Strictly excludes `/proc/<pid>/cmdline`, `/proc/<pid>/environ`, `/proc/<pid>/comm`,
//! `/proc/<pid>/mem`, and host paths with private identities. Filesystem targets emit ONLY
//! operator-assigned aliases (`^[a-z][a-z0-9_]{0,31}$`). Missing or denied sources become explicit
//! [`HostCapability`] records — NEVER zero-valued samples.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sp_model::{
    Capability as WireCapability, CapabilityStatus as WireCapabilityStatus,
    ClockDomain as WireClockDomain, Id, Label, Labels, LogRecord, MetricPoint, MetricSampleKind,
    Signal, SourceClass, Value, WirePayload, WireRecord, WireResource,
};

use crate::syscall::FsStat;
use crate::types::NativeError;

/// Maximum filesystems permitted in a single [`HostPolicy`].
pub const MAX_HOST_FILESYSTEMS: usize = 16;

/// Maximum bytes read from a single `/proc` or `/sys` file (1 MiB).
pub const MAX_HOST_READ_BYTES: usize = 1 << 20;

/// Maximum bytes read per bounded log poll pass (256 KiB).
pub const MAX_LOG_POLL_BYTES: usize = 256 << 10;

/// Independent host metric collection group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostGroup {
    Cpu,
    Memory,
    Load,
    Filesystem,
    ProcessCount,
    Cgroup,
}

impl HostGroup {
    pub const ALL: [HostGroup; 6] = [
        HostGroup::Cpu,
        HostGroup::Memory,
        HostGroup::Load,
        HostGroup::Filesystem,
        HostGroup::ProcessCount,
        HostGroup::Cgroup,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            HostGroup::Cpu => "cpu",
            HostGroup::Memory => "memory",
            HostGroup::Load => "load",
            HostGroup::Filesystem => "filesystem",
            HostGroup::ProcessCount => "process_count",
            HostGroup::Cgroup => "cgroup",
        }
    }

    pub fn parse(s: &str) -> Result<Self, NativeError> {
        match s {
            "cpu" => Ok(HostGroup::Cpu),
            "memory" => Ok(HostGroup::Memory),
            "load" => Ok(HostGroup::Load),
            "filesystem" => Ok(HostGroup::Filesystem),
            "process_count" => Ok(HostGroup::ProcessCount),
            "cgroup" => Ok(HostGroup::Cgroup),
            _ => Err(NativeError::Invalid),
        }
    }
}

/// Operator-approved filesystem target. Only `alias` is ever emitted; `path` never leaves the host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemTarget {
    pub alias: String,
    pub path: String,
}

/// Validates an operator alias (`^[a-z][a-z0-9_]{0,31}$`).
pub fn valid_alias(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 32 || !b[0].is_ascii_lowercase() {
        return false;
    }
    b[1..]
        .iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// Validates a non-empty, NUL-free absolute filesystem path (<= 4096 bytes).
pub fn valid_absolute_path(p: &str) -> bool {
    if p.is_empty() || p.len() > 4096 || p.contains('\0') {
        return false;
    }
    if cfg!(windows) {
        let b = p.as_bytes();
        b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/')
    } else {
        p.starts_with('/')
    }
}

/// Policy-approved host metric groups and filesystem targets.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPolicy {
    pub allow: Vec<HostGroup>,
    #[serde(default)]
    pub filesystems: Vec<FilesystemTarget>,
}

impl HostPolicy {
    pub fn validate(&self) -> Result<(), NativeError> {
        let mut seen_groups = BTreeSet::new();
        for &g in &self.allow {
            if !seen_groups.insert(g) {
                return Err(NativeError::Invalid);
            }
        }
        if self.filesystems.len() > MAX_HOST_FILESYSTEMS {
            return Err(NativeError::Invalid);
        }
        let mut seen_aliases = BTreeSet::new();
        for fs in &self.filesystems {
            if !valid_alias(&fs.alias)
                || !seen_aliases.insert(fs.alias.as_str())
                || !valid_absolute_path(&fs.path)
            {
                return Err(NativeError::Invalid);
            }
        }
        Ok(())
    }
}

/// Observed status of one host metric group or filesystem scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostStatus {
    Supported,
    Unsupported,
    Denied,
    Unknown,
}

impl HostStatus {
    pub const fn to_wire(self) -> WireCapabilityStatus {
        match self {
            HostStatus::Supported => WireCapabilityStatus::Supported,
            HostStatus::Unsupported => WireCapabilityStatus::Unsupported,
            HostStatus::Denied => WireCapabilityStatus::Denied,
            HostStatus::Unknown => WireCapabilityStatus::Error,
        }
    }
}

/// Closed reason vocabulary for host metric capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostReason {
    Ok,
    Policy,
    PermissionDenied,
    NotPresent,
    ReadFailed,
    ParseFailed,
    OsUnsupported,
    CgroupV2Required,
    ProcessVisibilityRestricted,
    NoTargetConfigured,
}

impl HostReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            HostReason::Ok => "ok",
            HostReason::Policy => "policy",
            HostReason::PermissionDenied => "permission_denied",
            HostReason::NotPresent => "not_present",
            HostReason::ReadFailed => "read_failed",
            HostReason::ParseFailed => "parse_failed",
            HostReason::OsUnsupported => "os_unsupported",
            HostReason::CgroupV2Required => "cgroup_v2_required",
            HostReason::ProcessVisibilityRestricted => "process_visibility_restricted",
            HostReason::NoTargetConfigured => "no_target_configured",
        }
    }
}

/// Capability report for one host group (or one filesystem alias).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostCapability {
    pub group: HostGroup,
    pub scope: Option<String>,
    pub status: HostStatus,
    pub reason: HostReason,
    pub method: &'static str,
}

/// Single host metric observation before wrapping into `sp_model::WireRecord`.
#[derive(Clone, Debug, PartialEq)]
pub struct HostSample {
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub value: f64,
    pub unit: &'static str,
    pub metric_type: &'static str,
}

impl HostSample {
    fn new(
        name: &str,
        unit: &'static str,
        metric_type: &'static str,
        value: f64,
        pairs: &[(&str, &str)],
    ) -> Self {
        let mut labels = BTreeMap::new();
        for &(k, v) in pairs {
            labels.insert(k.to_owned(), v.to_owned());
        }
        Self {
            name: name.to_owned(),
            labels,
            value,
            unit,
            metric_type,
        }
    }
}

/// Coherent single-pass host metric collection result.
#[derive(Clone, Debug)]
pub struct HostBatch {
    pub at_ns: i64,
    pub samples: Vec<HostSample>,
    pub capabilities: Vec<HostCapability>,
}

impl HostBatch {
    /// Converts collected float metrics into validated C04 [`sp_model::WireRecord`] entries.
    pub fn metric_records<F>(
        &self,
        resource: &WireResource,
        mut next_id: F,
    ) -> Result<Vec<WireRecord>, NativeError>
    where
        F: FnMut() -> Id,
    {
        let mut out = Vec::with_capacity(self.samples.len());
        for s in &self.samples {
            if s.name.is_empty() || !s.value.is_finite() {
                return Err(NativeError::Invalid);
            }
            let pairs: Vec<Label> = s
                .labels
                .iter()
                .map(|(k, v)| Label {
                    name: k.clone(),
                    value: v.clone(),
                })
                .collect();
            let labels = Labels::new(pairs).map_err(|_| NativeError::Invalid)?;
            let point = MetricPoint {
                name: s.name.clone(),
                labels,
                sample_kind: MetricSampleKind::Float,
                value: Value::Float {
                    bits: s.value.to_bits(),
                },
                unit: s.unit.to_owned(),
                metric_type: s.metric_type.to_owned(),
                exemplar_trace_id: None,
                exemplar_span_id: None,
            };
            let rec = WireRecord {
                id: next_id(),
                kind: Signal::Metric,
                observed_at_ns: self.at_ns,
                resource: resource.clone(),
                payload: WirePayload::Metric(point),
            };
            rec.validate().map_err(|_| NativeError::Invalid)?;
            out.push(rec);
        }
        Ok(out)
    }

    /// Emits one C04 [`sp_model::WireRecord`] capability per [`HostGroup`].
    pub fn capability_records<F>(
        &self,
        resource: &WireResource,
        ttl_ns: i64,
        clock_domain: &WireClockDomain,
        build_id: Id,
        mut next_id: F,
    ) -> Result<Vec<WireRecord>, NativeError>
    where
        F: FnMut() -> Id,
    {
        if ttl_ns <= 0 {
            return Err(NativeError::Invalid);
        }
        let mut out = Vec::new();
        for g in HostGroup::ALL {
            let mut rep: Option<&HostCapability> = None;
            for cap in &self.capabilities {
                if cap.group != g {
                    continue;
                }
                if rep.is_none()
                    || (rep.is_some_and(|r| r.status == HostStatus::Supported)
                        && cap.status != HostStatus::Supported)
                {
                    rep = Some(cap);
                }
            }
            let Some(rep) = rep else {
                continue;
            };
            let cov = if rep.status == HostStatus::Supported {
                "complete"
            } else {
                "unknown"
            };
            let cap = WireCapability {
                runtime: "soundpost-agent".to_owned(),
                version: "1".to_owned(),
                build_id,
                os: std::env::consts::OS.to_owned(),
                arch: std::env::consts::ARCH.to_owned(),
                signal: Signal::Metric,
                method: format!("{}:{}", g.as_str(), rep.method),
                status: rep.status.to_wire(),
                reason_code: rep.reason.as_str().to_owned(),
                frame_coverage: cov.to_owned(),
                thread_coverage: cov.to_owned(),
                clock_domain: clock_domain.clone(),
                expires_ns: self.at_ns.saturating_add(ttl_ns),
                acquisition_scope: None,
            };
            let rec = WireRecord {
                id: next_id(),
                kind: Signal::Capability,
                observed_at_ns: self.at_ns,
                resource: resource.clone(),
                payload: WirePayload::Capability(cap),
            };
            rec.validate().map_err(|_| NativeError::Invalid)?;
            out.push(rec);
        }
        Ok(out)
    }
}

// ------------------------------------------------------------------------------------------------
// Pure `/proc` & `/sys` Parsers (100% fixture-testable, ZERO cmdline/env reads)
// ------------------------------------------------------------------------------------------------

const CPU_MODES: [&str; 8] = [
    "user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal",
];
const USER_HZ: f64 = 100.0;

/// Parses `/proc/stat` aggregate CPU times and logical CPU count.
pub fn parse_proc_stat(text: &str) -> Result<Vec<HostSample>, HostReason> {
    let mut agg: Option<Vec<&str>> = None;
    let mut logical = 0u64;
    let mut rest = text;
    while !rest.is_empty() {
        let (line, tail, terminated) = match rest.find('\n') {
            Some(i) => (&rest[..i], &rest[i + 1..], true),
            None => (rest, "", false),
        };
        rest = tail;
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        if fields[0] == "cpu" {
            if !terminated {
                return Err(HostReason::ParseFailed);
            }
            agg = Some(fields[1..].to_vec());
        } else if let Some(suffix) = fields[0].strip_prefix("cpu")
            && !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_digit())
        {
            logical += 1;
        }
    }
    let agg = agg.ok_or(HostReason::ParseFailed)?;
    if agg.len() < 4 {
        return Err(HostReason::ParseFailed);
    }
    let mut samples = Vec::new();
    for (i, &mode) in CPU_MODES.iter().enumerate() {
        if i >= agg.len() {
            break;
        }
        let ticks: u64 = agg[i].parse().map_err(|_| HostReason::ParseFailed)?;
        samples.push(HostSample::new(
            "host_cpu_seconds_total",
            "seconds",
            "counter",
            (ticks as f64) / USER_HZ,
            &[("mode", mode)],
        ));
    }
    for &extra in agg.iter().skip(CPU_MODES.len()) {
        let _: u64 = extra.parse().map_err(|_| HostReason::ParseFailed)?;
    }
    if logical > 0 {
        samples.push(HostSample::new(
            "host_cpu_logical_count",
            "1",
            "gauge",
            logical as f64,
            &[],
        ));
    }
    Ok(samples)
}

/// Parses `/proc/meminfo` required and optional memory counters (in bytes).
pub fn parse_proc_meminfo(text: &str) -> Result<Vec<HostSample>, HostReason> {
    const FIELDS: [(&str, &str); 7] = [
        ("MemTotal", "total"),
        ("MemAvailable", "available"),
        ("MemFree", "free"),
        ("Buffers", "buffers"),
        ("Cached", "cached"),
        ("SwapTotal", "swap_total"),
        ("SwapFree", "swap_free"),
    ];
    let mut kb: BTreeMap<&str, u64> = BTreeMap::new();
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        if !FIELDS.iter().any(|&(k, _)| k == key) {
            continue;
        }
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 2 || parts[1] != "kB" {
            return Err(HostReason::ParseFailed);
        }
        let v: u64 = parts[0].parse().map_err(|_| HostReason::ParseFailed)?;
        if v > u64::MAX / 1024 {
            return Err(HostReason::ParseFailed);
        }
        kb.insert(key, v);
    }
    for req in ["MemTotal", "MemAvailable", "MemFree"] {
        if !kb.contains_key(req) {
            return Err(HostReason::ParseFailed);
        }
    }
    let mut samples = Vec::new();
    for (key, state) in FIELDS {
        if let Some(&v) = kb.get(key) {
            samples.push(HostSample::new(
                "host_memory_bytes",
                "bytes",
                "gauge",
                (v * 1024) as f64,
                &[("state", state)],
            ));
        }
    }
    Ok(samples)
}

/// Parses `/proc/loadavg` 1m, 5m, 15m load averages.
pub fn parse_proc_loadavg(text: &str) -> Result<Vec<HostSample>, HostReason> {
    let fields: Vec<&str> = text.split_whitespace().collect();
    if fields.len() < 3 {
        return Err(HostReason::ParseFailed);
    }
    let mut samples = Vec::with_capacity(3);
    for (i, window) in ["1m", "5m", "15m"].into_iter().enumerate() {
        let v: f64 = fields[i].parse().map_err(|_| HostReason::ParseFailed)?;
        if !v.is_finite() || v < 0.0 {
            return Err(HostReason::ParseFailed);
        }
        samples.push(HostSample::new(
            "host_load_average",
            "1",
            "gauge",
            v,
            &[("window", window)],
        ));
    }
    Ok(samples)
}

/// Inspects `/proc/self/mountinfo` for the last `/proc` mount's `hidepid=` and `gid=` options.
pub fn parse_proc_mountinfo_visibility(mountinfo: &str) -> Option<(bool, Option<u32>)> {
    let mut result = None;
    for line in mountinfo.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let Some(sep) = f.iter().position(|&x| x == "-") else {
            continue;
        };
        if f.len() < sep + 4 || sep < 6 || f[4] != "/proc" || f[sep + 1] != "proc" {
            continue;
        }
        let mut restricted = false;
        let mut gid = None;
        for opts in [f[5], f[sep + 3]] {
            for opt in opts.split(',') {
                let (k, v) = opt.split_once('=').unwrap_or((opt, ""));
                if k == "hidepid" && v != "0" && v != "off" {
                    restricted = true;
                } else if k == "gid"
                    && let Ok(n) = v.parse::<u32>()
                {
                    gid = Some(n);
                }
            }
        }
        result = Some((restricted, gid));
    }
    result
}

/// Extracts the unified cgroup v2 relative path (`0::/...`) from `/proc/self/cgroup`.
pub fn parse_unified_cgroup_path(content: &str) -> Result<Option<String>, HostReason> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            if !rest.starts_with('/') || rest.split('/').any(|p| p == "..") {
                return Err(HostReason::ParseFailed);
            }
            return Ok(Some(rest.trim_start_matches('/').to_owned()));
        }
    }
    Ok(None)
}

// ------------------------------------------------------------------------------------------------
// Injectable Host Collector (reads ONLY policy-approved /proc and /sys files)
// ------------------------------------------------------------------------------------------------

fn read_bounded(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut buf = Vec::new();
    (&mut f)
        .take((MAX_HOST_READ_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_HOST_READ_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "source larger than read bound",
        ));
    }
    String::from_utf8(buf).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf8"))
}

fn io_err_status(err: &io::Error) -> (HostStatus, HostReason) {
    match err.kind() {
        io::ErrorKind::PermissionDenied => (HostStatus::Denied, HostReason::PermissionDenied),
        io::ErrorKind::NotFound => (HostStatus::Unknown, HostReason::NotPresent),
        _ => (HostStatus::Unknown, HostReason::ReadFailed),
    }
}

/// Host metric collector supporting real Linux `/proc` & `/sys` or fixture root directories.
pub struct HostCollector {
    pub proc_root: PathBuf,
    pub sys_root: PathBuf,
}

impl Default for HostCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl HostCollector {
    pub fn new() -> Self {
        Self {
            proc_root: PathBuf::from("/proc"),
            sys_root: PathBuf::from("/sys"),
        }
    }

    pub fn with_roots(proc_root: PathBuf, sys_root: PathBuf) -> Self {
        Self {
            proc_root,
            sys_root,
        }
    }

    /// Collects all policy-approved host metric groups. Denied groups emit `HostStatus::Denied`
    /// with `HostReason::Policy`; unreadable/missing sources emit typed capabilities, NEVER zeros.
    pub fn collect(&self, policy: &HostPolicy) -> Result<HostBatch, NativeError> {
        policy.validate()?;
        let allowed: BTreeSet<HostGroup> = policy.allow.iter().copied().collect();
        let at_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        let mut samples = Vec::new();
        let mut capabilities = Vec::new();

        for group in HostGroup::ALL {
            if !allowed.contains(&group) {
                capabilities.push(HostCapability {
                    group,
                    scope: None,
                    status: HostStatus::Denied,
                    reason: HostReason::Policy,
                    method: "policy",
                });
                continue;
            }
            match group {
                HostGroup::Cpu => self.collect_cpu(&mut samples, &mut capabilities),
                HostGroup::Memory => self.collect_memory(&mut samples, &mut capabilities),
                HostGroup::Load => self.collect_load(&mut samples, &mut capabilities),
                HostGroup::Filesystem => {
                    self.collect_filesystems(policy, &mut samples, &mut capabilities)
                }
                HostGroup::ProcessCount => {
                    self.collect_process_count(&mut samples, &mut capabilities)
                }
                HostGroup::Cgroup => self.collect_cgroup(&mut samples, &mut capabilities),
            }
        }
        Ok(HostBatch {
            at_ns,
            samples,
            capabilities,
        })
    }

    fn collect_cpu(&self, samples: &mut Vec<HostSample>, caps: &mut Vec<HostCapability>) {
        const METHOD: &str = "procfs_stat";
        match read_bounded(&self.proc_root.join("stat")) {
            Ok(text) => match parse_proc_stat(&text) {
                Ok(mut s) => {
                    samples.append(&mut s);
                    caps.push(HostCapability {
                        group: HostGroup::Cpu,
                        scope: None,
                        status: HostStatus::Supported,
                        reason: HostReason::Ok,
                        method: METHOD,
                    });
                }
                Err(reason) => caps.push(HostCapability {
                    group: HostGroup::Cpu,
                    scope: None,
                    status: HostStatus::Unknown,
                    reason,
                    method: METHOD,
                }),
            },
            Err(e) => {
                let (status, reason) = io_err_status(&e);
                caps.push(HostCapability {
                    group: HostGroup::Cpu,
                    scope: None,
                    status,
                    reason,
                    method: METHOD,
                });
            }
        }
    }

    fn collect_memory(&self, samples: &mut Vec<HostSample>, caps: &mut Vec<HostCapability>) {
        const METHOD: &str = "procfs_meminfo";
        match read_bounded(&self.proc_root.join("meminfo")) {
            Ok(text) => match parse_proc_meminfo(&text) {
                Ok(mut s) => {
                    samples.append(&mut s);
                    caps.push(HostCapability {
                        group: HostGroup::Memory,
                        scope: None,
                        status: HostStatus::Supported,
                        reason: HostReason::Ok,
                        method: METHOD,
                    });
                }
                Err(reason) => caps.push(HostCapability {
                    group: HostGroup::Memory,
                    scope: None,
                    status: HostStatus::Unknown,
                    reason,
                    method: METHOD,
                }),
            },
            Err(e) => {
                let (status, reason) = io_err_status(&e);
                caps.push(HostCapability {
                    group: HostGroup::Memory,
                    scope: None,
                    status,
                    reason,
                    method: METHOD,
                });
            }
        }
    }

    fn collect_load(&self, samples: &mut Vec<HostSample>, caps: &mut Vec<HostCapability>) {
        const METHOD: &str = "procfs_loadavg";
        match read_bounded(&self.proc_root.join("loadavg")) {
            Ok(text) => match parse_proc_loadavg(&text) {
                Ok(mut s) => {
                    samples.append(&mut s);
                    caps.push(HostCapability {
                        group: HostGroup::Load,
                        scope: None,
                        status: HostStatus::Supported,
                        reason: HostReason::Ok,
                        method: METHOD,
                    });
                }
                Err(reason) => caps.push(HostCapability {
                    group: HostGroup::Load,
                    scope: None,
                    status: HostStatus::Unknown,
                    reason,
                    method: METHOD,
                }),
            },
            Err(e) => {
                let (status, reason) = io_err_status(&e);
                caps.push(HostCapability {
                    group: HostGroup::Load,
                    scope: None,
                    status,
                    reason,
                    method: METHOD,
                });
            }
        }
    }

    fn collect_filesystems(
        &self,
        policy: &HostPolicy,
        samples: &mut Vec<HostSample>,
        caps: &mut Vec<HostCapability>,
    ) {
        const METHOD: &str = "statfs";
        if policy.filesystems.is_empty() {
            caps.push(HostCapability {
                group: HostGroup::Filesystem,
                scope: None,
                status: HostStatus::Denied,
                reason: HostReason::NoTargetConfigured,
                method: METHOD,
            });
            return;
        }
        for target in &policy.filesystems {
            match statfs_for_host(Path::new(&target.path)) {
                Ok(st) => {
                    caps.push(HostCapability {
                        group: HostGroup::Filesystem,
                        scope: Some(target.alias.clone()),
                        status: HostStatus::Supported,
                        reason: HostReason::Ok,
                        method: METHOD,
                    });
                    samples.push(HostSample::new(
                        "host_filesystem_bytes",
                        "bytes",
                        "gauge",
                        st.size_bytes as f64,
                        &[("mount", &target.alias), ("state", "size")],
                    ));
                    samples.push(HostSample::new(
                        "host_filesystem_bytes",
                        "bytes",
                        "gauge",
                        st.free_bytes as f64,
                        &[("mount", &target.alias), ("state", "free")],
                    ));
                    samples.push(HostSample::new(
                        "host_filesystem_bytes",
                        "bytes",
                        "gauge",
                        st.avail_bytes as f64,
                        &[("mount", &target.alias), ("state", "available")],
                    ));
                    if st.files != 0 {
                        samples.push(HostSample::new(
                            "host_filesystem_inodes",
                            "1",
                            "gauge",
                            st.files as f64,
                            &[("mount", &target.alias), ("state", "total")],
                        ));
                        samples.push(HostSample::new(
                            "host_filesystem_inodes",
                            "1",
                            "gauge",
                            st.files_free as f64,
                            &[("mount", &target.alias), ("state", "free")],
                        ));
                    }
                }
                Err((status, reason)) => {
                    caps.push(HostCapability {
                        group: HostGroup::Filesystem,
                        scope: Some(target.alias.clone()),
                        status,
                        reason,
                        method: METHOD,
                    });
                }
            }
        }
    }

    /// Lists ONLY numeric directory names in `/proc`; NEVER opens `/proc/<pid>/cmdline`,
    /// `/proc/<pid>/environ`, or `/proc/<pid>/comm`.
    fn collect_process_count(&self, samples: &mut Vec<HostSample>, caps: &mut Vec<HostCapability>) {
        const METHOD: &str = "procfs_dirnames";
        let mi = match read_bounded(&self.proc_root.join("self/mountinfo")) {
            Ok(s) => s,
            Err(e) => {
                let (status, reason) = io_err_status(&e);
                caps.push(HostCapability {
                    group: HostGroup::ProcessCount,
                    scope: None,
                    status,
                    reason,
                    method: METHOD,
                });
                return;
            }
        };
        let Some((restricted, gid)) = parse_proc_mountinfo_visibility(&mi) else {
            caps.push(HostCapability {
                group: HostGroup::ProcessCount,
                scope: None,
                status: HostStatus::Unknown,
                reason: HostReason::ParseFailed,
                method: METHOD,
            });
            return;
        };
        if restricted && !proc_hidepid_exempt(gid) {
            caps.push(HostCapability {
                group: HostGroup::ProcessCount,
                scope: None,
                status: HostStatus::Unknown,
                reason: HostReason::ProcessVisibilityRestricted,
                method: METHOD,
            });
            return;
        }
        let entries = match fs::read_dir(&self.proc_root) {
            Ok(it) => it,
            Err(e) => {
                let (status, reason) = io_err_status(&e);
                caps.push(HostCapability {
                    group: HostGroup::ProcessCount,
                    scope: None,
                    status,
                    reason,
                    method: METHOD,
                });
                return;
            }
        };
        let mut count = 0u64;
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && !name.is_empty()
                && name.bytes().all(|b| b.is_ascii_digit())
            {
                count += 1;
            }
        }
        samples.push(HostSample::new(
            "host_processes_total",
            "1",
            "gauge",
            count as f64,
            &[],
        ));
        caps.push(HostCapability {
            group: HostGroup::ProcessCount,
            scope: None,
            status: HostStatus::Supported,
            reason: HostReason::Ok,
            method: METHOD,
        });
    }

    fn collect_cgroup(&self, samples: &mut Vec<HostSample>, caps: &mut Vec<HostCapability>) {
        const METHOD: &str = "cgroup2_files";
        let cg_text = match read_bounded(&self.proc_root.join("self/cgroup")) {
            Ok(s) => s,
            Err(e) => {
                let (status, reason) = io_err_status(&e);
                caps.push(HostCapability {
                    group: HostGroup::Cgroup,
                    scope: None,
                    status,
                    reason,
                    method: METHOD,
                });
                return;
            }
        };
        let mount = self.sys_root.join("fs/cgroup");
        if !is_cgroup2_dir(&mount) {
            caps.push(HostCapability {
                group: HostGroup::Cgroup,
                scope: None,
                status: HostStatus::Unsupported,
                reason: HostReason::CgroupV2Required,
                method: METHOD,
            });
            return;
        }
        let rel = match parse_unified_cgroup_path(&cg_text) {
            Ok(Some(p)) => p,
            Ok(None) => {
                caps.push(HostCapability {
                    group: HostGroup::Cgroup,
                    scope: None,
                    status: HostStatus::Unsupported,
                    reason: HostReason::CgroupV2Required,
                    method: METHOD,
                });
                return;
            }
            Err(reason) => {
                caps.push(HostCapability {
                    group: HostGroup::Cgroup,
                    scope: None,
                    status: HostStatus::Unknown,
                    reason,
                    method: METHOD,
                });
                return;
            }
        };
        let dir = if rel.is_empty() {
            mount
        } else {
            mount.join(rel)
        };
        let mut emitted = false;
        if let Ok(mem) = read_bounded(&dir.join("memory.current"))
            && let Ok(bytes) = mem.trim().parse::<u64>()
        {
            samples.push(HostSample::new(
                "host_cgroup_memory_bytes",
                "bytes",
                "gauge",
                bytes as f64,
                &[("state", "current")],
            ));
            emitted = true;
        }
        if let Ok(cpu) = read_bounded(&dir.join("cpu.stat")) {
            for line in cpu.lines() {
                if let Some(rest) = line.strip_prefix("usage_usec ")
                    && let Ok(usec) = rest.trim().parse::<u64>()
                {
                    samples.push(HostSample::new(
                        "host_cgroup_cpu_seconds_total",
                        "seconds",
                        "counter",
                        (usec as f64) / 1_000_000.0,
                        &[],
                    ));
                    emitted = true;
                }
            }
        }
        if emitted {
            caps.push(HostCapability {
                group: HostGroup::Cgroup,
                scope: None,
                status: HostStatus::Supported,
                reason: HostReason::Ok,
                method: METHOD,
            });
        } else {
            caps.push(HostCapability {
                group: HostGroup::Cgroup,
                scope: None,
                status: HostStatus::Unknown,
                reason: HostReason::NotPresent,
                method: METHOD,
            });
        }
    }
}

fn statfs_for_host(path: &Path) -> Result<FsStat, (HostStatus, HostReason)> {
    #[cfg(target_os = "linux")]
    {
        crate::syscall::statfs_path(path).map_err(|errno| {
            let err = io::Error::from_raw_os_error(errno);
            io_err_status(&err)
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Err((HostStatus::Unsupported, HostReason::OsUnsupported))
    }
}

fn is_cgroup2_dir(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        if crate::syscall::is_cgroup2_mount(path).unwrap_or(false) {
            return true;
        }
        // Fixture root directories (non-/sys) are treated as cgroup v2 when cgroup files exist.
        !path.starts_with("/sys") && path.is_dir()
    }
    #[cfg(not(target_os = "linux"))]
    {
        path.is_dir()
    }
}

fn proc_hidepid_exempt(gid: Option<u32>) -> bool {
    #[cfg(target_os = "linux")]
    {
        if crate::syscall::geteuid() == 0 {
            return true;
        }
        let Some(target_gid) = gid else {
            return false;
        };
        if crate::syscall::getegid() == target_gid {
            return true;
        }
        crate::syscall::supplementary_gids().contains(&target_gid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = gid;
        false
    }
}

// ------------------------------------------------------------------------------------------------
// Policy-Approved Bounded Host Log Tailer
// ------------------------------------------------------------------------------------------------

/// Policy-approved host log file source (operator alias + absolute path; path never emitted).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLogSource {
    pub name: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll_interval: Option<String>,
}

impl HostLogSource {
    pub fn validate(&self) -> Result<(), NativeError> {
        if !valid_alias(&self.name) || !valid_absolute_path(&self.path) {
            return Err(NativeError::Invalid);
        }
        Ok(())
    }
}

/// Bounded offset-tracking reader for one policy-approved host log file.
#[derive(Clone, Debug)]
pub struct BoundedLogTailer {
    pub source: HostLogSource,
    offset: u64,
}

impl BoundedLogTailer {
    pub fn new(source: HostLogSource) -> Result<Self, NativeError> {
        source.validate()?;
        Ok(Self { source, offset: 0 })
    }

    /// Reads up to [`MAX_LOG_POLL_BYTES`] of newly appended lines from `source.path` and converts
    /// them into C04 [`sp_model::WireRecord`] (`Signal::Log`) keyed only by `source.name` alias.
    pub fn poll_records<F>(
        &mut self,
        resource: &WireResource,
        observed_at_ns: i64,
        mut next_id: F,
    ) -> Result<Vec<WireRecord>, io::Error>
    where
        F: FnMut() -> Id,
    {
        let mut f = File::open(&self.source.path)?;
        let len = f.metadata()?.len();
        if len < self.offset {
            // File rotated/truncated; reset offset cleanly.
            self.offset = 0;
        }
        f.seek(SeekFrom::Start(self.offset))?;
        let mut buf = Vec::new();
        (&mut f)
            .take(MAX_LOG_POLL_BYTES as u64)
            .read_to_end(&mut buf)?;
        if buf.is_empty() {
            return Ok(Vec::new());
        }
        let consumed = match buf.iter().rposition(|&b| b == b'\n') {
            Some(pos) => pos + 1,
            None => return Ok(Vec::new()),
        };
        self.offset += consumed as u64;
        let text = String::from_utf8_lossy(&buf[..consumed]);
        let mut records = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let labels = Labels::new(vec![Label {
                name: "source".to_owned(),
                value: self.source.name.clone(),
            }])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid label"))?;
            let template_id = Id::from_bytes([
                0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x01,
            ])
            .expect("non-zero template id");
            let rec = WireRecord {
                id: next_id(),
                kind: Signal::Log,
                observed_at_ns,
                resource: resource.clone(),
                payload: WirePayload::Log(LogRecord {
                    timestamp_ns: observed_at_ns,
                    severity: "info".to_owned(),
                    template_id,
                    template_revision: 1,
                    fields: Labels::new(Vec::new()).expect("empty labels"),
                    rendered_line: trimmed.to_owned(),
                    stream_labels: labels,
                    metadata: Labels::new(Vec::new()).expect("empty labels"),
                    source_class: SourceClass::RestrictedRaw,
                    trace_id: None,
                    span_id: None,
                    run_id: None,
                }),
            };
            records.push(rec);
        }
        Ok(records)
    }
}
