// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Bounded subprocess symbolicator worker pool launching `soundpost-symbolicate`,
//! enforcing optional cgroup v2 memory boundaries, timeouts, concurrency limits, and
//! visibility/epoch/generation-keyed bounded caching (`C07-1`, `D9-5`, `O7-1`, `D4-7`).

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sp_auth::{Permission, Scope, VisibilityFingerprint};
use sp_model::{
    Cause, Fault, Id, InvalidReason, SanitizedFrame, format_hash_hex, parse_hash_hex, sha256,
};

use crate::artifacts::{
    ArtifactAuthorizer, ArtifactBlobStore, ArtifactControlStore, ArtifactService,
};
use crate::sourcemap::{
    Limits, MAX_DEPTH, MAX_FILES, SourceMap, SourceMapError, extract_source_context,
};

/// Maximum map + sources bytes sent to one worker (32 MiB, `C07-1`).
pub const MAX_MAP_BYTES: usize = 32 << 20;
/// Maximum JSON input bytes accepted by a worker.
pub const MAX_INPUT_BYTES: usize = (MAX_MAP_BYTES * 4 / 3) + (64 << 10);
/// Maximum JSON output bytes accepted from a worker.
pub const MAX_OUTPUT_BYTES: usize = (16 << 10) * 64;
/// Maximum frames accepted in one `resolve` call.
pub const MAX_FRAMES: usize = 1024;
/// Maximum distinct `(artifact, line, column)` lookups per `resolve` call.
pub const MAX_RESOLVED_FRAMES: usize = 64;
/// Cgroup v2 memory ceiling (256 MiB).
pub const CGROUP_MEMORY_BYTES: u64 = 256 << 20;
/// Cgroup v2 PIDs ceiling.
pub const CGROUP_PIDS_MAX: u64 = 64;
/// Default per-request processing timeout inside the worker.
pub const DEFAULT_FRAME_TIMEOUT: Duration = Duration::from_millis(500);
/// Default hard process wall timeout.
pub const DEFAULT_PROCESS_TIMEOUT: Duration = Duration::from_secs(5);
/// Default bounded result/map cache size (64 MiB).
pub const DEFAULT_CACHE_BYTES: usize = 64 << 20;
/// Default maximum concurrent symbolicator subprocesses.
pub const DEFAULT_MAX_CONCURRENCY: usize = 2;

/// Closed symbolication result reason codes (`C07-1`, `D9-5`, `O7-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolicateReason {
    Resolved,
    IdentityMismatch,
    #[serde(rename = "artifact_unavailable")]
    Unavailable,
    #[serde(rename = "artifact_corrupt")]
    CorruptArtifact,
    InvalidMap,
    ResourceLimit,
    Deadline,
    SandboxUnavailable,
    WorkerFailure,
    Unmapped,
    #[serde(rename = "source_context_denied")]
    SourceDenied,
    FrameLimit,
}

/// Resolved original code position returned by the worker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeIdentity {
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub function: String,
    pub line: u32,
    pub column: u32,
}

/// One generated `(line, column)` position inside a worker batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerPosition {
    pub line: u32,
    pub column: u32,
}

/// JSON-framed request sent over stdin to `soundpost-symbolicate --worker-v1`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerInput {
    pub version: u16,
    #[serde(with = "base64_bytes")]
    pub map: Vec<u8>,
    pub map_hash: String,
    pub positions: Vec<WorkerPosition>,
    pub include_sources: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "base64_bytes")]
    pub sources: Vec<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sources_hash: String,
}

/// JSON-framed per-position answer written over stdout by `soundpost-symbolicate --worker-v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerOutput {
    pub reason: SymbolicateReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<CodeIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_context: Option<String>,
}

/// Closed sandbox qualification probe kinds (`soundpost-symbolicate --probe-v1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    File,
    Network,
    Exec,
    Fork,
    MmapExec,
    MprotectExec,
    MmapHugetlb,
    TgkillOther,
    Ptrace,
    CloneProcess,
    AllowedMmapRw,
    Memory,
    Cpu,
    Timeout,
}

/// JSON request written to `soundpost-symbolicate --probe-v1`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeInput {
    pub kind: ProbeKind,
}

/// JSON result returned by `soundpost-symbolicate --probe-v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeResult {
    pub kind: ProbeKind,
    pub reason: SymbolicateReason,
    pub denied: bool,
    pub oom_killed: bool,
    pub exit_code: i32,
}

/// One symbolicated stack frame returned by [`SymbolicateService`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolicatedFrame {
    pub original: SanitizedFrame,
    pub resolved: Option<CodeIdentity>,
    pub build: Id,
    pub map_sha256: [u8; 32],
    pub reason: SymbolicateReason,
    pub source_context: Option<String>,
}

/// Options controlling whether private source context is requested.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SymbolicateOptions {
    pub include_sources: bool,
}

/// Trusted operator configuration for launching `soundpost-symbolicate` subprocesses.
#[derive(Clone, Debug)]
pub struct SymbolicateConfig {
    pub worker_path: PathBuf,
    /// Expected SHA-256 of the worker binary; `None` disables provenance check (test convenience).
    pub worker_sha256: Option<[u8; 32]>,
    /// Optional delegated cgroup v2 directory root for per-worker memory/PIDs limits.
    pub cgroup_root: Option<PathBuf>,
    pub cache_bytes: usize,
    pub max_concurrency: usize,
    pub frame_timeout: Duration,
    pub process_timeout: Duration,
}

impl SymbolicateConfig {
    pub fn new(worker_path: impl Into<PathBuf>) -> Self {
        Self {
            worker_path: worker_path.into(),
            worker_sha256: None,
            cgroup_root: None,
            cache_bytes: DEFAULT_CACHE_BYTES,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            frame_timeout: DEFAULT_FRAME_TIMEOUT,
            process_timeout: DEFAULT_PROCESS_TIMEOUT,
        }
    }
}

/// Executes pure in-process VLQ batch symbolication (invoked inside the sandboxed
/// `soundpost-symbolicate` worker binary after seccomp is active).
pub fn resolve_worker_batch(input: &WorkerInput) -> Vec<WorkerOutput> {
    let n = input.positions.len();
    if n == 0 || n > MAX_RESOLVED_FRAMES {
        return uniform_outputs(1, SymbolicateReason::InvalidMap);
    }
    if input.version != 1 {
        return uniform_outputs(n, SymbolicateReason::InvalidMap);
    }
    if input.map.is_empty() || input.map.len().saturating_add(input.sources.len()) > MAX_MAP_BYTES {
        return uniform_outputs(n, SymbolicateReason::ResourceLimit);
    }
    let Ok(expected_map_hash) = parse_hash_hex(&input.map_hash) else {
        return uniform_outputs(n, SymbolicateReason::CorruptArtifact);
    };
    if sha256(&input.map) != expected_map_hash {
        return uniform_outputs(n, SymbolicateReason::CorruptArtifact);
    }
    if !input.sources.is_empty() {
        let Ok(expected_src_hash) = parse_hash_hex(&input.sources_hash) else {
            return uniform_outputs(n, SymbolicateReason::CorruptArtifact);
        };
        if sha256(&input.sources) != expected_src_hash {
            return uniform_outputs(n, SymbolicateReason::CorruptArtifact);
        }
    }

    let decoded = match SourceMap::decode_bytes(
        &input.map,
        Limits {
            max_bytes: MAX_MAP_BYTES,
            max_files: MAX_FILES,
            max_depth: MAX_DEPTH,
            max_segments: 0,
        },
    ) {
        Ok(m) => m,
        Err(SourceMapError::Limit) => return uniform_outputs(n, SymbolicateReason::ResourceLimit),
        Err(_) => return uniform_outputs(n, SymbolicateReason::InvalidMap),
    };

    let mut out = Vec::with_capacity(n);
    for pos in &input.positions {
        if pos.line == 0 {
            out.push(WorkerOutput {
                reason: SymbolicateReason::InvalidMap,
                position: None,
                source_context: None,
            });
            continue;
        }
        match decoded.lookup(pos.line, pos.column) {
            Err(_) => out.push(WorkerOutput {
                reason: SymbolicateReason::InvalidMap,
                position: None,
                source_context: None,
            }),
            Ok(None) => out.push(WorkerOutput {
                reason: SymbolicateReason::Unmapped,
                position: None,
                source_context: None,
            }),
            Ok(Some(resolved)) => {
                let mut item = WorkerOutput {
                    reason: SymbolicateReason::Resolved,
                    position: Some(CodeIdentity {
                        source: resolved.source_id.clone(),
                        function: resolved.name,
                        line: resolved.line,
                        column: resolved.column,
                    }),
                    source_context: None,
                };
                if input.include_sources {
                    if input.sources.is_empty() {
                        item = WorkerOutput {
                            reason: SymbolicateReason::SourceDenied,
                            position: None,
                            source_context: None,
                        };
                    } else if serde_json::from_slice::<serde_json::Value>(&input.sources).is_err() {
                        item = WorkerOutput {
                            reason: SymbolicateReason::CorruptArtifact,
                            position: None,
                            source_context: None,
                        };
                    } else {
                        item.source_context = extract_source_context(
                            &input.sources,
                            pos.line - 1,
                            pos.column,
                            &resolved.source_id,
                            resolved.line,
                        );
                    }
                }
                out.push(item);
            }
        }
    }
    out
}

fn uniform_outputs(n: usize, reason: SymbolicateReason) -> Vec<WorkerOutput> {
    vec![
        WorkerOutput {
            reason,
            position: None,
            source_context: None,
        };
        n
    ]
}

// ------------------------------------------------------------------------------------------------
// Bounded Visibility/Epoch/Generation-Keyed Cache (`D4-7`)
// ------------------------------------------------------------------------------------------------

/// Cache key binding warm results/maps to `(org, project, source, build, root,
/// visibility_fingerprint, policy_epoch, delete_generation, map_hash)` (`D4-7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SymbolicateCacheKey {
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub build: Id,
    pub root: Id,
    pub visibility_fingerprint: VisibilityFingerprint,
    pub policy_epoch: u64,
    pub delete_generation: u64,
    pub map_hash: [u8; 32],
    pub include_sources: bool,
    pub line: u32,
    pub column: u32,
}

/// Byte-bounded LRU cache keyed by [`SymbolicateCacheKey`] (`D4-7`).
pub struct BoundedResultCache {
    max_bytes: usize,
    used_bytes: usize,
    entries: BTreeMap<SymbolicateCacheKey, (WorkerOutput, usize)>,
    order: VecDeque<SymbolicateCacheKey>,
    hits: u64,
    misses: u64,
}

impl BoundedResultCache {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            used_bytes: 0,
            entries: BTreeMap::new(),
            order: VecDeque::new(),
            hits: 0,
            misses: 0,
        }
    }

    pub fn get(&mut self, key: &SymbolicateCacheKey) -> Option<WorkerOutput> {
        if let Some((val, _)) = self.entries.get(key) {
            self.hits += 1;
            let cloned = val.clone();
            if let Some(pos) = self.order.iter().position(|k| k == key) {
                self.order.remove(pos);
            }
            self.order.push_front(*key);
            Some(cloned)
        } else {
            self.misses += 1;
            None
        }
    }

    pub fn put(&mut self, key: SymbolicateCacheKey, val: WorkerOutput) {
        // Private source bytes are NEVER stored in the map cache (`docs/operations/symbolication.md`).
        if key.include_sources || val.source_context.is_some() {
            return;
        }
        let size = estimate_output_bytes(&val);
        if self.max_bytes == 0 || size > self.max_bytes {
            return;
        }
        if self.entries.contains_key(&key) {
            return;
        }
        while self.used_bytes + size > self.max_bytes {
            let Some(oldest) = self.order.pop_back() else {
                break;
            };
            if let Some((_, sz)) = self.entries.remove(&oldest) {
                self.used_bytes = self.used_bytes.saturating_sub(sz);
            }
        }
        self.used_bytes += size;
        self.entries.insert(key, (val, size));
        self.order.push_front(key);
    }

    /// Evicts every entry for `org` read under an older delete generation (`D4-7`).
    pub fn drop_before(&mut self, org: Id, delete_generation: u64) {
        let stale: Vec<SymbolicateCacheKey> = self
            .entries
            .keys()
            .filter(|k| k.org == org && k.delete_generation < delete_generation)
            .copied()
            .collect();
        for k in stale {
            if let Some((_, sz)) = self.entries.remove(&k) {
                self.used_bytes = self.used_bytes.saturating_sub(sz);
            }
            if let Some(pos) = self.order.iter().position(|x| x == &k) {
                self.order.remove(pos);
            }
        }
    }

    pub fn stats(&self) -> (u64, u64, usize) {
        (self.hits, self.misses, self.entries.len())
    }
}

fn estimate_output_bytes(out: &WorkerOutput) -> usize {
    let mut n = 64usize;
    if let Some(ref p) = out.position {
        n += p.source.len() + p.function.len() + 16;
    }
    if let Some(ref c) = out.source_context {
        n += c.len();
    }
    n
}

// ------------------------------------------------------------------------------------------------
// Bounded Concurrency Semaphore
// ------------------------------------------------------------------------------------------------

struct Semaphore {
    max: usize,
    state: Mutex<usize>,
    cv: Condvar,
}

impl Semaphore {
    fn new(max: usize) -> Self {
        Self {
            max: max.max(1),
            state: Mutex::new(0),
            cv: Condvar::new(),
        }
    }

    fn acquire_timeout(&self, timeout: Duration) -> Option<SemaphoreGuard<'_>> {
        let deadline = Instant::now() + timeout;
        let mut active = self.state.lock().expect("sem lock");
        while *active >= self.max {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let (guard, res) = self
                .cv
                .wait_timeout(active, deadline - now)
                .expect("sem wait");
            active = guard;
            if res.timed_out() && *active >= self.max {
                return None;
            }
        }
        *active += 1;
        Some(SemaphoreGuard { sem: self })
    }
}

struct SemaphoreGuard<'a> {
    sem: &'a Semaphore,
}

impl Drop for SemaphoreGuard<'_> {
    fn drop(&mut self) {
        let mut active = self.sem.state.lock().expect("sem lock");
        *active = active.saturating_sub(1);
        self.sem.cv.notify_one();
    }
}

// ------------------------------------------------------------------------------------------------
// Subprocess Worker Launcher & Cgroup v2 Boundary Enforcement
// ------------------------------------------------------------------------------------------------

struct CgroupGuard {
    dir: PathBuf,
}

impl CgroupGuard {
    fn create(root: &Path) -> Result<Self, String> {
        if !root.is_absolute() {
            return Err("delegated cgroup root must be absolute".to_owned());
        }
        // Enable memory & pids controllers on child subtree if not already enabled.
        let subtree_path = root.join("cgroup.subtree_control");
        if let Ok(cur) = std::fs::read_to_string(&subtree_path) {
            let enabled: Vec<&str> = cur.split_whitespace().collect();
            let mut want = Vec::new();
            for ctrl in ["memory", "pids"] {
                if !enabled.contains(&ctrl) {
                    want.push(format!("+{ctrl}"));
                }
            }
            if !want.is_empty() {
                std::fs::write(&subtree_path, want.join(" "))
                    .map_err(|e| format!("enable controllers: {e}"))?;
            }
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = root.join(format!(
            "soundpost-symbolicate-{}-{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir(&dir).map_err(|e| format!("create cgroup dir: {e}"))?;
        let guard = Self { dir: dir.clone() };
        for (name, value) in [
            ("memory.max", CGROUP_MEMORY_BYTES.to_string()),
            ("memory.swap.max", "0".to_owned()),
            ("memory.oom.group", "1".to_owned()),
            ("pids.max", CGROUP_PIDS_MAX.to_string()),
        ] {
            let p = dir.join(name);
            std::fs::write(&p, &value).map_err(|e| format!("write {name}: {e}"))?;
            let readback = std::fs::read_to_string(&p).map_err(|e| format!("read {name}: {e}"))?;
            if readback.trim() != value {
                return Err(format!("cgroup {name} not enforced"));
            }
        }
        Ok(guard)
    }

    fn attach_pid(&self, pid: u32) -> Result<(), String> {
        let procs = self.dir.join("cgroup.procs");
        let pid_str = pid.to_string();
        std::fs::write(&procs, &pid_str).map_err(|e| format!("write cgroup.procs: {e}"))?;
        let members =
            std::fs::read_to_string(&procs).map_err(|e| format!("read cgroup.procs: {e}"))?;
        if !members.split_whitespace().any(|m| m == pid_str) {
            return Err("worker not in required cgroup".to_owned());
        }
        Ok(())
    }

    fn oom_killed(&self) -> bool {
        let Ok(text) = std::fs::read_to_string(self.dir.join("memory.events")) else {
            return false;
        };
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            if parts.next() == Some("oom_kill")
                && let Some(val) = parts.next()
                && val.parse::<u64>().unwrap_or(0) > 0
            {
                return true;
            }
        }
        false
    }
}

impl Drop for CgroupGuard {
    fn drop(&mut self) {
        let _ = std::fs::write(self.dir.join("cgroup.kill"), "1");
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Launches `soundpost-symbolicate --worker-v1`, completes the timeout-bounded sandbox readiness
/// handshake, verifies worker provenance SHA-256, and exchanges JSON-framed VLQ symbolication
/// batches within the configured timeout.
pub fn run_worker_subprocess(config: &SymbolicateConfig, input: &WorkerInput) -> Vec<WorkerOutput> {
    let n = input.positions.len().max(1);
    let started = Instant::now();
    let cgroup = match &config.cgroup_root {
        Some(root) => match CgroupGuard::create(root) {
            Ok(cg) => Some(cg),
            Err(_) => return uniform_outputs(n, SymbolicateReason::SandboxUnavailable),
        },
        None => None,
    };

    let mut cmd = Command::new(&config.worker_path);
    cmd.arg("--worker-v1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if cgroup.is_some() {
        cmd.env("SP_SYMBOLICATE_VERIFY_CGROUP", "1");
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => return uniform_outputs(n, SymbolicateReason::SandboxUnavailable),
    };

    if let Some(ref cg) = cgroup
        && cg.attach_pid(child.id()).is_err()
    {
        let _ = child.kill();
        let _ = child.wait();
        return uniform_outputs(n, SymbolicateReason::SandboxUnavailable);
    }

    let mut stdin = match child.stdin.take() {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return uniform_outputs(n, SymbolicateReason::WorkerFailure);
        }
    };
    let mut stdout = match child.stdout.take() {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return uniform_outputs(n, SymbolicateReason::WorkerFailure);
        }
    };

    // Send 'A' ack so the child installs seccomp and sends 'R' || sha256(exe).
    if stdin.write_all(b"A").is_err() || stdin.flush().is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return uniform_outputs(n, SymbolicateReason::WorkerFailure);
    }

    // Read handshake header on a background thread so a wedged child cannot hang the caller.
    let (h_tx, h_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut ready = [0u8; 33];
        if stdout.read_exact(&mut ready[..1]).is_err() || ready[0] != b'R' {
            let _ = h_tx.send(Err(()));
            return;
        }
        if stdout.read_exact(&mut ready[1..]).is_err() {
            let _ = h_tx.send(Err(()));
            return;
        }
        let _ = h_tx.send(Ok((ready, stdout)));
    });

    let remaining = config.process_timeout.saturating_sub(started.elapsed());
    let (ready, stdout) = match h_rx.recv_timeout(remaining) {
        Ok(Ok(pair)) => pair,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            let _ = child.kill();
            let _ = child.wait();
            return uniform_outputs(n, SymbolicateReason::Deadline);
        }
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            return uniform_outputs(n, SymbolicateReason::SandboxUnavailable);
        }
    };
    if let Some(expected_sha) = config.worker_sha256
        && ready[1..] != expected_sha
    {
        let _ = child.kill();
        let _ = child.wait();
        return uniform_outputs(n, SymbolicateReason::SandboxUnavailable);
    }

    let payload = match serde_json::to_vec(input) {
        Ok(b) if b.len() <= MAX_INPUT_BYTES => b,
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            return uniform_outputs(n, SymbolicateReason::ResourceLimit);
        }
    };

    // Write payload and close stdin on a helper thread so reading stdout never deadlocks.
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&payload);
        let _ = stdin.flush();
        drop(stdin);
    });

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let res = stdout
            .take((MAX_OUTPUT_BYTES as u64) + 1)
            .read_to_end(&mut out)
            .map(|_| out);
        let _ = tx.send(res);
    });

    let deadline = config
        .process_timeout
        .saturating_sub(started.elapsed())
        .min(config.frame_timeout.max(Duration::from_millis(250)));
    let raw_out = match rx.recv_timeout(deadline) {
        Ok(Ok(bytes)) if bytes.len() <= MAX_OUTPUT_BYTES => bytes,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = writer.join();
            return uniform_outputs(n, SymbolicateReason::Deadline);
        }
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = writer.join();
            return uniform_outputs(n, SymbolicateReason::WorkerFailure);
        }
    };

    let _ = writer.join();
    let status = match child.wait() {
        Ok(s) => s,
        Err(_) => return uniform_outputs(n, SymbolicateReason::WorkerFailure),
    };
    if cgroup.as_ref().is_some_and(CgroupGuard::oom_killed) {
        return uniform_outputs(n, SymbolicateReason::ResourceLimit);
    }
    if status.code() == Some(124) {
        return uniform_outputs(n, SymbolicateReason::Deadline);
    }
    if !status.success() {
        return uniform_outputs(n, SymbolicateReason::WorkerFailure);
    }
    match serde_json::from_slice::<Vec<WorkerOutput>>(&raw_out) {
        Ok(ans) if ans.len() == n => ans,
        _ => uniform_outputs(n, SymbolicateReason::WorkerFailure),
    }
}

/// Runs a real sandbox qualification probe via `soundpost-symbolicate --probe-v1` (`C07-1`).
pub fn run_probe_subprocess(config: &SymbolicateConfig, kind: ProbeKind) -> ProbeResult {
    let mut result = ProbeResult {
        kind,
        reason: SymbolicateReason::SandboxUnavailable,
        denied: false,
        oom_killed: false,
        exit_code: -1,
    };

    let cgroup = match &config.cgroup_root {
        Some(root) => match CgroupGuard::create(root) {
            Ok(cg) => Some(cg),
            Err(_) => return result,
        },
        None => None,
    };

    let mut cmd = Command::new(&config.worker_path);
    cmd.arg("--probe-v1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if cgroup.is_some() {
        cmd.env("SP_SYMBOLICATE_VERIFY_CGROUP", "1");
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => return result,
    };

    if let Some(ref cg) = cgroup
        && cg.attach_pid(child.id()).is_err()
    {
        let _ = child.kill();
        let _ = child.wait();
        return result;
    }

    let mut stdin = match child.stdin.take() {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return result;
        }
    };
    let mut stdout = match child.stdout.take() {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return result;
        }
    };

    if stdin.write_all(b"A").is_err() || stdin.flush().is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return result;
    }

    let (h_tx, h_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut ready = [0u8; 33];
        if stdout.read_exact(&mut ready[..1]).is_err()
            || ready[0] != b'R'
            || stdout.read_exact(&mut ready[1..]).is_err()
        {
            let _ = h_tx.send(Err(()));
            return;
        }
        let _ = h_tx.send(Ok((ready, stdout)));
    });
    let (ready, stdout) = match h_rx.recv_timeout(config.process_timeout) {
        Ok(Ok(pair)) => pair,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            let _ = child.kill();
            let _ = child.wait();
            result.reason = SymbolicateReason::Deadline;
            return result;
        }
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            return result;
        }
    };
    if let Some(expected_sha) = config.worker_sha256
        && ready[1..] != expected_sha
    {
        let _ = child.kill();
        let _ = child.wait();
        return result;
    }

    let req = serde_json::to_vec(&ProbeInput { kind }).unwrap_or_default();
    if stdin.write_all(&req).is_err() || stdin.flush().is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return result;
    }
    drop(stdin);

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let res = stdout
            .take((MAX_OUTPUT_BYTES as u64) + 1)
            .read_to_end(&mut out)
            .map(|_| out);
        let _ = tx.send(res);
    });

    let wait_limit = if kind == ProbeKind::Timeout {
        config.frame_timeout
    } else {
        config.process_timeout
    };

    match rx.recv_timeout(wait_limit) {
        Ok(Ok(bytes)) => {
            let status = child.wait().ok();
            result.exit_code = status.and_then(|s| s.code()).unwrap_or(-1);
            if cgroup.as_ref().is_some_and(CgroupGuard::oom_killed) {
                result.reason = SymbolicateReason::ResourceLimit;
                result.oom_killed = true;
                return result;
            }
            if result.exit_code == 124 {
                result.reason = SymbolicateReason::Deadline;
                return result;
            }
            if let Ok(parsed) = serde_json::from_slice::<ProbeResult>(&bytes)
                && parsed.kind == kind
                && parsed.denied
            {
                result.denied = true;
                result.reason = SymbolicateReason::Resolved;
                return result;
            }
            result.reason = SymbolicateReason::WorkerFailure;
            result
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            let _ = child.kill();
            let _ = child.wait();
            result.reason = SymbolicateReason::Deadline;
            result
        }
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            result.reason = SymbolicateReason::WorkerFailure;
            result
        }
    }
}

// ------------------------------------------------------------------------------------------------
// SymbolicateService: Bounded Pool + Cache + Dual Artifact Fencing (`C07-1`, `D9-5`, `D4-7`)
// ------------------------------------------------------------------------------------------------

/// Bounded subprocess worker pool with visibility/epoch/generation-keyed result caching.
pub struct SymbolicateService<B, C, A> {
    artifacts: Arc<ArtifactService<B, C, A>>,
    control: Arc<C>,
    config: SymbolicateConfig,
    cache: Mutex<BoundedResultCache>,
    semaphore: Semaphore,
}

impl<B, C, A> SymbolicateService<B, C, A>
where
    B: ArtifactBlobStore,
    C: ArtifactControlStore,
    A: ArtifactAuthorizer,
{
    pub fn new(
        artifacts: Arc<ArtifactService<B, C, A>>,
        control: Arc<C>,
        config: SymbolicateConfig,
    ) -> Result<Self, Fault> {
        if config.cache_bytes > DEFAULT_CACHE_BYTES {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        let max_conc = config.max_concurrency.max(1);
        Ok(Self {
            artifacts,
            control,
            cache: Mutex::new(BoundedResultCache::new(config.cache_bytes)),
            semaphore: Semaphore::new(max_conc),
            config,
        })
    }

    pub fn cache_stats(&self) -> (u64, u64, usize) {
        self.cache.lock().expect("cache lock").stats()
    }

    /// Resolves stack frames through the sandboxed `soundpost-symbolicate` subprocess pool.
    ///
    /// - Only canonical artifact IDs are resolved; runtime URLs and paths are never fetched.
    /// - Enforces concurrency bound, frame cap (`MAX_FRAMES = 1024`), distinct lookup cap
    ///   (`MAX_RESOLVED_FRAMES = 64`), and double artifact/scope fencing (`D4-7`).
    pub fn resolve(
        &self,
        scope: &Scope,
        project: Id,
        build: Id,
        frames: &[SanitizedFrame],
        options: SymbolicateOptions,
        now_ns: i64,
    ) -> Result<Vec<SymbolicatedFrame>, Fault> {
        if frames.len() > MAX_FRAMES {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        let call_started = Instant::now();
        let _slot = match self.semaphore.acquire_timeout(self.config.process_timeout) {
            Some(g) => g,
            None => {
                return Ok(frames
                    .iter()
                    .map(|f| SymbolicatedFrame {
                        original: f.clone(),
                        resolved: None,
                        build,
                        map_sha256: [0u8; 32],
                        reason: SymbolicateReason::Deadline,
                        source_context: None,
                    })
                    .collect());
            }
        };

        let mut out: Vec<SymbolicatedFrame> = frames
            .iter()
            .map(|f| SymbolicatedFrame {
                original: f.clone(),
                resolved: None,
                build,
                map_sha256: [0u8; 32],
                reason: SymbolicateReason::Unavailable,
                source_context: None,
            })
            .collect();

        if !scope.allows(project, Permission::ArtifactsRead) {
            return Ok(out);
        }

        let generation = match self.control.delete_generation(scope.org()) {
            Ok(g) => g,
            Err(_) => return Ok(out),
        };
        self.cache
            .lock()
            .expect("cache lock")
            .drop_before(scope.org(), generation);

        // Deduplicate distinct (artifact_id, line, column) lookups up to MAX_RESOLVED_FRAMES.
        let mut seen: BTreeMap<(Id, u32, u32), usize> = BTreeMap::new();
        let mut batch_positions: BTreeMap<Id, Vec<WorkerPosition>> = BTreeMap::new();
        for f in frames {
            let Ok(art_id) = f.artifact_id.parse::<Id>() else {
                continue;
            };
            let Some(col) = f.column else {
                continue;
            };
            if f.line == 0 {
                continue;
            }
            let key = (art_id, f.line, col);
            if seen.contains_key(&key) || seen.len() >= MAX_RESOLVED_FRAMES {
                continue;
            }
            seen.insert(key, 0);
            batch_positions
                .entry(art_id)
                .or_default()
                .push(WorkerPosition {
                    line: f.line,
                    column: col,
                });
        }

        let mut resolved_seen: BTreeMap<(Id, u32, u32), usize> = BTreeMap::new();
        let mut batch_results: BTreeMap<(Id, u32, u32, [u8; 32]), WorkerOutput> = BTreeMap::new();

        for (i, f) in frames.iter().enumerate() {
            if call_started.elapsed() >= self.config.process_timeout {
                out[i].reason = SymbolicateReason::Deadline;
                continue;
            }
            let Ok(art_id) = f.artifact_id.parse::<Id>() else {
                continue;
            };
            let Some(col) = f.column else {
                out[i].reason = SymbolicateReason::Unmapped;
                continue;
            };
            if f.line == 0 {
                out[i].reason = SymbolicateReason::Unmapped;
                continue;
            }
            let fk = (art_id, f.line, col);
            if let Some(&first_idx) = resolved_seen.get(&fk) {
                out[i].reason = out[first_idx].reason;
                out[i].resolved = out[first_idx].resolved.clone();
                out[i].source_context = out[first_idx].source_context.clone();
                out[i].map_sha256 = out[first_idx].map_sha256;
                continue;
            }
            if resolved_seen.len() >= MAX_RESOLVED_FRAMES {
                out[i].reason = SymbolicateReason::FrameLimit;
                continue;
            }
            resolved_seen.insert(fk, i);

            let Ok(intent) = self.artifacts.lookup(scope, project, art_id, now_ns) else {
                continue;
            };
            if intent.map.manifest.build.0 != build
                || intent.map.manifest.org.0 != scope.org()
                || intent.map.manifest.project.0 != project
            {
                out[i].reason = SymbolicateReason::IdentityMismatch;
                continue;
            }

            let cache_key = SymbolicateCacheKey {
                org: scope.org(),
                project,
                source: intent.map.manifest.source.0,
                build,
                root: art_id,
                visibility_fingerprint: scope.fingerprint(),
                policy_epoch: scope.policy_epoch().get(),
                delete_generation: generation,
                map_hash: intent.map.hash,
                include_sources: options.include_sources,
                line: f.line,
                column: col,
            };

            let cached = if options.include_sources {
                // Private source bytes are never served from or stored in the map cache.
                None
            } else {
                self.cache.lock().expect("cache lock").get(&cache_key)
            };
            let worker_ans = if let Some(hit) = cached {
                hit
            } else {
                let bk = (art_id, f.line, col, intent.map.hash);
                if let Some(existing) = batch_results.get(&bk) {
                    existing.clone()
                } else {
                    let map_bytes = match self
                        .artifacts
                        .open_read_stream(scope.clone(), project, art_id, false, now_ns)
                        .and_then(|(_, mut s)| s.read_all(now_ns))
                    {
                        Ok(b) => b,
                        Err(e) => {
                            if e.code() != sp_model::Code::NotFound {
                                out[i].reason = SymbolicateReason::CorruptArtifact;
                            }
                            continue;
                        }
                    };

                    let (sources_bytes, sources_hash) = if options.include_sources {
                        let Some(ref src_receipt) = intent.sources else {
                            out[i].reason = SymbolicateReason::SourceDenied;
                            continue;
                        };
                        match self
                            .artifacts
                            .open_read_stream(scope.clone(), project, art_id, true, now_ns)
                            .and_then(|(_, mut s)| s.read_all(now_ns))
                        {
                            Ok(b) => (b, format_hash_hex(&src_receipt.hash)),
                            Err(_) => {
                                out[i].reason = SymbolicateReason::SourceDenied;
                                continue;
                            }
                        }
                    } else {
                        (Vec::new(), String::new())
                    };

                    let positions = batch_positions.get(&art_id).cloned().unwrap_or_else(|| {
                        vec![WorkerPosition {
                            line: f.line,
                            column: col,
                        }]
                    });
                    let w_in = WorkerInput {
                        version: 1,
                        map: map_bytes,
                        map_hash: format_hash_hex(&intent.map.hash),
                        positions: positions.clone(),
                        include_sources: options.include_sources,
                        sources: sources_bytes,
                        sources_hash,
                    };
                    let mut run_cfg = self.config.clone();
                    run_cfg.process_timeout = self
                        .config
                        .process_timeout
                        .saturating_sub(call_started.elapsed());
                    let answers = if run_cfg.process_timeout.is_zero() {
                        uniform_outputs(positions.len(), SymbolicateReason::Deadline)
                    } else {
                        run_worker_subprocess(&run_cfg, &w_in)
                    };
                    for (pos, ans) in positions.into_iter().zip(answers) {
                        let pk = SymbolicateCacheKey {
                            line: pos.line,
                            column: pos.column,
                            ..cache_key
                        };
                        if !options.include_sources
                            && (ans.reason == SymbolicateReason::Resolved
                                || ans.reason == SymbolicateReason::Unmapped)
                        {
                            self.cache.lock().expect("cache lock").put(pk, ans.clone());
                        }
                        batch_results.insert((art_id, pos.line, pos.column, intent.map.hash), ans);
                    }
                    batch_results.get(&bk).cloned().unwrap_or(WorkerOutput {
                        reason: SymbolicateReason::WorkerFailure,
                        position: None,
                        source_context: None,
                    })
                }
            };

            // Post-execution revalidation fence: warm results confer no grant (`D4-7`).
            let current_gen = self
                .control
                .delete_generation(scope.org())
                .unwrap_or(u64::MAX);
            if current_gen != generation {
                self.cache
                    .lock()
                    .expect("cache lock")
                    .drop_before(scope.org(), current_gen);
                continue;
            }
            let Ok(current_intent) = self.artifacts.lookup(scope, project, art_id, now_ns) else {
                continue;
            };
            if current_intent != intent {
                continue;
            }
            if options.include_sources
                && self
                    .artifacts
                    .open_read_stream(scope.clone(), project, art_id, true, now_ns)
                    .is_err()
            {
                out[i].reason = SymbolicateReason::SourceDenied;
                continue;
            }

            out[i].reason = worker_ans.reason;
            if worker_ans.reason == SymbolicateReason::Resolved {
                out[i].resolved = worker_ans.position;
                out[i].source_context = worker_ans.source_context;
                out[i].map_sha256 = intent.map.manifest.map_sha256;
            }
        }

        Ok(out)
    }
}

mod base64_bytes {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        STANDARD.decode(text).map_err(serde::de::Error::custom)
    }
}
