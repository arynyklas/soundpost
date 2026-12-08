// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Narrow privileged Unix-socket helper server (`C10-2`, `O53-1`, `D10.2-1`).
//!
//! - Disables Transparent Huge Pages (`PR_SET_THP_DISABLE`) on startup (`O53-1`).
//! - Binds ONLY a private Unix domain socket (never an IP socket), refusing symlinked,
//!   non-`0700`, or wrong-UID parent directories and pre-existing sockets.
//! - Serves ONE connection at a time to bound protocol queues and prevent concurrent baseline
//!   races against the 64 MiB memory cap.
//! - Uses a closed, length-prefixed strict JSON wire protocol; never relays raw OS error strings,
//!   paths, or command names.

use serde::{Deserialize, Serialize};

use crate::types::{AcquisitionProof, NativeError, SanitizedEvent};

/// Default private helper socket directory.
pub const HELPER_SOCKET_DIR: &str = "/run/soundpost-perf";

/// Default private helper Unix socket path.
pub const HELPER_SOCKET_PATH: &str = "/run/soundpost-perf/acquire.sock";

/// Maximum helper IPC frame size (64 KiB).
pub const MAX_HELPER_MESSAGE: usize = 64 << 10;

/// Closed wire reply emitted by `soundpost-perf-acquire` over the private Unix socket.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperReply {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<SanitizedEvent>,
    #[serde(default)]
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<AcquisitionProof>,
    #[serde(default)]
    pub complete: bool,
    #[serde(default)]
    pub proven_through_ns: u64,
}

/// Bounded client control message: only `{"stop": true}` is ever accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopControl {
    pub stop: bool,
}

/// Encodes a JSON value into a 4-byte big-endian length-prefixed helper IPC frame.
pub fn encode_helper_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, NativeError> {
    let body = serde_json::to_vec(value).map_err(|_| NativeError::Invalid)?;
    if body.is_empty() || body.len() > MAX_HELPER_MESSAGE {
        return Err(NativeError::Invalid);
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Decodes a strict JSON value from a single payload buffer (`1..=MAX_HELPER_MESSAGE`).
pub fn decode_helper_payload<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, NativeError> {
    if bytes.is_empty() || bytes.len() > MAX_HELPER_MESSAGE {
        return Err(NativeError::Invalid);
    }
    serde_json::from_slice(bytes).map_err(|_| NativeError::Invalid)
}

#[cfg(target_os = "linux")]
mod linux_helper {
    use super::*;
    use std::collections::BTreeMap;
    use std::os::fd::AsFd;
    use std::path::Path;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{UnixListener, UnixStream};

    use crate::budget::{HostTopology, MemoryUsage, ResourceBudget};
    use crate::policy_linux::{
        AuthorizedTargets, CaptureRequest, OperatorPolicy, authorize_local, online_cpus,
        open_checked_target, open_fd_count, process_rss, resolve_process_tasks,
    };
    use crate::sched_linux::{LiveCpuSession, LiveSchedulerSession};
    use crate::syscall::{
        disable_transparent_huge_pages, get_nofile_limit, geteuid, install_shutdown_signal_pipe,
        lstat_meta, page_size, peer_credentials, set_umask,
    };
    use crate::types::{AcquisitionItem, CaptureMode, NativeError, SamplingMethod};

    /// Validates `dir` is a non-symlink `0700` directory owned by `geteuid()`, verifies `sock`
    /// does not already exist, sets `umask(0o077)`, and binds a private Unix listener.
    pub fn listen_helper_at(dir: &Path, sock: &Path) -> Result<UnixListener, NativeError> {
        let (_dev, _ino, uid, mode) =
            lstat_meta(dir).map_err(|_| NativeError::AuthorizationDenied)?;
        let is_dir = (mode & libc::S_IFMT) == libc::S_IFDIR;
        let perms = mode & 0o7777;
        if !is_dir || perms != 0o700 || uid != geteuid() {
            return Err(NativeError::AuthorizationDenied);
        }
        if lstat_meta(sock).is_ok() {
            return Err(NativeError::AuthorizationDenied);
        }
        let old = set_umask(0o077);
        let res = UnixListener::bind(sock).map_err(|_| NativeError::AuthorizationDenied);
        let _ = set_umask(old);
        res
    }

    /// Awaits `SIGINT` or `SIGTERM` via a `pipe2` + `rt_sigaction` self-pipe (zero `socketpair`
    /// syscalls, matching `deploy/seccomp/soundpost-perf.json`).
    pub async fn wait_for_shutdown_signal() -> Result<(), NativeError> {
        let (read_fd, _guard) =
            install_shutdown_signal_pipe().map_err(|_| NativeError::AcquisitionFailed)?;
        let mut rx = tokio::net::unix::pipe::Receiver::from_owned_fd(read_fd)
            .map_err(|_| NativeError::AcquisitionFailed)?;
        let mut buf = [0u8; 1];
        let _ = rx.read(&mut buf).await;
        Ok(())
    }

    /// Binds the default production Unix socket `/run/soundpost-perf/acquire.sock`.
    pub fn listen_helper() -> Result<UnixListener, NativeError> {
        listen_helper_at(Path::new(HELPER_SOCKET_DIR), Path::new(HELPER_SOCKET_PATH))
    }

    async fn read_frame<R, T>(reader: &mut R) -> Result<T, NativeError>
    where
        R: AsyncReadExt + Unpin,
        T: for<'de> Deserialize<'de>,
    {
        let mut len_buf = [0u8; 4];
        reader
            .read_exact(&mut len_buf)
            .await
            .map_err(|_| NativeError::Invalid)?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_HELPER_MESSAGE {
            return Err(NativeError::Invalid);
        }
        let mut body = vec![0u8; len];
        reader
            .read_exact(&mut body)
            .await
            .map_err(|_| NativeError::Invalid)?;
        decode_helper_payload(&body)
    }

    async fn write_reply<W>(writer: &mut W, reply: &HelperReply) -> Result<(), NativeError>
    where
        W: AsyncWriteExt + Unpin,
    {
        let frame = encode_helper_frame(reply)?;
        writer
            .write_all(&frame)
            .await
            .map_err(|_| NativeError::AcquisitionFailed)
    }

    /// Single-connection-at-a-time privileged helper server (`C10-2`, `O53-1`).
    pub struct HelperServer {
        pub policy: OperatorPolicy,
        pub cpu_method: SamplingMethod,
        pub budget: ResourceBudget,
        pub closed_reasons: BTreeMap<String, u64>,
        pub rss_override: Option<u64>,
    }

    impl HelperServer {
        pub fn new(policy: OperatorPolicy, cpu_method: SamplingMethod) -> Self {
            Self {
                policy,
                cpu_method,
                budget: ResourceBudget::new(),
                closed_reasons: BTreeMap::new(),
                rss_override: None,
            }
        }

        fn note_closed(&mut self, reason: &str) {
            *self.closed_reasons.entry(reason.to_owned()).or_insert(0) += 1;
        }

        /// Disables THP (`O53-1`) and serves connections sequentially until `shutdown` resolves.
        pub async fn serve_until<F>(
            &mut self,
            listener: UnixListener,
            shutdown: F,
        ) -> Result<(), NativeError>
        where
            F: core::future::Future<Output = ()>,
        {
            disable_transparent_huge_pages().map_err(|_| NativeError::AcquisitionFailed)?;
            tokio::pin!(shutdown);
            loop {
                tokio::select! {
                    _ = &mut shutdown => {
                        return Ok(());
                    }
                    accepted = listener.accept() => {
                        let (mut stream, _) = accepted.map_err(|_| NativeError::AcquisitionFailed)?;
                        self.serve_one(&mut stream).await;
                    }
                }
            }
        }

        /// Handles a single peer connection from `SO_PEERCRED` through authorization, budget
        /// admission, target pinning, event streaming, and deterministic resource release.
        pub async fn serve_one(&mut self, stream: &mut UnixStream) {
            let peer = match peer_credentials(stream.as_fd()) {
                Ok(p) => p,
                Err(_) => {
                    self.deny(stream, NativeError::AuthorizationDenied).await;
                    return;
                }
            };
            let req: CaptureRequest =
                match tokio::time::timeout(Duration::from_secs(5), read_frame(stream)).await {
                    Ok(Ok(r)) => r,
                    _ => {
                        self.deny(stream, NativeError::AuthorizationDenied).await;
                        return;
                    }
                };
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let mut authorized = match authorize_local(peer, &req, &self.policy, now_secs) {
                Ok(a) => a,
                Err(e) => {
                    self.deny(stream, e).await;
                    return;
                }
            };

            let my_pid = std::process::id() as i32;
            let helper_rss = match self.rss_override {
                Some(v) => v,
                None => match process_rss(my_pid) {
                    Ok(v) => v,
                    Err(e) => {
                        self.deny(stream, e).await;
                        return;
                    }
                },
            };
            let export_rss = if peer.pid == my_pid {
                0
            } else {
                match self.rss_override {
                    Some(v) => v,
                    None => match process_rss(peer.pid) {
                        Ok(v) => v,
                        Err(e) => {
                            self.deny(stream, e).await;
                            return;
                        }
                    },
                }
            };
            let fd_limit = match get_nofile_limit() {
                Ok(l) => l,
                Err(_) => {
                    self.deny(stream, NativeError::ResourceBudget).await;
                    return;
                }
            };
            let open_fds = match open_fd_count() {
                Ok(n) => n,
                Err(e) => {
                    self.deny(stream, e).await;
                    return;
                }
            };
            let cpus = match online_cpus() {
                Ok(c) => c,
                Err(e) => {
                    self.deny(stream, e).await;
                    return;
                }
            };

            let mut reservation = match self.budget.reserve(
                authorized.mode(),
                authorized.targets().len() as u64,
                &req.config,
                HostTopology {
                    cpus: cpus.len() as u64,
                    fd_limit,
                    open_fds,
                    page_bytes: page_size() as u64,
                    lock_bytes: 0,
                },
                MemoryUsage {
                    helper_rss,
                    export_rss,
                },
            ) {
                Ok(r) => r,
                Err(e) => {
                    self.deny(stream, e).await;
                    return;
                }
            };

            let mut handles = Vec::with_capacity(authorized.targets().len());
            let mut tasks = Vec::new();
            for target in authorized.targets() {
                match open_checked_target(target) {
                    Ok(h) => match resolve_process_tasks(target.tgid) {
                        Ok(mut proc_tasks) => {
                            tasks.append(&mut proc_tasks);
                            handles.push(h);
                        }
                        Err(e) => {
                            drop(handles);
                            self.budget.release(&mut reservation);
                            self.deny(stream, e).await;
                            return;
                        }
                    },
                    Err(e) => {
                        drop(handles);
                        self.budget.release(&mut reservation);
                        self.deny(stream, e).await;
                        return;
                    }
                }
            }
            let current_open_fds = match open_fd_count() {
                Ok(n) => n,
                Err(e) => {
                    drop(handles);
                    self.budget.release(&mut reservation);
                    self.deny(stream, e).await;
                    return;
                }
            };
            if let Err(e) = self.budget.reserve_cpu_rings(
                &mut reservation,
                tasks.len() as u64,
                &req.config,
                page_size() as u64,
                current_open_fds,
                fd_limit,
            ) {
                drop(handles);
                self.budget.release(&mut reservation);
                self.deny(stream, e).await;
                return;
            }
            authorized.set_authorized_tasks(tasks);

            let reason = self
                .stream_capture(stream, authorized, &req, now_secs)
                .await;
            drop(handles);
            self.budget.release(&mut reservation);
            self.note_closed(reason);
        }

        async fn stream_capture(
            &self,
            stream: &mut UnixStream,
            authorized: AuthorizedTargets,
            req: &CaptureRequest,
            now_secs: i64,
        ) -> &'static str {
            let max_dur = Duration::from_secs(
                req.authorization
                    .expires
                    .saturating_sub(now_secs)
                    .clamp(1, 3600) as u64,
            );
            let deadline = tokio::time::Instant::now() + max_dur;
            let (mut reader, mut writer) = stream.split();

            match authorized.mode() {
                CaptureMode::Cpu => {
                    let mut session = match LiveCpuSession::start_authorized(
                        &authorized,
                        &req.config,
                        self.cpu_method,
                    ) {
                        Ok(s) => s,
                        Err(e) => {
                            let code = e.helper_error_code();
                            let _ = write_reply(
                                &mut writer,
                                &HelperReply {
                                    error: Some(code.to_owned()),
                                    ..HelperReply::default()
                                },
                            )
                            .await;
                            return code;
                        }
                    };
                    if write_reply(
                        &mut writer,
                        &HelperReply {
                            ready: true,
                            ..HelperReply::default()
                        },
                    )
                    .await
                    .is_err()
                    {
                        return "stream_write_failed";
                    }
                    // Keep ONE pinned stop-control reader across loop iterations so partial frame
                    // bytes are NEVER discarded by a timeout (cancel-safe framing).
                    let stop_fut = read_frame::<_, StopControl>(&mut reader);
                    tokio::pin!(stop_fut);
                    let mut stop_requested = false;
                    while tokio::time::Instant::now() < deadline {
                        loop {
                            match session.drain_available(64) {
                                Ok(events) => {
                                    let count = events.len();
                                    for ev in events {
                                        if write_reply(
                                            &mut writer,
                                            &HelperReply {
                                                event: Some(ev),
                                                ..HelperReply::default()
                                            },
                                        )
                                        .await
                                        .is_err()
                                        {
                                            return "stream_write_failed";
                                        }
                                    }
                                    if count < 64 || !stop_requested {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    let code = e.helper_error_code();
                                    let _ = write_reply(
                                        &mut writer,
                                        &HelperReply {
                                            error: Some(code.to_owned()),
                                            proven_through_ns: session.proven_through_ns(),
                                            ..HelperReply::default()
                                        },
                                    )
                                    .await;
                                    return code;
                                }
                            }
                        }
                        if stop_requested {
                            let _ = write_reply(
                                &mut writer,
                                &HelperReply {
                                    complete: true,
                                    ..HelperReply::default()
                                },
                            )
                            .await;
                            return "stream_complete";
                        }
                        tokio::select! {
                            biased;
                            res = &mut stop_fut => {
                                match res {
                                    Ok(ctrl) if ctrl.stop => {
                                        let _ = session.stop();
                                        stop_requested = true;
                                    }
                                    _ => return "stream_canceled",
                                }
                            }
                            _ = tokio::time::sleep(Duration::from_millis(5)) => {}
                        }
                    }
                    let _ = session.stop();
                    "stream_complete"
                }
                CaptureMode::CpuOffCpu => {
                    let mut session =
                        match LiveSchedulerSession::start(authorized, &req.config, self.cpu_method)
                        {
                            Ok(s) => s,
                            Err(e) => {
                                let code = e.helper_error_code();
                                let _ = write_reply(
                                    &mut writer,
                                    &HelperReply {
                                        error: Some(code.to_owned()),
                                        ..HelperReply::default()
                                    },
                                )
                                .await;
                                return code;
                            }
                        };
                    if write_reply(
                        &mut writer,
                        &HelperReply {
                            ready: true,
                            ..HelperReply::default()
                        },
                    )
                    .await
                    .is_err()
                    {
                        return "stream_write_failed";
                    }
                    let stop_fut = read_frame::<_, StopControl>(&mut reader);
                    tokio::pin!(stop_fut);
                    let mut stop_seen = false;
                    while tokio::time::Instant::now() < deadline {
                        for _ in 0..8 {
                            match session.poll_items(64) {
                                Ok(items) => {
                                    let count = items.len();
                                    let mut sent_final = false;
                                    for item in items {
                                        let reply = match item {
                                            AcquisitionItem::Event(ev) => HelperReply {
                                                event: Some(ev),
                                                ..HelperReply::default()
                                            },
                                            AcquisitionItem::Proof(p) => {
                                                if p.final_proof {
                                                    sent_final = true;
                                                }
                                                HelperReply {
                                                    proof: Some(p),
                                                    ..HelperReply::default()
                                                }
                                            }
                                        };
                                        if write_reply(&mut writer, &reply).await.is_err() {
                                            return "stream_write_failed";
                                        }
                                    }
                                    if sent_final {
                                        let _ = write_reply(
                                            &mut writer,
                                            &HelperReply {
                                                complete: true,
                                                ..HelperReply::default()
                                            },
                                        )
                                        .await;
                                        return "stream_complete";
                                    }
                                    if count < 64 {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    let code = e.helper_error_code();
                                    let _ = write_reply(
                                        &mut writer,
                                        &HelperReply {
                                            error: Some(code.to_owned()),
                                            proven_through_ns: session.proven_through_ns(),
                                            ..HelperReply::default()
                                        },
                                    )
                                    .await;
                                    return code;
                                }
                            }
                        }
                        if stop_seen {
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        } else {
                            tokio::select! {
                                biased;
                                res = &mut stop_fut => {
                                    match res {
                                        Ok(ctrl) if ctrl.stop => {
                                            let _ = session.stop();
                                            stop_seen = true;
                                        }
                                        _ => return "stream_canceled",
                                    }
                                }
                                _ = tokio::time::sleep(Duration::from_millis(5)) => {}
                            }
                        }
                    }
                    let _ = session.stop();
                    "stream_complete"
                }
            }
        }

        async fn deny(&mut self, stream: &mut UnixStream, err: NativeError) {
            let code = err.helper_error_code();
            self.note_closed(code);
            let _ = write_reply(
                stream,
                &HelperReply {
                    error: Some(code.to_owned()),
                    ..HelperReply::default()
                },
            )
            .await;
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_helper::*;
