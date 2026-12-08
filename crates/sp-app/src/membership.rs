// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Local-only Unix domain socket `<data-dir>/membership.sock` (mode `0600`) for operator
//! membership inspection (`status`) and controlled learner-first cluster membership mutations
//! (`add-learner`, `replace`) (`D7.2-9`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sp_durablefs::DurableDisk;
use sp_model::RouteSlot;

use crate::error::AppError;
use crate::node::{AppCore, MembershipStatusReport, MembershipStepOutcome};

/// Socket filename inside `<data-dir>`.
pub const MEMBERSHIP_SOCKET_NAME: &str = "membership.sock";

/// Maximum request body size accepted over `membership.sock`.
const MAX_SOCKET_REQUEST_BYTES: usize = 64 * 1024;

/// JSON request payload accepted by `POST /step` on `membership.sock`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipStepRequest {
    pub action: String,
    #[serde(default)]
    pub slot: Option<u8>,
    #[serde(default)]
    pub learner_id: Option<u64>,
    #[serde(default)]
    pub old_voter: Option<u64>,
    #[serde(default)]
    pub peer_address: Option<String>,
    #[serde(default)]
    pub incarnation: Option<u64>,
    #[serde(default)]
    pub node_of: BTreeMap<u64, u64>,
}

/// Returns the canonical path `<data-dir>/membership.sock`.
pub fn membership_socket_path(data_dir: &Path) -> PathBuf {
    data_dir.join(MEMBERSHIP_SOCKET_NAME)
}

/// Running local Unix socket server handle (removes socket file on shutdown).
pub struct MembershipSocketServer {
    path: PathBuf,
    #[cfg(unix)]
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    #[cfg(unix)]
    task: Option<tokio::task::JoinHandle<()>>,
}

impl MembershipSocketServer {
    /// Starts the local-only `membership.sock` server (mode `0600`) bound to `core`.
    #[cfg(unix)]
    pub fn start<D>(core: Arc<AppCore<D>>) -> Result<Self, AppError>
    where
        D: DurableDisk + Send + 'static,
        D::File: Send + Sync + 'static,
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let path = membership_socket_path(&core.config.data_dir);
        if path.as_os_str().len() >= 104 {
            return Err(AppError::Membership(format!(
                "membership socket path too long: {}",
                path.display()
            )));
        }
        if path.exists() {
            let _ = std::fs::remove_file(&path);
        }
        let listener = tokio::net::UnixListener::bind(&path)
            .map_err(|e| AppError::Membership(format!("bind {}: {e}", path.display())))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
            let _ = std::fs::remove_file(&path);
            AppError::Membership(format!("chmod 0600 {}: {e}", path.display()))
        })?;
        let owner_uid = std::fs::metadata(&path)
            .map_err(|e| {
                let _ = std::fs::remove_file(&path);
                AppError::Membership(format!("stat {}: {e}", path.display()))
            })?
            .uid();

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let core_c = core.clone();
                                tokio::spawn(async move {
                                    let _ = handle_unix_conn(stream, core_c, owner_uid).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(Self {
            path,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    #[cfg(not(unix))]
    pub fn start<D>(core: Arc<AppCore<D>>) -> Result<Self, AppError>
    where
        D: DurableDisk + Send + 'static,
        D::File: Send + Sync + 'static,
    {
        let path = membership_socket_path(&core.config.data_dir);
        Err(AppError::Membership(format!(
            "membership.sock is only supported on Unix ({})",
            path.display()
        )))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub async fn shutdown(mut self) {
        #[cfg(unix)]
        {
            if let Some(tx) = self.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(h) = self.task.take() {
                let _ = h.await;
            }
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for MembershipSocketServer {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(unix)]
async fn handle_unix_conn<D>(
    mut stream: tokio::net::UnixStream,
    core: Arc<AppCore<D>>,
    owner_uid: u32,
) -> Result<(), AppError>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Enforce same-user (or root) peer credentials on Unix domain socket before reading a byte.
    let cred = stream
        .peer_cred()
        .map_err(|e| AppError::Membership(format!("peer_cred: {e}")))?;
    if cred.uid() != owner_uid && cred.uid() != 0 {
        return Err(AppError::Membership("unauthorized peer uid".to_owned()));
    }

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > MAX_SOCKET_REQUEST_BYTES {
            write_http_json(&mut stream, 413, "{\"error\":\"request_too_large\"}").await?;
            return Ok(());
        }
    }

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let content_len = head
        .lines()
        .skip(1)
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    if content_len > MAX_SOCKET_REQUEST_BYTES {
        write_http_json(&mut stream, 413, "{\"error\":\"request_too_large\"}").await?;
        return Ok(());
    }
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = &buf[header_end..buf.len().min(header_end + content_len)];

    match (method, path) {
        ("GET", "/status") => match core.membership_status().await {
            Ok(report) => {
                let json = serde_json::to_string(&report)
                    .map_err(|e| AppError::Membership(e.to_string()))?;
                write_http_json(&mut stream, 200, &json).await?;
            }
            Err(e) => {
                let json = serde_json::json!({ "error": e.to_string() }).to_string();
                write_http_json(&mut stream, 500, &json).await?;
            }
        },
        ("POST", "/step") => {
            let req: MembershipStepRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => {
                    let json =
                        serde_json::json!({ "error": format!("invalid request: {e}") }).to_string();
                    write_http_json(&mut stream, 400, &json).await?;
                    return Ok(());
                }
            };
            let slot_idx = req.slot.unwrap_or(0);
            let Ok(slot) = RouteSlot::new(u16::from(slot_idx)) else {
                write_http_json(&mut stream, 400, "{\"error\":\"invalid_slot\"}").await?;
                return Ok(());
            };
            let result = match req.action.as_str() {
                "add-learner" => {
                    let Some(learner_id) = req.learner_id else {
                        write_http_json(&mut stream, 400, "{\"error\":\"missing_learner_id\"}")
                            .await?;
                        return Ok(());
                    };
                    let peer_addr = match req.peer_address.as_deref() {
                        Some(s) if !s.is_empty() => match s.parse::<SocketAddr>() {
                            Ok(a) => Some(a),
                            Err(_) => {
                                write_http_json(
                                    &mut stream,
                                    400,
                                    "{\"error\":\"invalid_peer_address\"}",
                                )
                                .await?;
                                return Ok(());
                            }
                        },
                        _ => None,
                    };
                    core.membership_add_learner(
                        slot,
                        learner_id,
                        peer_addr,
                        req.incarnation.unwrap_or(1),
                    )
                    .await
                }
                "replace" => {
                    let (Some(old_voter), Some(new_learner)) = (req.old_voter, req.learner_id)
                    else {
                        write_http_json(
                            &mut stream,
                            400,
                            "{\"error\":\"missing_old_voter_or_learner_id\"}",
                        )
                        .await?;
                        return Ok(());
                    };
                    let mut node_of = req.node_of;
                    if node_of.is_empty() {
                        // Default 1:1 physical node mapping when caller didn't override.
                        node_of.insert(old_voter, old_voter);
                        node_of.insert(new_learner, new_learner);
                        if let Ok(status) = core.membership_status().await
                            && let Some(g) = status.groups.iter().find(|g| g.slot == slot.get())
                        {
                            for &v in &g.voters {
                                node_of.entry(v).or_insert(v);
                            }
                            for &l in &g.learners {
                                node_of.entry(l).or_insert(l);
                            }
                        }
                    }
                    core.membership_replace_voter(slot, old_voter, new_learner, node_of)
                        .await
                }
                _ => {
                    write_http_json(&mut stream, 400, "{\"error\":\"unknown_action\"}").await?;
                    return Ok(());
                }
            };
            match result {
                Ok(outcome) => {
                    let json = serde_json::to_string(&outcome)
                        .map_err(|e| AppError::Membership(e.to_string()))?;
                    write_http_json(&mut stream, 200, &json).await?;
                }
                Err(e) => {
                    let json = serde_json::json!({ "error": e.to_string() }).to_string();
                    write_http_json(&mut stream, 409, &json).await?;
                }
            }
        }
        _ => {
            write_http_json(&mut stream, 404, "{\"error\":\"not_found\"}").await?;
        }
    }
    let _ = stream.shutdown().await;
    Ok(())
}

#[cfg(unix)]
async fn write_http_json(
    stream: &mut tokio::net::UnixStream,
    status: u16,
    body: &str,
) -> Result<(), AppError> {
    use tokio::io::AsyncWriteExt;

    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(unix)]
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Client helper: queries `GET /status` over `<data-dir>/membership.sock`.
#[cfg(unix)]
pub async fn query_membership_status(data_dir: &Path) -> Result<MembershipStatusReport, AppError> {
    let (status, body) =
        unix_http_request(&membership_socket_path(data_dir), "GET", "/status", None).await?;
    if status != 200 {
        return Err(AppError::Membership(format!(
            "membership status failed ({status}): {body}"
        )));
    }
    serde_json::from_str(&body)
        .map_err(|e| AppError::Membership(format!("decode membership status: {e}")))
}

#[cfg(not(unix))]
pub async fn query_membership_status(data_dir: &Path) -> Result<MembershipStatusReport, AppError> {
    Err(AppError::Membership(format!(
        "membership.sock is only supported on Unix ({})",
        data_dir.display()
    )))
}

/// Client helper: sends `POST /step` over `<data-dir>/membership.sock`.
#[cfg(unix)]
pub async fn send_membership_step(
    data_dir: &Path,
    req: &MembershipStepRequest,
) -> Result<MembershipStepOutcome, AppError> {
    let payload = serde_json::to_string(req)
        .map_err(|e| AppError::Membership(format!("encode step: {e}")))?;
    let (status, body) = unix_http_request(
        &membership_socket_path(data_dir),
        "POST",
        "/step",
        Some(payload.as_bytes()),
    )
    .await?;
    if status != 200 {
        return Err(AppError::Membership(format!(
            "membership step failed ({status}): {body}"
        )));
    }
    serde_json::from_str(&body)
        .map_err(|e| AppError::Membership(format!("decode membership step: {e}")))
}

#[cfg(not(unix))]
pub async fn send_membership_step(
    data_dir: &Path,
    _req: &MembershipStepRequest,
) -> Result<MembershipStepOutcome, AppError> {
    Err(AppError::Membership(format!(
        "membership.sock is only supported on Unix ({})",
        data_dir.display()
    )))
}

#[cfg(unix)]
async fn unix_http_request(
    sock_path: &Path,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<(u16, String), AppError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::net::UnixStream::connect(sock_path)
        .await
        .map_err(|e| AppError::Membership(format!("connect {}: {e}", sock_path.display())))?;
    let body_bytes = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    if !body_bytes.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await?;
    }
    stream.flush().await?;

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await?;
    let Some(split) = find_subslice(&resp, b"\r\n\r\n") else {
        return Err(AppError::Membership(
            "truncated membership response".to_owned(),
        ));
    };
    let head = String::from_utf8_lossy(&resp[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            AppError::Membership("invalid HTTP status from membership.sock".to_owned())
        })?;
    let body_str = String::from_utf8_lossy(&resp[split + 4..]).into_owned();
    Ok((status, body_str))
}
