// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Private data-directory/key permission enforcement (`0700`/`0600`), local self-signed TLS
//! certificate provisioning, early TLS 1.3 HTTPS listener with atomic router swap, and TLS 1.3
//! `/readyz` + HTTP/1.1 client probes (`D2-2`, `D7.1-15`, `R-46`).

use core::time::Duration;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use sp_httpapi::{
    ReadyzReport, Router, SwappableRouter, early_readyz_router,
    load_tls13_server_config_from_files, serve_tls_swappable,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

use crate::crypto::{generate_self_signed_cert_pem, write_private_file};
use crate::error::AppError;

/// Maximum bytes read from a `/readyz` response body (`soundpost ready`).
const MAX_READYZ_BODY_BYTES: usize = 4096;

/// Checks that `dir` is not the `data/` subdirectory of an earlier volume-root layout (`control.db`
/// or `raft/` sitting one level up) before anything is created or opened.
pub fn refuse_legacy_volume_layout(dir: &Path) -> Result<(), AppError> {
    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(dir)
    };
    if abs.file_name().and_then(|n| n.to_str()) != Some("data") {
        return Ok(());
    }
    let Some(root) = abs.parent() else {
        return Ok(());
    };
    for marker in ["control.db", "raft"] {
        let candidate = root.join(marker);
        match std::fs::symlink_metadata(&candidate) {
            Ok(_) => return Err(AppError::LegacyVolumeLayout),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(AppError::Io(e)),
        }
    }
    Ok(())
}

/// Ensures `dir` exists as a private (`0700`) directory and verifies that any operator-supplied
/// `tls_key` is readable only by its owner (mode `0600`, or `0440` when owned by group `0` / root
/// as materialized by systemd `LoadCredential=`).
pub fn prepare_private_dir(dir: &Path, tls_key: Option<&Path>) -> Result<(), AppError> {
    refuse_legacy_volume_layout(dir)?;
    std::fs::create_dir_all(dir)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::metadata(dir)?;
        let perm = meta.permissions().mode() & 0o777;
        if perm & 0o077 != 0 {
            if std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).is_err() {
                return Err(AppError::InsecureMode);
            }
            let after = std::fs::metadata(dir)?.permissions().mode() & 0o777;
            if after & 0o077 != 0 {
                return Err(AppError::InsecureMode);
            }
        }
        if let Some(key_path) = tls_key {
            let key_meta = std::fs::metadata(key_path)?;
            let key_perm = key_meta.permissions().mode() & 0o777;
            let gid = key_meta.gid();
            if !is_key_mode_private(key_perm, gid) {
                return Err(AppError::InsecureMode);
            }
        }
    }

    #[cfg(not(unix))]
    {
        if let Some(key_path) = tls_key {
            let _ = std::fs::metadata(key_path)?;
        }
    }

    Ok(())
}

/// Reports whether a POSIX file permission mode + GID is private for a TLS private key.
pub fn is_key_mode_private(perm: u32, gid: u32) -> bool {
    if perm & 0o007 != 0 {
        return false;
    }
    (perm & 0o070 == 0) || gid == 0
}

/// Ensures `<data-dir>/server.crt` and `<data-dir>/server.key` exist when `--tls-cert`/`--tls-key`
/// are omitted, generating a fresh pure-Rust Ed25519 self-signed certificate pair if absent.
///
/// Returns `(cert_path, key_path, was_generated)`.
pub fn ensure_local_tls(dir: &Path, listen: &str) -> Result<(PathBuf, PathBuf, bool), AppError> {
    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server.key");
    let cert_exists = cert_path.exists();
    let key_exists = key_path.exists();
    if cert_exists && key_exists {
        prepare_private_dir(dir, Some(&key_path))?;
        return Ok((cert_path, key_path, false));
    }
    if cert_exists != key_exists {
        return Err(AppError::InvalidConfig(
            "only one of server.crt or server.key exists in data directory".to_owned(),
        ));
    }
    let (cert_pem, key_pem) = generate_self_signed_cert_pem(listen)?;
    write_private_file(&key_path, &key_pem, 0o600)?;
    write_private_file(&cert_path, &cert_pem, 0o644)?;
    Ok((cert_path, key_path, true))
}

/// Early TLS 1.3 HTTPS server started BEFORE storage opens (`D2-2`, `R-46`).
///
/// Serves `503` with the active early reason (`starting`, `startup_hold`, `recovering`,
/// `schema_newer`, `schema_old`) until [`EarlyHttpsListener::swap_router`] atomically installs
/// the full 87-route Soundpost API router.
pub struct EarlyHttpsListener {
    local_addr: SocketAddr,
    reason: Arc<RwLock<String>>,
    router: SwappableRouter,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<JoinHandle<Result<(), std::io::Error>>>,
}

impl EarlyHttpsListener {
    /// Binds `listen` and starts serving TLS 1.3 HTTPS immediately with `initial_reason` on `/readyz`.
    pub async fn start(
        listen: &str,
        cert_path: &Path,
        key_path: &Path,
        initial_reason: &str,
    ) -> Result<Self, AppError> {
        let tls_cfg = load_tls13_server_config_from_files(cert_path, key_path)?;
        let listener = TcpListener::bind(listen).await?;
        let local_addr = listener.local_addr()?;
        let reason = Arc::new(RwLock::new(initial_reason.to_owned()));
        let swappable = SwappableRouter::new(early_readyz_router(reason.clone()));
        let (tx, rx) = oneshot::channel::<()>();
        let router_for_task = swappable.clone();
        let join = tokio::spawn(async move {
            serve_tls_swappable(listener, tls_cfg, router_for_task, async move {
                let _ = rx.await;
            })
            .await
        });
        Ok(Self {
            local_addr,
            reason,
            router: swappable,
            shutdown_tx: Some(tx),
            join: Some(join),
        })
    }

    /// Returns the bound local socket address (useful when binding port `0` in tests).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Updates the early `/readyz` unready reason (`startup_hold`, `starting`, `recovering`,
    /// `schema_newer`, `schema_old`).
    pub fn set_reason(&self, next_reason: &str) {
        *self
            .reason
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next_reason.to_owned();
    }

    /// Atomically swaps in the full ready Soundpost router.
    pub fn swap_router(&self, next: Router) {
        self.router.swap(next);
    }

    /// Signals graceful shutdown of the HTTPS listener and awaits task completion.
    pub async fn shutdown(mut self) -> Result<(), AppError> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join.take() {
            match handle.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(AppError::Io(e)),
                Err(_) => {}
            }
        }
        Ok(())
    }
}

impl Drop for EarlyHttpsListener {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join.take() {
            handle.abort();
        }
    }
}

// ---------------------------------------------------------------------------
// TLS 1.3 HTTPS Client & `/readyz` Probe (`soundpost ready`)
// ---------------------------------------------------------------------------

/// Parsed HTTP/1.1 response returned by [`https_request`].
#[derive(Clone, Debug)]
pub struct HttpsResponse {
    pub status: u16,
    pub headers: BTreeMap<String, Vec<String>>,
    pub body: Vec<u8>,
}

impl HttpsResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .and_then(|v| v.first())
            .map(String::as_str)
    }

    pub fn headers_all(&self, name: &str) -> &[String] {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

/// Builds a strict TLS 1.3-only `rustls::ClientConfig` trusting `ca_pem`.
pub fn build_tls13_client_config(ca_pem: &[u8]) -> Result<Arc<ClientConfig>, AppError> {
    let certs: Result<Vec<CertificateDer<'static>>, _> =
        CertificateDer::pem_slice_iter(ca_pem).collect();
    let certs =
        certs.map_err(|e| AppError::Tls(sp_httpapi::TlsError::InvalidPem(e.to_string())))?;
    if certs.is_empty() {
        return Err(AppError::Tls(sp_httpapi::TlsError::EmptyCertificateChain));
    }
    let mut roots = RootCertStore::empty();
    for c in certs {
        roots
            .add(c)
            .map_err(|e| AppError::Tls(sp_httpapi::TlsError::Rustls(e.to_string())))?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| AppError::Tls(sp_httpapi::TlsError::Rustls(e.to_string())))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Parses an `https://host[:port]` base URL into `(host, port, host_header)`.
pub fn parse_https_base_url(target: &str) -> Option<(String, u16, String)> {
    let rest = target.strip_prefix("https://")?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@', '\\'])
        || authority.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return None;
    }
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let (host, tail) = after_bracket.split_once(']')?;
        let port = if tail.is_empty() {
            443
        } else {
            tail.strip_prefix(':')?.parse::<u16>().ok()?
        };
        if port == 0 {
            return None;
        }
        return Some((host.to_owned(), port, authority.to_owned()));
    }
    match authority.rsplit_once(':') {
        Some((host, port_s)) => {
            let port = port_s.parse::<u16>().ok()?;
            if host.is_empty() || port == 0 {
                return None;
            }
            Some((host.to_owned(), port, authority.to_owned()))
        }
        None => Some((authority.to_owned(), 443, authority.to_owned())),
    }
}

/// Executes one TLS 1.3 HTTP/1.1 request against `https://host:port` with strict certificate
/// verification (`ca_pem`).
#[allow(clippy::too_many_arguments)]
pub async fn https_request(
    base_url: &str,
    ca_pem: &[u8],
    method: &str,
    path_and_query: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<HttpsResponse, AppError> {
    let (host, port, host_header) = parse_https_base_url(base_url)
        .ok_or_else(|| AppError::InvalidConfig("invalid https base url".to_owned()))?;
    let client_cfg = build_tls13_client_config(ca_pem)?;
    let connector = TlsConnector::from(client_cfg);
    let server_name = ServerName::try_from(host.clone())
        .map_err(|_| AppError::InvalidConfig("invalid server name".to_owned()))?;

    let fut = async move {
        let tcp = TcpStream::connect((host.as_str(), port)).await?;
        let _ = tcp.set_nodelay(true);
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| AppError::Io(std::io::Error::other(e)))?;

        let mut req_buf = Vec::with_capacity(256 + body.len());
        req_buf.extend_from_slice(
            format!(
                "{method} {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n"
            )
            .as_bytes(),
        );
        let mut has_cl = false;
        for (k, v) in extra_headers {
            if k.eq_ignore_ascii_case("content-length") {
                has_cl = true;
            }
            req_buf.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        if !body.is_empty() && !has_cl {
            req_buf.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
        req_buf.extend_from_slice(b"\r\n");
        req_buf.extend_from_slice(body);
        tls.write_all(&req_buf).await?;
        tls.flush().await?;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = tls.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if raw.len().saturating_add(n) > max_response_bytes.saturating_add(16_384) {
                return Err(AppError::Io(std::io::Error::other("response too large")));
            }
            raw.extend_from_slice(&chunk[..n]);
        }
        parse_http1_response(&raw)
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| AppError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout")))?
}

fn parse_http1_response(raw: &[u8]) -> Result<HttpsResponse, AppError> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| AppError::Io(std::io::Error::other("malformed http response")))?;
    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| AppError::Io(std::io::Error::other("non-utf8 headers")))?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| AppError::Io(std::io::Error::other("missing status line")))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| AppError::Io(std::io::Error::other("invalid status code")))?;
    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers
                .entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_owned());
        }
    }
    let body_raw = &raw[header_end + 4..];
    let is_chunked = headers.get("transfer-encoding").is_some_and(|vals| {
        vals.iter()
            .any(|v| v.to_ascii_lowercase().contains("chunked"))
    });
    let body = if is_chunked {
        decode_chunked_body(body_raw)?
    } else {
        body_raw.to_vec()
    };
    Ok(HttpsResponse {
        status,
        headers,
        body,
    })
}

fn decode_chunked_body(mut src: &[u8]) -> Result<Vec<u8>, AppError> {
    let mut out = Vec::new();
    loop {
        let crlf = src
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| AppError::Io(std::io::Error::other("malformed chunked body")))?;
        let size_str = std::str::from_utf8(&src[..crlf])
            .map_err(|_| AppError::Io(std::io::Error::other("invalid chunk size")))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| AppError::Io(std::io::Error::other("invalid hex chunk size")))?;
        src = &src[crlf + 2..];
        if size == 0 {
            break;
        }
        if src.len() < size + 2 {
            return Err(AppError::Io(std::io::Error::other("truncated chunk")));
        }
        out.extend_from_slice(&src[..size]);
        src = &src[size + 2..];
    }
    Ok(out)
}

/// Probes `GET <target_url>/readyz` over TLS 1.3 and returns a canonical `R-46` [`ReadyzReport`].
///
/// Never disables TLS verification; any network, TLS, or schema error collapses to a closed
/// unready report (`unreachable` or `state_unavailable`).
pub async fn probe_https_readyz(
    target_url: &str,
    ca_pem: &[u8],
    timeout: Duration,
) -> ReadyzReport {
    let resp = match https_request(
        target_url,
        ca_pem,
        "GET",
        "/readyz",
        &[("Accept", "application/json")],
        &[],
        timeout,
        MAX_READYZ_BODY_BYTES,
    )
    .await
    {
        Ok(r) => r,
        Err(_) => return ReadyzReport::unready("unreachable", Vec::new()),
    };
    let parsed: ReadyzReport = match serde_json::from_slice(&resp.body) {
        Ok(r) => r,
        Err(_) => return ReadyzReport::unready("state_unavailable", Vec::new()),
    };
    if (resp.status == 200) != parsed.ready {
        return ReadyzReport::unready("state_unavailable", Vec::new());
    }
    parsed.normalized()
}
