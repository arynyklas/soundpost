// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! TLS 1.3-only HTTPS server over Hyper HTTP/1.1 + HTTP/2 (`D2-2`).
//!
//! Enforces:
//! - TLS 1.3 ONLY (`&[&rustls::version::TLS13]`) backed by `rustls::crypto::ring`.
//! - Plain HTTP connections fail the TLS handshake cleanly and are never served.
//! - ALPN negotiates `h2` and `http/1.1`.
//! - PEM loading uses `rustls_pki_types::pem::PemObject` (never `rustls-pemfile`, per R-43).
//! - Injects the TCP peer address (`ClientIp`) into each request for trusted-proxy resolution.

use core::fmt;
use core::future::Future;
use core::time::Duration;
use std::path::Path;
use std::sync::{Arc, RwLock};

use axum::Router;
use axum::body::Body;
use axum::middleware as axum_mw;
use axum::response::IntoResponse;
use axum::routing::get;
use http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use crate::middleware::{ClientIp, MAX_HEADER_BYTES};

/// Maximum time allowed to complete a TLS 1.3 handshake before closing the socket.
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum time allowed to read HTTP/1.1 request headers (`ReadHeaderTimeout: 5 s`).
pub const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Errors returned while loading or building the TLS 1.3 server configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsError {
    EmptyCertificateChain,
    InvalidPem(String),
    Io(String),
    Rustls(String),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsError::EmptyCertificateChain => f.write_str("TLS certificate chain is empty"),
            TlsError::InvalidPem(msg) => write!(f, "invalid PEM material: {msg}"),
            TlsError::Io(msg) => write!(f, "TLS I/O error: {msg}"),
            TlsError::Rustls(msg) => write!(f, "rustls configuration error: {msg}"),
        }
    }
}

impl std::error::Error for TlsError {}

/// Builds a strict TLS 1.3-only [`rustls::ServerConfig`] (`D2-2`) using the `ring` crypto
/// provider and ALPN `["h2", "http/1.1"]`.
pub fn build_tls13_server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, TlsError> {
    if cert_chain.is_empty() {
        return Err(TlsError::EmptyCertificateChain);
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsError::Rustls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)
        .map_err(|e| TlsError::Rustls(e.to_string()))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Parses PEM-encoded certificate chain and private key slices into a TLS 1.3-only
/// [`rustls::ServerConfig`].
pub fn build_tls13_server_config_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<ServerConfig>, TlsError> {
    let certs: Result<Vec<CertificateDer<'static>>, _> =
        CertificateDer::pem_slice_iter(cert_pem).collect();
    let certs = certs.map_err(|e| TlsError::InvalidPem(e.to_string()))?;
    let key =
        PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| TlsError::InvalidPem(e.to_string()))?;
    build_tls13_server_config(certs, key)
}

/// Loads PEM-encoded certificate chain and private key files from disk into a TLS 1.3-only
/// [`rustls::ServerConfig`].
pub fn load_tls13_server_config_from_files(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
) -> Result<Arc<ServerConfig>, TlsError> {
    let cert_pem = std::fs::read(cert_path).map_err(|e| TlsError::Io(e.to_string()))?;
    let key_pem = std::fs::read(key_path).map_err(|e| TlsError::Io(e.to_string()))?;
    build_tls13_server_config_from_pem(&cert_pem, &key_pem)
}

/// Atomically swappable Axum [`Router`] handle enabling an early TLS 1.3 HTTPS listener to
/// serve `503 startup_hold` / `starting` / `schema_newer` before storage opens and swap to the
/// full 87-route API router once ready (`D2-2`, `R-46`).
#[derive(Clone)]
pub struct SwappableRouter {
    inner: Arc<RwLock<Router>>,
}

impl SwappableRouter {
    pub fn new(initial: Router) -> Self {
        Self {
            inner: Arc::new(RwLock::new(initial)),
        }
    }

    /// Atomically replaces the active router.
    pub fn swap(&self, next: Router) {
        *self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
    }

    fn current(&self) -> Router {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Builds a minimal early-startup router that answers `GET /readyz` with canonical `R-46`
/// unready JSON carrying `*reason` (`startup_hold`, `starting`, `recovering`, `schema_newer`,
/// `schema_old`) and every other route with retryable `503 unavailable`.
pub fn early_readyz_router(reason: Arc<RwLock<String>>) -> Router {
    let r1 = reason.clone();
    let r2 = reason;
    Router::new()
        .route(
            "/readyz",
            get(move || {
                let r = r1.clone();
                async move {
                    let current = r
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone();
                    let report =
                        crate::backends::ReadyzReport::unready(current, Vec::new()).normalized();
                    let body = serde_json::to_string(&report).unwrap_or_else(|_| {
                        "{\"ready\":false,\"reason\":\"starting\",\"latched_domains\":[]}"
                            .to_owned()
                    });
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    );
                    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    headers.insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
                    (StatusCode::SERVICE_UNAVAILABLE, headers, body).into_response()
                }
            }),
        )
        .fallback(move || {
            let r = r2.clone();
            async move {
                let current = r
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                let detail = crate::fault_table::sanitize_reason_code(&current, "starting");
                let body = format!(
                    "{{\"code\":\"unavailable\",\"retryable\":true,\"detail\":\"{detail}\"}}"
                );
                let mut headers = HeaderMap::new();
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                headers.insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
                (StatusCode::SERVICE_UNAVAILABLE, headers, body).into_response()
            }
        })
        .layer(axum_mw::from_fn(crate::middleware::security_middleware))
}

/// Serves a [`SwappableRouter`] over TLS 1.3 (HTTP/1.1 + HTTP/2) on `listener` until `shutdown`
/// resolves. Each incoming HTTP request dispatches to the router snapshot active at request start.
pub async fn serve_tls_swappable<F>(
    listener: TcpListener,
    tls_config: Arc<ServerConfig>,
    router: SwappableRouter,
    shutdown: F,
) -> Result<(), std::io::Error>
where
    F: Future<Output = ()> + Send,
{
    let acceptor = TlsAcceptor::from(tls_config);
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                return Ok(());
            }
            accepted = listener.accept() => {
                let (tcp_stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                let _ = tcp_stream.set_nodelay(true);
                let acceptor = acceptor.clone();
                let router = router.clone();
                tokio::spawn(async move {
                    let tls_stream = match tokio::time::timeout(
                        TLS_HANDSHAKE_TIMEOUT,
                        acceptor.accept(tcp_stream),
                    ).await {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(_)) | Err(_) => return,
                    };
                    let io = TokioIo::new(tls_stream);
                    let peer_ip = peer_addr.ip();
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let active = router.current();
                        async move {
                            let (mut parts, body) = req.into_parts();
                            parts.extensions.insert(ClientIp(peer_ip));
                            let axum_req = Request::from_parts(parts, Body::new(body));
                            active.oneshot(axum_req).await
                        }
                    });
                    let mut builder = auto::Builder::new(TokioExecutor::new());
                    builder
                        .http1()
                        .timer(TokioTimer::new())
                        .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT)
                        .max_buf_size(MAX_HEADER_BYTES * 2);
                    builder
                        .http2()
                        .timer(TokioTimer::new())
                        .max_header_list_size((MAX_HEADER_BYTES * 2) as u32);
                    let _ = builder.serve_connection(io, svc).await;
                });
            }
        }
    }
}

/// Serves `router` over TLS 1.3 (HTTP/1.1 + HTTP/2) on `listener` until `shutdown` resolves.
///
/// Plain HTTP connections (or TLS <= 1.2 clients) are rejected cleanly during the TLS 1.3
/// handshake and never reach `router`.
pub async fn serve_tls<F>(
    listener: TcpListener,
    tls_config: Arc<ServerConfig>,
    router: Router,
    shutdown: F,
) -> Result<(), std::io::Error>
where
    F: Future<Output = ()> + Send,
{
    serve_tls_swappable(listener, tls_config, SwappableRouter::new(router), shutdown).await
}
