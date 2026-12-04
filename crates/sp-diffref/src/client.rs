// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! TLS 1.3 HTTPS client for differential testing against Go reference and Rust Soundpost servers.
//!
//! Enforces strict TLS 1.3 and X.509 verification against a caller-supplied PEM CA bundle
//! (using `rustls` with the `ring` provider) so self-signed lab server certificates are verified
//! cleanly without ever disabling certificate validation.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{CONNECTION, HOST, HeaderName, HeaderValue};
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rustls::crypto::ring::default_provider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Placeholder substituted in request header values with the target's `https://host:port` origin.
pub const ORIGIN_PLACEHOLDER: &str = "{origin}";

/// Default per-request timeout covering TCP connect, TLS 1.3 handshake, and full response read.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

/// A single HTTP request in a differential corpus.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffRequest {
    pub name: String,
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl DiffRequest {
    /// Construct a request with no headers and an empty body.
    pub fn new(
        name: impl Into<String>,
        method: impl Into<String>,
        path: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            method: method.into(),
            path: path.into(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// Append a header to this request.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Set the request body bytes.
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }
}

/// Raw HTTP response captured from one target server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub elapsed_ms: u64,
}

/// HTTPS target server configuration with its trusted PEM CA bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffTarget {
    pub label: String,
    pub host: String,
    pub port: u16,
    pub ca_pem: Vec<u8>,
}

impl DiffTarget {
    /// Build a target from host, port, and PEM CA bundle bytes.
    pub fn new(
        label: impl Into<String>,
        host: impl Into<String>,
        port: u16,
        ca_pem: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            label: label.into(),
            host: host.into(),
            port,
            ca_pem: ca_pem.into(),
        }
    }

    /// Parse an `https://host[:port]` URL into a [`DiffTarget`]. Plain `http://` is refused.
    pub fn from_url(
        label: impl Into<String>,
        url: &str,
        ca_pem: impl Into<Vec<u8>>,
    ) -> Result<Self, ClientError> {
        let uri: Uri = url
            .parse()
            .map_err(|e| ClientError::InvalidTarget(format!("invalid URL {url:?}: {e}")))?;
        if uri.scheme_str() != Some("https") {
            return Err(ClientError::InvalidTarget(format!(
                "HTTPS scheme required, got {:?}",
                uri.scheme_str()
            )));
        }
        let host = uri
            .host()
            .ok_or_else(|| ClientError::InvalidTarget(format!("missing host in URL {url:?}")))?;
        let host_clean = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if uri.query().is_some() || (!uri.path().is_empty() && uri.path() != "/") {
            return Err(ClientError::InvalidTarget(format!(
                "target URL must not include a path or query, got {url:?}"
            )));
        }
        let port = uri.port_u16().unwrap_or(443);
        Ok(Self::new(label, host_clean, port, ca_pem))
    }

    /// HTTP `Host` authority (`host` on default port 443, otherwise `host:port` or `[ipv6]:port`).
    pub fn authority(&self) -> String {
        let host_part = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            host_part
        } else {
            format!("{host_part}:{}", self.port)
        }
    }

    /// Canonical `https://` origin matching this target.
    pub fn origin(&self) -> String {
        format!("https://{}", self.authority())
    }
}

/// Errors produced by [`DiffClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientError {
    InvalidCaPem(String),
    InvalidTarget(String),
    InvalidMethod(String),
    InvalidUri(String),
    InvalidHeader(String),
    TlsConfig(String),
    Connect(String),
    TlsHandshake(String),
    Http(String),
    Timeout(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::InvalidCaPem(m) => write!(f, "invalid PEM CA bundle: {m}"),
            ClientError::InvalidTarget(m) => write!(f, "invalid target: {m}"),
            ClientError::InvalidMethod(m) => write!(f, "invalid HTTP method: {m}"),
            ClientError::InvalidUri(m) => write!(f, "invalid HTTP request path: {m}"),
            ClientError::InvalidHeader(m) => write!(f, "invalid HTTP header: {m}"),
            ClientError::TlsConfig(m) => write!(f, "TLS 1.3 configuration failed: {m}"),
            ClientError::Connect(m) => write!(f, "TCP connect failed: {m}"),
            ClientError::TlsHandshake(m) => write!(f, "TLS 1.3 handshake failed: {m}"),
            ClientError::Http(m) => write!(f, "HTTP exchange failed: {m}"),
            ClientError::Timeout(m) => write!(f, "request timed out: {m}"),
        }
    }
}

impl std::error::Error for ClientError {}

/// TLS 1.3 HTTPS client pinned to a specific [`DiffTarget`] and its PEM CA bundle.
#[derive(Clone)]
pub struct DiffClient {
    target: DiffTarget,
    tls_config: Arc<ClientConfig>,
    timeout: Duration,
}

impl fmt::Debug for DiffClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiffClient")
            .field("label", &self.target.label)
            .field("authority", &self.target.authority())
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl DiffClient {
    /// Construct a TLS 1.3 client verifying server certificates against `target.ca_pem`.
    pub fn new(target: DiffTarget) -> Result<Self, ClientError> {
        Self::with_timeout(target, DEFAULT_TIMEOUT)
    }

    /// Construct a TLS 1.3 client with an explicit per-request timeout.
    pub fn with_timeout(target: DiffTarget, timeout: Duration) -> Result<Self, ClientError> {
        if target.host.is_empty() {
            return Err(ClientError::InvalidTarget("host must not be empty".into()));
        }
        if target.port == 0 {
            return Err(ClientError::InvalidTarget("port must be nonzero".into()));
        }
        // Validate SNI / IP server name upfront.
        let _ = ServerName::try_from(target.host.clone()).map_err(|e| {
            ClientError::InvalidTarget(format!("invalid TLS server name {:?}: {e}", target.host))
        })?;

        let roots = load_root_store(&target.ca_pem)?;
        let provider = Arc::new(default_provider());
        let tls_config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| ClientError::TlsConfig(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();

        Ok(Self {
            target,
            tls_config: Arc::new(tls_config),
            timeout,
        })
    }

    /// Return the target metadata.
    pub fn target(&self) -> &DiffTarget {
        &self.target
    }

    /// Execute one [`DiffRequest`] over TLS 1.3 HTTPS and return its [`DiffResponse`].
    pub async fn execute(&self, req: &DiffRequest) -> Result<DiffResponse, ClientError> {
        let http_req = self.build_http_request(req)?;
        let start = Instant::now();
        let res = tokio::time::timeout(self.timeout, self.send_once(http_req))
            .await
            .map_err(|_| {
                ClientError::Timeout(format!(
                    "{} {} exceeded {} ms",
                    req.method,
                    req.path,
                    self.timeout.as_millis()
                ))
            })?;
        // RFC 9112 §9.6: when sending a large body (e.g. >4 MiB oversized batch), a server may
        // reject early with 403/413 and close the connection while hyper is still writing the
        // body. Fall back to a split-stream HTTP/1.1 exchange so the early error response is read.
        let (status, headers, body) = match res {
            Ok(ok) => ok,
            Err(ClientError::Http(_)) if req.body.len() > 64 * 1024 => {
                tokio::time::timeout(self.timeout, self.send_large_early_response(req))
                    .await
                    .map_err(|_| {
                        ClientError::Timeout(format!(
                            "{} {} exceeded {} ms",
                            req.method,
                            req.path,
                            self.timeout.as_millis()
                        ))
                    })??
            }
            Err(e) => return Err(e),
        };
        let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(DiffResponse {
            status,
            headers,
            body,
            elapsed_ms,
        })
    }

    fn build_http_request(&self, req: &DiffRequest) -> Result<Request<Full<Bytes>>, ClientError> {
        let method = Method::from_bytes(req.method.as_bytes())
            .map_err(|e| ClientError::InvalidMethod(format!("{:?}: {e}", req.method)))?;
        let uri: Uri = req
            .path
            .parse()
            .map_err(|e| ClientError::InvalidUri(format!("{:?}: {e}", req.path)))?;
        let valid_origin_form =
            req.path.starts_with('/') || (method == Method::OPTIONS && req.path == "*");
        if !valid_origin_form || uri.scheme().is_some() || uri.authority().is_some() {
            return Err(ClientError::InvalidUri(format!(
                "origin-form request path required, got {:?}",
                req.path
            )));
        }

        let mut builder = Request::builder().method(method).uri(uri);
        let mut has_host = false;
        let mut has_connection = false;
        let origin = self.target.origin();

        for (raw_name, raw_val) in &req.headers {
            let name = HeaderName::from_bytes(raw_name.as_bytes())
                .map_err(|e| ClientError::InvalidHeader(format!("name {raw_name:?}: {e}")))?;
            if name == HOST {
                has_host = true;
            } else if name == CONNECTION {
                has_connection = true;
            }
            let expanded = raw_val.replace(ORIGIN_PLACEHOLDER, &origin);
            let value = HeaderValue::from_str(&expanded)
                .map_err(|e| ClientError::InvalidHeader(format!("value for {raw_name:?}: {e}")))?;
            builder = builder.header(name, value);
        }

        if !has_host {
            let authority = self.target.authority();
            let host_val = HeaderValue::from_str(&authority)
                .map_err(|e| ClientError::InvalidHeader(format!("Host {authority:?}: {e}")))?;
            builder = builder.header(HOST, host_val);
        }
        if !has_connection {
            builder = builder.header(CONNECTION, HeaderValue::from_static("close"));
        }

        builder
            .body(Full::new(Bytes::from(req.body.clone())))
            .map_err(|e| ClientError::Http(format!("failed to build request: {e}")))
    }

    async fn send_once(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>), ClientError> {
        let tcp = TcpStream::connect((self.target.host.as_str(), self.target.port))
            .await
            .map_err(|e| ClientError::Connect(format!("{}: {e}", self.target.authority())))?;

        let server_name = ServerName::try_from(self.target.host.clone())
            .map_err(|e| ClientError::InvalidTarget(format!("invalid TLS server name: {e}")))?;
        let connector = TlsConnector::from(Arc::clone(&self.tls_config));
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| ClientError::TlsHandshake(format!("{}: {e}", self.target.authority())))?;

        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| ClientError::Http(format!("HTTP/1.1 handshake failed: {e}")))?;

        let _conn_guard = AbortOnDrop(tokio::spawn(async move {
            let _ = conn.await;
        }));

        let response = sender
            .send_request(request)
            .await
            .map_err(|e| ClientError::Http(format!("send_request failed: {e}")))?;

        let status = response.status().as_u16();
        let mut headers = Vec::with_capacity(response.headers().len());
        for (name, value) in response.headers() {
            let val_str = encode_header_value(value);
            headers.push((name.as_str().to_ascii_lowercase(), val_str));
        }

        let collected = response
            .into_body()
            .collect()
            .await
            .map_err(|e| ClientError::Http(format!("reading response body failed: {e}")))?;
        let body = collected.to_bytes().to_vec();

        Ok((status, headers, body))
    }

    async fn send_large_early_response(
        &self,
        req: &DiffRequest,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>), ClientError> {
        let tcp = TcpStream::connect((self.target.host.as_str(), self.target.port))
            .await
            .map_err(|e| ClientError::Connect(format!("{}: {e}", self.target.authority())))?;

        let server_name = ServerName::try_from(self.target.host.clone())
            .map_err(|e| ClientError::InvalidTarget(format!("invalid TLS server name: {e}")))?;
        let connector = TlsConnector::from(Arc::clone(&self.tls_config));
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| ClientError::TlsHandshake(format!("{}: {e}", self.target.authority())))?;

        let origin = self.target.origin();
        let mut head = format!("{} {} HTTP/1.1\r\n", req.method, req.path);
        let mut has_host = false;
        let mut has_connection = false;
        let mut has_cl = false;
        for (k, v) in &req.headers {
            if k.eq_ignore_ascii_case("host") {
                has_host = true;
            } else if k.eq_ignore_ascii_case("connection") {
                has_connection = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                has_cl = true;
            }
            let expanded = v.replace(ORIGIN_PLACEHOLDER, &origin);
            head.push_str(&format!("{k}: {expanded}\r\n"));
        }
        if !has_host {
            head.push_str(&format!("Host: {}\r\n", self.target.authority()));
        }
        if !has_connection {
            head.push_str("Connection: close\r\n");
        }
        if !has_cl {
            head.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
        }
        head.push_str("\r\n");

        let (mut rd, mut wr) = tokio::io::split(tls_stream);
        let body_bytes = req.body.clone();
        let writer = tokio::spawn(async move {
            if wr.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            for chunk in body_bytes.chunks(16 * 1024) {
                if wr.write_all(chunk).await.is_err() {
                    return;
                }
            }
            let _ = wr.flush().await;
        });

        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len().saturating_add(n) > 1024 * 1024 {
                        writer.abort();
                        return Err(ClientError::Http(
                            "early HTTP/1.1 response exceeded 1 MiB".to_owned(),
                        ));
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                Err(e) if !raw.is_empty() && e.kind() == std::io::ErrorKind::ConnectionReset => {
                    break;
                }
                Err(e) => {
                    writer.abort();
                    return Err(ClientError::Http(format!(
                        "reading early response failed: {e}"
                    )));
                }
            }
        }
        writer.abort();

        let header_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| ClientError::Http("malformed early HTTP/1.1 response".to_owned()))?;
        let head_str = std::str::from_utf8(&raw[..header_end])
            .map_err(|_| ClientError::Http("non-UTF-8 early response headers".to_owned()))?;
        let mut lines = head_str.split("\r\n");
        let status_line = lines
            .next()
            .ok_or_else(|| ClientError::Http("missing early status line".to_owned()))?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| ClientError::Http("invalid early status code".to_owned()))?;
        let mut headers = Vec::new();
        let mut is_chunked = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let name = k.trim().to_ascii_lowercase();
                let val = v.trim().to_owned();
                if name == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                }
                headers.push((name, val));
            }
        }
        let body_raw = &raw[header_end + 4..];
        let body = if is_chunked {
            decode_chunked_early_body(body_raw)?
        } else {
            body_raw.to_vec()
        };
        Ok((status, headers, body))
    }
}

fn decode_chunked_early_body(mut src: &[u8]) -> Result<Vec<u8>, ClientError> {
    let mut out = Vec::new();
    loop {
        let crlf = src
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| ClientError::Http("malformed chunked early response".to_owned()))?;
        let size_str = std::str::from_utf8(&src[..crlf])
            .map_err(|_| ClientError::Http("invalid chunk size UTF-8".to_owned()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| ClientError::Http("invalid chunk size hex".to_owned()))?;
        src = &src[crlf + 2..];
        if size == 0 {
            break;
        }
        if src.len() < size + 2 || &src[size..size + 2] != b"\r\n" {
            return Err(ClientError::Http("truncated chunked early body".to_owned()));
        }
        out.extend_from_slice(&src[..size]);
        src = &src[size + 2..];
    }
    Ok(out)
}

/// Parse one or more X.509 PEM certificates into a `rustls::RootCertStore`.
pub fn load_root_store(ca_pem: &[u8]) -> Result<RootCertStore, ClientError> {
    if ca_pem.is_empty() {
        return Err(ClientError::InvalidCaPem("empty CA PEM bundle".into()));
    }
    let mut store = RootCertStore::empty();
    let mut loaded = 0usize;
    for item in CertificateDer::pem_slice_iter(ca_pem) {
        let cert = item.map_err(|e| ClientError::InvalidCaPem(e.to_string()))?;
        store
            .add(cert)
            .map_err(|e| ClientError::InvalidCaPem(format!("invalid CA certificate: {e}")))?;
        loaded += 1;
    }
    if loaded == 0 {
        return Err(ClientError::InvalidCaPem(
            "no CERTIFICATE blocks found in PEM bundle".into(),
        ));
    }
    Ok(store)
}

fn encode_header_value(value: &HeaderValue) -> String {
    if let Ok(s) = value.to_str() {
        return s.to_owned();
    }
    let raw = value.as_bytes();
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_owned();
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(14 + raw.len() * 2);
    out.push_str("<non-utf8-hex:");
    for &b in raw {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out.push('>');
    out
}
