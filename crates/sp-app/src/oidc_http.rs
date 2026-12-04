// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Live outbound TLS 1.3 HTTPS client for OIDC discovery (`/.well-known/openid-configuration`),
//! PKCE authorization-code token exchange (`application/x-www-form-urlencoded`), and JWKS fetch.
//!
//! Enforces SSRF protection via `sp_auth::egress::EgressPolicy` + pre-dial DNS resolution pinning,
//! refuses HTTP redirects, verifies TLS 1.3 certificates strictly against `SSL_CERT_FILE` (or the
//! host CA bundle / explicit test CA PEM), and permits loopback IdP connections ONLY when
//! explicitly configured by the OIDC provider's HTTPS issuer URL.

use core::net::IpAddr;
use core::time::Duration;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use serde::Deserialize;
use sp_auth::egress::{EgressPolicy, unmap_ip};
use sp_auth::oidc::{
    JwkSet, OidcDiscovery, encode_form_component, is_loopback_https_url, validate_oidc_url,
};
use sp_model::{Cause, InvalidReason};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const OIDC_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_OIDC_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_OIDC_HEADER_BYTES: usize = 32 * 1024;

const SYSTEM_CA_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// Typed error produced during outbound OIDC HTTPS discovery, token exchange, or JWKS fetch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OidcHttpError {
    InvalidEndpoint(String),
    BlockedEgress(String),
    TlsConfig(String),
    Network(String),
    HttpStatus(u16),
    RedirectRefused(u16),
    InvalidPayload(String),
}

impl OidcHttpError {
    /// Maps an outbound OIDC failure to the canonical Soundpost [`Cause`] (`internal/auth/oidc.go`).
    pub fn into_discovery_cause(self) -> Cause {
        match self {
            OidcHttpError::InvalidEndpoint(_) | OidcHttpError::BlockedEgress(_) => {
                Cause::Invalid(InvalidReason::Batch)
            }
            OidcHttpError::TlsConfig(_)
            | OidcHttpError::Network(_)
            | OidcHttpError::HttpStatus(_)
            | OidcHttpError::RedirectRefused(_)
            | OidcHttpError::InvalidPayload(_) => Cause::FailedClosed,
        }
    }

    pub fn into_exchange_cause(self) -> Cause {
        match self {
            OidcHttpError::InvalidEndpoint(_) | OidcHttpError::BlockedEgress(_) => {
                Cause::Invalid(InvalidReason::Batch)
            }
            OidcHttpError::HttpStatus(_)
            | OidcHttpError::RedirectRefused(_)
            | OidcHttpError::InvalidPayload(_) => Cause::Unauthenticated,
            OidcHttpError::TlsConfig(_) | OidcHttpError::Network(_) => Cause::Unauthenticated,
        }
    }
}

struct OidcRawResponse {
    status: u16,
    body: Vec<u8>,
}

/// Builds a TLS 1.3 `rustls::ClientConfig` trusting `extra_ca_pem` (if provided), `SSL_CERT_FILE`
/// (if set in the environment), or the host's system CA bundle. Never disables verification.
pub fn build_oidc_tls_config(
    extra_ca_pem: Option<&[u8]>,
) -> Result<Arc<ClientConfig>, OidcHttpError> {
    let env_ca = std::env::var_os("SSL_CERT_FILE").filter(|v| !v.is_empty());
    build_oidc_tls_config_with_ca_file(extra_ca_pem, env_ca.as_deref().map(Path::new))
}

fn build_oidc_tls_config_with_ca_file(
    extra_ca_pem: Option<&[u8]>,
    ssl_cert_file: Option<&Path>,
) -> Result<Arc<ClientConfig>, OidcHttpError> {
    let mut roots = RootCertStore::empty();
    let mut loaded = 0usize;

    if let Some(pem) = extra_ca_pem {
        loaded += add_pem_certs(&mut roots, pem)?;
    }

    if let Some(path) = ssl_cert_file {
        let pem = std::fs::read(path)
            .map_err(|e| OidcHttpError::TlsConfig(format!("failed to read SSL_CERT_FILE: {e}")))?;
        loaded += add_pem_certs(&mut roots, &pem)?;
    } else if loaded == 0 {
        for path in SYSTEM_CA_BUNDLES {
            if let Ok(pem) = std::fs::read(path)
                && let Ok(n) = add_pem_certs(&mut roots, &pem)
                && n > 0
            {
                loaded += n;
                break;
            }
        }
    }

    if loaded == 0 {
        return Err(OidcHttpError::TlsConfig(
            "no trusted root CA certificates found (set SSL_CERT_FILE)".to_owned(),
        ));
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| OidcHttpError::TlsConfig(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn add_pem_certs(store: &mut RootCertStore, pem: &[u8]) -> Result<usize, OidcHttpError> {
    let mut count = 0usize;
    for item in CertificateDer::pem_slice_iter(pem) {
        let cert = item.map_err(|e| OidcHttpError::TlsConfig(format!("invalid CA PEM: {e}")))?;
        store
            .add(cert)
            .map_err(|e| OidcHttpError::TlsConfig(format!("invalid CA cert: {e}")))?;
        count += 1;
    }
    if count == 0 {
        return Err(OidcHttpError::TlsConfig(
            "no CERTIFICATE blocks in CA PEM".to_owned(),
        ));
    }
    Ok(count)
}

async fn resolve_and_pin_egress(
    raw_url: &str,
    allow_loopback: bool,
) -> Result<(Vec<SocketAddr>, String, String, String), OidcHttpError> {
    let validated = validate_oidc_url(raw_url, allow_loopback)
        .map_err(|e| OidcHttpError::InvalidEndpoint(e.to_string()))?;
    let port = validated.port.unwrap_or(443);
    let host_header = if validated.host.contains(':') {
        if port == 443 {
            format!("[{}]", validated.host)
        } else {
            format!("[{}]:{port}", validated.host)
        }
    } else if port == 443 {
        validated.host.clone()
    } else {
        format!("{}:{port}", validated.host)
    };
    let path_and_query = if validated.path_and_query.is_empty() {
        "/".to_owned()
    } else {
        validated.path_and_query.clone()
    };

    let addrs: Vec<SocketAddr> = if let Some(ip) = validated.literal_ip {
        vec![SocketAddr::new(ip, port)]
    } else {
        tokio::net::lookup_host((validated.host.as_str(), port))
            .await
            .map_err(|e| OidcHttpError::Network(format!("DNS lookup failed: {e}")))?
            .collect()
    };
    if addrs.is_empty() {
        return Err(OidcHttpError::BlockedEgress(
            "no resolved destination addresses".to_owned(),
        ));
    }

    let is_explicit_loopback = allow_loopback && is_loopback_https_url(raw_url);
    if is_explicit_loopback {
        // Every resolved IP for an explicitly configured loopback test IdP MUST stay loopback;
        // never permit DNS/hosts poisoning to redirect a loopback name to metadata or RFC 1918.
        for addr in &addrs {
            if !unmap_ip(addr.ip()).is_loopback() {
                return Err(OidcHttpError::BlockedEgress(
                    "loopback IdP host resolved to non-loopback address".to_owned(),
                ));
            }
        }
    } else {
        let ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
        EgressPolicy::strict_https()
            .validate_resolved_ips(&ips)
            .map_err(|e| OidcHttpError::BlockedEgress(e.to_string()))?;
    }

    Ok((addrs, validated.host, host_header, path_and_query))
}

async fn connect_pinned_addrs(addrs: &[SocketAddr]) -> Result<TcpStream, OidcHttpError> {
    let mut last_err = None;
    for &addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(tcp) => return Ok(tcp),
            Err(e) => last_err = Some(e),
        }
    }
    let detail = last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "no addresses".to_owned());
    Err(OidcHttpError::Network(format!(
        "TCP connect failed: {detail}"
    )))
}

async fn oidc_https_exchange(
    method: &str,
    url: &str,
    content_type: Option<&str>,
    body: &[u8],
    allow_loopback: bool,
    extra_ca_pem: Option<&[u8]>,
) -> Result<OidcRawResponse, OidcHttpError> {
    let (sock_addrs, sni_host, host_header, path_and_query) =
        resolve_and_pin_egress(url, allow_loopback).await?;
    let tls_cfg = build_oidc_tls_config(extra_ca_pem)?;
    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from(sni_host)
        .map_err(|_| OidcHttpError::InvalidEndpoint("invalid TLS server name".to_owned()))?;

    let fut = async move {
        let tcp = connect_pinned_addrs(&sock_addrs).await?;
        let _ = tcp.set_nodelay(true);
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| OidcHttpError::Network(format!("TLS handshake failed: {e}")))?;

        let mut req_buf = Vec::with_capacity(256 + body.len());
        req_buf.extend_from_slice(
            format!(
                "{method} {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\nConnection: close\r\n"
            )
            .as_bytes(),
        );
        if let Some(ct) = content_type {
            req_buf.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
        }
        if !body.is_empty() || method == "POST" {
            req_buf.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
        req_buf.extend_from_slice(b"\r\n");
        req_buf.extend_from_slice(body);

        tls.write_all(&req_buf)
            .await
            .map_err(|e| OidcHttpError::Network(format!("write failed: {e}")))?;
        tls.flush()
            .await
            .map_err(|e| OidcHttpError::Network(format!("flush failed: {e}")))?;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        let max_total = MAX_OIDC_RESPONSE_BYTES.saturating_add(MAX_OIDC_HEADER_BYTES);
        loop {
            let n = tls
                .read(&mut chunk)
                .await
                .map_err(|e| OidcHttpError::Network(format!("read failed: {e}")))?;
            if n == 0 {
                break;
            }
            if raw.len().saturating_add(n) > max_total {
                return Err(OidcHttpError::InvalidPayload(
                    "OIDC response exceeded size bound".to_owned(),
                ));
            }
            raw.extend_from_slice(&chunk[..n]);
        }
        parse_http1_response(&raw)
    };

    let resp = tokio::time::timeout(OIDC_HTTP_TIMEOUT, fut)
        .await
        .map_err(|_| OidcHttpError::Network("OIDC HTTPS request timed out".to_owned()))??;

    // Never follow HTTP redirects on outbound OIDC fetches (SSRF guard).
    if (300..400).contains(&resp.status) {
        return Err(OidcHttpError::RedirectRefused(resp.status));
    }
    Ok(resp)
}

fn parse_http1_response(raw: &[u8]) -> Result<OidcRawResponse, OidcHttpError> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| OidcHttpError::InvalidPayload("malformed HTTP response".to_owned()))?;
    if header_end > MAX_OIDC_HEADER_BYTES {
        return Err(OidcHttpError::InvalidPayload(
            "HTTP response headers exceeded bound".to_owned(),
        ));
    }
    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| OidcHttpError::InvalidPayload("non-UTF-8 HTTP headers".to_owned()))?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| OidcHttpError::InvalidPayload("missing HTTP status line".to_owned()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| OidcHttpError::InvalidPayload("invalid HTTP status code".to_owned()))?;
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
        decode_chunked(body_raw)?
    } else {
        body_raw.to_vec()
    };
    if body.len() > MAX_OIDC_RESPONSE_BYTES {
        return Err(OidcHttpError::InvalidPayload(
            "decoded OIDC response body exceeded bound".to_owned(),
        ));
    }
    Ok(OidcRawResponse { status, body })
}

fn decode_chunked(mut src: &[u8]) -> Result<Vec<u8>, OidcHttpError> {
    let mut out = Vec::new();
    loop {
        let crlf = src
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| OidcHttpError::InvalidPayload("malformed chunked body".to_owned()))?;
        let size_str = std::str::from_utf8(&src[..crlf])
            .map_err(|_| OidcHttpError::InvalidPayload("invalid chunk size".to_owned()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| OidcHttpError::InvalidPayload("invalid hex chunk size".to_owned()))?;
        src = &src[crlf + 2..];
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > MAX_OIDC_RESPONSE_BYTES {
            return Err(OidcHttpError::InvalidPayload(
                "chunked body exceeded bound".to_owned(),
            ));
        }
        if src.len() < size + 2 || &src[size..size + 2] != b"\r\n" {
            return Err(OidcHttpError::InvalidPayload(
                "truncated or malformed chunk".to_owned(),
            ));
        }
        out.extend_from_slice(&src[..size]);
        src = &src[size + 2..];
    }
    Ok(out)
}

/// Fetches and validates `<issuer>/.well-known/openid-configuration` over TLS 1.3 HTTPS.
pub async fn fetch_oidc_discovery(
    issuer: &str,
    allow_loopback: bool,
    extra_ca_pem: Option<&[u8]>,
) -> Result<OidcDiscovery, OidcHttpError> {
    let trimmed = issuer.trim_end_matches('/');
    let discovery_url = format!("{trimmed}/.well-known/openid-configuration");
    let resp = oidc_https_exchange(
        "GET",
        &discovery_url,
        None,
        &[],
        allow_loopback,
        extra_ca_pem,
    )
    .await?;
    if resp.status != 200 {
        return Err(OidcHttpError::HttpStatus(resp.status));
    }
    let body_str = std::str::from_utf8(&resp.body)
        .map_err(|_| OidcHttpError::InvalidPayload("discovery body is not UTF-8".to_owned()))?;
    OidcDiscovery::parse_and_validate_with_loopback(body_str, issuer, allow_loopback)
        .map_err(|e| OidcHttpError::InvalidPayload(e.to_string()))
}

#[derive(Deserialize)]
struct TokenExchangeResponse {
    id_token: Option<String>,
}

/// Exchanges an authorization `code` + PKCE `code_verifier` at `token_endpoint` using
/// `application/x-www-form-urlencoded` POST and returns the raw `id_token` JWT string.
#[allow(clippy::too_many_arguments)]
pub async fn exchange_oidc_code(
    token_endpoint: &str,
    client_id: &str,
    client_secret: Option<&str>,
    redirect_uri: &str,
    code: &str,
    pkce_verifier: &str,
    allow_loopback: bool,
    extra_ca_pem: Option<&[u8]>,
) -> Result<String, OidcHttpError> {
    let mut form = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={}",
        encode_form_component(code),
        encode_form_component(redirect_uri),
        encode_form_component(client_id),
        encode_form_component(pkce_verifier),
    );
    if let Some(secret) = client_secret
        && !secret.is_empty()
    {
        form.push_str("&client_secret=");
        form.push_str(&encode_form_component(secret));
    }
    let resp = oidc_https_exchange(
        "POST",
        token_endpoint,
        Some("application/x-www-form-urlencoded"),
        form.as_bytes(),
        allow_loopback,
        extra_ca_pem,
    )
    .await?;
    if resp.status != 200 {
        return Err(OidcHttpError::HttpStatus(resp.status));
    }
    let parsed: TokenExchangeResponse = serde_json::from_slice(&resp.body)
        .map_err(|_| OidcHttpError::InvalidPayload("invalid token endpoint JSON".to_owned()))?;
    let id_token = parsed
        .id_token
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OidcHttpError::InvalidPayload("missing id_token in response".to_owned()))?;
    Ok(id_token)
}

/// Fetches and parses the provider's JWKS document (`jwks_uri`) over TLS 1.3 HTTPS.
pub async fn fetch_oidc_jwks(
    jwks_uri: &str,
    allow_loopback: bool,
    extra_ca_pem: Option<&[u8]>,
) -> Result<JwkSet, OidcHttpError> {
    let resp =
        oidc_https_exchange("GET", jwks_uri, None, &[], allow_loopback, extra_ca_pem).await?;
    if resp.status != 200 {
        return Err(OidcHttpError::HttpStatus(resp.status));
    }
    let body_str = std::str::from_utf8(&resp.body)
        .map_err(|_| OidcHttpError::InvalidPayload("JWKS body is not UTF-8".to_owned()))?;
    JwkSet::from_json(body_str).map_err(|e| OidcHttpError::InvalidPayload(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{OsRng, generate_self_signed_cert_pem};

    #[test]
    fn tls_config_loads_explicit_ssl_cert_file_and_rejects_invalid_paths() {
        let (cert_pem, _key_pem) =
            generate_self_signed_cert_pem("127.0.0.1:0").expect("generate test CA");
        let dir = std::env::temp_dir().join(format!("sp-oidc-ca-{}", OsRng.random_hex(8)));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let ca_path = dir.join("ca.pem");
        std::fs::write(&ca_path, &cert_pem).expect("write ca.pem");

        let cfg = build_oidc_tls_config_with_ca_file(None, Some(&ca_path));
        assert!(
            cfg.is_ok(),
            "expected SSL_CERT_FILE to load cleanly: {cfg:?}"
        );

        let missing = dir.join("does-not-exist.pem");
        assert!(matches!(
            build_oidc_tls_config_with_ca_file(None, Some(&missing)),
            Err(OidcHttpError::TlsConfig(_))
        ));

        let empty = dir.join("empty.pem");
        std::fs::write(&empty, b"not a pem").expect("write empty");
        assert!(matches!(
            build_oidc_tls_config_with_ca_file(None, Some(&empty)),
            Err(OidcHttpError::TlsConfig(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn decode_chunked_verifies_trailing_crlf_and_bounds() {
        assert_eq!(
            decode_chunked(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n").expect("valid"),
            b"hello world"
        );
        assert!(matches!(
            decode_chunked(b"5\r\nhelloXX0\r\n\r\n"),
            Err(OidcHttpError::InvalidPayload(_))
        ));
    }
}
