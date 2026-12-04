// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Real loopback TLS 1.3 HTTPS server tests (`D2-2`):
//! - TLS 1.3 handshake + HTTP/1.1 & HTTP/2 requests succeed with mandatory security headers.
//! - Plain HTTP connection is rejected cleanly and never served.
//! - TLS 1.2-only client handshake is rejected by the TLS 1.3-only `rustls::ServerConfig`.

use std::sync::Arc;

use http::StatusCode;
use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use sp_httpapi::{
    API_CSP, ApiBackends, ApiRouterConfig, BoxFuture, CursorKey, HSTS_VALUE, HealthBackend,
    ReadyzReport, build_router, build_tls13_server_config_from_pem, serve_tls,
};
use sp_model::Cause;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

// Test-only ECDSA P-256 CA + localhost leaf certificate chain (SAN: DNS:localhost, IP:127.0.0.1,
// valid 2020-01-01 .. 2099-01-01). Never used in production.
const TEST_CA_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----\n\
MIIBnzCCAUWgAwIBAgIUFNgQzqXIcfi5r6ssiov4Z4Gcre0wCgYIKoZIzj0EAwIw\n\
HDEaMBgGA1UEAwwRU291bmRwb3N0IFRlc3QgQ0EwIBcNMjAwMTAxMDAwMDAwWhgP\n\
MjA5OTAxMDEwMDAwMDBaMBwxGjAYBgNVBAMMEVNvdW5kcG9zdCBUZXN0IENBMFkw\n\
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEuCiwEG+34d/q1ilHZrRBW6ZVsnDZXS4c\n\
iYyI0KqcqVOzegDM2WWJ+tC6GjLC40h+fLGoLda1KBxgbcqs0SkqCKNjMGEwHQYD\n\
VR0OBBYEFPInAKBltx4bHi9IdELmIOKOJDbUMB8GA1UdIwQYMBaAFPInAKBltx4b\n\
Hi9IdELmIOKOJDbUMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoG\n\
CCqGSM49BAMCA0gAMEUCIQC9vl3QKfWSpCSgZ4IpOUyfcG23NrgEAZkb80AkA0Gs\n\
LwIgEDu04DxZyWHVE1uUAI/mqVl5yOoBRqZJsKp4KVUuSMM=\n\
-----END CERTIFICATE-----\n";

const TEST_CERT_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----\n\
MIIBxjCCAW2gAwIBAgIUFl55nKT0p/KvBdzVRUstvoK51S8wCgYIKoZIzj0EAwIw\n\
HDEaMBgGA1UEAwwRU291bmRwb3N0IFRlc3QgQ0EwIBcNMjAwMTAxMDAwMDAwWhgP\n\
MjA5OTAxMDEwMDAwMDBaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49\n\
AgEGCCqGSM49AwEHA0IABPix8dwH4mqLwRZDFhxHB3nzT9Xu9cWXgSp94HGWKv2t\n\
vrJmz8IgjUFofVomNTskvu+RLqmJpUyKFGaIFf/dN+KjgZIwgY8wDAYDVR0TAQH/\n\
BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwGgYDVR0R\n\
BBMwEYIJbG9jYWxob3N0hwR/AAABMB0GA1UdDgQWBBTFUs6H+1eCk4JKlg4/0qaX\n\
dSfXVDAfBgNVHSMEGDAWgBTyJwCgZbceGx4vSHRC5iDijiQ21DAKBggqhkjOPQQD\n\
AgNHADBEAiAkABVE/yZ5owd8yrau2YPTvOGMenYaGSUxXXnWyaSHyAIgVuPbih22\n\
oB7zl1riFRCa2f/0Gs1MD3zD1mw5D4ExbeM=\n\
-----END CERTIFICATE-----\n";

const TEST_KEY_PEM: &[u8] = b"\
-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgbGUPrRA0KisuMCCU\n\
VLjzhPS3zO2sjdlPxus48FtEF2ChRANCAAT4sfHcB+Jqi8EWQxYcRwd580/V7vXF\n\
l4EqfeBxlir9rb6yZs/CII1BaH1aJjU7JL7vkS6piaVMihRmiBX/3Tfi\n\
-----END PRIVATE KEY-----\n";

struct StubHealth;
impl HealthBackend for StubHealth {
    fn readiness(&self) -> BoxFuture<'_, ReadyzReport> {
        Box::pin(async { ReadyzReport::ready("0.1.0-test", "control:42") })
    }
}

struct StubNoopAuth;
impl sp_httpapi::AuthBackend for StubNoopAuth {
    fn authenticate_session<'a>(
        &'a self,
        _: &'a str,
    ) -> BoxFuture<'a, Result<sp_httpapi::CallerIdentity, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unauthenticated)) })
    }
    fn verify_csrf<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
    ) -> BoxFuture<'a, Result<(), sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Forbidden)) })
    }
    fn authenticate_server_token<'a>(
        &'a self,
        _: &'a str,
    ) -> BoxFuture<'a, Result<sp_httpapi::CallerIdentity, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unauthenticated)) })
    }
    fn authorize<'a>(
        &'a self,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_model::Id,
        _: &'a [sp_model::Id],
        _: sp_auth::Permission,
    ) -> BoxFuture<'a, Result<sp_auth::Scope, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::NotFound)) })
    }
    fn revalidate<'a>(
        &'a self,
        _: &'a sp_auth::Scope,
    ) -> BoxFuture<'a, Result<(), sp_httpapi::HttpFault>> {
        Box::pin(async { Ok(()) })
    }
    fn org_delete_generation(
        &self,
        _: sp_model::Id,
    ) -> BoxFuture<'_, Result<u64, sp_httpapi::HttpFault>> {
        Box::pin(async { Ok(0) })
    }
    fn resolve_elevated_scope<'a>(
        &'a self,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_model::Id,
        _: sp_model::Id,
        _: &'a [sp_model::Id],
    ) -> BoxFuture<'a, Result<sp_auth::Scope, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::NotFound)) })
    }
    fn commit_elevated_read<'a>(
        &'a self,
        _: &'a sp_auth::Scope,
        _: &'a str,
        _: &'a [sp_model::Id],
        _: sp_model::Id,
    ) -> BoxFuture<'a, Result<(), sp_httpapi::HttpFault>> {
        Box::pin(async { Ok(()) })
    }
    fn bootstrap(
        &self,
        _: sp_httpapi::AuthContext,
        _: sp_httpapi::BootstrapRequest,
    ) -> BoxFuture<'_, Result<sp_httpapi::SessionIssueResponse, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn login(
        &self,
        _: sp_httpapi::AuthContext,
        _: sp_httpapi::LoginRequest,
    ) -> BoxFuture<'_, Result<sp_httpapi::SessionIssueResponse, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn get_session<'a>(
        &'a self,
        _: &'a sp_httpapi::CallerIdentity,
    ) -> BoxFuture<'a, Result<sp_httpapi::SessionView, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn logout<'a>(
        &'a self,
        _: &'a sp_httpapi::CallerIdentity,
        _: &'a str,
    ) -> BoxFuture<'a, Result<(), sp_httpapi::HttpFault>> {
        Box::pin(async { Ok(()) })
    }
    fn reauthenticate<'a>(
        &'a self,
        _: sp_httpapi::AuthContext,
        _: &'a sp_httpapi::CallerIdentity,
        _: &'a str,
        _: sp_httpapi::ReauthRequest,
    ) -> BoxFuture<'a, Result<sp_httpapi::SessionIssueResponse, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn totp_start<'a>(
        &'a self,
        _: &'a sp_httpapi::CallerIdentity,
    ) -> BoxFuture<'a, Result<sp_httpapi::TotpStartResponse, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn totp_confirm<'a>(
        &'a self,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_httpapi::TotpConfirmRequest,
    ) -> BoxFuture<'a, Result<sp_httpapi::TotpConfirmResponse, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn elevate<'a>(
        &'a self,
        _: sp_httpapi::AuthContext,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_httpapi::ElevationRequest,
    ) -> BoxFuture<'a, Result<sp_httpapi::ElevationResponse, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn oidc_start<'a>(
        &'a self,
        _: sp_httpapi::AuthContext,
        _: sp_httpapi::OidcStartRequest,
        _: &'a str,
    ) -> BoxFuture<'a, Result<sp_httpapi::OidcStartResponse, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn oidc_callback<'a>(
        &'a self,
        _: sp_httpapi::AuthContext,
        _: &'a str,
        _: &'a str,
        _: &'a str,
    ) -> BoxFuture<'a, Result<sp_httpapi::SessionIssueResponse, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn issue_token<'a>(
        &'a self,
        _: sp_httpapi::AuthContext,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_httpapi::TokenIssueRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn revoke_token<'a>(
        &'a self,
        _: sp_httpapi::AuthContext,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_httpapi::TokenRevokeRequest,
    ) -> BoxFuture<'a, Result<(), sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn list_tokens<'a>(
        &'a self,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_httpapi::TokenListRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn restore_items<'a>(
        &'a self,
        _: &'a sp_httpapi::CallerIdentity,
    ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn restore_reconcile<'a>(
        &'a self,
        _: sp_httpapi::AuthContext,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_httpapi::RestoreReconcileRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn control_authorize<'a>(
        &'a self,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_httpapi::ControlAuthorizeRequest,
    ) -> BoxFuture<'a, Result<sp_httpapi::ControlAuthorizeResponse, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn capabilities<'a>(
        &'a self,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_httpapi::CapabilitiesQuery,
    ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
}

struct StubAdmin;
impl sp_httpapi::AdminBackend for StubAdmin {
    fn admin_command<'a>(
        &'a self,
        _: sp_httpapi::AuthContext,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_httpapi::AdminCommandRequest,
    ) -> BoxFuture<'a, Result<sp_httpapi::AdminCommandResponse, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn admin_read<'a>(
        &'a self,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_httpapi::AdminReadRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn create_deletion<'a>(
        &'a self,
        _: sp_httpapi::AuthContext,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_httpapi::DeletionCreateRequest,
    ) -> BoxFuture<'a, Result<sp_httpapi::LifecycleOperationView, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn resume_deletion<'a>(
        &'a self,
        _: sp_httpapi::AuthContext,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_model::Id,
        _: sp_httpapi::DeletionResumeRequest,
    ) -> BoxFuture<'a, Result<sp_httpapi::LifecycleOperationView, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn create_hold<'a>(
        &'a self,
        _: sp_httpapi::AuthContext,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_httpapi::HoldCreateRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn release_hold<'a>(
        &'a self,
        _: sp_httpapi::AuthContext,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_model::Id,
        _: sp_httpapi::HoldReleaseRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn scrape_targets<'a>(
        &'a self,
        _: &'a sp_httpapi::CallerIdentity,
    ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn upgrade_contract_indexes<'a>(
        &'a self,
        _: sp_httpapi::AuthContext,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_httpapi::ContractIndexesRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
}

struct StubIngest;
impl sp_httpapi::IngestBackend for StubIngest {
    fn allows_browser_origin<'a>(
        &'a self,
        _: &'a str,
    ) -> BoxFuture<'a, Result<bool, sp_httpapi::HttpFault>> {
        Box::pin(async { Ok(false) })
    }
    fn admit_batch(
        &self,
        _: sp_httpapi::AuthContext,
        _: sp_httpapi::IngestAuthHeader,
        _: Option<String>,
        _: bytes::Bytes,
    ) -> BoxFuture<'_, Result<sp_httpapi::IngestBatchResponse, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Forbidden)) })
    }
    fn lookup_receipt(
        &self,
        _: sp_httpapi::AuthContext,
        _: sp_httpapi::IngestAuthHeader,
        _: bytes::Bytes,
    ) -> BoxFuture<'_, Result<serde_json::Value, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Forbidden)) })
    }
    fn source_policy(
        &self,
        _: sp_httpapi::AuthContext,
        _: sp_httpapi::IngestAuthHeader,
    ) -> BoxFuture<'_, Result<serde_json::Value, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Forbidden)) })
    }
    fn onboard_source<'a>(
        &'a self,
        _: sp_httpapi::AuthContext,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_httpapi::SourceOnboardRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn change_source_policy<'a>(
        &'a self,
        _: sp_httpapi::AuthContext,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_httpapi::SourcePolicyChangeRequest,
    ) -> BoxFuture<'a, Result<sp_httpapi::LifecycleOperationView, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn revoke_source<'a>(
        &'a self,
        _: sp_httpapi::AuthContext,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_httpapi::SourceRevokeRequest,
    ) -> BoxFuture<'a, Result<sp_httpapi::LifecycleOperationView, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn set_quota<'a>(
        &'a self,
        _: sp_httpapi::AuthContext,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_httpapi::QuotaChangeRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn get_operation<'a>(
        &'a self,
        _: &'a sp_httpapi::CallerIdentity,
        _: sp_model::Id,
        _: Option<sp_model::Id>,
    ) -> BoxFuture<'a, Result<sp_httpapi::LifecycleOperationView, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::NotFound)) })
    }
    fn ingest_adapter(
        &self,
        _: sp_httpapi::AuthContext,
        _: sp_httpapi::AdapterKind,
        _: sp_httpapi::IngestAuthHeader,
        _: Option<String>,
        _: Option<String>,
        _: bytes::Bytes,
    ) -> BoxFuture<'_, Result<serde_json::Value, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Forbidden)) })
    }
}

struct StubLive;
impl sp_httpapi::LiveBackend for StubLive {
    fn create_ticket<'a>(
        &'a self,
        _: &'a sp_httpapi::CallerIdentity,
        _: &'a str,
        _: sp_httpapi::LiveTicketRequest,
    ) -> BoxFuture<'a, Result<sp_httpapi::LiveTicketResponse, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
    }
    fn open_feed<'a>(
        &'a self,
        _: &'a sp_httpapi::CallerIdentity,
        _: &'a str,
        _: sp_model::Id,
        _: Option<u64>,
    ) -> BoxFuture<'a, Result<Box<dyn sp_httpapi::LiveFeedStream>, sp_httpapi::HttpFault>> {
        Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::NotFound)) })
    }
}

fn client_root_store() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let cert = CertificateDer::from_pem_slice(TEST_CA_PEM).expect("parse test CA cert");
    roots.add(cert).expect("add root CA cert");
    roots
}

// obligation: D2-2
#[tokio::test]
async fn tls13_loopback_serves_https_and_rejects_plain_http_and_tls12() {
    let tls_cfg =
        build_tls13_server_config_from_pem(TEST_CERT_PEM, TEST_KEY_PEM).expect("build TLS 1.3 cfg");
    let backends = Arc::new(ApiBackends::phase3(
        Arc::new(StubHealth),
        Arc::new(StubNoopAuth),
        Arc::new(StubAdmin),
        Arc::new(StubIngest),
        Arc::new(StubLive),
    ));
    let router = build_router(
        backends,
        ApiRouterConfig::new(CursorKey::from_bytes([7; 32])),
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        let _ = serve_tls(listener, tls_cfg, router, async {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    // 1. Plain HTTP request MUST fail cleanly (server never answers plaintext HTTP).
    {
        let mut plain = TcpStream::connect(addr).await.expect("connect plain");
        plain
            .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("write plain http");
        let mut buf = [0u8; 256];
        let n = plain.read(&mut buf).await.unwrap_or(0);
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(
            !text.contains("HTTP/1.1 200") && !text.contains("\"ready\""),
            "plain HTTP must never be served: got {text:?}"
        );
    }

    // 2. Raw TLS 1.2-only ClientHello (without supported_versions 1.3) MUST be rejected with a TLS alert.
    {
        let mut tls12 = TcpStream::connect(addr).await.expect("connect tls12");
        // Minimal valid TLS 1.2 ClientHello (record 0x16, version 0x0303, 1 cipher suite, no TLS 1.3 ext).
        let client_hello: [u8; 52] = [
            0x16, 0x03, 0x01, 0x00, 0x2f, // TLS record header (47 bytes)
            0x01, 0x00, 0x00, 0x2b, // Handshake: ClientHello (43 bytes)
            0x03, 0x03, // ProtocolVersion: TLS 1.2
            // 32 bytes random
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
            0x1d, 0x1e, 0x1f, 0x20, 0x00, // session_id len = 0
            0x00, 0x02, // cipher_suites len = 2
            0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (TLS 1.2 only)
            0x01, 0x00, // compression_methods: null
            0x00, 0x00, // extensions len = 0 (no supported_versions 1.3)
        ];
        tls12
            .write_all(&client_hello)
            .await
            .expect("write tls12 client hello");
        let mut resp = [0u8; 64];
        let n = tls12.read(&mut resp).await.unwrap_or(0);
        // Server must either send a TLS Fatal Alert (content type 0x15, level 0x02) or close (n == 0).
        assert!(
            n == 0 || (n >= 2 && resp[0] == 0x15),
            "TLS 1.2 ClientHello must be rejected with alert or close, got {:?}",
            &resp[..n]
        );
    }

    // 3. TLS 1.3 client over HTTP/1.1 succeeds and receives mandatory security headers.
    {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls13_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls 1.3 client config")
            .with_root_certificates(client_root_store())
            .with_no_client_auth();
        tls13_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(tls13_cfg));
        let tcp = TcpStream::connect(addr).await.expect("connect tls13");
        let server_name = ServerName::try_from("localhost").expect("server name");
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .expect("TLS 1.3 handshake");
        assert_eq!(
            tls_stream.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .expect("http1 handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("GET")
            .uri("/readyz")
            .header("host", "localhost")
            .body(Empty::<bytes::Bytes>::new())
            .expect("build req");
        let resp = sender.send_request(req).await.expect("send https req");
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("x-request-id").is_some());
        assert_eq!(
            resp.headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()
                .get("content-security-policy")
                .and_then(|v| v.to_str().ok()),
            Some(API_CSP)
        );
        assert_eq!(
            resp.headers()
                .get("strict-transport-security")
                .and_then(|v| v.to_str().ok()),
            Some(HSTS_VALUE)
        );
        assert_eq!(
            resp.headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let body = resp
            .into_body()
            .collect()
            .await
            .expect("collect body")
            .to_bytes();
        let report: ReadyzReport = serde_json::from_slice(&body).expect("parse readyz");
        assert!(report.ready);
        assert_eq!(report.version.as_deref(), Some("0.1.0-test"));
        assert_eq!(report.applied_cursor.as_deref(), Some("control:42"));
    }

    // 4. TLS 1.3 client negotiating HTTP/2 (ALPN "h2") also succeeds.
    {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut h2_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls 1.3 h2 client config")
            .with_root_certificates(client_root_store())
            .with_no_client_auth();
        h2_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = TlsConnector::from(Arc::new(h2_cfg));
        let tcp = TcpStream::connect(addr).await.expect("connect tls13 h2");
        let server_name = ServerName::try_from("localhost").expect("server name");
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .expect("TLS 1.3 h2 handshake");
        assert_eq!(tls_stream.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(hyper_util::rt::TokioExecutor::new(), io)
                .await
                .expect("http2 handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("GET")
            .uri("https://localhost/readyz")
            .body(Empty::<bytes::Bytes>::new())
            .expect("build h2 req");
        let resp = sender.send_request(req).await.expect("send h2 req");
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}
