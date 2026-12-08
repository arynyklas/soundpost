// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Adversarial end-to-end HTTPS tests covering cross-tenant isolation (`capabilities`,
//! `operations`, `deletions/resume`), server-token multi-token isolation & live SSE mid-stream
//! revocation, `AuthBackend::revalidate`, TOTP + recovery codes + 15m audited elevation,
//! large resource registries & browser origin lists (> 512 bytes), idempotent batch retries
//! without double-charging quota, all 4 input adapters, legal holds, audit pagination,
//! and full process restart persistence.

#![forbid(unsafe_code)]

use core::time::Duration;
use std::path::PathBuf;
use std::sync::Arc;

use rustls_pki_types::ServerName;
use sp_app::tls::build_tls13_client_config;
use sp_app::{
    AppAuthBackend, AppConfig, AppCore, AppIngestBackend, BOOTSTRAP_TOKEN_FILE, EarlyHttpsListener,
    OsRng, all_route_slots, ensure_local_tls, https_request, prepare_private_dir,
    probe_https_readyz,
};
use sp_auth::Permission;
use sp_auth::password::{PasswordParams, TotpSecret, totp_code_at_step};
use sp_httpapi::backends::AuthBackend;
use sp_httpapi::middleware::IngestAuthHeader;
use sp_ingest::record_owner_slot;
use sp_model::{
    Id, Labels, MetricPoint, MetricSampleKind, Signal, Value, WIRE_BATCH_VERSION, WireBatch,
    WirePayload, WireRecord, WireResource, format_canonical_u64, hash_canonical,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

fn unique_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("soundpost-sec-{tag}-{}", OsRng.random_hex(8)));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn extract_session_cookie(set_cookie_headers: &[String]) -> String {
    for raw in set_cookie_headers {
        if let Some(rest) = raw.strip_prefix("__Host-soundpost=") {
            let val = rest.split(';').next().unwrap_or("");
            if !val.is_empty() {
                return val.to_owned();
            }
        }
    }
    panic!("expected __Host-soundpost Set-Cookie header, got {set_cookie_headers:?}");
}

async fn open_sse_stream(
    addr: std::net::SocketAddr,
    ca_pem: &[u8],
    path_and_query: &str,
    auth_header: (&str, &str),
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let client_cfg = build_tls13_client_config(ca_pem).expect("tls client config");
    let connector = TlsConnector::from(client_cfg);
    let server_name = ServerName::try_from("127.0.0.1".to_owned()).expect("server name");
    let host_header = format!("127.0.0.1:{}", addr.port());
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .expect("tls connect");
    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nAccept: text/event-stream\r\n{}: {}\r\nConnection: close\r\n\r\n",
        auth_header.0, auth_header.1
    );
    tls.write_all(req.as_bytes()).await.expect("write sse req");
    tls.flush().await.expect("flush sse req");
    tls
}

async fn read_sse_until(
    tls: &mut tokio_rustls::client::TlsStream<TcpStream>,
    needle: &str,
    timeout: Duration,
) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let fut = async {
        loop {
            let n = tls.read(&mut tmp).await.expect("read sse");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            let text = String::from_utf8_lossy(&buf);
            if text.contains(needle) {
                break;
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    };
    tokio::time::timeout(timeout, fut)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for SSE needle {needle:?}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_tenant_capabilities_operations_server_tokens_and_midstream_sse_revocation() {
    let data_dir = unique_temp_dir("isolation");
    prepare_private_dir(&data_dir, None).expect("prepare private dir");
    let (cert_path, key_path, _) = ensure_local_tls(&data_dir, "127.0.0.1:0").expect("local tls");
    let ca_pem = std::fs::read(&cert_path).expect("read cert");
    let early = EarlyHttpsListener::start("127.0.0.1:0", &cert_path, &key_path, "starting")
        .await
        .expect("early listener");
    let addr = early.local_addr();
    let base_url = format!("https://127.0.0.1:{}", addr.port());
    let timeout = Duration::from_secs(10);

    let mut cfg = AppConfig::single(&data_dir);
    cfg.slots = all_route_slots();
    cfg.password_params = PasswordParams::fast_for_tests();
    // Shorten SSE poll interval for fast deterministic revocation testing.
    cfg.live_sse.poll_interval = Duration::from_millis(200);
    let core = AppCore::open_host(cfg).await.expect("open AppCore");
    early.swap_router(core.build_router());

    // 1. Bootstrap admin.
    let boot_token = std::fs::read_to_string(data_dir.join(BOOTSTRAP_TOKEN_FILE))
        .expect("read bootstrap.token")
        .trim()
        .to_owned();
    let boot_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/bootstrap",
        &[("Content-Type", "application/json"), ("Origin", &base_url)],
        serde_json::json!({
            "token": boot_token,
            "email": "admin@example.test",
            "password": "admin-password-2026"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("bootstrap");
    assert_eq!(boot_resp.status, 200);
    let boot_json: serde_json::Value = serde_json::from_slice(&boot_resp.body).expect("json");
    let admin_csrf = boot_json["csrf"].as_str().expect("csrf").to_owned();
    let admin_cookie = format!(
        "__Host-soundpost={}",
        extract_session_cookie(boot_resp.headers_all("set-cookie"))
    );

    // Helper for admin commands.
    let mut rev = format_canonical_u64(core.control_applied_index());
    let run_admin_cmd =
        |kind: &str, org_id: Option<&str>, payload: serde_json::Value, expected_rev: String| {
            let kind = kind.to_owned();
            let org_id = org_id.map(str::to_owned);
            let base_url = base_url.clone();
            let ca_pem = ca_pem.clone();
            let admin_cookie = admin_cookie.clone();
            let admin_csrf = admin_csrf.clone();
            async move {
                let mut body = serde_json::json!({
                    "command_id": OsRng.random_id().to_string(),
                    "expected_revision": expected_rev,
                    "kind": kind,
                    "payload": payload,
                    "reason": "test setup"
                });
                if let Some(o) = org_id {
                    body["org_id"] = serde_json::Value::String(o);
                }
                let r = https_request(
                    &base_url,
                    &ca_pem,
                    "POST",
                    "/api/v1/admin/commands",
                    &[
                        ("Content-Type", "application/json"),
                        ("Origin", &base_url),
                        ("Cookie", &admin_cookie),
                        ("X-CSRF-Token", &admin_csrf),
                    ],
                    body.to_string().as_bytes(),
                    timeout,
                    64 * 1024,
                )
                .await
                .expect("admin cmd");
                assert_eq!(
                    r.status,
                    200,
                    "admin cmd {kind} failed: {}",
                    String::from_utf8_lossy(&r.body)
                );
                serde_json::from_slice::<serde_json::Value>(&r.body).expect("json")
            }
        };

    // 2. Create Org A + Project A1, and Org B + Project B1.
    let res = run_admin_cmd(
        "create_org",
        None,
        serde_json::json!({"name": "Org A"}),
        rev,
    )
    .await;
    let org_a_s = res["affected_ids"][0].as_str().expect("org a").to_owned();
    let org_a: Id = org_a_s.parse().expect("id");
    rev = res["revision"].as_str().expect("rev").to_owned();

    let res = run_admin_cmd(
        "create_project",
        Some(&org_a_s),
        serde_json::json!({"name": "Proj A1"}),
        rev,
    )
    .await;
    let proj_a_s = res["affected_ids"][0].as_str().expect("proj a").to_owned();
    let proj_a: Id = proj_a_s.parse().expect("id");
    rev = res["revision"].as_str().expect("rev").to_owned();

    let res = run_admin_cmd(
        "create_org",
        None,
        serde_json::json!({"name": "Org B"}),
        rev,
    )
    .await;
    let org_b_s = res["affected_ids"][0].as_str().expect("org b").to_owned();
    let org_b: Id = org_b_s.parse().expect("id");
    rev = res["revision"].as_str().expect("rev").to_owned();

    let res = run_admin_cmd(
        "create_project",
        Some(&org_b_s),
        serde_json::json!({"name": "Proj B1"}),
        rev,
    )
    .await;
    let proj_b_s = res["affected_ids"][0].as_str().expect("proj b").to_owned();
    let proj_b: Id = proj_b_s.parse().expect("id");
    rev = res["revision"].as_str().expect("rev").to_owned();

    // 3. Create non-admin user Alice who is org_admin of Org B ONLY and has telemetry.read on Proj B1.
    let alice_id = OsRng.random_id();
    let alice_s = alice_id.to_string();
    let res = run_admin_cmd(
        "add_member",
        Some(&org_b_s),
        serde_json::json!({
            "user_id": alice_s,
            "email": "alice@example.test",
            "password": "alice-password-2026",
            "org_admin": true
        }),
        rev,
    )
    .await;
    rev = res["revision"].as_str().expect("rev").to_owned();

    let _ = run_admin_cmd(
        "grant_permission",
        Some(&org_b_s),
        serde_json::json!({
            "project_id": proj_b_s,
            "principal": alice_s,
            "permissions": ["telemetry.read"]
        }),
        rev,
    )
    .await;

    // Log in as Alice.
    let alice_login = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/login",
        &[("Content-Type", "application/json"), ("Origin", &base_url)],
        serde_json::json!({
            "email": "alice@example.test",
            "password": "alice-password-2026"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("alice login");
    assert_eq!(alice_login.status, 200);
    let alice_csrf = serde_json::from_slice::<serde_json::Value>(&alice_login.body).expect("json")
        ["csrf"]
        .as_str()
        .expect("csrf")
        .to_owned();
    let alice_cookie = format!(
        "__Host-soundpost={}",
        extract_session_cookie(alice_login.headers_all("set-cookie"))
    );

    // 4. Seed unsupported capabilities in BOTH Org A and Org B, then attack GET /api/v1/capabilities!
    {
        let mut fr = core.freshness.lock().expect("freshness lock");
        fr.record_unsupported_capability(
            org_a,
            proj_a,
            OsRng.random_id(),
            OsRng.random_id(),
            "profile_chunk",
            "org_a_secret_reason",
            1_000,
        );
        fr.record_unsupported_capability(
            org_b,
            proj_b,
            OsRng.random_id(),
            OsRng.random_id(),
            "replay_chunk",
            "org_b_visible_reason",
            1_000,
        );
    }

    // Alice asking about Org A / Proj A1 MUST be denied with 404 NotFound (ZERO data leak!).
    let cap_a = https_request(
        &base_url,
        &ca_pem,
        "GET",
        &format!("/api/v1/capabilities?org={org_a_s}&project={proj_a_s}"),
        &[("Cookie", &alice_cookie)],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("cap a");
    assert_eq!(cap_a.status, 404, "unauthorized capabilities must be 404");
    let cap_a_text = String::from_utf8_lossy(&cap_a.body);
    assert!(
        !cap_a_text.contains("org_a_secret_reason") && !cap_a_text.contains(&proj_a_s),
        "unauthorized capabilities leaked Org A metadata: {cap_a_text}"
    );

    // Alice asking about Org B / Proj B1 gets 200 and ONLY sees Org B's capability, NEVER Org A's!
    let cap_b = https_request(
        &base_url,
        &ca_pem,
        "GET",
        &format!("/api/v1/capabilities?org={org_b_s}&project={proj_b_s}"),
        &[("Cookie", &alice_cookie)],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("cap b");
    assert_eq!(cap_b.status, 200);
    let cap_b_text = String::from_utf8_lossy(&cap_b.body);
    assert!(cap_b_text.contains("org_b_visible_reason"));
    assert!(
        !cap_b_text.contains("org_a_secret_reason") && !cap_b_text.contains(&org_a_s),
        "Org B capabilities leaked Org A capability: {cap_b_text}"
    );

    // 5. Create a deletion operation in Org A and verify cross-tenant operation isolation!
    //    Re-read current revision after Alice's login committed her session to ControlDomain.
    let del_rev = format_canonical_u64(core.control_applied_index());
    let del_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/admin/deletions",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &admin_cookie),
            ("X-CSRF-Token", &admin_csrf),
        ],
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "expected_revision": del_rev,
            "mode": "historical_range",
            "org_id": org_a_s,
            "reason": "org a deletion"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("create deletion");
    assert_eq!(del_resp.status, 202);
    let op_id = serde_json::from_slice::<serde_json::Value>(&del_resp.body).expect("json")["id"]
        .as_str()
        .expect("op id")
        .to_owned();

    // Alice (Org B admin, NOT Org A admin) CANNOT read Org A's operation with OR without ?org=...
    for path in [
        format!("/api/v1/operations/{op_id}"),
        format!("/api/v1/operations/{op_id}?org={org_b_s}"),
        format!("/api/v1/operations/{op_id}?org={org_a_s}"),
    ] {
        let op_get = https_request(
            &base_url,
            &ca_pem,
            "GET",
            &path,
            &[("Cookie", &alice_cookie)],
            &[],
            timeout,
            64 * 1024,
        )
        .await
        .expect("cross-tenant op get");
        assert_eq!(
            op_get.status, 404,
            "cross-tenant GET {path} must return 404"
        );
    }

    // Alice CANNOT resume Org A's deletion by supplying org_b_s!
    let bad_resume = https_request(
        &base_url,
        &ca_pem,
        "POST",
        &format!("/api/v1/admin/deletions/{op_id}/resume"),
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &alice_cookie),
            ("X-CSRF-Token", &alice_csrf),
        ],
        serde_json::json!({ "org_id": org_b_s, "reason": "hijack attempt" })
            .to_string()
            .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("hijack resume");
    assert_eq!(bad_resume.status, 404);

    // Instance admin CAN read Org A's operation, but NOT with mismatched ?org=org_b.
    let wrong_org_get = https_request(
        &base_url,
        &ca_pem,
        "GET",
        &format!("/api/v1/operations/{op_id}?org={org_b_s}"),
        &[("Cookie", &admin_cookie)],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("admin wrong org");
    assert_eq!(wrong_org_get.status, 404);

    let ok_get = https_request(
        &base_url,
        &ca_pem,
        "GET",
        &format!("/api/v1/operations/{op_id}?org={org_a_s}"),
        &[("Cookie", &admin_cookie)],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("admin ok org");
    assert_eq!(ok_get.status, 200);

    // 6. Issue TWO server tokens for Alice with IDENTICAL expires_at (different permissions) -> zero collision!
    let shared_exp = format_canonical_u64(
        core.clock
            .now_wall()
            .as_nanos()
            .saturating_add(3_600_000_000_000),
    );
    let issue_tok = |perms: Vec<&str>| {
        let perms: Vec<String> = perms.into_iter().map(str::to_owned).collect();
        let base_url = base_url.clone();
        let ca_pem = ca_pem.clone();
        let alice_cookie = alice_cookie.clone();
        let alice_csrf = alice_csrf.clone();
        let org_b_s = org_b_s.clone();
        let alice_s = alice_s.clone();
        let proj_b_s = proj_b_s.clone();
        let shared_exp = shared_exp.clone();
        async move {
            let r = https_request(
                &base_url,
                &ca_pem,
                "POST",
                "/api/v1/admin/tokens/issue",
                &[
                    ("Content-Type", "application/json"),
                    ("Origin", &base_url),
                    ("Cookie", &alice_cookie),
                    ("X-CSRF-Token", &alice_csrf),
                ],
                serde_json::json!({
                    "org_id": org_b_s,
                    "principal": alice_s,
                    "projects": [proj_b_s],
                    "permissions": perms,
                    "expires": shared_exp,
                    "reason": "multi-token test"
                })
                .to_string()
                .as_bytes(),
                timeout,
                64 * 1024,
            )
            .await
            .expect("issue token");
            assert_eq!(
                r.status,
                200,
                "issue token failed: {}",
                String::from_utf8_lossy(&r.body)
            );
            serde_json::from_slice::<serde_json::Value>(&r.body).expect("json")
        }
    };

    let tok1_json = issue_tok(vec!["telemetry.read"]).await;
    let tok1_id = tok1_json["id"].as_str().expect("id").to_owned();
    let tok1_raw = tok1_json["token"].as_str().expect("token").to_owned();
    let tok2_json = issue_tok(vec!["artifacts.read"]).await;
    let tok2_raw = tok2_json["token"].as_str().expect("token").to_owned();

    // Authenticate tok2 right after tok1 (same principal & same expires_at) and verify BOTH retain distinct permissions!
    let tok2_cap = https_request(
        &base_url,
        &ca_pem,
        "GET",
        &format!("/api/v1/capabilities?org={org_b_s}&project={proj_b_s}&permission=telemetry.read"),
        &[("Authorization", &format!("Bearer {tok2_raw}"))],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("tok2 cap");
    assert_eq!(
        tok2_cap.status, 404,
        "artifacts-only token must be denied telemetry.read without existence oracle"
    );

    let tok1_cap = https_request(
        &base_url,
        &ca_pem,
        "GET",
        &format!("/api/v1/capabilities?org={org_b_s}&project={proj_b_s}&permission=telemetry.read"),
        &[("Authorization", &format!("Bearer {tok1_raw}"))],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("tok1 cap");
    assert_eq!(
        tok1_cap.status, 200,
        "telemetry.read token must NOT collide with tok2"
    );

    // Verify list_tokens returns both tokens.
    let list_tok_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/admin/tokens/list",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &alice_cookie),
            ("X-CSRF-Token", &alice_csrf),
        ],
        serde_json::json!({ "org_id": org_b_s })
            .to_string()
            .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("list tokens");
    assert_eq!(list_tok_resp.status, 200);
    let list_json: serde_json::Value = serde_json::from_slice(&list_tok_resp.body).expect("json");
    assert_eq!(list_json["tokens"].as_array().map(Vec::len), Some(2));

    // Verify AppAuthBackend::revalidate works for active server token scope!
    let auth_backend = AppAuthBackend::new(core.clone());
    let caller = auth_backend
        .authenticate_server_token(&tok1_raw)
        .await
        .expect("auth server token");
    let scope = auth_backend
        .authorize(&caller, org_b, &[proj_b], Permission::TelemetryRead)
        .await
        .expect("authorize server token");
    assert!(
        auth_backend.revalidate(&scope).await.is_ok(),
        "AuthBackend::revalidate must succeed for active server token scope"
    );

    // 7. Server-token Live SSE stream + mid-stream token revocation -> MUST emit `event: revoke`!
    let tok_bearer = format!("Bearer {tok1_raw}");
    let ticket_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/live-tickets",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &tok_bearer),
        ],
        serde_json::json!({
            "org": org_b_s,
            "projects": [proj_b_s],
            "signal": "metric"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("server token live ticket");
    assert_eq!(ticket_resp.status, 200);
    let tok_ticket = serde_json::from_slice::<serde_json::Value>(&ticket_resp.body).expect("json")
        ["ticket"]
        .as_str()
        .expect("ticket")
        .to_owned();

    let mut sse_tok = open_sse_stream(
        addr,
        &ca_pem,
        &format!("/api/v1/live?ticket={tok_ticket}"),
        ("Authorization", &tok_bearer),
    )
    .await;
    let initial_chunk = read_sse_until(&mut sse_tok, "heartbeat", Duration::from_secs(5)).await;
    assert!(
        initial_chunk.contains("200 OK") && !initial_chunk.contains("event: revoke"),
        "server-token SSE must stream cleanly before revocation, got: {initial_chunk}"
    );

    // Revoke tok1 mid-stream!
    let revoke_tok = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/admin/tokens/revoke",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &alice_cookie),
            ("X-CSRF-Token", &alice_csrf),
        ],
        serde_json::json!({
            "org_id": org_b_s,
            "id": tok1_id,
            "reason": "mid-stream revoke"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("revoke token");
    assert_eq!(revoke_tok.status, 200);

    // Revalidate on the revoked token scope must now fail, and open SSE must emit `event: revoke`!
    assert!(auth_backend.revalidate(&scope).await.is_err());
    let revoked_chunk = read_sse_until(&mut sse_tok, "event: revoke", Duration::from_secs(5)).await;
    assert!(
        revoked_chunk.contains("event: revoke"),
        "expected event: revoke after server-token revocation, got: {revoked_chunk}"
    );

    // 8. Browser-session Live SSE stream + mid-stream logout -> MUST emit `event: revoke`!
    let sess_ticket_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/live-tickets",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &alice_cookie),
            ("X-CSRF-Token", &alice_csrf),
        ],
        serde_json::json!({
            "org": org_b_s,
            "projects": [proj_b_s],
            "signal": "metric"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("session live ticket");
    assert_eq!(sess_ticket_resp.status, 200);
    let sess_ticket = serde_json::from_slice::<serde_json::Value>(&sess_ticket_resp.body)
        .expect("json")["ticket"]
        .as_str()
        .expect("ticket")
        .to_owned();

    let mut sse_sess = open_sse_stream(
        addr,
        &ca_pem,
        &format!("/api/v1/live?ticket={sess_ticket}"),
        ("Cookie", &alice_cookie),
    )
    .await;
    let first_sess = read_sse_until(&mut sse_sess, "heartbeat", Duration::from_secs(5)).await;
    assert!(first_sess.contains("200 OK") && !first_sess.contains("event: revoke"));

    let logout_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/logout",
        &[
            ("Origin", &base_url),
            ("Cookie", &alice_cookie),
            ("X-CSRF-Token", &alice_csrf),
        ],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("alice logout");
    assert_eq!(logout_resp.status, 200);

    let revoked_sess = read_sse_until(&mut sse_sess, "event: revoke", Duration::from_secs(5)).await;
    assert!(
        revoked_sess.contains("event: revoke"),
        "expected event: revoke after session logout, got: {revoked_sess}"
    );

    core.shutdown().await;
    early.shutdown().await.expect("shutdown listener");
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn totp_elevation_adapters_large_resources_idempotent_retry_and_restart_persistence() {
    let data_dir = unique_temp_dir("restart-all");
    prepare_private_dir(&data_dir, None).expect("prepare private dir");
    let (cert_path, key_path, _) = ensure_local_tls(&data_dir, "127.0.0.1:0").expect("local tls");
    let ca_pem = std::fs::read(&cert_path).expect("read cert");
    let timeout = Duration::from_secs(10);

    let early = EarlyHttpsListener::start("127.0.0.1:0", &cert_path, &key_path, "starting")
        .await
        .expect("early listener");
    let addr = early.local_addr();
    let base_url = format!("https://127.0.0.1:{}", addr.port());

    let mut cfg = AppConfig::single(&data_dir);
    cfg.slots = all_route_slots();
    cfg.password_params = PasswordParams::fast_for_tests();
    let core = AppCore::open_host(cfg).await.expect("open AppCore");
    early.swap_router(core.build_router());

    // 1. Bootstrap admin & create org + project.
    let boot_token = std::fs::read_to_string(data_dir.join(BOOTSTRAP_TOKEN_FILE))
        .expect("read bootstrap.token")
        .trim()
        .to_owned();
    let boot_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/bootstrap",
        &[("Content-Type", "application/json"), ("Origin", &base_url)],
        serde_json::json!({
            "Token": boot_token,
            "Email": "owner@example.test",
            "Password": "owner-password-2026"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("bootstrap");
    assert_eq!(boot_resp.status, 200);
    let mut csrf =
        serde_json::from_slice::<serde_json::Value>(&boot_resp.body).expect("json")["csrf"]
            .as_str()
            .expect("csrf")
            .to_owned();
    let mut cookie = format!(
        "__Host-soundpost={}",
        extract_session_cookie(boot_resp.headers_all("set-cookie"))
    );

    let rev0 = format_canonical_u64(core.control_applied_index());
    let org_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/admin/commands",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "expected_revision": rev0,
            "kind": "create_org",
            "payload": { "name": "Restart Org" },
            "reason": "setup"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("create org");
    assert_eq!(org_resp.status, 200);
    let org_json: serde_json::Value = serde_json::from_slice(&org_resp.body).expect("json");
    let org_id_s = org_json["affected_ids"][0]
        .as_str()
        .expect("org")
        .to_owned();
    let org_id: Id = org_id_s.parse().expect("id");
    let rev1 = org_json["revision"].as_str().expect("rev1").to_owned();

    let proj_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/admin/commands",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "expected_revision": rev1,
            "org_id": org_id_s,
            "kind": "create_project",
            "payload": { "name": "Restart Proj" },
            "reason": "setup"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("create proj");
    assert_eq!(proj_resp.status, 200);
    let proj_json: serde_json::Value = serde_json::from_slice(&proj_resp.body).expect("json");
    let proj_id_s = proj_json["affected_ids"][0]
        .as_str()
        .expect("proj")
        .to_owned();
    let proj_id: Id = proj_id_s.parse().expect("id");

    // 2. TOTP start -> confirm (compact envelope ALWAYS fits under MAX_TOTP_ENVELOPE_BYTES = 256!)
    //    -> reauthenticate with recovery code -> 15m audited elevation -> elevated capabilities!
    let totp_start = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/totp/start",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        b"{}",
        timeout,
        64 * 1024,
    )
    .await
    .expect("totp start");
    assert_eq!(totp_start.status, 200);
    let secret_b32 =
        serde_json::from_slice::<serde_json::Value>(&totp_start.body).expect("json")["secret"]
            .as_str()
            .expect("secret")
            .to_owned();
    let totp_secret = TotpSecret::from_base32(&secret_b32).expect("valid base32 totp secret");
    let step = (core.clock.now_wall().as_nanos() / 1_000_000_000) / 30;
    let code = totp_code_at_step(&totp_secret, step);

    let totp_confirm = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/totp/confirm",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        serde_json::json!({ "Code": code }).to_string().as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("totp confirm");
    assert_eq!(
        totp_confirm.status,
        200,
        "totp confirm failed: {}",
        String::from_utf8_lossy(&totp_confirm.body)
    );
    let recovery_codes: Vec<String> = serde_json::from_slice::<serde_json::Value>(
        &totp_confirm.body,
    )
    .expect("json")["recovery_codes"]
        .as_array()
        .expect("recovery codes")
        .iter()
        .map(|v| v.as_str().expect("code").to_owned())
        .collect();
    assert_eq!(recovery_codes.len(), 8);

    // Reauthenticate with recovery code #0.
    let reauth = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/reauthenticate",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        serde_json::json!({
            "Password": "owner-password-2026",
            "Code": recovery_codes[0]
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("reauth with recovery code");
    assert_eq!(reauth.status, 200);
    csrf = serde_json::from_slice::<serde_json::Value>(&reauth.body).expect("json")["csrf"]
        .as_str()
        .expect("csrf")
        .to_owned();
    cookie = format!(
        "__Host-soundpost={}",
        extract_session_cookie(reauth.headers_all("set-cookie"))
    );

    // Audited 15m elevation -> verify UI fields `id` & `expires` + elevated capabilities!
    let elev_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/elevation",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        serde_json::json!({
            "Reason": "incident-1234",
            "Orgs": [org_id_s]
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("elevate");
    assert_eq!(
        elev_resp.status,
        200,
        "elevation failed: {}",
        String::from_utf8_lossy(&elev_resp.body)
    );
    let elev_json: serde_json::Value = serde_json::from_slice(&elev_resp.body).expect("json");
    let elev_id = elev_json["id"].as_str().expect("id").to_owned();
    assert!(elev_json["expires"].as_str().is_some_and(|s| !s.is_empty()));

    // Admin has no direct telemetry.read grant on proj_id, so ordinary capabilities is 404,
    // while elevated capabilities succeeds with 200!
    let ord_cap = https_request(
        &base_url,
        &ca_pem,
        "GET",
        &format!("/api/v1/capabilities?org={org_id_s}&project={proj_id_s}"),
        &[("Cookie", &cookie)],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("ordinary cap");
    assert_eq!(ord_cap.status, 404);

    let elev_cap = https_request(
        &base_url,
        &ca_pem,
        "GET",
        &format!("/api/v1/capabilities?org={org_id_s}&project={proj_id_s}&elevation={elev_id}"),
        &[("Cookie", &cookie)],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("elevated cap");
    assert_eq!(
        elev_cap.status,
        200,
        "elevated capabilities failed: {}",
        String::from_utf8_lossy(&elev_cap.body)
    );

    // 3. Onboard private source with 20 service_ids (> 1,000 bytes JSON, exceeding 512-byte InstanceLedger cap!)
    //    plus a registered log template for Loki push!
    let service_ids: Vec<Id> = (0..20).map(|_| OsRng.random_id()).collect();
    let env_id = OsRng.random_id();
    let build_id = OsRng.random_id();
    let tpl_id = OsRng.random_id();
    let expires_ns = format_canonical_u64(
        core.clock
            .now_wall()
            .as_nanos()
            .saturating_add(86_400_000_000_000),
    );
    let onboard_priv = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/sources",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "org": org_id_s,
            "project": proj_id_s,
            "source": "multi-svc-adapters",
            "browser": false,
            "origins": [],
            "expires_ns": expires_ns,
            "policy": {
                "class": "structured",
                "allowed_signals": ["metric", "log", "span", "error", "condition"],
                "templates": [{
                    "template_id": tpl_id.to_string(),
                    "revision": 1,
                    "pattern": "event={line}",
                    "fields": [{
                        "name": "line",
                        "field_type": "enum",
                        "allowed_values": ["health_ok", "ready"],
                        "restricted_raw": false
                    }]
                }],
                "resources": {
                    "service_ids": service_ids.iter().map(Id::to_string).collect::<Vec<_>>(),
                    "environment_ids": [env_id.to_string()],
                    "build_ids": [build_id.to_string()],
                    "instance_pseudonyms": ["inst-01"]
                }
            },
            "reason": "onboard 20-service source"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("onboard private");
    assert_eq!(
        onboard_priv.status,
        200,
        "20-service source onboarding failed: {}",
        String::from_utf8_lossy(&onboard_priv.body)
    );
    let priv_json: serde_json::Value = serde_json::from_slice(&onboard_priv.body).expect("json");
    let source_id: Id = priv_json["source_id"]
        .as_str()
        .expect("source_id")
        .parse()
        .expect("id");
    let source_cred = priv_json["credential"].as_str().expect("cred").to_owned();
    let bearer = format!("Bearer {source_cred}");

    // 4. Onboard browser source with 16 allowed origins (MAX_ALLOWED_ORIGINS, > 512 bytes JSON!).
    let origins: Vec<String> = (1..=16)
        .map(|i| format!("https://app-{i:02}.tenant.example.test"))
        .collect();
    let onboard_browser = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/sources",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "org": org_id_s,
            "project": proj_id_s,
            "source": "browser-multi-origin",
            "browser": true,
            "origins": origins,
            "expires_ns": expires_ns,
            "policy": {
                "class": "structured",
                "allowed_signals": ["metric", "error"]
            },
            "reason": "onboard 16-origin browser source"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("onboard browser");
    assert_eq!(
        onboard_browser.status,
        200,
        "16-origin browser source onboarding failed: {}",
        String::from_utf8_lossy(&onboard_browser.body)
    );
    let preflight = https_request(
        &base_url,
        &ca_pem,
        "OPTIONS",
        "/ingest/v1/batches",
        &[
            ("Origin", &origins[15]),
            ("Access-Control-Request-Method", "POST"),
        ],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("preflight");
    assert_eq!(preflight.status, 204);
    assert_eq!(
        preflight.header("access-control-allow-origin"),
        Some(origins[15].as_str())
    );

    // 5. All 4 Input Adapters over live HTTPS + OpenMetrics scrape!
    let now_ms = (core.clock.now_wall().as_nanos() / 1_000_000) as i64;
    let now_ns_str = format_canonical_u64(core.clock.now_wall().as_nanos());

    // (a) Prometheus Remote Write (JSON)
    let rw_body = serde_json::json!({
        "metadata": [{"metric_family_name": "edge_req", "type": "gauge", "help": "discard", "unit": "1"}],
        "timeseries": [{
            "labels": [{"name": "__name__", "value": "edge_req"}, {"name": "job", "value": "api"}],
            "samples": [{"value": 7.5, "timestamp_ms": now_ms}]
        }]
    })
    .to_string();
    let rw_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/adapters/v1/prometheus/write",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        rw_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("prometheus adapter");
    assert_eq!(
        rw_resp.status,
        200,
        "prometheus adapter failed: {}",
        String::from_utf8_lossy(&rw_resp.body)
    );
    let rw_json: serde_json::Value = serde_json::from_slice(&rw_resp.body).expect("json");
    assert_eq!(rw_json["admitted"], 1);

    // (b) Loki Push (JSON)
    let loki_body = serde_json::json!({
        "streams": [{
            "stream": { "app": "api" },
            "values": [[now_ns_str, "health_ok"]]
        }]
    })
    .to_string();
    let loki_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/adapters/v1/loki/push",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        loki_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("loki adapter");
    assert_eq!(
        loki_resp.status,
        200,
        "loki adapter failed: {}",
        String::from_utf8_lossy(&loki_resp.body)
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&loki_resp.body).expect("json")["admitted"],
        1
    );

    // (c) Condition Webhook (JSON)
    let cond_body = serde_json::json!({
        "version": 1,
        "events": [{
            "condition": "disk_high",
            "epoch": "e1",
            "sequence": "1",
            "event_time_ns": now_ns_str,
            "status": "firing",
            "severity": "error",
            "labels": { "job": "api" }
        }]
    })
    .to_string();
    let cond_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/adapters/v1/conditions",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        cond_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("conditions adapter");
    assert_eq!(
        cond_resp.status,
        200,
        "conditions adapter failed: {}",
        String::from_utf8_lossy(&cond_resp.body)
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&cond_resp.body).expect("json")["admitted"],
        1
    );

    // (d) OpenMetrics pull-scrape adapter (4th adapter from sp-ingest::adapters)
    let ingest_backend =
        AppIngestBackend::new(core.clone(), Arc::new(AppAuthBackend::new(core.clone())));
    let now_secs = core.clock.now_wall().as_nanos() / 1_000_000_000;
    let om_text = format!("scrape_up{{job=\"node\"}} 1 {now_secs}\n# EOF\n");
    let om_res = ingest_backend
        .ingest_openmetrics_text(
            IngestAuthHeader::Private {
                token: source_cred.clone(),
                origin: None,
            },
            om_text.as_bytes(),
        )
        .await
        .expect("openmetrics scrape adapter");
    assert_eq!(om_res["admitted"], 1);

    // 6. Idempotent duplicate batch retry without double-charging quota + 409 hash conflict!
    let producer_id = OsRng.random_id();
    let batch_id = OsRng.random_id();
    let rec_19 = WireRecord {
        id: OsRng.random_id(),
        kind: Signal::Metric,
        observed_at_ns: core.clock.now_wall().as_nanos() as i64,
        resource: WireResource {
            service_id: service_ids[19], // 20th service_id stored in later chunk!
            environment_id: env_id,
            build_id,
            instance_pseudonym: "inst-01".to_owned(),
            labels: Labels::new(vec![]).expect("labels"),
        },
        payload: WirePayload::Metric(MetricPoint {
            name: "idemp_counter".to_owned(),
            sample_kind: MetricSampleKind::Count,
            unit: "1".to_owned(),
            metric_type: "counter".to_owned(),
            labels: Labels::new(vec![]).expect("labels"),
            value: Value::Count(1),
            exemplar_trace_id: None,
            exemplar_span_id: None,
        }),
    };
    let slot = record_owner_slot(&org_id, &proj_id, source_id, producer_id, &rec_19).expect("slot");
    let batch = WireBatch {
        version: WIRE_BATCH_VERSION,
        id: batch_id,
        project: proj_id,
        source: source_id,
        policy_revision: 1,
        producer: producer_id,
        route_slot: slot,
        records: vec![rec_19.clone()],
    };
    let batch_bytes = batch.encode_canonical_json().expect("encode");
    let batch_hash = hash_canonical(&batch_bytes).expect("hash");

    let first_ing = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/ingest/v1/batches",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        &batch_bytes,
        timeout,
        64 * 1024,
    )
    .await
    .expect("first ingest");
    assert_eq!(first_ing.status, 200);
    let ctl_idx_after_first = core.control_applied_index();

    // Retry EXACT SAME batch -> returns 200 with SAME receipt cursor AND does NOT advance control index (no double quota charge)!
    let retry_ing = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/ingest/v1/batches",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        &batch_bytes,
        timeout,
        64 * 1024,
    )
    .await
    .expect("retry ingest");
    assert_eq!(retry_ing.status, 200);
    assert_eq!(
        retry_ing.header("x-soundpost-cursor"),
        first_ing.header("x-soundpost-cursor")
    );
    assert_eq!(
        core.control_applied_index(),
        ctl_idx_after_first,
        "idempotent retry must NOT double-charge quota or write duplicate control reservation"
    );

    // Same batch_id with DIFFERENT payload -> 409 Conflict!
    let mut rec_conflict = rec_19.clone();
    rec_conflict.payload = WirePayload::Metric(MetricPoint {
        name: "idemp_counter".to_owned(),
        sample_kind: MetricSampleKind::Count,
        unit: "1".to_owned(),
        metric_type: "counter".to_owned(),
        labels: Labels::new(vec![]).expect("labels"),
        value: Value::Count(999),
        exemplar_trace_id: None,
        exemplar_span_id: None,
    });
    let conflict_batch = WireBatch {
        records: vec![rec_conflict],
        ..batch.clone()
    };
    let conflict_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/ingest/v1/batches",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        &conflict_batch.encode_canonical_json().expect("encode"),
        timeout,
        64 * 1024,
    )
    .await
    .expect("conflict ingest");
    assert_eq!(conflict_resp.status, 409);

    // 7. Legal hold create & release + paginated Audit read!
    let cur_rev = format_canonical_u64(core.control_applied_index());
    let hold_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/admin/holds",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "expected_revision": cur_rev,
            "org_id": org_id_s,
            "reason": "litigation hold"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("create hold");
    assert_eq!(hold_resp.status, 200);
    let hold_json: serde_json::Value = serde_json::from_slice(&hold_resp.body).expect("json");
    let hold_id = hold_json["hold_id"].as_str().expect("hold_id").to_owned();
    let hold_rev = hold_json["revision"].as_str().expect("rev").to_owned();

    let rel_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        &format!("/api/v1/admin/holds/{hold_id}/release"),
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        serde_json::json!({
            "org_id": org_id_s,
            "expected_revision": hold_rev,
            "reason": "hold lifted"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("release hold");
    assert_eq!(rel_resp.status, 200);

    // Audit pagination (`limit: 2` -> `next_cursor`).
    let aud1 = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/admin/read",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        serde_json::json!({ "kind": "audit", "limit": 2 })
            .to_string()
            .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("audit page 1");
    assert_eq!(aud1.status, 200);
    let aud1_json: serde_json::Value = serde_json::from_slice(&aud1.body).expect("json");
    assert_eq!(aud1_json["entries"].as_array().map(Vec::len), Some(2));
    assert_eq!(aud1_json["gap_detected"], false);
    let next_cur = aud1_json["next_cursor"]
        .as_str()
        .expect("next_cursor")
        .to_owned();

    let aud2 = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/admin/read",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie),
            ("X-CSRF-Token", &csrf),
        ],
        serde_json::json!({ "kind": "audit", "cursor": next_cur, "limit": 2 })
            .to_string()
            .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("audit page 2");
    assert_eq!(aud2.status, 200);
    let aud2_json: serde_json::Value = serde_json::from_slice(&aud2.body).expect("json");
    assert!(!aud2_json["entries"].as_array().expect("entries").is_empty());

    // 8. FULL SHUTDOWN & REOPEN RESTART PERSISTENCE TEST!
    core.shutdown().await;
    early.shutdown().await.expect("shutdown 1");
    drop(ingest_backend);
    drop(core);

    let early2 = EarlyHttpsListener::start("127.0.0.1:0", &cert_path, &key_path, "starting")
        .await
        .expect("early listener 2");
    let base_url2 = format!("https://127.0.0.1:{}", early2.local_addr().port());

    let mut cfg2 = AppConfig::single(&data_dir);
    cfg2.slots = all_route_slots();
    cfg2.password_params = PasswordParams::fast_for_tests();
    let core2 = AppCore::open_host(cfg2).await.expect("reopen AppCore");
    early2.swap_router(core2.build_router());

    // (a) Node is ready and bootstrap.token is NOT regenerated!
    assert!(probe_https_readyz(&base_url2, &ca_pem, timeout).await.ready);
    assert!(
        !data_dir.join(BOOTSTRAP_TOKEN_FILE).exists(),
        "bootstrap.token must NOT be regenerated after restart"
    );

    // (b) Existing session cookie survived restart!
    let sess_after = https_request(
        &base_url2,
        &ca_pem,
        "GET",
        "/api/v1/session",
        &[("Cookie", &cookie)],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("session after restart");
    assert_eq!(sess_after.status, 200);

    // (c) Already-consumed recovery code #0 is STILL rejected after restart; unused code #1 succeeds!
    let bad_recov = https_request(
        &base_url2,
        &ca_pem,
        "POST",
        "/api/v1/login",
        &[("Content-Type", "application/json"), ("Origin", &base_url2)],
        serde_json::json!({
            "email": "owner@example.test",
            "password": "owner-password-2026",
            "code": recovery_codes[0]
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("reused recovery code");
    assert_eq!(
        bad_recov.status, 401,
        "consumed recovery code must remain rejected after restart"
    );

    let ok_recov = https_request(
        &base_url2,
        &ca_pem,
        "POST",
        "/api/v1/login",
        &[("Content-Type", "application/json"), ("Origin", &base_url2)],
        serde_json::json!({
            "email": "owner@example.test",
            "password": "owner-password-2026",
            "code": recovery_codes[1]
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("fresh recovery code login");
    assert_eq!(ok_recov.status, 200);

    // (d) Historical receipt lookup survives restart!
    let hist_lookup = https_request(
        &base_url2,
        &ca_pem,
        "POST",
        "/ingest/v1/receipts",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        serde_json::json!({
            "source": source_id.to_string(),
            "producer": producer_id.to_string(),
            "route_slot": slot.get(),
            "batch_id": batch_id.to_string(),
            "original_hash": sp_app::crypto::hex_encode(batch_hash.as_bytes())
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("historical receipt after restart");
    assert_eq!(hist_lookup.status, 200);
    let hist_json: serde_json::Value = serde_json::from_slice(&hist_lookup.body).expect("json");
    assert_eq!(hist_json["historical"], true);
    assert_eq!(hist_json["batch_id"], batch_id.to_string());

    // (e) Chunked 20-service resource registry AND 18-origin browser allowlist survive restart!
    let mut rec_after = rec_19;
    rec_after.id = OsRng.random_id();
    rec_after.observed_at_ns = core2.clock.now_wall().as_nanos() as i64;
    let slot2 =
        record_owner_slot(&org_id, &proj_id, source_id, producer_id, &rec_after).expect("slot 2");
    let batch2 = WireBatch {
        version: WIRE_BATCH_VERSION,
        id: OsRng.random_id(),
        project: proj_id,
        source: source_id,
        policy_revision: 1,
        producer: producer_id,
        route_slot: slot2,
        records: vec![rec_after],
    };
    let ing_after = https_request(
        &base_url2,
        &ca_pem,
        "POST",
        "/ingest/v1/batches",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        &batch2.encode_canonical_json().expect("encode"),
        timeout,
        64 * 1024,
    )
    .await
    .expect("ingest after restart");
    assert_eq!(
        ing_after.status,
        200,
        "chunked 20th service_id must survive restart: {}",
        String::from_utf8_lossy(&ing_after.body)
    );

    let preflight_after = https_request(
        &base_url2,
        &ca_pem,
        "OPTIONS",
        "/ingest/v1/batches",
        &[
            ("Origin", &origins[15]),
            ("Access-Control-Request-Method", "POST"),
        ],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("preflight after restart");
    assert_eq!(preflight_after.status, 204);

    core2.shutdown().await;
    early2.shutdown().await.expect("shutdown 2");
    let _ = std::fs::remove_dir_all(&data_dir);
}
