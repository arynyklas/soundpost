// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! End-to-end live HTTPS single-mode (`D3-2`), full auth/control/ingest/SSE/UI journey,
//! and 3-voter mTLS distributed cluster + `membership.sock` integration tests.

#![forbid(unsafe_code)]

use core::time::Duration;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use rustls_pki_types::ServerName;
use sp_app::tls::build_tls13_client_config;
use sp_app::{
    AppConfig, AppCore, BOOTSTRAP_TOKEN_FILE, EarlyHttpsListener, MembershipSocketServer,
    MembershipStepRequest, OsRng, all_route_slots, ensure_local_tls,
    generate_ca_and_peer_certs_pem, https_request, membership_socket_path, prepare_private_dir,
    probe_https_readyz, query_membership_status, send_membership_step, write_cluster_seed,
    write_private_file,
};
use sp_auth::Permission;
use sp_auth::config::{ClusterMember, ClusterMembers, NodeConfig};
use sp_auth::password::PasswordParams;
use sp_control::command::{Body, CommandScope, Precondition};
use sp_ingest::{CapturePolicyEnvelope, PolicyBinding, TrustedPolicyKeys, record_owner_slot};
use sp_model::{
    BatchHash, Id, Labels, MetricPoint, MetricSampleKind, NormalizedBatch, Outcome, Payload,
    QuotaConsumption, Record, RouteSlot, Signal, Value, WIRE_BATCH_VERSION, WireBatch, WirePayload,
    WireRecord, WireResource, hash_canonical,
};
use sp_replica::net::PeerRole;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

fn unique_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("soundpost-app-{tag}-{}", OsRng.random_hex(8)));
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

fn decode_hex_32(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64, "expected 64 hex chars");
    let b = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("valid hex");
    }
    let _ = b;
    out
}

/// Reads the response headers and first SSE data/event chunk over a real TLS 1.3 connection.
async fn read_first_sse_chunk(
    addr: std::net::SocketAddr,
    ca_pem: &[u8],
    path_and_query: &str,
    cookie_header: &str,
    timeout: Duration,
) -> String {
    let client_cfg = build_tls13_client_config(ca_pem).expect("tls client config");
    let connector = TlsConnector::from(client_cfg);
    let server_name = ServerName::try_from("127.0.0.1".to_owned()).expect("server name");
    let host_header = format!("127.0.0.1:{}", addr.port());

    let fut = async move {
        let tcp = TcpStream::connect(addr).await.expect("tcp connect");
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .expect("tls connect");
        let req = format!(
            "GET {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nAccept: text/event-stream\r\nCookie: {cookie_header}\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes()).await.expect("write req");
        tls.flush().await.expect("flush req");

        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = tls.read(&mut tmp).await.expect("read sse");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            let text = String::from_utf8_lossy(&buf);
            if text.contains("event: row")
                || text.contains("event: watermark")
                || text.contains("event: heartbeat")
                || text.contains(": heartbeat")
            {
                break;
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    };

    tokio::time::timeout(timeout, fut)
        .await
        .expect("timed out waiting for live SSE frame")
}

// obligation: D3-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_mode_hosts_https_ingest_auth_control_live_sse_ui_and_phase45_seams() {
    let data_dir = unique_temp_dir("single-d3-2");
    prepare_private_dir(&data_dir, None).expect("prepare private dir");

    // 1. Auto-generate local TLS cert/key and start EarlyHttpsListener in startup_hold.
    let (cert_path, key_path, _generated) =
        ensure_local_tls(&data_dir, "127.0.0.1:0").expect("ensure local tls");
    let ca_pem = std::fs::read(&cert_path).expect("read server.crt");

    let early = EarlyHttpsListener::start("127.0.0.1:0", &cert_path, &key_path, "startup_hold")
        .await
        .expect("start early listener");
    let addr = early.local_addr();
    let base_url = format!("https://127.0.0.1:{}", addr.port());
    let timeout = Duration::from_secs(10);

    // Early /readyz MUST return 503 with startup_hold before storage opens.
    let hold_resp = https_request(
        &base_url,
        &ca_pem,
        "GET",
        "/readyz",
        &[],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("early readyz");
    assert_eq!(hold_resp.status, 503);
    let hold_json: serde_json::Value = serde_json::from_slice(&hold_resp.body).expect("json");
    assert_eq!(hold_json["ready"], false);
    assert_eq!(hold_json["reason"], "startup_hold");

    early.set_reason("starting");
    let starting_resp = https_request(
        &base_url,
        &ca_pem,
        "GET",
        "/readyz",
        &[],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("starting readyz");
    assert_eq!(starting_resp.status, 503);
    let starting_json: serde_json::Value =
        serde_json::from_slice(&starting_resp.body).expect("json");
    assert_eq!(starting_json["reason"], "starting");

    // 2. Open real AppCore in single mode (all 64 1-voter slots, PR-6) and atomically swap router.
    let mut cfg = AppConfig::single(&data_dir);
    cfg.slots = all_route_slots();
    cfg.password_params = PasswordParams::fast_for_tests();
    let core = AppCore::open_host(cfg).await.expect("open single AppCore");
    early.swap_router(core.build_router());

    // 3. Verify /readyz is now 200 ready and bootstrap.token exists with mode 0600.
    let readyz = probe_https_readyz(&base_url, &ca_pem, timeout).await;
    assert!(readyz.ready, "single-mode node must report ready");

    let boot_token_path = data_dir.join(BOOTSTRAP_TOKEN_FILE);
    assert!(
        boot_token_path.exists(),
        "fresh single-mode node must write bootstrap.token"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&boot_token_path)
            .expect("stat bootstrap.token")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "bootstrap.token must be mode 0600");
    }
    let boot_token = std::fs::read_to_string(&boot_token_path)
        .expect("read bootstrap.token")
        .trim()
        .to_owned();
    assert!(!boot_token.is_empty());

    // 4. Bootstrap instance admin using Go PascalCase fields (UI + h.sh wire compatibility!).
    let boot_body = serde_json::json!({
        "Token": boot_token,
        "Email": "admin@example.test",
        "Password": "super-secret-password-2026"
    })
    .to_string();
    let boot_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/bootstrap",
        &[("Content-Type", "application/json"), ("Origin", &base_url)],
        boot_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("bootstrap");
    assert_eq!(
        boot_resp.status,
        200,
        "bootstrap failed: {}",
        String::from_utf8_lossy(&boot_resp.body)
    );
    assert!(
        !boot_token_path.exists(),
        "bootstrap.token must be deleted once consumed"
    );
    let boot_json: serde_json::Value = serde_json::from_slice(&boot_resp.body).expect("json");
    assert_eq!(boot_json["csrf"], boot_json["csrf_token"]);
    assert_eq!(boot_json["user"], boot_json["user_id"]);
    assert!(boot_json["expires"].as_str().is_some_and(|s| !s.is_empty()));
    let admin_user_id = boot_json["user_id"].as_str().expect("user_id").to_owned();
    let boot_csrf = boot_json["csrf_token"].as_str().expect("csrf");
    assert!(!boot_csrf.is_empty());
    let mut cookie = extract_session_cookie(boot_resp.headers_all("set-cookie"));
    let mut csrf: String;

    // 5. GET /api/v1/session -> 200.
    let cookie_hdr = format!("__Host-soundpost={cookie}");
    let sess_resp = https_request(
        &base_url,
        &ca_pem,
        "GET",
        "/api/v1/session",
        &[("Cookie", &cookie_hdr)],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("get session");
    assert_eq!(sess_resp.status, 200);

    // 6. POST /api/v1/login (PascalCase + empty Code) -> 200.
    let login_body = serde_json::json!({
        "Email": "admin@example.test",
        "Password": "super-secret-password-2026",
        "Code": ""
    })
    .to_string();
    let login_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/login",
        &[("Content-Type", "application/json"), ("Origin", &base_url)],
        login_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("login");
    assert_eq!(login_resp.status, 200);
    let login_json: serde_json::Value = serde_json::from_slice(&login_resp.body).expect("json");
    cookie = extract_session_cookie(login_resp.headers_all("set-cookie"));
    csrf = login_json["csrf"].as_str().expect("csrf").to_owned();

    // 7. POST /api/v1/reauthenticate (PascalCase + empty Code) -> 200 rotated session.
    let cookie_hdr = format!("__Host-soundpost={cookie}");
    let reauth_body = serde_json::json!({
        "Password": "super-secret-password-2026",
        "Code": ""
    })
    .to_string();
    let reauth_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/reauthenticate",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie_hdr),
            ("X-CSRF-Token", &csrf),
        ],
        reauth_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("reauthenticate");
    assert_eq!(
        reauth_resp.status,
        200,
        "reauth failed: {}",
        String::from_utf8_lossy(&reauth_resp.body)
    );
    let reauth_json: serde_json::Value = serde_json::from_slice(&reauth_resp.body).expect("json");
    cookie = extract_session_cookie(reauth_resp.headers_all("set-cookie"));
    csrf = reauth_json["csrf"].as_str().expect("csrf").to_owned();
    let cookie_hdr = format!("__Host-soundpost={cookie}");

    // 8. Admin read (`kind: "organizations"` UI alias) -> 200 with revision.
    let read_orgs_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/admin/read",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie_hdr),
            ("X-CSRF-Token", &csrf),
        ],
        br#"{"kind":"organizations"}"#,
        timeout,
        64 * 1024,
    )
    .await
    .expect("admin read orgs");
    assert_eq!(read_orgs_resp.status, 200);
    let read_orgs_json: serde_json::Value =
        serde_json::from_slice(&read_orgs_resp.body).expect("json");
    assert!(read_orgs_json["organizations"].is_array());
    assert!(read_orgs_json["orgs"].is_array());
    let rev0 = read_orgs_json["revision"]
        .as_str()
        .expect("revision")
        .to_owned();

    // 9. Admin commands: create_org -> stale expected_revision 409 -> create_project -> add_member -> grant_permission.
    let create_org_body = serde_json::json!({
        "command_id": OsRng.random_id().to_string(),
        "expected_revision": rev0,
        "kind": "create_org",
        "payload": { "name": "Acme Observability" },
        "reason": "initial org"
    })
    .to_string();
    let create_org_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/admin/commands",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie_hdr),
            ("X-CSRF-Token", &csrf),
        ],
        create_org_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("create org");
    assert_eq!(
        create_org_resp.status,
        200,
        "create_org failed: {}",
        String::from_utf8_lossy(&create_org_resp.body)
    );
    let create_org_json: serde_json::Value =
        serde_json::from_slice(&create_org_resp.body).expect("json");
    let org_id_str = create_org_json["affected_ids"][0]
        .as_str()
        .expect("org_id")
        .to_owned();
    let org_id: Id = org_id_str.parse().expect("org id");
    let rev1 = create_org_json["revision"]
        .as_str()
        .expect("rev1")
        .to_owned();

    // Stale precondition (`O56-1`) -> 409 Conflict.
    let stale_proj_body = serde_json::json!({
        "command_id": OsRng.random_id().to_string(),
        "expected_revision": "0",
        "org_id": org_id_str,
        "kind": "create_project",
        "payload": { "name": "Stale" },
        "reason": "stale check"
    })
    .to_string();
    let stale_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/admin/commands",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie_hdr),
            ("X-CSRF-Token", &csrf),
        ],
        stale_proj_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("stale create project");
    assert_eq!(
        stale_resp.status, 409,
        "stale expected_revision must be 409"
    );

    // Valid create_project.
    let create_proj_body = serde_json::json!({
        "command_id": OsRng.random_id().to_string(),
        "expected_revision": rev1,
        "org_id": org_id_str,
        "kind": "create_project",
        "payload": { "name": "Payments" },
        "reason": "create project"
    })
    .to_string();
    let create_proj_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/admin/commands",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie_hdr),
            ("X-CSRF-Token", &csrf),
        ],
        create_proj_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("create project");
    assert_eq!(create_proj_resp.status, 200);
    let create_proj_json: serde_json::Value =
        serde_json::from_slice(&create_proj_resp.body).expect("json");
    let project_id_str = create_proj_json["affected_ids"][0]
        .as_str()
        .expect("project_id")
        .to_owned();
    let project_id: Id = project_id_str.parse().expect("project id");
    let rev2 = create_proj_json["revision"]
        .as_str()
        .expect("rev2")
        .to_owned();

    // Add admin user as org member/admin and grant telemetry.read on the project.
    let add_member_body = serde_json::json!({
        "command_id": OsRng.random_id().to_string(),
        "expected_revision": rev2,
        "org_id": org_id_str,
        "kind": "add_member",
        "payload": { "user_id": admin_user_id, "org_admin": true },
        "reason": "org membership"
    })
    .to_string();
    let add_member_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/admin/commands",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie_hdr),
            ("X-CSRF-Token", &csrf),
        ],
        add_member_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("add member");
    assert_eq!(add_member_resp.status, 200);
    let rev3 = serde_json::from_slice::<serde_json::Value>(&add_member_resp.body)
        .expect("json")["revision"]
        .as_str()
        .expect("rev3")
        .to_owned();

    let grant_body = serde_json::json!({
        "command_id": OsRng.random_id().to_string(),
        "expected_revision": rev3,
        "org_id": org_id_str,
        "kind": "grant_permission",
        "payload": {
            "project_id": project_id_str,
            "principal": admin_user_id,
            "permissions": ["telemetry.read"]
        },
        "reason": "read telemetry"
    })
    .to_string();
    let grant_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/admin/commands",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie_hdr),
            ("X-CSRF-Token", &csrf),
        ],
        grant_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("grant permission");
    assert_eq!(grant_resp.status, 200);

    // 10. Onboard private source with registered resource identity.
    let service_id = OsRng.random_id();
    let env_id = OsRng.random_id();
    let build_id = OsRng.random_id();
    let inst_pseudo = "svc-payments-01".to_owned();
    let expires_ns = core
        .clock
        .now_wall()
        .as_nanos()
        .saturating_add(86_400_000_000_000);
    let onboard_body = serde_json::json!({
        "command_id": OsRng.random_id().to_string(),
        "org": org_id_str,
        "project": project_id_str,
        "source": "payments-svc",
        "browser": false,
        "origins": [],
        "expires_ns": sp_model::format_canonical_u64(expires_ns),
        "policy": {
            "class": "structured",
            "allowed_signals": ["metric", "log", "span", "error", "condition"],
            "resources": {
                "service_ids": [service_id.to_string()],
                "environment_ids": [env_id.to_string()],
                "build_ids": [build_id.to_string()],
                "instance_pseudonyms": [inst_pseudo]
            }
        },
        "reason": "onboard payments source"
    })
    .to_string();
    let onboard_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/sources",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie_hdr),
            ("X-CSRF-Token", &csrf),
        ],
        onboard_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("onboard source");
    assert_eq!(
        onboard_resp.status,
        200,
        "onboard failed: {}",
        String::from_utf8_lossy(&onboard_resp.body)
    );
    let onboard_json: serde_json::Value = serde_json::from_slice(&onboard_resp.body).expect("json");
    let source_id_str = onboard_json["source_id"].as_str().expect("source_id");
    let source_id: Id = source_id_str.parse().expect("source id");
    let source_cred = onboard_json["credential"].as_str().expect("credential");
    assert!(source_cred.starts_with("sp_src_"));
    let key_id = onboard_json["key_id"].as_str().expect("key_id");
    let pubkey_bytes = decode_hex_32(onboard_json["public_key_hex"].as_str().expect("pubkey"));
    let bearer_hdr = format!("Bearer {source_cred}");

    // 11. POST /ingest/v1/source -> verify Ed25519 signed capture policy envelope (`C09-2`).
    let policy_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/ingest/v1/source",
        &[("Authorization", &bearer_hdr)],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("ingest source policy");
    assert_eq!(policy_resp.status, 200);
    let policy_json: serde_json::Value = serde_json::from_slice(&policy_resp.body).expect("json");
    let env_bytes = serde_json::to_vec(&policy_json["policy"]).expect("policy bytes");
    let envelope = CapturePolicyEnvelope::decode_json(&env_bytes).expect("decode policy envelope");
    let mut trusted = TrustedPolicyKeys::new();
    trusted
        .insert(key_id, pubkey_bytes)
        .expect("insert pinned policy key");
    let verified_policy = envelope
        .verify(
            &trusted,
            &PolicyBinding {
                org: org_id,
                project: project_id,
                source: source_id,
                min_revision: None,
            },
            core.clock.as_ref(),
        )
        .expect("Ed25519 capture policy signature must verify");
    assert!(verified_policy.logs);
    assert!(!verified_policy.bodies);

    // 12. POST /ingest/v1/batches -> durable commit to 1-voter Raft data slot + receipt headers!
    let producer_id = OsRng.random_id();
    let batch_id = OsRng.random_id();
    let observed_ns = core.clock.now_wall().as_nanos();
    let metric_rec = WireRecord {
        id: OsRng.random_id(),
        kind: Signal::Metric,
        observed_at_ns: observed_ns as i64,
        resource: WireResource {
            service_id,
            environment_id: env_id,
            build_id,
            instance_pseudonym: "svc-payments-01".to_owned(),
            labels: Labels::new(vec![]).expect("labels"),
        },
        payload: WirePayload::Metric(MetricPoint {
            name: "payments_requests_total".to_owned(),
            sample_kind: MetricSampleKind::Count,
            unit: "1".to_owned(),
            metric_type: "counter".to_owned(),
            labels: Labels::new(vec![]).expect("labels"),
            value: Value::Count(42),
            exemplar_trace_id: None,
            exemplar_span_id: None,
        }),
    };
    let slot = record_owner_slot(&org_id, &project_id, source_id, producer_id, &metric_rec)
        .expect("owner slot");
    let batch = WireBatch {
        version: WIRE_BATCH_VERSION,
        id: batch_id,
        project: project_id,
        source: source_id,
        policy_revision: verified_policy.revision,
        producer: producer_id,
        route_slot: slot,
        records: vec![metric_rec.clone()],
    };
    let batch_bytes = batch.encode_canonical_json().expect("encode batch");
    let batch_hash = hash_canonical(&batch_bytes).expect("canonical hash");

    let ingest_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/ingest/v1/batches",
        &[
            ("Authorization", &bearer_hdr),
            ("Content-Type", "application/json"),
        ],
        &batch_bytes,
        timeout,
        64 * 1024,
    )
    .await
    .expect("ingest batch");
    assert_eq!(
        ingest_resp.status,
        200,
        "ingest failed: {}",
        String::from_utf8_lossy(&ingest_resp.body)
    );
    assert_eq!(
        ingest_resp.header("x-soundpost-receipt"),
        Some(batch_id.to_string().as_str())
    );
    assert!(ingest_resp.header("x-soundpost-cursor").is_some());
    let receipt_json: serde_json::Value = serde_json::from_slice(&ingest_resp.body).expect("json");
    assert_eq!(receipt_json["batch_id"], batch_id.to_string());

    // Mixed-slot batch (wrong declared slot) -> terminal 422!
    let wrong_slot = RouteSlot::new((slot.get() + 1) % 64).expect("wrong slot");
    let mixed_batch = WireBatch {
        version: WIRE_BATCH_VERSION,
        id: OsRng.random_id(),
        project: project_id,
        source: source_id,
        policy_revision: verified_policy.revision,
        producer: producer_id,
        route_slot: wrong_slot,
        records: vec![metric_rec],
    };
    let mixed_bytes = mixed_batch.encode_canonical_json().expect("encode mixed");
    let mixed_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/ingest/v1/batches",
        &[
            ("Authorization", &bearer_hdr),
            ("Content-Type", "application/json"),
        ],
        &mixed_bytes,
        timeout,
        64 * 1024,
    )
    .await
    .expect("mixed slot batch");
    assert_eq!(mixed_resp.status, 422);

    // 13. POST /ingest/v1/receipts -> 200 with historical: true; mismatched hash -> 409!
    let lookup_body = serde_json::json!({
        "source": source_id.to_string(),
        "producer": producer_id.to_string(),
        "route_slot": slot.get(),
        "batch_id": batch_id.to_string(),
        "original_hash": sp_app::crypto::hex_encode(batch_hash.as_bytes())
    })
    .to_string();
    let lookup_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/ingest/v1/receipts",
        &[
            ("Authorization", &bearer_hdr),
            ("Content-Type", "application/json"),
        ],
        lookup_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("receipt lookup");
    assert_eq!(lookup_resp.status, 200);
    let lookup_json: serde_json::Value = serde_json::from_slice(&lookup_resp.body).expect("json");
    assert_eq!(lookup_json["historical"], true);
    assert_eq!(lookup_json["batch_id"], batch_id.to_string());

    let bad_hash = sp_app::crypto::hex_encode(BatchHash::from_stored([0xabu8; 32]).as_bytes());
    let conflict_lookup = serde_json::json!({
        "source": source_id.to_string(),
        "producer": producer_id.to_string(),
        "route_slot": slot.get(),
        "batch_id": batch_id.to_string(),
        "original_hash": bad_hash
    })
    .to_string();
    let conflict_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/ingest/v1/receipts",
        &[
            ("Authorization", &bearer_hdr),
            ("Content-Type", "application/json"),
        ],
        conflict_lookup.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("conflict receipt lookup");
    assert_eq!(conflict_resp.status, 409);

    // 14. Live SSE ticket + real TLS 1.3 SSE stream over Engine/ReplicatedNode subscription!
    let ticket_body = serde_json::json!({
        "org": org_id_str,
        "projects": [project_id_str],
        "signal": "metric"
    })
    .to_string();
    let ticket_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/live-tickets",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie_hdr),
            ("X-CSRF-Token", &csrf),
        ],
        ticket_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("live ticket");
    assert_eq!(
        ticket_resp.status,
        200,
        "live ticket failed: {}",
        String::from_utf8_lossy(&ticket_resp.body)
    );
    let ticket_id =
        serde_json::from_slice::<serde_json::Value>(&ticket_resp.body).expect("json")["ticket"]
            .as_str()
            .expect("ticket")
            .to_owned();

    let sse_raw = read_first_sse_chunk(
        addr,
        &ca_pem,
        &format!("/api/v1/live?ticket={ticket_id}"),
        &cookie_hdr,
        Duration::from_secs(8),
    )
    .await;
    assert!(
        sse_raw.contains("200 OK") && sse_raw.to_ascii_lowercase().contains("text/event-stream"),
        "expected 200 text/event-stream SSE response, got: {sse_raw}"
    );
    assert!(
        sse_raw.contains("event: row")
            || sse_raw.contains("event: watermark")
            || sse_raw.contains("event: heartbeat")
            || sse_raw.contains(": heartbeat"),
        "expected real SSE frame, got: {sse_raw}"
    );

    // 15. Embedded UI routes & strict CSP (`D3-2`).
    for ui_path in ["/", "/incidents", "/THIRD-PARTY-NOTICES.txt"] {
        let resp = https_request(
            &base_url,
            &ca_pem,
            "GET",
            ui_path,
            &[],
            &[],
            timeout,
            128 * 1024,
        )
        .await
        .expect("ui route");
        assert_eq!(resp.status, 200, "UI path {ui_path} must return 200");
        assert!(
            resp.header("content-security-policy").is_some(),
            "UI path {ui_path} must carry CSP header"
        );
    }
    let not_found_ui = https_request(
        &base_url,
        &ca_pem,
        "GET",
        "/not-a-valid-ui-route",
        &[],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("unknown ui route");
    assert_eq!(not_found_ui.status, 404);

    // 16. Mounted Phase 4 (`/api/v1/query`, `/api/v1/rules`) and Phase 5 (`/api/v1/investigate`)
    //     routes execute end-to-end over real HTTPS with live storage + control state (`R-48`).
    for (seam_path, seam_body) in [
        (
            "/api/v1/query",
            serde_json::json!({
                "org": org_id_str,
                "projects": [project_id_str],
                "language": "promql",
                "profile": "promql-prometheus-3.1.0",
                "feature_set": "promql-prometheus-3.1.0/semantic-sha256-1def724ec80987ebd117b52fbf8500c735f913efd1d1e16a7623f01699cc76a8",
                "expression": "up",
                "evaluation": { "instant": true, "time": "1730000000000000000", "start": "0", "end": "0", "step": "0" }
            })
            .to_string(),
        ),
        (
            "/api/v1/rules",
            serde_json::json!({
                "org": org_id_str,
                "project_id": project_id_str,
                "operation": "list"
            })
            .to_string(),
        ),
    ] {
        let seam_resp = https_request(
            &base_url,
            &ca_pem,
            "POST",
            seam_path,
            &[
                ("Content-Type", "application/json"),
                ("Origin", &base_url),
                ("Cookie", &cookie_hdr),
                ("X-CSRF-Token", &csrf),
            ],
            seam_body.as_bytes(),
            timeout,
            64 * 1024,
        )
        .await
        .expect("mounted phase 4 request");
        assert_eq!(
            seam_resp.status,
            200,
            "Mounted Phase 4 {seam_path} must return 200, got {} ({})",
            seam_resp.status,
            String::from_utf8_lossy(&seam_resp.body)
        );
    }
    let inv_body = serde_json::json!({
        "org": org_id_str,
        "projects": [project_id_str],
        "kind": "incident"
    })
    .to_string();
    let inv_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/investigate",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie_hdr),
            ("X-CSRF-Token", &csrf),
        ],
        inv_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("investigate request");
    assert_eq!(
        inv_resp.status,
        200,
        "Mounted Phase 5 /api/v1/investigate must return 200, got {} ({})",
        inv_resp.status,
        String::from_utf8_lossy(&inv_resp.body)
    );
    let inv_json: serde_json::Value = serde_json::from_slice(&inv_resp.body).expect("inv json");
    assert_eq!(inv_json["completeness"], "complete");

    // 17. Internal per-org worker principal (`O1-1`): org-scoped read works, InstanceAdmin refused.
    assert!(
        core.authorize_internal_worker(org_id, project_id, Permission::TelemetryRead)
            .is_ok()
    );
    assert!(
        core.authorize_internal_worker(org_id, project_id, Permission::InstanceAdmin)
            .is_err()
    );

    // 18. Source revocation -> subsequent /ingest/v1/batches returns content-free 403 (`R-47`).
    let revoke_body = serde_json::json!({
        "source": source_id_str,
        "reason": "compromised credential"
    })
    .to_string();
    let revoke_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/sources/revoke",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &cookie_hdr),
            ("X-CSRF-Token", &csrf),
        ],
        revoke_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("revoke source");
    assert_eq!(revoke_resp.status, 202);

    let after_revoke = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/ingest/v1/batches",
        &[
            ("Authorization", &bearer_hdr),
            ("Content-Type", "application/json"),
        ],
        &batch_bytes,
        timeout,
        64 * 1024,
    )
    .await
    .expect("ingest after revoke");
    assert_eq!(after_revoke.status, 403);
    let revoke_body_str = String::from_utf8_lossy(&after_revoke.body);
    let revoke_err: serde_json::Value =
        serde_json::from_slice(&after_revoke.body).expect("R-47 fault envelope json");
    assert_eq!(revoke_err["code"], "forbidden");
    assert_eq!(revoke_err["detail"], "forbidden");
    assert_eq!(revoke_err["retryable"], false);
    assert!(
        !revoke_body_str.contains(source_id_str)
            && !revoke_body_str.contains(source_cred)
            && !revoke_body_str.to_ascii_lowercase().contains("revoke"),
        "revoked ingest 403 must be content-free (R-47): {revoke_body_str}"
    );

    // 19. Logout -> subsequent GET /api/v1/session returns 401.
    let logout_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/api/v1/logout",
        &[
            ("Origin", &base_url),
            ("Cookie", &cookie_hdr),
            ("X-CSRF-Token", &csrf),
        ],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("logout");
    assert_eq!(logout_resp.status, 200);

    let post_logout = https_request(
        &base_url,
        &ca_pem,
        "GET",
        "/api/v1/session",
        &[("Cookie", &cookie_hdr)],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("session after logout");
    assert_eq!(post_logout.status, 401);

    // Clean shutdown.
    core.shutdown().await;
    early.shutdown().await.expect("shutdown listener");
    let _ = std::fs::remove_dir_all(&data_dir);
}

fn pick_ephemeral_ports(count: usize) -> Vec<u16> {
    let mut listeners = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        ports.push(l.local_addr().expect("local addr").port());
        listeners.push(l);
    }
    drop(listeners);
    ports
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn distributed_three_voter_cluster_mtls_and_membership_socket() {
    let root_dir = unique_temp_dir("cluster-3voter");
    let pki_dir = root_dir.join("pki");
    std::fs::create_dir_all(&pki_dir).expect("pki dir");

    let (ca_pem, leaves) = generate_ca_and_peer_certs_pem(
        "cluster-e2e",
        &[
            (1, PeerRole::Peer),
            (2, PeerRole::Peer),
            (3, PeerRole::Peer),
        ],
    )
    .expect("generate peer PKI");
    let ca_path = pki_dir.join("ca.crt");
    write_private_file(&ca_path, &ca_pem, 0o644).expect("write ca.crt");

    let seed_path = root_dir.join("cluster.seed");
    let _seed = write_cluster_seed(&seed_path).expect("write cluster seed");

    let ports = pick_ephemeral_ports(3);
    let member_nodes: Vec<ClusterMember> = (1..=3u64)
        .zip(ports.iter().copied())
        .map(|(id, port)| ClusterMember {
            id,
            address: format!("https://127.0.0.1:{port}"),
            node_identity: format!("node-{id}"),
            failure_domain: format!("zone-{id}"),
            learner: false,
        })
        .collect();
    let members = ClusterMembers {
        revision: 1,
        nodes: member_nodes,
    };

    let mut nodes: Vec<(u64, PathBuf, Arc<AppCore<_>>)> = Vec::new();
    for ((node_id, cert_pem, key_pem), port) in leaves.into_iter().zip(ports.into_iter()) {
        let node_dir = root_dir.join(format!("node-{node_id}"));
        prepare_private_dir(&node_dir, None).expect("prepare node dir");
        let cert_path = node_dir.join("peer.crt");
        let key_path = node_dir.join("peer.key");
        write_private_file(&cert_path, &cert_pem, 0o644).expect("write peer.crt");
        write_private_file(&key_path, &key_pem, 0o600).expect("write peer.key");

        let node_cfg = NodeConfig {
            node_id,
            peer_listen: format!("127.0.0.1:{port}"),
            certificate: cert_path.display().to_string(),
            private_key: key_path.display().to_string(),
            ca: ca_path.display().to_string(),
            seed: seed_path.display().to_string(),
            members: members.clone(),
            initial_leader: 1,
        };
        let mut app_cfg = AppConfig::distributed(&node_dir, node_cfg);
        app_cfg.slots = vec![
            RouteSlot::new(0).expect("slot 0"),
            RouteSlot::new(1).expect("slot 1"),
        ];
        app_cfg.password_params = PasswordParams::fast_for_tests();
        let core = AppCore::open_host(app_cfg)
            .await
            .expect("open distributed node");
        nodes.push((node_id, node_dir, core));
    }

    // Wait up to 15s for 3-voter mTLS leader election on slot 0.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let leader_idx = loop {
        let mut found = None;
        for (idx, (_id, _dir, core)) in nodes.iter().enumerate() {
            if let Ok(status) = core.membership_status().await
                && let Some(g0) = status.groups.iter().find(|g| g.slot == 0)
                && g0.is_leader
                && g0.voters == vec![1, 2, 3]
            {
                found = Some(idx);
                break;
            }
        }
        if let Some(i) = found {
            break i;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "3-voter mTLS cluster did not elect a leader on slot 0 in time"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    let (leader_id, leader_dir, leader_core) = (
        nodes[leader_idx].0,
        nodes[leader_idx].1.clone(),
        nodes[leader_idx].2.clone(),
    );

    // 1. Mount mode-0600 `<data-dir>/membership.sock` on the leader and query status over Unix socket.
    let sock_srv =
        MembershipSocketServer::start(leader_core.clone()).expect("start membership.sock");
    let sock_path = membership_socket_path(&leader_dir);
    assert!(sock_path.exists(), "membership.sock must exist");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&sock_path)
            .expect("stat membership.sock")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "membership.sock must be mode 0600");
    }

    let status = query_membership_status(&leader_dir)
        .await
        .expect("query membership status");
    assert_eq!(status.mode, "distributed");
    assert_eq!(status.node_id, leader_id);
    let g0 = status
        .groups
        .iter()
        .find(|g| g.slot == 0)
        .expect("slot 0 status");
    assert!(g0.is_leader);
    assert_eq!(g0.voters, vec![1, 2, 3]);

    // 2. Propose a real NormalizedBatch to slot 0 on the 3-voter mTLS leader and verify durable quorum ACK!
    let org_id = OsRng.random_id();
    let project_id = OsRng.random_id();
    let source_id = OsRng.random_id();
    let producer_id = OsRng.random_id();
    let actor_id = OsRng.random_id();
    leader_core
        .commit_control_command(
            CommandScope::InstanceAdmin,
            Precondition::None,
            Body::UpsertOrg {
                org: org_id,
                name: "Cluster Org".to_owned(),
                enabled: true,
                actor: actor_id,
                audit_id: OsRng.random_id(),
                request_id: OsRng.random_id(),
                reason: "cluster test".to_owned(),
            },
        )
        .expect("upsert org");
    leader_core
        .commit_control_command(
            CommandScope::OrgScoped { org: org_id },
            Precondition::None,
            Body::UpsertProject {
                org: org_id,
                project: project_id,
                name: "Cluster Project".to_owned(),
                enabled: true,
                actor: actor_id,
                audit_id: OsRng.random_id(),
                request_id: OsRng.random_id(),
                reason: "cluster test".to_owned(),
            },
        )
        .expect("upsert project");

    // Pick an owner_key that hashes deterministically to slot 0!
    let slot0 = RouteSlot::new(0).expect("slot 0");
    let mut owner_key = Vec::new();
    for k in 0..10_000u32 {
        let candidate = format!("cluster-series-{k}").into_bytes();
        if RouteSlot::owner(&org_id, &project_id, Signal::Metric, &candidate) == slot0 {
            owner_key = candidate;
            break;
        }
    }
    assert!(!owner_key.is_empty(), "found owner key for slot 0");

    let scope = {
        let auth = leader_core.auth.lock().expect("auth lock");
        auth.authorize_source_ingest(org_id, project_id, source_id, leader_core.clock.as_ref())
            .expect("source ingest scope")
    };
    let now_ns = leader_core.clock.now_wall().as_nanos();
    let batch_id = OsRng.random_id();
    let admitted_bytes = (owner_key.len() + 16) as u64;
    let batch = NormalizedBatch {
        org: org_id,
        project: project_id,
        source: source_id,
        producer: producer_id,
        slot: slot0,
        batch: batch_id,
        hash: BatchHash::from_stored(sp_model::sha256(b"cluster-batch-1")),
        policy_epoch: scope.policy_epoch().get(),
        policy_hash: sp_model::sha256(b"policy-1"),
        source_class: sp_model::SourceClass::Structured.code(),
        admitted_ns: now_ns,
        dedup_until_ns: now_ns.saturating_add(7 * 86_400_000_000_000),
        consumption: QuotaConsumption {
            reservation_id: OsRng.random_id(),
            admitted_bytes,
            new_series_count: 1,
        },
        records: vec![Record {
            kind: Signal::Metric,
            owner_key,
            time_ns: now_ns as i64,
            admitted_ns: now_ns,
            retain_until_ns: now_ns.saturating_add(30 * 86_400_000_000_000),
            payload: Payload::Sample(Value::Count(99)),
        }],
    };
    let required_ctl_idx = leader_core.control_applied_index();
    let outcome = leader_core
        .propose_batch_durable(slot0, scope, batch, required_ctl_idx)
        .await;
    match outcome {
        Outcome::Applied(receipt) => {
            assert_eq!(receipt.batch_id, batch_id);
            assert!(receipt.cursor.index >= 1);
        }
        other => panic!("expected durable 3-voter quorum Applied receipt, got {other:?}"),
    }

    // 3. Membership mutations over `membership.sock` (`D7.2-9`):
    //    add-learner(4) succeeds; replace(old=3, new=4) BEFORE learner 4 catches up MUST refuse!
    let add_out = send_membership_step(
        &leader_dir,
        &MembershipStepRequest {
            action: "add-learner".to_owned(),
            slot: Some(0),
            learner_id: Some(4),
            old_voter: None,
            peer_address: None,
            incarnation: Some(1),
            node_of: BTreeMap::new(),
        },
    )
    .await
    .expect("add-learner over membership.sock");
    assert!(add_out.ok);
    let learner_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let st = query_membership_status(&leader_dir)
            .await
            .expect("poll membership status");
        if st
            .groups
            .iter()
            .find(|g| g.slot == 0)
            .is_some_and(|g| g.learners.contains(&4))
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < learner_deadline,
            "learner 4 did not commit into slot 0 membership in time"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let replace_res = send_membership_step(
        &leader_dir,
        &MembershipStepRequest {
            action: "replace".to_owned(),
            slot: Some(0),
            learner_id: Some(4),
            old_voter: Some(3),
            peer_address: None,
            incarnation: None,
            node_of: BTreeMap::from([(1, 1), (2, 2), (3, 3), (4, 4)]),
        },
    )
    .await;
    assert!(
        replace_res.is_err(),
        "replacing a voter with an uncaught-up learner must be refused (D7.2-9)"
    );

    sock_srv.shutdown().await;
    for (_, _, core) in nodes {
        core.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&root_dir);
}
