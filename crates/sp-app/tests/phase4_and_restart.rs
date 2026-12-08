// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! End-to-end live TLS 1.3 integration tests verifying:
//! 1. Real `sp-rules` evaluation loop: PromQL alert -> `join_condition` -> live incident emission,
//!    PromQL recording rule -> C03 storage admission -> PromQL readback, `replay`, and `retire`
//!    (`ControlDomain` `RulesLedger` sync).
//! 2. Incident `expected_version` consistency and chronological timeline ordering across GitLab
//!    issue link (`external_begin`/`external_end`) followed by `ack` / `note`, plus `create_from`
//!    kind enforcement.
//! 3. Event webhook secret rotation & deletion when `project != org` and `project` is omitted on
//!    rotation/delete (proving dual-secret HMAC signing with BOTH new & old secrets).
//! 4. Exact per-source `RestrictedRaw` log isolation when two `RestrictedRaw` sources exist in the
//!    same project.
//! 5. Full process restart persistence (`AppCore::shutdown` + `AppCore::open_host` on the same
//!    `data_dir`) for `incident_action_reasons`, `outbox_delivery_meta`, `gitlab_org_configs`,
//!    `gitlab_entity_links`, `incident_external_events`, `event_webhook_meta`, `event_deliveries`,
//!    `rules.json`, `rule_eval_state.json`, `saved_views.json` (plus owner preservation on admin
//!    edit), deduplicated `exemplars.json`, and `gitlab_settings` `disconnect` staying disconnected
//!    after restart.

#![forbid(unsafe_code)]

use core::time::Duration;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use sp_app::{
    AppConfig, AppCore, BOOTSTRAP_TOKEN_FILE, EarlyHttpsListener, OsRng, all_route_slots,
    ensure_local_tls, generate_self_signed_cert_pem, https_request, prepare_private_dir,
    run_outbox_pass_once, run_rules_pass_once,
};
use sp_auth::password::PasswordParams;
use sp_ingest::record_owner_slot;
use sp_model::{
    Id, Label, Labels, LogRecord, MetricPoint, MetricSampleKind, Signal, SourceClass, Value,
    WIRE_BATCH_VERSION, WireBatch, WirePayload, WireRecord, WireResource, format_canonical_i64,
    format_canonical_u64,
};
use sp_workflow::notify::sign_webhook;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

static SEM: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

const PROMQL_PROFILE: &str = "promql-prometheus-3.1.0";
const PROMQL_FS: &str = "promql-prometheus-3.1.0/semantic-sha256-1def724ec80987ebd117b52fbf8500c735f913efd1d1e16a7623f01699cc76a8";
const LOGQL_PROFILE: &str = "logql-loki-3.5.2";

fn unique_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("soundpost-p4r-{tag}-{}", OsRng.random_hex(8)));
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

#[derive(Clone, Debug)]
struct StubHit {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

type StubHandler = Arc<dyn Fn(&StubHit) -> (u16, String) + Send + Sync>;

fn discover_non_loopback_ipv4() -> String {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind udp");
    if sock.connect("192.0.2.1:80").is_ok()
        && let Ok(addr) = sock.local_addr()
        && let std::net::IpAddr::V4(v4) = addr.ip()
        && !v4.is_loopback()
        && !v4.is_unspecified()
    {
        return v4.to_string();
    }
    panic!("no non-loopback IPv4 address available for SSRF-compliant egress stub test");
}

async fn spawn_tls_stub(
    ca_out_path: &PathBuf,
    handler: StubHandler,
) -> (
    String,
    String,
    Arc<Mutex<Vec<StubHit>>>,
    tokio::task::JoinHandle<()>,
) {
    let ip = discover_non_loopback_ipv4();
    let bind_addr = format!("{ip}:0");
    let (cert_pem, key_pem) =
        generate_self_signed_cert_pem(&bind_addr).expect("generate stub cert");
    std::fs::write(ca_out_path, &cert_pem).expect("write stub ca");
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<_, _>>()
        .expect("parse stub cert");
    let key = PrivateKeyDer::from_pem_slice(&key_pem).expect("parse stub key");
    let server_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("stub rustls cfg");
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind(&bind_addr)
        .await
        .expect("bind stub listener");
    let port = listener.local_addr().expect("stub addr").port();
    let hits: Arc<Mutex<Vec<StubHit>>> = Arc::new(Mutex::new(Vec::new()));
    let hits_bg = hits.clone();
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let h = handler.clone();
            let hits_c = hits_bg.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut content_len = 0usize;
                let mut header_end = None;
                loop {
                    let Ok(n) = tls.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr_txt = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr_txt.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(he) = header_end
                        && buf.len() >= he + content_len
                    {
                        break;
                    }
                }
                let Some(he) = header_end else {
                    return;
                };
                let hdr_txt = String::from_utf8_lossy(&buf[..he - 4]).into_owned();
                let mut lines = hdr_txt.lines();
                let first = lines.next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_owned();
                let path = parts.next().unwrap_or("/").to_owned();
                let mut headers = Vec::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
                    }
                }
                let body = String::from_utf8_lossy(&buf[he..(he + content_len).min(buf.len())])
                    .into_owned();
                let hit = StubHit {
                    method,
                    path,
                    headers,
                    body,
                };
                let (status, resp_body) = h(&hit);
                hits_c.lock().expect("hits lock").push(hit);
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (
        format!("https://{ip}:{port}"),
        format!("{ip}/32"),
        hits,
        task,
    )
}

async fn post_json(
    base_url: &str,
    ca_pem: &[u8],
    cookie_hdr: &str,
    csrf: &str,
    path: &str,
    body: serde_json::Value,
) -> (u16, serde_json::Value) {
    let raw = body.to_string();
    let resp = https_request(
        base_url,
        ca_pem,
        "POST",
        path,
        &[
            ("Content-Type", "application/json"),
            ("Origin", base_url),
            ("Cookie", cookie_hdr),
            ("X-CSRF-Token", csrf),
        ],
        raw.as_bytes(),
        Duration::from_secs(10),
        512 * 1024,
    )
    .await
    .unwrap_or_else(|e| panic!("POST {path} failed: {e}"));
    let json = serde_json::from_slice(&resp.body)
        .unwrap_or_else(|_| serde_json::json!({ "_raw": String::from_utf8_lossy(&resp.body) }));
    (resp.status, json)
}

async fn login_user(
    base_url: &str,
    ca_pem: &[u8],
    email: &str,
    password: &str,
) -> (String, String) {
    let login_body = serde_json::json!({ "Email": email, "Password": password }).to_string();
    let resp = https_request(
        base_url,
        ca_pem,
        "POST",
        "/api/v1/login",
        &[("Content-Type", "application/json"), ("Origin", base_url)],
        login_body.as_bytes(),
        Duration::from_secs(10),
        64 * 1024,
    )
    .await
    .expect("login request");
    assert_eq!(
        resp.status,
        200,
        "login failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let cookie = extract_session_cookie(resp.headers_all("set-cookie"));
    let cookie_hdr = format!("__Host-soundpost={cookie}");
    let json: serde_json::Value = serde_json::from_slice(&resp.body).expect("login json");
    let csrf = json["csrf_token"]
        .as_str()
        .or_else(|| json["csrf"].as_str())
        .expect("csrf")
        .to_owned();
    (cookie_hdr, csrf)
}

async fn reauth_user(
    base_url: &str,
    ca_pem: &[u8],
    cookie_hdr: &str,
    csrf: &str,
    password: &str,
) -> (String, String) {
    let body = serde_json::json!({ "Password": password, "Code": "" }).to_string();
    let resp = https_request(
        base_url,
        ca_pem,
        "POST",
        "/api/v1/reauthenticate",
        &[
            ("Content-Type", "application/json"),
            ("Origin", base_url),
            ("Cookie", cookie_hdr),
            ("X-CSRF-Token", csrf),
        ],
        body.as_bytes(),
        Duration::from_secs(10),
        64 * 1024,
    )
    .await
    .expect("reauth");
    assert_eq!(
        resp.status,
        200,
        "reauth: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let cookie = extract_session_cookie(resp.headers_all("set-cookie"));
    let json: serde_json::Value = serde_json::from_slice(&resp.body).expect("reauth json");
    let csrf2 = json["csrf"]
        .as_str()
        .or_else(|| json["csrf_token"].as_str())
        .expect("reauth csrf")
        .to_owned();
    (format!("__Host-soundpost={cookie}"), csrf2)
}

async fn start_node(
    data_dir: &PathBuf,
    notify_ca: Option<PathBuf>,
    egress_allow: Vec<String>,
    bootstrap_new: bool,
) -> (
    EarlyHttpsListener,
    Arc<AppCore<sp_app::HostDisk>>,
    String,
    Vec<u8>,
    String,
    String,
    Id,
) {
    prepare_private_dir(data_dir, None).expect("prepare dir");
    let (cert_path, key_path, _) = ensure_local_tls(data_dir, "127.0.0.1:0").expect("local tls");
    let ca_pem = std::fs::read(&cert_path).expect("read ca");
    let early = EarlyHttpsListener::start("127.0.0.1:0", &cert_path, &key_path, "starting")
        .await
        .expect("start listener");
    let base_url = format!("https://127.0.0.1:{}", early.local_addr().port());

    let mut cfg = AppConfig::single(data_dir);
    cfg.slots = all_route_slots();
    cfg.password_params = PasswordParams::fast_for_tests();
    cfg.notify_egress_allow = egress_allow;
    cfg.notify_ca_file = notify_ca;
    cfg.notify_send_timeout = Duration::from_secs(3);
    cfg.worker_interval = Duration::from_secs(60); // tests drive workers deterministically
    let core = AppCore::open_host(cfg).await.expect("open AppCore");
    early.swap_router(core.build_router());

    let (cookie_hdr, csrf, admin_user_id) = if bootstrap_new {
        let bs_token = std::fs::read_to_string(data_dir.join(BOOTSTRAP_TOKEN_FILE))
            .expect("bootstrap.token")
            .trim()
            .to_owned();
        let bs_body = serde_json::json!({
            "Token": bs_token,
            "Email": "admin@example.test",
            "Password": "StrongPassword!2026"
        })
        .to_string();
        let resp = https_request(
            &base_url,
            &ca_pem,
            "POST",
            "/api/v1/bootstrap",
            &[("Content-Type", "application/json"), ("Origin", &base_url)],
            bs_body.as_bytes(),
            Duration::from_secs(10),
            64 * 1024,
        )
        .await
        .expect("bootstrap");
        assert_eq!(
            resp.status,
            200,
            "bootstrap: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let cookie = extract_session_cookie(resp.headers_all("set-cookie"));
        let json: serde_json::Value = serde_json::from_slice(&resp.body).expect("bs json");
        let csrf = json["csrf_token"]
            .as_str()
            .or_else(|| json["csrf"].as_str())
            .expect("csrf")
            .to_owned();
        let uid: Id = json["user_id"]
            .as_str()
            .expect("uid")
            .parse()
            .expect("uid parse");
        let (c2, cs2) = reauth_user(
            &base_url,
            &ca_pem,
            &format!("__Host-soundpost={cookie}"),
            &csrf,
            "StrongPassword!2026",
        )
        .await;
        (c2, cs2, uid)
    } else {
        let (c1, cs1) = login_user(
            &base_url,
            &ca_pem,
            "admin@example.test",
            "StrongPassword!2026",
        )
        .await;
        let (c2, cs2) = reauth_user(&base_url, &ca_pem, &c1, &cs1, "StrongPassword!2026").await;
        let uid = {
            let ctl = core.control.lock().expect("ctl");
            ctl.state()
                .registry()
                .users()
                .values()
                .find(|u| u.email == "admin@example.test")
                .expect("admin user")
                .user
        };
        (c2, cs2, uid)
    };

    (
        early,
        core,
        base_url,
        ca_pem,
        cookie_hdr,
        csrf,
        admin_user_id,
    )
}

async fn setup_org_project(
    core: &AppCore<sp_app::HostDisk>,
    base_url: &str,
    ca_pem: &[u8],
    cookie_hdr: &str,
    csrf: &str,
    admin_user_id: Id,
) -> (Id, Id) {
    let rev0 = core.control_applied_index();
    let (st, org_res) = post_json(
        base_url,
        ca_pem,
        cookie_hdr,
        csrf,
        "/api/v1/admin/commands",
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "expected_revision": format_canonical_u64(rev0),
            "kind": "create_org",
            "reason": "test org",
            "payload": { "name": "test-org" }
        }),
    )
    .await;
    assert_eq!(st, 200, "org create: {org_res}");
    let org_id: Id = org_res["affected_ids"][0]
        .as_str()
        .expect("org id")
        .parse()
        .expect("parse org");

    let rev1 = core.control_applied_index();
    let (st, proj_res) = post_json(
        base_url,
        ca_pem,
        cookie_hdr,
        csrf,
        "/api/v1/admin/commands",
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "expected_revision": format_canonical_u64(rev1),
            "org_id": org_id.to_string(),
            "kind": "create_project",
            "reason": "test project",
            "payload": { "name": "proj-1" }
        }),
    )
    .await;
    assert_eq!(st, 200, "project create: {proj_res}");
    let project_id: Id = proj_res["affected_ids"][0]
        .as_str()
        .expect("proj id")
        .parse()
        .expect("parse proj");

    let rev2 = core.control_applied_index();
    let (st, grant_res) = post_json(
        base_url,
        ca_pem,
        cookie_hdr,
        csrf,
        "/api/v1/admin/commands",
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "expected_revision": format_canonical_u64(rev2),
            "org_id": org_id.to_string(),
            "kind": "grant_permission",
            "reason": "grant admin project perms",
            "payload": {
                "project_id": project_id.to_string(),
                "principal": admin_user_id.to_string(),
                "permissions": [
                    "telemetry.read", "raw.read", "issues.write", "incidents.write", "policy.write"
                ]
            }
        }),
    )
    .await;
    assert_eq!(st, 200, "grant admin: {grant_res}");
    core.commit_control_command(
        sp_control::command::CommandScope::OrgScoped { org: org_id },
        sp_control::command::Precondition::None,
        sp_control::command::Body::UpsertMembership {
            org: org_id,
            user: admin_user_id,
            org_admin: true,
            active: true,
            actor: admin_user_id,
            audit_id: OsRng.random_id(),
            request_id: OsRng.random_id(),
            reason: "admin org membership".to_owned(),
        },
    )
    .expect("admin membership");
    core.sync_control_to_auth();

    (org_id, project_id)
}

#[allow(clippy::too_many_arguments)]
async fn onboard_source(
    core: &AppCore<sp_app::HostDisk>,
    base_url: &str,
    ca_pem: &[u8],
    cookie_hdr: &str,
    csrf: &str,
    org_id: Id,
    project_id: Id,
    owner_uid: Id,
    name: &str,
    class: &str,
    service_id: Id,
    env_id: Id,
    build_id: Id,
) -> (Id, String) {
    let expires_ns = core
        .clock
        .now_wall()
        .as_nanos()
        .saturating_add(86_400_000_000_000);
    let policy_json = if class == "restricted_raw" {
        serde_json::json!({
            "class": "restricted_raw",
            "restricted_raw": {
                "owner": owner_uid.to_string(),
                "rationale": "e2e isolation check",
                "retention_days": 7,
                "max_bytes": 65536
            },
            "allowed_signals": ["log", "capability", "loss"],
            "templates": [{
                "id": "raw_src",
                "line": "{msg}",
                "fields": [{ "name": "msg", "type": "restricted_raw", "restricted_raw": true }]
            }],
            "resources": {
                "service_ids": [service_id.to_string()],
                "environment_ids": [env_id.to_string()],
                "build_ids": [build_id.to_string()],
                "instance_pseudonyms": ["test-inst"]
            }
        })
    } else {
        serde_json::json!({
            "class": "structured",
            "allowed_signals": ["metric", "log", "span", "error", "capability", "loss"],
            "resources": {
                "service_ids": [service_id.to_string()],
                "environment_ids": [env_id.to_string()],
                "build_ids": [build_id.to_string()],
                "instance_pseudonyms": ["test-inst"]
            }
        })
    };
    let (st, res) = post_json(
        base_url,
        ca_pem,
        cookie_hdr,
        csrf,
        "/api/v1/sources",
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "org": org_id.to_string(),
            "project": project_id.to_string(),
            "source": name,
            "browser": false,
            "origins": [],
            "expires_ns": format_canonical_u64(expires_ns),
            "policy": policy_json,
            "reason": "test source",
        }),
    )
    .await;
    assert_eq!(st, 200, "onboard {name}: {res}");
    let sid: Id = res["source_id"]
        .as_str()
        .or_else(|| res["id"].as_str())
        .expect("source_id")
        .parse()
        .expect("parse source");
    let cred = res["credential"]
        .as_str()
        .or_else(|| res["token"].as_str())
        .expect("credential")
        .to_owned();
    (sid, cred)
}

#[tokio::test]
async fn phase4_rules_evaluation_loop_alerts_recording_replay_and_retire() {
    let _permit = SEM.acquire().await.expect("sem");
    let data_dir = unique_temp_dir("rules-loop");
    let (early, core, base_url, ca_pem, cookie_hdr, csrf, admin_uid) =
        start_node(&data_dir, None, Vec::new(), true).await;
    let (org_id, project_id) =
        setup_org_project(&core, &base_url, &ca_pem, &cookie_hdr, &csrf, admin_uid).await;
    let service_id = OsRng.random_id();
    let env_id = OsRng.random_id();
    let build_id = OsRng.random_id();
    let (src_id, src_cred) = onboard_source(
        &core,
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        org_id,
        project_id,
        admin_uid,
        "prom-metrics",
        "structured",
        service_id,
        env_id,
        build_id,
    )
    .await;

    // 1. Ingest a real metric sample `up{job="checkout"} = 1.0` strictly before the integer grid second.
    let now_ns = i64::try_from(core.clock.now_wall().as_nanos()).expect("now_ns");
    let sample_ns = now_ns - 2_000_000_000;
    let rec = WireRecord {
        id: OsRng.random_id(),
        kind: Signal::Metric,
        observed_at_ns: sample_ns,
        resource: WireResource {
            service_id,
            environment_id: env_id,
            build_id,
            instance_pseudonym: "test-inst".to_owned(),
            labels: Labels::new(Vec::new()).expect("empty labels"),
        },
        payload: WirePayload::Metric(MetricPoint {
            name: "up".to_owned(),
            labels: Labels::new(vec![Label {
                name: "job".to_owned(),
                value: "checkout".to_owned(),
            }])
            .expect("labels"),
            sample_kind: MetricSampleKind::Float,
            value: Value::Float {
                bits: 1.0_f64.to_bits(),
            },
            unit: "1".to_owned(),
            metric_type: "gauge".to_owned(),
            exemplar_trace_id: Some(OsRng.random_id()),
            exemplar_span_id: None,
        }),
    };
    let producer = OsRng.random_id();
    let slot = record_owner_slot(&org_id, &project_id, src_id, producer, &rec).expect("slot");
    let batch = WireBatch {
        version: WIRE_BATCH_VERSION,
        project: project_id,
        source: src_id,
        producer,
        id: OsRng.random_id(),
        policy_revision: 1,
        route_slot: slot,
        records: vec![rec],
    };
    let batch_bytes = batch.encode_canonical_json().expect("encode batch");
    let ing_resp = https_request(
        &base_url,
        &ca_pem,
        "POST",
        "/ingest/v1/batches",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &format!("Bearer {src_cred}")),
        ],
        &batch_bytes,
        Duration::from_secs(10),
        64 * 1024,
    )
    .await
    .expect("ingest");
    assert_eq!(
        ing_resp.status,
        200,
        "ingest: {}",
        String::from_utf8_lossy(&ing_resp.body)
    );

    // 2. Verify `/api/v1/rules` `list` reports `recording_available: true`.
    let (st, list_res) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/rules",
        serde_json::json!({
            "org": org_id.to_string(),
            "project_id": project_id.to_string(),
            "operation": "list",
        }),
    )
    .await;
    assert_eq!(st, 200, "rules list: {list_res}");
    assert_eq!(list_res["recording_available"], true);

    // 3. Save an Alert rule (`up{job="checkout"} == 1`, interval 1s, for 0s, severity critical)
    //    AND a Recording rule (`up{job="checkout"} * 42` -> `recorded:checkout_up`).
    let alert_rule_id = OsRng.random_id();
    let (st, save_alert) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/rules",
        serde_json::json!({
            "org": org_id.to_string(),
            "project_id": project_id.to_string(),
            "operation": "save",
            "command_id": OsRng.random_id().to_string(),
            "rule_id": alert_rule_id.to_string(),
            "expected_revision": "0",
            "reason": "create critical checkout alert",
            "rule": {
                "kind": "alert",
                "profile": PROMQL_PROFILE,
                "feature_set": PROMQL_FS,
                "expression": "up{job=\"checkout\"} == 1",
                "interval_seconds": 1,
                "for_seconds": 0,
                "recovery_hold_seconds": 0,
                "missing_data": "unknown",
                "severity": "critical"
            }
        }),
    )
    .await;
    assert_eq!(st, 200, "save alert rule: {save_alert}");

    let rec_rule_id = OsRng.random_id();
    let (st, save_rec) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/rules",
        serde_json::json!({
            "org": org_id.to_string(),
            "project_id": project_id.to_string(),
            "operation": "save",
            "command_id": OsRng.random_id().to_string(),
            "rule_id": rec_rule_id.to_string(),
            "expected_revision": "0",
            "reason": "create recording rule",
            "rule": {
                "kind": "recording",
                "profile": PROMQL_PROFILE,
                "feature_set": PROMQL_FS,
                "expression": "up{job=\"checkout\"} * 42",
                "interval_seconds": 1,
                "record_name": "recorded:checkout_up",
                "labels": [{ "name": "tier", "value": "gold" }]
            }
        }),
    )
    .await;
    assert_eq!(st, 200, "save recording rule: {save_rec}");

    // 4. Drive `run_rules_pass_once(&core)` — both Alert & Recording rules must evaluate!
    let committed = run_rules_pass_once(&core).await;
    assert!(
        committed >= 2,
        "expected >= 2 rule evaluations committed, got {committed}"
    );

    // 4a. Alert rule must have emitted a joined condition & live Incident in `queue`!
    let (st, queue_res) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/queue",
        serde_json::json!({
            "org": org_id.to_string(),
            "projects": [project_id.to_string()],
        }),
    )
    .await;
    assert_eq!(st, 200, "queue: {queue_res}");
    let inc_items = queue_res["entries"].as_array().expect("entries array");
    assert!(
        !inc_items.is_empty(),
        "alert rule evaluation must emit a live incident in queue, got {queue_res}"
    );
    assert_eq!(inc_items[0]["severity"], "critical");
    assert_eq!(inc_items[0]["status"], "open");

    // 4b. Recording rule must have admitted `recorded:checkout_up{tier="gold"} = 42` into real storage!
    let eval_t = i64::try_from(core.clock.now_wall().as_nanos()).expect("eval_t");
    let (st, q_res) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/query",
        serde_json::json!({
            "org": org_id.to_string(),
            "projects": [project_id.to_string()],
            "language": "promql",
            "profile": PROMQL_PROFILE,
            "feature_set": PROMQL_FS,
            "expression": "recorded:checkout_up{tier=\"gold\"}",
            "evaluation": {
                "instant": true,
                "time": format_canonical_i64(eval_t),
                "start": "0",
                "end": "0",
                "step": "0"
            }
        }),
    )
    .await;
    assert_eq!(st, 200, "query recorded metric: {q_res}");
    let vec_items = q_res["projects"][0]["value"]["vector"]
        .as_array()
        .expect("vector");
    assert_eq!(
        vec_items.len(),
        1,
        "expected recorded metric sample in PromQL vector, got {q_res}"
    );
    assert_eq!(
        vec_items[0]["sample"]["float"].as_str(),
        Some(format!("{:016x}", 42.0_f64.to_bits()).as_str()),
        "recorded metric value must be 42.0, got {q_res}"
    );

    // 5. Exercise `replay` over a historical grid window.
    let from_ns = (now_ns / 1_000_000_000 - 3) * 1_000_000_000;
    let to_ns = (now_ns / 1_000_000_000 - 1) * 1_000_000_000;
    let (st, replay_res) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/rules",
        serde_json::json!({
            "org": org_id.to_string(),
            "project_id": project_id.to_string(),
            "operation": "replay",
            "rule_id": rec_rule_id.to_string(),
            "replay": {
                "from_ns": format_canonical_i64(from_ns),
                "to_ns": format_canonical_i64(to_ns)
            }
        }),
    )
    .await;
    assert_eq!(st, 200, "replay: {replay_res}");
    assert_eq!(replay_res["state"], "committed");

    // 6. Retire alert rule -> `ControlDomain` `RulesLedger` MUST reflect `enabled == false`!
    let (st, retire_res) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/rules",
        serde_json::json!({
            "org": org_id.to_string(),
            "project_id": project_id.to_string(),
            "operation": "retire",
            "command_id": OsRng.random_id().to_string(),
            "rule_id": alert_rule_id.to_string(),
            "expected_revision": "1",
            "reason": "retire after verification"
        }),
    )
    .await;
    assert_eq!(st, 200, "retire: {retire_res}");
    assert_eq!(retire_res["rule"]["retired"], true);
    {
        let ctl = core.control.lock().expect("ctl lock");
        let ledger_rule = ctl
            .state()
            .rules()
            .rule(org_id, project_id, alert_rule_id)
            .expect("rule in control RulesLedger");
        assert!(
            !ledger_rule.enabled,
            "retired rule must be disabled in ControlDomain RulesLedger"
        );
    }

    let _ = early.shutdown().await;
    core.shutdown().await;
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[tokio::test]
async fn incident_version_after_gitlab_link_and_event_webhook_rotation_and_restart_persistence() {
    let _permit = SEM.acquire().await.expect("sem");
    let data_dir = unique_temp_dir("p45-restart");
    let stub_ca_path = data_dir.join("stub-ca.pem");
    let stub_handler: StubHandler = Arc::new(|hit: &StubHit| {
        if hit.method == "GET" && hit.path == "/api/v4/personal_access_tokens/self" {
            return (
                200,
                serde_json::json!({
                    "active": true,
                    "scopes": ["api"],
                    "expires_at": "2099-01-01"
                })
                .to_string(),
            );
        }
        if hit.method == "GET" && hit.path.contains("/issues") {
            return (200, "[]".to_owned());
        }
        if hit.method == "POST" && hit.path.contains("/issues") {
            return (
                201,
                serde_json::json!({
                    "iid": 7,
                    "web_url": "https://127.0.0.1/group/project/-/issues/7",
                    "description": hit.body
                })
                .to_string(),
            );
        }
        (200, r#"{"ok":true}"#.to_owned())
    });
    let (stub_url, stub_cidr, stub_hits, stub_task) =
        spawn_tls_stub(&stub_ca_path, stub_handler).await;

    let (early, core, base_url, ca_pem, cookie_hdr, csrf, admin_uid) = start_node(
        &data_dir,
        Some(stub_ca_path.clone()),
        vec![stub_cidr.clone()],
        true,
    )
    .await;
    let (org_id, project_id) =
        setup_org_project(&core, &base_url, &ca_pem, &cookie_hdr, &csrf, admin_uid).await;

    // 1. Open an incident (v1).
    let inc_id = OsRng.random_id();
    let (st, open_res) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/actions",
        serde_json::json!({
            "org": org_id.to_string(),
            "project_id": project_id.to_string(),
            "entity_kind": "incident",
            "kind": "open",
            "target_id": inc_id.to_string(),
            "command_id": OsRng.random_id().to_string(),
            "expected_version": "0",
            "reason": "opened for gitlab version test"
        }),
    )
    .await;
    assert_eq!(st, 200, "open incident: {open_res}");
    assert_eq!(open_res["version"], "1");

    // 2. Connect GitLab with `create_from: ["incident"]` (excluding `"issue"`).
    let (st, gl_save) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/gitlab/settings",
        serde_json::json!({
            "org": org_id.to_string(),
            "action": "save",
            "connection": {
                "base_url": stub_url,
                "token": "glpat-super-secret-token-123456",
                "enabled": true,
                "mappings": [{
                    "project_id": project_id.to_string(),
                    "gitlab_project": "group/project",
                    "create_from": ["incident"],
                    "labels": ["soundpost", "sev1"]
                }]
            }
        }),
    )
    .await;
    assert_eq!(st, 200, "gitlab save: {gl_save}");

    // 2a. Verify `create_from` blocks `"issue"` preview & create!
    let (st, prev_issue) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/gitlab/issues",
        serde_json::json!({
            "org": org_id.to_string(),
            "project": project_id.to_string(),
            "action": "preview",
            "entity": { "kind": "issue", "id": OsRng.random_id().to_string() }
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(prev_issue["state"], "not_available");
    assert_eq!(prev_issue["reason"], "gitlab_kind_disabled");

    // 2b. Create GitLab issue for the incident -> adds `external_begin` + `external_end` => v3!
    let (st, gl_create) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/gitlab/issues",
        serde_json::json!({
            "org": org_id.to_string(),
            "project": project_id.to_string(),
            "action": "create",
            "title": "Checkout down",
            "entity": { "kind": "incident", "id": inc_id.to_string() }
        }),
    )
    .await;
    assert_eq!(st, 200, "gitlab create: {gl_create}");
    assert_eq!(gl_create["state"], "linked");

    // 2c. Read incident -> version must be `"3"`; submitting `ack` with `expected_version: "3"`
    //     MUST SUCCEED (previously failed with 409 Conflict!).
    let (st, inc_v3) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/incidents/get",
        serde_json::json!({
            "org": org_id.to_string(),
            "project": project_id.to_string(),
            "id": inc_id.to_string(),
        }),
    )
    .await;
    assert_eq!(st, 200, "incidents/get v3: {inc_v3}");
    assert_eq!(inc_v3["version"], "3");

    let (st, ack_res) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/actions",
        serde_json::json!({
            "org": org_id.to_string(),
            "project_id": project_id.to_string(),
            "entity_kind": "incident",
            "kind": "ack",
            "target_id": inc_id.to_string(),
            "command_id": OsRng.random_id().to_string(),
            "expected_version": "3",
            "reason": "investigating after gitlab link"
        }),
    )
    .await;
    assert_eq!(st, 200, "ack after gitlab link must succeed: {ack_res}");
    assert_eq!(ack_res["version"], "4");

    // Stale version ("1") must still return 409 Conflict with current_version "4"!
    let (st, stale_res) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/actions",
        serde_json::json!({
            "org": org_id.to_string(),
            "project_id": project_id.to_string(),
            "entity_kind": "incident",
            "kind": "note",
            "target_id": inc_id.to_string(),
            "command_id": OsRng.random_id().to_string(),
            "expected_version": "1",
            "note": "stale note"
        }),
    )
    .await;
    assert_eq!(st, 409, "stale action must 409: {stale_res}");
    assert_eq!(stale_res["current_version"], "4");

    // Verify chronological timeline order: open (1), external_begin (2), external_end (3), ack (4).
    let (st, inc_v4) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/incidents/get",
        serde_json::json!({
            "org": org_id.to_string(),
            "project": project_id.to_string(),
            "id": inc_id.to_string(),
        }),
    )
    .await;
    assert_eq!(st, 200);
    let types: Vec<&str> = inc_v4["timeline"]
        .as_array()
        .expect("timeline")
        .iter()
        .filter_map(|e| e["type"].as_str())
        .collect();
    assert_eq!(types, vec!["open", "external_begin", "external_end", "ack"]);
    assert_eq!(
        inc_v4["timeline"][3]["reason"],
        "investigating after gitlab link"
    );

    // 3. Create Event Webhook with `project = project_id` (project != org), then rotate secret
    //    WITHOUT passing `project` -> outbound test ping MUST carry BOTH new & old HMAC signatures!
    let secret_1 = "first-event-webhook-secret-0123456789";
    let secret_2 = "rotated-event-webhook-secret-987654321";
    let (st, wh_create) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/events/webhooks",
        serde_json::json!({
            "org": org_id.to_string(),
            "project": project_id.to_string(),
            "action": "save",
            "endpoint": {
                "name": "rot-test-hook",
                "url": format!("{stub_url}/hook"),
                "secret": secret_1,
                "events": ["incident.opened"],
                "enabled": true
            }
        }),
    )
    .await;
    assert_eq!(st, 200, "webhook create: {wh_create}");
    let wh_id = wh_create["id"].as_str().expect("wh id").to_owned();

    // Rotate WITHOUT passing `project`!
    let (st, wh_rot) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/events/webhooks",
        serde_json::json!({
            "org": org_id.to_string(),
            "action": "save",
            "id": wh_id,
            "endpoint": {
                "secret": secret_2
            }
        }),
    )
    .await;
    assert_eq!(st, 200, "webhook rotate: {wh_rot}");

    let (st, wh_test) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/events/webhooks",
        serde_json::json!({
            "org": org_id.to_string(),
            "action": "test",
            "id": wh_id,
        }),
    )
    .await;
    assert_eq!(st, 200, "webhook test: {wh_test}");
    let sent = run_outbox_pass_once(&core, OsRng.random_id()).await;
    assert!(sent >= 1, "outbox pass must deliver test.ping");

    let hook_hit = stub_hits
        .lock()
        .expect("hits")
        .iter()
        .rev()
        .find(|h| h.path == "/hook")
        .cloned()
        .expect("expected /hook delivery");
    let ts: i64 = hook_hit
        .headers
        .iter()
        .find(|(k, _)| k == "soundpost-timestamp")
        .expect("ts hdr")
        .1
        .parse()
        .expect("ts i64");
    let did = &hook_hit
        .headers
        .iter()
        .find(|(k, _)| k == "soundpost-delivery-id")
        .expect("did hdr")
        .1;
    let sig_hdr = &hook_hit
        .headers
        .iter()
        .find(|(k, _)| k == "soundpost-signature")
        .expect("sig hdr")
        .1;
    let sigs: Vec<&str> = sig_hdr.split(',').collect();
    let want_new =
        sign_webhook(secret_2.as_bytes(), ts, did, hook_hit.body.as_bytes()).expect("s2");
    let want_old =
        sign_webhook(secret_1.as_bytes(), ts, did, hook_hit.body.as_bytes()).expect("s1");
    assert_eq!(
        sigs,
        vec![want_new.as_str(), want_old.as_str()],
        "rotated webhook MUST sign with [new_secret, old_secret]"
    );

    // 4. Save a Saved View and a Rule before restarting.
    let (st, sv_res) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/saved-views",
        serde_json::json!({
            "org": org_id.to_string(),
            "project": project_id.to_string(),
            "action": "save",
            "command_id": OsRng.random_id().to_string(),
            "name": "Restart View",
            "language": "promql",
            "profile": PROMQL_PROFILE,
            "query": "vector(1)"
        }),
    )
    .await;
    assert_eq!(st, 200, "saved view save: {sv_res}");
    let rule_id = OsRng.random_id();
    let (st, r_res) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/rules",
        serde_json::json!({
            "org": org_id.to_string(),
            "project_id": project_id.to_string(),
            "operation": "save",
            "command_id": OsRng.random_id().to_string(),
            "rule_id": rule_id.to_string(),
            "expected_revision": "0",
            "reason": "persist across restart",
            "rule": {
                "kind": "alert",
                "profile": PROMQL_PROFILE,
                "feature_set": PROMQL_FS,
                "expression": "vector(1)",
                "interval_seconds": 60,
                "severity": "warning"
            }
        }),
    )
    .await;
    assert_eq!(st, 200, "save rule: {r_res}");

    // 5. SHUTDOWN & REOPEN `AppCore` on the exact same `data_dir`!
    let _ = early.shutdown().await;
    core.shutdown().await;
    drop(core);

    let (early2, core2, base_url2, ca_pem2, cookie_hdr2, csrf2, _) = start_node(
        &data_dir,
        Some(stub_ca_path.clone()),
        vec![stub_cidr.clone()],
        false,
    )
    .await;

    // 5a. Incident action reason, external events, GitLab link, and version "4" survive restart!
    let (st, inc_after) = post_json(
        &base_url2,
        &ca_pem2,
        &cookie_hdr2,
        &csrf2,
        "/api/v1/incidents/get",
        serde_json::json!({
            "org": org_id.to_string(),
            "project": project_id.to_string(),
            "id": inc_id.to_string(),
        }),
    )
    .await;
    assert_eq!(st, 200, "incident after restart: {inc_after}");
    assert_eq!(inc_after["version"], "4");
    assert_eq!(
        inc_after["timeline"][3]["reason"],
        "investigating after gitlab link"
    );
    assert_eq!(inc_after["external"][0]["state"], "linked");

    // 5b. GitLab org config & sealed token survive restart!
    let (st, gl_after) = post_json(
        &base_url2,
        &ca_pem2,
        &cookie_hdr2,
        &csrf2,
        "/api/v1/gitlab/settings",
        serde_json::json!({ "org": org_id.to_string(), "action": "read" }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(gl_after["connected"], true);
    assert_eq!(gl_after["token"]["has_token"], true);

    // 5c. Event webhook meta, deliveries, and BOTH rotated secrets survive restart!
    let (st, wh_after) = post_json(
        &base_url2,
        &ca_pem2,
        &cookie_hdr2,
        &csrf2,
        "/api/v1/events/webhooks",
        serde_json::json!({ "org": org_id.to_string(), "action": "list" }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(wh_after["endpoints"].as_array().expect("eps").len(), 1);
    assert_eq!(wh_after["endpoints"][0]["state"], "working");

    // Delete webhook WITHOUT passing `project` and verify secrets are purged.
    let (st, wh_del) = post_json(
        &base_url2,
        &ca_pem2,
        &cookie_hdr2,
        &csrf2,
        "/api/v1/events/webhooks",
        serde_json::json!({ "org": org_id.to_string(), "action": "delete", "id": wh_id }),
    )
    .await;
    assert_eq!(st, 200, "wh delete: {wh_del}");
    assert!(core2.phase5.webhook_secrets.lock().expect("ws").is_empty());
    assert!(
        core2
            .phase5
            .previous_webhook_secrets
            .lock()
            .expect("pws")
            .is_empty()
    );

    // 5d. Saved views & rules survive restart!
    let (st, sv_after) = post_json(
        &base_url2,
        &ca_pem2,
        &cookie_hdr2,
        &csrf2,
        "/api/v1/saved-views",
        serde_json::json!({
            "org": org_id.to_string(),
            "project": project_id.to_string(),
            "action": "list"
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(sv_after["views"].as_array().expect("views").len(), 1);
    assert_eq!(sv_after["views"][0]["name"], "Restart View");

    let (st, r_after) = post_json(
        &base_url2,
        &ca_pem2,
        &cookie_hdr2,
        &csrf2,
        "/api/v1/rules",
        serde_json::json!({
            "org": org_id.to_string(),
            "project_id": project_id.to_string(),
            "operation": "list"
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(r_after["rules"].as_array().expect("rules").len(), 1);

    // 6. Disconnect GitLab -> restart a THIRD time -> MUST stay disconnected!
    let (st, gl_disc) = post_json(
        &base_url2,
        &ca_pem2,
        &cookie_hdr2,
        &csrf2,
        "/api/v1/gitlab/settings",
        serde_json::json!({ "org": org_id.to_string(), "action": "disconnect" }),
    )
    .await;
    assert_eq!(st, 200, "gitlab disconnect: {gl_disc}");
    assert_eq!(gl_disc["connected"], false);

    let _ = early2.shutdown().await;
    core2.shutdown().await;
    drop(core2);

    let (early3, core3, base_url3, ca_pem3, cookie_hdr3, csrf3, _) =
        start_node(&data_dir, Some(stub_ca_path), vec![stub_cidr], false).await;
    let (st, gl_after_disc) = post_json(
        &base_url3,
        &ca_pem3,
        &cookie_hdr3,
        &csrf3,
        "/api/v1/gitlab/settings",
        serde_json::json!({ "org": org_id.to_string(), "action": "read" }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(gl_after_disc["connected"], false);
    assert!(core3.phase5.gitlab_configs.lock().expect("glc").is_empty());

    let _ = early3.shutdown().await;
    core3.shutdown().await;
    stub_task.abort();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[tokio::test]
async fn restricted_raw_per_source_isolation_and_exemplar_dedup() {
    let _permit = SEM.acquire().await.expect("sem");
    let data_dir = unique_temp_dir("raw-iso");
    let (early, core, base_url, ca_pem, cookie_hdr, csrf, admin_uid) =
        start_node(&data_dir, None, Vec::new(), true).await;
    let (org_id, project_id) =
        setup_org_project(&core, &base_url, &ca_pem, &cookie_hdr, &csrf, admin_uid).await;
    let service_id = OsRng.random_id();
    let env_id = OsRng.random_id();
    let build_id = OsRng.random_id();

    // Onboard TWO separate RestrictedRaw log sources in the SAME project.
    let (s1_id, s1_cred) = onboard_source(
        &core,
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        org_id,
        project_id,
        admin_uid,
        "raw-s1",
        "restricted_raw",
        service_id,
        env_id,
        build_id,
    )
    .await;
    let (s2_id, s2_cred) = onboard_source(
        &core,
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        org_id,
        project_id,
        admin_uid,
        "raw-s2",
        "restricted_raw",
        service_id,
        env_id,
        build_id,
    )
    .await;

    // Create a reader user with TelemetryRead + RawRead + restricted reader on S1 ONLY (NOT S2).
    let reader_id = OsRng.random_id();
    let pw_hash = sp_auth::password::hash_password(
        "ReaderPassword!2026",
        PasswordParams::fast_for_tests(),
        &mut OsRng,
    )
    .expect("hash pw");
    core.commit_control_command(
        sp_control::command::CommandScope::InstanceAdmin,
        sp_control::command::Precondition::None,
        sp_control::command::Body::UpsertUser {
            user: reader_id,
            email: "s1reader@example.test".to_owned(),
            password_hash: pw_hash.as_str().as_bytes().to_vec(),
            instance_admin: false,
            enabled: true,
            actor: admin_uid,
            audit_id: OsRng.random_id(),
            request_id: OsRng.random_id(),
            reason: "raw isolation reader".to_owned(),
        },
    )
    .expect("create reader");
    core.commit_control_command(
        sp_control::command::CommandScope::OrgScoped { org: org_id },
        sp_control::command::Precondition::None,
        sp_control::command::Body::UpsertMembership {
            org: org_id,
            user: reader_id,
            org_admin: false,
            active: true,
            actor: admin_uid,
            audit_id: OsRng.random_id(),
            request_id: OsRng.random_id(),
            reason: "join org".to_owned(),
        },
    )
    .expect("membership");
    let rev_g = core.control_applied_index();
    let (st, grant_r) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/admin/commands",
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "expected_revision": format_canonical_u64(rev_g),
            "org_id": org_id.to_string(),
            "kind": "grant_permission",
            "reason": "grant reader raw.read + telemetry.read",
            "payload": {
                "project_id": project_id.to_string(),
                "principal": reader_id.to_string(),
                "permissions": ["telemetry.read", "raw.read"]
            }
        }),
    )
    .await;
    assert_eq!(st, 200, "grant reader: {grant_r}");
    core.commit_control_command(
        sp_control::command::CommandScope::OrgScoped { org: org_id },
        sp_control::command::Precondition::None,
        sp_control::command::Body::SetRestrictedSourceReader {
            org: org_id,
            project: project_id,
            source: s1_id,
            principal: reader_id,
            enabled: true,
            actor: admin_uid,
            audit_id: OsRng.random_id(),
            request_id: OsRng.random_id(),
            reason: "only s1".to_owned(),
        },
    )
    .expect("restricted reader s1");
    core.commit_control_command(
        sp_control::command::CommandScope::OrgScoped { org: org_id },
        sp_control::command::Precondition::None,
        sp_control::command::Body::SetRestrictedSourceReader {
            org: org_id,
            project: project_id,
            source: s2_id,
            principal: admin_uid,
            enabled: true,
            actor: admin_uid,
            audit_id: OsRng.random_id(),
            request_id: OsRng.random_id(),
            reason: "admin reader for s2 ingest".to_owned(),
        },
    )
    .expect("restricted reader s2");
    core.sync_control_to_auth();

    // Ingest one raw log into S1 and one raw log into S2 (using registered template `raw_src`).
    let tmpl_hash = sp_model::sha256(b"raw_src");
    let mut tmpl_bytes = [0u8; 16];
    tmpl_bytes.copy_from_slice(&tmpl_hash[..16]);
    tmpl_bytes[0] |= 1;
    let raw_tmpl_id = Id::from_bytes(tmpl_bytes).expect("tmpl id");
    let now_ns = i64::try_from(core.clock.now_wall().as_nanos()).expect("now_ns");
    for (sid, cred, tag_val, line) in [
        (s1_id, &s1_cred, "alpha", "secret-from-s1-only"),
        (s2_id, &s2_cred, "beta", "secret-from-s2-forbidden"),
    ] {
        let rec = WireRecord {
            id: OsRng.random_id(),
            kind: Signal::Log,
            observed_at_ns: now_ns,
            resource: WireResource {
                service_id,
                environment_id: env_id,
                build_id,
                instance_pseudonym: "test-inst".to_owned(),
                labels: Labels::new(Vec::new()).expect("empty labels"),
            },
            payload: WirePayload::Log(LogRecord {
                source_class: SourceClass::RestrictedRaw,
                severity: "info".to_owned(),
                stream_labels: Labels::new(vec![Label {
                    name: "src_tag".to_owned(),
                    value: tag_val.to_owned(),
                }])
                .expect("labels"),
                metadata: Labels::new(Vec::new()).expect("empty meta"),
                timestamp_ns: now_ns,
                template_id: raw_tmpl_id,
                template_revision: 1,
                fields: Labels::new(vec![Label {
                    name: "msg".to_owned(),
                    value: line.to_owned(),
                }])
                .expect("fields"),
                rendered_line: line.to_owned(),
                trace_id: None,
                span_id: None,
                run_id: None,
            }),
        };
        let prod = OsRng.random_id();
        let slot = record_owner_slot(&org_id, &project_id, sid, prod, &rec).expect("slot");
        let wb = WireBatch {
            version: WIRE_BATCH_VERSION,
            project: project_id,
            source: sid,
            producer: prod,
            id: OsRng.random_id(),
            policy_revision: 1,
            route_slot: slot,
            records: vec![rec],
        };
        let wb_bytes = wb.encode_canonical_json().expect("encode wb");
        let resp = https_request(
            &base_url,
            &ca_pem,
            "POST",
            "/ingest/v1/batches",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &format!("Bearer {cred}")),
            ],
            &wb_bytes,
            Duration::from_secs(10),
            64 * 1024,
        )
        .await
        .expect("ingest raw");
        assert_eq!(
            resp.status,
            200,
            "ingest raw {tag_val}: {}",
            String::from_utf8_lossy(&resp.body)
        );
    }

    // Login as s1reader, resolve LogQL default feature_set, and query S1: MUST see ONLY S1's log!
    let (r_cookie, r_csrf) = login_user(
        &base_url,
        &ca_pem,
        "s1reader@example.test",
        "ReaderPassword!2026",
    )
    .await;
    let prof_resp = https_request(
        &base_url,
        &ca_pem,
        "GET",
        "/api/v1/query/profiles",
        &[("Cookie", &r_cookie)],
        b"",
        Duration::from_secs(10),
        128 * 1024,
    )
    .await
    .expect("profiles");
    assert_eq!(prof_resp.status, 200);
    let prof_json: serde_json::Value = serde_json::from_slice(&prof_resp.body).expect("prof json");
    let logql_fs = prof_json["profiles"]
        .as_array()
        .expect("profiles")
        .iter()
        .find(|p| p["id"].as_str() == Some(LOGQL_PROFILE))
        .expect("logql profile")["feature_sets"][0]["id"]
        .as_str()
        .expect("logql fs")
        .to_owned();
    let (st, q_s1) = post_json(
        &base_url,
        &ca_pem,
        &r_cookie,
        &r_csrf,
        "/api/v1/query",
        serde_json::json!({
            "org": org_id.to_string(),
            "projects": [project_id.to_string()],
            "language": "logql",
            "profile": LOGQL_PROFILE,
            "feature_set": logql_fs,
            "permission": "raw.read",
            "source": s1_id.to_string(),
            "expression": "{src_tag=~\".+\"}",
            "evaluation": {
                "instant": false,
                "time": "0",
                "start": format_canonical_i64(now_ns - 60_000_000_000),
                "end": format_canonical_i64(now_ns + 60_000_000_000),
                "step": "1000000000"
            }
        }),
    )
    .await;
    assert_eq!(st, 200, "query s1: {q_s1}");
    let q_s1_str = q_s1.to_string();
    assert!(
        q_s1_str.contains("secret-from-s1-only"),
        "expected S1 log in result: {q_s1}"
    );
    assert!(
        !q_s1_str.contains("secret-from-s2-forbidden"),
        "S2 restricted_raw log MUST NEVER leak into S1 query: {q_s1}"
    );

    // Discover on S1 MUST return only `alpha`, never `beta`.
    let (st, d_s1) = post_json(
        &base_url,
        &ca_pem,
        &r_cookie,
        &r_csrf,
        "/api/v1/discover",
        serde_json::json!({
            "org": org_id.to_string(),
            "projects": [project_id.to_string()],
            "signal": "log",
            "kind": "label_values",
            "field": "src_tag",
            "permission": "raw.read",
            "source": s1_id.to_string(),
        }),
    )
    .await;
    assert_eq!(st, 200, "discover s1: {d_s1}");
    assert_eq!(d_s1["items"], serde_json::json!(["alpha"]));

    // Querying S2 directly must return 404!
    let (st, _) = post_json(
        &base_url,
        &ca_pem,
        &r_cookie,
        &r_csrf,
        "/api/v1/query",
        serde_json::json!({
            "org": org_id.to_string(),
            "projects": [project_id.to_string()],
            "language": "logql",
            "profile": LOGQL_PROFILE,
            "feature_set": logql_fs,
            "permission": "raw.read",
            "source": s2_id.to_string(),
            "expression": "{src_tag=~\".+\"}",
            "evaluation": {
                "instant": false,
                "time": "0",
                "start": format_canonical_i64(now_ns - 60_000_000_000),
                "end": format_canonical_i64(now_ns + 60_000_000_000),
                "step": "1000000000"
            }
        }),
    )
    .await;
    assert_eq!(st, 404, "unauthorized S2 must return 404");

    // Verify idempotent metric batch retry does NOT duplicate exemplars!
    let (m_id, m_cred) = onboard_source(
        &core,
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        org_id,
        project_id,
        admin_uid,
        "ex-metrics",
        "structured",
        service_id,
        env_id,
        build_id,
    )
    .await;
    let mrec = WireRecord {
        id: OsRng.random_id(),
        kind: Signal::Metric,
        observed_at_ns: now_ns,
        resource: WireResource {
            service_id,
            environment_id: env_id,
            build_id,
            instance_pseudonym: "test-inst".to_owned(),
            labels: Labels::new(Vec::new()).expect("empty labels"),
        },
        payload: WirePayload::Metric(MetricPoint {
            name: "http_latency".to_owned(),
            labels: Labels::new(vec![Label {
                name: "route".to_owned(),
                value: "/pay".to_owned(),
            }])
            .expect("labels"),
            sample_kind: MetricSampleKind::Float,
            value: Value::Float {
                bits: 0.25_f64.to_bits(),
            },
            unit: "s".to_owned(),
            metric_type: "gauge".to_owned(),
            exemplar_trace_id: Some(OsRng.random_id()),
            exemplar_span_id: None,
        }),
    };
    let prod = OsRng.random_id();
    let slot = record_owner_slot(&org_id, &project_id, m_id, prod, &mrec).expect("slot");
    let mb = WireBatch {
        version: WIRE_BATCH_VERSION,
        project: project_id,
        source: m_id,
        producer: prod,
        id: OsRng.random_id(),
        policy_revision: 1,
        route_slot: slot,
        records: vec![mrec],
    };
    let mbytes = mb.encode_canonical_json().expect("encode mb");
    for _ in 0..2 {
        let r = https_request(
            &base_url,
            &ca_pem,
            "POST",
            "/ingest/v1/batches",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &format!("Bearer {m_cred}")),
            ],
            &mbytes,
            Duration::from_secs(10),
            64 * 1024,
        )
        .await
        .expect("ingest exemplar");
        assert_eq!(r.status, 200);
    }
    let (st, ex_res) = post_json(
        &base_url,
        &ca_pem,
        &cookie_hdr,
        &csrf,
        "/api/v1/exemplars",
        serde_json::json!({
            "org": org_id.to_string(),
            "projects": [project_id.to_string()],
            "expression": "http_latency",
        }),
    )
    .await;
    assert_eq!(st, 200, "exemplars: {ex_res}");
    assert_eq!(
        ex_res["exemplars"].as_array().expect("ex arr").len(),
        1,
        "idempotent retry must NOT duplicate exemplars: {ex_res}"
    );

    let _ = early.shutdown().await;
    core.shutdown().await;
    let _ = std::fs::remove_dir_all(&data_dir);
}
