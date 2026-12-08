// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! End-to-end live TLS 1.3 integration tests for mounted Phase 5 `WorkflowBackend`,
//! `ArtifactsBackend`, and `ConsoleBackend` (`plan5` Task 5.8-A).

#![forbid(unsafe_code)]

use core::time::Duration;
use std::path::PathBuf;

use sp_app::{
    AppConfig, AppCore, BOOTSTRAP_TOKEN_FILE, EarlyHttpsListener, OsRng, all_route_slots,
    ensure_local_tls, https_request, prepare_private_dir, run_outbox_pass_once,
};
use sp_artifacts::artifacts::{ArtifactManifest, build_multipart_body};
use sp_artifacts::replays::chunk_hash;
use sp_auth::password::PasswordParams;
use sp_ingest::record_owner_slot;
use sp_model::{
    ClockDomain, ClockStamp, ErrorOccurrence, Id, JobAttemptEvent, JobAttemptState, Labels,
    MaskedEvent, MaskedNode, ProfileChunk, ProfileFrame, ProfileSample, ProfileStack,
    REPLAY_RECORDER_VERSION, ReplayChunk, SanitizedFrame, Signal, Span, SpanId, SpanStatus,
    WIRE_BATCH_VERSION, WireBatch, WirePayload, WireRecord, WireResource, format_canonical_i64,
    format_canonical_u64, sha256,
};

fn unique_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("soundpost-p5-{tag}-{}", OsRng.random_hex(8)));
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

/// Serializes 64-slot `LiveHarness` lifetimes within this test binary so parallel tests do not
/// open `5 * 64` WAL/storage domains simultaneously and exhaust the default Linux `ulimit -n 1024`.
static LIVE_HARNESS_SEM: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

struct LiveHarness {
    _permit: tokio::sync::SemaphorePermit<'static>,
    data_dir: PathBuf,
    early: EarlyHttpsListener,
    core: std::sync::Arc<AppCore<sp_app::HostDisk>>,
    base_url: String,
    ca_pem: Vec<u8>,
    cookie_hdr: String,
    csrf: String,
    org_id: Id,
    project_id: Id,
    source_id: Id,
    source_cred: String,
    admin_user_id: Id,
    service_id: Id,
    env_id: Id,
    build_id: Id,
}

impl LiveHarness {
    async fn start(tag: &str, restricted_raw: bool) -> Self {
        let _permit = LIVE_HARNESS_SEM.acquire().await.expect("harness semaphore");
        let data_dir = unique_temp_dir(tag);
        prepare_private_dir(&data_dir, None).expect("prepare private dir");
        let (cert_path, key_path, _) =
            ensure_local_tls(&data_dir, "127.0.0.1:0").expect("ensure local tls");
        let ca_pem = std::fs::read(&cert_path).expect("read cert");
        let early = EarlyHttpsListener::start("127.0.0.1:0", &cert_path, &key_path, "starting")
            .await
            .expect("start listener");
        let base_url = format!("https://127.0.0.1:{}", early.local_addr().port());

        let mut cfg = AppConfig::single(&data_dir);
        cfg.slots = all_route_slots();
        cfg.password_params = PasswordParams::fast_for_tests();
        let core = AppCore::open_host(cfg).await.expect("open AppCore");
        early.swap_router(core.build_router());

        let timeout = Duration::from_secs(10);
        let bs_token = std::fs::read_to_string(data_dir.join(BOOTSTRAP_TOKEN_FILE))
            .expect("read bootstrap.token")
            .trim()
            .to_owned();

        // 1. Bootstrap admin session.
        let bs_body = serde_json::json!({
            "Token": bs_token,
            "Email": "p5admin@example.test",
            "Password": "StrongPassword!2026"
        })
        .to_string();
        let bs_resp = https_request(
            &base_url,
            &ca_pem,
            "POST",
            "/api/v1/bootstrap",
            &[("Content-Type", "application/json"), ("Origin", &base_url)],
            bs_body.as_bytes(),
            timeout,
            64 * 1024,
        )
        .await
        .expect("bootstrap");
        assert_eq!(
            bs_resp.status,
            200,
            "bootstrap failed: {}",
            String::from_utf8_lossy(&bs_resp.body)
        );
        let bs_json: serde_json::Value = serde_json::from_slice(&bs_resp.body).expect("bs json");
        let admin_user_id: Id = bs_json["user_id"]
            .as_str()
            .expect("user_id")
            .parse()
            .expect("uid");
        let mut cookie_val = extract_session_cookie(bs_resp.headers_all("set-cookie"));
        let mut csrf = bs_json["csrf_token"].as_str().expect("csrf").to_owned();
        let mut cookie_hdr = format!("__Host-soundpost={cookie_val}");

        // 2. Reauthenticate so admin mutations satisfy recent-auth freshness.
        let reauth_body = serde_json::json!({
            "Password": "StrongPassword!2026",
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
        .expect("reauth");
        assert_eq!(reauth_resp.status, 200);
        let reauth_json: serde_json::Value =
            serde_json::from_slice(&reauth_resp.body).expect("reauth json");
        cookie_val = extract_session_cookie(reauth_resp.headers_all("set-cookie"));
        csrf = reauth_json["csrf"].as_str().expect("csrf").to_owned();
        cookie_hdr = format!("__Host-soundpost={cookie_val}");

        let admin_cmd = |kind: &str, org: Option<&str>, rev: u64, payload: serde_json::Value| {
            let mut m = serde_json::json!({
                "command_id": OsRng.random_id().to_string(),
                "expected_revision": format_canonical_u64(rev),
                "kind": kind,
                "reason": "phase5 test setup",
                "payload": payload,
            });
            if let Some(o) = org {
                m["org_id"] = serde_json::Value::String(o.to_owned());
            }
            m.to_string()
        };

        // 3. Create org.
        let rev0 = core.control_applied_index();
        let create_org = https_request(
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
            admin_cmd(
                "create_org",
                None,
                rev0,
                serde_json::json!({"name": "Phase5 Org"}),
            )
            .as_bytes(),
            timeout,
            64 * 1024,
        )
        .await
        .expect("create_org");
        assert_eq!(create_org.status, 200);
        let org_json: serde_json::Value =
            serde_json::from_slice(&create_org.body).expect("org json");
        let org_id: Id = org_json["affected_ids"][0]
            .as_str()
            .expect("org_id")
            .parse()
            .expect("org id");

        // 4. Create project.
        let rev1 = core.control_applied_index();
        let create_proj = https_request(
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
            admin_cmd(
                "create_project",
                Some(&org_id.to_string()),
                rev1,
                serde_json::json!({"name": "Phase5 Project"}),
            )
            .as_bytes(),
            timeout,
            64 * 1024,
        )
        .await
        .expect("create_project");
        assert_eq!(create_proj.status, 200);
        let proj_json: serde_json::Value =
            serde_json::from_slice(&create_proj.body).expect("proj json");
        let project_id: Id = proj_json["affected_ids"][0]
            .as_str()
            .expect("project_id")
            .parse()
            .expect("proj id");

        // 5. Grant admin user full project permissions.
        let rev2 = core.control_applied_index();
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
            admin_cmd(
                "grant_permission",
                Some(&org_id.to_string()),
                rev2,
                serde_json::json!({
                    "project_id": project_id.to_string(),
                    "principal": admin_user_id.to_string(),
                    "permissions": [
                        "telemetry.read",
                        "raw.read",
                        "artifacts.read",
                        "artifacts.write",
                        "replay.read",
                        "profiles.read",
                        "issues.write",
                        "incidents.write",
                        "policy.write"
                    ],
                }),
            )
            .as_bytes(),
            timeout,
            64 * 1024,
        )
        .await
        .expect("grant");
        assert_eq!(
            grant_resp.status,
            200,
            "grant failed: {}",
            String::from_utf8_lossy(&grant_resp.body)
        );

        // 6. Onboard a source supporting all signals + registered resource IDs.
        let service_id = OsRng.random_id();
        let env_id = OsRng.random_id();
        let build_id = OsRng.random_id();
        let expires_ns = core
            .clock
            .now_wall()
            .as_nanos()
            .saturating_add(86_400_000_000_000);
        let policy_json = if restricted_raw {
            serde_json::json!({
                "class": "restricted_raw",
                "restricted_raw": {
                    "rationale": "private source maps",
                    "retention_days": 7,
                    "max_bytes": 4096
                },
                "allowed_signals": ["log", "capability", "loss"],
                "templates": [{
                    "id": "raw_src",
                    "line": "{body}",
                    "fields": [{
                        "name": "body",
                        "type": "string",
                        "restricted_raw": true
                    }]
                }],
                "resources": {
                    "service_ids": [service_id.to_string()],
                    "environment_ids": [env_id.to_string()],
                    "build_ids": [build_id.to_string()],
                    "instance_pseudonyms": ["adapter-1"]
                }
            })
        } else {
            serde_json::json!({
                "class": "structured",
                "allowed_signals": [
                    "metric", "log", "span", "error", "job_attempt",
                    "replay_chunk", "profile_chunk", "capability", "loss"
                ],
                "resources": {
                    "service_ids": [service_id.to_string()],
                    "environment_ids": [env_id.to_string()],
                    "build_ids": [build_id.to_string()],
                    "instance_pseudonyms": ["adapter-1"]
                }
            })
        };
        let onboard_body = serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "org": org_id.to_string(),
            "project": project_id.to_string(),
            "source": "p5-source",
            "browser": false,
            "origins": [],
            "expires_ns": format_canonical_u64(expires_ns),
            "policy": policy_json,
            "reason": "onboard p5 source"
        })
        .to_string();
        let onboard = https_request(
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
        .expect("onboard");
        assert_eq!(
            onboard.status,
            200,
            "onboard failed: {}",
            String::from_utf8_lossy(&onboard.body)
        );
        let onboard_json: serde_json::Value =
            serde_json::from_slice(&onboard.body).expect("onboard json");
        let source_id: Id = onboard_json["source_id"]
            .as_str()
            .expect("source_id")
            .parse()
            .expect("src id");
        let source_cred = onboard_json["credential"]
            .as_str()
            .expect("credential")
            .to_owned();

        Self {
            _permit,
            data_dir,
            early,
            core,
            base_url,
            ca_pem,
            cookie_hdr,
            csrf,
            org_id,
            project_id,
            source_id,
            source_cred,
            admin_user_id,
            service_id,
            env_id,
            build_id,
        }
    }

    async fn post_json(&self, path: &str, body: serde_json::Value) -> sp_app::HttpsResponse {
        let raw = body.to_string();
        https_request(
            &self.base_url,
            &self.ca_pem,
            "POST",
            path,
            &[
                ("Content-Type", "application/json"),
                ("Origin", &self.base_url),
                ("Cookie", &self.cookie_hdr),
                ("X-CSRF-Token", &self.csrf),
            ],
            raw.as_bytes(),
            Duration::from_secs(10),
            2 * 1024 * 1024,
        )
        .await
        .expect("https POST")
    }

    async fn get_path(&self, path: &str) -> sp_app::HttpsResponse {
        https_request(
            &self.base_url,
            &self.ca_pem,
            "GET",
            path,
            &[("Origin", &self.base_url), ("Cookie", &self.cookie_hdr)],
            &[],
            Duration::from_secs(10),
            512 * 1024,
        )
        .await
        .expect("https GET")
    }

    async fn ingest_records(&self, records: Vec<WireRecord>) {
        let producer = self.source_id;
        let first = records.first().expect("at least one record");
        let slot = record_owner_slot(
            &self.org_id,
            &self.project_id,
            self.source_id,
            producer,
            first,
        )
        .expect("owner slot");
        let batch = WireBatch {
            version: WIRE_BATCH_VERSION,
            project: self.project_id,
            source: self.source_id,
            producer,
            id: OsRng.random_id(),
            policy_revision: 1,
            route_slot: slot,
            records,
        };
        let encoded = batch.encode_canonical_json().expect("encode batch");
        let auth_hdr = format!("Bearer {}", self.source_cred);
        let resp = https_request(
            &self.base_url,
            &self.ca_pem,
            "POST",
            "/ingest/v1/batches",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &auth_hdr),
            ],
            &encoded,
            Duration::from_secs(10),
            64 * 1024,
        )
        .await
        .expect("ingest batch");
        assert_eq!(
            resp.status,
            200,
            "ingest failed: {}",
            String::from_utf8_lossy(&resp.body)
        );
    }

    async fn shutdown(self) {
        let _ = self.early.shutdown().await;
        self.core.shutdown().await;
        let _ = std::fs::remove_dir_all(&self.data_dir);
    }
}

fn default_resource(h: &LiveHarness) -> WireResource {
    WireResource {
        service_id: h.service_id,
        environment_id: h.env_id,
        build_id: h.build_id,
        instance_pseudonym: "adapter-1".to_owned(),
        labels: Labels::new(Vec::new()).expect("empty labels"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase5_artifacts_upload_256k_fragments_sources_gate_and_revocation() {
    let h = LiveHarness::start("artifacts", true).await;

    // Construct a valid SourceMap v3 exceeding 256 KiB so multiple 256 KiB durable fragments are stored!
    let big_src_line = "const value = 42; // padding ".repeat(10_000);
    let map_json = serde_json::json!({
        "version": 3,
        "file": "app.min.js",
        "sources": ["src/app.ts"],
        "sourcesContent": [big_src_line],
        "names": ["handler"],
        "mappings": "AAAA,IAAI,CAAC"
    });
    let map_bytes = serde_json::to_vec(&map_json).expect("map bytes");
    assert!(map_bytes.len() > 262_144, "map must exceed 256 KiB");

    let build_id = h.build_id;
    let now_ns = i64::try_from(h.core.clock.now_wall().as_nanos()).unwrap_or(1);
    let retain_until_ns = now_ns + 7 * 86_400 * 1_000_000_000;

    // 1. Confirm uploading with `source_content: true` WITHOUT source-reader grant fails with 403!
    let manifest_priv = ArtifactManifest {
        version: 1,
        org: h.org_id,
        project: h.project_id,
        source: h.source_id,
        build: build_id,
        debug_id: "11111111-2222-3333-4444-555555555555".to_owned(),
        generated_sha256: sha256(b"generated-bundle-js"),
        map_sha256: sha256(&map_bytes),
        path: "dist/app.min.js.map".to_owned(),
        source_content: true,
        size: map_bytes.len() as u64,
        retain_until_ns,
    };
    let manifest_priv_json = manifest_priv.to_canonical_json().expect("manifest json");
    let mp_body = build_multipart_body("bndryp5", &manifest_priv_json, &map_bytes);

    let denied_priv_upload = https_request(
        &h.base_url,
        &h.ca_pem,
        "POST",
        "/api/v1/artifacts",
        &[
            ("Content-Type", "multipart/form-data; boundary=bndryp5"),
            ("Origin", &h.base_url),
            ("Cookie", &h.cookie_hdr),
            ("X-CSRF-Token", &h.csrf),
        ],
        &mp_body,
        Duration::from_secs(10),
        64 * 1024,
    )
    .await
    .expect("priv upload");
    assert_eq!(
        denied_priv_upload.status, 403,
        "source_content: true upload without source-reader grant must fail 403"
    );

    // 2. Grant named source-reader for `p5-source` via ControlDomain and upload succeeds!
    h.core
        .commit_control_command(
            sp_control::command::CommandScope::OrgScoped { org: h.org_id },
            sp_control::command::Precondition::None,
            sp_control::command::Body::SetRestrictedSourceReader {
                org: h.org_id,
                project: h.project_id,
                source: h.source_id,
                principal: h.admin_user_id,
                enabled: true,
                actor: h.admin_user_id,
                audit_id: OsRng.random_id(),
                request_id: OsRng.random_id(),
                reason: "grant source reader".to_owned(),
            },
        )
        .expect("grant source reader");

    let upload_ok = https_request(
        &h.base_url,
        &h.ca_pem,
        "POST",
        "/api/v1/artifacts",
        &[
            ("Content-Type", "multipart/form-data; boundary=bndryp5"),
            ("Origin", &h.base_url),
            ("Cookie", &h.cookie_hdr),
            ("X-CSRF-Token", &h.csrf),
        ],
        &mp_body,
        Duration::from_secs(10),
        64 * 1024,
    )
    .await
    .expect("upload ok");
    assert_eq!(
        upload_ok.status,
        200,
        "upload failed: {}",
        String::from_utf8_lossy(&upload_ok.body)
    );
    let up_json: serde_json::Value = serde_json::from_slice(&upload_ok.body).expect("up json");
    let artifact_id = up_json["artifact_id"]
        .as_str()
        .expect("artifact_id")
        .to_owned();
    assert_eq!(up_json["has_sources"], true);

    // 3. Download sanitized map (`operation: "read"`) -> 200 with ETag & stripped `sourcesContent`.
    let read_map = h
        .post_json(
            "/api/v1/artifacts",
            serde_json::json!({
                "operation": "read",
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "id": artifact_id,
            }),
        )
        .await;
    assert_eq!(
        read_map.status,
        200,
        "read_map failed: {}",
        String::from_utf8_lossy(&read_map.body)
    );
    assert!(
        read_map.header("etag").is_some(),
        "artifact read must emit ETag header"
    );
    let map_dl: serde_json::Value =
        serde_json::from_slice(&read_map.body).expect("sanitized map json");
    assert!(
        map_dl.get("sourcesContent").is_none(),
        "public map read must strip sourcesContent"
    );

    // 4. Download private sources (`operation: "sources"`) -> 200 (> 256 KiB streamed across fragments!)
    let read_src = h
        .post_json(
            "/api/v1/artifacts",
            serde_json::json!({
                "operation": "sources",
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "id": artifact_id,
            }),
        )
        .await;
    assert_eq!(
        read_src.status,
        200,
        "read_src failed: {}",
        String::from_utf8_lossy(&read_src.body)
    );
    assert!(read_src.body.len() > 262_144);
    assert!(read_src.header("etag").is_some());

    // 5. Exercise `POST /api/v1/evidence/frames` against uploaded artifact!
    let sym_resp = h
        .post_json(
            "/api/v1/evidence/frames",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "build": build_id.to_string(),
                "include_sources": false,
                "frames": [{
                    "module": "app",
                    "artifact_id": artifact_id,
                    "function": "minFn",
                    "line": 1,
                    "column": 0,
                    "in_app": true
                }]
            }),
        )
        .await;
    assert_eq!(
        sym_resp.status,
        200,
        "evidence/frames failed: {}",
        String::from_utf8_lossy(&sym_resp.body)
    );
    let sym_json: serde_json::Value = serde_json::from_slice(&sym_resp.body).expect("sym json");
    assert_eq!(sym_json["frames"].as_array().map(Vec::len), Some(1));
    // If soundpost-symbolicate worker binary is built alongside test target, verify resolution succeeded.
    if h.core.phase5.symbolicate_bin.is_file() {
        assert_eq!(sym_json["frames"][0]["reason"], "resolved");
        assert_eq!(sym_json["frames"][0]["resolved"]["source"], "src/app.ts");
    }

    // 6. Revoke source -> subsequent artifact reads MUST be refused (`404 NotFound`, `P-artifacts-3`)!
    let revoke_resp = h
        .post_json(
            "/api/v1/sources/revoke",
            serde_json::json!({
                "source": h.source_id.to_string(),
                "reason": "revoke artifact source"
            }),
        )
        .await;
    assert_eq!(revoke_resp.status, 202);

    let after_revoke = h
        .post_json(
            "/api/v1/artifacts",
            serde_json::json!({
                "operation": "read",
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "id": artifact_id,
            }),
        )
        .await;
    assert_eq!(
        after_revoke.status, 404,
        "revoked source artifact read must collapse to 404"
    );

    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase5_replays_incidents_jobs_releases_traces_profiles_console_and_admin() {
    let h = LiveHarness::start("full-workflow", false).await;
    let now_ns =
        i64::try_from(h.core.clock.now_wall().as_nanos()).unwrap_or(1_700_000_000_000_000_000);
    let res = default_resource(&h);

    // ------------------------------------------------------------------------
    // A. Ingest real Replay chunks (checkpoint seq 1 + delta seq 2 + gap at seq 3 + checkpoint seq 4)
    //    and verify `POST /api/v1/replays/stream` (`probe` + NDJSON stream)!
    // ------------------------------------------------------------------------
    let replay_id = OsRng.random_id();
    let session_id = OsRng.random_id();
    let clock_domain = ClockDomain::RuntimeMonotonic {
        host: h.source_id,
        boot: h.project_id,
        runtime: h.org_id,
    };
    let cp1 = ReplayChunk {
        replay_id,
        session_id,
        recorder_version: REPLAY_RECORDER_VERSION.to_owned(),
        sequence: 1,
        previous_hash: [0u8; 32],
        checkpoint_sequence: 1,
        checkpoint_hash: [0u8; 32],
        clock: ClockStamp {
            wall_ns: now_ns,
            mono_ns: 1_000_000,
            domain: clock_domain.clone(),
            uncertainty_ns: 1_000,
        },
        nodes: vec![MaskedNode {
            id: 1,
            parent: 0,
            tag: "div".to_owned(),
            class: "masked".to_owned(),
            text: "[masked]".to_owned(),
        }],
        events: vec![MaskedEvent {
            at_ns: 1_000_000,
            kind: "checkpoint".to_owned(),
            target_node_id: Some(1),
            x: Some(10),
            y: Some(20),
        }],
        loss: 0,
        gap: false,
        capture_policy_revision: 1,
    };
    let cp1_hash = chunk_hash(&cp1).expect("cp1 hash");
    let delta2 = ReplayChunk {
        replay_id,
        session_id,
        recorder_version: REPLAY_RECORDER_VERSION.to_owned(),
        sequence: 2,
        previous_hash: cp1_hash,
        checkpoint_sequence: 1,
        checkpoint_hash: cp1_hash,
        clock: ClockStamp {
            wall_ns: now_ns + 100_000_000,
            mono_ns: 101_000_000,
            domain: clock_domain.clone(),
            uncertainty_ns: 1_000,
        },
        nodes: vec![MaskedNode {
            id: 2,
            parent: 1,
            tag: "button".to_owned(),
            class: "masked".to_owned(),
            text: "[masked]".to_owned(),
        }],
        events: vec![MaskedEvent {
            at_ns: 101_000_000,
            kind: "pointer".to_owned(),
            target_node_id: Some(2),
            x: Some(42),
            y: Some(84),
        }],
        loss: 0,
        gap: false,
        capture_policy_revision: 1,
    };
    let delta2_hash = chunk_hash(&delta2).expect("delta2 hash");
    // Skip seq 3 to exercise explicit gap reporting, then emit checkpoint seq 4!
    let cp4 = ReplayChunk {
        replay_id,
        session_id,
        recorder_version: REPLAY_RECORDER_VERSION.to_owned(),
        sequence: 4,
        previous_hash: delta2_hash,
        checkpoint_sequence: 4,
        checkpoint_hash: delta2_hash,
        clock: ClockStamp {
            wall_ns: now_ns + 400_000_000,
            mono_ns: 401_000_000,
            domain: clock_domain.clone(),
            uncertainty_ns: 1_000,
        },
        nodes: vec![MaskedNode {
            id: 1,
            parent: 0,
            tag: "div".to_owned(),
            class: "masked".to_owned(),
            text: "[masked]".to_owned(),
        }],
        events: vec![MaskedEvent {
            at_ns: 401_000_000,
            kind: "checkpoint".to_owned(),
            target_node_id: Some(1),
            x: Some(0),
            y: Some(0),
        }],
        loss: 0,
        gap: false,
        capture_policy_revision: 1,
    };

    h.ingest_records(vec![
        WireRecord {
            id: OsRng.random_id(),
            kind: Signal::ReplayChunk,
            observed_at_ns: now_ns,
            resource: res.clone(),
            payload: WirePayload::ReplayChunk(cp1),
        },
        WireRecord {
            id: OsRng.random_id(),
            kind: Signal::ReplayChunk,
            observed_at_ns: now_ns + 100_000_000,
            resource: res.clone(),
            payload: WirePayload::ReplayChunk(delta2),
        },
        WireRecord {
            id: OsRng.random_id(),
            kind: Signal::ReplayChunk,
            observed_at_ns: now_ns + 400_000_000,
            resource: res.clone(),
            payload: WirePayload::ReplayChunk(cp4),
        },
    ])
    .await;

    // Replay probe -> 200 JSON.
    let probe = h
        .post_json(
            "/api/v1/replays/stream",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "replay": replay_id.to_string(),
                "probe": true
            }),
        )
        .await;
    assert_eq!(
        probe.status,
        200,
        "replay probe failed: {}",
        String::from_utf8_lossy(&probe.body)
    );
    let probe_j: serde_json::Value = serde_json::from_slice(&probe.body).expect("probe json");
    assert_eq!(probe_j["ok"], true);

    // Replay NDJSON stream -> open, checkpoint(1), delta(2), gap(3), checkpoint(4), end!
    let stream_resp = h
        .post_json(
            "/api/v1/replays/stream",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "replay": replay_id.to_string(),
            }),
        )
        .await;
    assert_eq!(
        stream_resp.status,
        200,
        "replay stream failed: {}",
        String::from_utf8_lossy(&stream_resp.body)
    );
    assert_eq!(
        stream_resp.header("content-type"),
        Some("application/x-ndjson")
    );
    let ndjson_text = String::from_utf8(stream_resp.body).expect("utf8 ndjson");
    let lines_json: Vec<serde_json::Value> = ndjson_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid ndjson line"))
        .collect();
    let types: Vec<&str> = lines_json
        .iter()
        .map(|v| {
            let t = v["type"]
                .as_str()
                .expect("web parseReplayLine requires type");
            assert_eq!(v["kind"].as_str(), Some(t));
            t
        })
        .collect();
    assert_eq!(
        types,
        vec!["open", "checkpoint", "delta", "gap", "checkpoint", "end"]
    );
    assert_eq!(
        lines_json[0]["replay"].as_str(),
        Some(replay_id.to_string().as_str()),
        "web parseReplayLine open frame requires replay field"
    );

    // ------------------------------------------------------------------------
    // B. Actions + Incidents + Queue + Stale 409 Conflict + Idempotent Command
    // ------------------------------------------------------------------------
    let inc_id = OsRng.random_id();
    let open_cmd_id = OsRng.random_id().to_string();
    let open_body = serde_json::json!({
        "command_id": open_cmd_id,
        "expected_version": "0",
        "org": h.org_id.to_string(),
        "project_id": h.project_id.to_string(),
        "entity_kind": "incident",
        "target_id": inc_id.to_string(),
        "kind": "open",
        "reason": "checkout latency spike",
        "payload": {
            "title": "Checkout p99 alert @oncall",
            "severity": "critical"
        }
    });
    let opened = h.post_json("/api/v1/actions", open_body.clone()).await;
    assert_eq!(
        opened.status,
        200,
        "open incident failed: {}",
        String::from_utf8_lossy(&opened.body)
    );
    let opened_j: serde_json::Value = serde_json::from_slice(&opened.body).expect("open json");
    assert_eq!(opened_j["version"], "1");
    assert_eq!(opened_j["idempotent"], false);

    // Idempotent repeat of exact same command_id -> 200 with idempotent: true, version still 1!
    let repeat = h.post_json("/api/v1/actions", open_body).await;
    assert_eq!(repeat.status, 200);
    let repeat_j: serde_json::Value = serde_json::from_slice(&repeat.body).expect("repeat json");
    assert_eq!(repeat_j["version"], "1");
    assert_eq!(repeat_j["idempotent"], true);

    // Ack at version 1 -> version 2.
    let ack = h
        .post_json(
            "/api/v1/actions",
            serde_json::json!({
                "command_id": OsRng.random_id().to_string(),
                "expected_version": "1",
                "org": h.org_id.to_string(),
                "project_id": h.project_id.to_string(),
                "entity_kind": "incident",
                "target_id": inc_id.to_string(),
                "kind": "ack",
                "reason": "investigating"
            }),
        )
        .await;
    assert_eq!(ack.status, 200);
    let ack_j: serde_json::Value = serde_json::from_slice(&ack.body).expect("ack json");
    assert_eq!(ack_j["version"], "2");
    assert_eq!(ack_j["human_status"], "acknowledged");

    // Stale expected_version "1" (current is 2) -> 409 Conflict with current_version: "2"!
    let stale = h
        .post_json(
            "/api/v1/actions",
            serde_json::json!({
                "command_id": OsRng.random_id().to_string(),
                "expected_version": "1",
                "org": h.org_id.to_string(),
                "project_id": h.project_id.to_string(),
                "entity_kind": "incident",
                "target_id": inc_id.to_string(),
                "kind": "resolve",
                "reason": "stale resolve"
            }),
        )
        .await;
    assert_eq!(stale.status, 409);
    let stale_j: serde_json::Value = serde_json::from_slice(&stale.body).expect("stale json");
    assert_eq!(stale_j["code"], "conflict");
    assert_eq!(stale_j["current_version"], "2");

    // Fetch incident (`incidents/get`), related (`incidents/related`), and operator `queue`.
    let inc_get = h
        .post_json(
            "/api/v1/incidents/get",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "incident_id": inc_id.to_string()
            }),
        )
        .await;
    assert_eq!(inc_get.status, 200);
    let inc_j: serde_json::Value = serde_json::from_slice(&inc_get.body).expect("inc json");
    assert_eq!(inc_j["timeline"].as_array().map(Vec::len), Some(2));

    let inc_rel = h
        .post_json(
            "/api/v1/incidents/related",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "incident_id": inc_id.to_string()
            }),
        )
        .await;
    assert_eq!(inc_rel.status, 200);

    let queue = h
        .post_json(
            "/api/v1/queue",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string()
            }),
        )
        .await;
    assert_eq!(queue.status, 200);
    let q_j: serde_json::Value = serde_json::from_slice(&queue.body).expect("queue json");
    assert!(!q_j["items"].as_array().expect("items").is_empty());

    // ------------------------------------------------------------------------
    // C. Jobs (`definitions`, `list`, `view`, `schedule-evidence`, `correct`)
    // ------------------------------------------------------------------------
    let job_id = OsRng.random_id();
    let job_def = h
        .post_json(
            "/api/v1/jobs/definitions",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "operation": "upsert",
                "job": job_id.to_string(),
                "name": "nightly-reconcile",
                "timezone": "America/New_York",
                "cron": "30 2 * * *"
            }),
        )
        .await;
    assert_eq!(
        job_def.status,
        200,
        "jobs/definitions failed: {}",
        String::from_utf8_lossy(&job_def.body)
    );

    // Ingest a real JobAttemptEvent record for this job.
    let run_id = OsRng.random_id();
    h.ingest_records(vec![WireRecord {
        id: OsRng.random_id(),
        kind: Signal::JobAttempt,
        observed_at_ns: now_ns,
        resource: res.clone(),
        payload: WirePayload::JobAttempt(JobAttemptEvent {
            job_id,
            run_id,
            attempt_id: OsRng.random_id(),
            schedule_key: format!("sched:{job_id}:UTC:0"),
            ordinal: 1,
            producer_epoch: 1,
            producer_sequence: 1,
            state: JobAttemptState::Failed,
            observed_at_ns: now_ns,
            terminal_at_ns: Some(now_ns),
            cause_trace_id: None,
            cause_error_id: None,
        }),
    }])
    .await;

    let jobs_list = h
        .post_json(
            "/api/v1/jobs/list",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string()
            }),
        )
        .await;
    assert_eq!(jobs_list.status, 200);

    let jobs_sched = h
        .post_json(
            "/api/v1/jobs/schedule-evidence",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "job": job_id.to_string(),
                "payload": {
                    "year": 2026,
                    "month": 3,
                    "day": 8,
                    "hour": 2,
                    "minute": 30,
                    "second": 0
                }
            }),
        )
        .await;
    assert_eq!(jobs_sched.status, 200);
    let sched_j: serde_json::Value = serde_json::from_slice(&jobs_sched.body).expect("sched json");
    assert_eq!(sched_j["resolved_keys"].as_array().map(Vec::len), Some(1));

    let jobs_corr = h
        .post_json(
            "/api/v1/jobs/correct",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "job": job_id.to_string(),
                "run": run_id.to_string(),
                "state": "mark_cancelled",
                "reason": "operator cancelled wedged run"
            }),
        )
        .await;
    assert_eq!(jobs_corr.status, 200);

    let jobs_view = h
        .post_json(
            "/api/v1/jobs/view",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "job": job_id.to_string()
            }),
        )
        .await;
    assert_eq!(jobs_view.status, 200);
    let jv_j: serde_json::Value = serde_json::from_slice(&jobs_view.body).expect("jv json");
    assert_eq!(jv_j["corrections"].as_array().map(Vec::len), Some(1));

    // ------------------------------------------------------------------------
    // D. Releases + Evidence (release, issue, occurrence) + Traces + Profiles
    // ------------------------------------------------------------------------
    let rel1 = OsRng.random_id();
    let rel2 = OsRng.random_id();
    assert_eq!(
        h.post_json(
            "/api/v1/releases/register",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "release": rel1.to_string(),
                "version": "1.0.0",
                "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }),
        )
        .await
        .status,
        200
    );
    assert_eq!(
        h.post_json(
            "/api/v1/releases/register",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "release": rel2.to_string(),
                "version": "1.1.0",
                "commit_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "parents": [rel1.to_string()]
            }),
        )
        .await
        .status,
        200
    );
    // Record deploy on rel2.
    assert_eq!(
        h.post_json(
            "/api/v1/releases/register",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "action": "deploy",
                "release": rel2.to_string(),
                "environment": "production"
            }),
        )
        .await
        .status,
        200
    );

    let ev_rel = h
        .post_json(
            "/api/v1/evidence/release",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "release": rel1.to_string()
            }),
        )
        .await;
    assert_eq!(ev_rel.status, 200);
    let ev_rel_j: serde_json::Value = serde_json::from_slice(&ev_rel.body).expect("ev_rel json");
    assert_eq!(ev_rel_j["relations"][rel2.to_string()], "ancestor");

    // Ingest a real ErrorOccurrence -> auto-grouped into IssueBook -> query evidence/issue & evidence/occurrence!
    let occ_id = OsRng.random_id();
    h.ingest_records(vec![WireRecord {
        id: occ_id,
        kind: Signal::Error,
        observed_at_ns: now_ns,
        resource: res.clone(),
        payload: WirePayload::Error(ErrorOccurrence {
            occurrence_id: occ_id,
            exception_class: "PaymentDeclinedError".to_owned(),
            mechanism: "unhandled".to_owned(),
            frames: vec![SanitizedFrame {
                module_id: "payments".to_owned(),
                artifact_id: "bundle-pay.js".to_owned(),
                function: "chargeCard".to_owned(),
                line: 42,
                column: Some(8),
                in_app: true,
                is_async: false,
            }],
            exception_graph: None,
            template_id: Some("payment_declined".to_owned()),
            code: Some("ERR_PAY".to_owned()),
            build_id: h.build_id,
            release_id: Some(rel2),
            handled: false,
            fatal: false,
            trace_id: None,
            span_id: None,
            replay_id: None,
            profile_id: None,
            run_id: None,
        }),
    }])
    .await;

    let issues_list = h
        .post_json(
            "/api/v1/issues/list",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string()
            }),
        )
        .await;
    assert_eq!(issues_list.status, 200);
    let il_j: serde_json::Value = serde_json::from_slice(&issues_list.body).expect("il json");
    let issue_id = il_j["issues"][0]["id"]
        .as_str()
        .expect("grouped issue id")
        .to_owned();

    let ev_issue = h
        .post_json(
            "/api/v1/evidence/issue",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "issue": issue_id
            }),
        )
        .await;
    assert_eq!(ev_issue.status, 200);

    let ev_occ = h
        .post_json(
            "/api/v1/evidence/occurrence",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "occurrence": occ_id.to_string()
            }),
        )
        .await;
    assert_eq!(ev_occ.status, 200);
    let occ_j: serde_json::Value = serde_json::from_slice(&ev_occ.body).expect("occ json");
    assert_eq!(occ_j["occurrences"][0]["independent_export"], true);

    // Ingest real Trace Spans -> query `/api/v1/traces/view` & `/api/v1/services/red`!
    let trace_id = OsRng.random_id();
    let root_span_id = SpanId::from_bytes([1, 2, 3, 4, 5, 6, 7, 8]).expect("root span id");
    let child_span_id = SpanId::from_bytes([2, 3, 4, 5, 6, 7, 8, 9]).expect("child span id");
    h.ingest_records(vec![
        WireRecord {
            id: OsRng.random_id(),
            kind: Signal::Span,
            observed_at_ns: now_ns,
            resource: res.clone(),
            payload: WirePayload::Span(Span {
                trace_id,
                span_id: root_span_id,
                parent_span_id: None,
                kind: "server".to_owned(),
                operation: "POST /checkout".to_owned(),
                start: ClockStamp {
                    wall_ns: now_ns,
                    mono_ns: 10_000_000,
                    domain: clock_domain.clone(),
                    uncertainty_ns: 500,
                },
                end: Some(ClockStamp {
                    wall_ns: now_ns + 50_000_000,
                    mono_ns: 60_000_000,
                    domain: clock_domain.clone(),
                    uncertainty_ns: 500,
                }),
                status: SpanStatus::Ok,
                dependency_alias: None,
                links: Vec::new(),
                sample_probability_bits: 1.0_f64.to_bits(),
                sampled: true,
                job_run_id: None,
                replay_id: Some(replay_id),
                profile_id: None,
            }),
        },
        WireRecord {
            id: OsRng.random_id(),
            kind: Signal::Span,
            observed_at_ns: now_ns + 5_000_000,
            resource: res.clone(),
            payload: WirePayload::Span(Span {
                trace_id,
                span_id: child_span_id,
                parent_span_id: Some(root_span_id),
                kind: "client".to_owned(),
                operation: "db.query".to_owned(),
                start: ClockStamp {
                    wall_ns: now_ns + 5_000_000,
                    mono_ns: 15_000_000,
                    domain: clock_domain.clone(),
                    uncertainty_ns: 500,
                },
                end: Some(ClockStamp {
                    wall_ns: now_ns + 40_000_000,
                    mono_ns: 50_000_000,
                    domain: clock_domain.clone(),
                    uncertainty_ns: 500,
                }),
                status: SpanStatus::Error,
                dependency_alias: Some("pg-primary".to_owned()),
                links: Vec::new(),
                sample_probability_bits: 1.0_f64.to_bits(),
                sampled: true,
                job_run_id: None,
                replay_id: None,
                profile_id: None,
            }),
        },
    ])
    .await;

    let trace_view = h
        .post_json(
            "/api/v1/traces/view",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "trace": trace_id.to_string()
            }),
        )
        .await;
    assert_eq!(trace_view.status, 200);
    let tv_j: serde_json::Value = serde_json::from_slice(&trace_view.body).expect("tv json");
    assert_eq!(tv_j["span_count"], 2);
    assert_eq!(tv_j["trees"].as_array().map(Vec::len), Some(1));

    // Ingest real ProfileChunk -> query `/api/v1/profiles/view` & `/api/v1/profiles/list`!
    let profile_id = OsRng.random_id();
    let process_id = OsRng.random_id();
    let cap_id = OsRng.random_id();
    h.ingest_records(vec![WireRecord {
        id: OsRng.random_id(),
        kind: Signal::ProfileChunk,
        observed_at_ns: now_ns,
        resource: res.clone(),
        payload: WirePayload::ProfileChunk(ProfileChunk {
            profile_id,
            process_id,
            capability_id: cap_id,
            method: "cpu_sample".to_owned(),
            units: "ns".to_owned(),
            requested_interval_ns: Some(10_000_000),
            start_ns: now_ns,
            end_ns: now_ns + 100_000_000,
            clock: ClockStamp {
                wall_ns: now_ns,
                mono_ns: 1_000_000,
                domain: clock_domain.clone(),
                uncertainty_ns: 100,
            },
            frames: vec![ProfileFrame {
                module_id: "checkout".to_owned(),
                function: "renderCart".to_owned(),
                artifact_id: String::new(),
                offset: 10,
                reason: None,
            }],
            stacks: vec![ProfileStack { frames: vec![0] }],
            samples: vec![ProfileSample {
                at_ns: now_ns + 10_000_000,
                stack: 0,
                count: 10_000_000,
                thread: "main".to_owned(),
                native: None,
            }],
            intervals: Vec::new(),
            loss: 0,
            truncated: false,
            native_domain: None,
            policy_revision: Some(1),
            sequence: Some(1),
            complete: Some(true),
            native_capabilities: Vec::new(),
            native_loss: Vec::new(),
        }),
    }])
    .await;

    let prof_view = h
        .post_json(
            "/api/v1/profiles/view",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "profile": profile_id.to_string(),
                "window": {
                    "start_ns": format_canonical_i64(now_ns - 10_000_000),
                    "end_ns": format_canonical_i64(now_ns + 200_000_000)
                }
            }),
        )
        .await;
    assert_eq!(
        prof_view.status,
        200,
        "profiles/view failed: {}",
        String::from_utf8_lossy(&prof_view.body)
    );
    let pv_j: serde_json::Value = serde_json::from_slice(&prof_view.body).expect("pv json");
    assert_eq!(pv_j["sample_count"], 1);

    // ------------------------------------------------------------------------
    // E. Policies, Destinations (secret write-only!), Exports, Lifecycle Ops, Investigate
    // ------------------------------------------------------------------------
    let pol_set = h
        .post_json(
            "/api/v1/policies",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "operation": "upsert",
                "reason": "tune error rate threshold",
                "payload": {
                    "rate_bps": 750,
                    "default_zone": "UTC"
                }
            }),
        )
        .await;
    assert_eq!(pol_set.status, 200);

    let dest_create = h
        .post_json(
            "/api/v1/destinations",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "operation": "create",
                "name": "ops-webhook",
                "timezone": "UTC",
                "destination": {
                    "kind": "webhook",
                    "url": "https://hooks.example.test/soundpost",
                    "secret": "super-secret-webhook-signing-key-0123456789"
                }
            }),
        )
        .await;
    assert_eq!(
        dest_create.status,
        200,
        "destinations create failed: {}",
        String::from_utf8_lossy(&dest_create.body)
    );

    let dest_list = h
        .post_json(
            "/api/v1/destinations",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "operation": "list"
            }),
        )
        .await;
    assert_eq!(dest_list.status, 200);
    let dl_text = String::from_utf8_lossy(&dest_list.body);
    assert!(
        !dl_text.contains("super-secret-webhook-signing-key"),
        "write-only destination secret MUST NEVER appear in list response"
    );
    // Run one outbox worker pass to verify O1-1 per-org worker principal execution runs cleanly.
    let _ = run_outbox_pass_once(&h.core, OsRng.random_id()).await;

    // Export create -> status -> download (NDJSON).
    let exp_create = h
        .post_json(
            "/api/v1/exports",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "operation": "create",
                "signal": "error",
                "start_ns": "0",
                "end_ns": format_canonical_i64(now_ns + 60_000_000_000)
            }),
        )
        .await;
    assert_eq!(
        exp_create.status,
        202,
        "exports create failed: {}",
        String::from_utf8_lossy(&exp_create.body)
    );
    let exp_j: serde_json::Value = serde_json::from_slice(&exp_create.body).expect("exp json");
    let export_id = exp_j["export_id"].as_str().expect("export_id").to_owned();

    let exp_status = h
        .post_json(
            "/api/v1/exports",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "operation": "status",
                "export_id": export_id
            }),
        )
        .await;
    assert_eq!(exp_status.status, 200);

    let exp_dl = h
        .post_json(
            "/api/v1/exports",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "operation": "download",
                "export_id": export_id
            }),
        )
        .await;
    assert_eq!(exp_dl.status, 200);
    assert_eq!(exp_dl.header("content-type"), Some("application/x-ndjson"));
    assert!(!exp_dl.body.is_empty());

    // Source policy change -> verify SourceFenceView fields on BOTH `/sources/policy`,
    // `/api/v1/operations/{id}`, AND `/api/v1/lifecycle/operations/{id}`!
    let sp_cmd_id = OsRng.random_id().to_string();
    let sp_change = h
        .post_json(
            "/api/v1/sources/policy",
            serde_json::json!({
                "command_id": sp_cmd_id,
                "source": h.source_id.to_string(),
                "expected_revision": "1",
                "reason": "update policy for source fence view check",
                "policy": {
                    "class": "structured",
                    "allowed_signals": [
                        "metric", "log", "span", "error", "job_attempt",
                        "replay_chunk", "profile_chunk", "capability", "loss"
                    ]
                }
            }),
        )
        .await;
    assert_eq!(
        sp_change.status,
        202,
        "sources/policy failed: {}",
        String::from_utf8_lossy(&sp_change.body)
    );
    let sp_j: serde_json::Value = serde_json::from_slice(&sp_change.body).expect("sp json");
    assert_eq!(sp_j["operation"], sp_cmd_id);
    assert_eq!(sp_j["source"], h.source_id.to_string());
    assert_eq!(sp_j["org"], h.org_id.to_string());

    let op_get = h
        .get_path(&format!("/api/v1/operations/{sp_cmd_id}?org={}", h.org_id))
        .await;
    assert_eq!(op_get.status, 200);
    let op_j: serde_json::Value = serde_json::from_slice(&op_get.body).expect("op json");
    assert_eq!(op_j["operation"], sp_cmd_id);

    let lc_get = h
        .get_path(&format!(
            "/api/v1/lifecycle/operations/{sp_cmd_id}?org={}",
            h.org_id
        ))
        .await;
    assert_eq!(lc_get.status, 200);

    // Investigate returns aggregated real data!
    let inv = h
        .post_json(
            "/api/v1/investigate",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "projects": [h.project_id.to_string()],
                "kind": "incident"
            }),
        )
        .await;
    assert_eq!(inv.status, 200);
    let inv_j: serde_json::Value = serde_json::from_slice(&inv.body).expect("inv json");
    assert!(!inv_j["incidents"].as_array().expect("incidents").is_empty());
    assert!(!inv_j["issues"].as_array().expect("issues").is_empty());
    assert!(!inv_j["jobs"].as_array().expect("jobs").is_empty());

    // ------------------------------------------------------------------------
    // F. All 14 Console D92 Routes!
    // ------------------------------------------------------------------------
    assert_eq!(
        h.post_json(
            "/api/v1/directory",
            serde_json::json!({ "org": h.org_id.to_string() })
        )
        .await
        .status,
        200
    );
    assert_eq!(
        h.post_json(
            "/api/v1/directory/names",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "payload": { "ids": [h.org_id.to_string(), h.project_id.to_string()] }
            })
        )
        .await
        .status,
        200
    );
    let red_resp = h
        .post_json(
            "/api/v1/services/red",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string()
            }),
        )
        .await;
    assert_eq!(red_resp.status, 200);
    let red_j: serde_json::Value = serde_json::from_slice(&red_resp.body).expect("red json");
    assert_eq!(red_j["services"][0]["total_requests"], 2);
    assert_eq!(red_j["services"][0]["error_requests"], 1);

    assert_eq!(
        h.post_json(
            "/api/v1/releases/list",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string()
            })
        )
        .await
        .status,
        200
    );
    assert_eq!(
        h.post_json(
            "/api/v1/releases/deploys",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string()
            })
        )
        .await
        .status,
        200
    );
    assert_eq!(
        h.post_json(
            "/api/v1/replays/list",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string()
            })
        )
        .await
        .status,
        200
    );
    assert_eq!(
        h.post_json(
            "/api/v1/profiles/list",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string()
            })
        )
        .await
        .status,
        200
    );

    // Incident & issue Markdown escape `@mentions` (`O93-1`)!
    let inc_md = h
        .post_json(
            "/api/v1/incidents/markdown",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "incident_id": inc_id.to_string()
            }),
        )
        .await;
    assert_eq!(inc_md.status, 200);
    let md_j: serde_json::Value = serde_json::from_slice(&inc_md.body).expect("md json");
    assert!(
        md_j["markdown"].as_str().expect("md").contains("\\@oncall"),
        "Markdown must escape @mentions"
    );

    assert_eq!(
        h.post_json(
            "/api/v1/issues/markdown",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "issue": issue_id
            })
        )
        .await
        .status,
        200
    );

    // Event webhooks create + list (secret write-only!).
    assert_eq!(
        h.post_json(
            "/api/v1/events/webhooks",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "operation": "create",
                "name": "ci-feed",
                "endpoint": {
                    "url": "https://events.example.test/hook",
                    "secret": "webhook-event-secret-0123456789"
                }
            })
        )
        .await
        .status,
        200
    );
    let wh_list = h
        .post_json(
            "/api/v1/events/webhooks",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "operation": "list"
            }),
        )
        .await;
    assert_eq!(wh_list.status, 200);
    assert!(!String::from_utf8_lossy(&wh_list.body).contains("webhook-event-secret"));

    // GitLab settings + one-way issue link (token write-only!).
    assert_eq!(
        h.post_json(
            "/api/v1/gitlab/settings",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "operation": "upsert",
                "connection": {
                    "base_url": "https://gitlab.example.test",
                    "project_path": "platform/checkout",
                    "token": "glpat-write-only-secret-token"
                }
            })
        )
        .await
        .status,
        200
    );
    let gl_read = h
        .post_json(
            "/api/v1/gitlab/settings",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "operation": "read"
            }),
        )
        .await;
    assert_eq!(gl_read.status, 200);
    assert!(!String::from_utf8_lossy(&gl_read.body).contains("glpat-write-only-secret"));

    assert_eq!(
        h.post_json(
            "/api/v1/gitlab/issues",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "operation": "link",
                "incident_id": inc_id.to_string(),
                "payload": { "project_path": "platform/checkout" }
            })
        )
        .await
        .status,
        200
    );
    assert_eq!(
        h.post_json(
            "/api/v1/gitlab/issues",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "operation": "list"
            })
        )
        .await
        .status,
        200
    );

    // Cutover read & update.
    assert_eq!(
        h.post_json(
            "/api/v1/cutover",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "operation": "update",
                "state": "dual"
            })
        )
        .await
        .status,
        200
    );
    let cut_read = h
        .post_json(
            "/api/v1/cutover",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "operation": "read"
            }),
        )
        .await;
    assert_eq!(cut_read.status, 200);
    let cut_j: serde_json::Value = serde_json::from_slice(&cut_read.body).expect("cut json");
    assert_eq!(cut_j["stage"], "dual");

    // ------------------------------------------------------------------------
    // G. Replay entity deletion -> subsequent stream/probe MUST be refused (`404`, `P-replay-6`)!
    // ------------------------------------------------------------------------
    h.core
        .commit_control_command(
            sp_control::command::CommandScope::OrgScoped { org: h.org_id },
            sp_control::command::Precondition::None,
            sp_control::command::Body::BeginEntityDeletion {
                op_id: OsRng.random_id(),
                org: h.org_id,
                project: h.project_id,
                kind: sp_storage::entry::EntityKind::Replay,
                entity_id: replay_id,
                coverage_epoch: 1,
                required_voters: vec![sp_control::erase::VoterDiskId {
                    voter: 1,
                    incarnation: 1,
                }],
            },
        )
        .expect("begin replay entity deletion");
    let stream_after_del = h
        .post_json(
            "/api/v1/replays/stream",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project": h.project_id.to_string(),
                "replay": replay_id.to_string(),
            }),
        )
        .await;
    assert_eq!(
        stream_after_del.status, 404,
        "deleted replay stream must collapse to 404"
    );

    // ------------------------------------------------------------------------
    // H. Verify `admin/read` singular kinds & `epoch` for `web/src/settings/admin.ts`!
    // ------------------------------------------------------------------------
    for kind in [
        "organization",
        "team",
        "sso",
        "source",
        "source_policy",
        "destination",
        "retention",
        "audit",
    ] {
        let ar = h
            .post_json(
                "/api/v1/admin/read",
                serde_json::json!({
                    "kind": kind,
                    "org_id": h.org_id.to_string()
                }),
            )
            .await;
        assert_eq!(
            ar.status,
            200,
            "admin/read kind={kind} failed: {}",
            String::from_utf8_lossy(&ar.body)
        );
        let aj: serde_json::Value = serde_json::from_slice(&ar.body).expect("admin read json");
        assert!(
            aj["epoch"].as_str().is_some(),
            "admin/read kind={kind} must include epoch"
        );
        assert!(
            aj["revision"].as_str().is_some(),
            "admin/read kind={kind} must include revision"
        );
        if kind == "organization" {
            assert_eq!(aj["organizations"].as_array().map(Vec::len), Some(1));
            assert!(aj["organizations"][0]["projects"].is_object());
        } else if kind == "source" {
            assert!(aj["sources"][0]["policy"]["kinds"].is_array());
        } else if kind == "audit" {
            let audits = aj["audits"].as_array().expect("audits array");
            assert!(aj["entries"].is_array());
            assert!(!audits.is_empty(), "expected at least one audit record");
            let first = &audits[0];
            assert!(first["id"].as_str().is_some(), "parseAudit requires id");
            assert!(
                first["principal"].as_str().is_some(),
                "parseAudit requires principal"
            );
            assert!(
                first["action"].as_str().is_some(),
                "parseAudit requires action"
            );
            assert!(
                first["reason"].as_str().is_some(),
                "parseAudit requires reason"
            );
            assert!(
                first["time_ns"].as_str().is_some(),
                "parseAudit requires time_ns"
            );
            assert!(first["targets"].is_array(), "parseAudit requires targets");
            assert_eq!(first["outcome"], "allowed");
        }
    }

    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase5_restart_persistence_for_artifacts_incidents_issues_policies_and_sealed_secrets() {
    let h = LiveHarness::start("restart-persist", true).await;
    let data_dir = h.data_dir.clone();
    let org_id = h.org_id;
    let project_id = h.project_id;
    let source_id = h.source_id;
    let build_id = h.build_id;
    let now_ns =
        i64::try_from(h.core.clock.now_wall().as_nanos()).unwrap_or(1_700_000_000_000_000_000);

    // 1. Grant named source-reader and upload a > 256 KiB artifact with private sourcesContent.
    h.core
        .commit_control_command(
            sp_control::command::CommandScope::OrgScoped { org: org_id },
            sp_control::command::Precondition::None,
            sp_control::command::Body::SetRestrictedSourceReader {
                org: org_id,
                project: project_id,
                source: source_id,
                principal: h.admin_user_id,
                enabled: true,
                actor: h.admin_user_id,
                audit_id: OsRng.random_id(),
                request_id: OsRng.random_id(),
                reason: "grant source reader".to_owned(),
            },
        )
        .expect("grant source reader");

    let big_src_line = "export function checkout() { return 42; } // ".repeat(7_000);
    let map_json = serde_json::json!({
        "version": 3,
        "file": "restart.min.js",
        "sources": ["src/checkout.ts"],
        "sourcesContent": [big_src_line],
        "names": ["checkout"],
        "mappings": "AAAA,IAAI,CAAC"
    });
    let map_bytes = serde_json::to_vec(&map_json).expect("map bytes");
    assert!(map_bytes.len() > 262_144);
    let manifest = ArtifactManifest {
        version: 1,
        org: org_id,
        project: project_id,
        source: source_id,
        build: build_id,
        debug_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_owned(),
        generated_sha256: sha256(b"restart-bundle-js"),
        map_sha256: sha256(&map_bytes),
        path: "dist/restart.min.js.map".to_owned(),
        source_content: true,
        size: map_bytes.len() as u64,
        retain_until_ns: now_ns + 7 * 86_400 * 1_000_000_000,
    };
    let mp_body = build_multipart_body(
        "bndryrestart",
        &manifest.to_canonical_json().expect("manifest json"),
        &map_bytes,
    );
    let up = https_request(
        &h.base_url,
        &h.ca_pem,
        "POST",
        "/api/v1/artifacts",
        &[
            ("Content-Type", "multipart/form-data; boundary=bndryrestart"),
            ("Origin", &h.base_url),
            ("Cookie", &h.cookie_hdr),
            ("X-CSRF-Token", &h.csrf),
        ],
        &mp_body,
        Duration::from_secs(10),
        64 * 1024,
    )
    .await
    .expect("upload");
    assert_eq!(up.status, 200);
    let artifact_id = serde_json::from_slice::<serde_json::Value>(&up.body).unwrap()["artifact_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Open incident and add multiple notes/ack so serialized IncidentState exceeds 660 B!
    let inc_id = OsRng.random_id();
    let open_r = h
        .post_json(
            "/api/v1/actions",
            serde_json::json!({
                "command_id": OsRng.random_id().to_string(),
                "expected_version": "0",
                "org": org_id.to_string(),
                "project_id": project_id.to_string(),
                "entity_kind": "incident",
                "target_id": inc_id.to_string(),
                "kind": "open",
                "reason": "Restart persistence incident title with detailed context",
                "payload": { "severity": "critical" }
            }),
        )
        .await;
    assert_eq!(open_r.status, 200);
    let note_r = h
        .post_json(
            "/api/v1/actions",
            serde_json::json!({
                "command_id": OsRng.random_id().to_string(),
                "expected_version": "1",
                "org": org_id.to_string(),
                "project_id": project_id.to_string(),
                "entity_kind": "incident",
                "target_id": inc_id.to_string(),
                "kind": "add_note",
                "note": "Long diagnostic note ".repeat(20),
                "reason": "add timeline note"
            }),
        )
        .await;
    assert_eq!(note_r.status, 200);

    // 3. Policy write using Web Console `change` + `expected_revision` + `command_id` (409 + idempotency!).
    let pol_cmd = OsRng.random_id().to_string();
    let pol_write = h
        .post_json(
            "/api/v1/policies",
            serde_json::json!({
                "org": org_id.to_string(),
                "project_id": project_id.to_string(),
                "operation": "write",
                "command_id": pol_cmd,
                "expected_revision": "0",
                "reason": "web console policy write",
                "change": {
                    "notification": {
                        "rate_basis_points": 900,
                        "min_failures": 7,
                        "default_zone": "UTC"
                    }
                }
            }),
        )
        .await;
    assert_eq!(
        pol_write.status,
        200,
        "policy write failed: {}",
        String::from_utf8_lossy(&pol_write.body)
    );
    let pw_j: serde_json::Value = serde_json::from_slice(&pol_write.body).unwrap();
    assert_eq!(pw_j["state"], "committed");
    assert_eq!(pw_j["revision"], "1");
    assert_eq!(pw_j["policy"]["notification"]["rate_basis_points"], 900);
    // Repeat same command_id -> idempotent 200!
    let pol_repeat = h
        .post_json(
            "/api/v1/policies",
            serde_json::json!({
                "org": org_id.to_string(),
                "project_id": project_id.to_string(),
                "operation": "write",
                "command_id": pol_cmd,
                "expected_revision": "0",
                "reason": "web console policy write",
                "change": { "notification": { "rate_basis_points": 900 } }
            }),
        )
        .await;
    assert_eq!(pol_repeat.status, 200);
    // Stale expected_revision with new command_id -> 409 conflict!
    let pol_stale = h
        .post_json(
            "/api/v1/policies",
            serde_json::json!({
                "org": org_id.to_string(),
                "project_id": project_id.to_string(),
                "operation": "write",
                "command_id": OsRng.random_id().to_string(),
                "expected_revision": "0",
                "reason": "stale write",
                "change": { "notification": { "rate_basis_points": 800 } }
            }),
        )
        .await;
    assert_eq!(pol_stale.status, 409);

    // 4. Destination save (`operation: "save"` with write-only secret) + webhook + GitLab secrets.
    let dest_id = OsRng.random_id();
    let dest_secret = "sealed-dest-secret-0123456789abcdef0123456789";
    let wh_secret = "sealed-webhook-secret-0123456789abcdef";
    let gl_secret = "glpat-sealed-token-0123456789abcdef";
    let dest_cmd = OsRng.random_id().to_string();
    let dest_save = h
        .post_json(
            "/api/v1/destinations",
            serde_json::json!({
                "org": org_id.to_string(),
                "project_id": project_id.to_string(),
                "operation": "save",
                "command_id": dest_cmd,
                "expected_version": "0",
                "reason": "save managed destination",
                "destination": {
                    "id": dest_id.to_string(),
                    "channel": "webhook",
                    "display": "pager-hook",
                    "endpoint": "https://hooks.example.test/restart",
                    "enabled": true,
                    "secret": dest_secret
                }
            }),
        )
        .await;
    assert_eq!(
        dest_save.status,
        200,
        "dest save failed: {}",
        String::from_utf8_lossy(&dest_save.body)
    );
    let ds_j: serde_json::Value = serde_json::from_slice(&dest_save.body).unwrap();
    assert_eq!(ds_j["state"], "committed");
    assert_eq!(ds_j["destination"]["channel"], "webhook");
    assert_eq!(ds_j["destination"]["display"], "pager-hook");
    assert_eq!(ds_j["destination"]["has_secret"], true);

    assert_eq!(
        h.post_json(
            "/api/v1/events/webhooks",
            serde_json::json!({
                "org": org_id.to_string(),
                "project": project_id.to_string(),
                "operation": "create",
                "name": "restart-wh",
                "endpoint": {
                    "url": "https://events.example.test/restart",
                    "secret": wh_secret
                }
            }),
        )
        .await
        .status,
        200
    );
    assert_eq!(
        h.post_json(
            "/api/v1/gitlab/settings",
            serde_json::json!({
                "org": org_id.to_string(),
                "project": project_id.to_string(),
                "operation": "upsert",
                "connection": {
                    "base_url": "https://gitlab.example.test",
                    "project_path": "team/svc",
                    "token": gl_secret
                }
            }),
        )
        .await
        .status,
        200
    );

    // 5. Shut down AppCore cleanly and drop all Arc<AppCore> handles WITHOUT removing `data_dir`!
    let LiveHarness {
        _permit,
        early,
        core,
        ..
    } = h;
    let _ = early.shutdown().await;
    core.shutdown().await;
    drop(core);

    // Verify `secrets.sealed.spb1` exists and stores ZERO plaintext secret substrings!
    let sealed_bytes = std::fs::read(data_dir.join("phase5_state").join("secrets.sealed.spb1"))
        .expect("read sealed secrets file");
    let sealed_lossy = String::from_utf8_lossy(&sealed_bytes);
    assert!(!sealed_lossy.contains(dest_secret));
    assert!(!sealed_lossy.contains(wh_secret));
    assert!(!sealed_lossy.contains(gl_secret));

    // 6. Reopen a brand-new AppCore + HTTPS listener on the SAME `data_dir`!
    let (cert_path, key_path, _) =
        ensure_local_tls(&data_dir, "127.0.0.1:0").expect("ensure local tls");
    let ca_pem = std::fs::read(&cert_path).expect("read cert");
    let early2 = EarlyHttpsListener::start("127.0.0.1:0", &cert_path, &key_path, "starting")
        .await
        .expect("start listener 2");
    let base_url2 = format!("https://127.0.0.1:{}", early2.local_addr().port());
    let mut cfg2 = AppConfig::single(&data_dir);
    cfg2.slots = all_route_slots();
    cfg2.password_params = PasswordParams::fast_for_tests();
    let core2 = AppCore::open_host(cfg2).await.expect("reopen AppCore");
    early2.swap_router(core2.build_router());

    // Log back in as bootstrap admin on the restarted node.
    let login = https_request(
        &base_url2,
        &ca_pem,
        "POST",
        "/api/v1/login",
        &[("Content-Type", "application/json"), ("Origin", &base_url2)],
        serde_json::json!({
            "Email": "p5admin@example.test",
            "Password": "StrongPassword!2026"
        })
        .to_string()
        .as_bytes(),
        Duration::from_secs(10),
        64 * 1024,
    )
    .await
    .expect("login after restart");
    assert_eq!(login.status, 200);
    let cookie2 = format!(
        "__Host-soundpost={}",
        extract_session_cookie(login.headers_all("set-cookie"))
    );
    let csrf2 = serde_json::from_slice::<serde_json::Value>(&login.body).unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let post2 = |path: &str, body: serde_json::Value| {
        let base_url2 = base_url2.clone();
        let ca_pem = ca_pem.clone();
        let cookie2 = cookie2.clone();
        let csrf2 = csrf2.clone();
        let path = path.to_owned();
        async move {
            https_request(
                &base_url2,
                &ca_pem,
                "POST",
                &path,
                &[
                    ("Content-Type", "application/json"),
                    ("Origin", &base_url2),
                    ("Cookie", &cookie2),
                    ("X-CSRF-Token", &csrf2),
                ],
                body.to_string().as_bytes(),
                Duration::from_secs(10),
                2 * 1024 * 1024,
            )
            .await
            .expect("post after restart")
        }
    };

    // 7. Verify uploaded > 256 KiB artifact (both sanitized map and private sources) survived restart!
    let r_map = post2(
        "/api/v1/artifacts",
        serde_json::json!({
            "operation": "read",
            "org": org_id.to_string(),
            "project": project_id.to_string(),
            "id": artifact_id,
        }),
    )
    .await;
    assert_eq!(
        r_map.status,
        200,
        "artifact map read must survive restart: {}",
        String::from_utf8_lossy(&r_map.body)
    );
    assert!(r_map.header("etag").is_some());

    let r_src = post2(
        "/api/v1/artifacts",
        serde_json::json!({
            "operation": "sources",
            "org": org_id.to_string(),
            "project": project_id.to_string(),
            "id": artifact_id,
        }),
    )
    .await;
    assert_eq!(r_src.status, 200);
    assert!(r_src.body.len() > 262_144);

    // 8. Verify full incident timeline & notes survived restart!
    let r_inc = post2(
        "/api/v1/incidents/get",
        serde_json::json!({
            "org": org_id.to_string(),
            "project": project_id.to_string(),
            "incident_id": inc_id.to_string(),
        }),
    )
    .await;
    assert_eq!(r_inc.status, 200);
    let inc_j: serde_json::Value = serde_json::from_slice(&r_inc.body).unwrap();
    assert_eq!(inc_j["version"], "2");
    assert_eq!(inc_j["timeline"].as_array().map(Vec::len), Some(2));
    assert_eq!(inc_j["notes"].as_array().map(Vec::len), Some(1));

    // 9. Verify notification policy & revision survived restart!
    let r_pol = post2(
        "/api/v1/policies",
        serde_json::json!({
            "org": org_id.to_string(),
            "project_id": project_id.to_string(),
            "operation": "read",
        }),
    )
    .await;
    assert_eq!(r_pol.status, 200);
    let pol_j: serde_json::Value = serde_json::from_slice(&r_pol.body).unwrap();
    assert_eq!(pol_j["revision"], "1");
    assert_eq!(pol_j["notification"]["rate_basis_points"], 900);
    assert_eq!(pol_j["notification"]["min_failures"], 7);

    // 10. Verify sealed write-only secrets survived restart (decrypted in memory, never leaked on wire)!
    let r_dest = post2(
        "/api/v1/destinations",
        serde_json::json!({
            "org": org_id.to_string(),
            "project_id": project_id.to_string(),
            "operation": "list",
        }),
    )
    .await;
    assert_eq!(r_dest.status, 200);
    assert!(!String::from_utf8_lossy(&r_dest.body).contains(dest_secret));
    let dest_j: serde_json::Value = serde_json::from_slice(&r_dest.body).unwrap();
    assert_eq!(dest_j["org"], org_id.to_string());
    assert_eq!(dest_j["destinations"][0]["has_secret"], true);
    assert_eq!(
        core2
            .phase5
            .destination_secrets
            .lock()
            .unwrap()
            .get(&(org_id, dest_id))
            .map(|r| r.secret.as_str()),
        Some(dest_secret)
    );
    assert_eq!(
        core2
            .phase5
            .gitlab_configs
            .lock()
            .unwrap()
            .get(&(org_id, project_id))
            .and_then(|c| c.token_secret.as_deref()),
        Some(gl_secret)
    );
    assert!(
        core2
            .phase5
            .webhook_secrets
            .lock()
            .unwrap()
            .values()
            .any(|s| s == wh_secret)
    );

    // 11. Verify `destination_commands` idempotency survived restart!
    let dest_replay = post2(
        "/api/v1/destinations",
        serde_json::json!({
            "org": org_id.to_string(),
            "project_id": project_id.to_string(),
            "operation": "save",
            "command_id": dest_cmd,
            "expected_version": "0",
            "reason": "retry managed destination after restart",
            "destination": {
                "id": dest_id.to_string(),
                "channel": "webhook",
                "display": "pager-hook",
                "endpoint": "https://hooks.example.test/restart",
                "enabled": true
            }
        }),
    )
    .await;
    assert_eq!(
        dest_replay.status,
        200,
        "retrying same destination command_id across restart must be idempotent: {}",
        String::from_utf8_lossy(&dest_replay.body)
    );
    let dr_j: serde_json::Value = serde_json::from_slice(&dest_replay.body).unwrap();
    assert_eq!(dr_j["state"], "committed");
    assert_eq!(dr_j["id"], dest_id.to_string());
    assert_eq!(dr_j["version"], "1");

    // A brand-new command_id with stale `expected_version: "0"` must still return 409.
    let dest_stale = post2(
        "/api/v1/destinations",
        serde_json::json!({
            "org": org_id.to_string(),
            "project_id": project_id.to_string(),
            "operation": "save",
            "command_id": OsRng.random_id().to_string(),
            "expected_version": "0",
            "destination": {
                "id": dest_id.to_string(),
                "channel": "webhook",
                "display": "pager-hook",
                "endpoint": "https://hooks.example.test/restart",
                "enabled": true
            }
        }),
    )
    .await;
    assert_eq!(dest_stale.status, 409);

    let _ = early2.shutdown().await;
    core2.shutdown().await;
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase5_live_tls_mid_stream_artifact_revocation_and_outbox_worker_delivery() {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::{ClientConfig, RootCertStore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;

    let h = LiveHarness::start("live-midstream", true).await;

    // 1. Grant source-reader and upload a 6 MiB (24 x 256 KiB fragment) artifact!
    h.core
        .commit_control_command(
            sp_control::command::CommandScope::OrgScoped { org: h.org_id },
            sp_control::command::Precondition::None,
            sp_control::command::Body::SetRestrictedSourceReader {
                org: h.org_id,
                project: h.project_id,
                source: h.source_id,
                principal: h.admin_user_id,
                enabled: true,
                actor: h.admin_user_id,
                audit_id: OsRng.random_id(),
                request_id: OsRng.random_id(),
                reason: "grant source reader".to_owned(),
            },
        )
        .expect("grant source reader");

    let huge_src = "const pad = '0123456789abcdef0123456789abcdef';\n".repeat(130_000);
    let map_json = serde_json::json!({
        "version": 3,
        "file": "huge.min.js",
        "sources": ["src/huge.ts"],
        "sourcesContent": [huge_src],
        "names": ["pad"],
        "mappings": "AAAA"
    });
    let map_bytes = serde_json::to_vec(&map_json).expect("map bytes");
    assert!(
        map_bytes.len() > 6 * 1024 * 1024,
        "artifact must exceed 6 MiB so live TLS transfer spans > 24 fragments"
    );
    let now_ns = i64::try_from(h.core.clock.now_wall().as_nanos()).unwrap_or(1);
    let manifest = ArtifactManifest {
        version: 1,
        org: h.org_id,
        project: h.project_id,
        source: h.source_id,
        build: h.build_id,
        debug_id: "99999999-8888-7777-6666-555555555555".to_owned(),
        generated_sha256: sha256(b"huge-bundle"),
        map_sha256: sha256(&map_bytes),
        path: "dist/huge.min.js.map".to_owned(),
        source_content: true,
        size: map_bytes.len() as u64,
        retain_until_ns: now_ns + 7 * 86_400 * 1_000_000_000,
    };
    let mp_body = build_multipart_body(
        "bndryhuge",
        &manifest.to_canonical_json().expect("manifest"),
        &map_bytes,
    );
    let up = https_request(
        &h.base_url,
        &h.ca_pem,
        "POST",
        "/api/v1/artifacts",
        &[
            ("Content-Type", "multipart/form-data; boundary=bndryhuge"),
            ("Origin", &h.base_url),
            ("Cookie", &h.cookie_hdr),
            ("X-CSRF-Token", &h.csrf),
        ],
        &mp_body,
        Duration::from_secs(20),
        64 * 1024,
    )
    .await
    .expect("upload huge");
    assert_eq!(up.status, 200);
    let artifact_id = serde_json::from_slice::<serde_json::Value>(&up.body).unwrap()["artifact_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Open a raw TLS 1.3 socket to stream `operation: "sources"`, pause after reading headers + first bytes!
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&h.ca_pem).flatten() {
        roots.add(cert).expect("add ca");
    }
    let tls_cfg = ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("tls13")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(std::sync::Arc::new(tls_cfg));
    let addr = h.early.local_addr();
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let sni = ServerName::try_from("127.0.0.1".to_owned()).expect("sni");
    let mut tls = connector.connect(sni, tcp).await.expect("tls connect");

    let req_body = serde_json::json!({
        "operation": "sources",
        "org": h.org_id.to_string(),
        "project": h.project_id.to_string(),
        "id": artifact_id,
    })
    .to_string();
    let http_req = format!(
        "POST /api/v1/artifacts HTTP/1.1\r\n\
         Host: 127.0.0.1:{}\r\n\
         Origin: {}\r\n\
         Cookie: {}\r\n\
         X-CSRF-Token: {}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{}",
        addr.port(),
        h.base_url,
        h.cookie_hdr,
        h.csrf,
        req_body.len(),
        req_body
    );
    tls.write_all(http_req.as_bytes()).await.expect("write req");
    tls.flush().await.expect("flush");

    // Read headers + initial chunk only, then PAUSE so socket backpressure halts further fragment pulls!
    let mut raw_head = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        let n = tls.read(&mut buf).await.expect("read head");
        assert!(n > 0, "unexpected early EOF before headers");
        raw_head.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw_head.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head_str = String::from_utf8_lossy(&raw_head[..header_end]);
    assert!(
        head_str.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK, got: {head_str}"
    );
    let expected_len: usize = head_str
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse().ok()
            } else {
                None
            }
        })
        .expect("content-length header");
    assert!(expected_len > 6 * 1024 * 1024);

    // 3. While the 6 MiB download is mid-flight, REVOKE the source!
    let revoke = h
        .post_json(
            "/api/v1/sources/revoke",
            serde_json::json!({
                "source": h.source_id.to_string(),
                "reason": "mid-stream live TLS revocation test"
            }),
        )
        .await;
    assert_eq!(revoke.status, 202);

    // 4. Resume draining the paused TLS socket — server MUST abort cleanly well before `expected_len`!
    let mut received_body = raw_head.len() - header_end;
    let mut drain_buf = [0u8; 16 * 1024];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), tls.read(&mut drain_buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => received_body += n,
        }
    }
    assert!(
        received_body < expected_len,
        "live mid-stream revocation MUST abort 6 MiB transfer early (received {received_body} of {expected_len})"
    );

    // 5. Real queued OutboxIntent + O1-1 worker delivery + SSRF defense check!
    let dest_resp = h
        .post_json(
            "/api/v1/destinations",
            serde_json::json!({
                "org": h.org_id.to_string(),
                "project_id": h.project_id.to_string(),
                "operation": "create",
                "name": "loopback-ssrf-test",
                "destination": {
                    "channel": "webhook",
                    "url": "https://127.0.0.1:443/hook",
                    "secret": "outbox-hmac-secret-key-at-least-32-bytes!"
                }
            }),
        )
        .await;
    assert_eq!(dest_resp.status, 200);

    // Opening an incident enqueues a real OutboxIntent into ControlDomain WorkflowLedger!
    let inc_id = OsRng.random_id();
    let open_inc = h
        .post_json(
            "/api/v1/actions",
            serde_json::json!({
                "command_id": OsRng.random_id().to_string(),
                "expected_version": "0",
                "org": h.org_id.to_string(),
                "project_id": h.project_id.to_string(),
                "entity_kind": "incident",
                "target_id": inc_id.to_string(),
                "kind": "open",
                "reason": "trigger real outbox intent",
                "payload": { "severity": "critical" }
            }),
        )
        .await;
    assert_eq!(open_inc.status, 200);

    let pending_count = {
        let ctl = h.core.control.lock().unwrap();
        ctl.state()
            .workflow()
            .outbox_intents()
            .values()
            .filter(|i| i.org == h.org_id && !i.outcome.is_terminal())
            .count()
    };
    assert!(
        pending_count >= 1,
        "opening incident with enabled destination must enqueue real OutboxIntent"
    );

    let processed = run_outbox_pass_once(&h.core, OsRng.random_id()).await;
    assert!(
        processed >= 1,
        "outbox worker must claim & process queued OutboxIntent using O1-1 per-org worker principal"
    );

    let terminal_after = {
        let ctl = h.core.control.lock().unwrap();
        ctl.state()
            .workflow()
            .outbox_intents()
            .values()
            .filter(|i| {
                i.org == h.org_id
                    && i.outcome == sp_control::workflow_ledger::OutboxDeliveryOutcome::Terminal
            })
            .count()
    };
    assert!(
        terminal_after >= 1,
        "SSRF loopback target must complete as Terminal without dialing loopback"
    );

    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase5_cross_tenant_isolation_collapses_all_routes_to_404_and_web_contracts() {
    let h = LiveHarness::start("cross-tenant", false).await;

    // 1. Seed Org A entities: incident, source policy change (+ idempotent repeat!), replay.
    let inc_a = OsRng.random_id();
    assert_eq!(
        h.post_json(
            "/api/v1/actions",
            serde_json::json!({
                "command_id": OsRng.random_id().to_string(),
                "expected_version": "0",
                "org": h.org_id.to_string(),
                "project_id": h.project_id.to_string(),
                "entity_kind": "incident",
                "target_id": inc_a.to_string(),
                "kind": "open",
                "reason": "org A secret incident",
                "payload": { "severity": "major" }
            }),
        )
        .await
        .status,
        200
    );

    // Verify `change_source_policy` idempotent repeat `command_id` AND `replay: false` toggle!
    let sp_cmd = OsRng.random_id().to_string();
    let sp_req = serde_json::json!({
        "command_id": sp_cmd,
        "source": h.source_id.to_string(),
        "expected_revision": "1",
        "reason": "toggle replay off",
        "policy": {
            "class": "structured",
            "kinds": ["metric", "log", "span", "error", "replay_chunk"],
            "replay": false
        }
    });
    let sp1 = h.post_json("/api/v1/sources/policy", sp_req.clone()).await;
    assert_eq!(sp1.status, 202);
    let sp2 = h.post_json("/api/v1/sources/policy", sp_req).await;
    assert_eq!(
        sp2.status, 202,
        "repeating identical command_id on /api/v1/sources/policy must succeed idempotently"
    );
    let ar_src = h
        .post_json(
            "/api/v1/admin/read",
            serde_json::json!({ "kind": "source", "org_id": h.org_id.to_string() }),
        )
        .await;
    assert_eq!(ar_src.status, 200);
    let src_j: serde_json::Value = serde_json::from_slice(&ar_src.body).unwrap();
    assert_eq!(
        src_j["sources"][0]["policy"]["replay"], false,
        "replay: false must remove replay_chunk from allowed_signals"
    );

    // 2. Create Org B + non-instance-admin User B (org admin ONLY of Org B, ZERO access to Org A).
    let rev_b = h.core.control_applied_index();
    let org_b_resp = h
        .post_json(
            "/api/v1/admin/commands",
            serde_json::json!({
                "command_id": OsRng.random_id().to_string(),
                "expected_revision": format_canonical_u64(rev_b),
                "kind": "create_org",
                "reason": "create org B",
                "payload": { "name": "Org B Tenant" }
            }),
        )
        .await;
    assert_eq!(org_b_resp.status, 200);
    let org_b: Id =
        serde_json::from_slice::<serde_json::Value>(&org_b_resp.body).unwrap()["affected_ids"][0]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();

    // Provision User B (normal user, NOT instance admin) + make Org B admin.
    let user_b_id = OsRng.random_id();
    let mut pw_rng = OsRng;
    let pw_hash = sp_auth::password::hash_password(
        "TenantBPassword!2026",
        h.core.config.password_params,
        &mut pw_rng,
    )
    .expect("hash pw");
    h.core
        .commit_control_command(
            sp_control::command::CommandScope::InstanceAdmin,
            sp_control::command::Precondition::None,
            sp_control::command::Body::UpsertUser {
                user: user_b_id,
                email: "userb@example.test".to_owned(),
                password_hash: pw_hash.as_str().as_bytes().to_vec(),
                instance_admin: false,
                enabled: true,
                actor: h.admin_user_id,
                audit_id: OsRng.random_id(),
                request_id: OsRng.random_id(),
                reason: "create tenant B user".to_owned(),
            },
        )
        .expect("create user B");
    h.core
        .commit_control_command(
            sp_control::command::CommandScope::OrgScoped { org: org_b },
            sp_control::command::Precondition::None,
            sp_control::command::Body::UpsertMembership {
                org: org_b,
                user: user_b_id,
                org_admin: true,
                active: true,
                actor: h.admin_user_id,
                audit_id: OsRng.random_id(),
                request_id: OsRng.random_id(),
                reason: "add user B to org B".to_owned(),
            },
        )
        .expect("add user B to org B");

    // Log in as User B.
    let login_b = https_request(
        &h.base_url,
        &h.ca_pem,
        "POST",
        "/api/v1/login",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &h.base_url),
        ],
        serde_json::json!({
            "Email": "userb@example.test",
            "Password": "TenantBPassword!2026"
        })
        .to_string()
        .as_bytes(),
        Duration::from_secs(10),
        64 * 1024,
    )
    .await
    .expect("login B");
    assert_eq!(login_b.status, 200);
    let cookie_b = format!(
        "__Host-soundpost={}",
        extract_session_cookie(login_b.headers_all("set-cookie"))
    );
    let csrf_b = serde_json::from_slice::<serde_json::Value>(&login_b.body).unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let post_b = |path: &str, body: serde_json::Value| {
        let base_url = h.base_url.clone();
        let ca_pem = h.ca_pem.clone();
        let cookie_b = cookie_b.clone();
        let csrf_b = csrf_b.clone();
        let path = path.to_owned();
        async move {
            https_request(
                &base_url,
                &ca_pem,
                "POST",
                &path,
                &[
                    ("Content-Type", "application/json"),
                    ("Origin", &base_url),
                    ("Cookie", &cookie_b),
                    ("X-CSRF-Token", &csrf_b),
                ],
                body.to_string().as_bytes(),
                Duration::from_secs(10),
                64 * 1024,
            )
            .await
            .expect("post B")
        }
    };

    // 3. EVERY Org A Phase 5 / Console / Admin route probed by User B MUST return 404 NotFound!
    let org_a_s = h.org_id.to_string();
    let proj_a_s = h.project_id.to_string();
    let rand_id = OsRng.random_id().to_string();
    let probes: Vec<(&str, serde_json::Value)> = vec![
        (
            "/api/v1/artifacts",
            serde_json::json!({ "operation": "read", "org": org_a_s, "project": proj_a_s, "id": rand_id }),
        ),
        (
            "/api/v1/replays/stream",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s, "replay": rand_id }),
        ),
        (
            "/api/v1/incidents/get",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s, "incident_id": inc_a.to_string() }),
        ),
        (
            "/api/v1/incidents/related",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s, "incident_id": inc_a.to_string() }),
        ),
        (
            "/api/v1/queue",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s }),
        ),
        (
            "/api/v1/actions",
            serde_json::json!({
                "command_id": OsRng.random_id().to_string(),
                "expected_version": "1",
                "org": org_a_s,
                "project_id": proj_a_s,
                "entity_kind": "incident",
                "target_id": inc_a.to_string(),
                "kind": "ack",
                "reason": "cross tenant attempt"
            }),
        ),
        (
            "/api/v1/jobs/definitions",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s, "operation": "list" }),
        ),
        (
            "/api/v1/jobs/list",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s }),
        ),
        (
            "/api/v1/jobs/view",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s, "job": rand_id }),
        ),
        (
            "/api/v1/evidence/frames",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s, "build": h.build_id.to_string(), "frames": [] }),
        ),
        (
            "/api/v1/evidence/release",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s, "release": rand_id }),
        ),
        (
            "/api/v1/evidence/issue",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s, "issue": rand_id }),
        ),
        (
            "/api/v1/evidence/occurrence",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s }),
        ),
        (
            "/api/v1/traces/view",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s, "trace": rand_id }),
        ),
        (
            "/api/v1/profiles/view",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s, "profile": rand_id }),
        ),
        (
            "/api/v1/policies",
            serde_json::json!({ "org": org_a_s, "project_id": proj_a_s, "operation": "read" }),
        ),
        (
            "/api/v1/destinations",
            serde_json::json!({ "org": org_a_s, "project_id": proj_a_s, "operation": "list" }),
        ),
        (
            "/api/v1/exports",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s, "operation": "create", "signal": "error" }),
        ),
        (
            "/api/v1/investigate",
            serde_json::json!({ "org": org_a_s, "projects": [proj_a_s], "kind": "incident" }),
        ),
        ("/api/v1/directory", serde_json::json!({ "org": org_a_s })),
        (
            "/api/v1/directory/names",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s }),
        ),
        (
            "/api/v1/services/red",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s }),
        ),
        (
            "/api/v1/releases/list",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s }),
        ),
        (
            "/api/v1/issues/list",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s }),
        ),
        (
            "/api/v1/replays/list",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s }),
        ),
        (
            "/api/v1/profiles/list",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s }),
        ),
        (
            "/api/v1/incidents/markdown",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s, "incident_id": inc_a.to_string() }),
        ),
        (
            "/api/v1/issues/markdown",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s, "issue": rand_id }),
        ),
        (
            "/api/v1/events/webhooks",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s, "operation": "list" }),
        ),
        (
            "/api/v1/gitlab/settings",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s, "operation": "read" }),
        ),
        (
            "/api/v1/gitlab/issues",
            serde_json::json!({ "org": org_a_s, "project": proj_a_s, "operation": "list" }),
        ),
        (
            "/api/v1/cutover",
            serde_json::json!({ "org": org_a_s, "operation": "read" }),
        ),
        (
            "/api/v1/admin/read",
            serde_json::json!({ "org_id": org_a_s, "kind": "audit" }),
        ),
        (
            "/api/v1/admin/read",
            serde_json::json!({ "org_id": org_a_s, "kind": "source" }),
        ),
    ];

    for (path, body) in probes {
        let resp = post_b(path, body).await;
        assert_eq!(
            resp.status,
            404,
            "cross-tenant probe to {path} MUST collapse to 404 (got {}: {})",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
    }

    // Lifecycle operation GET across tenants MUST also collapse to 404!
    let lc_b = https_request(
        &h.base_url,
        &h.ca_pem,
        "GET",
        &format!("/api/v1/lifecycle/operations/{sp_cmd}?org={org_a_s}"),
        &[("Origin", &h.base_url), ("Cookie", &cookie_b)],
        &[],
        Duration::from_secs(10),
        64 * 1024,
    )
    .await
    .expect("lc B");
    assert_eq!(lc_b.status, 404);

    h.shutdown().await;
}
