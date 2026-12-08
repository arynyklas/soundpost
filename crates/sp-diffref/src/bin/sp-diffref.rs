// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Phase 3 differential HTTPS CLI runner (`sp-diffref`, Task 3.10).
//!
//! Compares a frozen Go reference server and a Rust Soundpost server over TLS 1.3 HTTPS across
//! the stateless Phase 3 corpus and (when bootstrap tokens are supplied) the full authenticated
//! stateful Phase 3 lifecycle: bootstrap, login, session, reauthenticate, TOTP start/confirm,
//! elevation, admin read/commands, org/project/source CRUD, ingest signed policy, ingest batch +
//! receipt lookup, bad/revoked source credentials (`403`, R-47), mixed-slot (`422`), CORS,
//! security headers, API tokens, live ticket + SSE probe, UI shell routes, Phase 4/5 seams
//! (R-48), and logout.
//!
//! Exits `0` iff `unruled_differences == 0` (and no transport errors or contract violations).

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use sp_diffref::{
    CaseReport, DEFAULT_TIMEOUT, DiffClient, DiffReport, DiffRequest, DiffResponse, DiffRunner,
    DiffTarget, DiscrepancyRule, NormalizeConfig, ORIGIN_PLACEHOLDER, compare_responses,
    format_discrepancy_markdown, load_root_store, phase3_corpus, phase3_default_rulings,
    summarize_report,
};
use sp_model::{Id, RouteSlot, Signal};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const ADMIN_EMAIL: &str = "diffref-admin@example.test";
const ADMIN_PASSWORD: &str = "diffref-admin-password-2026!";

const FIXTURE_SERVICE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FIXTURE_ENV: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const FIXTURE_BUILD: &str = "cccccccccccccccccccccccccccccccc";
const FIXTURE_PRODUCER: &str = "44444444444444444444444444444444";

struct CliArgs {
    go_url: String,
    rust_url: String,
    ca_cert: PathBuf,
    go_bootstrap_token: Option<String>,
    rust_bootstrap_token: Option<String>,
    out_json: Option<PathBuf>,
    out_md: Option<PathBuf>,
    timeout: Duration,
}

fn usage() -> &'static str {
    "Usage: sp-diffref \\\n  \
     --go-url <https://host:port> \\\n  \
     --rust-url <https://host:port> \\\n  \
     --ca-cert <path> \\\n  \
     [--go-bootstrap-token <token> --rust-bootstrap-token <token>] \\\n  \
     [--out-json <path>] \\\n  \
     [--out-md <path>] \\\n  \
     [--timeout-secs <seconds>]"
}

fn parse_args() -> Result<CliArgs, String> {
    let mut go_url: Option<String> = None;
    let mut rust_url: Option<String> = None;
    let mut ca_cert: Option<PathBuf> = None;
    let mut go_bootstrap_token: Option<String> = None;
    let mut rust_bootstrap_token: Option<String> = None;
    let mut out_json: Option<PathBuf> = None;
    let mut out_md: Option<PathBuf> = None;
    let mut timeout = DEFAULT_TIMEOUT;

    let mut it = env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "-h" | "--help" => {
                println!("{}", usage());
                std::process::exit(0);
            }
            "--go-url" => {
                go_url = Some(it.next().ok_or("--go-url requires a value")?);
            }
            "--rust-url" => {
                rust_url = Some(it.next().ok_or("--rust-url requires a value")?);
            }
            "--ca-cert" => {
                ca_cert = Some(PathBuf::from(
                    it.next().ok_or("--ca-cert requires a value")?,
                ));
            }
            "--go-bootstrap-token" => {
                go_bootstrap_token =
                    Some(it.next().ok_or("--go-bootstrap-token requires a value")?);
            }
            "--rust-bootstrap-token" => {
                rust_bootstrap_token =
                    Some(it.next().ok_or("--rust-bootstrap-token requires a value")?);
            }
            "--out-json" => {
                out_json = Some(PathBuf::from(
                    it.next().ok_or("--out-json requires a value")?,
                ));
            }
            "--out-md" => {
                out_md = Some(PathBuf::from(it.next().ok_or("--out-md requires a value")?));
            }
            "--timeout-secs" => {
                let raw = it.next().ok_or("--timeout-secs requires a value")?;
                let secs: u64 = raw
                    .parse()
                    .map_err(|_| format!("invalid --timeout-secs: {raw:?}"))?;
                if secs == 0 {
                    return Err("--timeout-secs must be > 0".to_owned());
                }
                timeout = Duration::from_secs(secs);
            }
            other => return Err(format!("unknown argument: {other}\n\n{}", usage())),
        }
    }

    let go_url = go_url.ok_or_else(|| format!("missing --go-url\n\n{}", usage()))?;
    let rust_url = rust_url.ok_or_else(|| format!("missing --rust-url\n\n{}", usage()))?;
    let ca_cert = ca_cert.ok_or_else(|| format!("missing --ca-cert\n\n{}", usage()))?;
    if go_bootstrap_token.is_some() != rust_bootstrap_token.is_some() {
        return Err(
            "--go-bootstrap-token and --rust-bootstrap-token must either both be provided or both omitted"
                .to_owned(),
        );
    }

    Ok(CliArgs {
        go_url,
        rust_url,
        ca_cert,
        go_bootstrap_token,
        rust_bootstrap_token,
        out_json,
        out_md,
        timeout,
    })
}

#[derive(Default)]
struct SideSession {
    cookie: String,
    csrf: String,
    user_id: String,
    revision: String,
    org_id: String,
    project_id: String,
    source_id: String,
    source_cred: String,
    batch_id: String,
    batch_hash: String,
    batch_slot: u16,
    api_token_id: String,
    live_ticket: String,
}

impl SideSession {
    fn cookie_header(&self) -> String {
        format!("__Host-soundpost={}", self.cookie)
    }

    fn bearer_header(&self) -> String {
        format!("Bearer {}", self.source_cred)
    }
}

fn deterministic_id(seq: u64) -> String {
    format!("d1ff000000000000000000000000{:04x}", seq.max(1))
}

fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(1_765_000_000_000_000_000)
}

fn extract_session_cookie(resp: &DiffResponse) -> Option<String> {
    for (k, v) in &resp.headers {
        if k.eq_ignore_ascii_case("set-cookie")
            && let Some(rest) = v.strip_prefix("__Host-soundpost=")
        {
            let val = rest.split(';').next().unwrap_or("");
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn parse_json(resp: &DiffResponse) -> Value {
    serde_json::from_slice(&resp.body).unwrap_or(Value::Null)
}

fn update_session_from_auth(side: &mut SideSession, resp: &DiffResponse) {
    if let Some(c) = extract_session_cookie(resp) {
        side.cookie = c;
    }
    let body = parse_json(resp);
    if let Some(csrf) = body
        .get("csrf")
        .or_else(|| body.get("csrf_token"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        side.csrf = csrf.to_owned();
    }
    if let Some(uid) = body
        .get("user")
        .or_else(|| body.get("user_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        side.user_id = uid.to_owned();
    }
}

async fn execute_pair(
    go_client: &DiffClient,
    rust_client: &DiffClient,
    case_name: &str,
    go_req: &DiffRequest,
    rust_req: &DiffRequest,
    norm_cfg: &NormalizeConfig,
    rulings: &[DiscrepancyRule],
) -> (CaseReport, Option<DiffResponse>, Option<DiffResponse>) {
    let go_res = go_client.execute(go_req).await;
    let rust_res = rust_client.execute(rust_req).await;

    match (go_res, rust_res) {
        (Ok(go_resp), Ok(rust_resp)) => {
            let report = compare_responses(
                case_name,
                &go_req.method,
                &go_req.path,
                &go_resp,
                &rust_resp,
                norm_cfg,
                rulings,
            );
            (report, Some(go_resp), Some(rust_resp))
        }
        (go_outcome, rust_outcome) => {
            let (go_status, go_elapsed_ms, go_error, go_ok) = match go_outcome {
                Ok(r) => (Some(r.status), Some(r.elapsed_ms), None, Some(r)),
                Err(e) => (None, None, Some(e.to_string()), None),
            };
            let (rust_status, rust_elapsed_ms, rust_error, rust_ok) = match rust_outcome {
                Ok(r) => (Some(r.status), Some(r.elapsed_ms), None, Some(r)),
                Err(e) => (None, None, Some(e.to_string()), None),
            };
            let report = CaseReport {
                name: case_name.to_owned(),
                method: go_req.method.clone(),
                path: go_req.path.clone(),
                go_status,
                rust_status,
                go_elapsed_ms,
                rust_elapsed_ms,
                go_error,
                rust_error,
                violations: Vec::new(),
                differences: Vec::new(),
            };
            (report, go_ok, rust_ok)
        }
    }
}

fn authed_post(name: &str, path: &str, side: &SideSession, body: Value) -> DiffRequest {
    DiffRequest::new(name, "POST", path)
        .with_header("Origin", ORIGIN_PLACEHOLDER)
        .with_header("Content-Type", "application/json")
        .with_header("Cookie", side.cookie_header())
        .with_header("X-CSRF-Token", side.csrf.clone())
        .with_body(body.to_string().into_bytes())
}

fn build_single_slot_batch(
    org_hex: &str,
    project_hex: &str,
    source_hex: &str,
    batch_id: &str,
    observed_ns: u64,
) -> (Vec<u8>, String, u16) {
    let org: Id = org_hex
        .parse()
        .unwrap_or_else(|_| deterministic_id(1).parse().expect("valid id"));
    let project: Id = project_hex
        .parse()
        .unwrap_or_else(|_| deterministic_id(2).parse().expect("valid id"));
    let metric_name = "diffref_live_requests_total";
    let key = format!(r#"{{"labels":[],"name":"{metric_name}"}}"#);
    let slot = RouteSlot::owner(&org, &project, Signal::Metric, key.as_bytes());
    let batch = json!({
        "version": 1,
        "project": project_hex,
        "source": source_hex,
        "producer": FIXTURE_PRODUCER,
        "id": batch_id,
        "policy_revision": "1",
        "route_slot": slot.get(),
        "records": [
            {
                "id": deterministic_id(901),
                "kind": "metric",
                "observed_at_ns": observed_ns.to_string(),
                "resource": {
                    "service_id": FIXTURE_SERVICE,
                    "environment_id": FIXTURE_ENV,
                    "build_id": FIXTURE_BUILD,
                    "instance_pseudonym": "diffref-instance-01",
                    "labels": []
                },
                "payload": {
                    "name": metric_name,
                    "labels": [],
                    "sample_kind": "float",
                    "value": "3ff0000000000000",
                    "unit": "1",
                    "type": "counter"
                }
            }
        ]
    });
    let raw = batch.to_string().into_bytes();
    let hash_hex = sp_model::hash_canonical(&raw)
        .map(|h| h.to_string())
        .unwrap_or_default();
    (raw, hash_hex, slot.get())
}

fn build_mixed_slot_batch(
    org_hex: &str,
    project_hex: &str,
    source_hex: &str,
    observed_ns: u64,
) -> Vec<u8> {
    let org: Id = org_hex
        .parse()
        .unwrap_or_else(|_| deterministic_id(1).parse().expect("valid id"));
    let project: Id = project_hex
        .parse()
        .unwrap_or_else(|_| deterministic_id(2).parse().expect("valid id"));
    let metric_a = "diffref_mixed_a";
    let key_a = format!(r#"{{"labels":[],"name":"{metric_a}"}}"#);
    let slot_a = RouteSlot::owner(&org, &project, Signal::Metric, key_a.as_bytes());
    let mut metric_b = String::from("diffref_mixed_b_0");
    for i in 0..1024u32 {
        let cand = format!("diffref_mixed_b_{i}");
        let key_b = format!(r#"{{"labels":[],"name":"{cand}"}}"#);
        if RouteSlot::owner(&org, &project, Signal::Metric, key_b.as_bytes()) != slot_a {
            metric_b = cand;
            break;
        }
    }
    let resource = json!({
        "service_id": FIXTURE_SERVICE,
        "environment_id": FIXTURE_ENV,
        "build_id": FIXTURE_BUILD,
        "instance_pseudonym": "diffref-instance-01",
        "labels": []
    });
    json!({
        "version": 1,
        "project": project_hex,
        "source": source_hex,
        "producer": FIXTURE_PRODUCER,
        "id": deterministic_id(902),
        "policy_revision": "1",
        "route_slot": slot_a.get(),
        "records": [
            {
                "id": deterministic_id(903),
                "kind": "metric",
                "observed_at_ns": observed_ns.to_string(),
                "resource": resource,
                "payload": {
                    "name": metric_a,
                    "labels": [],
                    "sample_kind": "float",
                    "value": "3ff0000000000000",
                    "unit": "1",
                    "type": "counter"
                }
            },
            {
                "id": deterministic_id(904),
                "kind": "metric",
                "observed_at_ns": (observed_ns + 1).to_string(),
                "resource": resource,
                "payload": {
                    "name": metric_b,
                    "labels": [],
                    "sample_kind": "float",
                    "value": "4000000000000000",
                    "unit": "1",
                    "type": "counter"
                }
            }
        ]
    })
    .to_string()
    .into_bytes()
}

/// Probes the initial HTTP status and headers of an SSE stream (`GET /api/v1/live?ticket=...`)
/// without hanging on the unbounded event-stream body.
async fn probe_sse_headers(
    target: &DiffTarget,
    path_and_query: &str,
    cookie_header: &str,
    csrf_token: &str,
    timeout: Duration,
) -> Result<DiffResponse, String> {
    let roots = load_root_store(&target.ca_pem).map_err(|e| e.to_string())?;
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(std::sync::Arc::new(tls_cfg));
    let server_name =
        rustls_pki_types::ServerName::try_from(target.host.clone()).map_err(|e| e.to_string())?;
    let authority = target.authority();
    let origin = target.origin();

    let start = std::time::Instant::now();
    let fut = async move {
        let tcp = TcpStream::connect((target.host.as_str(), target.port))
            .await
            .map_err(|e| format!("TCP connect: {e}"))?;
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("TLS handshake: {e}"))?;
        let req = format!(
            "GET {path_and_query} HTTP/1.1\r\nHost: {authority}\r\nOrigin: {origin}\r\nX-CSRF-Token: {csrf_token}\r\nAccept: text/event-stream\r\nCookie: {cookie_header}\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write: {e}"))?;
        tls.flush().await.map_err(|e| format!("flush: {e}"))?;

        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = tls.read(&mut tmp).await.map_err(|e| format!("read: {e}"))?;
            if n == 0 {
                return Err("EOF before SSE response headers".to_owned());
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if buf.len() > 64 * 1024 {
                return Err("SSE headers exceeded 64 KiB".to_owned());
            }
        };
        let head = std::str::from_utf8(&buf[..header_end])
            .map_err(|_| "non-UTF-8 SSE headers".to_owned())?;
        let mut lines = head.split("\r\n");
        let status_line = lines.next().ok_or("missing status line")?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or("invalid status code")?;
        let mut headers = Vec::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
            }
        }
        Ok::<(u16, Vec<(String, String)>), String>((status, headers))
    };

    let (status, headers) = tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| "SSE header probe timed out".to_owned())??;
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(DiffResponse {
        status,
        headers,
        body: Vec::new(),
        elapsed_ms,
    })
}

async fn refresh_revision(client: &DiffClient, side: &mut SideSession) {
    let req = authed_post(
        "refresh_revision",
        "/api/v1/admin/read",
        side,
        json!({ "kind": "organizations" }),
    );
    if let Ok(resp) = client.execute(&req).await
        && resp.status == 200
        && let Some(rev) = parse_json(&resp).get("revision").and_then(Value::as_str)
    {
        side.revision = rev.to_owned();
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_stateful_suite(
    go_target: &DiffTarget,
    rust_target: &DiffTarget,
    go_client: &DiffClient,
    rust_client: &DiffClient,
    go_boot_tok: &str,
    rust_boot_tok: &str,
    rulings: &[DiscrepancyRule],
    timeout: Duration,
) -> Vec<CaseReport> {
    let mut cases = Vec::new();
    let mut go = SideSession::default();
    let mut rust = SideSession::default();
    let norm = NormalizeConfig {
        normalize_batch_id: true,
        normalize_ephemeral_secrets: true,
        pinned_ns_fields: Default::default(),
    };

    // 1. Bootstrap both servers.
    let go_boot_req = DiffRequest::new("stateful_bootstrap", "POST", "/api/v1/bootstrap")
        .with_header("Origin", ORIGIN_PLACEHOLDER)
        .with_header("Content-Type", "application/json")
        .with_body(
            json!({
                "Token": go_boot_tok,
                "Email": ADMIN_EMAIL,
                "Password": ADMIN_PASSWORD
            })
            .to_string()
            .into_bytes(),
        );
    let rust_boot_req = DiffRequest::new("stateful_bootstrap", "POST", "/api/v1/bootstrap")
        .with_header("Origin", ORIGIN_PLACEHOLDER)
        .with_header("Content-Type", "application/json")
        .with_body(
            json!({
                "Token": rust_boot_tok,
                "Email": ADMIN_EMAIL,
                "Password": ADMIN_PASSWORD
            })
            .to_string()
            .into_bytes(),
        );
    let (rep, go_resp, rust_resp) = execute_pair(
        go_client,
        rust_client,
        "stateful_bootstrap",
        &go_boot_req,
        &rust_boot_req,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);
    if let Some(r) = &go_resp {
        update_session_from_auth(&mut go, r);
    }
    if let Some(r) = &rust_resp {
        update_session_from_auth(&mut rust, r);
    }

    // 2. GET /api/v1/session (authenticated).
    let go_sess = DiffRequest::new("stateful_session_get", "GET", "/api/v1/session")
        .with_header("Cookie", go.cookie_header());
    let rust_sess = DiffRequest::new("stateful_session_get", "GET", "/api/v1/session")
        .with_header("Cookie", rust.cookie_header());
    let (rep, _, _) = execute_pair(
        go_client,
        rust_client,
        "stateful_session_get",
        &go_sess,
        &rust_sess,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);

    // 3. POST /api/v1/login (valid credentials).
    let login_body = json!({
        "Email": ADMIN_EMAIL,
        "Password": ADMIN_PASSWORD,
        "Code": ""
    })
    .to_string()
    .into_bytes();
    let login_req = DiffRequest::new("stateful_login", "POST", "/api/v1/login")
        .with_header("Origin", ORIGIN_PLACEHOLDER)
        .with_header("Content-Type", "application/json")
        .with_body(login_body);
    let (rep, go_resp, rust_resp) = execute_pair(
        go_client,
        rust_client,
        "stateful_login",
        &login_req,
        &login_req,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);
    if let Some(r) = &go_resp {
        update_session_from_auth(&mut go, r);
    }
    if let Some(r) = &rust_resp {
        update_session_from_auth(&mut rust, r);
    }

    // 4. POST /api/v1/reauthenticate.
    let reauth_body = json!({ "Password": ADMIN_PASSWORD, "Code": "" });
    let go_reauth = authed_post(
        "stateful_reauthenticate",
        "/api/v1/reauthenticate",
        &go,
        reauth_body.clone(),
    );
    let rust_reauth = authed_post(
        "stateful_reauthenticate",
        "/api/v1/reauthenticate",
        &rust,
        reauth_body,
    );
    let (rep, go_resp, rust_resp) = execute_pair(
        go_client,
        rust_client,
        "stateful_reauthenticate",
        &go_reauth,
        &rust_reauth,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);
    if let Some(r) = &go_resp {
        update_session_from_auth(&mut go, r);
    }
    if let Some(r) = &rust_resp {
        update_session_from_auth(&mut rust, r);
    }

    // 5. POST /api/v1/totp/start + POST /api/v1/totp/confirm (invalid code keeps account unlocked).
    let go_totp_start = authed_post("stateful_totp_start", "/api/v1/totp/start", &go, json!({}));
    let rust_totp_start = authed_post(
        "stateful_totp_start",
        "/api/v1/totp/start",
        &rust,
        json!({}),
    );
    let (rep, _, _) = execute_pair(
        go_client,
        rust_client,
        "stateful_totp_start",
        &go_totp_start,
        &rust_totp_start,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);

    let go_totp_confirm = authed_post(
        "stateful_totp_confirm_invalid",
        "/api/v1/totp/confirm",
        &go,
        json!({ "code": "000000" }),
    );
    let rust_totp_confirm = authed_post(
        "stateful_totp_confirm_invalid",
        "/api/v1/totp/confirm",
        &rust,
        json!({ "code": "000000" }),
    );
    let (rep, _, _) = execute_pair(
        go_client,
        rust_client,
        "stateful_totp_confirm_invalid",
        &go_totp_confirm,
        &rust_totp_confirm,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);

    // 6. POST /api/v1/admin/read (`organizations`).
    let go_read_orgs = authed_post(
        "stateful_admin_read_orgs",
        "/api/v1/admin/read",
        &go,
        json!({ "kind": "organizations" }),
    );
    let rust_read_orgs = authed_post(
        "stateful_admin_read_orgs",
        "/api/v1/admin/read",
        &rust,
        json!({ "kind": "organizations" }),
    );
    let (rep, go_resp, rust_resp) = execute_pair(
        go_client,
        rust_client,
        "stateful_admin_read_orgs",
        &go_read_orgs,
        &rust_read_orgs,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);
    if let Some(r) = &go_resp
        && let Some(rev) = parse_json(r).get("revision").and_then(Value::as_str)
    {
        go.revision = rev.to_owned();
    }
    if let Some(r) = &rust_resp
        && let Some(rev) = parse_json(r).get("revision").and_then(Value::as_str)
    {
        rust.revision = rev.to_owned();
    }

    // 7. Create org (`create_org`).
    let org_id = deterministic_id(10);
    go.org_id = org_id.clone();
    rust.org_id = org_id.clone();
    let go_create_org = authed_post(
        "stateful_admin_create_org",
        "/api/v1/admin/commands",
        &go,
        json!({
            "command_id": deterministic_id(101),
            "expected_revision": go.revision,
            "org_id": org_id,
            "kind": "create_org",
            "payload": { "name": "Diffref Org", "reason": "diffref create org" }
        }),
    );
    let rust_create_org = authed_post(
        "stateful_admin_create_org",
        "/api/v1/admin/commands",
        &rust,
        json!({
            "command_id": deterministic_id(101),
            "expected_revision": rust.revision,
            "org_id": org_id,
            "kind": "create_org",
            "payload": { "name": "Diffref Org", "reason": "diffref create org" }
        }),
    );
    let (rep, go_resp, rust_resp) = execute_pair(
        go_client,
        rust_client,
        "stateful_admin_create_org",
        &go_create_org,
        &rust_create_org,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);
    if let Some(r) = &go_resp {
        let j = parse_json(r);
        if let Some(rev) = j.get("revision").and_then(Value::as_str) {
            go.revision = rev.to_owned();
        }
        if let Some(id) = j
            .get("affected_ids")
            .and_then(|v| v.get(0))
            .and_then(Value::as_str)
        {
            go.org_id = id.to_owned();
        }
    }
    if let Some(r) = &rust_resp {
        let j = parse_json(r);
        if let Some(rev) = j.get("revision").and_then(Value::as_str) {
            rust.revision = rev.to_owned();
        }
        if let Some(id) = j
            .get("affected_ids")
            .and_then(|v| v.get(0))
            .and_then(Value::as_str)
        {
            rust.org_id = id.to_owned();
        }
    }

    // 8. POST /api/v1/elevation (bumps control revision, so refresh revisions before next command).
    let go_elev = authed_post(
        "stateful_elevation",
        "/api/v1/elevation",
        &go,
        json!({ "orgs": [go.org_id], "reason": "diffref audit elevation" }),
    );
    let rust_elev = authed_post(
        "stateful_elevation",
        "/api/v1/elevation",
        &rust,
        json!({ "orgs": [rust.org_id], "reason": "diffref audit elevation" }),
    );
    let (rep, _, _) = execute_pair(
        go_client,
        rust_client,
        "stateful_elevation",
        &go_elev,
        &rust_elev,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);
    refresh_revision(go_client, &mut go).await;
    refresh_revision(rust_client, &mut rust).await;

    // 9. Create project (`create_project`).
    let project_id = deterministic_id(20);
    go.project_id = project_id.clone();
    rust.project_id = project_id.clone();
    let go_create_proj = authed_post(
        "stateful_admin_create_project",
        "/api/v1/admin/commands",
        &go,
        json!({
            "command_id": deterministic_id(102),
            "expected_revision": go.revision,
            "org_id": go.org_id,
            "kind": "create_project",
            "payload": { "id": project_id, "name": "Diffref Project", "reason": "diffref create project" }
        }),
    );
    let rust_create_proj = authed_post(
        "stateful_admin_create_project",
        "/api/v1/admin/commands",
        &rust,
        json!({
            "command_id": deterministic_id(102),
            "expected_revision": rust.revision,
            "org_id": rust.org_id,
            "kind": "create_project",
            "payload": { "id": project_id, "name": "Diffref Project", "reason": "diffref create project" }
        }),
    );
    let (rep, go_resp, rust_resp) = execute_pair(
        go_client,
        rust_client,
        "stateful_admin_create_project",
        &go_create_proj,
        &rust_create_proj,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);
    if let Some(r) = &go_resp {
        let j = parse_json(r);
        if let Some(rev) = j.get("revision").and_then(Value::as_str) {
            go.revision = rev.to_owned();
        }
        if let Some(id) = j
            .get("affected_ids")
            .and_then(|v| v.get(0))
            .and_then(Value::as_str)
        {
            go.project_id = id.to_owned();
        }
    }
    if let Some(r) = &rust_resp {
        let j = parse_json(r);
        if let Some(rev) = j.get("revision").and_then(Value::as_str) {
            rust.revision = rev.to_owned();
        }
        if let Some(id) = j
            .get("affected_ids")
            .and_then(|v| v.get(0))
            .and_then(Value::as_str)
        {
            rust.project_id = id.to_owned();
        }
    }

    // 9b. Add admin user as explicit org member (`membership`, required by Go before `grant`).
    refresh_revision(go_client, &mut go).await;
    refresh_revision(rust_client, &mut rust).await;
    let go_member = authed_post(
        "stateful_admin_membership",
        "/api/v1/admin/commands",
        &go,
        json!({
            "command_id": deterministic_id(1020),
            "expected_revision": go.revision,
            "org_id": go.org_id,
            "kind": "membership",
            "payload": {
                "user_id": go.user_id,
                "enabled": true,
                "reason": "diffref membership"
            }
        }),
    );
    let rust_member = authed_post(
        "stateful_admin_membership",
        "/api/v1/admin/commands",
        &rust,
        json!({
            "command_id": deterministic_id(1020),
            "expected_revision": rust.revision,
            "org_id": rust.org_id,
            "kind": "membership",
            "payload": {
                "user_id": rust.user_id,
                "enabled": true,
                "reason": "diffref membership"
            }
        }),
    );
    let (rep, go_resp, rust_resp) = execute_pair(
        go_client,
        rust_client,
        "stateful_admin_membership",
        &go_member,
        &rust_member,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);
    if let Some(r) = &go_resp
        && let Some(rev) = parse_json(r).get("revision").and_then(Value::as_str)
    {
        go.revision = rev.to_owned();
    }
    if let Some(r) = &rust_resp
        && let Some(rev) = parse_json(r).get("revision").and_then(Value::as_str)
    {
        rust.revision = rev.to_owned();
    }

    // 10. Grant `telemetry.read` to admin user on project (for live tickets + query seam).
    refresh_revision(go_client, &mut go).await;
    refresh_revision(rust_client, &mut rust).await;
    let go_grant = authed_post(
        "stateful_admin_grant",
        "/api/v1/admin/commands",
        &go,
        json!({
            "command_id": deterministic_id(103),
            "expected_revision": go.revision,
            "org_id": go.org_id,
            "kind": "grant",
            "payload": {
                "project_id": go.project_id,
                "user_id": go.user_id,
                "enabled": true,
                "permissions": ["telemetry.read"],
                "reason": "diffref grant"
            }
        }),
    );
    let rust_grant = authed_post(
        "stateful_admin_grant",
        "/api/v1/admin/commands",
        &rust,
        json!({
            "command_id": deterministic_id(103),
            "expected_revision": rust.revision,
            "org_id": rust.org_id,
            "kind": "grant",
            "payload": {
                "project_id": rust.project_id,
                "user_id": rust.user_id,
                "enabled": true,
                "permissions": ["telemetry.read"],
                "reason": "diffref grant"
            }
        }),
    );
    let (rep, go_resp, rust_resp) = execute_pair(
        go_client,
        rust_client,
        "stateful_admin_grant",
        &go_grant,
        &rust_grant,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);
    if let Some(r) = &go_resp
        && let Some(rev) = parse_json(r).get("revision").and_then(Value::as_str)
    {
        go.revision = rev.to_owned();
    }
    if let Some(r) = &rust_resp
        && let Some(rev) = parse_json(r).get("revision").and_then(Value::as_str)
    {
        rust.revision = rev.to_owned();
    }

    // 11. Onboard source (`POST /api/v1/sources`).
    let now_ns = now_unix_ns();
    let expires_ns = now_ns.saturating_add(86_400_000_000_000);
    let source_id_hex = deterministic_id(30);
    go.source_id = source_id_hex.clone();
    rust.source_id = source_id_hex.clone();
    let onboard_payload = |org: &str, proj: &str| {
        json!({
            "command_id": deterministic_id(104),
            "org": org,
            "project": proj,
            "source": source_id_hex,
            "browser": false,
            "origins": [],
            "expires_ns": expires_ns.to_string(),
            "policy": {
                "revision": "1",
                "enabled": true,
                "class": "structured",
                "kinds": ["metric", "log", "span", "error", "condition"],
                "templates": [],
                "resources": {
                    "service_id": [FIXTURE_SERVICE],
                    "environment_id": [FIXTURE_ENV],
                    "build_id": [FIXTURE_BUILD],
                    "instance_pseudonym": ["diffref-instance-01"]
                },
                "labels": {},
                "operations": [],
                "dependencies": [],
                "codes": [],
                "retention_days": {
                    "metric": 7,
                    "log": 7,
                    "span": 7,
                    "error": 7,
                    "condition": 7
                },
                "max_bytes": "1048576",
                "max_series": "1000",
                "replay": false,
                "expires_ns": "0"
            },
            "reason": "diffref onboard source"
        })
    };
    let go_onboard = authed_post(
        "stateful_source_onboard",
        "/api/v1/sources",
        &go,
        onboard_payload(&go.org_id, &go.project_id),
    );
    let rust_onboard = authed_post(
        "stateful_source_onboard",
        "/api/v1/sources",
        &rust,
        onboard_payload(&rust.org_id, &rust.project_id),
    );
    let (rep, go_resp, rust_resp) = execute_pair(
        go_client,
        rust_client,
        "stateful_source_onboard",
        &go_onboard,
        &rust_onboard,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);
    if let Some(r) = &go_resp {
        let j = parse_json(r);
        if let Some(sid) = j
            .get("source_id")
            .or_else(|| j.get("descriptor").and_then(|d| d.get("source")))
            .and_then(Value::as_str)
        {
            go.source_id = sid.to_owned();
        }
        if let Some(cred) = j.get("credential").and_then(Value::as_str) {
            go.source_cred = cred.to_owned();
        }
    }
    if let Some(r) = &rust_resp {
        let j = parse_json(r);
        if let Some(sid) = j
            .get("source_id")
            .or_else(|| j.get("descriptor").and_then(|d| d.get("source")))
            .and_then(Value::as_str)
        {
            rust.source_id = sid.to_owned();
        }
        if let Some(cred) = j.get("credential").and_then(Value::as_str) {
            rust.source_cred = cred.to_owned();
        }
    }

    // 12. Signed capture policy (`POST /ingest/v1/source`).
    let go_policy = DiffRequest::new("ingest_signed_policy", "POST", "/ingest/v1/source")
        .with_header("Authorization", go.bearer_header());
    let rust_policy = DiffRequest::new("ingest_signed_policy", "POST", "/ingest/v1/source")
        .with_header("Authorization", rust.bearer_header());
    let (rep, _, _) = execute_pair(
        go_client,
        rust_client,
        "ingest_signed_policy",
        &go_policy,
        &rust_policy,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);

    // 13. Valid ingest batch (`POST /ingest/v1/batches`).
    let batch_id = deterministic_id(500);
    let (go_batch_bytes, go_hash, go_slot) =
        build_single_slot_batch(&go.org_id, &go.project_id, &go.source_id, &batch_id, now_ns);
    let (rust_batch_bytes, rust_hash, rust_slot) = build_single_slot_batch(
        &rust.org_id,
        &rust.project_id,
        &rust.source_id,
        &batch_id,
        now_ns,
    );
    go.batch_id = batch_id.clone();
    go.batch_hash = go_hash;
    go.batch_slot = go_slot;
    rust.batch_id = batch_id;
    rust.batch_hash = rust_hash;
    rust.batch_slot = rust_slot;

    let go_ingest = DiffRequest::new("ingest_batch_valid", "POST", "/ingest/v1/batches")
        .with_header("Authorization", go.bearer_header())
        .with_header("Content-Type", "application/json")
        .with_body(go_batch_bytes);
    let rust_ingest = DiffRequest::new("ingest_batch_valid", "POST", "/ingest/v1/batches")
        .with_header("Authorization", rust.bearer_header())
        .with_header("Content-Type", "application/json")
        .with_body(rust_batch_bytes);
    let (rep, _, _) = execute_pair(
        go_client,
        rust_client,
        "ingest_batch_valid",
        &go_ingest,
        &rust_ingest,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);

    // 14. Receipt lookup (`POST /ingest/v1/receipts`).
    let go_rcpt = DiffRequest::new("ingest_receipt_lookup", "POST", "/ingest/v1/receipts")
        .with_header("Authorization", go.bearer_header())
        .with_header("Content-Type", "application/json")
        .with_body(
            json!({
                "source": go.source_id,
                "producer": FIXTURE_PRODUCER,
                "route_slot": go.batch_slot,
                "batch_id": go.batch_id,
                "original_hash": go.batch_hash
            })
            .to_string()
            .into_bytes(),
        );
    let rust_rcpt = DiffRequest::new("ingest_receipt_lookup", "POST", "/ingest/v1/receipts")
        .with_header("Authorization", rust.bearer_header())
        .with_header("Content-Type", "application/json")
        .with_body(
            json!({
                "source": rust.source_id,
                "producer": FIXTURE_PRODUCER,
                "route_slot": rust.batch_slot,
                "batch_id": rust.batch_id,
                "original_hash": rust.batch_hash
            })
            .to_string()
            .into_bytes(),
        );
    let (rep, _, _) = execute_pair(
        go_client,
        rust_client,
        "ingest_receipt_lookup",
        &go_rcpt,
        &rust_rcpt,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);

    // 15. Authenticated mixed-slot batch (`422`).
    let go_mixed = DiffRequest::new(
        "ingest_batch_mixed_slot_authed",
        "POST",
        "/ingest/v1/batches",
    )
    .with_header("Authorization", go.bearer_header())
    .with_header("Content-Type", "application/json")
    .with_body(build_mixed_slot_batch(
        &go.org_id,
        &go.project_id,
        &go.source_id,
        now_ns,
    ));
    let rust_mixed = DiffRequest::new(
        "ingest_batch_mixed_slot_authed",
        "POST",
        "/ingest/v1/batches",
    )
    .with_header("Authorization", rust.bearer_header())
    .with_header("Content-Type", "application/json")
    .with_body(build_mixed_slot_batch(
        &rust.org_id,
        &rust.project_id,
        &rust.source_id,
        now_ns,
    ));
    let (rep, _, _) = execute_pair(
        go_client,
        rust_client,
        "ingest_batch_mixed_slot_authed",
        &go_mixed,
        &rust_mixed,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);

    // 16. Bad source credential (`403`, R-47).
    let bad_cred = DiffRequest::new("ingest_batch_bad_cred", "POST", "/ingest/v1/batches")
        .with_header("Authorization", "Bearer sp_src_invalid_credential_fixture")
        .with_header("Content-Type", "application/json")
        .with_body(b"{}".to_vec());
    let (rep, _, _) = execute_pair(
        go_client,
        rust_client,
        "ingest_batch_bad_cred",
        &bad_cred,
        &bad_cred,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);

    // 17. Revoke source (`POST /api/v1/sources/revoke`) + revoked source cred (`403`, R-47).
    let go_rev_src = authed_post(
        "stateful_source_revoke",
        "/api/v1/sources/revoke",
        &go,
        json!({
            "source": go.source_id,
            "reason": "diffref revoke source"
        }),
    );
    let rust_rev_src = authed_post(
        "stateful_source_revoke",
        "/api/v1/sources/revoke",
        &rust,
        json!({
            "source": rust.source_id,
            "reason": "diffref revoke source"
        }),
    );
    let (rep, _, _) = execute_pair(
        go_client,
        rust_client,
        "stateful_source_revoke",
        &go_rev_src,
        &rust_rev_src,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);

    let go_revoked_ingest =
        DiffRequest::new("ingest_batch_revoked_cred", "POST", "/ingest/v1/batches")
            .with_header("Authorization", go.bearer_header())
            .with_header("Content-Type", "application/json")
            .with_body(b"{}".to_vec());
    let rust_revoked_ingest =
        DiffRequest::new("ingest_batch_revoked_cred", "POST", "/ingest/v1/batches")
            .with_header("Authorization", rust.bearer_header())
            .with_header("Content-Type", "application/json")
            .with_body(b"{}".to_vec());
    let (rep, _, _) = execute_pair(
        go_client,
        rust_client,
        "ingest_batch_revoked_cred",
        &go_revoked_ingest,
        &rust_revoked_ingest,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);

    // 18. API server tokens: issue, list, revoke.
    let go_tok_issue = authed_post(
        "stateful_api_token_issue",
        "/api/v1/admin/tokens/issue",
        &go,
        json!({
            "org_id": go.org_id,
            "principal": go.user_id,
            "projects": [go.project_id],
            "permissions": ["telemetry.read"],
            "expires": expires_ns.to_string(),
            "reason": "diffref token"
        }),
    );
    let rust_tok_issue = authed_post(
        "stateful_api_token_issue",
        "/api/v1/admin/tokens/issue",
        &rust,
        json!({
            "org_id": rust.org_id,
            "principal": rust.user_id,
            "projects": [rust.project_id],
            "permissions": ["telemetry.read"],
            "expires": expires_ns.to_string(),
            "reason": "diffref token"
        }),
    );
    let (rep, go_resp, rust_resp) = execute_pair(
        go_client,
        rust_client,
        "stateful_api_token_issue",
        &go_tok_issue,
        &rust_tok_issue,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);
    if let Some(r) = &go_resp
        && let Some(tid) = parse_json(r).get("id").and_then(Value::as_str)
    {
        go.api_token_id = tid.to_owned();
    }
    if let Some(r) = &rust_resp
        && let Some(tid) = parse_json(r).get("id").and_then(Value::as_str)
    {
        rust.api_token_id = tid.to_owned();
    }

    let go_tok_list = authed_post(
        "stateful_api_token_list",
        "/api/v1/admin/tokens/list",
        &go,
        json!({ "org_id": go.org_id }),
    );
    let rust_tok_list = authed_post(
        "stateful_api_token_list",
        "/api/v1/admin/tokens/list",
        &rust,
        json!({ "org_id": rust.org_id }),
    );
    let (rep, _, _) = execute_pair(
        go_client,
        rust_client,
        "stateful_api_token_list",
        &go_tok_list,
        &rust_tok_list,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);

    if !go.api_token_id.is_empty() && !rust.api_token_id.is_empty() {
        let go_tok_rev = authed_post(
            "stateful_api_token_revoke",
            "/api/v1/admin/tokens/revoke",
            &go,
            json!({ "org_id": go.org_id, "id": go.api_token_id, "reason": "diffref revoke" }),
        );
        let rust_tok_rev = authed_post(
            "stateful_api_token_revoke",
            "/api/v1/admin/tokens/revoke",
            &rust,
            json!({ "org_id": rust.org_id, "id": rust.api_token_id, "reason": "diffref revoke" }),
        );
        let (rep, _, _) = execute_pair(
            go_client,
            rust_client,
            "stateful_api_token_revoke",
            &go_tok_rev,
            &rust_tok_rev,
            &norm,
            rulings,
        )
        .await;
        cases.push(rep);
    }

    // 19. Live ticket + SSE header probe.
    let go_ticket = authed_post(
        "stateful_live_ticket",
        "/api/v1/live-tickets",
        &go,
        json!({
            "org": go.org_id,
            "projects": [go.project_id],
            "profile": "logql-loki-3.5.2",
            "feature_set": "features-ef306c4e3aff8e4e9f5fb90595bb4f4b13f3de438c78ba73db83d9eb088e79eb",
            "expression": "{app=\"web\"}",
            "budget": { "timeout_ns": "0", "memory_bytes": "0", "max_returned": "0" }
        }),
    );
    let rust_ticket = authed_post(
        "stateful_live_ticket",
        "/api/v1/live-tickets",
        &rust,
        json!({
            "org": rust.org_id,
            "projects": [rust.project_id],
            "signal": "metric"
        }),
    );
    let (rep, go_resp, rust_resp) = execute_pair(
        go_client,
        rust_client,
        "stateful_live_ticket",
        &go_ticket,
        &rust_ticket,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);
    if let Some(r) = &go_resp
        && let Some(t) = parse_json(r).get("ticket").and_then(Value::as_str)
    {
        go.live_ticket = t.to_owned();
    }
    if let Some(r) = &rust_resp
        && let Some(t) = parse_json(r).get("ticket").and_then(Value::as_str)
    {
        rust.live_ticket = t.to_owned();
    }

    if !go.live_ticket.is_empty() && !rust.live_ticket.is_empty() {
        let go_sse_path = format!("/api/v1/live?ticket={}", go.live_ticket);
        let rust_sse_path = format!("/api/v1/live?ticket={}", rust.live_ticket);
        let go_sse = probe_sse_headers(
            go_target,
            &go_sse_path,
            &go.cookie_header(),
            &go.csrf,
            timeout,
        )
        .await;
        let rust_sse = probe_sse_headers(
            rust_target,
            &rust_sse_path,
            &rust.cookie_header(),
            &rust.csrf,
            timeout,
        )
        .await;
        let sse_case = match (go_sse, rust_sse) {
            (Ok(gr), Ok(rr)) => compare_responses(
                "stateful_live_sse_headers",
                "GET",
                "/api/v1/live",
                &gr,
                &rr,
                &norm,
                rulings,
            ),
            (go_res, rust_res) => CaseReport {
                name: "stateful_live_sse_headers".to_owned(),
                method: "GET".to_owned(),
                path: "/api/v1/live".to_owned(),
                go_status: go_res.as_ref().ok().map(|r| r.status),
                rust_status: rust_res.as_ref().ok().map(|r| r.status),
                go_elapsed_ms: go_res.as_ref().ok().map(|r| r.elapsed_ms),
                rust_elapsed_ms: rust_res.as_ref().ok().map(|r| r.elapsed_ms),
                go_error: go_res.err(),
                rust_error: rust_res.err(),
                violations: Vec::new(),
                differences: Vec::new(),
            },
        };
        cases.push(sse_case);
    }

    // 20. Phase 4 & Phase 5 seams (`R-48`: Rust returns typed 501 `unsupported`).
    let go_q = authed_post(
        "phase4_query_seam",
        "/api/v1/query",
        &go,
        json!({
            "org": go.org_id,
            "projects": [go.project_id],
            "language": "promql",
            "profile": "promql-prometheus-3.1.0",
            "expression": "up",
            "evaluation": {
                "instant": true,
                "time": "1730000000000000000",
                "start": "0",
                "end": "0",
                "step": "0"
            },
            "budget": { "timeout_ns": "0", "memory_bytes": "0", "max_returned": "0" },
            "allow_partial": false
        }),
    );
    let rust_q = authed_post(
        "phase4_query_seam",
        "/api/v1/query",
        &rust,
        json!({
            "org": rust.org_id,
            "projects": [rust.project_id],
            "language": "promql",
            "profile": "promql-prometheus-3.1.0",
            "expression": "up",
            "evaluation": {
                "instant": true,
                "time": "1730000000000000000",
                "start": "0",
                "end": "0",
                "step": "0"
            },
            "budget": { "timeout_ns": "0", "memory_bytes": "0", "max_returned": "0" },
            "allow_partial": false
        }),
    );
    let (rep, _, _) = execute_pair(
        go_client,
        rust_client,
        "phase4_query_seam",
        &go_q,
        &rust_q,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);

    let go_rules = authed_post(
        "phase4_rules_seam",
        "/api/v1/rules",
        &go,
        json!({
            "org": go.org_id,
            "project": go.project_id,
            "action": "list",
            "payload": {}
        }),
    );
    let rust_rules = authed_post(
        "phase4_rules_seam",
        "/api/v1/rules",
        &rust,
        json!({
            "org": rust.org_id,
            "project": rust.project_id,
            "action": "list",
            "payload": {}
        }),
    );
    let (rep, _, _) = execute_pair(
        go_client,
        rust_client,
        "phase4_rules_seam",
        &go_rules,
        &rust_rules,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);

    let go_inv = authed_post(
        "phase5_investigate_seam",
        "/api/v1/investigate",
        &go,
        json!({
            "org": go.org_id,
            "projects": [go.project_id],
            "kind": "incident",
            "selector": {}
        }),
    );
    let rust_inv = authed_post(
        "phase5_investigate_seam",
        "/api/v1/investigate",
        &rust,
        json!({
            "org": rust.org_id,
            "projects": [rust.project_id],
            "kind": "incident",
            "selector": {}
        }),
    );
    let (rep, _, _) = execute_pair(
        go_client,
        rust_client,
        "phase5_investigate_seam",
        &go_inv,
        &rust_inv,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);

    // 21. Logout + post-logout session revocation check.
    let go_logout = authed_post("stateful_logout", "/api/v1/logout", &go, json!({}));
    let rust_logout = authed_post("stateful_logout", "/api/v1/logout", &rust, json!({}));
    let (rep, _, _) = execute_pair(
        go_client,
        rust_client,
        "stateful_logout",
        &go_logout,
        &rust_logout,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);

    let go_after = DiffRequest::new("stateful_session_after_logout", "GET", "/api/v1/session")
        .with_header("Cookie", go.cookie_header());
    let rust_after = DiffRequest::new("stateful_session_after_logout", "GET", "/api/v1/session")
        .with_header("Cookie", rust.cookie_header());
    let (rep, _, _) = execute_pair(
        go_client,
        rust_client,
        "stateful_session_after_logout",
        &go_after,
        &rust_after,
        &norm,
        rulings,
    )
    .await;
    cases.push(rep);

    cases
}

fn write_file_creating_parents(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
    }
    fs::write(path, content).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn render_markdown_report(report: &DiffReport, rulings: &[DiscrepancyRule]) -> String {
    let mut out = String::new();
    out.push_str("# Phase 3 Differential Report (`sp-diffref`)\n\n");
    out.push_str(&format!("- Go target: `{}`\n", report.go_target));
    out.push_str(&format!("- Rust target: `{}`\n", report.rust_target));
    out.push_str(&format!("- Total cases: `{}`\n", report.total_cases));
    out.push_str(&format!(
        "- Identical cases: `{}`\n",
        report.identical_cases
    ));
    out.push_str(&format!(
        "- Ruled-only cases: `{}`\n",
        report.ruled_only_cases
    ));
    out.push_str(&format!("- Unruled cases: `{}`\n", report.unruled_cases));
    out.push_str(&format!(
        "- Ruled differences: `{}`\n",
        report.ruled_differences
    ));
    out.push_str(&format!(
        "- Unruled differences: `{}`\n",
        report.unruled_differences
    ));
    out.push_str(&format!(
        "- Contract violations: `{}`\n",
        report.contract_violations
    ));
    out.push_str(&format!("- Error cases: `{}`\n\n", report.error_cases));

    let rows = format_discrepancy_markdown(report, rulings);
    if rows.is_empty() {
        out.push_str("No discrepancies, contract violations, or transport errors observed.\n");
    } else {
        out.push_str("| ID | observation | spec text | ruling | obligation | regression test |\n");
        out.push_str("|---|---|---|---|---|---|\n");
        out.push_str(&rows);
        out.push('\n');
    }
    out
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("sp-diffref: {msg}");
            return ExitCode::from(2);
        }
    };

    let ca_pem = match fs::read(&args.ca_cert) {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "sp-diffref: failed to read CA cert {}: {e}",
                args.ca_cert.display()
            );
            return ExitCode::from(2);
        }
    };

    let go_target = match DiffTarget::from_url("go", &args.go_url, ca_pem.clone()) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("sp-diffref: invalid --go-url: {e}");
            return ExitCode::from(2);
        }
    };
    let rust_target = match DiffTarget::from_url("rust", &args.rust_url, ca_pem) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("sp-diffref: invalid --rust-url: {e}");
            return ExitCode::from(2);
        }
    };

    let rulings = phase3_default_rulings();
    let stateless_corpus = phase3_corpus();
    let stateless_report = DiffRunner::run_with_config(
        &go_target,
        &rust_target,
        &stateless_corpus,
        &rulings,
        &NormalizeConfig::default(),
        args.timeout,
    )
    .await;

    let mut all_cases = stateless_report.cases;

    if let (Some(go_tok), Some(rust_tok)) = (&args.go_bootstrap_token, &args.rust_bootstrap_token) {
        let go_client = match DiffClient::with_timeout(go_target.clone(), args.timeout) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("sp-diffref: failed to build Go HTTPS client: {e}");
                return ExitCode::from(2);
            }
        };
        let rust_client = match DiffClient::with_timeout(rust_target.clone(), args.timeout) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("sp-diffref: failed to build Rust HTTPS client: {e}");
                return ExitCode::from(2);
            }
        };
        let stateful_cases = run_stateful_suite(
            &go_target,
            &rust_target,
            &go_client,
            &rust_client,
            go_tok.trim(),
            rust_tok.trim(),
            &rulings,
            args.timeout,
        )
        .await;
        all_cases.extend(stateful_cases);
    }

    let report = summarize_report(&go_target, &rust_target, all_cases);

    if let Some(json_path) = &args.out_json {
        match report.to_json_pretty() {
            Ok(json_text) => {
                if let Err(e) = write_file_creating_parents(json_path, &format!("{json_text}\n")) {
                    eprintln!("sp-diffref: {e}");
                    return ExitCode::from(2);
                }
            }
            Err(e) => {
                eprintln!("sp-diffref: failed to serialize JSON report: {e}");
                return ExitCode::from(2);
            }
        }
    }

    if let Some(md_path) = &args.out_md {
        let md_text = render_markdown_report(&report, &rulings);
        if let Err(e) = write_file_creating_parents(md_path, &md_text) {
            eprintln!("sp-diffref: {e}");
            return ExitCode::from(2);
        }
    }

    println!(
        "sp-diffref: cases={} identical={} ruled_only={} ruled_diffs={} unruled_diffs={} violations={} errors={}",
        report.total_cases,
        report.identical_cases,
        report.ruled_only_cases,
        report.ruled_differences,
        report.unruled_differences,
        report.contract_violations,
        report.error_cases
    );

    if report.is_clean() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
