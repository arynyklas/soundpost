// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! End-to-end CLI tests for `soundpost` (`version`, `cluster-seed`, `config`, `ready`,
//! `membership`, and live `serve` startup/permission checks/readiness probe).

#![forbid(unsafe_code)]

use core::time::Duration;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use sp_app::{BOOTSTRAP_TOKEN_FILE, OsRng, generate_self_signed_cert_pem, write_private_file};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_soundpost")
}

fn unique_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("soundpost-cli-{tag}-{}", OsRng.random_hex(8)));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn pick_ephemeral_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().expect("local addr").port()
}

#[test]
fn cli_version_text_and_json() {
    let text = Command::new(bin_path())
        .arg("version")
        .output()
        .expect("run version");
    assert!(text.status.success(), "version must exit 0");
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(stdout.contains("soundpost"), "unexpected stdout: {stdout}");

    let json_out = Command::new(bin_path())
        .args(["version", "--json"])
        .output()
        .expect("run version --json");
    assert!(json_out.status.success(), "version --json must exit 0");
    let v: serde_json::Value = serde_json::from_slice(&json_out.stdout).expect("valid json");
    assert_eq!(v["route_slots"], 64);
    assert!(v["control_format_version"].is_u64());
    assert!(v["peer_wire_version"].is_u64());
}

#[test]
fn cli_cluster_seed_writes_private_seed_file() {
    let dir = unique_temp_dir("seed");
    let seed_path = dir.join("cluster.seed");
    let out = Command::new(bin_path())
        .args(["cluster-seed", "--out", seed_path.to_str().expect("utf8")])
        .output()
        .expect("run cluster-seed");
    assert!(
        out.status.success(),
        "cluster-seed failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(seed_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&seed_path)
            .expect("stat seed")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "cluster.seed must be mode 0600");
    }
    let parsed: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&seed_path).expect("read seed")).expect("seed json");
    assert_eq!(parsed["format_version"], 1);
    assert_eq!(
        parsed["seed_hex"].as_str().map(str::len),
        Some(64),
        "seed_hex must be 32-byte hex"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_config_validate_render_check_and_inline_secret_refusal() {
    let dir = unique_temp_dir("config");
    let pki = dir.join("pki");
    std::fs::create_dir_all(&pki).expect("pki dir");
    let ca_file = pki.join("ca.pem");
    let seed_file = pki.join("seed.bin");
    let cert_a = pki.join("node-a.pem");
    let key_a = pki.join("node-a.key");
    let cert_b = pki.join("node-b.pem");
    let key_b = pki.join("node-b.key");
    let cert_c = pki.join("node-c.pem");
    let key_c = pki.join("node-c.key");
    let auth_keys = pki.join("auth-keys.json");
    let auth_ro = pki.join("auth-readonly.json");

    let yaml = format!(
        r#"mode: distributed
replication_factor: 3
cluster:
  placement: physical
  ca: {ca}
  seed: file:{seed}
  initial_leader: 1
  members_revision: 1
nodes:
  - id: 1
    identity: node-a
    failure_domain: az-1
    peer_address: https://node-a.example.com:7443
    peer_listen: 0.0.0.0:7443
    disk:
      id: dev-a
      volume: vol-a
      path: /var/lib/soundpost-a
      capacity_bytes: 107374182400
    certificate: {cert_a}
    private_key: file:{key_a}
  - id: 2
    identity: node-b
    failure_domain: az-2
    peer_address: https://node-b.example.com:7443
    peer_listen: 0.0.0.0:7443
    disk:
      id: dev-b
      volume: vol-b
      path: /var/lib/soundpost-b
      capacity_bytes: 107374182400
    certificate: {cert_b}
    private_key: file:{key_b}
  - id: 3
    identity: node-c
    failure_domain: az-3
    peer_address: https://node-c.example.com:7443
    peer_listen: 0.0.0.0:7443
    disk:
      id: dev-c
      volume: vol-c
      path: /var/lib/soundpost-c
      capacity_bytes: 107374182400
    certificate: {cert_c}
    private_key: file:{key_c}
listen:
  address: 0.0.0.0:8443
  public_origins:
    - https://console.example.com
sources:
  - id: api-prod
    class: private
quotas:
  max_bytes_per_source: 104857600
  max_series_per_source: 100000
retention:
  days:
    metric: 14
    log: 14
    error: 90
collector_grants:
  - collector: agent-1
    source: api-prod
    kinds:
      - metric
backup:
  mode: offhost
  data_kek_id: kek-data-1
  secret_kek_id: kek-secret-1
  retention_days: 30
  destination:
    kind: s3
    endpoint: https://s3.example.com
    region: us-east-1
    bucket: sp-backups
    prefix: prod
    access_key: env:SP_BACKUP_ACCESS_KEY
    secret_key: env:SP_BACKUP_SECRET_KEY
  authority:
    store:
      kind: s3
      endpoint: https://s3.example.com
      region: us-east-1
      bucket: sp-authority
      access_key: k8s:sp-auth-store/access
      secret_key: k8s:sp-auth-store/secret
    keys: file:{auth_keys}
    restricted_keys: file:{auth_ro}
    signing_node: node-a
    capabilities:
      conditional_create: true
      fresh_head: true
      restricted_restore: true
"#,
        ca = ca_file.display(),
        seed = seed_file.display(),
        cert_a = cert_a.display(),
        key_a = key_a.display(),
        cert_b = cert_b.display(),
        key_b = key_b.display(),
        cert_c = cert_c.display(),
        key_c = key_c.display(),
        auth_keys = auth_keys.display(),
        auth_ro = auth_ro.display(),
    );
    let cfg_path = dir.join("install.yaml");
    std::fs::write(&cfg_path, yaml).expect("write install.yaml");

    // 1. config validate --json -> exit 0
    let val = Command::new(bin_path())
        .args([
            "config",
            "validate",
            "--file",
            cfg_path.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("config validate");
    assert!(
        val.status.success(),
        "config validate failed: {}",
        String::from_utf8_lossy(&val.stderr)
    );
    let val_json: serde_json::Value = serde_json::from_slice(&val.stdout).expect("valid json");
    assert_eq!(val_json["valid"], true);

    // 2. config render --out-dir -> writes mode-0600 node-1/2/3.json
    let out_dir = dir.join("rendered");
    let ren = Command::new(bin_path())
        .args([
            "config",
            "render",
            "--file",
            cfg_path.to_str().expect("utf8"),
            "--out-dir",
            out_dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("config render");
    assert!(
        ren.status.success(),
        "config render failed: {}",
        String::from_utf8_lossy(&ren.stderr)
    );
    for id in [1, 2, 3] {
        let p = out_dir.join(format!("node-{id}.json"));
        assert!(p.exists(), "rendered {} must exist", p.display());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p)
                .expect("stat rendered")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "rendered node config must be mode 0600");
        }
    }

    // 3. config check before creating referenced files -> exit 1 (`ready: false`)
    let chk_missing = Command::new(bin_path())
        .args([
            "config",
            "check",
            "--file",
            cfg_path.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("config check missing");
    assert!(
        !chk_missing.status.success(),
        "config check must fail when referenced files are missing"
    );
    let chk_json: serde_json::Value =
        serde_json::from_slice(&chk_missing.stdout).expect("check json");
    assert_eq!(chk_json["ready"], false);

    // Create all referenced files -> config check passes!
    for f in [
        &ca_file, &seed_file, &cert_a, &key_a, &cert_b, &key_b, &cert_c, &key_c, &auth_keys,
        &auth_ro,
    ] {
        write_private_file(f, b"placeholder", 0o600).expect("write placeholder");
    }
    let chk_ok = Command::new(bin_path())
        .args([
            "config",
            "check",
            "--file",
            cfg_path.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("config check ok");
    assert!(
        chk_ok.status.success(),
        "config check must pass when files exist: {}",
        String::from_utf8_lossy(&chk_ok.stderr)
    );

    // 4. Inline secret value must be rejected without echoing the secret!
    let bad_secret = "SUPER_SECRET_INLINE_LEAK_TOKEN_987654";
    let bad_yaml = std::fs::read_to_string(&cfg_path)
        .expect("read yaml")
        .replace("env:SP_BACKUP_SECRET_KEY", bad_secret);
    let bad_path = dir.join("bad.yaml");
    std::fs::write(&bad_path, bad_yaml).expect("write bad.yaml");
    let bad_out = Command::new(bin_path())
        .args([
            "config",
            "validate",
            "--file",
            bad_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("config validate bad");
    assert!(!bad_out.status.success());
    let stderr = String::from_utf8_lossy(&bad_out.stderr);
    let stdout = String::from_utf8_lossy(&bad_out.stdout);
    assert!(
        !stderr.contains(bad_secret) && !stdout.contains(bad_secret),
        "inline secret must NEVER be echoed in CLI output"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_serve_refuses_legacy_layout_and_insecure_tls_key_permissions() {
    // 1. Legacy volume layout (`control.db` beside `data/`) -> exit 1 with safe single-line error.
    let legacy_root = unique_temp_dir("legacy");
    let legacy_data = legacy_root.join("data");
    std::fs::create_dir_all(&legacy_data).expect("create data");
    std::fs::write(legacy_root.join("control.db"), b"legacy").expect("write control.db");

    let out = Command::new(bin_path())
        .args([
            "serve",
            "--mode",
            "single",
            "--data-dir",
            legacy_data.to_str().expect("utf8"),
            "--listen",
            "127.0.0.1:0",
        ])
        .output()
        .expect("run serve legacy");
    assert!(!out.status.success(), "legacy layout must be refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("legacy"),
        "expected legacy layout message, got: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&legacy_root);

    // 2. World-readable TLS private key (0644) -> exit 1 with safe 0600 error (Unix).
    #[cfg(unix)]
    {
        let dir = unique_temp_dir("bad-key-perm");
        let (cert_pem, key_pem) =
            generate_self_signed_cert_pem("127.0.0.1:0").expect("generate cert");
        let cert_path = dir.join("leaf.pem");
        let key_path = dir.join("leaf.key");
        write_private_file(&cert_path, &cert_pem, 0o644).expect("write cert");
        write_private_file(&key_path, &key_pem, 0o644).expect("write world-readable key");

        let data_dir = dir.join("data");
        let out = Command::new(bin_path())
            .args([
                "serve",
                "--mode=single",
                &format!("--data-dir={}", data_dir.display()),
                "--listen=127.0.0.1:0",
                &format!("--tls-cert={}", cert_path.display()),
                &format!("--tls-key={}", key_path.display()),
            ])
            .output()
            .expect("run serve bad key");
        assert!(
            !out.status.success(),
            "world-readable TLS key must be refused"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("0600"),
            "expected 0600 refusal message, got: {stderr}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn cli_live_serve_writes_private_bootstrap_token_never_logs_it_and_passes_ready_probe() {
    let dir = unique_temp_dir("live-serve");
    let data_dir = dir.join("data");
    let port = pick_ephemeral_port();
    let listen = format!("127.0.0.1:{port}");
    let url = format!("https://127.0.0.1:{port}");

    // Spawn live `soundpost serve` using Go-flag & h.sh-compatible flags!
    let mut child = Command::new(bin_path())
        .args([
            "serve",
            "--mode",
            "single",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--listen",
            &listen,
            "--notify-send-timeout",
            "5s",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn soundpost serve");

    let boot_path = data_dir.join(BOOTSTRAP_TOKEN_FILE);
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let boot_token = loop {
        if let Ok(Some(status)) = child.try_wait() {
            let out = child.wait_with_output().expect("collect failed output");
            panic!(
                "soundpost serve exited prematurely ({status}): stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        if let Ok(raw) = std::fs::read_to_string(&boot_path) {
            let trimmed = raw.trim().to_owned();
            if !trimmed.is_empty() {
                break trimmed;
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for bootstrap.token"
        );
        std::thread::sleep(Duration::from_millis(100));
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&boot_path)
            .expect("stat bootstrap.token")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "bootstrap.token must be mode 0600");
    }

    // Probe readiness via `soundpost ready --url ... --data-dir ... --json`!
    let ready_deadline = std::time::Instant::now() + Duration::from_secs(15);
    let ready_out = loop {
        let out = Command::new(bin_path())
            .args([
                "ready",
                "--url",
                &url,
                "--data-dir",
                data_dir.to_str().expect("utf8"),
                "--timeout",
                "3s",
                "--json",
            ])
            .output()
            .expect("run soundpost ready");
        if out.status.success() {
            break out;
        }
        assert!(
            std::time::Instant::now() < ready_deadline,
            "soundpost ready never succeeded: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        std::thread::sleep(Duration::from_millis(150));
    };
    let ready_json: serde_json::Value =
        serde_json::from_slice(&ready_out.stdout).expect("ready json");
    assert_eq!(ready_json["ready"], true);

    // `soundpost membership status` in single mode has no membership.sock -> exits non-zero cleanly.
    let mem_out = Command::new(bin_path())
        .args([
            "membership",
            "status",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("run membership status");
    assert!(
        !mem_out.status.success(),
        "single mode should not expose distributed membership.sock"
    );

    // Send graceful SIGTERM (Unix) or kill, collect output, and verify bootstrap.token NEVER leaked!
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill();
    }
    let output = child.wait_with_output().expect("wait for serve exit");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stdout.contains(&boot_token) && !stderr.contains(&boot_token),
        "bootstrap.token MUST NEVER be printed to stdout or stderr!"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_serve_startup_hold_file_ssl_cert_file_ready_and_schema_newer_hold() {
    // 1. `--startup-hold-file` keeps `/readyz` unready (`startup_hold`) until sentinel appears,
    //    and `soundpost ready` with `SSL_CERT_FILE` (no `--ca-cert`/`--data-dir`) succeeds!
    let dir = unique_temp_dir("hold-and-ssl");
    let data_dir = dir.join("data");
    let hold_file = dir.join("volume.ready");
    let port = pick_ephemeral_port();
    let listen = format!("127.0.0.1:{port}");
    let url = format!("https://127.0.0.1:{port}");

    let mut child = Command::new(bin_path())
        .args([
            "serve",
            "--mode=single",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--listen",
            &listen,
            "--startup-hold-file",
            hold_file.to_str().expect("utf8"),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve with hold");

    // Wait for early HTTPS listener to report `startup_hold` using `SSL_CERT_FILE`.
    let cert_path = data_dir.join("server.crt");
    let hold_deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        if cert_path.exists() {
            let out = Command::new(bin_path())
                .env("SSL_CERT_FILE", &cert_path)
                .args(["ready", "--url", &url, "--timeout", "2s", "--json"])
                .output()
                .expect("run ready during hold");
            if !out.status.success()
                && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
                && v["ready"] == false
                && v["reason"] == "startup_hold"
            {
                break;
            }
        }
        assert!(
            std::time::Instant::now() < hold_deadline,
            "timed out waiting for startup_hold on /readyz via SSL_CERT_FILE"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        !data_dir.join(BOOTSTRAP_TOKEN_FILE).exists(),
        "storage must stay closed while startup-hold-file is absent"
    );

    // Create sentinel file -> server opens storage and transitions to `ready: true`!
    std::fs::write(&hold_file, b"ok").expect("create hold sentinel");
    let ready_deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let out = Command::new(bin_path())
            .env("SSL_CERT_FILE", &cert_path)
            .args(["ready", "--url", &url, "--timeout", "2s", "--json"])
            .output()
            .expect("run ready via SSL_CERT_FILE");
        if out.status.success() {
            let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("ready json");
            assert_eq!(v["ready"], true);
            break;
        }
        assert!(
            std::time::Instant::now() < ready_deadline,
            "timed out waiting for ready after removing startup hold"
        );
        std::thread::sleep(Duration::from_millis(150));
    }

    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill();
    }
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);

    // 2. Newer `SCHEMA_VERSION` marker -> keeps HTTPS alive reporting `schema_newer` without crashing!
    let dir2 = unique_temp_dir("schema-newer");
    let data_dir2 = dir2.join("data");
    std::fs::create_dir_all(&data_dir2).expect("create data_dir2");
    write_private_file(&data_dir2.join("SCHEMA_VERSION"), b"99\n", 0o600)
        .expect("write future SCHEMA_VERSION");
    let port2 = pick_ephemeral_port();
    let listen2 = format!("127.0.0.1:{port2}");
    let url2 = format!("https://127.0.0.1:{port2}");

    let mut child2 = Command::new(bin_path())
        .args([
            "serve",
            "--mode",
            "single",
            "--data-dir",
            data_dir2.to_str().expect("utf8"),
            "--listen",
            &listen2,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve schema_newer");

    let cert2 = data_dir2.join("server.crt");
    let schema_deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(Some(st)) = child2.try_wait() {
            panic!("schema_newer serve should stay alive reporting /readyz, exited with {st}");
        }
        if cert2.exists() {
            let out = Command::new(bin_path())
                .args([
                    "ready",
                    "--url",
                    &url2,
                    "--data-dir",
                    data_dir2.to_str().expect("utf8"),
                    "--timeout",
                    "2s",
                    "--json",
                ])
                .output()
                .expect("probe schema_newer");
            if !out.status.success()
                && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
                && v["ready"] == false
                && v["reason"] == "schema_newer"
            {
                break;
            }
        }
        assert!(
            std::time::Instant::now() < schema_deadline,
            "timed out waiting for schema_newer on /readyz"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &child2.id().to_string()])
            .status();
    }
    #[cfg(not(unix))]
    {
        let _ = child2.kill();
    }
    let _ = child2.wait();
    let _ = std::fs::remove_dir_all(&dir2);
}

#[test]
fn cli_backup_authority_take_verify_tamper_and_restore() {
    let root = unique_temp_dir("backup");
    let data_dir = root.join("data");
    let auth_dir = root.join("authority");
    let dest_dir = root.join("backups");
    let target_dir = root.join("restored");
    let key_file = root.join("backup.keys");
    std::fs::create_dir_all(data_dir.join("control")).expect("create control dir");
    std::fs::write(data_dir.join("SCHEMA_VERSION"), b"1\n").expect("write schema");
    std::fs::write(
        data_dir.join("control/ledger.bin"),
        b"durable-state-payload-v1",
    )
    .expect("write ledger");
    // Ephemeral bootstrap.token must be excluded from backups.
    std::fs::write(data_dir.join("bootstrap.token"), b"do-not-backup-secret")
        .expect("write bootstrap");

    // 1. Initialize and verify authority anchor + mode 0600 backup key bundle.
    let init = Command::new(bin_path())
        .args([
            "backup",
            "authority",
            "init",
            "--dir",
            auth_dir.to_str().expect("utf8"),
            "--key-file",
            key_file.to_str().expect("utf8"),
            "--installation",
            "inst-test-1",
            "--json",
        ])
        .output()
        .expect("authority init");
    assert!(
        init.status.success(),
        "authority init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let init_j: serde_json::Value = serde_json::from_slice(&init.stdout).expect("init json");
    assert_eq!(init_j["ok"], true);
    assert_eq!(init_j["installation_id"], "inst-test-1");

    let verify_auth = Command::new(bin_path())
        .args([
            "backup",
            "authority",
            "verify",
            "--dir",
            auth_dir.to_str().expect("utf8"),
            "--key-file",
            key_file.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("authority verify");
    assert!(
        verify_auth.status.success(),
        "authority verify failed: {}",
        String::from_utf8_lossy(&verify_auth.stderr)
    );

    // 2. Take encrypted signed backup (must NOT evict local files).
    let take = Command::new(bin_path())
        .args([
            "backup",
            "take",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--dest",
            dest_dir.to_str().expect("utf8"),
            "--key-file",
            key_file.to_str().expect("utf8"),
            "--authority-dir",
            auth_dir.to_str().expect("utf8"),
            "--backup-id",
            "bkp-cli-test-1",
            "--retention-days",
            "14",
            "--json",
        ])
        .output()
        .expect("backup take");
    assert!(
        take.status.success(),
        "backup take failed: {}",
        String::from_utf8_lossy(&take.stderr)
    );
    let take_j: serde_json::Value = serde_json::from_slice(&take.stdout).expect("take json");
    assert_eq!(take_j["backup_id"], "bkp-cli-test-1");
    assert_eq!(take_j["evicts_local_replicas"], false);
    assert_eq!(take_j["objects"], 2);

    // 3. Verify backup passes.
    let verify = Command::new(bin_path())
        .args([
            "backup",
            "verify",
            "--dest",
            dest_dir.to_str().expect("utf8"),
            "--key-file",
            key_file.to_str().expect("utf8"),
            "--authority-dir",
            auth_dir.to_str().expect("utf8"),
            "--backup-id",
            "bkp-cli-test-1",
            "--json",
        ])
        .output()
        .expect("backup verify");
    assert!(
        verify.status.success(),
        "backup verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let verify_j: serde_json::Value = serde_json::from_slice(&verify.stdout).expect("verify json");
    assert_eq!(verify_j["verified"], true);
    assert_eq!(verify_j["objects_verified"], 2);

    // 4. Restore into fresh target-dir and verify decrypted bytes + fresh auth_generation + no bootstrap.token.
    let restore = Command::new(bin_path())
        .args([
            "backup",
            "restore",
            "--dest",
            dest_dir.to_str().expect("utf8"),
            "--target-dir",
            target_dir.to_str().expect("utf8"),
            "--key-file",
            key_file.to_str().expect("utf8"),
            "--authority-dir",
            auth_dir.to_str().expect("utf8"),
            "--backup-id",
            "bkp-cli-test-1",
            "--recovery-admin",
            "admin-recovery-1",
            "--json",
        ])
        .output()
        .expect("backup restore");
    assert!(
        restore.status.success(),
        "backup restore failed: {}",
        String::from_utf8_lossy(&restore.stderr)
    );
    let restore_j: serde_json::Value =
        serde_json::from_slice(&restore.stdout).expect("restore json");
    assert_eq!(restore_j["restored"], true);
    assert_eq!(restore_j["files_restored"], 2);
    assert!(restore_j["auth_generation"].as_u64().unwrap_or(0) >= 2);
    assert_eq!(
        std::fs::read(target_dir.join("control/ledger.bin")).expect("read restored ledger"),
        b"durable-state-payload-v1"
    );
    assert!(
        !target_dir.join("bootstrap.token").exists(),
        "pre-restore bootstrap.token must never be restored"
    );
    assert!(target_dir.join("restore_state.json").exists());

    // 5. Tamper with an encrypted object -> verify MUST fail closed (non-zero exit).
    let obj_path = dest_dir.join("bundles/bkp-cli-test-1/objects/control/ledger.bin.spb1");
    let mut raw = std::fs::read(&obj_path).expect("read encrypted object");
    if let Some(last) = raw.last_mut() {
        *last ^= 0xff;
    }
    std::fs::write(&obj_path, &raw).expect("write tampered object");
    let verify_tampered = Command::new(bin_path())
        .args([
            "backup",
            "verify",
            "--dest",
            dest_dir.to_str().expect("utf8"),
            "--key-file",
            key_file.to_str().expect("utf8"),
            "--authority-dir",
            auth_dir.to_str().expect("utf8"),
            "--backup-id",
            "bkp-cli-test-1",
        ])
        .output()
        .expect("verify tampered");
    assert!(
        !verify_tampered.status.success(),
        "tampered backup must fail verification"
    );

    let _ = std::fs::remove_dir_all(&root);
}
