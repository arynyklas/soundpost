// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Real Linux integration tests: `PR_SET_THP_DISABLE`, `deploy/seccomp/soundpost-perf.json`
//! contract & `O98-1` Kubernetes pod posture, `O_NOFOLLOW` policy loader, `open_checked_target`,
//! Unix socket helper server, and live `perf_event_open` + `PerfRing` CPU sampling smoke
//! (`C10-2`, `O53-1`, `O79-1`, `O98-1`, `D10.2-1`, `R08-1`).

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sp_model::{ClockDomain as WireClockDomain, ClockStamp};
use sp_native::budget::CaptureConfig;
use sp_native::capability::CapabilityStatus;
use sp_native::elf::read_elf_build_id;
use sp_native::export::{ExportRequest, assemble_wire_profile};
use sp_native::helper_linux::{
    HelperReply, HelperServer, decode_helper_payload, encode_helper_frame, listen_helper_at,
};
use sp_native::policy_linux::{
    CaptureRequest, OperatorPolicy, StartAuthorization, load_operator_policy_with_checks,
    local_clock_domain, online_cpus, open_checked_target, proc_view_is_own, process_rss,
    resolve_local_target, resolve_local_task,
};
use sp_native::sched_linux::{LiveCpuSession, probe_native};
use sp_native::seccomp::{K8sNativePodSpec, K8sPodPostureOutcome, SeccompProfile};
use sp_native::syscall::{disable_transparent_huge_pages, geteuid, gettid};
use sp_native::types::{CaptureMode, NativeError, SamplingMethod, SanitizedPayload};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "sp-native-linux-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

// obligation: O53-1
#[test]
fn linux_thp_disable_succeeds_without_privilege() {
    disable_transparent_huge_pages().expect("PR_SET_THP_DISABLE must succeed on Linux");
}

// obligation: C10-2
// obligation: O53-1
// Backs qualification row O98-1 (cited in xtask/tests/phase6_evidence.rs).
#[test]
fn shipped_seccomp_profile_and_k8s_o98_posture_verified() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let profile_path = manifest_dir.join("../../deploy/seccomp/soundpost-perf.json");
    let raw = fs::read(&profile_path).expect("deploy/seccomp/soundpost-perf.json must exist");
    let profile = SeccompProfile::from_json(&raw).expect("valid OCI seccomp profile JSON");
    profile
        .validate_helper_contract()
        .expect("shipped seccomp profile must satisfy helper contract including rseq");

    let compliant_pod = K8sNativePodSpec {
        host_pid: true,
        privileged: false,
        allow_privilege_escalation: false,
        run_as_non_root: true,
        drop_capabilities: vec!["ALL".to_owned()],
        add_capabilities: vec!["CAP_PERFMON".to_owned()],
        seccomp_profile_type: "Localhost".to_owned(),
        seccomp_localhost_profile: Some("profiles/soundpost-perf.json".to_owned()),
        cgroup_mount_read_only: true,
        host_network: false,
    };
    assert_eq!(
        compliant_pod.verify_o98(&profile),
        K8sPodPostureOutcome::Compliant
    );

    // Writable cgroup mount -> blocked with explicit reason.
    let mut bad_cg = compliant_pod.clone();
    bad_cg.cgroup_mount_read_only = false;
    assert_eq!(
        bad_cg.verify_o98(&profile),
        K8sPodPostureOutcome::Blocked {
            reason: "read_only_cgroup_mount_required".to_owned()
        }
    );

    // Extra capability beyond CAP_PERFMON -> blocked.
    let mut bad_cap = compliant_pod.clone();
    bad_cap.add_capabilities.push("CAP_SYS_ADMIN".to_owned());
    assert_eq!(
        bad_cap.verify_o98(&profile),
        K8sPodPostureOutcome::Blocked {
            reason: "must_add_only_cap_perfmon".to_owned()
        }
    );

    // Missing hostPID -> blocked.
    let mut no_host_pid = compliant_pod;
    no_host_pid.host_pid = false;
    assert_eq!(
        no_host_pid.verify_o98(&profile),
        K8sPodPostureOutcome::Blocked {
            reason: "host_pid_required_for_target_visibility".to_owned()
        }
    );
}

// obligation: C10-2
// obligation: D10.2-1
#[test]
fn linux_policy_loader_enforces_nofollow_permissions_and_uid() {
    let dir = unique_tmp_dir("policy");
    let uid = geteuid();
    let policy_path = dir.join("perf-policy.json");
    let policy = OperatorPolicy {
        installation: "inst-test".to_owned(),
        public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
        uid,
        revision: 1,
        allowlist: Vec::new(),
    };
    fs::write(&policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Valid owner + 0600 + matching euid succeeds.
    let loaded = load_operator_policy_with_checks(&policy_path, uid, uid).unwrap();
    assert_eq!(loaded, policy);

    // Wrong owner UID rejected.
    assert_eq!(
        load_operator_policy_with_checks(&policy_path, uid.wrapping_add(1), uid),
        Err(NativeError::AuthorizationDenied)
    );

    // Group-writable (0620) rejected (`mode & 0o022 != 0`).
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o620)).unwrap();
    assert_eq!(
        load_operator_policy_with_checks(&policy_path, uid, uid),
        Err(NativeError::AuthorizationDenied)
    );
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Symlink rejected (`O_NOFOLLOW`).
    let link_path = dir.join("policy-link.json");
    std::os::unix::fs::symlink(&policy_path, &link_path).unwrap();
    assert_eq!(
        load_operator_policy_with_checks(&link_path, uid, uid),
        Err(NativeError::AuthorizationDenied)
    );

    // Non-32-byte public_key rejected at policy load time.
    let mut bad_key = policy;
    bad_key.public_key = "AAAA".to_owned();
    let bad_key_path = dir.join("bad-key.json");
    fs::write(&bad_key_path, serde_json::to_vec(&bad_key).unwrap()).unwrap();
    fs::set_permissions(&bad_key_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        load_operator_policy_with_checks(&bad_key_path, uid, uid),
        Err(NativeError::AuthorizationDenied)
    );

    let _ = fs::remove_dir_all(&dir);
}

// obligation: C10-2
// obligation: O39-1
#[test]
fn linux_self_target_resolution_and_checked_target_pinning() {
    proc_view_is_own().unwrap();
    let cpus = online_cpus().unwrap();
    assert!(!cpus.is_empty());
    let domain = local_clock_domain().unwrap();
    assert!(domain.valid());

    let pid = std::process::id();
    let rss = process_rss(pid as i32).unwrap();
    assert!(rss > 0);

    let mut target = resolve_local_target(pid).unwrap();
    assert_eq!(target.tgid, pid);

    // Read own binary ELF build ID and pin with open_checked_target (if cgroup v2 inode resolved).
    if let Ok(exe_bytes) = fs::read("/proc/self/exe")
        && let Ok(build_id) = read_elf_build_id(&exe_bytes)
        && target.cgroup_id != 0
    {
        target.allowed_build_ids = vec![build_id];
        let handle = open_checked_target(&target).expect("open_checked_target on self");
        assert_eq!(handle.target.tgid, pid);
    }
}

// obligation: C10-2
// obligation: O53-1
#[tokio::test]
async fn linux_helper_unix_socket_dir_checks_and_auth_denial() {
    let dir = unique_tmp_dir("helper");
    let sock = dir.join("acquire.sock");

    // Non-0700 directory must be refused.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        listen_helper_at(&dir, &sock).unwrap_err(),
        NativeError::AuthorizationDenied
    );

    // 0700 owned directory succeeds.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let listener = listen_helper_at(&dir, &sock).unwrap();

    // Binding again on existing socket is refused.
    assert_eq!(
        listen_helper_at(&dir, &sock).unwrap_err(),
        NativeError::AuthorizationDenied
    );

    let policy = OperatorPolicy {
        installation: "inst-helper".to_owned(),
        public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
        uid: geteuid(),
        revision: 1,
        allowlist: Vec::new(),
    };
    let mut server = HelperServer::new(policy, SamplingMethod::SoftwareCpuClock);

    let sock_client = sock.clone();
    let client_task = tokio::spawn(async move {
        let mut stream = UnixStream::connect(&sock_client).await.unwrap();
        // Send an unsigned CaptureRequest -> must get closed "authorization_denied".
        let req = CaptureRequest {
            authorization: StartAuthorization {
                installation: "inst-helper".to_owned(),
                uid: geteuid(),
                revision: 1,
                expires: 9_999_999_999,
                targets: Vec::new(),
                config: CaptureConfig::default_for(1),
                mode: CaptureMode::Cpu,
                signature: "bad".to_owned(),
            },
            targets: Vec::new(),
            config: CaptureConfig::default_for(1),
            mode: CaptureMode::Cpu,
        };
        let frame = encode_helper_frame(&req).unwrap();
        stream.write_all(&frame).await.unwrap();

        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await.unwrap();
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await.unwrap();
        decode_helper_payload::<HelperReply>(&body).unwrap()
    });

    let (mut conn, _) = listener.accept().await.unwrap();
    server.serve_one(&mut conn).await;
    let reply = client_task.await.unwrap();
    assert_eq!(reply.error.as_deref(), Some("authorization_denied"));
    assert_eq!(server.closed_reasons.get("authorization_denied"), Some(&1));

    let _ = fs::remove_dir_all(&dir);
}

// obligation: C10-2
// obligation: O79-1
// obligation: D10.2-1
// obligation: R08-1
#[test]
fn linux_live_perf_event_open_cpu_clock_smoke_and_paranoid_probe() {
    let pid = std::process::id();
    let target = resolve_local_target(pid).unwrap();
    let caps = probe_native(std::slice::from_ref(&target)).expect("probe_native on Linux");
    caps.validate().unwrap();

    // Check honest level-3 enforcement reporting (`O79-1`).
    if caps.permissions.perf_event_paranoid.is_some_and(|p| p < 3) {
        assert_eq!(
            caps.permissions.level3_enforcement.as_outcome_str(),
            "not_exercised"
        );
    }

    if caps.cpu != CapabilityStatus::Supported {
        // Host does not permit unprivileged perf_event_open; verify typed refusal instead of panic.
        assert!(matches!(
            caps.cpu,
            CapabilityStatus::Denied | CapabilityStatus::Unsupported
        ));
        return;
    }

    // Live PERF_COUNT_SW_CPU_CLOCK acquisition against the calling worker thread (`gettid()`)!
    let tid = gettid();
    let task = resolve_local_task(pid, tid).unwrap();
    let cfg = CaptureConfig::default_for(1);
    let mut session = LiveCpuSession::start(
        std::slice::from_ref(&task),
        &cfg,
        SamplingMethod::SoftwareCpuClock,
        &[],
    )
    .expect("LiveCpuSession must open when probe reports CPU supported");

    // Burn ~100ms of pure user-space CPU to generate real kernel software CPU clock samples.
    let start = Instant::now();
    let mut acc: u64 = 1;
    while start.elapsed() < Duration::from_millis(100) {
        for i in 0..50_000u64 {
            acc = acc.wrapping_mul(6364136223846793005).wrapping_add(i | 1);
        }
        core::hint::black_box(acc);
    }

    session.stop().unwrap();
    let events = session.drain_available(512).unwrap();
    let sample_count = events
        .iter()
        .filter(|e| matches!(e.payload, SanitizedPayload::CpuSample(_)))
        .count();
    eprintln!(
        "live perf_event_open smoke: paranoid={:?}, cpu={:?}, off_cpu={:?}, level3={}, captured_samples={}, total_events={}",
        caps.permissions.perf_event_paranoid,
        caps.cpu,
        caps.off_cpu,
        caps.permissions.level3_enforcement.as_outcome_str(),
        sample_count,
        events.len()
    );
    assert!(
        sample_count >= 1,
        "expected >= 1 live PERF_COUNT_SW_CPU_CLOCK sample during 100ms burn, got 0 (total events={})",
        events.len()
    );
    for ev in &events {
        if let SanitizedPayload::CpuSample(ref s) = ev.payload {
            assert_eq!(s.method, SamplingMethod::SoftwareCpuClock);
            assert_eq!(s.requested_hz, 99);
            assert!(s.ip > 0);
        }
    }

    // Verify HardwareCycles has NO silent fallback to SoftwareCpuClock.
    match LiveCpuSession::start(
        std::slice::from_ref(&task),
        &cfg,
        SamplingMethod::HardwareCycles,
        &[],
    ) {
        Ok(mut hw) => {
            let _ = hw.stop();
        }
        Err(NativeError::Capability { status, .. }) => {
            assert!(matches!(
                status,
                CapabilityStatus::Unsupported | CapabilityStatus::Denied
            ));
        }
        Err(other) => panic!("unexpected hardware cycles error: {other}"),
    }

    // Every emitted event must validate and serialize cleanly into a C04 ProfileChunk.
    let first_t = events.iter().map(|e| e.time_ns).min().unwrap() as i64;
    let last_t = events.iter().map(|e| e.time_ns).max().unwrap() as i64;
    let req = ExportRequest {
        profile_id: "00000000000000000000000000000101".parse().unwrap(),
        process_id: "00000000000000000000000000000102".parse().unwrap(),
        host_id: "00000000000000000000000000000103".parse().unwrap(),
        boot_id: "00000000000000000000000000000104".parse().unwrap(),
        build_id: "00000000000000000000000000000105".parse().unwrap(),
        policy_revision: 1,
        start_ns: first_t,
        end_ns: last_t.max(first_t),
        clock: ClockStamp {
            wall_ns: 1_700_000_000_000_000_000,
            mono_ns: last_t as u64,
            domain: WireClockDomain::BootMonotonic {
                host: "00000000000000000000000000000103".parse().unwrap(),
                boot: "00000000000000000000000000000104".parse().unwrap(),
            },
            uncertainty_ns: 0,
        },
        domain: session.domain().clone(),
        capabilities: caps,
        capability_ids: [
            "00000000000000000000000000000201".parse().unwrap(),
            "00000000000000000000000000000202".parse().unwrap(),
            "00000000000000000000000000000203".parse().unwrap(),
        ],
        complete: true,
        truncated: false,
    };
    let (chunk, wire_caps) = assemble_wire_profile(
        &req,
        &events,
        &[],
        &BTreeMap::new(),
        last_t + 3_600_000_000_000,
    )
    .unwrap();
    assert_eq!(chunk.samples.len(), sample_count);
    assert_eq!(wire_caps.len(), 3);
}

// obligation: C10-2
// obligation: O40-1
// obligation: O53-1
#[tokio::test]
async fn linux_helper_authorized_end_to_end_cpu_capture_over_unix_socket() {
    use sp_native::helper_linux::StopControl;

    // Spawn a dedicated single-threaded child process so parallel libtest threads exiting
    // cannot trigger PERF_RECORD_EXIT (`thread_coverage_changed`) on our target.
    let child = std::process::Command::new("/bin/sh")
        .args(["-c", "while :; do :; done"])
        .spawn()
        .expect("spawn /bin/sh busy target");
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let child_guard = ChildGuard(child);
    let pid = child_guard.0.id();
    tokio::time::sleep(Duration::from_millis(20)).await;

    let mut target = resolve_local_target(pid).unwrap();
    let caps = probe_native(std::slice::from_ref(&target)).unwrap();
    if caps.cpu != CapabilityStatus::Supported || target.cgroup_id == 0 {
        return;
    }
    let Ok(exe_bytes) = fs::read(format!("/proc/{pid}/exe")) else {
        return;
    };
    let Ok(build_id) = read_elf_build_id(&exe_bytes) else {
        return;
    };
    target.allowed_build_ids = vec![build_id];

    let dir = unique_tmp_dir("helper-e2e");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let sock = dir.join("acquire.sock");
    let listener = listen_helper_at(&dir, &sock).unwrap();

    let key = [0x5Au8; 32];
    let key_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, key);
    let policy = OperatorPolicy {
        installation: "inst-e2e".to_owned(),
        public_key: key_b64,
        uid: geteuid(),
        revision: 3,
        allowlist: vec![target.clone()],
    };
    let mut server = HelperServer::new(policy, SamplingMethod::SoftwareCpuClock);
    server.rss_override = Some(4 << 20);

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let cfg = CaptureConfig::default_for(3);
    let mut auth = StartAuthorization {
        installation: "inst-e2e".to_owned(),
        uid: geteuid(),
        revision: 3,
        expires: now_secs + 60,
        targets: vec![target.clone()],
        config: cfg,
        mode: CaptureMode::Cpu,
        signature: String::new(),
    };
    auth.sign_hmac_sha256(&key).unwrap();
    let req = CaptureRequest {
        authorization: auth,
        targets: vec![target],
        config: cfg,
        mode: CaptureMode::Cpu,
    };

    let sock_client = sock.clone();
    let client_task = tokio::spawn(async move {
        let mut stream = UnixStream::connect(&sock_client).await.unwrap();
        let frame = encode_helper_frame(&req).unwrap();
        stream.write_all(&frame).await.unwrap();

        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await.unwrap();
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await.unwrap();
        let first: HelperReply = decode_helper_payload(&body).unwrap();
        assert!(first.ready, "expected ready=true, got {first:?}");

        // Let the dedicated busy child run for 100ms while helper captures real samples.
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Send bounded stop message.
        let stop_frame = encode_helper_frame(&StopControl { stop: true }).unwrap();
        stream.write_all(&stop_frame).await.unwrap();

        let mut events_seen = 0usize;
        let mut completed = false;
        loop {
            let mut len_buf = [0u8; 4];
            if stream.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut body = vec![0u8; len];
            stream.read_exact(&mut body).await.unwrap();
            let rep: HelperReply = decode_helper_payload(&body).unwrap();
            if rep.event.is_some() {
                events_seen += 1;
            }
            if rep.complete {
                completed = true;
                break;
            }
            if rep.error.is_some() {
                panic!("unexpected helper stream error: {:?}", rep.error);
            }
        }
        (events_seen, completed)
    });

    let (mut conn, _) = listener.accept().await.unwrap();
    server.serve_one(&mut conn).await;
    let (events_seen, completed) = client_task.await.unwrap();
    drop(child_guard);
    assert!(completed, "helper stream must terminate with complete=true");
    assert!(
        events_seen >= 1,
        "expected >= 1 live sample from busy child over Unix socket"
    );
    assert_eq!(
        server.budget.used_memory(),
        0,
        "budget must be released cleanly"
    );
    assert_eq!(server.budget.used_fds(), 0, "FDs must be released cleanly");
    eprintln!("helper unix socket e2e: events_seen={events_seen}, completed={completed}");

    let _ = fs::remove_dir_all(&dir);
}

// obligation: C10-2
// obligation: O40-1
// obligation: O53-1
#[tokio::test]
async fn linux_helper_partial_stop_frame_across_timeouts_completes_cleanly() {
    use sp_native::helper_linux::StopControl;

    let child = std::process::Command::new("/bin/sh")
        .args(["-c", "while :; do :; done"])
        .spawn()
        .expect("spawn /bin/sh busy target");
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let child_guard = ChildGuard(child);
    let pid = child_guard.0.id();
    tokio::time::sleep(Duration::from_millis(20)).await;

    let mut target = resolve_local_target(pid).unwrap();
    let caps = probe_native(std::slice::from_ref(&target)).unwrap();
    if caps.cpu != CapabilityStatus::Supported || target.cgroup_id == 0 {
        return;
    }
    let Ok(exe_bytes) = fs::read(format!("/proc/{pid}/exe")) else {
        return;
    };
    let Ok(build_id) = read_elf_build_id(&exe_bytes) else {
        return;
    };
    target.allowed_build_ids = vec![build_id];

    let dir = unique_tmp_dir("helper-partial");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let sock = dir.join("acquire.sock");
    let listener = listen_helper_at(&dir, &sock).unwrap();

    let key = [0x7Bu8; 32];
    let key_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, key);
    let policy = OperatorPolicy {
        installation: "inst-partial".to_owned(),
        public_key: key_b64,
        uid: geteuid(),
        revision: 4,
        allowlist: vec![target.clone()],
    };
    let mut server = HelperServer::new(policy, SamplingMethod::SoftwareCpuClock);
    server.rss_override = Some(4 << 20);

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let cfg = CaptureConfig::default_for(4);
    let mut auth = StartAuthorization {
        installation: "inst-partial".to_owned(),
        uid: geteuid(),
        revision: 4,
        expires: now_secs + 60,
        targets: vec![target.clone()],
        config: cfg,
        mode: CaptureMode::Cpu,
        signature: String::new(),
    };
    auth.sign_hmac_sha256(&key).unwrap();
    let req = CaptureRequest {
        authorization: auth,
        targets: vec![target],
        config: cfg,
        mode: CaptureMode::Cpu,
    };

    let sock_client = sock.clone();
    let client_task = tokio::spawn(async move {
        let mut stream = UnixStream::connect(&sock_client).await.unwrap();
        let frame = encode_helper_frame(&req).unwrap();
        stream.write_all(&frame).await.unwrap();

        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await.unwrap();
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await.unwrap();
        let first: HelperReply = decode_helper_payload(&body).unwrap();
        assert!(first.ready);

        // Trickle-send the StopControl frame split across multiple 5ms helper ticks!
        let stop_frame = encode_helper_frame(&StopControl { stop: true }).unwrap();
        stream.write_all(&stop_frame[..2]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        stream.write_all(&stop_frame[2..6]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        stream.write_all(&stop_frame[6..]).await.unwrap();

        let mut completed = false;
        loop {
            let mut lb = [0u8; 4];
            if stream.read_exact(&mut lb).await.is_err() {
                break;
            }
            let n = u32::from_be_bytes(lb) as usize;
            let mut b = vec![0u8; n];
            stream.read_exact(&mut b).await.unwrap();
            let rep: HelperReply = decode_helper_payload(&b).unwrap();
            if rep.complete {
                completed = true;
                break;
            }
            assert!(rep.error.is_none(), "unexpected error: {:?}", rep.error);
        }
        completed
    });

    let (mut conn, _) = listener.accept().await.unwrap();
    server.serve_one(&mut conn).await;
    let completed = client_task.await.unwrap();
    drop(child_guard);
    assert!(
        completed,
        "partial stop frame split across 5ms ticks must NOT corrupt framing"
    );
    assert_eq!(server.budget.used_memory(), 0);
    assert_eq!(server.budget.used_fds(), 0);
    let _ = fs::remove_dir_all(&dir);
}

// obligation: O6-5
// obligation: D10.2-1
// obligation: R08-1
#[tokio::test]
async fn linux_https_submitter_real_loopback_tls_and_refusal_matrix() {
    use std::sync::Arc;

    use rustls::ServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use sp_model::{
        Id, Label, Labels, MetricPoint, MetricSampleKind, RouteSlot, Signal, Value,
        WIRE_BATCH_VERSION, WireBatch, WireCursor, WirePayload, WireReceipt, WireRecord,
        WireResource, WireSignalDeadline,
    };
    use sp_native::agent::{AgentError, BatchSubmitter, HttpsSubmitter};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    let dir = unique_tmp_dir("https-tls");
    let ca_key_path = dir.join("ca-key.pem");
    let ca_cert_path = dir.join("ca-cert.pem");
    let srv_key_path = dir.join("srv-key.pem");
    let srv_csr_path = dir.join("srv.csr");
    let srv_cert_path = dir.join("srv-cert.pem");
    let ext_path = dir.join("srv.ext");
    fs::write(
        &ext_path,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();
    // 1. Ephemeral CA root certificate
    let ca_out = std::process::Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            ca_key_path.to_str().unwrap(),
            "-out",
            ca_cert_path.to_str().unwrap(),
            "-days",
            "1",
            "-subj",
            "/CN=Soundpost Test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ])
        .output()
        .expect("invoke openssl for test CA");
    assert!(
        ca_out.status.success(),
        "openssl CA failed: {}",
        String::from_utf8_lossy(&ca_out.stderr)
    );
    // 2. Server leaf key + CSR
    let csr_out = std::process::Command::new("openssl")
        .args([
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            srv_key_path.to_str().unwrap(),
            "-out",
            srv_csr_path.to_str().unwrap(),
            "-subj",
            "/CN=localhost",
        ])
        .output()
        .expect("invoke openssl for server CSR");
    assert!(
        csr_out.status.success(),
        "openssl CSR failed: {}",
        String::from_utf8_lossy(&csr_out.stderr)
    );
    // 3. Sign server leaf cert with CA
    let sign_out = std::process::Command::new("openssl")
        .args([
            "x509",
            "-req",
            "-in",
            srv_csr_path.to_str().unwrap(),
            "-CA",
            ca_cert_path.to_str().unwrap(),
            "-CAkey",
            ca_key_path.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            srv_cert_path.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            ext_path.to_str().unwrap(),
        ])
        .output()
        .expect("invoke openssl x509 sign");
    assert!(
        sign_out.status.success(),
        "openssl sign failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    // Verify system CA bundle loads cleanly when ca_file == None.
    let _sys_client = HttpsSubmitter::new(
        "https://localhost:443",
        None,
        "tok".to_owned(),
        Duration::from_secs(5),
    )
    .expect("system CA bundle must load on Linux");

    let cert_pem = fs::read(&srv_cert_path).unwrap();
    let key_pem = fs::read(&srv_key_path).unwrap();
    let cert_path = ca_cert_path;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .map(|r| r.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_slice(&key_pem).unwrap();

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let batch_id: Id = "00000000000000000000000000000091".parse().unwrap();
    let batch = WireBatch {
        version: WIRE_BATCH_VERSION,
        project: "00000000000000000000000000000002".parse().unwrap(),
        source: "00000000000000000000000000000003".parse().unwrap(),
        producer: "00000000000000000000000000000004".parse().unwrap(),
        id: batch_id,
        policy_revision: 1,
        route_slot: RouteSlot::new(0).unwrap(),
        records: vec![WireRecord {
            id: "00000000000000000000000000000005".parse().unwrap(),
            kind: Signal::Metric,
            observed_at_ns: 1_000_000,
            resource: WireResource {
                service_id: "00000000000000000000000000000006".parse().unwrap(),
                environment_id: "00000000000000000000000000000007".parse().unwrap(),
                build_id: "00000000000000000000000000000008".parse().unwrap(),
                instance_pseudonym: "node-tls".to_owned(),
                labels: Labels::new(Vec::new()).unwrap(),
            },
            payload: WirePayload::Metric(MetricPoint {
                name: "host_load_average".to_owned(),
                labels: Labels::new(vec![Label {
                    name: "window".to_owned(),
                    value: "1m".to_owned(),
                }])
                .unwrap(),
                sample_kind: MetricSampleKind::Float,
                value: Value::Float {
                    bits: 1.0f64.to_bits(),
                },
                unit: "1".to_owned(),
                metric_type: "gauge".to_owned(),
                exemplar_trace_id: None,
                exemplar_span_id: None,
            }),
        }],
    };
    let canonical = batch.encode_canonical_json().unwrap();
    let hash = sp_model::hash_canonical(&canonical).unwrap();
    let valid_receipt = WireReceipt {
        version: 1,
        batch_id,
        hash,
        cursor: WireCursor {
            group: "000000000000000000000000000000aa".parse().unwrap(),
            index: 1,
        },
        dedup_until_ns: 1_500_000,
        retain_until_ns: 2_000_000,
        signal_deadlines: vec![WireSignalDeadline {
            kind: Signal::Metric,
            retain_until_ns: 2_000_000,
        }],
        historical: false,
    };
    let valid_receipt_json = String::from_utf8(valid_receipt.encode_canonical_json()).unwrap();
    let mut wrong_id_receipt = valid_receipt.clone();
    wrong_id_receipt.batch_id = "00000000000000000000000000000099".parse().unwrap();
    let wrong_id_json = String::from_utf8(wrong_id_receipt.encode_canonical_json()).unwrap();

    // 7 sequential responses exercising every HTTP/TLS path:
    // 0: 200 OK valid receipt
    // 1: 302 Found redirect (MUST NOT follow)
    // 2: 429 Too Many Requests (retryable)
    // 3: 500 Internal Server Error (retryable)
    // 4: 400 Bad Request {"code":"invalid","retryable":false}
    // 5: 200 OK mismatched batch_id -> CorruptReceipt
    // 6: 200 OK >1 MiB body -> Transport (bounded by Limited)
    let oversized_body = "x".repeat((1 << 20) + 128);
    let responses: Vec<String> = vec![
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            valid_receipt_json.len(),
            valid_receipt_json
        ),
        "HTTP/1.1 302 Found\r\nLocation: https://evil.example.test/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_owned(),
        "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
            .to_owned(),
        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
            .to_owned(),
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 36\r\nConnection: close\r\n\r\n{\"code\":\"invalid\",\"retryable\":false}"
            .to_owned(),
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            wrong_id_json.len(),
            wrong_id_json
        ),
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            oversized_body.len(),
            oversized_body
        ),
    ];

    let server_task = tokio::spawn(async move {
        let mut saw_bearer_and_path = false;
        for resp in responses {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut content_len = 0usize;
            let mut header_end = None;
            loop {
                let n = tls.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none()
                    && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let hdr = String::from_utf8_lossy(&req_buf[..pos]);
                    for line in hdr.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(he) = header_end
                    && req_buf.len() >= he + content_len
                {
                    break;
                }
            }
            let req_text = String::from_utf8_lossy(&req_buf);
            if req_text.starts_with("POST /ingest/v1/batches HTTP/1.1")
                && req_text.contains("authorization: Bearer test-secret-bearer")
            {
                saw_bearer_and_path = true;
            }
            let _ = tls.write_all(resp.as_bytes()).await;
            let _ = tls.flush().await;
            let _ = tls.shutdown().await;
        }
        saw_bearer_and_path
    });

    let submitter = HttpsSubmitter::new(
        &format!("https://127.0.0.1:{port}"),
        Some(&cert_path),
        "test-secret-bearer".to_owned(),
        Duration::from_secs(5),
    )
    .unwrap();

    // 0: 200 OK
    let got = submitter.admit(&batch).await.unwrap();
    assert_eq!(got.batch_id, batch_id);

    // 1: 302 redirect refused (never followed)
    assert_eq!(
        submitter.admit(&batch).await.unwrap_err(),
        AgentError::HttpRefusal {
            status: 302,
            code: "unavailable".to_owned(),
            retryable: false,
        }
    );

    // 2: 429 retryable
    assert_eq!(
        submitter.admit(&batch).await.unwrap_err(),
        AgentError::HttpRefusal {
            status: 429,
            code: "unavailable".to_owned(),
            retryable: true,
        }
    );

    // 3: 500 retryable
    assert_eq!(
        submitter.admit(&batch).await.unwrap_err(),
        AgentError::HttpRefusal {
            status: 500,
            code: "unavailable".to_owned(),
            retryable: true,
        }
    );

    // 4: 400 non-retryable invalid
    assert_eq!(
        submitter.admit(&batch).await.unwrap_err(),
        AgentError::HttpRefusal {
            status: 400,
            code: "invalid".to_owned(),
            retryable: false,
        }
    );

    // 5: 200 with mismatched batch_id -> CorruptReceipt
    assert_eq!(
        submitter.admit(&batch).await.unwrap_err(),
        AgentError::CorruptReceipt
    );

    // 6: 200 with >1 MiB body -> Transport (bounded read)
    assert_eq!(
        submitter.admit(&batch).await.unwrap_err(),
        AgentError::Transport { retryable: true }
    );

    assert!(server_task.await.unwrap());
    let _ = fs::remove_dir_all(&dir);
}
