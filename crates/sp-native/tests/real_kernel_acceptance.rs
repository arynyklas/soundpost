// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Real-kernel acceptance, `O98-1` Helm/seccomp contract, `O79-1` paranoid level-3 probe,
//! live privacy canary, 60s CPU+off-CPU `O52-1` 8 KiB correlator acceptance, and `I-g6-1`
//! workload overhead measurement (`C10-1`, `C10-2`, `C10-3`, `O38-1`, `O52-1`, `O53-1`, `O79-1`,
//! `O98-1`, `D10.2-1`, `R08-1`, `I-g6-1`, `I-g6-2`).

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use sp_model::{ClockDomain as WireClockDomain, ClockStamp, Labels, RouteSlot, WireResource};
use sp_native::budget::{
    AcceptanceAdmission, CORRELATION_SLOT_BYTES, CaptureConfig, MemoryUsage,
    evaluate_acceptance_admission,
};
use sp_native::capability::{CapabilityStatus, PermissionFailureReason};
use sp_native::correlate::{Correlator, REORDER_WINDOW_NS};
use sp_native::elf::read_elf_build_id;
use sp_native::export::{
    ExportRequest, aggregate_with_corrections, assemble_wire_profile, build_profile_wire_batch,
    split_profile_chunk,
};
use sp_native::helper_linux::{
    HelperReply, HelperServer, StopControl, decode_helper_payload, encode_helper_frame,
    listen_helper_at,
};
use sp_native::kernel_table::PinnedKernel;
use sp_native::policy_linux::{
    CaptureRequest, OperatorPolicy, StartAuthorization, authorize_local, local_clock_domain,
    online_cpus, process_rss, resolve_local_target, resolve_process_tasks,
};
use sp_native::sched_linux::{LiveSchedulerSession, probe_native};
use sp_native::seccomp::SeccompProfile;
use sp_native::syscall::{PeerCredential, geteuid, page_size};
use sp_native::types::{
    CaptureMode, NativeError, Reason, SamplingMethod, SanitizedEvent, SanitizedPayload, Target,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

const CANARY_MARKERS: &[&str] = &[
    "SP_CANARY",
    "SPCANARY",
    "9F3A7C1D",
    "9F3A7C",
    "SECRET_SLEEPER",
    "SECRET_WAKER",
    "SOUNDPOST_CPU_LOCAL_CANARY",
    "SOUNDPOST_CPU_HEAP_CANARY",
];

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "sp-native-accept-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn repo_root() -> PathBuf {
    if let Ok(root) = std::env::var("SP_NATIVE_REPO_ROOT")
        && !root.is_empty()
    {
        return PathBuf::from(root);
    }
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn current_pinned_kernel() -> PinnedKernel {
    let rel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    PinnedKernel::from_osrelease(&rel)
}

fn has_cap_perfmon(cap_eff_hex: Option<&str>) -> bool {
    let Some(hex) = cap_eff_hex else {
        return false;
    };
    let Ok(bits) = u64::from_str_radix(hex.trim(), 16) else {
        return false;
    };
    (bits & (1u64 << 38)) != 0
}

fn count_canary_hits(haystack: &[u8]) -> usize {
    let mut hits = 0usize;
    for marker in CANARY_MARKERS {
        let needle = marker.as_bytes();
        if needle.is_empty() || haystack.len() < needle.len() {
            continue;
        }
        hits += haystack
            .windows(needle.len())
            .filter(|w| *w == needle)
            .count();
    }
    hits
}

fn make_export_request(
    domain: sp_native::types::NativeClockDomain,
    caps: sp_native::capability::NativeCapabilities,
    start_ns: i64,
    end_ns: i64,
) -> ExportRequest {
    ExportRequest {
        profile_id: "00000000000000000000000000000501".parse().unwrap(),
        process_id: "00000000000000000000000000000502".parse().unwrap(),
        host_id: "00000000000000000000000000000503".parse().unwrap(),
        boot_id: "00000000000000000000000000000504".parse().unwrap(),
        build_id: "00000000000000000000000000000505".parse().unwrap(),
        policy_revision: 5,
        start_ns,
        end_ns: end_ns.max(start_ns),
        clock: ClockStamp {
            wall_ns: 1_700_000_000_000_000_000,
            mono_ns: end_ns.max(0) as u64,
            domain: WireClockDomain::BootMonotonic {
                host: "00000000000000000000000000000503".parse().unwrap(),
                boot: "00000000000000000000000000000504".parse().unwrap(),
            },
            uncertainty_ns: 0,
        },
        domain,
        capabilities: caps,
        capability_ids: [
            "00000000000000000000000000000601".parse().unwrap(),
            "00000000000000000000000000000602".parse().unwrap(),
            "00000000000000000000000000000603".parse().unwrap(),
        ],
        complete: true,
        truncated: false,
    }
}

fn prepare_signed_request(
    target: Target,
    mode: CaptureMode,
    revision: u64,
    lifetime_secs: i64,
    key: &[u8; 32],
) -> (OperatorPolicy, CaptureRequest) {
    let key_b64 = BASE64_STANDARD.encode(key);
    let policy = OperatorPolicy {
        installation: "inst-accept".to_owned(),
        public_key: key_b64,
        uid: geteuid(),
        revision,
        allowlist: vec![target.clone()],
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let cfg = CaptureConfig::default_for(revision);
    let mut auth = StartAuthorization {
        installation: "inst-accept".to_owned(),
        uid: geteuid(),
        revision,
        expires: now_secs + lifetime_secs,
        targets: vec![target.clone()],
        config: cfg,
        mode,
        signature: String::new(),
    };
    auth.sign_hmac_sha256(key).unwrap();
    let req = CaptureRequest {
        authorization: auth,
        targets: vec![target],
        config: cfg,
        mode,
    };
    (policy, req)
}

fn resolve_target_with_build_id(pid: u32) -> Option<Target> {
    let mut target = resolve_local_target(pid).ok()?;
    if target.cgroup_id == 0 {
        return None;
    }
    let exe_bytes = fs::read(format!("/proc/{pid}/exe")).ok()?;
    let build_id = read_elf_build_id(&exe_bytes).ok()?;
    target.allowed_build_ids = vec![build_id];
    Some(target)
}

// obligation: C10-2
// obligation: O53-1
// Backs qualification rows O98-1 and I-g6-2 (cited in xtask/tests/phase6_evidence.rs).
#[test]
fn o98_shipped_helm_perf_helper_and_seccomp_contract_verified() {
    let root = repo_root();
    let seccomp_path = root.join("deploy/seccomp/soundpost-perf.json");
    let helm_path = root.join("deploy/helm/soundpost/templates/perf-helper.yaml");
    let values_path = root.join("deploy/helm/soundpost/values.yaml");

    let seccomp_raw = fs::read(&seccomp_path).expect("deploy/seccomp/soundpost-perf.json missing");
    let profile = SeccompProfile::from_json(&seccomp_raw).expect("valid seccomp JSON");
    profile
        .validate_helper_contract()
        .expect("shipped seccomp profile must satisfy helper contract including rseq");

    let helm = fs::read_to_string(&helm_path)
        .expect("deploy/helm/soundpost/templates/perf-helper.yaml missing");
    let values =
        fs::read_to_string(&values_path).expect("deploy/helm/soundpost/values.yaml missing");

    // Verify DaemonSet pod/container posture against O98-1.
    for required in [
        "kind: DaemonSet",
        "automountServiceAccountToken: false",
        "enableServiceLinks: false",
        "hostNetwork: false",
        "hostIPC: false",
        "hostPID: {{ .Values.perfHelper.hostPID }}",
        "type: Localhost",
        "localhostProfile: {{ .Values.perfHelper.seccompProfile }}",
        "privileged: false",
        "allowPrivilegeEscalation: false",
        "readOnlyRootFilesystem: true",
        "runAsUser: 0",
        "drop: [ALL]",
        "add: [PERFMON]",
        "limits: {memory: 64Mi}",
        "mountPath: /run/soundpost-perf",
        "mountPath: /etc/soundpost/perf-policy.json, subPath: perf-policy.json, readOnly: true",
        "mountPath: /etc/machine-id, readOnly: true",
        "mountPath: /host/sys/fs/cgroup, readOnly: true",
        "hostPath: {path: /sys/fs/cgroup, type: Directory}",
        "hostPath: {path: /etc/machine-id, type: File}",
    ] {
        assert!(
            helm.contains(required),
            "perf-helper.yaml missing O98-1 contract stanza: {required}"
        );
    }

    // Verify ZERO forbidden capabilities are added in any `add:` line.
    for line in helm.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("add:") {
            assert_eq!(
                trimmed, "add: [PERFMON]",
                "perf-helper.yaml must add ONLY PERFMON, got: {trimmed}"
            );
        }
        assert!(
            !trimmed.contains("privileged: true"),
            "privileged: true is forbidden in perf-helper.yaml"
        );
        assert!(
            !trimmed.contains("hostNetwork: true"),
            "hostNetwork: true is forbidden in perf-helper.yaml"
        );
    }

    // Verify values.yaml ships perfHelper disabled by default, hostPID false by default,
    // and points to the shipped soundpost/soundpost-perf.json profile.
    let perf_section = values
        .split("perfHelper:")
        .nth(1)
        .expect("values.yaml must contain perfHelper section");
    assert!(perf_section.contains("enabled: false"));
    assert!(perf_section.contains("hostPID: false"));
    assert!(perf_section.contains("seccompProfile: soundpost/soundpost-perf.json"));

    // Match deploy/perf_helper_recipe_test.go: compose helper must also bind /etc/machine-id ro.
    let compose_path = root.join("deploy/compose.distributed.yaml");
    let compose =
        fs::read_to_string(&compose_path).expect("deploy/compose.distributed.yaml missing");
    let (_, helper_tail) = compose
        .split_once("\n  soundpost-perf-helper:")
        .expect("compose.distributed.yaml missing soundpost-perf-helper service");
    let helper_section = helper_tail
        .split("\nnetworks:")
        .next()
        .unwrap_or(helper_tail);
    assert!(
        helper_section.contains("source: /etc/machine-id")
            && helper_section.contains("target: /etc/machine-id"),
        "compose.distributed.yaml helper service must bind host /etc/machine-id"
    );
    let mid_tail = helper_section
        .split("target: /etc/machine-id")
        .nth(1)
        .unwrap_or("");
    assert!(
        mid_tail.contains("read_only: true"),
        "compose.distributed.yaml /etc/machine-id bind must be read_only: true"
    );

    eprintln!(
        "SP_O98_K8S_JSON={{\"verdict\":\"PASS\",\"seccomp_rseq\":true,\"host_pid_configurable\":true,\"only_cap_perfmon\":true,\"drop_all\":true,\"privileged\":false,\"readonly_cgroup_mount\":true,\"memory_limit\":\"64Mi\"}}"
    );

    // O80-1 direct guard check: weakening perf_event_open flags from PERF_FLAG_FD_CLOEXEC (8) to 0
    // MUST be rejected by validate_helper_contract().
    let mut weak_perf = profile.clone();
    for rule in &mut weak_perf.syscalls {
        if rule.names.iter().any(|n| n == "perf_event_open") {
            for arg in &mut rule.args {
                if arg.index == 4 {
                    arg.value = 0;
                }
            }
        }
    }
    assert!(
        weak_perf.validate_helper_contract().is_err(),
        "seccomp profile allowing perf_event_open flags=0 must be rejected"
    );

    // O80-1 direct guard checks: privileged pod refused, level-1/2 denied open never claims
    // level-3 enforcement, and Correlator heap capacity bound refuses max_events + 1 with
    // ResourceBudget + domain-wide correction.
    use sp_native::capability::probe_paranoid_level3;
    use sp_native::seccomp::{K8sNativePodSpec, K8sPodPostureOutcome};
    use sp_native::types::{LossEvent, NativeClockDomain};

    let priv_pod = K8sNativePodSpec {
        host_pid: true,
        privileged: true,
        allow_privilege_escalation: false,
        run_as_non_root: true,
        drop_capabilities: vec!["ALL".to_owned()],
        add_capabilities: vec!["CAP_PERFMON".to_owned()],
        seccomp_profile_type: "Localhost".to_owned(),
        seccomp_localhost_profile: Some("soundpost/soundpost-perf.json".to_owned()),
        cgroup_mount_read_only: true,
        host_network: false,
    };
    assert_eq!(
        priv_pod.verify_o98(&profile),
        K8sPodPostureOutcome::Blocked {
            reason: "privileged_pod_forbidden".to_owned()
        }
    );

    assert_eq!(
        probe_paranoid_level3(Some(1), Some(true)).as_outcome_str(),
        "not_exercised"
    );
    assert_eq!(
        probe_paranoid_level3(Some(2), Some(true)).as_outcome_str(),
        "not_exercised"
    );

    let cfg = CaptureConfig::default_for(1);
    let dom = NativeClockDomain {
        host_id: "host-cap".to_owned(),
        boot_id: "boot-cap".to_owned(),
    };
    let mut corr = Correlator::new(cfg);
    corr.configure(dom.clone(), &[0], 64 << 10).unwrap();
    let cap = corr.stats().max_heap_events;
    assert!(cap > 0);
    for i in 0..cap {
        let ev = SanitizedEvent {
            time_ns: (i as u64) + 1000,
            cpu: 0,
            sequence: (i as u64) + 1,
            domain: dom.clone(),
            task: None,
            payload: SanitizedPayload::Loss(LossEvent {
                count: 1,
                reason: Reason::RecordsLost,
                throttle: None,
            }),
        };
        let (corrs, res) = corr.consume(ev);
        assert!(corrs.is_empty());
        res.unwrap();
    }
    let overflow_ev = SanitizedEvent {
        time_ns: (cap as u64) + 2000,
        cpu: 0,
        sequence: (cap as u64) + 1,
        domain: dom,
        task: None,
        payload: SanitizedPayload::Loss(LossEvent {
            count: 1,
            reason: Reason::RecordsLost,
            throttle: None,
        }),
    };
    let (ovf_corrs, ovf_res) = corr.consume(overflow_ev);
    assert_eq!(ovf_res, Err(NativeError::ResourceBudget));
    assert_eq!(ovf_corrs.len(), 1);
    assert!(ovf_corrs[0].correction && ovf_corrs[0].task.is_none());
}

// obligation: C10-2
// obligation: D10.2-1
// obligation: O79-1
#[test]
fn linux_o79_perf_event_paranoid_and_permission_enforcement_probe() {
    let pid = std::process::id();
    let target = resolve_local_target(pid).expect("resolve_local_target on self");
    let caps = probe_native(std::slice::from_ref(&target)).expect("probe_native on Linux");
    caps.validate().unwrap();

    let paranoid = caps
        .permissions
        .perf_event_paranoid
        .expect("Linux must expose /proc/sys/kernel/perf_event_paranoid");
    let euid = geteuid();
    let perfmon = has_cap_perfmon(caps.permissions.effective_capabilities.as_deref());

    if paranoid < 3 {
        assert_eq!(
            caps.permissions.level3_enforcement.as_outcome_str(),
            "not_exercised",
            "O79-1: level 3 must report not_exercised when perf_event_paranoid < 3"
        );
        assert!(!caps.permissions.level3_enforcement.is_enforced());
    } else if euid != 0 && !perfmon {
        // O79-1: Mainline upstream Linux defines -1..=2; level 3 is a distribution patch.
        // Where level 3 IS enforced, unprivileged CPU open is Denied and level3 reports "enforced";
        // where sysctl=3 is accepted without enforcing level 3, level3 MUST report "not_exercised"
        // (NEVER "enforced" / "passed").
        if caps.cpu == CapabilityStatus::Denied {
            assert_eq!(
                caps.permissions.cpu_failure_detail,
                Some(PermissionFailureReason::PerfEventParanoidDenied)
            );
            assert_eq!(
                caps.permissions.level3_enforcement.as_outcome_str(),
                "enforced"
            );
            assert!(caps.reasons.contains(&Reason::PermissionDenied));
        } else {
            assert_eq!(
                caps.permissions.level3_enforcement.as_outcome_str(),
                "not_exercised",
                "O79-1: unenforced level 3 must report not_exercised, never enforced"
            );
            assert!(!caps.permissions.level3_enforcement.is_enforced());
        }
    }

    if euid != 0 && !perfmon {
        assert_eq!(
            caps.off_cpu,
            CapabilityStatus::Denied,
            "unprivileged off-CPU probe without CAP_PERFMON must report Denied"
        );
        assert_eq!(
            caps.permissions.scheduler_event_open,
            CapabilityStatus::Denied
        );
        assert!(caps.reasons.contains(&Reason::PermissionDenied));
        assert!(matches!(
            caps.permissions.scheduler_failure_detail,
            Some(
                PermissionFailureReason::TracefsDacDenied
                    | PermissionFailureReason::HostCapabilityDenied
            )
        ));
    }

    let report = serde_json::json!({
        "kernel": caps.kernel,
        "euid": euid,
        "has_cap_perfmon": perfmon,
        "perf_event_paranoid": paranoid,
        "cpu": caps.cpu.as_str(),
        "off_cpu": caps.off_cpu.as_str(),
        "runqueue_split": caps.runqueue_split.as_str(),
        "level3_enforcement": caps.permissions.level3_enforcement.as_outcome_str(),
        "cpu_failure_detail": caps.permissions.cpu_failure_detail.map(PermissionFailureReason::as_str),
        "scheduler_failure_detail": caps.permissions.scheduler_failure_detail.map(PermissionFailureReason::as_str),
    });
    eprintln!("SP_O79_PROBE_JSON={report}");
}

// obligation: C10-2
// obligation: D10.2-1
// obligation: R08-1
// Backs qualification row I-g6-1 (cited in xtask/tests/phase6_evidence.rs).
#[tokio::test]
async fn linux_live_privacy_canary_zero_leaked_bytes() {
    let (child_guard, stdin_opt, pid) = if let Ok(bin) = std::env::var("SP_NATIVE_CANARY_BIN")
        && !bin.is_empty()
    {
        let mut child = Command::new(&bin)
            .args(["SP_CANARY_ARGV_9F3A7C1D", "SPCANARY_9F3A7C"])
            .env("SP_CANARY_ENV", "SP_CANARY_ENV_9F3A7C1D")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn SP_NATIVE_CANARY_BIN");
        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(
            line.trim().starts_with("ready"),
            "canary workload must print ready, got: {line:?}"
        );
        let stdin = child.stdin.take();
        let pid = child.id();
        (ChildGuard(child), stdin, pid)
    } else {
        let child = Command::new("/bin/sh")
            .args(["-c", "while :; do :; done", "--", "SP_CANARY_ARGV_9F3A7C1D"])
            .env("SP_CANARY_ENV", "SP_CANARY_ENV_9F3A7C1D")
            .spawn()
            .expect("spawn /bin/sh canary fallback");
        let pid = child.id();
        tokio::time::sleep(Duration::from_millis(20)).await;
        (ChildGuard(child), None, pid)
    };

    let Some(target) = resolve_target_with_build_id(pid) else {
        drop(stdin_opt);
        drop(child_guard);
        return;
    };
    let caps = probe_native(std::slice::from_ref(&target)).unwrap();
    if caps.cpu != CapabilityStatus::Supported {
        drop(stdin_opt);
        drop(child_guard);
        return;
    }

    let use_off_cpu =
        caps.off_cpu == CapabilityStatus::Supported && current_pinned_kernel().is_supported();
    let mode = if use_off_cpu {
        CaptureMode::CpuOffCpu
    } else {
        CaptureMode::Cpu
    };

    let dir = unique_tmp_dir("canary");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let sock = dir.join("acquire.sock");
    let listener = listen_helper_at(&dir, &sock).unwrap();

    let key = [0xA5u8; 32];
    let (policy, req) = prepare_signed_request(target, mode, 5, 120, &key);
    let mut server = HelperServer::new(policy, SamplingMethod::SoftwareCpuClock);
    server.rss_override = Some(4 << 20);

    let sock_client = sock.clone();
    let client_task = tokio::spawn(async move {
        let mut stream = UnixStream::connect(&sock_client).await.unwrap();
        let frame = encode_helper_frame(&req).unwrap();
        stream.write_all(&frame).await.unwrap();

        let mut raw_stream_bytes = Vec::new();
        let mut events = Vec::new();
        let mut corr = Correlator::new(CaptureConfig::default_for(5));
        let mut corr_configured = false;
        let mut intervals = Vec::new();

        let mut lb = [0u8; 4];
        stream.read_exact(&mut lb).await.unwrap();
        let n = u32::from_be_bytes(lb) as usize;
        let mut body = vec![0u8; n];
        stream.read_exact(&mut body).await.unwrap();
        raw_stream_bytes.extend_from_slice(&body);
        let first: HelperReply = decode_helper_payload(&body).unwrap();
        assert!(first.ready, "expected ready=true, got {first:?}");

        tokio::time::sleep(Duration::from_millis(250)).await;
        let stop_frame = encode_helper_frame(&StopControl { stop: true }).unwrap();
        stream.write_all(&stop_frame).await.unwrap();

        let mut completed = false;
        loop {
            let mut lb = [0u8; 4];
            if stream.read_exact(&mut lb).await.is_err() {
                break;
            }
            let n = u32::from_be_bytes(lb) as usize;
            let mut body = vec![0u8; n];
            stream.read_exact(&mut body).await.unwrap();
            raw_stream_bytes.extend_from_slice(&body);
            let rep: HelperReply = decode_helper_payload(&body).unwrap();
            if let Some(proof) = rep.proof {
                if !corr_configured {
                    corr.configure(proof.domain.clone(), &proof.cpus, 8 << 20)
                        .unwrap();
                    corr_configured = true;
                }
                if proof.progress {
                    for &c in &proof.cpus {
                        corr.report_progress(c, proof.through_ns).unwrap();
                    }
                    let safe = proof.through_ns.saturating_sub(REORDER_WINDOW_NS);
                    intervals.extend(corr.advance(safe).unwrap());
                } else if proof.final_proof {
                    for &c in &proof.cpus {
                        corr.report_progress(c, proof.through_ns).unwrap();
                    }
                    intervals.extend(corr.finalize(proof.through_ns).unwrap());
                }
            }
            if let Some(ev) = rep.event {
                if corr_configured {
                    let (corrs, res) = corr.consume(ev.clone());
                    intervals.extend(corrs);
                    res.unwrap();
                }
                events.push(ev);
            }
            if rep.complete {
                completed = true;
                break;
            }
            assert!(
                rep.error.is_none(),
                "unexpected helper error: {:?}",
                rep.error
            );
        }
        (raw_stream_bytes, events, intervals, completed)
    });

    let (mut conn, _) = listener.accept().await.unwrap();
    server.serve_one(&mut conn).await;
    let (raw_stream_bytes, events, intervals, completed) = client_task.await.unwrap();

    if let Some(mut stdin) = stdin_opt {
        let _ = stdin.write_all(b"exit\n");
    }
    drop(child_guard);
    let _ = fs::remove_dir_all(&dir);

    assert!(completed, "privacy canary capture must complete cleanly");
    assert!(
        !events.is_empty(),
        "privacy canary capture must observe >= 1 live event"
    );

    let stream_hits = count_canary_hits(&raw_stream_bytes);
    assert_eq!(
        stream_hits, 0,
        "privacy violation: canary leaked in helper stream"
    );

    let domain = local_clock_domain().unwrap();
    let first_t = events.iter().map(|e| e.time_ns).min().unwrap() as i64;
    let last_t = events.iter().map(|e| e.time_ns).max().unwrap() as i64;
    let exp_req = make_export_request(domain, caps, first_t, last_t);
    let export_intervals = if intervals.len() > 1024 {
        &intervals[..1024]
    } else {
        &intervals[..]
    };
    let (chunk, wire_caps) = assemble_wire_profile(
        &exp_req,
        &events,
        export_intervals,
        &BTreeMap::new(),
        last_t + 3_600_000_000_000,
    )
    .unwrap();
    let chunks = split_profile_chunk(&chunk).unwrap();
    let batch = build_profile_wire_batch(
        "00000000000000000000000000000001".parse().unwrap(),
        "00000000000000000000000000000002".parse().unwrap(),
        "00000000000000000000000000000003".parse().unwrap(),
        "00000000000000000000000000000004".parse().unwrap(),
        5,
        RouteSlot::new(0).unwrap(),
        last_t,
        WireResource {
            service_id: "00000000000000000000000000000005".parse().unwrap(),
            environment_id: "00000000000000000000000000000006".parse().unwrap(),
            build_id: "00000000000000000000000000000505".parse().unwrap(),
            instance_pseudonym: "host-pseudo".to_owned(),
            labels: Labels::new(Vec::new()).unwrap(),
        },
        chunks[0].clone(),
        wire_caps,
        &exp_req.capability_ids,
        "00000000000000000000000000000030".parse().unwrap(),
        None,
    )
    .unwrap();
    let canonical = batch.encode_canonical_json().unwrap();
    let export_hits = count_canary_hits(&canonical);
    assert_eq!(
        export_hits, 0,
        "privacy violation: canary leaked in exported ProfileChunk/WireBatch"
    );

    let report = serde_json::json!({
        "mode": if use_off_cpu { "cpu_offcpu" } else { "cpu" },
        "events_captured": events.len(),
        "raw_stream_bytes": raw_stream_bytes.len(),
        "exported_json_bytes": canonical.len(),
        "stream_canary_hits": stream_hits,
        "export_canary_hits": export_hits,
        "total_canary_hits": stream_hits + export_hits,
    });
    eprintln!("SP_CANARY_JSON={report}");
}

// obligation: C10-1
// obligation: C10-2
// obligation: C10-3
// obligation: O38-1
// obligation: O52-1
// Backs qualification row I-g6-1 (cited in xtask/tests/phase6_evidence.rs).
#[tokio::test]
async fn linux_live_cpu_and_offcpu_acceptance_with_8kib_correlator() {
    let duration_secs: u64 = std::env::var("SP_NATIVE_ACCEPTANCE_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1)
        .max(1);

    let cpus = online_cpus().unwrap();
    let pg = page_size() as u64;
    let self_rss = process_rss(std::process::id() as i32).unwrap_or(8 << 20);
    let cfg = CaptureConfig::default_for(6);

    // O52-1: evaluate admission honestly with host RSS and unchanged 8 KiB CORRELATION_SLOT_BYTES.
    let admission = evaluate_acceptance_admission(
        &cfg,
        true,
        1,
        cpus.len() as u64,
        pg,
        MemoryUsage {
            helper_rss: self_rss,
            export_rss: 8 << 20,
        },
        64,
    );
    let (correlator_bytes, correlator_slots) = match admission {
        AcceptanceAdmission::Admitted {
            correlator_bytes,
            correlator_slots,
            slot_charge_bytes,
        } => {
            assert_eq!(slot_charge_bytes, CORRELATION_SLOT_BYTES);
            assert_eq!(slot_charge_bytes, 8192);
            (correlator_bytes, correlator_slots)
        }
        AcceptanceAdmission::Yielded {
            reason,
            slot_charge_bytes,
        } => {
            assert_eq!(slot_charge_bytes, CORRELATION_SLOT_BYTES);
            eprintln!(
                "SP_ACCEPTANCE_JSON={{\"verdict\":\"YIELDED\",\"reason\":\"{reason}\",\"slot_charge_bytes\":{slot_charge_bytes}}}"
            );
            return;
        }
    };

    let (child_guard, stdin_opt, pid) = if let Ok(bin) = std::env::var("SP_NATIVE_CPUWAIT_BIN")
        && !bin.is_empty()
    {
        let mut child = Command::new(&bin)
            .args([
                duration_secs.to_string(),
                "SP_CANARY_ARGV_9F3A7C1D".to_owned(),
            ])
            .env("SP_CANARY_ENV", "SP_CANARY_ENV_9F3A7C1D")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn SP_NATIVE_CPUWAIT_BIN");
        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(
            line.trim().starts_with("ready"),
            "cpuwait workload must print ready, got: {line:?}"
        );
        let stdin = child.stdin.take();
        let pid = child.id();
        (ChildGuard(child), stdin, pid)
    } else {
        let child = Command::new("/bin/sh")
            .args(["-c", "while :; do :; done"])
            .spawn()
            .expect("spawn /bin/sh fallback");
        let pid = child.id();
        tokio::time::sleep(Duration::from_millis(20)).await;
        (ChildGuard(child), None, pid)
    };

    let Some(target) = resolve_target_with_build_id(pid) else {
        drop(stdin_opt);
        drop(child_guard);
        return;
    };
    let caps = probe_native(std::slice::from_ref(&target)).unwrap();
    if caps.cpu != CapabilityStatus::Supported {
        drop(stdin_opt);
        drop(child_guard);
        return;
    }

    let pinned = current_pinned_kernel();
    let off_cpu_live = caps.off_cpu == CapabilityStatus::Supported && pinned.is_supported();
    let mode = if off_cpu_live {
        CaptureMode::CpuOffCpu
    } else {
        CaptureMode::Cpu
    };

    // When off-CPU is NOT supported (unprivileged or unpinned kernel), verify LiveSchedulerSession
    // returns a typed Capability refusal instead of panicking or fabricating off-CPU data.
    if !off_cpu_live {
        let key = [0x33u8; 32];
        let (policy, req) = prepare_signed_request(
            target.clone(),
            CaptureMode::CpuOffCpu,
            6,
            (duration_secs as i64) + 60,
            &key,
        );
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let peer = PeerCredential {
            uid: geteuid(),
            gid: 0,
            pid: std::process::id() as i32,
        };
        let mut auth = authorize_local(peer, &req, &policy, now_secs).unwrap();
        auth.set_authorized_tasks(resolve_process_tasks(pid).unwrap());
        let err = LiveSchedulerSession::start(auth, &req.config, SamplingMethod::SoftwareCpuClock)
            .err()
            .expect("LiveSchedulerSession must fail on unprivileged or unpinned host");
        assert!(
            matches!(err, NativeError::Capability { .. }),
            "expected typed Capability error, got: {err:?}"
        );
    }

    let dir = unique_tmp_dir("accept");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let sock = dir.join("acquire.sock");
    let listener = listen_helper_at(&dir, &sock).unwrap();

    let key = [0x66u8; 32];
    let (policy, req) = prepare_signed_request(target, mode, 6, (duration_secs as i64) + 120, &key);
    let mut server = HelperServer::new(policy, SamplingMethod::SoftwareCpuClock);
    server.rss_override = Some(4 << 20);

    let mut stdin_opt = stdin_opt;
    let sock_client = sock.clone();
    let client_task = tokio::spawn(async move {
        let mut stream = UnixStream::connect(&sock_client).await.unwrap();
        let frame = encode_helper_frame(&req).unwrap();
        stream.write_all(&frame).await.unwrap();

        let mut lb = [0u8; 4];
        stream.read_exact(&mut lb).await.unwrap();
        let n = u32::from_be_bytes(lb) as usize;
        let mut body = vec![0u8; n];
        stream.read_exact(&mut body).await.unwrap();
        let first: HelperReply = decode_helper_payload(&body).unwrap();
        assert!(first.ready, "expected ready=true, got {first:?}");

        if let Some(ref mut stdin) = stdin_opt {
            let _ = stdin.write_all(b"go\n");
            let _ = stdin.flush();
        }

        let (mut rd_half, mut wr_half) = stream.into_split();
        let stop_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(duration_secs)).await;
            let stop_frame = encode_helper_frame(&StopControl { stop: true }).unwrap();
            let _ = wr_half.write_all(&stop_frame).await;
        });

        let mut corr = Correlator::new(cfg);
        let mut corr_configured = false;
        let mut all_intervals = Vec::new();
        let mut sample_events: Vec<SanitizedEvent> = Vec::new();
        let mut cpu_samples = 0u64;
        let mut sched_switches = 0u64;
        let mut sched_wakeups = 0u64;
        let mut loss_events = 0u64;
        let mut progress_proofs = 0u64;
        let mut final_proof_seen = false;
        let mut completed = false;
        let mut canary_hits = 0usize;
        let mut first_event_ns = u64::MAX;
        let mut last_event_ns = 0u64;

        loop {
            if rd_half.read_exact(&mut lb).await.is_err() {
                break;
            }
            let n = u32::from_be_bytes(lb) as usize;
            let mut body = vec![0u8; n];
            rd_half.read_exact(&mut body).await.unwrap();
            canary_hits += count_canary_hits(&body);
            let rep: HelperReply = decode_helper_payload(&body).unwrap();
            if let Some(err) = rep.error {
                panic!("helper stream returned unexpected error: {err}");
            }
            if let Some(proof) = rep.proof {
                if !corr_configured {
                    corr.configure(proof.domain.clone(), &proof.cpus, correlator_bytes)
                        .unwrap();
                    corr_configured = true;
                }
                if proof.progress {
                    progress_proofs += 1;
                    for &c in &proof.cpus {
                        corr.report_progress(c, proof.through_ns).unwrap();
                    }
                    let safe = proof.through_ns.saturating_sub(REORDER_WINDOW_NS);
                    let drained = corr.advance(safe).unwrap();
                    all_intervals.extend(drained);
                } else if proof.final_proof {
                    final_proof_seen = true;
                    for &c in &proof.cpus {
                        corr.report_progress(c, proof.through_ns).unwrap();
                    }
                    let final_out = corr.finalize(proof.through_ns).unwrap();
                    all_intervals.extend(final_out);
                }
            }
            if let Some(ev) = rep.event {
                first_event_ns = first_event_ns.min(ev.time_ns);
                last_event_ns = last_event_ns.max(ev.time_ns);
                match ev.payload {
                    SanitizedPayload::CpuSample(_) => {
                        cpu_samples += 1;
                        if sample_events.len() < 4096 {
                            sample_events.push(ev.clone());
                        }
                    }
                    SanitizedPayload::SchedulerSwitch(_) => sched_switches += 1,
                    SanitizedPayload::SchedulerWakeup(_) => sched_wakeups += 1,
                    SanitizedPayload::Loss(_) => loss_events += 1,
                    _ => {}
                }
                if corr_configured {
                    let (corrs, res) = corr.consume(ev);
                    all_intervals.extend(corrs);
                    res.expect("correlator consume must succeed within 8 KiB slot budget");
                }
            }
            if rep.complete {
                completed = true;
                break;
            }
        }
        let _ = stop_task.await;

        if let Some(mut stdin) = stdin_opt {
            let _ = stdin.write_all(b"exit\n");
            let _ = stdin.flush();
        }
        let stats = corr.stats();
        (
            completed,
            cpu_samples,
            sched_switches,
            sched_wakeups,
            loss_events,
            progress_proofs,
            final_proof_seen,
            canary_hits,
            first_event_ns,
            last_event_ns,
            all_intervals,
            sample_events,
            stats,
        )
    });

    let (mut conn, _) = listener.accept().await.unwrap();
    server.serve_one(&mut conn).await;
    let (
        completed,
        cpu_samples,
        sched_switches,
        sched_wakeups,
        loss_events,
        progress_proofs,
        final_proof_seen,
        mut canary_hits,
        first_event_ns,
        last_event_ns,
        all_intervals,
        sample_events,
        stats,
    ) = client_task.await.unwrap();

    drop(child_guard);
    let _ = fs::remove_dir_all(&dir);

    assert!(completed, "acceptance capture must complete cleanly");
    assert_eq!(server.budget.used_memory(), 0, "memory budget leaked");
    assert_eq!(server.budget.used_fds(), 0, "FD budget leaked");
    assert!(
        cpu_samples >= 1,
        "expected >= 1 live CPU sample during {duration_secs}s acceptance"
    );

    let agg = aggregate_with_corrections(&all_intervals).unwrap();
    let report = serde_json::json!({
        "verdict": "PASS",
        "kernel": caps.kernel,
        "duration_secs": duration_secs,
        "mode": if off_cpu_live { "cpu_offcpu" } else { "cpu" },
        "cpu_status": caps.cpu.as_str(),
        "off_cpu_status": caps.off_cpu.as_str(),
        "slot_charge_bytes": CORRELATION_SLOT_BYTES,
        "correlator_bytes": correlator_bytes,
        "correlator_max_slots": correlator_slots,
        "peak_heap_events": stats.peak_heap_events,
        "peak_task_states": stats.peak_task_states,
        "cpu_samples": cpu_samples,
        "sched_switches": sched_switches,
        "sched_wakeups": sched_wakeups,
        "loss_events": loss_events,
        "progress_proofs": progress_proofs,
        "final_proof_seen": final_proof_seen,
        "intervals_total": all_intervals.len(),
        "blocked_ns": agg.blocked_ns,
        "runnable_delay_ns": agg.runnable_delay_ns,
        "unknown_split_ns": agg.unknown_split_ns,
        "censored_ns": agg.censored_ns,
        "correction_count": agg.correction_count,
        "canary_hits": canary_hits,
    });
    eprintln!("SP_ACCEPTANCE_JSON={report}");

    if off_cpu_live {
        assert!(final_proof_seen, "off-CPU capture must emit final proof");
        assert!(
            progress_proofs >= 1,
            "off-CPU capture must emit periodic progress proofs"
        );
        assert!(sched_switches >= 1, "expected >= 1 sched_switch event");
        assert!(sched_wakeups >= 1, "expected >= 1 sched_wakeup event");
        if std::env::var("SP_NATIVE_CPUWAIT_BIN").is_ok() {
            assert!(
                agg.blocked_ns > 0,
                "expected > 0 closed blocked_ns from cpuwait workload"
            );
            assert!(
                agg.runnable_delay_ns > 0,
                "expected > 0 closed runnable_delay_ns from cpuwait workload"
            );
        }
    }

    let domain = local_clock_domain().unwrap();
    let export_intervals = if all_intervals.len() > 2048 {
        &all_intervals[..2048]
    } else {
        &all_intervals[..]
    };
    let exp_req = make_export_request(domain, caps, first_event_ns as i64, last_event_ns as i64);
    let (chunk, wire_caps) = assemble_wire_profile(
        &exp_req,
        &sample_events,
        export_intervals,
        &BTreeMap::new(),
        (last_event_ns as i64) + 3_600_000_000_000,
    )
    .unwrap();
    let chunks = split_profile_chunk(&chunk).unwrap();
    let batch = build_profile_wire_batch(
        "00000000000000000000000000000001".parse().unwrap(),
        "00000000000000000000000000000002".parse().unwrap(),
        "00000000000000000000000000000003".parse().unwrap(),
        "00000000000000000000000000000004".parse().unwrap(),
        6,
        RouteSlot::new(0).unwrap(),
        last_event_ns as i64,
        WireResource {
            service_id: "00000000000000000000000000000005".parse().unwrap(),
            environment_id: "00000000000000000000000000000006".parse().unwrap(),
            build_id: "00000000000000000000000000000505".parse().unwrap(),
            instance_pseudonym: "host-pseudo".to_owned(),
            labels: Labels::new(Vec::new()).unwrap(),
        },
        chunks[0].clone(),
        wire_caps,
        &exp_req.capability_ids,
        "00000000000000000000000000000031".parse().unwrap(),
        None,
    )
    .unwrap();
    let chunk_json = batch.encode_canonical_json().unwrap();
    canary_hits += count_canary_hits(&chunk_json);
    assert_eq!(canary_hits, 0, "privacy canary leaked during acceptance");
}

fn median_u64(values: &[u64]) -> u64 {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        (sorted[mid - 1] + sorted[mid]) / 2
    } else {
        sorted[mid]
    }
}

// Backs qualification row I-g6-1 (cited in xtask/tests/phase6_evidence.rs).
#[tokio::test]
async fn linux_live_workload_overhead_measurement() {
    let Ok(bin) = std::env::var("SP_NATIVE_OVERHEAD_BIN") else {
        // Default fast cargo test: confirm probe works cleanly without burning benchmark CPU.
        let target = resolve_local_target(std::process::id()).unwrap();
        let caps = probe_native(std::slice::from_ref(&target)).unwrap();
        caps.validate().unwrap();
        return;
    };
    if bin.is_empty() {
        return;
    }

    let iters: usize = std::env::var("SP_NATIVE_OVERHEAD_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5)
        .max(3);
    let work_units: String =
        std::env::var("SP_NATIVE_OVERHEAD_UNITS").unwrap_or_else(|_| "350000000".to_owned());
    let mode_str = std::env::var("SP_NATIVE_OVERHEAD_MODE").unwrap_or_else(|_| "cpu".to_owned());
    let want_off_cpu = mode_str == "cpu_offcpu";

    let run_baseline = || -> u64 {
        let mut child = Command::new(&bin)
            .arg(&work_units)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn overhead baseline");
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut stdin = child.stdin.take().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        assert!(line.trim().starts_with("ready"), "bad ready: {line:?}");
        stdin.write_all(b"go\n").unwrap();
        stdin.flush().unwrap();
        line.clear();
        stdout.read_line(&mut line).unwrap();
        let ns: u64 = line
            .trim()
            .strip_prefix("elapsed_ns ")
            .expect("expected elapsed_ns line")
            .parse()
            .unwrap();
        let _ = stdin.write_all(b"exit\n");
        let _ = stdin.flush();
        let status = child.wait().unwrap();
        assert!(status.success(), "baseline workload failed: {status}");
        ns
    };

    let mut baseline_ns = Vec::with_capacity(iters);
    let mut profiled_ns = Vec::with_capacity(iters);
    let mut total_samples = 0u64;

    // Interleave baseline and profiled runs (B, P, B, P, ...) to eliminate drift.
    for iter in 0..iters {
        baseline_ns.push(run_baseline());

        let mut child = Command::new(&bin)
            .arg(&work_units)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn overhead profiled");
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut stdin = child.stdin.take().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        assert!(line.trim().starts_with("ready"), "bad ready: {line:?}");
        let pid = child.id();

        let target = resolve_target_with_build_id(pid).expect("resolve target for overhead run");
        let caps = probe_native(std::slice::from_ref(&target)).unwrap();
        assert_eq!(caps.cpu, CapabilityStatus::Supported);
        let mode = if want_off_cpu
            && caps.off_cpu == CapabilityStatus::Supported
            && current_pinned_kernel().is_supported()
        {
            CaptureMode::CpuOffCpu
        } else {
            CaptureMode::Cpu
        };

        let dir = unique_tmp_dir(&format!("ovh-{iter}"));
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let sock = dir.join("acquire.sock");
        let listener = listen_helper_at(&dir, &sock).unwrap();

        let key = [0x99u8; 32];
        let (policy, req) = prepare_signed_request(target, mode, 7, 120, &key);
        let mut server = HelperServer::new(policy, SamplingMethod::SoftwareCpuClock);
        server.rss_override = Some(4 << 20);

        let sock_client = sock.clone();
        let client_task = tokio::spawn(async move {
            let mut stream = UnixStream::connect(&sock_client).await.unwrap();
            let frame = encode_helper_frame(&req).unwrap();
            stream.write_all(&frame).await.unwrap();

            let mut lb = [0u8; 4];
            stream.read_exact(&mut lb).await.unwrap();
            let n = u32::from_be_bytes(lb) as usize;
            let mut body = vec![0u8; n];
            stream.read_exact(&mut body).await.unwrap();
            let first: HelperReply = decode_helper_payload(&body).unwrap();
            assert!(first.ready, "expected ready=true, got {first:?}");

            let (mut rd_half, mut wr_half) = stream.into_split();
            // Run workload on a blocking thread, then send StopControl on wr_half once done
            // while the reader loop drains helper events without select-cancellation hazards.
            let stop_task = tokio::spawn(async move {
                let (ns, s_in) = tokio::task::spawn_blocking(move || {
                    stdin.write_all(b"go\n").unwrap();
                    stdin.flush().unwrap();
                    let mut l = String::new();
                    stdout.read_line(&mut l).unwrap();
                    let ns: u64 = l
                        .trim()
                        .strip_prefix("elapsed_ns ")
                        .expect("expected elapsed_ns line")
                        .parse()
                        .unwrap();
                    (ns, stdin)
                })
                .await
                .unwrap();
                let stop_frame = encode_helper_frame(&StopControl { stop: true }).unwrap();
                wr_half.write_all(&stop_frame).await.unwrap();
                (ns, s_in)
            });

            let mut samples = 0u64;
            let mut completed = false;
            loop {
                if rd_half.read_exact(&mut lb).await.is_err() {
                    break;
                }
                let n = u32::from_be_bytes(lb) as usize;
                let mut body = vec![0u8; n];
                rd_half.read_exact(&mut body).await.unwrap();
                let rep: HelperReply = decode_helper_payload(&body).unwrap();
                if let Some(ev) = rep.event
                    && matches!(ev.payload, SanitizedPayload::CpuSample(_))
                {
                    samples += 1;
                }
                if rep.complete {
                    completed = true;
                    break;
                }
                assert!(
                    rep.error.is_none(),
                    "overhead helper error: {:?}",
                    rep.error
                );
            }
            let (measured_ns, mut s_in) = stop_task.await.unwrap();
            let _ = s_in.write_all(b"exit\n");
            let _ = s_in.flush();
            (measured_ns, samples, completed)
        });

        let (mut conn, _) = listener.accept().await.unwrap();
        server.serve_one(&mut conn).await;
        let (elapsed_ns, samples, completed) = client_task.await.unwrap();
        let status = child.wait().unwrap();
        let _ = fs::remove_dir_all(&dir);

        assert!(status.success(), "profiled workload failed: {status}");
        assert!(completed, "profiled capture must complete cleanly");
        assert!(samples >= 1, "profiled run must collect >= 1 CPU sample");
        total_samples += samples;
        profiled_ns.push(elapsed_ns);
    }

    let med_base = median_u64(&baseline_ns);
    let med_prof = median_u64(&profiled_ns);
    let delta_ns = med_prof as i128 - med_base as i128;
    let overhead_bps = ((delta_ns * 10_000) / (med_base as i128)) as i64;
    let overhead_pct = (delta_ns as f64 * 100.0) / (med_base as f64);

    let report = serde_json::json!({
        "mode": mode_str,
        "iters": iters,
        "baseline_ns": baseline_ns,
        "profiled_ns": profiled_ns,
        "median_baseline_ns": med_base,
        "median_profiled_ns": med_prof,
        "overhead_bps": overhead_bps,
        "overhead_pct": (overhead_pct * 1000.0).round() / 1000.0,
        "total_samples": total_samples,
        "pass": overhead_bps <= 300,
    });
    eprintln!("SP_OVERHEAD_JSON={report}");
    assert!(
        overhead_bps <= 300,
        "I-g6-1 overhead exceeded 3.0% (300 bps): got {overhead_bps} bps ({overhead_pct:.3}%)"
    );
}

// obligation: C10-2
// obligation: O39-1
#[tokio::test]
async fn linux_live_execve_and_thread_exit_identity_invalidation() {
    // Spawn a child that waits for stdin "go\n" and then calls `exec /bin/sleep 0.2`.
    let mut child = Command::new("/bin/sh")
        .args(["-c", "read _x; exec /bin/sleep 0.2"])
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn /bin/sh execve child");
    let pid = child.id();
    let mut child_stdin = child.stdin.take().unwrap();
    let guard = ChildGuard(child);

    let Some(target) = resolve_target_with_build_id(pid) else {
        drop(child_stdin);
        drop(guard);
        return;
    };
    let caps = probe_native(std::slice::from_ref(&target)).unwrap();
    if caps.cpu != CapabilityStatus::Supported {
        drop(child_stdin);
        drop(guard);
        return;
    }

    let dir = unique_tmp_dir("execve");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let sock = dir.join("acquire.sock");
    let listener = listen_helper_at(&dir, &sock).unwrap();

    let key = [0x42u8; 32];
    let (policy, req) = prepare_signed_request(target, CaptureMode::Cpu, 8, 60, &key);
    let mut server = HelperServer::new(policy, SamplingMethod::SoftwareCpuClock);
    server.rss_override = Some(4 << 20);

    let sock_client = sock.clone();
    let client_task = tokio::spawn(async move {
        let mut stream = UnixStream::connect(&sock_client).await.unwrap();
        let frame = encode_helper_frame(&req).unwrap();
        stream.write_all(&frame).await.unwrap();

        let mut lb = [0u8; 4];
        stream.read_exact(&mut lb).await.unwrap();
        let n = u32::from_be_bytes(lb) as usize;
        let mut body = vec![0u8; n];
        stream.read_exact(&mut body).await.unwrap();
        let first: HelperReply = decode_helper_payload(&body).unwrap();
        assert!(
            first.ready,
            "expected ready=true before execve, got {first:?}"
        );

        // Trigger execve while capture is live.
        child_stdin.write_all(b"go\n").unwrap();
        child_stdin.flush().unwrap();

        let mut err_code: Option<String> = None;
        let mut proven_ns = 0u64;
        loop {
            if stream.read_exact(&mut lb).await.is_err() {
                break;
            }
            let n = u32::from_be_bytes(lb) as usize;
            let mut body = vec![0u8; n];
            stream.read_exact(&mut body).await.unwrap();
            let rep: HelperReply = decode_helper_payload(&body).unwrap();
            if let Some(code) = rep.error {
                err_code = Some(code);
                proven_ns = rep.proven_through_ns;
                break;
            }
            if rep.complete {
                break;
            }
        }
        (err_code, proven_ns)
    });

    let (mut conn, _) = listener.accept().await.unwrap();
    server.serve_one(&mut conn).await;
    let (err_code, proven_ns) = client_task.await.unwrap();
    drop(guard);
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(
        err_code.as_deref(),
        Some("generation_changed"),
        "O39-1: live execve must abort capture with generation_changed"
    );
    assert!(
        proven_ns > 0,
        "O39-1: execve abort must report nonzero proven_through_ns"
    );
    assert_eq!(
        server.budget.used_memory(),
        0,
        "memory budget leaked after execve abort"
    );
    assert_eq!(
        server.budget.used_fds(),
        0,
        "FD budget leaked after execve abort"
    );
}
