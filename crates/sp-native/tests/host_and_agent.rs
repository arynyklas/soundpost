// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Host metric/log collector and standalone `Agent` integration tests (`O6-5`, `D10.2-1`,
//! `D10.3-1`, `R08-1`, `R09-1`).

use core::future::Future;
use core::pin::Pin;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use sp_model::{Id, Signal, WireBatch, WireCursor, WirePayload, WireReceipt, WireSignalDeadline};
use sp_native::agent::{
    Agent, AgentConfig, AgentError, BatchSubmitter, HostConfig, ResourceConfig, parse_duration_str,
    read_credential_file,
};
use sp_native::capability::{
    BrowserProfilingDeploymentConfig, CapabilityStatus, SupplementCapability, SupplementKind,
};
use sp_native::host::{
    BoundedLogTailer, HostCollector, HostGroup, HostLogSource, HostPolicy, HostReason, HostStatus,
    parse_proc_loadavg, parse_proc_meminfo, parse_proc_mountinfo_visibility, parse_proc_stat,
};

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "sp-native-host-agent-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct MockSubmitter {
    batches: Mutex<Vec<WireBatch>>,
    fail_next: Mutex<bool>,
}

impl MockSubmitter {
    fn new() -> Self {
        Self {
            batches: Mutex::new(Vec::new()),
            fail_next: Mutex::new(false),
        }
    }

    fn set_fail(&self, fail: bool) {
        *self.fail_next.lock().unwrap() = fail;
    }

    fn take_batches(&self) -> Vec<WireBatch> {
        core::mem::take(&mut *self.batches.lock().unwrap())
    }
}

impl BatchSubmitter for MockSubmitter {
    fn admit<'a>(
        &'a self,
        batch: &'a WireBatch,
    ) -> Pin<Box<dyn Future<Output = Result<WireReceipt, AgentError>> + Send + 'a>> {
        Box::pin(async move {
            if *self.fail_next.lock().unwrap() {
                return Err(AgentError::Transport { retryable: true });
            }
            let canonical = batch
                .encode_canonical_json()
                .map_err(|_| AgentError::Config("invalid batch".to_owned()))?;
            let hash = sp_model::hash_canonical(&canonical)
                .map_err(|_| AgentError::Config("canonical hash failed".to_owned()))?;
            let mut kinds = Vec::new();
            for r in &batch.records {
                if !kinds.contains(&r.kind) {
                    kinds.push(r.kind);
                }
            }
            self.batches.lock().unwrap().push(batch.clone());
            Ok(WireReceipt {
                version: 1,
                batch_id: batch.id,
                hash,
                cursor: WireCursor {
                    group: "000000000000000000000000000000aa".parse().unwrap(),
                    index: 1,
                },
                dedup_until_ns: 1_500_000,
                retain_until_ns: 2_000_000,
                signal_deadlines: kinds
                    .into_iter()
                    .map(|kind| WireSignalDeadline {
                        kind,
                        retain_until_ns: 2_000_000,
                    })
                    .collect(),
                historical: false,
            })
        })
    }
}

fn build_fixture_proc_sys(root: &Path, hidepid: &str) -> (PathBuf, PathBuf) {
    let proc = root.join("proc");
    let sys = root.join("sys");
    fs::create_dir_all(proc.join("self")).unwrap();
    fs::create_dir_all(proc.join("100")).unwrap();
    fs::create_dir_all(proc.join("200")).unwrap();
    // Place secret canary files inside /proc/100/cmdline and /proc/100/environ to prove
    // HostCollector NEVER reads them.
    fs::write(proc.join("100/cmdline"), b"CANARY_CMDLINE_DO_NOT_READ").unwrap();
    fs::write(proc.join("100/environ"), b"CANARY_ENVIRON_DO_NOT_READ=1").unwrap();

    fs::write(
        proc.join("stat"),
        "cpu  1000 10 500 8000 20 5 15 0 0 0\ncpu0 500 5 250 4000 10 2 7 0 0 0\ncpu1 500 5 250 4000 10 3 8 0 0 0\n",
    )
    .unwrap();
    fs::write(
        proc.join("meminfo"),
        "MemTotal:        8000000 kB\nMemFree:         2000000 kB\nMemAvailable:    4000000 kB\nBuffers:          100000 kB\nCached:           500000 kB\n",
    )
    .unwrap();
    fs::write(proc.join("loadavg"), "0.42 0.35 0.28 1/120 555\n").unwrap();
    fs::write(
        proc.join("self/mountinfo"),
        format!("22 1 0:5 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw,{hidepid}\n"),
    )
    .unwrap();
    fs::write(proc.join("self/cgroup"), "0::/system.slice/test.service\n").unwrap();

    let cg_dir = sys.join("fs/cgroup/system.slice/test.service");
    fs::create_dir_all(&cg_dir).unwrap();
    fs::write(cg_dir.join("memory.current"), "1048576\n").unwrap();
    fs::write(cg_dir.join("cpu.stat"), "usage_usec 2500000\n").unwrap();
    (proc, sys)
}

// obligation: D10.2-1
// obligation: R08-1
#[test]
fn host_collector_reads_only_policy_approved_proc_and_sys_never_cmdline_or_env() {
    let root = unique_tmp_dir("proc");
    let (proc, sys) = build_fixture_proc_sys(&root, "hidepid=0");
    let collector = HostCollector::with_roots(proc.clone(), sys.clone());

    let policy = HostPolicy {
        allow: vec![
            HostGroup::Cpu,
            HostGroup::Memory,
            HostGroup::Load,
            HostGroup::ProcessCount,
            HostGroup::Cgroup,
        ],
        filesystems: Vec::new(),
    };
    let batch = collector.collect(&policy).unwrap();

    // Filesystem was NOT allowed -> reported as Denied/Policy (never zero sample).
    let fs_cap = batch
        .capabilities
        .iter()
        .find(|c| c.group == HostGroup::Filesystem)
        .unwrap();
    assert_eq!(fs_cap.status, HostStatus::Denied);
    assert_eq!(fs_cap.reason, HostReason::Policy);

    // CPU, Memory, Load, ProcessCount, Cgroup supported.
    assert!(
        batch
            .samples
            .iter()
            .any(|s| s.name == "host_cpu_seconds_total")
    );
    assert!(batch.samples.iter().any(|s| s.name == "host_memory_bytes"));
    assert!(batch.samples.iter().any(|s| s.name == "host_load_average"));
    let proc_total = batch
        .samples
        .iter()
        .find(|s| s.name == "host_processes_total")
        .unwrap();
    assert_eq!(proc_total.value, 2.0);
    assert!(
        batch
            .samples
            .iter()
            .any(|s| s.name == "host_cgroup_memory_bytes")
    );

    // Verify hidepid=2 reports ProcessVisibilityRestricted rather than partial count.
    let (proc_h, sys_h) = build_fixture_proc_sys(&root.join("restricted"), "hidepid=2");
    let restricted_batch = HostCollector::with_roots(proc_h, sys_h)
        .collect(&HostPolicy {
            allow: vec![HostGroup::ProcessCount],
            filesystems: Vec::new(),
        })
        .unwrap();
    let pc = restricted_batch
        .capabilities
        .iter()
        .find(|c| c.group == HostGroup::ProcessCount)
        .unwrap();
    assert_eq!(pc.reason, HostReason::ProcessVisibilityRestricted);
    assert!(restricted_batch.samples.is_empty());

    // Direct parser edge checks.
    assert!(parse_proc_stat("cpu 1 2 3 4").is_err()); // missing newline = truncated
    assert!(parse_proc_meminfo("MemTotal: 100 MB\n").is_err());
    assert!(parse_proc_loadavg("-1.0 0.1 0.2").is_err());
    assert_eq!(
        parse_proc_mountinfo_visibility("22 1 0:5 / /proc rw - proc proc rw,hidepid=2,gid=26\n"),
        Some((true, Some(26)))
    );

    let _ = fs::remove_dir_all(&root);
}

// obligation: O6-5
// obligation: D10.3-1
// obligation: R09-1
#[tokio::test]
async fn agent_once_cycle_submits_metrics_logs_supplements_and_recovers_loss() {
    let root = unique_tmp_dir("agent");
    let (proc, sys) = build_fixture_proc_sys(&root, "hidepid=0");
    let state_dir = root.join("state");
    let cred_file = root.join("cred.tok");
    let log_file = root.join("app.log");
    fs::write(&cred_file, "source-secret-token\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cred_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::write(&log_file, "line one\nline two\n").unwrap();

    // Verify credential mode enforcement on Unix.
    assert_eq!(
        read_credential_file(&cred_file).unwrap(),
        "source-secret-token"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bad_cred = root.join("bad.tok");
        fs::write(&bad_cred, "tok\n").unwrap();
        fs::set_permissions(&bad_cred, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_credential_file(&bad_cred).is_err());
    }

    assert_eq!(parse_duration_str("30s").unwrap().as_secs(), 30);
    assert_eq!(parse_duration_str("1m30s").unwrap().as_secs(), 90);
    assert_eq!(parse_duration_str("500us").unwrap().as_micros(), 500);
    assert!(parse_duration_str("-5s").is_err());
    assert!(parse_duration_str("10x").is_err());

    #[cfg(unix)]
    {
        let link_cred = root.join("link.tok");
        std::os::unix::fs::symlink(&cred_file, &link_cred).unwrap();
        assert!(read_credential_file(&link_cred).is_err());
    }

    let cfg = AgentConfig {
        version: 1,
        server: "https://ingest.example.test:8443".to_owned(),
        ca_file: None,
        credential_file: cred_file.to_str().unwrap().to_owned(),
        state_dir: state_dir.to_str().unwrap().to_owned(),
        org: "00000000000000000000000000000001".to_owned(),
        project: "00000000000000000000000000000002".to_owned(),
        source: "00000000000000000000000000000003".to_owned(),
        policy_revision: 1,
        resource: ResourceConfig {
            service_id: "00000000000000000000000000000004".to_owned(),
            environment_id: "00000000000000000000000000000005".to_owned(),
            build_id: "00000000000000000000000000000006".to_owned(),
            instance_pseudonym: "node-alpha".to_owned(),
            labels: Default::default(),
        },
        host: Some(HostConfig {
            interval: "30s".to_owned(),
            allow: vec!["cpu".to_owned(), "memory".to_owned(), "load".to_owned()],
            filesystems: Vec::new(),
        }),
        logs: vec![HostLogSource {
            name: "app_logs".to_owned(),
            path: log_file.to_str().unwrap().to_owned(),
            poll_interval: Some("5s".to_owned()),
        }],
        browser_profiling: BrowserProfilingDeploymentConfig { enabled: false },
    };
    cfg.validate().unwrap();

    // Non-HTTPS server is strictly rejected.
    let mut http_cfg = cfg.clone();
    http_cfg.server = "http://ingest.example.test".to_owned();
    assert!(http_cfg.validate().is_err());

    let submitter = Arc::new(MockSubmitter::new());
    let mut agent = Agent::with_submitter(
        cfg.clone(),
        submitter.clone(),
        HostCollector::with_roots(proc, sys),
    )
    .unwrap();
    assert!(!agent.browser_profiling_enabled());

    let build_id: Id = cfg.resource.build_id.parse().unwrap();
    agent.set_supplements(vec![
        SupplementCapability::python("3.12", "linux", "x86_64", build_id, true, None),
        SupplementCapability::node("22.0", "linux", "x86_64", build_id, true, None),
        SupplementCapability::bun("1.1", "linux", "x86_64", build_id, false, None),
        SupplementCapability::browser(
            BrowserProfilingDeploymentConfig { enabled: false },
            "130",
            "linux",
            "x86_64",
            build_id,
            SupplementKind::SampledCpu,
            true,
        ),
    ]);

    let rep = agent.cycle().await;
    assert!(!rep.failed);
    assert!(rep.host_samples > 0);
    assert_eq!(rep.log_records, 2);
    assert!(rep.capabilities_sent);

    let batches = submitter.take_batches();
    let mut saw_metrics = false;
    let mut saw_logs = false;
    let mut saw_bun_unsupported = false;
    let mut saw_browser_denied = false;
    for b in &batches {
        let json = String::from_utf8(b.encode_canonical_json().unwrap()).unwrap();
        assert!(!json.contains("CANARY_CMDLINE"));
        assert!(!json.contains("CANARY_ENVIRON"));
        for r in &b.records {
            match &r.payload {
                WirePayload::Metric(_) => saw_metrics = true,
                WirePayload::Log(_) => saw_logs = true,
                WirePayload::Capability(cap) => {
                    if cap.runtime == "bun"
                        && cap.status == CapabilityStatus::Unsupported.to_wire()
                        && cap.reason_code == "bun_sampling_unsupported"
                    {
                        saw_bun_unsupported = true;
                    }
                    if cap.runtime == "browser"
                        && cap.status == CapabilityStatus::Denied.to_wire()
                        && cap.reason_code == "browser_deployment_flag_disabled"
                    {
                        saw_browser_denied = true;
                    }
                }
                _ => {}
            }
        }
    }
    assert!(saw_metrics && saw_logs && saw_bun_unsupported && saw_browser_denied);

    // Simulate transport failure followed by recovery -> emits LossReport batch.
    submitter.set_fail(true);
    let failed_rep = agent.cycle().await;
    assert!(failed_rep.failed);

    submitter.set_fail(false);
    let recovered = agent.cycle().await;
    assert!(!recovered.failed);
    let rec_batches = submitter.take_batches();
    assert!(
        rec_batches
            .iter()
            .any(|b| { b.records.iter().any(|r| r.kind == Signal::Loss) })
    );

    // Verify BoundedLogTailer rotation handling directly.
    let mut tailer = BoundedLogTailer::new(HostLogSource {
        name: "rot".to_owned(),
        path: log_file.to_str().unwrap().to_owned(),
        poll_interval: None,
    })
    .unwrap();
    let res = cfg.wire_resource().unwrap();
    let mut id_counter = 10u64;
    let first = tailer
        .poll_records(&res, 100, || {
            id_counter += 1;
            format!("{id_counter:032x}").parse().unwrap()
        })
        .unwrap();
    assert_eq!(first.len(), 2);
    // Truncate & write shorter line -> offset resets cleanly.
    fs::write(&log_file, "rotated\n").unwrap();
    let second = tailer
        .poll_records(&res, 200, || {
            id_counter += 1;
            format!("{id_counter:032x}").parse().unwrap()
        })
        .unwrap();
    assert_eq!(second.len(), 1);

    // Verify identity.json persistence across restarts and corrupt identity detection.
    let id_file = state_dir.join("identity.json");
    assert!(
        id_file.exists(),
        "identity.json must be persisted in state_dir"
    );
    let raw_id = fs::read_to_string(&id_file).unwrap();
    let reloaded = Agent::with_submitter(
        cfg.clone(),
        submitter.clone(),
        HostCollector::with_roots(root.join("proc"), root.join("sys")),
    )
    .unwrap();
    drop(reloaded);
    assert_eq!(fs::read_to_string(&id_file).unwrap(), raw_id);

    fs::write(&id_file, b"{corrupt").unwrap();
    let corrupt_err = Agent::with_submitter(
        cfg,
        submitter,
        HostCollector::with_roots(root.join("proc"), root.join("sys")),
    );
    assert!(matches!(corrupt_err, Err(AgentError::StateDir(_))));

    let _ = fs::remove_dir_all(&root);
}
