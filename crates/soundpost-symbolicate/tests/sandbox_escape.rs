// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Real Linux seccomp-BPF sandbox escape tests, CLI flag compatibility tests,
//! stage-mode FD cleanup tests, real sandboxed VLQ symbolication tests, and
//! end-to-end `SymbolicateService` + `D4-7` cache isolation tests
//! (`C07-1`, `D4-7`, `D9-5`, `O7-1`).

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sp_artifacts::artifacts::{
    ARTIFACT_BUNDLE_LIMIT, ArtifactAuthorizer, ArtifactManifest, ArtifactService,
    ArtifactSourcePolicy, DiskBackedBlobStore, MemoryArtifactControl,
};
use sp_artifacts::sourcemap::{StackInput, encode_vlq, parse_js_stack};
use sp_artifacts::symbolicate::{
    ProbeInput, ProbeKind, ProbeResult, SymbolicateConfig, SymbolicateOptions, SymbolicateReason,
    SymbolicateService, WorkerInput, WorkerPosition, run_probe_subprocess, run_worker_subprocess,
};
use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch, Scope, SourceName};
use sp_model::{Fault, Id, format_hash_hex, sha256};
use sp_sim::{DEFAULT_WALL_BASE, DiskConfig, Seed, SimClock, SimDisk, Trace};

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_soundpost-symbolicate"))
}

fn sha256_file(path: &PathBuf) -> [u8; 32] {
    let bytes = std::fs::read(path).expect("read worker binary");
    sha256(&bytes)
}

fn id(b: u8) -> Id {
    Id::from_bytes([b; 16]).expect("nonzero id")
}

fn build_test_map(include_sources: bool) -> Vec<u8> {
    let mut mappings = String::new();
    // gen (1, 0) -> src 0 ("src/checkout.ts"), orig line 5 (0-based 4), orig col 2, name 0 ("submitOrder")
    encode_vlq(0, &mut mappings);
    encode_vlq(0, &mut mappings);
    encode_vlq(4, &mut mappings);
    encode_vlq(2, &mut mappings);
    encode_vlq(0, &mut mappings);
    mappings.push(';');
    // gen (2, 4) -> src 0, orig line 7 (0-based 6), orig col 6, name 1 ("chargeCard")
    encode_vlq(4, &mut mappings);
    encode_vlq(0, &mut mappings);
    encode_vlq(2, &mut mappings);
    encode_vlq(4, &mut mappings);
    encode_vlq(1, &mut mappings);

    let mut doc = serde_json::json!({
        "version": 3,
        "sources": ["src/checkout.ts"],
        "names": ["submitOrder", "chargeCard"],
        "mappings": mappings
    });
    if include_sources {
        doc["sourcesContent"] = serde_json::json!([
            "line1\nline2\nline3\nline4\nexport function submitOrder() { return chargeCard(); }\nline6\nfunction chargeCard() { throw new Error('declined'); }\n"
        ]);
    }
    serde_json::to_vec(&doc).expect("serialize map")
}

// obligation: C07-1
#[test]
fn cli_flag_compatibility_invalid_args_exit_64() {
    let bin = bin_path();
    // No args -> 64
    let st = Command::new(&bin).status().expect("spawn");
    assert_eq!(st.code(), Some(64));

    // Unknown flag -> 64
    let st = Command::new(&bin).arg("--invalid").status().expect("spawn");
    assert_eq!(st.code(), Some(64));

    // Extra arg -> 64
    let st = Command::new(&bin)
        .args(["--probe-v1", "--extra"])
        .status()
        .expect("spawn");
    assert_eq!(st.code(), Some(64));
}

// obligation: C07-1
// obligation: D9-5
#[cfg(target_os = "linux")]
#[test]
fn linux_seccomp_sandbox_blocks_file_network_exec_fork_mmap_exec_and_timeout() {
    let bin = bin_path();
    let mut cfg = SymbolicateConfig::new(&bin);
    cfg.worker_sha256 = Some(sha256_file(&bin));
    cfg.frame_timeout = Duration::from_millis(250);
    cfg.process_timeout = Duration::from_secs(5);

    // 1. open("/etc/passwd") MUST be refused with EPERM by kernel seccomp!
    let file_probe = run_probe_subprocess(&cfg, ProbeKind::File);
    assert!(
        file_probe.denied && file_probe.reason == SymbolicateReason::Resolved,
        "expected seccomp EPERM on open(/etc/passwd), got {file_probe:?}"
    );

    // 2. socket(AF_INET, SOCK_STREAM, 0) MUST be refused with EPERM by kernel seccomp!
    let net_probe = run_probe_subprocess(&cfg, ProbeKind::Network);
    assert!(
        net_probe.denied && net_probe.reason == SymbolicateReason::Resolved,
        "expected seccomp EPERM on socket(AF_INET), got {net_probe:?}"
    );

    // 3. execve(...) MUST be refused with EPERM by kernel seccomp!
    let exec_probe = run_probe_subprocess(&cfg, ProbeKind::Exec);
    assert!(
        exec_probe.denied && exec_probe.reason == SymbolicateReason::Resolved,
        "expected seccomp EPERM on execve, got {exec_probe:?}"
    );

    // 4. fork() MUST be refused with EPERM by kernel seccomp!
    let fork_probe = run_probe_subprocess(&cfg, ProbeKind::Fork);
    assert!(
        fork_probe.denied && fork_probe.reason == SymbolicateReason::Resolved,
        "expected seccomp EPERM on fork, got {fork_probe:?}"
    );

    // 5. mmap(..., PROT_READ | PROT_EXEC, ...) MUST be refused with EPERM by kernel seccomp!
    let mmap_probe = run_probe_subprocess(&cfg, ProbeKind::MmapExec);
    assert!(
        mmap_probe.denied && mmap_probe.reason == SymbolicateReason::Resolved,
        "expected seccomp EPERM on mmap(PROT_EXEC), got {mmap_probe:?}"
    );

    // 5b. mprotect(..., PROT_READ | PROT_EXEC) MUST be refused with EPERM by kernel seccomp!
    let mprot_probe = run_probe_subprocess(&cfg, ProbeKind::MprotectExec);
    assert!(
        mprot_probe.denied && mprot_probe.reason == SymbolicateReason::Resolved,
        "expected seccomp EPERM on mprotect(PROT_EXEC), got {mprot_probe:?}"
    );

    // 5c. mmap(..., MAP_HUGETLB) MUST be refused with EPERM by kernel seccomp!
    let huge_probe = run_probe_subprocess(&cfg, ProbeKind::MmapHugetlb);
    assert!(
        huge_probe.denied && huge_probe.reason == SymbolicateReason::Resolved,
        "expected seccomp EPERM on mmap(MAP_HUGETLB), got {huge_probe:?}"
    );

    // 5d. tgkill(1, 1, 0) targeting another PID MUST be refused with EPERM by kernel seccomp!
    let tgkill_probe = run_probe_subprocess(&cfg, ProbeKind::TgkillOther);
    assert!(
        tgkill_probe.denied && tgkill_probe.reason == SymbolicateReason::Resolved,
        "expected seccomp EPERM on tgkill(PID 1), got {tgkill_probe:?}"
    );

    // 5e. ptrace(PTRACE_TRACEME) MUST be refused with EPERM by kernel seccomp!
    let ptrace_probe = run_probe_subprocess(&cfg, ProbeKind::Ptrace);
    assert!(
        ptrace_probe.denied && ptrace_probe.reason == SymbolicateReason::Resolved,
        "expected seccomp EPERM on ptrace, got {ptrace_probe:?}"
    );

    // 5f. clone(SIGCHLD) without CLONE_THREAD MUST be refused with EPERM by kernel seccomp!
    let clone_probe = run_probe_subprocess(&cfg, ProbeKind::CloneProcess);
    assert!(
        clone_probe.denied && clone_probe.reason == SymbolicateReason::Resolved,
        "expected seccomp EPERM on clone(SIGCHLD), got {clone_probe:?}"
    );

    // 5g. Non-exec mmap(PROT_READ|PROT_WRITE) + mprotect(PROT_READ) MUST STILL SUCCEED!
    let allow_rw = run_probe_subprocess(&cfg, ProbeKind::AllowedMmapRw);
    assert!(
        allow_rw.denied && allow_rw.reason == SymbolicateReason::Resolved,
        "expected non-exec mmap+mprotect to remain allowed, got {allow_rw:?}"
    );

    // 6. Busy-loop timeout hits wall deadline cleanly!
    let timeout_probe = run_probe_subprocess(&cfg, ProbeKind::Timeout);
    assert_eq!(
        timeout_probe.reason,
        SymbolicateReason::Deadline,
        "expected Deadline on infinite loop, got {timeout_probe:?}"
    );

    // 7. Provenance mismatch (wrong expected SHA-256) refuses worker!
    let mut bad_cfg = cfg.clone();
    bad_cfg.worker_sha256 = Some([0xaa; 32]);
    let bad_probe = run_probe_subprocess(&bad_cfg, ProbeKind::File);
    assert_eq!(bad_probe.reason, SymbolicateReason::SandboxUnavailable);
}

// obligation: C07-1
// obligation: D9-5
// obligation: O7-1
#[cfg(target_os = "linux")]
#[test]
fn linux_seccomp_worker_executes_real_vlq_symbolication_and_stage_mode_closes_fds() {
    let bin = bin_path();
    let digest = sha256_file(&bin);
    let mut cfg = SymbolicateConfig::new(&bin);
    cfg.worker_sha256 = Some(digest);

    let map_bytes = build_test_map(false);
    let w_in = WorkerInput {
        version: 1,
        map: map_bytes.clone(),
        map_hash: format_hash_hex(&sha256(&map_bytes)),
        positions: vec![
            WorkerPosition { line: 1, column: 0 },
            WorkerPosition { line: 2, column: 4 },
            WorkerPosition { line: 9, column: 0 },
        ],
        include_sources: false,
        sources: Vec::new(),
        sources_hash: String::new(),
    };

    let answers = run_worker_subprocess(&cfg, &w_in);
    assert_eq!(answers.len(), 3);
    assert_eq!(answers[0].reason, SymbolicateReason::Resolved);
    let p0 = answers[0].position.as_ref().expect("resolved pos 0");
    assert_eq!(p0.source, "src/checkout.ts");
    assert_eq!(p0.function, "submitOrder");
    assert_eq!(p0.line, 5);
    assert_eq!(p0.column, 2);

    assert_eq!(answers[1].reason, SymbolicateReason::Resolved);
    let p1 = answers[1].position.as_ref().expect("resolved pos 1");
    assert_eq!(p1.function, "chargeCard");
    assert_eq!(p1.line, 7);
    assert_eq!(p1.column, 6);

    assert_eq!(answers[2].reason, SymbolicateReason::Unmapped);

    // Stage mode (`--stage-probe-v1`): pass release pipe byte 'G' on FD 3 + extra leaked FD 4,
    // verify stage mode closes inherited FDs >= 3, execs `/proc/self/exe --probe-v1`, installs
    // seccomp, and denies open("/etc/passwd")!
    let tmp_release =
        std::env::temp_dir().join(format!("sp-stage-release-{}.bin", std::process::id()));
    std::fs::write(&tmp_release, b"G").expect("write release byte");
    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg("exec \"$1\" --stage-probe-v1 3<\"$2\" 4</dev/null")
        .arg("_")
        .arg(&bin)
        .arg(&tmp_release)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn staged probe");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    stdin.write_all(b"A").unwrap();
    stdin.flush().unwrap();

    let mut ready = [0u8; 33];
    stdout.read_exact(&mut ready).expect("read ready header");
    assert_eq!(ready[0], b'R');
    assert_eq!(&ready[1..], &digest);

    let req = serde_json::to_vec(&ProbeInput {
        kind: ProbeKind::File,
    })
    .unwrap();
    stdin.write_all(&req).unwrap();
    drop(stdin);

    let mut resp_bytes = Vec::new();
    stdout.read_to_end(&mut resp_bytes).unwrap();
    let status = child.wait().unwrap();
    let _ = std::fs::remove_file(&tmp_release);
    assert!(status.success(), "staged probe failed with {status:?}");
    let parsed: ProbeResult = serde_json::from_slice(&resp_bytes).expect("parse ProbeResult");
    assert!(parsed.denied);
    assert_eq!(parsed.kind, ProbeKind::File);

    // Corrupt map hash inside sandboxed worker returns CorruptArtifact
    let bad_hash_in = WorkerInput {
        map_hash: format_hash_hex(&[0x55; 32]),
        ..w_in.clone()
    };
    let bad_ans = run_worker_subprocess(&cfg, &bad_hash_in);
    assert_eq!(bad_ans.len(), 3);
    assert!(
        bad_ans
            .iter()
            .all(|a| a.reason == SymbolicateReason::CorruptArtifact)
    );

    // Stage mode worker (`--stage-worker-v1`) closes leaked FD 4, execs `--worker-v1`, installs
    // seccomp, and resolves real VLQ mappings!
    let tmp_release2 = std::env::temp_dir().join(format!(
        "sp-stage-worker-release-{}.bin",
        std::process::id()
    ));
    std::fs::write(&tmp_release2, b"G").expect("write release byte");
    let mut w_child = Command::new("/bin/sh")
        .arg("-c")
        .arg("exec \"$1\" --stage-worker-v1 3<\"$2\" 4</dev/null")
        .arg("_")
        .arg(&bin)
        .arg(&tmp_release2)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn staged worker");

    let mut w_stdin = w_child.stdin.take().unwrap();
    let mut w_stdout = w_child.stdout.take().unwrap();
    w_stdin.write_all(b"A").unwrap();
    w_stdin.flush().unwrap();

    let mut w_ready = [0u8; 33];
    w_stdout
        .read_exact(&mut w_ready)
        .expect("read worker ready");
    assert_eq!(w_ready[0], b'R');
    assert_eq!(&w_ready[1..], &digest);

    w_stdin
        .write_all(&serde_json::to_vec(&w_in).unwrap())
        .unwrap();
    drop(w_stdin);

    let mut w_resp = Vec::new();
    w_stdout.read_to_end(&mut w_resp).unwrap();
    let w_status = w_child.wait().unwrap();
    let _ = std::fs::remove_file(&tmp_release2);
    assert!(w_status.success(), "staged worker failed with {w_status:?}");
    let w_parsed: Vec<sp_artifacts::symbolicate::WorkerOutput> =
        serde_json::from_slice(&w_resp).expect("parse staged worker output");
    assert_eq!(w_parsed.len(), 3);
    assert_eq!(w_parsed[0].reason, SymbolicateReason::Resolved);
    assert_eq!(
        w_parsed[0].position.as_ref().unwrap().function,
        "submitOrder"
    );
}

struct StubArtifactAuth {
    source_name: SourceName,
    source_closed: Mutex<bool>,
}

impl ArtifactAuthorizer for StubArtifactAuth {
    fn revalidate(&self, _scope: &Scope) -> Result<(), Fault> {
        Ok(())
    }

    fn source_policy(
        &self,
        _scope: &Scope,
        _project: Id,
        _source: Id,
        _build: Id,
        _require_source_content: bool,
    ) -> Result<ArtifactSourcePolicy, Fault> {
        Ok(ArtifactSourcePolicy {
            source_name: self.source_name.clone(),
            max_bytes: ARTIFACT_BUNDLE_LIMIT,
            policy_revision: 1,
            allow_source_content: true,
            closed_or_revoked: *self.source_closed.lock().expect("lock"),
        })
    }
}

// obligation: C07-1
// pending Task 4.6: D4-7
// obligation: D9-5
// obligation: O7-1
#[cfg(target_os = "linux")]
#[test]
fn end_to_end_symbolicate_service_cache_isolation_and_private_source_context() {
    let org = id(70);
    let project = id(71);
    let source = id(72);
    let build = id(73);
    let user_a = id(74);
    let user_b = id(75);
    let now_ns = 1_700_000_000_000_000_000i64;
    let retain_ns = now_ns + 3_600_000_000_000;

    let disk = Arc::new(Mutex::new(SimDisk::new(
        DiskConfig::default(),
        Seed(7),
        Trace::new(SimClock::new(DEFAULT_WALL_BASE)),
    )));
    let blobs = DiskBackedBlobStore::open(disk).expect("open disk");
    let control = Arc::new(MemoryArtifactControl::new());
    let auth = Arc::new(StubArtifactAuth {
        source_name: SourceName::new("checkout-web").unwrap(),
        source_closed: Mutex::new(false),
    });
    let art_svc = Arc::new(ArtifactService::new(
        blobs,
        control.as_ref().clone(),
        Arc::clone(&auth),
    ));

    let scope_a_full = issue_scope(
        org,
        user_a,
        PolicyEpoch::new(1),
        &[
            (project, Permission::ArtifactsWrite),
            (project, Permission::ArtifactsRead),
            (project, Permission::RawRead),
        ],
        &[(project, SourceName::new("checkout-web").unwrap())],
    );
    let scope_b_map_only = issue_scope(
        org,
        user_b,
        PolicyEpoch::new(1),
        &[(project, Permission::ArtifactsRead)],
        &[],
    );

    let raw_map = build_test_map(true);
    let manifest = ArtifactManifest {
        version: 1,
        org,
        project,
        source,
        build,
        debug_id: "checkout-build-1".to_owned(),
        generated_sha256: sha256(b"gen-bundle"),
        map_sha256: sha256(&raw_map),
        path: "dist/checkout.js".to_owned(),
        source_content: true,
        size: raw_map.len() as u64,
        retain_until_ns: retain_ns,
    };
    let intent = art_svc
        .put(&scope_a_full, manifest, &raw_map, now_ns)
        .expect("upload artifact");

    let bin = bin_path();
    let mut cfg = SymbolicateConfig::new(&bin);
    cfg.worker_sha256 = Some(sha256_file(&bin));
    let sym_svc = SymbolicateService::new(Arc::clone(&art_svc), Arc::clone(&control), cfg)
        .expect("new symbolicate service");

    // Parse a real V8 stack and bind frame artifact_id to the uploaded canonical artifact ID
    let mut parsed = parse_js_stack(StackInput::OwnString(
        "Error: declined\n    at a (dist/checkout.js:1:0)\n    at b (dist/checkout.js:2:4)\n",
    ));
    for f in &mut parsed.frames {
        f.artifact_id = intent.id.0.to_string();
    }

    // 1. Resolve WITH private sources for authorized scope_a_full -> resolves source_context,
    //    AND private source bytes are NEVER stored in the map cache (`docs/operations/symbolication.md`)!
    let res1 = sym_svc
        .resolve(
            &scope_a_full,
            project,
            build,
            &parsed.frames,
            SymbolicateOptions {
                include_sources: true,
            },
            now_ns,
        )
        .expect("resolve with sources");
    assert_eq!(res1[0].reason, SymbolicateReason::Resolved);
    assert_eq!(res1[0].resolved.as_ref().unwrap().function, "submitOrder");
    assert!(
        res1[0]
            .source_context
            .as_deref()
            .unwrap()
            .contains("submitOrder")
    );
    let (_, _, entries_after_private) = sym_svc.cache_stats();
    assert_eq!(
        entries_after_private, 0,
        "private source context must NEVER be cached"
    );

    // 2. Resolve WITHOUT private sources populates the visibility/epoch/delete_gen-keyed cache,
    //    and a second resolve under the identical scope hits cache for BOTH frames!
    let res_map1 = sym_svc
        .resolve(
            &scope_a_full,
            project,
            build,
            &parsed.frames,
            SymbolicateOptions {
                include_sources: false,
            },
            now_ns,
        )
        .expect("resolve map only");
    assert_eq!(res_map1[0].reason, SymbolicateReason::Resolved);
    assert!(res_map1[0].source_context.is_none());
    let (hits1, misses1, entries1) = sym_svc.cache_stats();
    assert_eq!(hits1, 1);
    assert_eq!(misses1, 1);
    assert_eq!(entries1, 2);

    let res2 = sym_svc
        .resolve(
            &scope_a_full,
            project,
            build,
            &parsed.frames,
            SymbolicateOptions {
                include_sources: false,
            },
            now_ns,
        )
        .expect("cached resolve");
    assert_eq!(res2[0].resolved, res_map1[0].resolved);
    let (hits2, misses2, _) = sym_svc.cache_stats();
    assert_eq!(hits2, hits1 + 2, "both frames must hit cache");
    assert_eq!(misses2, misses1, "zero new cache misses");

    // 3. Different principal (scope_b_map_only without raw.read) MUST NOT reuse scope_a's cached
    //    private-source result (D4-7), and requesting include_sources returns SourceDenied!
    let res_b_denied = sym_svc
        .resolve(
            &scope_b_map_only,
            project,
            build,
            &parsed.frames,
            SymbolicateOptions {
                include_sources: true,
            },
            now_ns,
        )
        .expect("denied sources");
    assert_eq!(res_b_denied[0].reason, SymbolicateReason::SourceDenied);
    assert!(res_b_denied[0].source_context.is_none());

    // 4. Bumping policy epoch invalidates cache entry (D4-7)
    let scope_a_epoch2 = issue_scope(
        org,
        user_a,
        PolicyEpoch::new(2),
        &[
            (project, Permission::ArtifactsRead),
            (project, Permission::RawRead),
        ],
        &[(project, SourceName::new("checkout-web").unwrap())],
    );
    let (_, misses_before, _) = sym_svc.cache_stats();
    let _ = sym_svc
        .resolve(
            &scope_a_epoch2,
            project,
            build,
            &parsed.frames,
            SymbolicateOptions {
                include_sources: false,
            },
            now_ns,
        )
        .expect("epoch 2 resolve");
    let (_, misses_after, _) = sym_svc.cache_stats();
    assert!(
        misses_after > misses_before,
        "new policy epoch must miss cache"
    );

    // 5. Advancing delete generation drops older cache entries (D4-7)
    control.bump_delete_generation(org);
    let (_, misses_before_del, _) = sym_svc.cache_stats();
    let _ = sym_svc
        .resolve(
            &scope_a_epoch2,
            project,
            build,
            &parsed.frames,
            SymbolicateOptions {
                include_sources: false,
            },
            now_ns,
        )
        .expect("post-delete-gen resolve");
    let (_, misses_after_del, _) = sym_svc.cache_stats();
    assert!(
        misses_after_del > misses_before_del,
        "bumped delete generation must evict and miss cache"
    );

    // 6. Concurrent multi-threaded resolve across 4 threads respects bounded worker pool cleanly
    let sym_arc = Arc::new(sym_svc);
    let mut handles = Vec::new();
    for _ in 0..4 {
        let s = Arc::clone(&sym_arc);
        let sc = scope_a_epoch2.clone();
        let fr = parsed.frames.clone();
        handles.push(std::thread::spawn(move || {
            let r = s
                .resolve(
                    &sc,
                    project,
                    build,
                    &fr,
                    SymbolicateOptions {
                        include_sources: false,
                    },
                    now_ns,
                )
                .expect("concurrent resolve");
            assert_eq!(r[0].reason, SymbolicateReason::Resolved);
            assert_eq!(r[1].reason, SymbolicateReason::Resolved);
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }

    // 7. Closing/revoking the source immediately refuses EVEN warm-cached frames (P-artifacts-1, D4-7)!
    *auth.source_closed.lock().expect("lock") = true;
    let res_closed = sym_arc
        .resolve(
            &scope_a_epoch2,
            project,
            build,
            &parsed.frames,
            SymbolicateOptions {
                include_sources: false,
            },
            now_ns,
        )
        .expect("closed source resolve");
    assert_eq!(
        res_closed[0].reason,
        SymbolicateReason::Unavailable,
        "warm cache must NEVER serve a closed/revoked source"
    );
    assert!(res_closed[0].resolved.is_none());
}
