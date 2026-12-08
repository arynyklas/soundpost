// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! CLI contract tests for `soundpost-querycheck` (`plan4` Task 4.8).
//!
//! Covers:
//! - obligation: C06-4
//! - obligation: O63-1
//! - obligation: D8-1
//! - obligation: D8-9

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn repo_root() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_soundpost-querycheck")
}

// obligation: D8-1
// obligation: C06-4
#[test]
fn inventory_check_passes_with_go_style_flags() {
    let root = repo_root();
    let out = Command::new(bin_path())
        .current_dir(&root)
        .args(["inventory", "-check"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "inventory -check failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["complete"], serde_json::Value::Bool(true));
    assert!(body["obligations"].as_u64().unwrap() >= 700);
}

// obligation: C06-4
#[test]
fn normalize_requires_locked_flag_and_validates_corpus_without_fabricating_execution() {
    let root = repo_root();
    let fail = Command::new(bin_path())
        .current_dir(&root)
        .args(["normalize"])
        .output()
        .unwrap();
    assert!(!fail.status.success());

    let ok = Command::new(bin_path())
        .current_dir(&root)
        .args(["normalize", "--require-locked"])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "normalize failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(body["locked"], serde_json::Value::Bool(true));
    assert_eq!(body["executed"], serde_json::Value::Bool(true));
    assert_eq!(body["validated_rows"].as_u64(), Some(30));
    assert_eq!(body["passed"].as_u64(), Some(30));
    assert_eq!(body["failed"].as_u64(), Some(0));
}

// obligation: O63-1
// obligation: D8-9
#[test]
fn release_oracle_compare_smoke_and_adapter_fail_closed_honestly() {
    let root = repo_root();

    // oracle without --all-profiles --require-locked fails closed.
    let o = Command::new(bin_path())
        .current_dir(&root)
        .args(["oracle"])
        .output()
        .unwrap();
    assert!(!o.status.success());

    // compare without --require-locked fails closed.
    let c = Command::new(bin_path())
        .current_dir(&root)
        .args(["compare", "--phase=evaluation"])
        .output()
        .unwrap();
    assert!(!c.status.success());

    // compare with --require-locked and non-existent runtime via env var fails closed.
    let c2 = Command::new(bin_path())
        .current_dir(&root)
        .env("SOUNDPOST_ORACLE_RUNTIME", "/nonexistent/oci-runtime")
        .args([
            "compare",
            "--require-locked",
            "--phase=evaluation",
            "--cases=conformance/query/cases/release-promql-evaluation.json",
        ])
        .output()
        .unwrap();
    assert!(!c2.status.success());

    // compare with multiple --cases files on a single-file phase MUST fail closed (never drop extra files).
    let c3 = Command::new(bin_path())
        .current_dir(&root)
        .args([
            "compare",
            "--require-locked",
            "--phase=syntax",
            "--cases=conformance/query/cases/release-grammar-syntax.json,conformance/query/cases/release-semantics-syntax.json",
            "--runtime=/nonexistent/oci-runtime",
        ])
        .output()
        .unwrap();
    assert!(!c3.status.success());
    assert!(
        String::from_utf8_lossy(&c3.stderr).contains("expects exactly one --cases file"),
        "stderr: {}",
        String::from_utf8_lossy(&c3.stderr)
    );

    // release with a tampered/weaker --policy file MUST fail closed on lock digest mismatch.
    let weak_policy = root.join(format!(
        "conformance/query/.tmp-weak-policy-{}.json",
        std::process::id()
    ));
    std::fs::write(
        &weak_policy,
        br#"{"schema":"soundpost-query-release-policy/1","all_profiles":[],"require_oracle_observation":false,"require_zero_mismatches":false,"require_zero_skips":false,"require_zero_unrun":false,"required_persistence":[],"required_isolation":[]}"#,
    )
    .unwrap();
    let r_weak = Command::new(bin_path())
        .current_dir(&root)
        .args([
            "release",
            &format!("--policy={}", weak_policy.display()),
            "--all-profiles",
            "--all-feature-sets",
            "--require-locked",
            "--require-zero-unbound",
            "--require-zero-skips",
            "--require-zero-mismatches",
        ])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&weak_policy);
    assert!(
        !r_weak.status.success(),
        "release MUST fail closed when --policy bytes do not match source-lock.json"
    );

    // release with explicit non-existent --profile-dir MUST fail closed and surface the reason.
    let r_bad_pdir = Command::new(bin_path())
        .current_dir(&root)
        .args([
            "release",
            "--all-profiles",
            "--all-feature-sets",
            "--require-locked",
            "--require-zero-unbound",
            "--require-zero-skips",
            "--require-zero-mismatches",
            "--profile-dir=/nonexistent/profile/dir",
            "--runtime=/bin/true",
        ])
        .output()
        .unwrap();
    assert!(!r_bad_pdir.status.success());
    let r_bad_body: serde_json::Value = serde_json::from_slice(&r_bad_pdir.stdout).unwrap();
    assert_eq!(r_bad_body["passed"], serde_json::Value::Bool(false));
    assert!(
        r_bad_body["reasons"].as_array().is_some_and(|arr| arr
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.contains("does not exist")))),
        "expected profile-dir diagnostic in reasons, got {}",
        r_bad_body["reasons"]
    );

    // release without all mandatory --require-* flags fails closed.
    let r1 = Command::new(bin_path())
        .current_dir(&root)
        .args(["release", "--all-profiles"])
        .output()
        .unwrap();
    assert!(!r1.status.success());

    // release with all flags and a fake/nonexistent --runtime MUST fail closed (`O63-1`).
    let r2 = Command::new(bin_path())
        .current_dir(&root)
        .args([
            "release",
            "--all-profiles",
            "--all-feature-sets",
            "--require-locked",
            "--require-zero-unbound",
            "--require-zero-skips",
            "--require-zero-mismatches",
            "--runtime=/bin/true",
        ])
        .output()
        .unwrap();
    assert!(
        !r2.status.success(),
        "release MUST NEVER pass when OCI runtime does not produce verified observations"
    );
    let r2_body: serde_json::Value = serde_json::from_slice(&r2.stdout).unwrap();
    assert_eq!(r2_body["passed"], serde_json::Value::Bool(false));

    // smoke without --storage real --control real fails closed.
    let sm_bad = Command::new(bin_path())
        .current_dir(&root)
        .args(["smoke"])
        .output()
        .unwrap();
    assert!(!sm_bad.status.success());

    // smoke with --storage real --control real runs ALL 5 real persistence checks (`sp-storage`
    // + `sp-control`) AND ALL 5 real isolation checks and passes cleanly.
    let sm_real = Command::new(bin_path())
        .current_dir(&root)
        .args([
            "smoke",
            "--storage=real",
            "--control=real",
            "--module-root=.",
        ])
        .output()
        .unwrap();
    assert!(
        sm_real.status.success(),
        "real persisted-path smoke failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sm_real.stdout),
        String::from_utf8_lossy(&sm_real.stderr)
    );
    let sm_body: serde_json::Value = serde_json::from_slice(&sm_real.stdout).unwrap();
    assert_eq!(sm_body["passed"], serde_json::Value::Bool(true));
    #[cfg(target_os = "linux")]
    assert_eq!(sm_body["storage"], serde_json::Value::String("real".into()));
    #[cfg(not(target_os = "linux"))]
    assert_eq!(sm_body["storage"], serde_json::Value::String("sim".into()));
    assert_eq!(sm_body["control"], serde_json::Value::String("real".into()));
    for k in [
        "hot-read",
        "flush",
        "compaction",
        "restart",
        "receipt-manifest-reconciles",
    ] {
        assert_eq!(
            sm_body["persistence"][k],
            serde_json::Value::Bool(true),
            "persistence/{k} must pass"
        );
    }
    assert_eq!(
        sm_body["isolation"]["foreign-project-fails-closed"],
        serde_json::Value::Bool(true)
    );
    assert_eq!(
        sm_body["isolation"]["revocation-during-compute"],
        serde_json::Value::Bool(true)
    );
    assert_eq!(
        sm_body["isolation"]["cancellation-releases-everything"],
        serde_json::Value::Bool(true)
    );
    assert_eq!(
        sm_body["isolation"]["complete-rules-never-use-partial-data"],
        serde_json::Value::Bool(true)
    );
    assert_eq!(
        sm_body["isolation"]["no-production-path-reaches-an-oracle"],
        serde_json::Value::Bool(true)
    );

    // adapter refuses owned fallback and unknown profile IDs.
    let mut child = Command::new(bin_path())
        .current_dir(&root)
        .args(["adapter", "promql-prometheus-3.13.5"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"expression":"1","phase":"syntax"}"#)
        .unwrap();
    let ad_out = child.wait_with_output().unwrap();
    assert!(!ad_out.status.success());
    assert!(
        String::from_utf8_lossy(&ad_out.stderr).contains("owned fallback is forbidden"),
        "stderr: {}",
        String::from_utf8_lossy(&ad_out.stderr)
    );

    // source-audit refuses archive SHA-256 mismatch.
    let tmp_arch = std::env::temp_dir().join(format!("sp-audit-bad-{}.tar.gz", std::process::id()));
    std::fs::write(&tmp_arch, b"not the upstream archive").unwrap();
    let sa = Command::new(bin_path())
        .current_dir(&root)
        .args([
            "source-audit",
            "-profile=promql-prometheus-3.13.5",
            &format!("-archive={}", tmp_arch.display()),
        ])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&tmp_arch);
    assert!(!sa.status.success());
    assert!(String::from_utf8_lossy(&sa.stderr).contains("digest mismatch"));
}
