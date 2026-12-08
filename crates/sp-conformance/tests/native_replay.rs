// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Conformance contract tests and full offline native-observation replay suite
//! (`plan4` Task 4.8).
//!
//! Covers:
//! - obligation: C06-4
//! - obligation: O29-1
//! - obligation: O63-1
//! - obligation: O71-1
//! - obligation: D8-1
//! - obligation: D8-9

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sp_conformance::{
    EvaluationCase, ObservationProvenance, OrderingFreedom, ReleaseConfig, ReleasePolicy,
    SemanticResult, SourceLock, ValueWire, compare, evaluate_release_gate, load_inventory,
    read_json, replay_configuration_observations, replay_logql_interval_observations,
    replay_logql_observations, replay_logql_shard_gating_observations,
    replay_logql_shard_replica_observations, replay_logql_template_zone_observations,
    replay_promql_extended_histogram_observations, replay_promql_observations,
    replay_promql_syntax_ranges, run_normalize, run_smoke_with_root, validate_source_lock,
    validate_unordered_vector,
};
#[cfg(unix)]
use sp_conformance::{OracleRun, run_oracle};
use sp_query::profile::{PROFILE_PROMQL_3_13_5, Registry};

fn repo_root() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

// obligation: D8-1
// obligation: C06-4
#[test]
fn content_locked_source_lock_and_inventory_validate_cleanly() {
    let root = repo_root();
    let query_dir = root.join("conformance/query");
    let lock: SourceLock = read_json(query_dir.join("source-lock.json")).unwrap();
    validate_source_lock(&lock).unwrap();

    let ledger = load_inventory(&lock, query_dir.join("obligations.json"), &query_dir).unwrap();
    assert!(ledger.complete);
    assert!(
        ledger.obligations.len() >= 700,
        "expected >= 700 obligations, got {}",
        ledger.obligations.len()
    );

    let norm = run_normalize(&lock, query_dir.join("cases/input-normalization.json")).unwrap();
    assert!(norm.locked);
    assert!(norm.executed);
    assert_eq!(norm.rows, 30);
    assert_eq!(norm.validated_rows, 30);
    assert_eq!(norm.passed, 30, "normalize errors: {:?}", norm.errors);
    assert_eq!(norm.failed, 0);
}

// obligation: O63-1
// obligation: C06-4
#[test]
fn release_gate_refuses_native_observations_as_substitute_for_oci_oracle() {
    let root = repo_root();
    let query_dir = root.join("conformance/query");
    let policy: ReleasePolicy = read_json(query_dir.join("release-policy.json")).unwrap();
    let lock: SourceLock = read_json(query_dir.join("source-lock.json")).unwrap();

    // Real persisted-path smoke runs ALL 5 real persistence checks (`sp-storage` + `sp-control`)
    // AND ALL 5 real isolation checks (`sp-auth` + `sp-query` + `sp-rules`) and passes.
    let full_smoke = run_smoke_with_root(&Registry::builtin(), Some(&root));
    assert!(
        full_smoke.passed,
        "real persisted-path smoke must pass, not_satisfied={:?}",
        full_smoke.not_satisfied
    );
    #[cfg(target_os = "linux")]
    assert_eq!(full_smoke.storage, "real");
    #[cfg(not(target_os = "linux"))]
    assert_eq!(full_smoke.storage, "sim");
    assert_eq!(full_smoke.control, "real");
    assert_eq!(full_smoke.profiles_checked.len(), 3);
    for req in &policy.required_persistence {
        assert_eq!(
            full_smoke.persistence.get(req).copied(),
            Some(true),
            "real persistence check {req} must pass"
        );
    }
    for req in &policy.required_isolation {
        assert_eq!(
            full_smoke.isolation.get(req).copied(),
            Some(true),
            "real isolation check {req} must pass"
        );
    }

    // Release gate MUST reject an incomplete smoke report even with OCI provenance.
    let mut incomplete_smoke = full_smoke.clone();
    incomplete_smoke.passed = false;
    incomplete_smoke
        .persistence
        .insert("compaction".to_owned(), false);
    incomplete_smoke
        .not_satisfied
        .push("persistence/compaction: missing".to_owned());
    let incomplete_smoke_gate = evaluate_release_gate(&ReleaseConfig {
        policy: policy.clone(),
        lock: lock.clone(),
        query_dir: query_dir.display().to_string(),
        smoke: Some(incomplete_smoke),
        oracle_provenance: Some(ObservationProvenance::OciOracle),
        mismatches: 0,
        skips: 0,
        unrun: 0,
    });
    assert!(!incomplete_smoke_gate.passed);

    // Simulated (non-Linux fallback) storage smoke reports MUST fail closed even if passed=true.
    let mut sim_storage_smoke = full_smoke.clone();
    sim_storage_smoke.storage = "sim".to_owned();
    let sim_storage_gate = evaluate_release_gate(&ReleaseConfig {
        policy: policy.clone(),
        lock: lock.clone(),
        query_dir: query_dir.display().to_string(),
        smoke: Some(sim_storage_smoke),
        oracle_provenance: Some(ObservationProvenance::OciOracle),
        mismatches: 0,
        skips: 0,
        unrun: 0,
    });
    assert!(!sim_storage_gate.passed);
    assert!(
        sim_storage_gate
            .reasons
            .iter()
            .any(|r| r.contains("storage")),
        "expected sim storage refusal, got {:?}",
        sim_storage_gate.reasons
    );

    // Forged/non-real storage or control smoke reports MUST fail closed even if passed=true.
    let mut forged_storage_smoke = full_smoke.clone();
    forged_storage_smoke.storage = "memory".to_owned();
    let forged_storage_gate = evaluate_release_gate(&ReleaseConfig {
        policy: policy.clone(),
        lock: lock.clone(),
        query_dir: query_dir.display().to_string(),
        smoke: Some(forged_storage_smoke),
        oracle_provenance: Some(ObservationProvenance::OciOracle),
        mismatches: 0,
        skips: 0,
        unrun: 0,
    });
    assert!(!forged_storage_gate.passed);
    assert!(
        forged_storage_gate
            .reasons
            .iter()
            .any(|r| r.contains("storage")),
        "expected storage refusal, got {:?}",
        forged_storage_gate.reasons
    );

    let mut forged_control_smoke = full_smoke.clone();
    forged_control_smoke.control = "mock".to_owned();
    let forged_control_gate = evaluate_release_gate(&ReleaseConfig {
        policy: policy.clone(),
        lock: lock.clone(),
        query_dir: query_dir.display().to_string(),
        smoke: Some(forged_control_smoke),
        oracle_provenance: Some(ObservationProvenance::OciOracle),
        mismatches: 0,
        skips: 0,
        unrun: 0,
    });
    assert!(!forged_control_gate.passed);
    assert!(
        forged_control_gate
            .reasons
            .iter()
            .any(|r| r.contains("control")),
        "expected control refusal, got {:?}",
        forged_control_gate.reasons
    );

    // Explicit non-existent profile_dir MUST fail closed instead of falling back to builtin.
    assert!(
        sp_conformance::load_locked_registry(&lock, Some(Path::new("/nonexistent/profiles/dir")))
            .is_err()
    );

    // Native recorded evidence MUST NEVER satisfy an OCI-required release gate (`O63-1`).
    let native_report = evaluate_release_gate(&ReleaseConfig {
        policy: policy.clone(),
        lock: lock.clone(),
        query_dir: query_dir.display().to_string(),
        smoke: Some(full_smoke.clone()),
        oracle_provenance: Some(ObservationProvenance::NativeRecorded),
        mismatches: 0,
        skips: 0,
        unrun: 0,
    });
    assert!(!native_report.passed);
    assert!(
        native_report.reasons.iter().any(|r| r.contains("O63-1")),
        "expected O63-1 refusal, got {:?}",
        native_report.reasons
    );

    // Digest-locked OCI oracle evidence with 0 mismatches/skips/unrun passes when storage=="real".
    #[cfg(not(target_os = "linux"))]
    {
        // On non-Linux, full_smoke uses SharedSimDisk (storage=="sim") and MUST fail closed.
        let non_linux_sim_report = evaluate_release_gate(&ReleaseConfig {
            policy: policy.clone(),
            lock: lock.clone(),
            query_dir: query_dir.display().to_string(),
            smoke: Some(full_smoke.clone()),
            oracle_provenance: Some(ObservationProvenance::OciOracle),
            mismatches: 0,
            skips: 0,
            unrun: 0,
        });
        assert!(!non_linux_sim_report.passed);
    }
    #[cfg(target_os = "linux")]
    let real_smoke = full_smoke;
    #[cfg(not(target_os = "linux"))]
    let real_smoke = {
        let mut s = full_smoke;
        s.storage = "real".to_owned();
        s
    };
    let oci_report = evaluate_release_gate(&ReleaseConfig {
        policy,
        lock,
        query_dir: query_dir.display().to_string(),
        smoke: Some(real_smoke),
        oracle_provenance: Some(ObservationProvenance::OciOracle),
        mismatches: 0,
        skips: 0,
        unrun: 0,
    });
    assert!(
        oci_report.passed,
        "expected clean OCI gate pass, reasons: {:?}",
        oci_report.reasons
    );
}

// obligation: O71-1
#[test]
fn semantic_comparator_enforces_exact_order_and_count_values_only_unordered_vector() {
    let v1 = ValueWire {
        timestamp: "1000".to_owned(),
        bits: "3ff0000000000000".to_owned(),
        labels: BTreeMap::from([("v".to_owned(), "1".to_owned())]),
        line: String::new(),
        histogram: None,
    };
    let v2 = ValueWire {
        timestamp: "1000".to_owned(),
        bits: "4000000000000000".to_owned(),
        labels: BTreeMap::from([("v".to_owned(), "2".to_owned())]),
        line: String::new(),
        histogram: None,
    };
    let a = SemanticResult {
        kind: "vector".to_owned(),
        result_type: "vector".to_owned(),
        values: vec![v1.clone(), v2.clone()],
        ..SemanticResult::default()
    };
    let b = SemanticResult {
        kind: "vector".to_owned(),
        result_type: "vector".to_owned(),
        values: vec![v2, v1],
        ..SemanticResult::default()
    };

    // Strict mode catches swapped vector order.
    assert!(
        !compare(
            &a,
            &b,
            OrderingFreedom {
                unordered_vector: false
            }
        )
        .is_empty()
    );
    // Unordered multiset mode accepts equal multiset.
    assert!(
        compare(
            &a,
            &b,
            OrderingFreedom {
                unordered_vector: true
            }
        )
        .is_empty()
    );

    // validate_unordered_vector accepts top-level count_values, rejects sort/topk/other ops.
    let reg = Registry::builtin();
    let prof = reg.resolve_enabled(PROFILE_PROMQL_3_13_5, &[]).unwrap();

    let ok_case = EvaluationCase {
        id: "cv-ok".to_owned(),
        query: r#"count_values("val", m)"#.to_owned(),
        kind: "instant".to_owned(),
        unordered_vector: true,
        ..EvaluationCase::default()
    };
    assert!(validate_unordered_vector(&ok_case, &prof).is_ok());

    let bad_sort = EvaluationCase {
        id: "cv-bad-sort".to_owned(),
        query: r#"count_values("val", sort(m))"#.to_owned(),
        kind: "instant".to_owned(),
        unordered_vector: true,
        ..EvaluationCase::default()
    };
    assert!(validate_unordered_vector(&bad_sort, &prof).is_err());

    let bad_other = EvaluationCase {
        id: "sum-bad".to_owned(),
        query: "sum(m)".to_owned(),
        kind: "instant".to_owned(),
        unordered_vector: true,
        ..EvaluationCase::default()
    };
    assert!(validate_unordered_vector(&bad_other, &prof).is_err());
}

// obligation: O63-1
// obligation: D8-9
// obligation: C06-4
#[test]
fn replay_native_promql_evaluation_observations() {
    let root = repo_root();
    let path = root.join("internal/conformance/query/testdata/native-promql-observations.json");
    let reg = Registry::builtin();
    let rep = replay_promql_observations(&path, &reg, false).unwrap();
    eprintln!(
        "native-promql-observations: total={} matched={} mismatched={}",
        rep.total, rep.matched, rep.mismatched
    );
    assert_eq!(rep.provenance, ObservationProvenance::NativeRecorded);
    assert!(rep.total >= 7033);
    if !rep.failures.is_empty() {
        for f in rep.failures.iter().take(10) {
            eprintln!(
                "  MISMATCH [{}] {}: {} -> {:?}",
                f.profile, f.case_id, f.query, f.mismatches
            );
        }
    }
    assert_eq!(
        rep.mismatched, 0,
        "native-promql-observations had {} mismatches",
        rep.mismatched
    );
}

// obligation: O63-1
// obligation: O71-1
// obligation: D8-9
#[test]
fn replay_native_promql_wave6_annotation_and_nan_observations() {
    let root = repo_root();
    let path = root.join(
        "internal/conformance/query/testdata/native-promql-wave6-annotation-observations.json",
    );
    let reg = Registry::builtin();
    let rep = replay_promql_observations(&path, &reg, true).unwrap();
    eprintln!(
        "native-promql-wave6-annotation-observations: total={} matched={} mismatched={}",
        rep.total, rep.matched, rep.mismatched
    );
    assert_eq!(rep.provenance, ObservationProvenance::NativeRecorded);
    assert!(rep.total >= 1440);
    if !rep.failures.is_empty() {
        for f in rep.failures.iter().take(10) {
            eprintln!(
                "  MISMATCH [{}] {}: {} -> {:?}",
                f.profile, f.case_id, f.query, f.mismatches
            );
        }
    }
    assert_eq!(
        rep.mismatched, 0,
        "native-promql-wave6-annotation-observations had {} mismatches",
        rep.mismatched
    );
}

// obligation: O63-1
// obligation: D8-9
#[test]
fn replay_native_promql_wave6_regex_utf8_observations() {
    let root = repo_root();
    let path = root
        .join("internal/conformance/query/testdata/native-promql-wave6-regex-observations.json");
    let reg = Registry::builtin();
    let rep = replay_promql_observations(&path, &reg, false).unwrap();
    eprintln!(
        "native-promql-wave6-regex-observations: total={} matched={} mismatched={}",
        rep.total, rep.matched, rep.mismatched
    );
    assert!(rep.total >= 34);
    if !rep.failures.is_empty() {
        for f in &rep.failures {
            eprintln!(
                "  MISMATCH [{}] {}: {} -> {:?}",
                f.profile, f.case_id, f.query, f.mismatches
            );
        }
    }
    assert_eq!(
        rep.mismatched, 0,
        "native-promql-wave6-regex-observations had {} mismatches",
        rep.mismatched
    );
}

// obligation: O63-1
// obligation: D8-1
#[test]
fn replay_native_promql_syntax_ranges() {
    let root = repo_root();
    let path = root.join("internal/conformance/query/testdata/native-promql-syntax-ranges.json");
    let reg = Registry::builtin();
    let rep = replay_promql_syntax_ranges(&path, &reg).unwrap();
    eprintln!(
        "native-promql-syntax-ranges: total={} matched={} mismatched={}",
        rep.total, rep.matched, rep.mismatched
    );
    assert!(rep.total >= 498);
    // On Prometheus 3.1.0, standalone Go-level parser.ParseExpr defaults to Legacy label validation
    // while Prometheus 3.1.0 HTTP (and `cases/release-grammar-syntax.json`) accepts UTF-8 grouping
    // labels (`accepted: true`). Every genuinely rejected row (including `dialect-repeat-nested`)
    // MUST be rejected with exact start/end byte range!
    let http_utf8_accepted =
        ["release-grammar-syntax|promql-prometheus-3.1.0/grammar/grouping_label/interaction"];
    let unexpected: Vec<_> = rep
        .failures
        .iter()
        .filter(|f| !http_utf8_accepted.contains(&f.case_id.as_str()))
        .collect();
    if !unexpected.is_empty() {
        for f in unexpected.iter().take(10) {
            eprintln!(
                "  MISMATCH [{}] {}: {} -> {:?}",
                f.profile, f.case_id, f.query, f.mismatches
            );
        }
    }
    assert!(
        unexpected.is_empty(),
        "native-promql-syntax-ranges had {} unexpected mismatches: {:?}",
        unexpected.len(),
        unexpected
    );
    assert!(
        rep.matched >= 497,
        "expected >= 497 matched syntax-range rows, got {}",
        rep.matched
    );
}

// obligation: O29-1
// obligation: O63-1
#[test]
fn replay_native_configuration_observations() {
    let root = repo_root();
    let cases = root.join("conformance/query/cases/release-configuration.json");
    let obs =
        root.join("internal/conformance/query/testdata/native-configuration-observations.json");
    let rep = replay_configuration_observations(&cases, &obs).unwrap();
    eprintln!(
        "native-configuration-observations: total={} matched={} mismatched={}",
        rep.total, rep.matched, rep.mismatched
    );
    assert!(rep.total >= 180);
    if !rep.failures.is_empty() {
        for f in rep.failures.iter().take(10) {
            eprintln!(
                "  MISMATCH [{}] {} -> {:?}",
                f.profile, f.case_id, f.mismatches
            );
        }
    }
    assert_eq!(
        rep.mismatched, 0,
        "native-configuration-observations had {} mismatches",
        rep.mismatched
    );
}

// obligation: O63-1
// obligation: D8-9
#[test]
fn replay_native_logql_metric_observations() {
    let root = repo_root();
    let path = root.join("internal/conformance/query/testdata/native-metric-observations.json");
    let reg = Registry::builtin();
    let rep = replay_logql_observations(&path, &reg).unwrap();
    eprintln!(
        "native-metric-observations (LogQL): total={} matched={} mismatched={}",
        rep.total, rep.matched, rep.mismatched
    );
    assert!(rep.total >= 1704);
    if !rep.failures.is_empty() {
        for f in rep.failures.iter().take(10) {
            eprintln!(
                "  MISMATCH {}: {} -> {:?}",
                f.case_id, f.query, f.mismatches
            );
        }
    }
    assert_eq!(
        rep.mismatched, 0,
        "native-metric-observations had {} mismatches",
        rep.mismatched
    );
}

// obligation: O63-1
// obligation: D8-9
#[test]
fn replay_native_logql_rate_counter_observations() {
    let root = repo_root();
    let path = root
        .join("internal/conformance/query/testdata/native-logql-rate-counter-observations.json");
    let reg = Registry::builtin();
    let rep = replay_logql_observations(&path, &reg).unwrap();
    eprintln!(
        "native-logql-rate-counter-observations: total={} matched={} mismatched={}",
        rep.total, rep.matched, rep.mismatched
    );
    assert!(rep.total >= 1432);
    if !rep.failures.is_empty() {
        for f in rep.failures.iter().take(10) {
            eprintln!(
                "  MISMATCH {}: {} -> {:?}",
                f.case_id, f.query, f.mismatches
            );
        }
    }
    assert_eq!(
        rep.mismatched, 0,
        "native-logql-rate-counter-observations had {} mismatches",
        rep.mismatched
    );
}

// obligation: O63-1
// obligation: D8-9
#[test]
fn replay_native_logql_wave2_observations() {
    let root = repo_root();
    let path =
        root.join("internal/conformance/query/testdata/native-logql-wave2-observations.json");
    let reg = Registry::builtin();
    let rep = replay_logql_observations(&path, &reg).unwrap();
    eprintln!(
        "native-logql-wave2-observations: total={} matched={} mismatched={}",
        rep.total, rep.matched, rep.mismatched
    );
    assert!(rep.total >= 555);
    if !rep.failures.is_empty() {
        for f in rep.failures.iter().take(10) {
            eprintln!(
                "  MISMATCH {}: {} -> {:?}",
                f.case_id, f.query, f.mismatches
            );
        }
    }
    assert_eq!(
        rep.mismatched, 0,
        "native-logql-wave2-observations had {} mismatches",
        rep.mismatched
    );
}

// obligation: O63-1
#[test]
fn replay_native_logql_template_zone_observations() {
    let root = repo_root();
    let cases = root.join("conformance/query/cases/logql-templates.json");
    let obs = root
        .join("internal/conformance/query/testdata/native-logql-template-zone-observations.json");
    let rep = replay_logql_template_zone_observations(&cases, &obs).unwrap();
    eprintln!(
        "native-logql-template-zone-observations: total={} matched={} mismatched={}",
        rep.total, rep.matched, rep.mismatched
    );
    assert_eq!(rep.total, 22);
    for f in &rep.failures {
        eprintln!(
            "  MISMATCH {}: {} -> {:?}",
            f.case_id, f.query, f.mismatches
        );
    }
    assert_eq!(
        rep.mismatched, 0,
        "native-logql-template-zone-observations had {} mismatches: {:?}",
        rep.mismatched, rep.failures
    );
    assert_eq!(
        rep.matched, 22,
        "expected 22/22 matched template-zone rows, got {}",
        rep.matched
    );
}

// obligation: O63-1
// obligation: O6-2
// obligation: D8-9
#[test]
fn replay_content_locked_promql_extended_histogram_observations() {
    let root = repo_root();
    let qdir = root.join("conformance/query");
    let lock: SourceLock = read_json(qdir.join("source-lock.json")).unwrap();
    let reg = Registry::builtin();
    let rep = replay_promql_extended_histogram_observations(
        &lock,
        qdir.join("cases/promql-extended-histograms.json"),
        qdir.join("evidence/native-promql-extended-histogram-observations.json"),
        &reg,
    )
    .unwrap();
    eprintln!(
        "evidence/native-promql-extended-histogram-observations: total={} matched={} mismatched={}",
        rep.total, rep.matched, rep.mismatched
    );
    assert_eq!(rep.provenance, ObservationProvenance::NativeRecorded);
    assert!(rep.total >= 2860);
    for f in rep.failures.iter().take(10) {
        eprintln!(
            "  MISMATCH [{}] {}: {} -> {:?}",
            f.profile, f.case_id, f.query, f.mismatches
        );
    }
    assert_eq!(
        rep.mismatched, 0,
        "extended-histogram evidence had {} mismatches",
        rep.mismatched
    );
}

// obligation: O63-1
// obligation: O22-1
// obligation: D8-9
#[test]
fn replay_content_locked_logql_interval_observations() {
    let root = repo_root();
    let qdir = root.join("conformance/query");
    let lock: SourceLock = read_json(qdir.join("source-lock.json")).unwrap();
    let reg = Registry::builtin();
    let rep = replay_logql_interval_observations(
        &lock,
        qdir.join("cases/logql-interval-multiplicity.json"),
        qdir.join("evidence/native-logql-interval-observations.json"),
        &reg,
    )
    .unwrap();
    eprintln!(
        "evidence/native-logql-interval-observations: total={} matched={} mismatched={}",
        rep.total, rep.matched, rep.mismatched
    );
    assert_eq!(rep.provenance, ObservationProvenance::NativeRecorded);
    assert!(rep.total >= 970);
    for f in rep.failures.iter().take(10) {
        eprintln!(
            "  MISMATCH [{}] {}: {} -> {:?}",
            f.profile, f.case_id, f.query, f.mismatches
        );
    }
    assert_eq!(
        rep.mismatched, 0,
        "logql-interval evidence had {} mismatches",
        rep.mismatched
    );
}

// obligation: O63-1
// obligation: D8-4
#[test]
fn replay_content_locked_logql_shard_gating_observations() {
    let root = repo_root();
    let qdir = root.join("conformance/query");
    let lock: SourceLock = read_json(qdir.join("source-lock.json")).unwrap();
    let rep = replay_logql_shard_gating_observations(
        &lock,
        qdir.join("cases/logql-shard-replica-probe.json"),
        qdir.join("evidence/native-logql-shard-replica-observations.json"),
    )
    .unwrap();
    eprintln!(
        "evidence/native-logql-shard-replica-observations (gating): total={} matched={} mismatched={}",
        rep.total, rep.matched, rep.mismatched
    );
    assert_eq!(rep.provenance, ObservationProvenance::NativeRecorded);
    assert_eq!(rep.total, 200);
    assert_eq!(
        rep.mismatched, 0,
        "shard gating failures: {:?}",
        rep.failures
    );
}

// obligation: O63-1
// obligation: O22-1
// obligation: D8-4
#[test]
fn replay_content_locked_logql_shard_replica_all_sections() {
    let root = repo_root();
    let qdir = root.join("conformance/query");
    let lock: SourceLock = read_json(qdir.join("source-lock.json")).unwrap();
    let reg = Registry::builtin();
    let rep = replay_logql_shard_replica_observations(
        &lock,
        qdir.join("cases/logql-shard-replica-probe.json"),
        qdir.join("evidence/native-logql-shard-replica-observations.json"),
        &reg,
    )
    .unwrap();
    eprintln!(
        "evidence/native-logql-shard-replica-observations (ALL 4 sections): total={} matched={} mismatched={}",
        rep.total, rep.matched, rep.mismatched
    );
    assert_eq!(rep.provenance, ObservationProvenance::NativeRecorded);
    assert_eq!(rep.total, 321);
    assert_eq!(
        rep.mismatched, 0,
        "shard replica full replay failures: {:?}",
        rep.failures
    );
}

// obligation: O63-1
// obligation: C06-4
#[cfg(unix)]
#[test]
fn run_oracle_enforces_identity_verification_and_16mib_output_bound() {
    use std::os::unix::fs::PermissionsExt;

    let root = repo_root();
    let qdir = root.join("conformance/query");
    let lock: SourceLock = read_json(qdir.join("source-lock.json")).unwrap();
    let prof = lock.profiles[0].clone();
    let cfg = std::fs::read(root.join(&prof.configuration_path)).unwrap();

    let tmp = std::env::temp_dir().join(format!("sp-oracle-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();

    // 1. Valid synthetic OCI runtime returning matching profile + revision succeeds.
    let ok_script = tmp.join("fake-oci-ok.sh");
    let ok_body = format!(
        "#!/bin/sh\nif [ \"$1\" = \"rm\" ]; then exit 0; fi\ncat >/dev/null\nprintf '{{\"kind\":\"scalar\",\"type\":\"scalar\",\"values\":[{{\"timestamp\":\"1000\",\"bits\":\"3ff0000000000000\"}}],\"diagnostics\":[],\"oracle\":{{\"profile\":\"{}\",\"revision\":\"{}\",\"version\":\"3.1.0\"}}}}'\n",
        prof.id,
        &prof.commit[..12]
    );
    std::fs::write(&ok_script, ok_body).unwrap();
    std::fs::set_permissions(&ok_script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let res = run_oracle(&OracleRun {
        profile: prof.clone(),
        input: br#"{"expression":"1","time_ns":"1000"}"#.to_vec(),
        configuration: cfg.clone(),
        runtime: ok_script.display().to_string(),
    })
    .expect("valid synthetic OCI oracle must pass identity checks");
    assert_eq!(res.kind, "scalar");
    assert_eq!(
        res.oracle.as_ref().unwrap().image_sha256,
        prof.artifact.as_ref().unwrap().sha256
    );

    // 2. Mismatched upstream revision MUST fail closed.
    let bad_rev = tmp.join("fake-oci-badrev.sh");
    let bad_body = format!(
        "#!/bin/sh\nif [ \"$1\" = \"rm\" ]; then exit 0; fi\ncat >/dev/null\nprintf '{{\"kind\":\"scalar\",\"type\":\"scalar\",\"values\":[],\"diagnostics\":[],\"oracle\":{{\"profile\":\"{}\",\"revision\":\"deadbeef0000\",\"version\":\"3.1.0\"}}}}'\n",
        prof.id
    );
    std::fs::write(&bad_rev, bad_body).unwrap();
    std::fs::set_permissions(&bad_rev, std::fs::Permissions::from_mode(0o755)).unwrap();
    let err = run_oracle(&OracleRun {
        profile: prof.clone(),
        input: br#"{"expression":"1","time_ns":"1000"}"#.to_vec(),
        configuration: cfg.clone(),
        runtime: bad_rev.display().to_string(),
    })
    .unwrap_err();
    assert!(
        err.contains("identity mismatch"),
        "expected identity mismatch error, got {err}"
    );

    // 3. Oversized (>16 MiB) stdout MUST fail closed without OOM.
    let big_script = tmp.join("fake-oci-big.sh");
    std::fs::write(
        &big_script,
        "#!/bin/sh\nif [ \"$1\" = \"rm\" ]; then exit 0; fi\ncat >/dev/null\ndd if=/dev/zero bs=1048576 count=17 2>/dev/null\n",
    )
    .unwrap();
    std::fs::set_permissions(&big_script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let big_err = run_oracle(&OracleRun {
        profile: prof,
        input: br#"{"expression":"1","time_ns":"1000"}"#.to_vec(),
        configuration: cfg,
        runtime: big_script.display().to_string(),
    })
    .unwrap_err();
    assert!(
        big_err.contains("exceeded"),
        "expected 16 MiB bound error, got {big_err}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
