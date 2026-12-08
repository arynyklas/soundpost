// Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0
//! Black-box integration tests of `xtask` Phase 1 and Phase 2 qualification evidence rules
//! (`xtask/src/qualification.rs`, Task 2.23 Step 7).

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

const HEADER: &str = "| ID | source | statement | evidence kind | owning task | tests |\n|---|---|---|---|---|---|\n";
const DISCREPANCY_HEADER: &str = "| ID | observation | spec text | ruling | obligation | regression test |\n|---|---|---|---|---|---|\n";
const SPEC: &str =
    "# Spec\n## 6. Wire admission\nLine three says an ACK waits for durable commit.\n";

struct QualTree {
    dir: PathBuf,
}

impl QualTree {
    fn new(name: &str) -> QualTree {
        QualTree::new_for_phase(name, "1.9, 2.23", 2, "P5")
    }

    fn new_for_phase(name: &str, landed: &str, current_phase: u8, future_phase: &str) -> QualTree {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "xtask-qual-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        let tree = QualTree { dir };
        tree.write(
            "docs/obligations/README.md",
            &format!(
                "# Obligations\n\nLanded tasks: {landed}\nCurrent phase: {current_phase}\n\n| alias | path |\n|---|---|\n| `spec` | `docs/spec.md` |\n"
            ),
        );
        tree.write("docs/spec.md", SPEC);
        tree.write("docs/obligations/discrepancies.md", DISCREPANCY_HEADER);
        tree.write(
            "docs/obligations/suites.md",
            "| suite | evidence kind | owning crate | seeds | campaign |\n|---|---|---|---|---|\n\n| suite | test |\n|---|---|\n",
        );
        for (file, id) in [
            ("requirements", "R01-1"),
            ("design", "D6-1"),
            ("contracts", "C01-1"),
            ("protocol", "P-ingest-1"),
        ] {
            tree.write(
                &format!("docs/obligations/{file}.md"),
                &format!(
                    "{HEADER}| {id} | spec#§6 | a statement | inventory | {future_phase} | — |\n"
                ),
            );
        }
        tree.write(
            "docs/obligations/decisions.md",
            &format!(
                "{HEADER}| O1-1 | decision:D1 | a statement | inventory | {future_phase} | — |\n"
            ),
        );
        tree.write(
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/*\"]\n",
        );
        tree.write(
            "crates/x/Cargo.toml",
            "[package]\nname = \"x\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
        );
        tree.write("crates/x/src/lib.rs", "");
        // Initialize git repo and ignore target/ and qualification/evidence/ so writing evidence
        // files after computing the digest keeps the source digest stable (just like obligations.rs).
        let out = Command::new("git")
            .arg("-C")
            .arg(&tree.dir)
            .args(["init", "-q"])
            .output()
            .expect("git init");
        assert!(out.status.success(), "git init failed");
        tree.write(".gitignore", "target/\nqualification/evidence/\n");
        tree
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.dir.join(rel);
        fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
        fs::write(path, text).expect("write file");
    }

    fn register_qual_tests(&self, rows: &[(&str, &str, &str)]) {
        let mut infra = String::from(HEADER);
        let mut tests_rs = String::new();
        for (id, task, fn_name) in rows {
            infra.push_str(&format!(
                "| {id} | spec#§6 | qualification statement | qualification | {task} | crates/x/tests/ev.rs::{fn_name} |\n"
            ));
            tests_rs.push_str(&format!(
                "// obligation: {id} kind=qualification\n#[test]\nfn {fn_name}() {{}}\n\n"
            ));
        }
        self.write("docs/obligations/infrastructure.md", &infra);
        self.write("crates/x/tests/ev.rs", &tests_rs);
    }

    fn digest(&self) -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["source-digest", "--root"])
            .arg(&self.dir)
            .output()
            .expect("source-digest");
        assert!(
            out.status.success(),
            "source-digest failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .expect("utf8")
            .trim()
            .to_owned()
    }

    fn put_evidence(&self, phase_dir: &str, fn_name: &str, tools_json: &str, records_json: &str) {
        self.write(
            &format!("qualification/evidence/{phase_dir}/{fn_name}.json"),
            &format!("{{\"version\": 1, \"tools\": {tools_json}, \"records\": [{records_json}]}}"),
        );
    }

    fn run_gate(&self, phase: u8) -> Output {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args([
                "obligations",
                "run",
                "--phase",
                &phase.to_string(),
                "--root",
            ])
            .arg(&self.dir)
            .output()
            .expect("run xtask")
    }
}

impl Drop for QualTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn combined(out: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn phase2_qualification_rules_pass_at_exact_boundaries_alongside_phase1() {
    let tree = QualTree::new("all-pass");
    tree.register_qual_tests(&[
        ("I-camp-1", "1.9", "p1_campaign"),
        ("I-g2-1", "2.23", "p2_inv"),
        ("I-g2-2", "2.23", "p2_tick"),
        ("I-g2-3", "2.23", "p2_failover"),
        ("I-g2-4", "2.23", "p2_perf"),
        ("I-g2-5", "2.23", "p2_erasure"),
        ("I-g2-6", "2.23", "p2_items"),
    ]);
    let digest = tree.digest();
    let tools = "{\"rustc\": \"1.100.1\"}";
    let full_tools = "{\"rustc\": \"1.100.1\", \"storage_identity\": {\"n1\": \"ext4-vda\", \"n2\": \"ext4-vda\", \"n3\": \"ext4-vda\"}, \"nic_cap\": \"10000 Mbps\"}";

    // Phase 1 evidence stays in phase1/ (non-regression).
    tree.put_evidence(
        "phase1",
        "p1_campaign",
        tools,
        &format!(
            "{{\"id\": \"c1\", \"kind\": \"campaign\", \"verdict\": \"PASS\", \"digest\": \"{digest}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {{\"seeds\": 1000, \"failures\": 0}}}}"
        ),
    );
    // Phase 2 evidence lives in phase2/.
    tree.put_evidence(
        "phase2",
        "p2_inv",
        tools,
        &format!(
            "{{\"id\": \"inv\", \"kind\": \"inventory_p2\", \"verdict\": \"PASS\", \"digest\": \"{digest}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {{\"families\": 58, \"tests\": 871, \"unmapped\": 0, \"open_gaps\": 0}}}}"
        ),
    );
    tree.put_evidence(
        "phase2",
        "p2_tick",
        tools,
        &format!(
            "{{\"id\": \"tick\", \"kind\": \"tick_lag\", \"verdict\": \"PASS\", \"digest\": \"{digest}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {{\"groups\": 65, \"proposers\": 200, \"duration_seconds\": 600, \"p99_tick_lag_pct_of_election\": 19, \"unexplained_leader_changes\": 0}}}}"
        ),
    );
    tree.put_evidence(
        "phase2",
        "p2_failover",
        tools,
        &format!(
            "{{\"id\": \"fo\", \"kind\": \"dist_failover\", \"verdict\": \"PASS\", \"digest\": \"{digest}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {{\"healthy_p95_ack_us\": 499999, \"resume_ms\": 30000, \"acked\": 1, \"missing_acks\": 0, \"receipt_mismatches\": 0, \"dir_loss_missing_acks\": 0, \"reboot_cycles\": 3, \"reboot_missing_acks\": 0}}}}"
        ),
    );
    tree.put_evidence(
        "phase2",
        "p2_perf",
        tools,
        &format!(
            "{{\"id\": \"pf\", \"kind\": \"dist_perf\", \"verdict\": \"PASS\", \"digest\": \"{digest}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {{\"fsyncs_per_sec\": 1, \"healthy_p95_ack_us\": 499999, \"ctl_ratio_x1000\": 1250, \"storage_ratio_x1000\": 1250, \"ctl_open_to_ready_ms\": 1000, \"snapshot_bytes\": 1}}}}"
        ),
    );
    tree.put_evidence(
        "phase2",
        "p2_erasure",
        tools,
        &format!(
            "{{\"id\": \"er\", \"kind\": \"dist_erasure\", \"verdict\": \"PASS\", \"digest\": \"{digest}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {{\"voters\": 3, \"raw_canary_hits\": 0, \"format_canary_hits\": 0, \"offline_blocked_receipt\": 1, \"logical_deny_blocked\": 0}}}}"
        ),
    );
    tree.put_evidence(
        "phase2",
        "p2_items",
        full_tools,
        &format!(
            "{{\"id\": \"it\", \"kind\": \"dist_items\", \"verdict\": \"PASS\", \"digest\": \"{digest}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {{\"items_passed\": 13, \"items_failed\": 0}}}}"
        ),
    );

    let out_p1 = tree.run_gate(1);
    assert!(
        out_p1.status.success(),
        "phase 1 gate must remain green (non-regression):\n{}",
        combined(&out_p1)
    );

    let out = tree.run_gate(2);
    assert!(
        out.status.success(),
        "phase 2 gate must PASS when all phase1 + phase2 evidence meets boundaries:\n{}",
        combined(&out)
    );
}

#[test]
fn phase2_qualification_rules_reject_every_boundary_violation_and_duplicates() {
    let cases: &[(&str, &str, &str, &str)] = &[
        (
            "inventory_p2_open_gap",
            "{\"rustc\": \"1.100.1\"}",
            "{\"id\": \"r\", \"kind\": \"inventory_p2\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"families\": 58, \"tests\": 871, \"unmapped\": 0, \"open_gaps\": 1}}",
            "open_gaps is 1",
        ),
        (
            "tick_lag_at_20pct",
            "{\"rustc\": \"1.100.1\"}",
            "{\"id\": \"r\", \"kind\": \"tick_lag\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"groups\": 65, \"proposers\": 200, \"duration_seconds\": 600, \"p99_tick_lag_pct_of_election\": 20, \"unexplained_leader_changes\": 0}}",
            "at or above the ceiling 20",
        ),
        (
            "dist_failover_slow_resume",
            "{\"rustc\": \"1.100.1\"}",
            "{\"id\": \"r\", \"kind\": \"dist_failover\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"healthy_p95_ack_us\": 10000, \"resume_ms\": 30001, \"acked\": 10, \"missing_acks\": 0, \"receipt_mismatches\": 0, \"dir_loss_missing_acks\": 0, \"reboot_cycles\": 3, \"reboot_missing_acks\": 0}}",
            "at or above the ceiling 30001",
        ),
        (
            "dist_perf_high_ratio",
            "{\"rustc\": \"1.100.1\"}",
            "{\"id\": \"r\", \"kind\": \"dist_perf\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"fsyncs_per_sec\": 50, \"healthy_p95_ack_us\": 10000, \"ctl_ratio_x1000\": 1251, \"storage_ratio_x1000\": 1000, \"ctl_open_to_ready_ms\": 200, \"snapshot_bytes\": 1024}}",
            "at or above the ceiling 1251",
        ),
        (
            "dist_perf_slow_open_to_ready",
            "{\"rustc\": \"1.100.1\"}",
            "{\"id\": \"r\", \"kind\": \"dist_perf\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"fsyncs_per_sec\": 50, \"healthy_p95_ack_us\": 10000, \"ctl_ratio_x1000\": 1000, \"storage_ratio_x1000\": 1000, \"ctl_open_to_ready_ms\": 1001, \"snapshot_bytes\": 1024}}",
            "at or above the ceiling 1001",
        ),
        (
            "dist_erasure_canary_hit",
            "{\"rustc\": \"1.100.1\"}",
            "{\"id\": \"r\", \"kind\": \"dist_erasure\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"voters\": 3, \"raw_canary_hits\": 1, \"format_canary_hits\": 0, \"offline_blocked_receipt\": 1, \"logical_deny_blocked\": 0}}",
            "raw_canary_hits is 1",
        ),
        (
            "dist_items_missing_storage_identity",
            "{\"rustc\": \"1.100.1\", \"nic_cap\": \"10000 Mbps\"}",
            "{\"id\": \"r\", \"kind\": \"dist_items\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"items_passed\": 13, \"items_failed\": 0}}",
            "storage_identity",
        ),
        (
            "dist_items_missing_nic_cap",
            "{\"rustc\": \"1.100.1\", \"storage_identity\": \"ext4-virtio\"}",
            "{\"id\": \"r\", \"kind\": \"dist_items\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"items_passed\": 13, \"items_failed\": 0}}",
            "nic_cap",
        ),
        (
            "dist_items_only_12_passed",
            "{\"rustc\": \"1.100.1\", \"storage_identity\": \"ext4-virtio\", \"nic_cap\": \"10000 Mbps\"}",
            "{\"id\": \"r\", \"kind\": \"dist_items\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"items_passed\": 12, \"items_failed\": 0}}",
            "below the budget 13",
        ),
        (
            "dist_items_empty_storage_map_value",
            "{\"rustc\": \"1.100.1\", \"storage_identity\": {\"n1\": \"ext4\", \"n2\": \"   \"}, \"nic_cap\": \"10000 Mbps\"}",
            "{\"id\": \"r\", \"kind\": \"dist_items\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"items_passed\": 13, \"items_failed\": 0}}",
            "storage_identity",
        ),
        (
            "tick_lag_too_few_groups",
            "{\"rustc\": \"1.100.1\"}",
            "{\"id\": \"r\", \"kind\": \"tick_lag\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"groups\": 64, \"proposers\": 200, \"duration_seconds\": 600, \"p99_tick_lag_pct_of_election\": 5, \"unexplained_leader_changes\": 0}}",
            "below the budget 65",
        ),
        (
            "dist_erasure_missing_offline_block",
            "{\"rustc\": \"1.100.1\"}",
            "{\"id\": \"r\", \"kind\": \"dist_erasure\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"voters\": 3, \"raw_canary_hits\": 0, \"format_canary_hits\": 0, \"offline_blocked_receipt\": 0, \"logical_deny_blocked\": 0}}",
            "below the budget 1",
        ),
    ];

    for (name, tools, rec_tmpl, expected_substr) in cases {
        let tree = QualTree::new(name);
        tree.register_qual_tests(&[("I-g2-5", "2.23", name)]);
        let digest = tree.digest();
        let rec = rec_tmpl.replace("{D}", &digest);
        tree.put_evidence("phase2", name, tools, &rec);
        let out = tree.run_gate(2);
        let text = combined(&out);
        assert!(
            !out.status.success(),
            "case `{name}` MUST fail gate:\n{text}"
        );
        assert!(
            text.contains(expected_substr),
            "case `{name}` expected `{expected_substr}`, got:\n{text}"
        );
    }

    // Duplicate evidence file across phase1/ and phase2/ must fail cleanly.
    let dup_tree = QualTree::new("dup-phase");
    dup_tree.register_qual_tests(&[("I-g2-5", "2.23", "shared_name")]);
    let digest = dup_tree.digest();
    let rec = format!(
        "{{\"id\": \"r\", \"kind\": \"campaign\", \"verdict\": \"PASS\", \"digest\": \"{digest}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {{\"seeds\": 1000, \"failures\": 0}}}}"
    );
    dup_tree.put_evidence("phase1", "shared_name", "{\"rustc\": \"1.100.1\"}", &rec);
    dup_tree.put_evidence("phase2", "shared_name", "{\"rustc\": \"1.100.1\"}", &rec);
    let out = dup_tree.run_gate(2);
    let text = combined(&out);
    assert!(!out.status.success(), "duplicate evidence must fail");
    assert!(
        text.contains("duplicate evidence files"),
        "expected duplicate refusal, got:\n{text}"
    );
}

#[test]
fn phase4_5_6_qualification_gates_pass_at_exact_boundaries_and_respect_phase_scoping() {
    let tree = QualTree::new_for_phase("p456-pass", "4.9, 5.8, 6.5", 6, "P7");
    tree.register_qual_tests(&[
        ("I-g4-1", "4.9", "p4_fuzz"),
        ("I-g4-2", "4.9", "p4_oci"),
        ("I-g4-3", "4.9", "p4_rules_smoke"),
        ("I-g5-1", "5.8", "p5_crash"),
        ("I-g5-2", "5.8", "p5_sandbox"),
        ("I-g5-3", "5.8", "p5_e2e"),
        ("I-g6-1", "6.5", "p6_kernel"),
        ("I-g6-2", "6.5", "p6_mutation"),
    ]);
    let digest = tree.digest();
    let basic_tools = "{\"rustc\": \"1.100.1\"}";
    let oci_tools =
        "{\"rustc\": \"1.100.1\", \"docker\": \"27.5.1\", \"oracle_images\": \"locked-8\"}";
    let kernel_tools = "{\"rustc\": \"1.100.1\", \"linux_6_1\": \"6.1.128\", \"linux_6_6\": \"6.6.74\", \"runc\": \"1.2.4\"}";

    // Commit ONLY Phase 4 evidence first.
    tree.put_evidence(
        "phase4",
        "p4_fuzz",
        basic_tools,
        &format!(
            "{{\"id\": \"df\", \"kind\": \"diff_fuzz_p4\", \"verdict\": \"PASS\", \"digest\": \"{digest}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {{\"crates\": 4, \"cases\": 1000000, \"mismatches\": 0, \"panics\": 0}}}}"
        ),
    );
    tree.put_evidence(
        "phase4",
        "p4_oci",
        oci_tools,
        &format!(
            "{{\"id\": \"oci\", \"kind\": \"oci_conformance\", \"verdict\": \"PASS\", \"digest\": \"{digest}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {{\"profiles\": 3, \"corpus_files\": 19, \"rows_matched\": 4000, \"obligations\": 785, \"mismatches\": 0, \"skips\": 0, \"unrun\": 0}}}}"
        ),
    );
    tree.put_evidence(
        "phase4",
        "p4_rules_smoke",
        basic_tools,
        &format!(
            "{{\"id\": \"qsn\", \"kind\": \"query_smoke_norm\", \"verdict\": \"PASS\", \"digest\": \"{digest}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {{\"normalize_passed\": 30, \"persistence_checks\": 5, \"isolation_checks\": 5, \"normalize_failed\": 0, \"not_satisfied\": 0}}}}, \
             {{\"id\": \"rr\", \"kind\": \"rules_rate\", \"verdict\": \"PASS\", \"digest\": \"{digest}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {{\"evals_per_min\": 100, \"ingest_rec_per_sec\": 100, \"failures\": 0}}}}"
        ),
    );

    let out_p4 = tree.run_gate(4);
    assert!(
        out_p4.status.success(),
        "phase 4 gate must PASS without phase 5/6 evidence:\n{}",
        combined(&out_p4)
    );
    let out_p5_missing = tree.run_gate(5);
    assert!(
        !out_p5_missing.status.success() && combined(&out_p5_missing).contains("not run"),
        "phase 5 gate MUST fail closed with `not run` when phase 5 evidence is absent:\n{}",
        combined(&out_p5_missing)
    );

    // Add Phase 5 evidence.
    tree.put_evidence(
        "phase5",
        "p5_crash",
        basic_tools,
        &format!(
            "{{\"id\": \"cs\", \"kind\": \"crash_sim_p5\", \"verdict\": \"PASS\", \"digest\": \"{digest}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {{\"seeds\": 10000, \"failures\": 0}}}}"
        ),
    );
    tree.put_evidence(
        "phase5",
        "p5_sandbox",
        basic_tools,
        &format!(
            "{{\"id\": \"sc\", \"kind\": \"sandbox_cgroup\", \"verdict\": \"PASS\", \"digest\": \"{digest}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {{\"seccomp_probes\": 11, \"cgroup_checks\": 1, \"escapes\": 0, \"failures\": 0}}}}"
        ),
    );
    tree.put_evidence(
        "phase5",
        "p5_e2e",
        basic_tools,
        &format!(
            "{{\"id\": \"e2e\", \"kind\": \"browser_e2e_p5\", \"verdict\": \"PASS\", \"digest\": \"{digest}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {{\"specs_passed\": 20, \"tests_passed\": 150, \"unruled_failures\": 0}}}}"
        ),
    );

    let out_p5 = tree.run_gate(5);
    assert!(
        out_p5.status.success(),
        "phase 5 gate must PASS without phase 6 evidence:\n{}",
        combined(&out_p5)
    );
    let out_p6_missing = tree.run_gate(6);
    assert!(
        !out_p6_missing.status.success() && combined(&out_p6_missing).contains("not run"),
        "phase 6 gate MUST fail closed with `not run` when phase 6 evidence is absent:\n{}",
        combined(&out_p6_missing)
    );

    // Add Phase 6 evidence.
    tree.put_evidence(
        "phase6",
        "p6_kernel",
        kernel_tools,
        &format!(
            "{{\"id\": \"nk\", \"kind\": \"native_kernel\", \"verdict\": \"PASS\", \"digest\": \"{digest}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {{\"kernels\": 2, \"soak_seconds_per_kernel\": 60, \"cpu_samples\": 1000, \"sched_switches\": 10000, \"runc_checks\": 2, \"max_overhead_bps\": 300, \"loss_events\": 0, \"canary_hits\": 0, \"seccomp_escapes\": 0, \"forbidden_syscalls\": 0}}}}"
        ),
    );
    tree.put_evidence(
        "phase6",
        "p6_mutation",
        basic_tools,
        &format!(
            "{{\"id\": \"mp6\", \"kind\": \"mutation_p6\", \"verdict\": \"PASS\", \"digest\": \"{digest}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {{\"mutants\": 18, \"killed\": 18, \"unexplained_survivors\": 0, \"unclassified_timeouts\": 0, \"hung\": 0}}}}"
        ),
    );

    let out_p6 = tree.run_gate(6);
    assert!(
        out_p6.status.success(),
        "phase 6 gate must PASS when all phase 4–6 evidence meets boundaries:\n{}",
        combined(&out_p6)
    );
}

#[test]
fn phase4_5_6_qualification_gates_reject_boundary_violations_and_cross_phase_duplicates() {
    struct RejectCase {
        phase: u8,
        id: &'static str,
        task: &'static str,
        dir: &'static str,
        name: &'static str,
        tools: &'static str,
        rec_tmpl: &'static str,
        expected_substr: &'static str,
    }

    let cases: &[RejectCase] = &[
        RejectCase {
            phase: 4,
            id: "I-g4-1",
            task: "4.9",
            dir: "phase4",
            name: "df_low_cases",
            tools: "{\"rustc\": \"1.100.1\"}",
            rec_tmpl: "{\"id\": \"r\", \"kind\": \"diff_fuzz_p4\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"crates\": 4, \"cases\": 999999, \"mismatches\": 0, \"panics\": 0}}",
            expected_substr: "below the budget 1000000",
        },
        RejectCase {
            phase: 4,
            id: "I-g4-2",
            task: "4.9",
            dir: "phase4",
            name: "oci_missing_docker",
            tools: "{\"rustc\": \"1.100.1\", \"oracle_images\": \"locked-8\"}",
            rec_tmpl: "{\"id\": \"r\", \"kind\": \"oci_conformance\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"profiles\": 3, \"corpus_files\": 19, \"rows_matched\": 4000, \"obligations\": 785, \"mismatches\": 0, \"skips\": 0, \"unrun\": 0}}",
            expected_substr: "docker",
        },
        RejectCase {
            phase: 4,
            id: "I-g4-3",
            task: "4.9",
            dir: "phase4",
            name: "qsn_not_satisfied",
            tools: "{\"rustc\": \"1.100.1\"}",
            rec_tmpl: "{\"id\": \"r\", \"kind\": \"query_smoke_norm\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"normalize_passed\": 30, \"persistence_checks\": 5, \"isolation_checks\": 5, \"normalize_failed\": 0, \"not_satisfied\": 1}}",
            expected_substr: "not_satisfied is 1",
        },
        RejectCase {
            phase: 4,
            id: "I-g4-3",
            task: "4.9",
            dir: "phase4",
            name: "rules_rate_low",
            tools: "{\"rustc\": \"1.100.1\"}",
            rec_tmpl: "{\"id\": \"r\", \"kind\": \"rules_rate\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"evals_per_min\": 99, \"ingest_rec_per_sec\": 100, \"failures\": 0}}",
            expected_substr: "below the budget 100",
        },
        RejectCase {
            phase: 5,
            id: "I-g5-1",
            task: "5.8",
            dir: "phase5",
            name: "crash_sim_low_seeds",
            tools: "{\"rustc\": \"1.100.1\"}",
            rec_tmpl: "{\"id\": \"r\", \"kind\": \"crash_sim_p5\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"seeds\": 9999, \"failures\": 0}}",
            expected_substr: "below the budget 10000",
        },
        RejectCase {
            phase: 5,
            id: "I-g5-2",
            task: "5.8",
            dir: "phase5",
            name: "sandbox_escape",
            tools: "{\"rustc\": \"1.100.1\"}",
            rec_tmpl: "{\"id\": \"r\", \"kind\": \"sandbox_cgroup\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"seccomp_probes\": 11, \"cgroup_checks\": 1, \"escapes\": 1, \"failures\": 0}}",
            expected_substr: "escapes is 1",
        },
        RejectCase {
            phase: 5,
            id: "I-g5-3",
            task: "5.8",
            dir: "phase5",
            name: "e2e_unruled_fail",
            tools: "{\"rustc\": \"1.100.1\"}",
            rec_tmpl: "{\"id\": \"r\", \"kind\": \"browser_e2e_p5\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"specs_passed\": 20, \"tests_passed\": 150, \"unruled_failures\": 1}}",
            expected_substr: "unruled_failures is 1",
        },
        RejectCase {
            phase: 6,
            id: "I-g6-1",
            task: "6.5",
            dir: "phase6",
            name: "nk_overhead_301",
            tools: "{\"rustc\": \"1.100.1\", \"linux_6_1\": \"6.1\", \"linux_6_6\": \"6.6\", \"runc\": \"1.2\"}",
            rec_tmpl: "{\"id\": \"r\", \"kind\": \"native_kernel\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"kernels\": 2, \"soak_seconds_per_kernel\": 60, \"cpu_samples\": 1000, \"sched_switches\": 10000, \"runc_checks\": 2, \"max_overhead_bps\": 301, \"loss_events\": 0, \"canary_hits\": 0, \"seccomp_escapes\": 0, \"forbidden_syscalls\": 0}}",
            expected_substr: "at or above the ceiling 301",
        },
        RejectCase {
            phase: 6,
            id: "I-g6-2",
            task: "6.5",
            dir: "phase6",
            name: "mutation_survivor",
            tools: "{\"rustc\": \"1.100.1\"}",
            rec_tmpl: "{\"id\": \"r\", \"kind\": \"mutation_p6\", \"verdict\": \"PASS\", \"digest\": \"{D}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {\"mutants\": 18, \"killed\": 18, \"unexplained_survivors\": 1, \"unclassified_timeouts\": 0, \"hung\": 0}}",
            expected_substr: "unexplained_survivors is 1",
        },
    ];

    for c in cases {
        let tree = QualTree::new_for_phase(c.name, c.task, c.phase, "P7");
        tree.register_qual_tests(&[(c.id, c.task, c.name)]);
        let digest = tree.digest();
        let rec = c.rec_tmpl.replace("{D}", &digest);
        tree.put_evidence(c.dir, c.name, c.tools, &rec);
        let out = tree.run_gate(c.phase);
        let text = combined(&out);
        assert!(
            !out.status.success(),
            "case `{}` MUST fail phase {} gate:\n{text}",
            c.name,
            c.phase
        );
        assert!(
            text.contains(c.expected_substr),
            "case `{}` expected `{}`, got:\n{text}",
            c.name,
            c.expected_substr
        );
    }

    // Cross-phase duplicate evidence between phase4/ and phase6/ must fail closed.
    let dup_tree = QualTree::new_for_phase("dup-p4-p6", "6.5", 6, "P7");
    dup_tree.register_qual_tests(&[("I-g6-2", "6.5", "shared_p46")]);
    let digest = dup_tree.digest();
    let rec = format!(
        "{{\"id\": \"r\", \"kind\": \"mutation_p6\", \"verdict\": \"PASS\", \"digest\": \"{digest}\", \"commit\": \"\", \"packages\": [\"x\"], \"counts\": {{\"mutants\": 18, \"killed\": 18, \"unexplained_survivors\": 0, \"unclassified_timeouts\": 0, \"hung\": 0}}}}"
    );
    dup_tree.put_evidence("phase4", "shared_p46", "{\"rustc\": \"1.100.1\"}", &rec);
    dup_tree.put_evidence("phase6", "shared_p46", "{\"rustc\": \"1.100.1\"}", &rec);
    let out = dup_tree.run_gate(6);
    let text = combined(&out);
    assert!(
        !out.status.success() && text.contains("duplicate evidence files"),
        "expected cross-phase duplicate refusal, got:\n{text}"
    );
}
