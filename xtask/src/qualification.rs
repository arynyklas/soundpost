//! The `qualification` evidence runner of the phase gate (Task 1.9, ruling R-36).
//!
//! A qualification test (a drill, a campaign, a mutation or fuzz pass, a latency measurement, the scenario inventory)
//! is not something `cargo test` can run; its evidence is the record a lab run left in
//! `qualification/evidence/phase{1..6}/<test name>.json`, committed beside the code. A row cites a placeholder test whose
//! name is the file's, and this runner judges the file, never a flag in it:
//!
//! ```text
//! { "version": 1, "tools": { "rustc": "1.100.1", ... },
//!   "records": [ { "id": "...", "kind": "campaign", "verdict": "PASS", "digest": "<source digest>",
//!                  "commit": "<git commit>", "packages": ["sp-storage"], "counts": { "seeds": 1000, ... } } ] }
//! ```
//!
//! Every record must have the verdict `PASS`, counts that meet the floors and the zeros its kind demands (a missing
//! count fails), and must be about the tree the gate evaluates: its `digest` is the gate's source digest, or the
//! files that differ between its `commit` and the gated tree lie outside the closure of the record's `packages` (the
//! workspace packages they depend on by path, transitively, and the build inputs of the whole workspace: `Cargo.toml`,
//! `Cargo.lock`, `rust-toolchain.toml`, `.cargo/`, `vendor-rust/`). The files that differ are the ones the source
//! digest covers: the tracked files `git diff --name-only <commit>` lists (staged and unstaged edits, deletions) and the
//! untracked files that no `.gitignore` of the tree ignores, which no `git diff` lists (a gate on a dirty tree is
//! judged the same way as on a committed one, so a new file in a tested crate cannot be credited with the evidence of a
//! commit that never ran it). The closure is computed here from the manifests of the gated tree, never from a list the
//! evidence carries.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::digest::{commit_source_digest, git, untracked_paths};
use crate::models::{Value, parse_json};
use crate::sha256;

/// The directory of Phase 1 evidence files, from the repository root.
pub const EVIDENCE_DIR: &str = "qualification/evidence/phase1";

/// The directory of Phase 2 evidence files, from the repository root.
pub const PHASE2_EVIDENCE_DIR: &str = "qualification/evidence/phase2";

/// The directory of Phase 3 evidence files, from the repository root.
pub const PHASE3_EVIDENCE_DIR: &str = "qualification/evidence/phase3";

/// The directory of Phase 4 evidence files, from the repository root.
pub const PHASE4_EVIDENCE_DIR: &str = "qualification/evidence/phase4";

/// The directory of Phase 5 evidence files, from the repository root.
pub const PHASE5_EVIDENCE_DIR: &str = "qualification/evidence/phase5";

/// The directory of Phase 6 evidence files, from the repository root.
pub const PHASE6_EVIDENCE_DIR: &str = "qualification/evidence/phase6";

/// Directories searched for `<test name>.json` qualification evidence, in phase order.
const EVIDENCE_DIRS: [&str; 6] = [
    EVIDENCE_DIR,
    PHASE2_EVIDENCE_DIR,
    PHASE3_EVIDENCE_DIR,
    PHASE4_EVIDENCE_DIR,
    PHASE5_EVIDENCE_DIR,
    PHASE6_EVIDENCE_DIR,
];

/// Build inputs of every package: a change to one invalidates all evidence.
const WORKSPACE_INPUTS: [&str; 5] = [
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/",
    "vendor-rust/",
];

/// What a kind of record must show: counts that are at least a floor, counts strictly below a ceiling, and counts
/// that are zero.
struct Rule {
    floors: &'static [(&'static str, i64)],
    ceilings: &'static [(&'static str, i64)],
    zeros: &'static [&'static str],
    required_tools: &'static [&'static str],
}

fn rule(kind: &str) -> Option<Rule> {
    Some(match kind {
        // R-37: at least 10^3 seeds per suite on the final tree.
        "campaign" => Rule {
            floors: &[("seeds", 1000)],
            ceilings: &[],
            zeros: &["failures"],
            required_tools: &[],
        },
        "drill" => Rule {
            floors: &[("cycles", 10), ("acked", 1)],
            ceilings: &[],
            zeros: &["missing_acks", "failed_slots", "failed_cycles"],
            required_tools: &[],
        },
        "mutation" => Rule {
            floors: &[("mutants", 1)],
            ceilings: &[],
            zeros: &["unexplained_survivors", "unclassified_timeouts", "hung"],
            required_tools: &[],
        },
        "fuzz" => Rule {
            floors: &[("targets", 6), ("seconds_per_target", 600)],
            ceilings: &[],
            zeros: &["crashes"],
            required_tools: &[],
        },
        "repeat" => Rule {
            floors: &[("runs", 3)],
            ceilings: &[],
            zeros: &["failures"],
            required_tools: &[],
        },
        "sanitizer" => Rule {
            floors: &[("runs", 1), ("tests_passed", 1)],
            ceilings: &[],
            zeros: &["failures", "sanitizer_reports"],
            required_tools: &[],
        },
        // Design §13 single-host gate: p95 durable ACK < 250 ms (250_000 us).
        "latency" => Rule {
            floors: &[
                ("samples", 1000),
                ("p95_us_with_frontier", 1),
                ("p95_us_without_frontier", 1),
            ],
            ceilings: &[
                ("p95_us_with_frontier", 250_000),
                ("p95_us_without_frontier", 250_000),
            ],
            zeros: &[],
            required_tools: &[],
        },
        "inventory" => Rule {
            floors: &[("families", 83)],
            ceilings: &[],
            zeros: &["unmapped"],
            required_tools: &[],
        },
        // Phase 2 Go replica + control inventory (`I-g2-6`, Task 2.2 / 2.23).
        "inventory_p2" => Rule {
            floors: &[("families", 58), ("tests", 871)],
            ceilings: &[],
            zeros: &["unmapped", "open_gaps"],
            required_tools: &[],
        },
        // Phase 2 item (a) (`O103-2`): 200 proposers over 65 groups for >= 600 s, p99 tick lag < 20%.
        "tick_lag" => Rule {
            floors: &[
                ("groups", 65),
                ("proposers", 200),
                ("duration_seconds", 600),
                ("p99_tick_lag_pct_of_election", 0),
            ],
            ceilings: &[("p99_tick_lag_pct_of_election", 20)],
            zeros: &["unexplained_leader_changes"],
            required_tools: &[],
        },
        // Phase 2 items (b)-(h) (`D7.2-3`, `R11-5`, `D16-4`): distributed failover & receipt reconciliation.
        "dist_failover" => Rule {
            floors: &[
                ("acked", 1),
                ("healthy_p95_ack_us", 1),
                ("resume_ms", 0),
                ("reboot_cycles", 3),
            ],
            ceilings: &[("healthy_p95_ack_us", 500_000), ("resume_ms", 30_001)],
            zeros: &[
                "missing_acks",
                "receipt_mismatches",
                "dir_loss_missing_acks",
                "reboot_missing_acks",
            ],
            required_tools: &[],
        },
        // Phase 2 items (i), (j), (k), (m) (`D7.1-30`, `C12-17`): distributed fsyncs, scaling ratios, open-to-ready.
        "dist_perf" => Rule {
            floors: &[
                ("fsyncs_per_sec", 1),
                ("healthy_p95_ack_us", 1),
                ("ctl_ratio_x1000", 1),
                ("storage_ratio_x1000", 1),
                ("ctl_open_to_ready_ms", 0),
                ("snapshot_bytes", 1),
            ],
            ceilings: &[
                ("healthy_p95_ack_us", 500_000),
                ("ctl_ratio_x1000", 1251),
                ("storage_ratio_x1000", 1251),
                ("ctl_open_to_ready_ms", 1001),
            ],
            zeros: &[],
            required_tools: &[],
        },
        // Phase 2 item (n) (`I-g2-5`): multi-voter erasure qualifier.
        "dist_erasure" => Rule {
            floors: &[("voters", 3), ("offline_blocked_receipt", 1)],
            ceilings: &[],
            zeros: &[
                "raw_canary_hits",
                "format_canary_hits",
                "logical_deny_blocked",
            ],
            required_tools: &[],
        },
        // Phase 2 aggregate 13-item qualification check (`I-g2-5`, PR-13 storage identity & NIC cap).
        "dist_items" => Rule {
            floors: &[("items_passed", 13)],
            ceilings: &[],
            zeros: &["items_failed"],
            required_tools: &["storage_identity", "nic_cap"],
        },
        // Phase 3 fuzzing over HTTP, ingest, YAML, and OIDC decoders (`I-g3-1`, Task 3.10).
        "fuzz_p3" => Rule {
            floors: &[("targets", 4), ("seconds_per_target", 60)],
            ceilings: &[],
            zeros: &["crashes"],
            required_tools: &[],
        },
        // Phase 3 differential HTTPS corpus vs frozen Go reference (`I-g3-2`, Task 3.9/3.10).
        "diffref" => Rule {
            floors: &[("cases", 15)],
            ceilings: &[],
            zeros: &["unruled_differences"],
            required_tools: &[],
        },
        // Phase 3 unchanged TypeScript & Python SDK suites against Rust server (`I-g3-3`, Task 3.10).
        "sdk_suite" => Rule {
            floors: &[("suites", 2), ("tests_passed", 1)],
            ceilings: &[],
            zeros: &["failures"],
            required_tools: &[],
        },
        // Phase 3 Chromium Playwright end-to-end flows against Rust server (`I-g3-3`, Task 3.10).
        "browser_e2e" => Rule {
            floors: &[("specs", 1), ("tests_passed", 1)],
            ceilings: &[],
            zeros: &["failures"],
            required_tools: &[],
        },
        // Phase 4 primitive differential fuzzing against pinned Go stdlib (`I-g4-1`, Task 4.9).
        "diff_fuzz_p4" => Rule {
            floors: &[("crates", 4), ("cases", 1_000_000)],
            ceilings: &[],
            zeros: &["mismatches", "panics"],
            required_tools: &[],
        },
        // Phase 4 locked OCI upstream oracle conformance matrix (`I-g4-2`, `O109-11`, Task 4.9).
        "oci_conformance" => Rule {
            floors: &[
                ("profiles", 3),
                ("corpus_files", 19),
                ("rows_matched", 4000),
                ("obligations", 785),
            ],
            ceilings: &[],
            zeros: &["mismatches", "skips", "unrun"],
            required_tools: &["docker", "oracle_images"],
        },
        // Phase 4 query normalization, persistence and isolation smoke checks (`I-g4-3`, `D13-3`, Task 4.9).
        "query_smoke_norm" => Rule {
            floors: &[
                ("normalize_passed", 30),
                ("persistence_checks", 5),
                ("isolation_checks", 5),
            ],
            ceilings: &[],
            zeros: &["normalize_failed", "not_satisfied"],
            required_tools: &[],
        },
        // Phase 4 rule evaluation throughput under sustained ingest (`I-g4-3`, `D13-3`, Task 4.9).
        "rules_rate" => Rule {
            floors: &[("evals_per_min", 100), ("ingest_rec_per_sec", 100)],
            ceilings: &[],
            zeros: &["failures"],
            required_tools: &[],
        },
        // Phase 5 simulator crash campaign (`I-g5-1`, Task 5.8).
        "crash_sim_p5" => Rule {
            floors: &[("seeds", 10_000)],
            ceilings: &[],
            zeros: &["failures"],
            required_tools: &[],
        },
        // Phase 5 symbolicate seccomp & cgroup sandbox escape battery (`I-g5-2`, Task 5.8).
        "sandbox_cgroup" => Rule {
            floors: &[("seccomp_probes", 11), ("cgroup_checks", 1)],
            ceilings: &[],
            zeros: &["escapes", "failures"],
            required_tools: &[],
        },
        // Phase 5 full Chromium Playwright console end-to-end suite (`I-g5-3`, Task 5.8).
        "browser_e2e_p5" => Rule {
            floors: &[("specs_passed", 20), ("tests_passed", 150)],
            ceilings: &[],
            zeros: &["unruled_failures"],
            required_tools: &[],
        },
        // Phase 6 real-kernel Linux 6.1 & 6.6 native profiler acceptance (`I-g6-1`, `O52-1`, `O79-1`, `O98-1`, Task 6.5).
        "native_kernel" => Rule {
            floors: &[
                ("kernels", 2),
                ("soak_seconds_per_kernel", 60),
                ("cpu_samples", 1000),
                ("sched_switches", 10000),
                ("runc_checks", 2),
                ("max_overhead_bps", 0),
            ],
            ceilings: &[("max_overhead_bps", 301)],
            zeros: &[
                "loss_events",
                "canary_hits",
                "seccomp_escapes",
                "forbidden_syscalls",
            ],
            required_tools: &["linux_6_1", "linux_6_6", "runc"],
        },
        // Phase 6 O80-1 mutation testing battery (`I-g6-2`, Task 6.5).
        "mutation_p6" => Rule {
            floors: &[("mutants", 18), ("killed", 18)],
            ceilings: &[],
            zeros: &["unexplained_survivors", "unclassified_timeouts", "hung"],
            required_tools: &[],
        },
        _ => return None,
    })
}

fn value_is_non_empty(val: &Value) -> bool {
    match val {
        Value::Str(s) => !s.trim().is_empty(),
        Value::Rec(map) => !map.is_empty() && map.iter().all(|(_, v)| value_is_non_empty(v)),
        Value::Seq(seq) => !seq.is_empty() && seq.iter().all(value_is_non_empty),
        Value::Int(n) => *n > 0,
        _ => false,
    }
}

fn tool_is_present(tools: &Value, key: &str) -> bool {
    tools.get(key).is_some_and(value_is_non_empty)
}

fn resolve_evidence_path(root: &Path, name: &str) -> Result<String, (&'static str, String)> {
    let mut found = Vec::new();
    for dir in EVIDENCE_DIRS {
        let rel = format!("{dir}/{name}.json");
        if root.join(&rel).is_file() {
            found.push(rel);
        }
    }
    match found.len() {
        0 => Err((
            "not run",
            format!(
                "no evidence file ({}): run the lab pass and commit its record",
                EVIDENCE_DIRS
                    .iter()
                    .map(|d| format!("{d}/{name}.json"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )),
        1 => Ok(found.remove(0)),
        _ => fail(format!(
            "duplicate evidence files for `{name}` across phases: {}",
            found.join(", ")
        )),
    }
}

type Verdict = Result<(), (&'static str, String)>;

fn fail<T>(detail: String) -> Result<T, (&'static str, String)> {
    Err(("fail", detail))
}

/// Judges the evidence file of one qualification test (`name` is the test function) against the gate's `digest`.
pub fn judge(root: &Path, name: &str, digest: &str) -> Verdict {
    let rel = resolve_evidence_path(root, name)?;
    let text = fs::read_to_string(root.join(&rel)).map_err(|e| {
        (
            "not run",
            format!("no evidence file ({rel}: {e}): run the lab pass and commit its record"),
        )
    })?;
    let doc = parse_json(&text).map_err(|e| ("fail", format!("{rel} is not evidence: {e}")))?;
    if doc.get("version").and_then(Value::as_int) != Some(1) {
        return fail(format!("{rel} has another format version"));
    }
    let Some(tools_val @ Value::Rec(tools_map)) = doc.get("tools") else {
        return fail(format!("{rel} records no tool versions"));
    };
    if tools_map.is_empty() {
        return fail(format!("{rel} records no tool versions"));
    }
    let Some(Value::Seq(records)) = doc.get("records") else {
        return fail(format!("{rel} has no records"));
    };
    if records.is_empty() {
        return fail(format!("{rel} has no records"));
    }
    let mut closures: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut commit_digests: BTreeMap<String, String> = BTreeMap::new();
    for record in records {
        let id = record
            .get("id")
            .and_then(Value::as_str)
            .ok_or(("fail", format!("a record of {rel} has no id")))?;
        judge_record(
            root,
            tools_val,
            record,
            digest,
            &mut closures,
            &mut commit_digests,
        )
        .map_err(|(r, detail)| (r, format!("{rel}: record `{id}`: {detail}")))?;
    }
    Ok(())
}

fn judge_record(
    root: &Path,
    tools: &Value,
    record: &Value,
    digest: &str,
    closures: &mut BTreeMap<String, BTreeSet<String>>,
    commit_digests: &mut BTreeMap<String, String>,
) -> Verdict {
    let kind = record
        .get("kind")
        .and_then(Value::as_str)
        .ok_or(("fail", "no kind".to_owned()))?;
    let Some(rule) = rule(kind) else {
        return fail(format!("unknown kind `{kind}`"));
    };
    for key in rule.required_tools {
        if !tool_is_present(tools, key) {
            return fail(format!(
                "kind `{kind}` requires non-empty `{key}` metadata in `tools`"
            ));
        }
    }
    match record.get("verdict").and_then(Value::as_str) {
        Some("PASS") => {}
        other => {
            return fail(format!(
                "the verdict is {}, not PASS",
                other.unwrap_or("absent")
            ));
        }
    }
    let Some(counts) = record.get("counts") else {
        return fail("no counts".to_owned());
    };
    for (key, floor) in rule.floors {
        match counts.get(key).and_then(Value::as_int) {
            Some(n) if n >= *floor => {}
            Some(n) => return fail(format!("{key} is {n}, below the budget {floor}")),
            None => return fail(format!("the count `{key}` is missing")),
        }
    }
    for (key, ceiling) in rule.ceilings {
        match counts.get(key).and_then(Value::as_int) {
            Some(n) if n < *ceiling => {}
            Some(n) => return fail(format!("{key} is {n}, at or above the ceiling {ceiling}")),
            None => return fail(format!("the count `{key}` is missing")),
        }
    }
    for key in rule.zeros {
        match counts.get(key).and_then(Value::as_int) {
            Some(0) => {}
            Some(n) => return fail(format!("{key} is {n}, not 0")),
            None => return fail(format!("the count `{key}` is missing")),
        }
    }
    let recorded = record.get("digest").and_then(Value::as_str).unwrap_or("");
    if !recorded.is_empty() && recorded == digest {
        return Ok(());
    }
    // Another tree: allowed only when the recorded digest matches the recorded commit's source digest and nothing the
    // evidence exercises changed since that commit.
    let Some(commit) = record
        .get("commit")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty())
    else {
        return fail(format!(
            "the digest {recorded} is not the gated tree's {digest} and no commit is recorded"
        ));
    };
    if recorded.is_empty() {
        return fail(format!(
            "the evidence records no source digest for commit {commit}"
        ));
    }
    if !commit_digests.contains_key(commit) {
        let computed = commit_source_digest(root, commit).map_err(|e| {
            (
                "fail",
                format!("cannot compute source digest of commit {commit}: {e}"),
            )
        })?;
        commit_digests.insert(commit.to_owned(), sha256::to_hex(&computed));
    }
    let expected_digest = &commit_digests[commit];
    if recorded != expected_digest {
        return fail(format!(
            "the recorded digest {recorded} does not match the source digest {expected_digest} of commit {commit}"
        ));
    }
    let Some(Value::Seq(packages)) = record.get("packages") else {
        return fail("the evidence is of another tree and names no packages".to_owned());
    };
    let mut names = Vec::new();
    for p in packages {
        let Some(p) = p.as_str() else {
            return fail("a package name is not a string".to_owned());
        };
        names.push(p.to_owned());
    }
    if names.is_empty() {
        return fail("the evidence is of another tree and names no packages".to_owned());
    }
    let key = names.join(",");
    if !closures.contains_key(&key) {
        let closure = closure(root, &names).map_err(|e| ("fail", e))?;
        closures.insert(key.clone(), closure);
    }
    let dirs = &closures[&key];
    // What differs from the commit is what the source digest covers: the tracked files that differ (`git diff` compares
    // the work tree with the commit, staged and unstaged edits alike) and the untracked files no `.gitignore` of the tree
    // ignores, which the digest includes and no `git diff` lists. A new source file in a closure package is a change of
    // what the evidence exercised.
    let diff = git(root, &["diff", "--name-only", "-z", commit, "--"])
        .map_err(|e| ("fail", format!("cannot compare with commit {commit}: {e}")))?;
    let diff_paths: Vec<String> = diff
        .split(|b| *b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect();
    let untracked = untracked_paths(root).map_err(|e| {
        (
            "fail",
            format!("cannot list the untracked files of the gated tree: {e}"),
        )
    })?;
    let changed: Vec<&str> = diff_paths
        .iter()
        .map(String::as_str)
        .chain(untracked.iter().map(String::as_str))
        .filter(|f| {
            dirs.iter().any(|d| f.starts_with(d.as_str()))
                || WORKSPACE_INPUTS
                    .iter()
                    .any(|i| f == i || (i.ends_with('/') && f.starts_with(i)))
        })
        .collect();
    if changed.is_empty() {
        Ok(())
    } else {
        fail(format!(
            "the evidence ran on digest {recorded} (commit {commit}), not the gated tree {digest}, and {} file(s) it exercises changed since, e.g. {}",
            changed.len(),
            changed[0]
        ))
    }
}

/// Resolves `rel` against directory `base` (both relative to the repository root) into a clean `/`-separated relative
/// path without `.` or `..`, rejecting absolute paths and paths that escape the repository root.
fn resolve_rel(base: &str, rel: &str) -> Result<String, String> {
    if rel.starts_with(['/', '\\']) || rel.contains(':') {
        return Err(format!("path dependency `{rel}` escapes the repository"));
    }
    let mut parts: Vec<&str> = base.split('/').filter(|p| !p.is_empty()).collect();
    for seg in rel.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(format!(
                        "path dependency `{rel}` from `{base}` escapes the repository"
                    ));
                }
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return Err(format!(
            "path dependency `{rel}` from `{base}` resolves to the repository root"
        ));
    }
    Ok(parts.join("/"))
}

/// `[workspace.dependencies]` entries of the root `Cargo.toml` that declare a `path`: dependency key -> normalized
/// directory relative to the repository root.
fn workspace_dep_paths(root: &Path) -> Result<BTreeMap<String, String>, String> {
    let manifest_path = root.join("Cargo.toml");
    let text = match fs::read_to_string(&manifest_path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(format!("cannot read Cargo.toml: {e}")),
    };
    let table: toml::Table = text.parse().map_err(|e| format!("Cargo.toml: {e}"))?;
    let mut out = BTreeMap::new();
    if let Some(deps) = table
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        for (dep, spec) in deps {
            if let Some(path) = spec.get("path").and_then(toml::Value::as_str) {
                out.insert(dep.clone(), resolve_rel("", path)?);
            }
        }
    }
    Ok(out)
}

/// The directories (with a trailing `/`) of the packages named and of every package they depend on by path
/// (including external path crates such as `third_party/*` and `[workspace.dependencies]` path entries),
/// transitively, read from the manifests of the gated tree.
fn closure(root: &Path, names: &[String]) -> Result<BTreeSet<String>, String> {
    let ws_deps = workspace_dep_paths(root)?;
    let mut dirs = vec!["xtask".to_owned()];
    let entries =
        fs::read_dir(root.join("crates")).map_err(|e| format!("cannot list crates/: {e}"))?;
    for entry in entries.flatten() {
        if entry.path().join("Cargo.toml").is_file() {
            dirs.push(format!("crates/{}", entry.file_name().to_string_lossy()));
        }
    }
    // workspace package name -> directory relative to root
    let mut packages: BTreeMap<String, String> = BTreeMap::new();
    for dir in dirs {
        let manifest = fs::read_to_string(root.join(&dir).join("Cargo.toml"))
            .map_err(|e| format!("cannot read {dir}/Cargo.toml: {e}"))?;
        let table: toml::Table = manifest
            .parse()
            .map_err(|e| format!("{dir}/Cargo.toml: {e}"))?;
        if let Some(name) = table
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
        {
            packages.insert(name.to_owned(), dir);
        }
    }
    let mut roots: BTreeSet<String> = BTreeSet::new();
    let mut queue: Vec<String> = Vec::with_capacity(names.len());
    for name in names {
        let Some(dir) = packages.get(name) else {
            return Err(format!("package `{name}` is not a workspace package"));
        };
        roots.insert(dir.clone());
        queue.push(dir.clone());
    }
    let mut out = BTreeSet::new();
    while let Some(dir) = queue.pop() {
        if !out.insert(format!("{dir}/")) {
            continue;
        }
        let sections: &[&str] = if roots.contains(&dir) {
            &["dependencies", "dev-dependencies", "build-dependencies"]
        } else {
            &["dependencies", "build-dependencies"]
        };
        let manifest = fs::read_to_string(root.join(&dir).join("Cargo.toml"))
            .map_err(|e| format!("cannot read {dir}/Cargo.toml: {e}"))?;
        let table: toml::Table = manifest
            .parse()
            .map_err(|e| format!("{dir}/Cargo.toml: {e}"))?;
        let mut collect = |t: &toml::Table| -> Result<(), String> {
            for section in sections {
                if let Some(toml::Value::Table(d)) = t.get(*section) {
                    for (dep, spec) in d {
                        if let Some(rel) = spec.get("path").and_then(toml::Value::as_str) {
                            queue.push(resolve_rel(&dir, rel)?);
                        } else if spec.get("workspace").and_then(toml::Value::as_bool) == Some(true)
                            && let Some(ws_dir) = ws_deps.get(dep)
                        {
                            queue.push(ws_dir.clone());
                        }
                    }
                }
            }
            Ok(())
        };
        collect(&table)?;
        if let Some(toml::Value::Table(targets)) = table.get("target") {
            for t in targets.values() {
                if let toml::Value::Table(t) = t {
                    collect(t)?;
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    const DIGEST: &str = "aa";

    struct Tree(PathBuf);

    impl Tree {
        fn new() -> Tree {
            static N: AtomicU32 = AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!(
                "qual-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(dir.join(EVIDENCE_DIR)).unwrap();
            let tree = Tree(dir);
            tree.put(
                "crates/sp-a/Cargo.toml",
                "[package]\nname = \"sp-a\"\n[dependencies]\nsp-b = { path = \"../sp-b\" }\n",
            );
            tree.put("crates/sp-a/src/lib.rs", "// a\n");
            tree.put("crates/sp-b/Cargo.toml", "[package]\nname = \"sp-b\"\n");
            tree.put("crates/sp-b/src/lib.rs", "// b\n");
            tree.put("crates/sp-c/Cargo.toml", "[package]\nname = \"sp-c\"\n");
            tree.put("crates/sp-c/src/lib.rs", "// c\n");
            tree.put("xtask/Cargo.toml", "[package]\nname = \"xtask\"\n");
            tree
        }

        fn put(&self, rel: &str, text: &str) {
            let path = self.0.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }

        fn git(&self, args: &[&str]) -> String {
            let mut all = vec![
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "commit.gpgsign=false",
            ];
            all.extend_from_slice(args);
            String::from_utf8(git(&self.0, &all).unwrap())
                .unwrap()
                .trim()
                .to_owned()
        }

        fn commit(&self) -> String {
            if !self.0.join(".git").exists() {
                self.git(&["init", "-q"]);
            }
            self.git(&["add", "-A"]);
            self.git(&["commit", "-q", "-m", "x"]);
            self.git(&["rev-parse", "HEAD"])
        }

        fn commit_digest(&self, commit: &str) -> String {
            sha256::to_hex(&commit_source_digest(&self.0, commit).unwrap())
        }

        fn evidence(&self, name: &str, record: &str) {
            self.put(
                &format!("{EVIDENCE_DIR}/{name}.json"),
                &format!(
                    "{{\"version\": 1, \"tools\": {{\"rustc\": \"1.100.1\"}}, \"records\": [{record}]}}"
                ),
            );
        }

        fn evidence_p2(&self, name: &str, tools: &str, record: &str) {
            self.put(
                &format!("{PHASE2_EVIDENCE_DIR}/{name}.json"),
                &format!("{{\"version\": 1, \"tools\": {tools}, \"records\": [{record}]}}"),
            );
        }

        fn evidence_p3(&self, name: &str, tools: &str, record: &str) {
            self.put(
                &format!("{PHASE3_EVIDENCE_DIR}/{name}.json"),
                &format!("{{\"version\": 1, \"tools\": {tools}, \"records\": [{record}]}}"),
            );
        }

        fn evidence_in(&self, dir: &str, name: &str, tools: &str, record: &str) {
            self.put(
                &format!("{dir}/{name}.json"),
                &format!("{{\"version\": 1, \"tools\": {tools}, \"records\": [{record}]}}"),
            );
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn campaign(seeds: i64, verdict: &str, digest: &str, commit: &str, packages: &str) -> String {
        format!(
            "{{\"id\": \"s\", \"kind\": \"campaign\", \"verdict\": \"{verdict}\", \"digest\": \"{digest}\", \"commit\": \"{commit}\", \"packages\": [{packages}], \"counts\": {{\"seeds\": {seeds}, \"failures\": 0}}}}"
        )
    }

    fn err(v: Verdict) -> String {
        v.expect_err("must fail").1
    }

    // obligation: I-camp-8
    #[test]
    fn a_missing_evidence_file_is_not_run() {
        let tree = Tree::new();
        let (result, detail) = judge(&tree.0, "nothing", DIGEST).expect_err("no file");
        assert_eq!(result, "not run");
        assert!(detail.contains("no evidence file"), "{detail}");
    }

    // obligation: I-camp-8
    #[test]
    fn a_fail_verdict_or_a_failure_count_fails() {
        let tree = Tree::new();
        tree.evidence("v", &campaign(5000, "FAIL", DIGEST, "", ""));
        assert!(err(judge(&tree.0, "v", DIGEST)).contains("not PASS"));
        tree.evidence(
            "z",
            &campaign(5000, "PASS", DIGEST, "", "").replace("\"failures\": 0", "\"failures\": 1"),
        );
        assert!(err(judge(&tree.0, "z", DIGEST)).contains("failures is 1"));
        tree.evidence(
            "m",
            &campaign(5000, "PASS", DIGEST, "", "").replace(", \"failures\": 0", ""),
        );
        assert!(err(judge(&tree.0, "m", DIGEST)).contains("`failures` is missing"));
    }

    // obligation: I-camp-8
    #[test]
    fn a_short_budget_fails() {
        let tree = Tree::new();
        tree.evidence("b", &campaign(999, "PASS", DIGEST, "", ""));
        assert!(err(judge(&tree.0, "b", DIGEST)).contains("seeds is 999, below the budget 1000"));
        tree.evidence("ok", &campaign(1000, "PASS", DIGEST, "", ""));
        judge(&tree.0, "ok", DIGEST).expect("the digest matches and the budget is met");
    }

    // obligation: I-camp-8
    #[test]
    fn another_digest_needs_a_commit_and_nothing_exercised_changed() {
        let tree = Tree::new();
        // Without a commit another tree's evidence proves nothing.
        tree.evidence("n", &campaign(5000, "PASS", "bb", "", "\"sp-a\""));
        assert!(err(judge(&tree.0, "n", DIGEST)).contains("no commit"));

        tree.put("Cargo.lock", "# lock\n");
        let commit = tree.commit();
        let commit_digest = tree.commit_digest(&commit);
        tree.evidence(
            "e",
            &campaign(5000, "PASS", &commit_digest, &commit, "\"sp-a\""),
        );
        // A change outside the closure (a crate sp-a does not depend on, the evidence directory) is allowed.
        tree.put("crates/sp-c/src/lib.rs", "// c changed\n");
        judge(&tree.0, "e", DIGEST).expect("sp-c is outside the closure of sp-a");

        // A change in a dependency of the package invalidates it (the closure is transitive).
        tree.put("crates/sp-b/src/lib.rs", "// b changed\n");
        let detail = err(judge(&tree.0, "e", DIGEST));
        assert!(detail.contains("crates/sp-b/src/lib.rs"), "{detail}");

        // So does a build input of the workspace.
        tree.git(&["checkout", "--", "crates/sp-b/src/lib.rs"]);
        judge(&tree.0, "e", DIGEST).expect("restored");
        tree.put("Cargo.lock", "# changed\n");
        assert!(err(judge(&tree.0, "e", DIGEST)).contains("Cargo.lock"));
    }

    // obligation: I-camp-8
    #[test]
    fn a_change_to_a_storage_source_invalidates_the_evidence_of_a_storage_suite() {
        let tree = Tree::new();
        let commit = tree.commit();
        let commit_digest = tree.commit_digest(&commit);
        tree.evidence(
            "s",
            &campaign(5000, "PASS", &commit_digest, &commit, "\"sp-b\""),
        );
        judge(&tree.0, "s", DIGEST).expect("untouched");
        tree.put("crates/sp-b/src/lib.rs", "// fix\n");
        assert!(err(judge(&tree.0, "s", DIGEST)).contains("crates/sp-b/src/lib.rs"));
    }

    // obligation: I-camp-8
    #[test]
    fn an_untracked_source_file_in_a_tested_crate_invalidates_the_evidence() {
        let tree = Tree::new();
        let commit = tree.commit();
        let commit_digest = tree.commit_digest(&commit);
        tree.evidence(
            "u",
            &campaign(5000, "PASS", &commit_digest, &commit, "\"sp-a\""),
        );
        judge(&tree.0, "u", DIGEST).expect("untouched");

        // A new file that is not in the index changes the source digest, but is in no `git diff` against the commit: the
        // comparison with the commit must see it all the same, in the package and in its dependency (the closure).
        tree.put("crates/sp-b/src/new_module.rs", "// untracked\n");
        let detail = err(judge(&tree.0, "u", DIGEST));
        assert!(detail.contains("crates/sp-b/src/new_module.rs"), "{detail}");
        fs::remove_file(tree.0.join("crates/sp-b/src/new_module.rs")).unwrap();
        judge(&tree.0, "u", DIGEST).expect("removed again");

        // An untracked file outside the closure, and one the tree's own `.gitignore` ignores, change nothing the
        // evidence exercises (the `.gitignore` and the evidence file are untracked files outside every closure too).
        tree.put("crates/sp-c/src/new_module.rs", "// outside the closure\n");
        tree.put(".gitignore", "crates/sp-a/target/\n");
        tree.put("crates/sp-a/target/out.rs", "// ignored\n");
        judge(&tree.0, "u", DIGEST).expect("only files outside the closure, or ignored, are new");
    }

    #[test]
    fn pkg2_closure_follows_external_path_deps_and_workspace_deps() {
        let tree = Tree::new();
        tree.put(
            "Cargo.toml",
            "[workspace]\nmembers = [\"xtask\", \"crates/*\"]\n[workspace.dependencies]\nsp-c = { path = \"crates/sp-c\" }\n",
        );
        tree.put(
            "crates/sp-a/Cargo.toml",
            "[package]\nname = \"sp-a\"\n[dependencies]\nsp-b = { path = \"../sp-b\" }\nsp-c = { workspace = true }\next-dep = { path = \"../../third_party/ext/dep\" }\n",
        );
        tree.put(
            "third_party/ext/dep/Cargo.toml",
            "[package]\nname = \"ext-dep\"\n[dependencies]\next-proto = { path = \"../proto\" }\n",
        );
        tree.put(
            "third_party/ext/proto/Cargo.toml",
            "[package]\nname = \"ext-proto\"\n",
        );
        let dirs = closure(&tree.0, &["sp-a".to_owned()]).expect("closure succeeds");
        for expected in [
            "crates/sp-a/",
            "crates/sp-b/",
            "crates/sp-c/",
            "third_party/ext/dep/",
            "third_party/ext/proto/",
        ] {
            assert!(
                dirs.contains(expected),
                "expected {expected} in closure {dirs:?}"
            );
        }
    }

    #[test]
    fn pkg2_another_digest_must_match_the_recorded_commits_source_digest() {
        let tree = Tree::new();
        let commit = tree.commit();
        // Record claims an arbitrary unrelated digest "deadbeef" while pointing at the current commit.
        tree.evidence(
            "spoof",
            &campaign(5000, "PASS", "deadbeef", &commit, "\"sp-a\""),
        );
        let detail = err(judge(&tree.0, "spoof", DIGEST));
        assert!(
            detail.contains("does not match") || detail.contains("digest"),
            "spoofed digest with current commit must fail: {detail}"
        );
        // Empty digest with a commit must also be refused.
        tree.evidence("empty", &campaign(5000, "PASS", "", &commit, "\"sp-a\""));
        assert!(judge(&tree.0, "empty", DIGEST).is_err());
    }

    #[test]
    fn pkg2_latency_ceilings_reject_over_budget_p95() {
        let tree = Tree::new();
        let latency = |with_f: i64, without_f: i64| {
            format!(
                "{{\"id\": \"lat\", \"kind\": \"latency\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"samples\": 1000, \"p95_us_with_frontier\": {with_f}, \"p95_us_without_frontier\": {without_f}}}}}"
            )
        };
        tree.evidence("ok-lat", &latency(11040, 9540));
        judge(&tree.0, "ok-lat", DIGEST).expect("within ceiling passes");
        tree.evidence("edge-lat", &latency(249_999, 249_999));
        judge(&tree.0, "edge-lat", DIGEST).expect("strictly below 250ms passes");
        tree.evidence("slow-with", &latency(250_000, 9540));
        assert!(
            judge(&tree.0, "slow-with", DIGEST).is_err(),
            "p95_us_with_frontier >= 250ms must fail"
        );
        tree.evidence("slow-without", &latency(11040, 250_000));
        assert!(
            judge(&tree.0, "slow-without", DIGEST).is_err(),
            "p95_us_without_frontier >= 250ms must fail"
        );
    }

    #[test]
    #[cfg(unix)]
    fn pkg2_commit_source_digest_matches_worktree_source_digest() {
        use std::os::unix::fs::PermissionsExt;
        let tree = Tree::new();
        tree.put("scripts/tool.sh", "#!/bin/sh\necho hi\n");
        fs::set_permissions(
            tree.0.join("scripts/tool.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let commit = tree.commit();
        let from_commit = sha256::to_hex(&commit_source_digest(&tree.0, &commit).unwrap());
        let from_worktree = sha256::to_hex(&crate::digest::source_digest(&tree.0).unwrap());
        assert_eq!(from_commit, from_worktree);
    }

    #[test]
    fn pkg2_review_closure_ignores_transitive_dev_deps_and_handles_special_paths() {
        let tree = Tree::new();
        tree.put(
            "crates/sp-a/Cargo.toml",
            "[package]\nname = \"sp-a\"\n[dependencies]\next-dep = { path = \"../../third_party/ext/dep\" }\n",
        );
        // External crate has a dev-dependency pointing to an unvendored path; Cargo never compiles it for sp-a.
        tree.put(
            "third_party/ext/dep/Cargo.toml",
            "[package]\nname = \"ext-dep\"\n[dev-dependencies]\nunvendored = { path = \"../does-not-exist\" }\n",
        );
        tree.put("third_party/ext/dep/src/lib.rs", "// dep\n");
        let dirs = closure(&tree.0, &["sp-a".to_owned()])
            .expect("transitive dev-dependencies must not fail closure");
        assert!(dirs.contains("crates/sp-a/"));
        assert!(dirs.contains("third_party/ext/dep/"));

        // Non-ASCII filename inside closure modified after commit must not be missed due to git C-quoting.
        tree.put("crates/sp-a/src/файл.rs", "// v1\n");
        let commit = tree.commit();
        let commit_digest = tree.commit_digest(&commit);
        tree.evidence(
            "non-ascii",
            &campaign(5000, "PASS", &commit_digest, &commit, "\"sp-a\""),
        );
        judge(&tree.0, "non-ascii", DIGEST).expect("untouched");
        tree.put("crates/sp-a/src/файл.rs", "// v2\n");
        let detail = err(judge(&tree.0, "non-ascii", DIGEST));
        assert!(
            detail.contains("crates/sp-a/src/файл.rs"),
            "expected unquoted path in failure: {detail}"
        );
    }

    #[test]
    fn phase2_evidence_lookup_supports_phase2_dir_and_refuses_duplicate_names() {
        let tree = Tree::new();
        let rec = campaign(1000, "PASS", DIGEST, "", "\"sp-a\"");
        tree.evidence_p2("p2-only", "{\"rustc\": \"1.100.1\"}", &rec);
        judge(&tree.0, "p2-only", DIGEST).expect("phase2 directory resolves cleanly");

        // Duplicate name across phase1 and phase2 MUST be refused, never silently shadowed.
        tree.evidence("dup-name", &rec);
        tree.evidence_p2("dup-name", "{\"rustc\": \"1.100.1\"}", &rec);
        let detail = err(judge(&tree.0, "dup-name", DIGEST));
        assert!(
            detail.contains("duplicate evidence files"),
            "expected duplicate refusal, got: {detail}"
        );
    }

    #[test]
    fn phase2_rules_validate_inventory_tick_lag_failover_perf_erasure_and_items() {
        let tree = Tree::new();
        let basic_tools = "{\"rustc\": \"1.100.1\"}";
        let full_tools = "{\"rustc\": \"1.100.1\", \"storage_identity\": \"ext4-virtio\", \"nic_cap\": \"10000 Mbps\"}";

        // 1. inventory_p2
        let inv = |f: i64, t: i64, u: i64, g: i64| {
            format!(
                "{{\"id\": \"inv\", \"kind\": \"inventory_p2\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"families\": {f}, \"tests\": {t}, \"unmapped\": {u}, \"open_gaps\": {g}}}}}"
            )
        };
        tree.evidence_p2("inv-ok", basic_tools, &inv(58, 871, 0, 0));
        judge(&tree.0, "inv-ok", DIGEST).expect("inventory_p2 exact boundary passes");
        tree.evidence_p2("inv-low-f", basic_tools, &inv(57, 871, 0, 0));
        assert!(judge(&tree.0, "inv-low-f", DIGEST).is_err());
        tree.evidence_p2("inv-low-t", basic_tools, &inv(58, 870, 0, 0));
        assert!(judge(&tree.0, "inv-low-t", DIGEST).is_err());
        tree.evidence_p2("inv-gap", basic_tools, &inv(58, 871, 0, 1));
        assert!(judge(&tree.0, "inv-gap", DIGEST).is_err());

        // 2. tick_lag
        let tl = |g: i64, p: i64, dur: i64, pct: i64, ulc: i64| {
            format!(
                "{{\"id\": \"tl\", \"kind\": \"tick_lag\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"groups\": {g}, \"proposers\": {p}, \"duration_seconds\": {dur}, \"p99_tick_lag_pct_of_election\": {pct}, \"unexplained_leader_changes\": {ulc}}}}}"
            )
        };
        tree.evidence_p2("tl-ok", basic_tools, &tl(65, 200, 600, 19, 0));
        judge(&tree.0, "tl-ok", DIGEST).expect("tick_lag boundary passes");
        tree.evidence_p2("tl-high", basic_tools, &tl(65, 200, 600, 20, 0));
        assert!(judge(&tree.0, "tl-high", DIGEST).is_err());
        tree.evidence_p2("tl-short", basic_tools, &tl(65, 200, 599, 5, 0));
        assert!(judge(&tree.0, "tl-short", DIGEST).is_err());
        tree.evidence_p2("tl-ulc", basic_tools, &tl(65, 200, 600, 5, 1));
        assert!(judge(&tree.0, "tl-ulc", DIGEST).is_err());

        // 3. dist_failover
        let df = |p95: i64, res: i64, acked: i64, miss: i64, rc: i64| {
            format!(
                "{{\"id\": \"df\", \"kind\": \"dist_failover\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"healthy_p95_ack_us\": {p95}, \"resume_ms\": {res}, \"acked\": {acked}, \"missing_acks\": {miss}, \"receipt_mismatches\": 0, \"dir_loss_missing_acks\": 0, \"reboot_cycles\": {rc}, \"reboot_missing_acks\": 0}}}}"
            )
        };
        tree.evidence_p2("df-ok", basic_tools, &df(499_999, 30_000, 1, 0, 3));
        judge(&tree.0, "df-ok", DIGEST).expect("dist_failover exact boundary passes");
        tree.evidence_p2("df-p95", basic_tools, &df(500_000, 1000, 10, 0, 3));
        assert!(judge(&tree.0, "df-p95", DIGEST).is_err());
        tree.evidence_p2("df-res", basic_tools, &df(50_000, 30_001, 10, 0, 3));
        assert!(judge(&tree.0, "df-res", DIGEST).is_err());
        tree.evidence_p2("df-miss", basic_tools, &df(50_000, 1000, 10, 1, 3));
        assert!(judge(&tree.0, "df-miss", DIGEST).is_err());
        tree.evidence_p2("df-reb", basic_tools, &df(50_000, 1000, 10, 0, 2));
        assert!(judge(&tree.0, "df-reb", DIGEST).is_err());

        // 4. dist_perf
        let dp = |fsyncs: i64, p95: i64, cr: i64, sr: i64, otr: i64, sb: i64| {
            format!(
                "{{\"id\": \"dp\", \"kind\": \"dist_perf\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"fsyncs_per_sec\": {fsyncs}, \"healthy_p95_ack_us\": {p95}, \"ctl_ratio_x1000\": {cr}, \"storage_ratio_x1000\": {sr}, \"ctl_open_to_ready_ms\": {otr}, \"snapshot_bytes\": {sb}}}}}"
            )
        };
        tree.evidence_p2("dp-ok", basic_tools, &dp(1, 499_999, 1250, 1250, 1000, 1));
        judge(&tree.0, "dp-ok", DIGEST).expect("dist_perf exact boundary passes");
        tree.evidence_p2("dp-cr", basic_tools, &dp(10, 10_000, 1251, 1000, 100, 100));
        assert!(judge(&tree.0, "dp-cr", DIGEST).is_err());
        tree.evidence_p2("dp-sr", basic_tools, &dp(10, 10_000, 1000, 1251, 100, 100));
        assert!(judge(&tree.0, "dp-sr", DIGEST).is_err());
        tree.evidence_p2(
            "dp-otr",
            basic_tools,
            &dp(10, 10_000, 1000, 1000, 1001, 100),
        );
        assert!(judge(&tree.0, "dp-otr", DIGEST).is_err());
        tree.evidence_p2("dp-fs", basic_tools, &dp(0, 10_000, 1000, 1000, 100, 100));
        assert!(judge(&tree.0, "dp-fs", DIGEST).is_err());

        // 5. dist_erasure
        let de = |v: i64, raw: i64, fmt: i64, obr: i64, ldb: i64| {
            format!(
                "{{\"id\": \"de\", \"kind\": \"dist_erasure\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"voters\": {v}, \"raw_canary_hits\": {raw}, \"format_canary_hits\": {fmt}, \"offline_blocked_receipt\": {obr}, \"logical_deny_blocked\": {ldb}}}}}"
            )
        };
        tree.evidence_p2("de-ok", basic_tools, &de(3, 0, 0, 1, 0));
        judge(&tree.0, "de-ok", DIGEST).expect("dist_erasure passes");
        tree.evidence_p2("de-v", basic_tools, &de(2, 0, 0, 1, 0));
        assert!(judge(&tree.0, "de-v", DIGEST).is_err());
        tree.evidence_p2("de-raw", basic_tools, &de(3, 1, 0, 1, 0));
        assert!(judge(&tree.0, "de-raw", DIGEST).is_err());
        tree.evidence_p2("de-fmt", basic_tools, &de(3, 0, 1, 1, 0));
        assert!(judge(&tree.0, "de-fmt", DIGEST).is_err());
        tree.evidence_p2("de-deny", basic_tools, &de(3, 0, 0, 1, 1));
        assert!(judge(&tree.0, "de-deny", DIGEST).is_err());

        // 6. dist_items (including PR-13 storage_identity & nic_cap metadata checks)
        let di = |passed: i64, failed: i64| {
            format!(
                "{{\"id\": \"di\", \"kind\": \"dist_items\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"items_passed\": {passed}, \"items_failed\": {failed}}}}}"
            )
        };
        tree.evidence_p2("di-ok", full_tools, &di(13, 0));
        judge(&tree.0, "di-ok", DIGEST).expect("dist_items with metadata passes");
        tree.evidence_p2("di-no-meta", basic_tools, &di(13, 0));
        let meta_err = err(judge(&tree.0, "di-no-meta", DIGEST));
        assert!(meta_err.contains("storage_identity"), "{meta_err}");
        tree.evidence_p2(
            "di-empty-nic",
            "{\"rustc\": \"1.100.1\", \"storage_identity\": \"ext4\", \"nic_cap\": \"   \"}",
            &di(13, 0),
        );
        let nic_err = err(judge(&tree.0, "di-empty-nic", DIGEST));
        assert!(nic_err.contains("nic_cap"), "{nic_err}");
        tree.evidence_p2("di-short", full_tools, &di(12, 0));
        assert!(judge(&tree.0, "di-short", DIGEST).is_err());
        tree.evidence_p2("di-fail", full_tools, &di(13, 1));
        assert!(judge(&tree.0, "di-fail", DIGEST).is_err());
    }

    #[test]
    fn phase3_evidence_lookup_and_rules_validate_fuzz_diffref_sdk_and_browser_e2e() {
        let tree = Tree::new();
        let tools = "{\"rustc\": \"1.100.1\"}";

        // 1. fuzz_p3
        let fp3 = |targets: i64, secs: i64, crashes: i64| {
            format!(
                "{{\"id\": \"fp3\", \"kind\": \"fuzz_p3\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"targets\": {targets}, \"seconds_per_target\": {secs}, \"crashes\": {crashes}}}}}"
            )
        };
        tree.evidence_p3("fp3-ok", tools, &fp3(4, 60, 0));
        judge(&tree.0, "fp3-ok", DIGEST).expect("fuzz_p3 exact boundary passes");
        tree.evidence_p3("fp3-t", tools, &fp3(3, 60, 0));
        assert!(judge(&tree.0, "fp3-t", DIGEST).is_err());
        tree.evidence_p3("fp3-s", tools, &fp3(4, 59, 0));
        assert!(judge(&tree.0, "fp3-s", DIGEST).is_err());
        tree.evidence_p3("fp3-c", tools, &fp3(4, 60, 1));
        assert!(judge(&tree.0, "fp3-c", DIGEST).is_err());

        // 2. diffref
        let dr = |cases: i64, unruled: i64| {
            format!(
                "{{\"id\": \"dr\", \"kind\": \"diffref\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"cases\": {cases}, \"unruled_differences\": {unruled}}}}}"
            )
        };
        tree.evidence_p3("dr-ok", tools, &dr(15, 0));
        judge(&tree.0, "dr-ok", DIGEST).expect("diffref exact boundary passes");
        tree.evidence_p3("dr-low", tools, &dr(14, 0));
        assert!(judge(&tree.0, "dr-low", DIGEST).is_err());
        tree.evidence_p3("dr-unruled", tools, &dr(15, 1));
        assert!(judge(&tree.0, "dr-unruled", DIGEST).is_err());

        // 3. sdk_suite
        let sdk = |suites: i64, passed: i64, failures: i64| {
            format!(
                "{{\"id\": \"sdk\", \"kind\": \"sdk_suite\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"suites\": {suites}, \"tests_passed\": {passed}, \"failures\": {failures}}}}}"
            )
        };
        tree.evidence_p3("sdk-ok", tools, &sdk(2, 1, 0));
        judge(&tree.0, "sdk-ok", DIGEST).expect("sdk_suite exact boundary passes");
        tree.evidence_p3("sdk-s", tools, &sdk(1, 10, 0));
        assert!(judge(&tree.0, "sdk-s", DIGEST).is_err());
        tree.evidence_p3("sdk-p", tools, &sdk(2, 0, 0));
        assert!(judge(&tree.0, "sdk-p", DIGEST).is_err());
        tree.evidence_p3("sdk-f", tools, &sdk(2, 10, 1));
        assert!(judge(&tree.0, "sdk-f", DIGEST).is_err());

        // 4. browser_e2e
        let e2e = |specs: i64, passed: i64, failures: i64| {
            format!(
                "{{\"id\": \"e2e\", \"kind\": \"browser_e2e\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"specs\": {specs}, \"tests_passed\": {passed}, \"failures\": {failures}}}}}"
            )
        };
        tree.evidence_p3("e2e-ok", tools, &e2e(1, 1, 0));
        judge(&tree.0, "e2e-ok", DIGEST).expect("browser_e2e exact boundary passes");
        tree.evidence_p3("e2e-sp", tools, &e2e(0, 1, 0));
        assert!(judge(&tree.0, "e2e-sp", DIGEST).is_err());
        tree.evidence_p3("e2e-p", tools, &e2e(1, 0, 0));
        assert!(judge(&tree.0, "e2e-p", DIGEST).is_err());
        tree.evidence_p3("e2e-f", tools, &e2e(1, 5, 1));
        assert!(judge(&tree.0, "e2e-f", DIGEST).is_err());

        // 5. Duplicate evidence file across phase2 and phase3 is refused.
        tree.evidence_p2("dup-p2-p3", tools, &dr(15, 0));
        tree.evidence_p3("dup-p2-p3", tools, &dr(15, 0));
        let detail = err(judge(&tree.0, "dup-p2-p3", DIGEST));
        assert!(
            detail.contains("duplicate evidence files"),
            "expected duplicate refusal, got: {detail}"
        );
    }

    #[test]
    fn phase4_rules_validate_diff_fuzz_oci_conformance_smoke_norm_and_rules_rate() {
        let tree = Tree::new();
        let basic_tools = "{\"rustc\": \"1.100.1\"}";
        let oci_tools =
            "{\"rustc\": \"1.100.1\", \"docker\": \"27.5.1\", \"oracle_images\": \"locked-8\"}";

        // 1. diff_fuzz_p4
        let df = |crates: i64, cases: i64, mis: i64, panics: i64| {
            format!(
                "{{\"id\": \"df4\", \"kind\": \"diff_fuzz_p4\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"crates\": {crates}, \"cases\": {cases}, \"mismatches\": {mis}, \"panics\": {panics}}}}}"
            )
        };
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "df4-ok",
            basic_tools,
            &df(4, 1_000_000, 0, 0),
        );
        judge(&tree.0, "df4-ok", DIGEST).expect("diff_fuzz_p4 exact boundary passes");
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "df4-crates",
            basic_tools,
            &df(3, 1_000_000, 0, 0),
        );
        assert!(judge(&tree.0, "df4-crates", DIGEST).is_err());
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "df4-cases",
            basic_tools,
            &df(4, 999_999, 0, 0),
        );
        assert!(judge(&tree.0, "df4-cases", DIGEST).is_err());
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "df4-mis",
            basic_tools,
            &df(4, 1_000_000, 1, 0),
        );
        assert!(judge(&tree.0, "df4-mis", DIGEST).is_err());
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "df4-pan",
            basic_tools,
            &df(4, 1_000_000, 0, 1),
        );
        assert!(judge(&tree.0, "df4-pan", DIGEST).is_err());

        // 2. oci_conformance
        let oci = |prof: i64, files: i64, rows: i64, ob: i64, mis: i64, skips: i64, unrun: i64| {
            format!(
                "{{\"id\": \"oci\", \"kind\": \"oci_conformance\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"profiles\": {prof}, \"corpus_files\": {files}, \"rows_matched\": {rows}, \"obligations\": {ob}, \"mismatches\": {mis}, \"skips\": {skips}, \"unrun\": {unrun}}}}}"
            )
        };
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "oci-ok",
            oci_tools,
            &oci(3, 19, 4000, 785, 0, 0, 0),
        );
        judge(&tree.0, "oci-ok", DIGEST).expect("oci_conformance exact boundary passes");
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "oci-nometa",
            basic_tools,
            &oci(3, 19, 4000, 785, 0, 0, 0),
        );
        assert!(err(judge(&tree.0, "oci-nometa", DIGEST)).contains("docker"));
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "oci-noimg",
            "{\"rustc\": \"1.100.1\", \"docker\": \"27.5\"}",
            &oci(3, 19, 4000, 785, 0, 0, 0),
        );
        assert!(err(judge(&tree.0, "oci-noimg", DIGEST)).contains("oracle_images"));
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "oci-blankimg",
            "{\"rustc\": \"1.100.1\", \"docker\": \"27.5\", \"oracle_images\": \"   \"}",
            &oci(3, 19, 4000, 785, 0, 0, 0),
        );
        assert!(err(judge(&tree.0, "oci-blankimg", DIGEST)).contains("oracle_images"));
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "oci-prof",
            oci_tools,
            &oci(2, 19, 4000, 785, 0, 0, 0),
        );
        assert!(judge(&tree.0, "oci-prof", DIGEST).is_err());
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "oci-files",
            oci_tools,
            &oci(3, 18, 4000, 785, 0, 0, 0),
        );
        assert!(judge(&tree.0, "oci-files", DIGEST).is_err());
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "oci-rows",
            oci_tools,
            &oci(3, 19, 3999, 785, 0, 0, 0),
        );
        assert!(judge(&tree.0, "oci-rows", DIGEST).is_err());
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "oci-ob",
            oci_tools,
            &oci(3, 19, 4000, 784, 0, 0, 0),
        );
        assert!(judge(&tree.0, "oci-ob", DIGEST).is_err());
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "oci-mis",
            oci_tools,
            &oci(3, 19, 4000, 785, 1, 0, 0),
        );
        assert!(judge(&tree.0, "oci-mis", DIGEST).is_err());
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "oci-skip",
            oci_tools,
            &oci(3, 19, 4000, 785, 0, 1, 0),
        );
        assert!(judge(&tree.0, "oci-skip", DIGEST).is_err());
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "oci-unrun",
            oci_tools,
            &oci(3, 19, 4000, 785, 0, 0, 1),
        );
        assert!(judge(&tree.0, "oci-unrun", DIGEST).is_err());

        // 3. query_smoke_norm
        let qsn = |np: i64, pc: i64, ic: i64, nf: i64, ns: i64| {
            format!(
                "{{\"id\": \"qsn\", \"kind\": \"query_smoke_norm\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"normalize_passed\": {np}, \"persistence_checks\": {pc}, \"isolation_checks\": {ic}, \"normalize_failed\": {nf}, \"not_satisfied\": {ns}}}}}"
            )
        };
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "qsn-ok",
            basic_tools,
            &qsn(30, 5, 5, 0, 0),
        );
        judge(&tree.0, "qsn-ok", DIGEST).expect("query_smoke_norm exact boundary passes");
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "qsn-np",
            basic_tools,
            &qsn(29, 5, 5, 0, 0),
        );
        assert!(judge(&tree.0, "qsn-np", DIGEST).is_err());
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "qsn-pc",
            basic_tools,
            &qsn(30, 4, 5, 0, 0),
        );
        assert!(judge(&tree.0, "qsn-pc", DIGEST).is_err());
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "qsn-ic",
            basic_tools,
            &qsn(30, 5, 4, 0, 0),
        );
        assert!(judge(&tree.0, "qsn-ic", DIGEST).is_err());
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "qsn-nf",
            basic_tools,
            &qsn(30, 5, 5, 1, 0),
        );
        assert!(judge(&tree.0, "qsn-nf", DIGEST).is_err());
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "qsn-ns",
            basic_tools,
            &qsn(30, 5, 5, 0, 1),
        );
        assert!(judge(&tree.0, "qsn-ns", DIGEST).is_err());

        // 4. rules_rate
        let rr = |epm: i64, ips: i64, fail: i64| {
            format!(
                "{{\"id\": \"rr\", \"kind\": \"rules_rate\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"evals_per_min\": {epm}, \"ingest_rec_per_sec\": {ips}, \"failures\": {fail}}}}}"
            )
        };
        tree.evidence_in(PHASE4_EVIDENCE_DIR, "rr-ok", basic_tools, &rr(100, 100, 0));
        judge(&tree.0, "rr-ok", DIGEST).expect("rules_rate exact boundary passes");
        tree.evidence_in(PHASE4_EVIDENCE_DIR, "rr-epm", basic_tools, &rr(99, 100, 0));
        assert!(judge(&tree.0, "rr-epm", DIGEST).is_err());
        tree.evidence_in(PHASE4_EVIDENCE_DIR, "rr-ips", basic_tools, &rr(100, 99, 0));
        assert!(judge(&tree.0, "rr-ips", DIGEST).is_err());
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "rr-fail",
            basic_tools,
            &rr(100, 100, 1),
        );
        assert!(judge(&tree.0, "rr-fail", DIGEST).is_err());
    }

    #[test]
    fn phase5_rules_validate_crash_sim_sandbox_cgroup_and_browser_e2e_p5() {
        let tree = Tree::new();
        let tools = "{\"rustc\": \"1.100.1\"}";

        // 1. crash_sim_p5
        let cs = |seeds: i64, failures: i64| {
            format!(
                "{{\"id\": \"cs5\", \"kind\": \"crash_sim_p5\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"seeds\": {seeds}, \"failures\": {failures}}}}}"
            )
        };
        tree.evidence_in(PHASE5_EVIDENCE_DIR, "cs5-ok", tools, &cs(10_000, 0));
        judge(&tree.0, "cs5-ok", DIGEST).expect("crash_sim_p5 exact boundary passes");
        tree.evidence_in(PHASE5_EVIDENCE_DIR, "cs5-low", tools, &cs(9_999, 0));
        assert!(judge(&tree.0, "cs5-low", DIGEST).is_err());
        tree.evidence_in(PHASE5_EVIDENCE_DIR, "cs5-fail", tools, &cs(10_000, 1));
        assert!(judge(&tree.0, "cs5-fail", DIGEST).is_err());

        // 2. sandbox_cgroup
        let sc = |probes: i64, cg: i64, esc: i64, fail: i64| {
            format!(
                "{{\"id\": \"sc\", \"kind\": \"sandbox_cgroup\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"seccomp_probes\": {probes}, \"cgroup_checks\": {cg}, \"escapes\": {esc}, \"failures\": {fail}}}}}"
            )
        };
        tree.evidence_in(PHASE5_EVIDENCE_DIR, "sc-ok", tools, &sc(11, 1, 0, 0));
        judge(&tree.0, "sc-ok", DIGEST).expect("sandbox_cgroup exact boundary passes");
        tree.evidence_in(PHASE5_EVIDENCE_DIR, "sc-probes", tools, &sc(10, 1, 0, 0));
        assert!(judge(&tree.0, "sc-probes", DIGEST).is_err());
        tree.evidence_in(PHASE5_EVIDENCE_DIR, "sc-cg", tools, &sc(11, 0, 0, 0));
        assert!(judge(&tree.0, "sc-cg", DIGEST).is_err());
        tree.evidence_in(PHASE5_EVIDENCE_DIR, "sc-esc", tools, &sc(11, 1, 1, 0));
        assert!(judge(&tree.0, "sc-esc", DIGEST).is_err());
        tree.evidence_in(PHASE5_EVIDENCE_DIR, "sc-fail", tools, &sc(11, 1, 0, 1));
        assert!(judge(&tree.0, "sc-fail", DIGEST).is_err());

        // 3. browser_e2e_p5
        let b5 = |specs: i64, tests: i64, unruled: i64| {
            format!(
                "{{\"id\": \"b5\", \"kind\": \"browser_e2e_p5\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"specs_passed\": {specs}, \"tests_passed\": {tests}, \"unruled_failures\": {unruled}}}}}"
            )
        };
        tree.evidence_in(PHASE5_EVIDENCE_DIR, "b5-ok", tools, &b5(20, 150, 0));
        judge(&tree.0, "b5-ok", DIGEST).expect("browser_e2e_p5 exact boundary passes");
        tree.evidence_in(PHASE5_EVIDENCE_DIR, "b5-sp", tools, &b5(19, 150, 0));
        assert!(judge(&tree.0, "b5-sp", DIGEST).is_err());
        tree.evidence_in(PHASE5_EVIDENCE_DIR, "b5-ts", tools, &b5(20, 149, 0));
        assert!(judge(&tree.0, "b5-ts", DIGEST).is_err());
        tree.evidence_in(PHASE5_EVIDENCE_DIR, "b5-uf", tools, &b5(20, 150, 1));
        assert!(judge(&tree.0, "b5-uf", DIGEST).is_err());
    }

    #[test]
    fn phase6_rules_validate_native_kernel_mutation_p6_and_cross_phase_duplicates() {
        let tree = Tree::new();
        let basic_tools = "{\"rustc\": \"1.100.1\"}";
        let kernel_tools = "{\"rustc\": \"1.100.1\", \"linux_6_1\": \"6.1.128\", \"linux_6_6\": \"6.6.74\", \"runc\": \"1.2.4\"}";

        // 1. native_kernel
        let nk = |k: i64,
                  soak: i64,
                  cpu: i64,
                  sched: i64,
                  runc: i64,
                  bps: i64,
                  loss: i64,
                  canary: i64,
                  esc: i64,
                  forb: i64| {
            format!(
                "{{\"id\": \"nk\", \"kind\": \"native_kernel\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"kernels\": {k}, \"soak_seconds_per_kernel\": {soak}, \"cpu_samples\": {cpu}, \"sched_switches\": {sched}, \"runc_checks\": {runc}, \"max_overhead_bps\": {bps}, \"loss_events\": {loss}, \"canary_hits\": {canary}, \"seccomp_escapes\": {esc}, \"forbidden_syscalls\": {forb}}}}}"
            )
        };
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "nk-ok",
            kernel_tools,
            &nk(2, 60, 1000, 10000, 2, 300, 0, 0, 0, 0),
        );
        judge(&tree.0, "nk-ok", DIGEST).expect("native_kernel exact boundary passes");
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "nk-nometa",
            basic_tools,
            &nk(2, 60, 1000, 10000, 2, 100, 0, 0, 0, 0),
        );
        assert!(err(judge(&tree.0, "nk-nometa", DIGEST)).contains("linux_6_1"));
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "nk-no66",
            "{\"rustc\": \"1.100.1\", \"linux_6_1\": \"6.1\", \"runc\": \"1.2.4\"}",
            &nk(2, 60, 1000, 10000, 2, 100, 0, 0, 0, 0),
        );
        assert!(err(judge(&tree.0, "nk-no66", DIGEST)).contains("linux_6_6"));
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "nk-norunc",
            "{\"rustc\": \"1.100.1\", \"linux_6_1\": \"6.1\", \"linux_6_6\": \"6.6\"}",
            &nk(2, 60, 1000, 10000, 2, 100, 0, 0, 0, 0),
        );
        assert!(err(judge(&tree.0, "nk-norunc", DIGEST)).contains("runc"));
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "nk-k",
            kernel_tools,
            &nk(1, 60, 1000, 10000, 2, 100, 0, 0, 0, 0),
        );
        assert!(judge(&tree.0, "nk-k", DIGEST).is_err());
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "nk-soak",
            kernel_tools,
            &nk(2, 59, 1000, 10000, 2, 100, 0, 0, 0, 0),
        );
        assert!(judge(&tree.0, "nk-soak", DIGEST).is_err());
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "nk-cpu",
            kernel_tools,
            &nk(2, 60, 999, 10000, 2, 100, 0, 0, 0, 0),
        );
        assert!(judge(&tree.0, "nk-cpu", DIGEST).is_err());
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "nk-sched",
            kernel_tools,
            &nk(2, 60, 1000, 9999, 2, 100, 0, 0, 0, 0),
        );
        assert!(judge(&tree.0, "nk-sched", DIGEST).is_err());
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "nk-runc-cnt",
            kernel_tools,
            &nk(2, 60, 1000, 10000, 1, 100, 0, 0, 0, 0),
        );
        assert!(judge(&tree.0, "nk-runc-cnt", DIGEST).is_err());
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "nk-bps-hi",
            kernel_tools,
            &nk(2, 60, 1000, 10000, 2, 301, 0, 0, 0, 0),
        );
        assert!(judge(&tree.0, "nk-bps-hi", DIGEST).is_err());
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "nk-bps-neg",
            kernel_tools,
            &nk(2, 60, 1000, 10000, 2, -1, 0, 0, 0, 0),
        );
        assert!(judge(&tree.0, "nk-bps-neg", DIGEST).is_err());
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "nk-loss",
            kernel_tools,
            &nk(2, 60, 1000, 10000, 2, 100, 1, 0, 0, 0),
        );
        assert!(judge(&tree.0, "nk-loss", DIGEST).is_err());
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "nk-canary",
            kernel_tools,
            &nk(2, 60, 1000, 10000, 2, 100, 0, 1, 0, 0),
        );
        assert!(judge(&tree.0, "nk-canary", DIGEST).is_err());
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "nk-esc",
            kernel_tools,
            &nk(2, 60, 1000, 10000, 2, 100, 0, 0, 1, 0),
        );
        assert!(judge(&tree.0, "nk-esc", DIGEST).is_err());
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "nk-forb",
            kernel_tools,
            &nk(2, 60, 1000, 10000, 2, 100, 0, 0, 0, 1),
        );
        assert!(judge(&tree.0, "nk-forb", DIGEST).is_err());

        // 2. mutation_p6
        let mp6 = |mutants: i64, killed: i64, surv: i64, to: i64, hung: i64| {
            format!(
                "{{\"id\": \"mp6\", \"kind\": \"mutation_p6\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"mutants\": {mutants}, \"killed\": {killed}, \"unexplained_survivors\": {surv}, \"unclassified_timeouts\": {to}, \"hung\": {hung}}}}}"
            )
        };
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "mp6-ok",
            basic_tools,
            &mp6(18, 18, 0, 0, 0),
        );
        judge(&tree.0, "mp6-ok", DIGEST).expect("mutation_p6 exact boundary passes");
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "mp6-m",
            basic_tools,
            &mp6(17, 18, 0, 0, 0),
        );
        assert!(judge(&tree.0, "mp6-m", DIGEST).is_err());
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "mp6-k",
            basic_tools,
            &mp6(18, 17, 0, 0, 0),
        );
        assert!(judge(&tree.0, "mp6-k", DIGEST).is_err());
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "mp6-s",
            basic_tools,
            &mp6(18, 18, 1, 0, 0),
        );
        assert!(judge(&tree.0, "mp6-s", DIGEST).is_err());
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "mp6-t",
            basic_tools,
            &mp6(18, 18, 0, 1, 0),
        );
        assert!(judge(&tree.0, "mp6-t", DIGEST).is_err());
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "mp6-h",
            basic_tools,
            &mp6(18, 18, 0, 0, 1),
        );
        assert!(judge(&tree.0, "mp6-h", DIGEST).is_err());

        // 3. Duplicate evidence file across phase4 and phase6 is refused.
        tree.evidence_in(
            PHASE4_EVIDENCE_DIR,
            "dup-p4-p6",
            basic_tools,
            &mp6(18, 18, 0, 0, 0),
        );
        tree.evidence_in(
            PHASE6_EVIDENCE_DIR,
            "dup-p4-p6",
            basic_tools,
            &mp6(18, 18, 0, 0, 0),
        );
        let detail = err(judge(&tree.0, "dup-p4-p6", DIGEST));
        assert!(
            detail.contains("duplicate evidence files"),
            "expected duplicate refusal, got: {detail}"
        );
    }
}
