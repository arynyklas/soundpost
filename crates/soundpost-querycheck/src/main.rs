// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Go-flag-compatible `soundpost-querycheck` CLI binary (`plan4` Task 4.8,
//! obligations `C06-4`, `O29-1`, `O63-1`, `O71-1`, `O109-11`, `D8-1`, `D8-9`).
//!
//! Development & conformance tooling only — never linked into production query execution.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use sp_conformance::{
    InventorySummary, ObservationProvenance, ReleaseCaseManifest, ReleaseConfig, ReleasePolicy,
    SmokeReport, SourceLock, audit_source_archive, evaluate_release_gate, load_inventory,
    read_json, read_locked_json, run_logql_phase, run_normalize, run_oracle_sanity_suite,
    run_promql_configuration_phase, run_promql_evaluation_phase, run_promql_syntax_phase,
    run_release_phases, run_smoke_with_root, serve_adapter, validate_source_lock,
};
use sp_query::profile::Registry;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match run(&args[1..]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

/// Minimal Go `flag.FlagSet` compatible parser supporting `-flag`, `--flag`, `-flag=val`,
/// `--flag=val`, `-flag val`, `--flag val`, and boolean flags (`-flag`, `-flag=true|false`).
struct GoFlags {
    values: BTreeMap<String, String>,
    bools: BTreeMap<String, bool>,
}

impl GoFlags {
    fn parse(args: &[String], bool_names: &[&str], value_names: &[&str]) -> Result<Self, String> {
        let mut values = BTreeMap::new();
        let mut bools = BTreeMap::new();
        let mut i = 0usize;
        while i < args.len() {
            let arg = &args[i];
            if arg == "--" {
                break;
            }
            let Some(stripped) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
                return Err(format!("unexpected positional argument: {arg}"));
            };
            let (name, eq_val) = match stripped.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (stripped, None),
            };
            if bool_names.contains(&name) {
                let b = match eq_val {
                    None | Some("true") | Some("1") => true,
                    Some("false") | Some("0") => false,
                    Some(other) => {
                        return Err(format!("invalid boolean value for -{name}: {other}"));
                    }
                };
                bools.insert(name.to_owned(), b);
                i += 1;
            } else if value_names.contains(&name) {
                let v = match eq_val {
                    Some(v) => v.to_owned(),
                    None => {
                        if i + 1 >= args.len() {
                            return Err(format!("flag -{name} requires a value"));
                        }
                        i += 1;
                        args[i].clone()
                    }
                };
                values.insert(name.to_owned(), v);
                i += 1;
            } else {
                return Err(format!("flag provided but not defined: -{name}"));
            }
        }
        Ok(Self { values, bools })
    }

    fn get_str<'a>(&'a self, name: &str, default: &'a str) -> &'a str {
        self.values.get(name).map_or(default, String::as_str)
    }

    fn get_bool(&self, name: &str) -> bool {
        self.bools.get(name).copied().unwrap_or(false)
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err(
            "expected subcommand: inventory, oracle, compare, release, smoke, normalize, adapter, or source-audit"
                .to_owned(),
        );
    };
    let rest = &args[1..];
    match cmd {
        "inventory" => run_inventory(rest),
        "oracle" => run_oracle_cmd(rest),
        "compare" => run_compare(rest),
        "release" => run_release(rest),
        "smoke" => run_smoke_cmd(rest),
        "normalize" => run_normalize_cmd(rest),
        "adapter" => {
            if rest.len() != 1 {
                return Err("adapter requires exact profile ID".to_owned());
            }
            serve_adapter(&rest[0], io::stdin().lock(), io::stdout().lock())
        }
        "source-audit" => run_source_audit(rest),
        _ => Err(format!("unknown command: {cmd}")),
    }
}

fn run_inventory(args: &[String]) -> Result<(), String> {
    let f = GoFlags::parse(
        args,
        &["check", "all-profiles", "require-locked"],
        &["lock", "ledger", "cases", "runtime"],
    )?;
    let lock_path = f.get_str("lock", "conformance/query/source-lock.json");
    let ledger_path = f.get_str("ledger", "conformance/query/obligations.json");
    let lock: SourceLock = read_json(lock_path)?;
    let query_dir = Path::new(lock_path)
        .parent()
        .unwrap_or_else(|| Path::new("."));
    let ledger = load_inventory(&lock, ledger_path, query_dir)?;
    if f.get_bool("check") {
        let summary = InventorySummary {
            complete: ledger.complete,
            obligations: ledger.obligations.len(),
        };
        println!(
            "{}",
            serde_json::to_string(&summary).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "{}",
            serde_json::to_string(&ledger).map_err(|e| e.to_string())?
        );
    }
    Ok(())
}

fn run_oracle_cmd(args: &[String]) -> Result<(), String> {
    let f = GoFlags::parse(
        args,
        &["all-profiles", "require-locked", "check"],
        &["lock", "ledger", "cases", "runtime"],
    )?;
    if !f.get_bool("all-profiles") || !f.get_bool("require-locked") {
        return Err("oracle requires --all-profiles --require-locked".to_owned());
    }
    let lock_path = f.get_str("lock", "conformance/query/source-lock.json");
    let ledger_path = f.get_str("ledger", "conformance/query/obligations.json");
    let cases_path = f.get_str("cases", "conformance/query/cases/oracle-sanity.json");
    let runtime = f.get_str("runtime", "");

    let lock: SourceLock = read_json(lock_path)?;
    let query_dir = Path::new(lock_path)
        .parent()
        .unwrap_or_else(|| Path::new("."));
    let _ = load_inventory(&lock, ledger_path, query_dir)?;

    let report = run_oracle_sanity_suite(&lock, cases_path, runtime)?;
    for got in &report.results {
        println!("{}", serde_json::to_string(got).map_err(|e| e.to_string())?);
    }
    if report.mismatched > 0 || report.unrun > 0 {
        return Err(report.failures.join("; "));
    }
    Ok(())
}

fn run_compare(args: &[String]) -> Result<(), String> {
    let f = GoFlags::parse(
        args,
        &["require-locked"],
        &[
            "phase",
            "cases",
            "profiles",
            "profile-dir",
            "lock",
            "runtime",
        ],
    )?;
    if !f.get_bool("require-locked") {
        return Err("compare requires --require-locked".to_owned());
    }
    let phase = f.get_str("phase", "");
    let cases_csv = f.get_str("cases", "conformance/query/cases/promql-syntax.json");
    let profiles = f.get_str(
        "profiles",
        "promql-prometheus-3.1.0,promql-prometheus-3.13.5",
    );
    let profile_dir = match f.values.get("profile-dir").map(String::as_str) {
        Some("") => None,
        Some(p) => Some(Path::new(p)),
        None => {
            let def = Path::new("profiles/query");
            if def.is_dir() { Some(def) } else { None }
        }
    };

    let mut ids: Vec<&str> = profiles.split(',').collect();
    ids.sort_unstable();
    let joined = ids.join(",");
    let is_logql = joined == "logql-loki-3.5.2";
    if !is_logql && joined != "promql-prometheus-3.1.0,promql-prometheus-3.13.5" {
        return Err(
            "comparison requires exact Loki or both exact PromQL profiles; no omitted profile may pass"
                .to_owned(),
        );
    }
    if is_logql {
        if !matches!(
            phase,
            "syntax"
                | "pipeline"
                | "syntax,pipeline"
                | "pipeline,syntax"
                | "logql-template"
                | "logql-metric"
        ) {
            return Err(
                "Loki comparison requires --phase syntax,pipeline|logql-template|logql-metric"
                    .to_owned(),
            );
        }
    } else if !matches!(phase, "syntax" | "evaluation" | "configuration") {
        return Err(
            "PromQL comparison requires --phase syntax|evaluation|configuration".to_owned(),
        );
    }

    let case_paths: Vec<PathBuf> = cases_csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect();
    if case_paths.is_empty() {
        return Err("compare requires at least one --cases file".to_owned());
    }
    let case_refs: Vec<&Path> = case_paths.iter().map(PathBuf::as_path).collect();
    if is_logql && case_refs.len() != 1 {
        return Err(format!(
            "LogQL compare expects exactly one --cases file, got {}",
            case_refs.len()
        ));
    }
    if !is_logql && phase == "syntax" && case_refs.len() != 1 {
        return Err(format!(
            "PromQL syntax compare expects exactly one --cases file, got {}",
            case_refs.len()
        ));
    }

    let lock_path = f.get_str("lock", "conformance/query/source-lock.json");
    let lock: SourceLock = read_json(lock_path)?;
    let query_dir = Path::new(lock_path)
        .parent()
        .unwrap_or_else(|| Path::new("."));

    let env_runtime = std::env::var("SOUNDPOST_ORACLE_RUNTIME").unwrap_or_default();
    let runtime = match f.get_str("runtime", "") {
        "" => env_runtime.as_str(),
        r => r,
    };
    if runtime.is_empty() || !Path::new(runtime).is_absolute() {
        return Err("compare requires an absolute OCI --runtime executable path".to_owned());
    }

    if is_logql {
        let rep = run_logql_phase(&lock, query_dir, case_refs[0], profile_dir, runtime, phase)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?
        );
        if rep.failed > 0 {
            return Err(format!(
                "{} of {} LogQL comparisons failed",
                rep.failed, rep.compared
            ));
        }
        return Ok(());
    }

    match phase {
        "syntax" => {
            let rep =
                run_promql_syntax_phase(&lock, query_dir, case_refs[0], profile_dir, runtime)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?
            );
            if rep.failed > 0 {
                return Err(format!(
                    "{} of {} syntax comparisons failed",
                    rep.failed, rep.compared
                ));
            }
            Ok(())
        }
        "evaluation" => {
            let rep =
                run_promql_evaluation_phase(&lock, query_dir, &case_refs, profile_dir, runtime)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?
            );
            if rep.failed > 0 {
                return Err(format!(
                    "{} of {} evaluation comparisons failed",
                    rep.failed, rep.compared
                ));
            }
            Ok(())
        }
        "configuration" => {
            let rep = run_promql_configuration_phase(&lock, query_dir, &case_refs, runtime)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?
            );
            if rep.failed > 0 {
                return Err(format!(
                    "{} of {} configuration comparisons failed",
                    rep.failed, rep.compared
                ));
            }
            Ok(())
        }
        _ => unreachable!(),
    }
}

fn run_release(args: &[String]) -> Result<(), String> {
    let f = GoFlags::parse(
        args,
        &[
            "all-profiles",
            "all-feature-sets",
            "require-locked",
            "require-zero-unbound",
            "require-zero-skips",
            "require-zero-mismatches",
        ],
        &[
            "policy",
            "smoke-report",
            "report",
            "runtime",
            "profile-dir",
            "detail",
            "seed",
            "partial-generated-phase",
        ],
    )?;
    if !(f.get_bool("all-profiles")
        && f.get_bool("all-feature-sets")
        && f.get_bool("require-locked")
        && f.get_bool("require-zero-unbound")
        && f.get_bool("require-zero-skips")
        && f.get_bool("require-zero-mismatches"))
    {
        return Err(
            "release requires --all-profiles --all-feature-sets --require-locked --require-zero-unbound --require-zero-skips --require-zero-mismatches"
                .to_owned(),
        );
    }
    let policy_path = f.get_str("policy", "conformance/query/release-policy.json");
    let query_dir = Path::new(policy_path)
        .parent()
        .unwrap_or_else(|| Path::new("."));
    let lock: SourceLock = read_json(query_dir.join("source-lock.json"))?;
    validate_source_lock(&lock)?;
    let policy: ReleasePolicy = read_locked_json(&lock, "release-policy.json", policy_path)?;
    let manifest: ReleaseCaseManifest = read_locked_json(
        &lock,
        "release-cases.json",
        query_dir.join("release-cases.json"),
    )?;
    let smoke = match f.get_str("smoke-report", "") {
        "" => None,
        p => Some(read_json::<SmokeReport>(p)?),
    };
    let runtime = f.get_str("runtime", "");
    let profile_dir = match f.values.get("profile-dir").map(String::as_str) {
        Some("") => None,
        Some(p) => Some(Path::new(p)),
        None => {
            let def = Path::new("profiles/query");
            if def.is_dir() { Some(def) } else { None }
        }
    };

    // Never synthesize OciOracle provenance from a mere non-empty --runtime string (`O63-1`):
    // actually execute the locked OCI runtime across EVERY release-cases.json file.
    let (provenance, mismatches, unrun, detail_opt, phase_err) = if runtime.is_empty() {
        (None, 0, manifest.files.len().max(1), None, None)
    } else {
        match run_release_phases(&lock, query_dir, profile_dir, runtime, &manifest) {
            Ok(phases_rep) => {
                let all_three_profiles = policy
                    .all_profiles
                    .iter()
                    .all(|pid| phases_rep.profiles_observed.contains(pid));
                let missing_files = phases_rep
                    .files_total
                    .saturating_sub(phases_rep.files_executed);
                let total_unrun = phases_rep.unrun_rows.max(missing_files)
                    + usize::from(!all_three_profiles || phases_rep.total_rows == 0);
                let prov = if phases_rep.files_executed > 0 && phases_rep.total_rows > 0 {
                    Some(ObservationProvenance::OciOracle)
                } else {
                    None
                };
                (
                    prov,
                    phases_rep.mismatched_rows,
                    total_unrun,
                    Some(phases_rep),
                    None,
                )
            }
            Err(e) => {
                eprintln!("release phases: {e}");
                (None, 0, manifest.files.len().max(1), None, Some(e))
            }
        }
    };

    if let Some(ref detail) = detail_opt
        && let Some(dp) = f.values.get("detail")
        && !dp.is_empty()
    {
        let dj = serde_json::to_string_pretty(detail).map_err(|e| e.to_string())?;
        fs::write(dp, format!("{dj}\n")).map_err(|e| format!("write {dp}: {e}"))?;
    }

    let mut report = evaluate_release_gate(&ReleaseConfig {
        policy,
        lock,
        query_dir: query_dir.display().to_string(),
        smoke,
        oracle_provenance: provenance,
        mismatches,
        skips: 0,
        unrun,
    });
    if let Some(e) = phase_err {
        report.reasons.push(format!("release phases: {e}"));
        report.passed = false;
    }
    let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    if let Some(rp) = f.values.get("report")
        && !rp.is_empty()
    {
        fs::write(rp, format!("{json}\n")).map_err(|e| format!("write {rp}: {e}"))?;
    }
    println!("{json}");
    if !f.get_str("partial-generated-phase", "").is_empty() {
        return Err("partial diagnostic run is never a release gate pass".to_owned());
    }
    if !report.passed {
        return Err(format!(
            "release gate failed: {}",
            report.reasons.join("; ")
        ));
    }
    Ok(())
}

fn run_smoke_cmd(args: &[String]) -> Result<(), String> {
    let f = GoFlags::parse(
        args,
        &["own-http", "restart", "compact"],
        &[
            "cases",
            "storage",
            "control",
            "modes",
            "report",
            "production-binary",
            "go",
            "module-root",
        ],
    )?;
    let storage = f.get_str("storage", "");
    let control = f.get_str("control", "");
    if storage != "real" || control != "real" {
        return Err(
            "smoke requires --storage real --control real: no mock storage or control is permitted"
                .to_owned(),
        );
    }
    let module_root = f.get_str("module-root", ".");
    let report = run_smoke_with_root(&Registry::builtin(), Some(Path::new(module_root)));
    let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    if let Some(rp) = f.values.get("report")
        && !rp.is_empty()
    {
        fs::write(rp, format!("{json}\n")).map_err(|e| format!("write {rp}: {e}"))?;
    }
    println!("{json}");
    if !report.passed {
        return Err(format!(
            "smoke: {} requirement(s) NOT satisfied",
            report.not_satisfied.len()
        ));
    }
    Ok(())
}

fn run_normalize_cmd(args: &[String]) -> Result<(), String> {
    let f = GoFlags::parse(args, &["require-locked"], &["lock", "cases"])?;
    if !f.get_bool("require-locked") {
        return Err("normalize requires --require-locked".to_owned());
    }
    let lock_path = f.get_str("lock", "conformance/query/source-lock.json");
    let cases_path = f.get_str("cases", "conformance/query/cases/input-normalization.json");
    let lock: SourceLock = read_json(lock_path)?;
    let report = run_normalize(&lock, cases_path)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    );
    if report.failed > 0 || !report.executed {
        return Err(format!(
            "normalize failed: {} error(s), executed={}",
            report.failed, report.executed
        ));
    }
    Ok(())
}

fn run_source_audit(args: &[String]) -> Result<(), String> {
    let f = GoFlags::parse(args, &[], &["lock", "profile", "archive"])?;
    let lock_path = f.get_str("lock", "conformance/query/source-lock.json");
    let profile_id = f.get_str("profile", "");
    let archive = f.get_str("archive", "");
    let lock: SourceLock = read_json(lock_path)?;
    validate_source_lock(&lock)?;
    let profile = lock
        .profiles
        .iter()
        .find(|p| p.id == profile_id)
        .ok_or_else(|| format!("unknown source audit profile {profile_id}"))?;
    let report = audit_source_archive(profile, archive)?;
    println!(
        "{}",
        serde_json::to_string(&report).map_err(|e| e.to_string())?
    );
    Ok(())
}
