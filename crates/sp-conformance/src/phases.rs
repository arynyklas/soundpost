// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Full live OCI differential phase runners (`compare` and `release`) for PromQL
//! (`syntax`, `evaluation`, `configuration`) and LogQL (`syntax`, `pipeline`,
//! `syntax,pipeline`, `logql-template`, `logql-metric`), matching
//! `internal/conformance/query/*_phase.go` (`O63-1`, `O109-11`, `C06-4`, `D8-9`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sp_model::timezone::Zone;
use sp_query::profile::{
    PROFILE_LOGQL_3_5_2, PROFILE_PROMQL_3_1_0, PROFILE_PROMQL_3_13_5, Profile, Registry,
};

use crate::compare::{
    ConfigurationObservation, ConfigurationScenario, EvaluationCase, EvaluationObservation,
    LogQLCase, LogQLObservation, Mismatch, OracleIdentity, compare_configuration,
    compare_evaluation_case, compare_logql, deserialize_null_default, validate_unordered_vector,
};
use crate::manifest::{
    ConfigurationOracle, ReleaseCaseManifest, SourceLock, SourceProfile, load_inventory,
    read_locked_bytes, read_locked_json, sha256_hex, validate_source_lock,
};
use crate::oracle::{
    IDENTITY_BASIS_CONTENT, MAX_ORACLE_OUTPUT_BYTES, ObservationProvenance, OracleRun,
    cleanup_container, read_bounded, read_profile_configuration, resolve_oracle_image, run_oracle,
};
use crate::replay::{observe_owned_configuration, observe_owned_evaluation, observe_owned_logql};

const CONFIGURATION_OBSERVE_SH: &[u8] =
    include_bytes!("../../../internal/conformance/query/configuration_observe.sh");
static CONFIG_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Locked profile registry loader
// ---------------------------------------------------------------------------

/// Loads the locked profile manifests from `profile_dir` (verifying SHA-256 digests against
/// `lock.profile_files`). Fails closed if `profile_dir` is `Some(dir)` and `dir` does not exist;
/// falls back to [`Registry::builtin()`] only when `profile_dir` is `None`.
pub fn load_locked_registry(
    lock: &SourceLock,
    profile_dir: Option<&Path>,
) -> Result<Registry, String> {
    if let Some(dir) = profile_dir {
        if !dir.is_dir() {
            return Err(format!(
                "locked profile manifest directory does not exist: {}",
                dir.display()
            ));
        }
        let mut texts = Vec::with_capacity(lock.profiles.len());
        for p in &lock.profiles {
            let path = dir.join(format!("{}.json", p.id));
            let raw = fs::read(&path)
                .map_err(|e| format!("read profile manifest {}: {e}", path.display()))?;
            let key = format!("profiles/query/{}.json", p.id);
            let want = lock
                .profile_files
                .get(&key)
                .ok_or_else(|| format!("missing profile_files lock for {key}"))?;
            let got = sha256_hex(&raw);
            if &got != want {
                return Err(format!(
                    "locked profile manifest drift for {key}: got {got}, want {want}"
                ));
            }
            let text = String::from_utf8(raw)
                .map_err(|e| format!("utf8 profile {}: {e}", path.display()))?;
            texts.push(text);
        }
        let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
        return Registry::from_json_manifests(&refs)
            .map_err(|e| format!("load locked profile registry: {e}"));
    }
    Ok(Registry::builtin())
}

fn case_lock_key(path: &Path) -> String {
    let base = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    format!("cases/{base}")
}

fn find_source_profile<'a>(lock: &'a SourceLock, id: &str) -> Result<&'a SourceProfile, String> {
    lock.profiles
        .iter()
        .find(|p| p.id == id)
        .ok_or_else(|| format!("missing source-lock profile {id}"))
}

// ---------------------------------------------------------------------------
// 1. PromQL Syntax Phase
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SyntaxCaseInput {
    expression: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct SyntaxCaseExpected {
    accepted: bool,
    #[serde(rename = "type", default)]
    value_type: String,
    #[serde(default)]
    category: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SyntaxCase {
    id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    profiles: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    enabled_features: Vec<String>,
    input: SyntaxCaseInput,
    expected: SyntaxCaseExpected,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SyntaxProbe {
    id: String,
    expression: String,
    formatted: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ReferenceSyntaxObservation {
    pub id: String,
    #[serde(default)]
    pub accepted: bool,
    #[serde(rename = "type", default)]
    pub value_type: String,
    #[serde(default)]
    pub formatted: String,
    #[serde(default)]
    pub format_preserved_ast: bool,
    #[serde(default)]
    pub error_type: String,
    #[serde(default)]
    pub error_category: String,
    #[serde(default)]
    pub error_text: String,
    #[serde(default)]
    pub start_byte: Option<usize>,
    #[serde(default)]
    pub end_position_exposed: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OwnedSyntaxObservation {
    pub accepted: bool,
    #[serde(rename = "type", default, skip_serializing_if = "String::is_empty")]
    pub value_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub category: String,
    pub start_byte: usize,
    pub end_byte: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub formatted: String,
}

fn observe_owned_syntax_full(
    expression: &str,
    profile: &Profile,
) -> Result<OwnedSyntaxObservation, String> {
    match sp_query::promql::parse(expression, profile) {
        Err(sp_query::syntax::QueryError::Language(le)) => Ok(OwnedSyntaxObservation {
            accepted: false,
            value_type: String::new(),
            category: le.category,
            start_byte: le.range.start_byte,
            end_byte: le.range.end_byte,
            formatted: String::new(),
        }),
        Err(other) => Err(format!("syntax infrastructure error: {other}")),
        Ok(ast) => match sp_query::promql::check(&ast, profile) {
            Ok((typed, _)) => {
                let formatted = sp_query::promql::format_expr(&ast);
                let again = sp_query::promql::parse(&formatted, profile)
                    .map_err(|e| format!("owned formatter emitted invalid syntax: {e}"))?;
                let (checked, _) = sp_query::promql::check(&again, profile)
                    .map_err(|e| format!("owned formatter emitted ill-typed syntax: {e}"))?;
                if checked.value_type != typed.value_type {
                    return Err("owned formatter changed checked type".to_owned());
                }
                Ok(OwnedSyntaxObservation {
                    accepted: true,
                    value_type: typed.value_type.as_str().to_owned(),
                    category: String::new(),
                    start_byte: 0,
                    end_byte: 0,
                    formatted,
                })
            }
            Err(sp_query::syntax::QueryError::Language(le)) => Ok(OwnedSyntaxObservation {
                accepted: false,
                value_type: String::new(),
                category: le.category,
                start_byte: le.range.start_byte,
                end_byte: le.range.end_byte,
                formatted: String::new(),
            }),
            Err(other) => Err(format!("typecheck infrastructure error: {other}")),
        },
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyntaxCaseComparison {
    pub id: String,
    pub profile: String,
    pub feature_set: String,
    pub oracle: Option<OracleIdentity>,
    pub owned: OwnedSyntaxObservation,
    pub reference: ReferenceSyntaxObservation,
    pub mismatches: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyntaxPhaseReport {
    pub phase: String,
    pub provenance: ObservationProvenance,
    pub cases: Vec<SyntaxCaseComparison>,
    pub compared: usize,
    pub failed: usize,
}

pub fn run_promql_syntax_phase(
    lock: &SourceLock,
    query_dir: &Path,
    cases_path: &Path,
    profile_dir: Option<&Path>,
    runtime: &str,
) -> Result<SyntaxPhaseReport, String> {
    validate_source_lock(lock)?;
    let _ = load_inventory(lock, query_dir.join("obligations.json"), query_dir)?;
    let registry = load_locked_registry(lock, profile_dir)?;

    #[derive(Deserialize)]
    struct SyntaxSuite {
        phase: String,
        cases: Vec<SyntaxCase>,
    }
    let key = case_lock_key(cases_path);
    let suite: SyntaxSuite = read_locked_json(lock, &key, cases_path)?;
    if suite.phase != "syntax" || suite.cases.is_empty() {
        return Err(format!(
            "missing syntax-phase cases in {}",
            cases_path.display()
        ));
    }

    let mut applicable = BTreeSet::new();
    let mut seen = BTreeSet::new();
    type GroupKey = (String, Vec<String>);
    struct Group {
        profile: Profile,
        source: SourceProfile,
        cases: Vec<SyntaxCase>,
        probes: Vec<SyntaxProbe>,
        owned: Vec<OwnedSyntaxObservation>,
    }
    let mut groups: BTreeMap<GroupKey, Group> = BTreeMap::new();

    for c in suite.cases {
        if c.id.is_empty() || c.profiles.is_empty() {
            return Err("unscoped syntax case".to_owned());
        }
        let mut enabled = c.enabled_features.clone();
        enabled.sort();
        for w in enabled.windows(2) {
            if w[0] == w[1] {
                return Err(format!("duplicate feature {} in {}", w[0], c.id));
            }
        }
        for pid in &c.profiles {
            if pid != PROFILE_PROMQL_3_1_0 && pid != PROFILE_PROMQL_3_13_5 {
                return Err(format!("unsupported syntax case profile {pid}"));
            }
            applicable.insert(pid.clone());
            if !seen.insert((pid.clone(), c.id.clone())) {
                return Err(format!("duplicate syntax case {pid}/{}", c.id));
            }
            let gkey = (pid.clone(), enabled.clone());
            let group = match groups.entry(gkey) {
                std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
                std::collections::btree_map::Entry::Vacant(v) => {
                    let enabled_refs: Vec<&str> = enabled.iter().map(String::as_str).collect();
                    let resolved = registry
                        .resolve_enabled(pid, &enabled_refs)
                        .map_err(|e| format!("resolve {pid} {enabled:?}: {e}"))?;
                    let source = find_source_profile(lock, pid)?.clone();
                    v.insert(Group {
                        profile: resolved,
                        source,
                        cases: Vec::new(),
                        probes: Vec::new(),
                        owned: Vec::new(),
                    })
                }
            };
            let owned = observe_owned_syntax_full(&c.input.expression, &group.profile)?;
            group.probes.push(SyntaxProbe {
                id: c.id.clone(),
                expression: c.input.expression.clone(),
                formatted: owned.formatted.clone(),
            });
            group.owned.push(owned);
            group.cases.push(c.clone());
        }
    }

    if applicable.len() != 2 {
        return Err("syntax comparison requires both PromQL profiles".to_owned());
    }

    let mut report = SyntaxPhaseReport {
        phase: "syntax".to_owned(),
        provenance: ObservationProvenance::OciOracle,
        cases: Vec::new(),
        compared: 0,
        failed: 0,
    };

    for (_, group) in groups {
        let cfg = read_profile_configuration(&group.source, query_dir)?;
        let payload = serde_json::to_vec(&serde_json::json!({
            "phase": "syntax",
            "enabled_features": group.profile.active_feature_set.enabled,
            "syntax_cases": group.probes,
        }))
        .map_err(|e| e.to_string())?;
        let actual = run_oracle(&OracleRun {
            profile: group.source.clone(),
            input: payload,
            configuration: cfg,
            runtime: runtime.to_owned(),
        })?;
        if actual.kind != "syntax" {
            return Err(format!(
                "expected syntax oracle result, got {}",
                actual.kind
            ));
        }
        let ref_obs: Vec<ReferenceSyntaxObservation> = match actual.syntax {
            Some(v) => serde_json::from_value(v)
                .map_err(|e| format!("decode syntax oracle observations: {e}"))?,
            None => return Err("missing syntax oracle observations".to_owned()),
        };
        if ref_obs.len() != group.cases.len() {
            return Err(format!(
                "syntax oracle count mismatch: got {}, want {}",
                ref_obs.len(),
                group.cases.len()
            ));
        }
        for ((c, owned), reference) in group.cases.into_iter().zip(group.owned).zip(ref_obs) {
            if reference.id != c.id {
                return Err(format!(
                    "oracle case identity/order mismatch: got {}, want {}",
                    reference.id, c.id
                ));
            }
            let mut mismatches = Vec::new();
            if owned.accepted != reference.accepted {
                mismatches.push(format!(
                    "owned/reference acceptance differs (owned={}, ref={})",
                    owned.accepted, reference.accepted
                ));
            }
            if owned.accepted != c.expected.accepted {
                mismatches.push(format!(
                    "owned acceptance {} differs from authored {}",
                    owned.accepted, c.expected.accepted
                ));
            }
            if reference.accepted != c.expected.accepted {
                mismatches.push(format!(
                    "reference acceptance {} differs from authored {}",
                    reference.accepted, c.expected.accepted
                ));
            }
            if owned.accepted && reference.accepted {
                if owned.value_type != reference.value_type {
                    mismatches.push(format!(
                        "owned/reference type differs ({} vs {})",
                        owned.value_type, reference.value_type
                    ));
                }
                if !c.expected.value_type.is_empty() && owned.value_type != c.expected.value_type {
                    mismatches.push(format!(
                        "owned type {} differs from authored {}",
                        owned.value_type, c.expected.value_type
                    ));
                }
                if !c.expected.value_type.is_empty()
                    && reference.value_type != c.expected.value_type
                {
                    mismatches.push(format!(
                        "reference type {} differs from authored {}",
                        reference.value_type, c.expected.value_type
                    ));
                }
                if !reference.format_preserved_ast {
                    mismatches.push("owned Format changes reference AST".to_owned());
                }
            }
            if !owned.accepted && !reference.accepted {
                if !c.expected.category.is_empty() && owned.category != c.expected.category {
                    mismatches.push(format!(
                        "owned error category {} differs from authored {}",
                        owned.category, c.expected.category
                    ));
                }
                if reference.error_category != "syntax-or-type"
                    && owned.category != reference.error_category
                {
                    mismatches.push(format!(
                        "owned/reference error category differs ({} vs {})",
                        owned.category, reference.error_category
                    ));
                }
                if let Some(ref_start) = reference.start_byte
                    && owned.start_byte != ref_start
                {
                    mismatches.push(format!(
                        "owned/reference error start differs ({} vs {})",
                        owned.start_byte, ref_start
                    ));
                }
            }
            report.compared += 1;
            if !mismatches.is_empty() {
                report.failed += 1;
            }
            report.cases.push(SyntaxCaseComparison {
                id: c.id,
                profile: group.profile.id.clone(),
                feature_set: group.profile.active_feature_set.id.clone(),
                oracle: actual.oracle.clone(),
                owned,
                reference,
                mismatches,
            });
        }
    }

    if report.compared == 0 || report.compared != seen.len() {
        return Err("unobserved applicable syntax cases".to_owned());
    }
    Ok(report)
}

// ---------------------------------------------------------------------------
// 2. PromQL Evaluation Phase
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvaluationCaseComparison {
    pub id: String,
    pub profile: String,
    pub profile_identity: String,
    pub feature_set: String,
    pub configuration_hash: String,
    pub reference_compiler: String,
    pub reference_source_sha256: String,
    pub oracle: Option<OracleIdentity>,
    pub owned: EvaluationObservation,
    pub reference: EvaluationObservation,
    pub mismatches: Vec<Mismatch>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvaluationPhaseReport {
    pub phase: String,
    pub provenance: ObservationProvenance,
    pub cases: Vec<EvaluationCaseComparison>,
    pub compared: usize,
    pub failed: usize,
}

#[derive(Deserialize)]
struct EvaluationBatch {
    profile: String,
    commit: String,
    compiler: String,
    source_sha256: String,
    #[serde(default)]
    profile_identity: String,
    #[serde(default)]
    feature_set: String,
    #[serde(default)]
    configuration_hash: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    observations: Vec<EvaluationObservation>,
}

fn strip_unordered_marker(raw: &Value) -> Value {
    let mut v = raw.clone();
    if let Some(obj) = v.as_object_mut() {
        obj.remove("unordered_vector");
    }
    v
}

pub fn run_promql_evaluation_phase(
    lock: &SourceLock,
    query_dir: &Path,
    cases_paths: &[&Path],
    profile_dir: Option<&Path>,
    runtime: &str,
) -> Result<EvaluationPhaseReport, String> {
    validate_source_lock(lock)?;
    let _ = load_inventory(lock, query_dir.join("obligations.json"), query_dir)?;
    let registry = load_locked_registry(lock, profile_dir)?;

    if cases_paths.is_empty() {
        return Err("evaluation case files required".to_owned());
    }

    let mut typed_and_raw: Vec<(EvaluationCase, Value)> = Vec::new();
    let mut seen_files = BTreeSet::new();
    for path in cases_paths {
        let key = case_lock_key(path);
        if !seen_files.insert(key.clone()) {
            return Err(format!("duplicate evaluation case file {key}"));
        }
        let bytes = read_locked_bytes(lock, &key, path)?;
        let doc: Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("decode {}: {e}", path.display()))?;
        let raw_cases = doc
            .get("cases")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("missing cases array in {}", path.display()))?;
        for rc in raw_cases {
            let tc: EvaluationCase = serde_json::from_value(rc.clone())
                .map_err(|e| format!("decode evaluation case in {}: {e}", path.display()))?;
            typed_and_raw.push((tc, rc.clone()));
        }
    }

    let mut applicable = BTreeSet::new();
    let mut seen = BTreeSet::new();
    type GroupKey = (String, Vec<String>);
    struct EvalGroup {
        profile: Profile,
        source: SourceProfile,
        cases: Vec<(EvaluationCase, Value)>,
    }
    let mut groups: BTreeMap<GroupKey, EvalGroup> = BTreeMap::new();

    for (c, raw) in typed_and_raw {
        if c.id.is_empty() || c.profiles.is_empty() || c.query.is_empty() {
            return Err(format!("unscoped or empty evaluation case {:?}", c.id));
        }
        let mut enabled = c.enabled_features.clone();
        enabled.sort();
        for w in enabled.windows(2) {
            if w[0] == w[1] {
                return Err(format!("duplicate evaluation feature {} in {}", w[0], c.id));
            }
        }
        for pid in &c.profiles {
            if pid != PROFILE_PROMQL_3_1_0 && pid != PROFILE_PROMQL_3_13_5 {
                return Err(format!("unsupported evaluation profile {pid}"));
            }
            applicable.insert(pid.clone());
            if !seen.insert((pid.clone(), c.id.clone())) {
                return Err(format!("duplicate evaluation case {pid}/{}", c.id));
            }
            let gkey = (pid.clone(), enabled.clone());
            let group = match groups.entry(gkey) {
                std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
                std::collections::btree_map::Entry::Vacant(v) => {
                    let enabled_refs: Vec<&str> = enabled.iter().map(String::as_str).collect();
                    let resolved = registry
                        .resolve_enabled(pid, &enabled_refs)
                        .map_err(|e| format!("resolve {pid} {enabled:?}: {e}"))?;
                    let source = find_source_profile(lock, pid)?.clone();
                    v.insert(EvalGroup {
                        profile: resolved,
                        source,
                        cases: Vec::new(),
                    })
                }
            };
            validate_unordered_vector(&c, &group.profile)?;
            group.cases.push((c.clone(), strip_unordered_marker(&raw)));
        }
    }

    if applicable.len() != 2 {
        return Err("evaluation comparison requires both PromQL profiles".to_owned());
    }

    let mut report = EvaluationPhaseReport {
        phase: "evaluation".to_owned(),
        provenance: ObservationProvenance::OciOracle,
        cases: Vec::new(),
        compared: 0,
        failed: 0,
    };

    for (_, group) in groups {
        let cfg = read_profile_configuration(&group.source, query_dir)?;
        let lookback = group
            .profile
            .config_i64("lookback_delta_ns")
            .unwrap_or(300_000_000_000);
        let subquery_step = group
            .profile
            .config_i64("default_subquery_step_ns")
            .unwrap_or(60_000_000_000);
        let raw_cases: Vec<Value> = group.cases.iter().map(|(_, r)| r.clone()).collect();
        let eval_input = serde_json::json!({
            "profile": group.profile.id,
            "commit": group.profile.commit,
            "profile_identity": group.profile.identity,
            "feature_set": group.profile.active_feature_set.id,
            "configuration_hash": group.profile.configuration_hash,
            "enabled_features": group.profile.active_feature_set.enabled,
            "lookback_ns": lookback.to_string(),
            "subquery_step_ns": subquery_step.to_string(),
            "cases": raw_cases,
            "configuration": group.profile.configuration,
            "manifest_version": group.profile.manifest_version,
        });
        let payload = serde_json::to_vec(&serde_json::json!({
            "phase": "evaluation",
            "enabled_features": group.profile.active_feature_set.enabled,
            "evaluation": eval_input,
        }))
        .map_err(|e| e.to_string())?;

        let actual = run_oracle(&OracleRun {
            profile: group.source.clone(),
            input: payload,
            configuration: cfg,
            runtime: runtime.to_owned(),
        })?;
        if actual.kind != "evaluation" {
            return Err(format!(
                "expected evaluation oracle batch, got {}",
                actual.kind
            ));
        }
        let batch: EvaluationBatch = match actual.evaluation {
            Some(v) => serde_json::from_value(v)
                .map_err(|e| format!("decode evaluation oracle batch: {e}"))?,
            None => return Err("missing native evaluation oracle batch".to_owned()),
        };
        if batch.profile != group.profile.id
            || batch.commit != group.profile.commit
            || batch.source_sha256 != group.source.source_sha256
            || batch.observations.len() != group.cases.len()
        {
            return Err(format!(
                "evaluation batch identity/count mismatch for {}: profile={} commit={} obs={}/{}",
                group.profile.id,
                batch.profile,
                batch.commit,
                batch.observations.len(),
                group.cases.len()
            ));
        }
        if !batch.profile_identity.is_empty() && batch.profile_identity != group.profile.identity {
            return Err(format!(
                "evaluation batch profile_identity mismatch for {}: got {}, want {}",
                group.profile.id, batch.profile_identity, group.profile.identity
            ));
        }
        if !batch.feature_set.is_empty() && batch.feature_set != group.profile.active_feature_set.id
        {
            return Err(format!(
                "evaluation batch feature_set mismatch for {}: got {}, want {}",
                group.profile.id, batch.feature_set, group.profile.active_feature_set.id
            ));
        }
        if !batch.configuration_hash.is_empty()
            && batch.configuration_hash != group.profile.configuration_hash
        {
            return Err(format!(
                "evaluation batch configuration_hash mismatch for {}: got {}, want {}",
                group.profile.id, batch.configuration_hash, group.profile.configuration_hash
            ));
        }
        for ((c, _), reference) in group.cases.into_iter().zip(batch.observations) {
            let owned = observe_owned_evaluation(&c, &group.profile)?;
            let mismatches = compare_evaluation_case(&c, &reference, &owned);
            report.compared += 1;
            if !mismatches.is_empty() {
                report.failed += 1;
            }
            report.cases.push(EvaluationCaseComparison {
                id: c.id,
                profile: group.profile.id.clone(),
                profile_identity: group.profile.identity.clone(),
                feature_set: group.profile.active_feature_set.id.clone(),
                configuration_hash: group.profile.configuration_hash.clone(),
                reference_compiler: batch.compiler.clone(),
                reference_source_sha256: batch.source_sha256.clone(),
                oracle: actual.oracle.clone(),
                owned,
                reference,
                mismatches,
            });
        }
    }

    if report.compared == 0 || report.compared != seen.len() {
        return Err("unobserved applicable evaluation cases".to_owned());
    }
    Ok(report)
}

// ---------------------------------------------------------------------------
// 3. PromQL Configuration Phase (decision D29)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConfigurationScenarioComparison {
    pub name: String,
    pub reference: ConfigurationObservation,
    pub owned: ConfigurationObservation,
    pub mismatches: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConfigurationCaseComparison {
    pub id: String,
    pub profile: String,
    pub oracle: Option<OracleIdentity>,
    pub scenarios: Vec<ConfigurationScenarioComparison>,
    pub mismatches: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConfigurationPhaseReport {
    pub phase: String,
    pub provenance: ObservationProvenance,
    pub cases: Vec<ConfigurationCaseComparison>,
    pub compared: usize,
    pub scenarios: usize,
    pub failed: usize,
}

#[derive(Clone, Debug, Deserialize)]
struct ConfigurationCase {
    id: String,
    profiles: Vec<String>,
    #[allow(dead_code)]
    obligation: String,
    scenarios: Vec<ConfigurationScenario>,
}

fn verify_configuration_oracle<'a>(
    query_dir: &Path,
    source: &'a SourceProfile,
) -> Result<&'a ConfigurationOracle, String> {
    let co = source
        .configuration_oracle
        .as_ref()
        .ok_or_else(|| format!("{}: no configuration_oracle in source-lock", source.id))?;
    let art = source
        .artifact
        .as_ref()
        .ok_or_else(|| format!("{}: missing base artifact", source.id))?;
    if !co.image_id.starts_with("sha256:")
        || co.image_id.len() != 71
        || co.architecture != "linux/amd64"
    {
        return Err(format!(
            "{}: invalid configuration_oracle image_id/arch",
            source.id
        ));
    }
    if co.base_image_id != art.path || co.image_id == co.base_image_id {
        return Err(format!(
            "{}: configuration_oracle must be built from locked base {}",
            source.id, art.path
        ));
    }
    let df_bytes = fs::read(query_dir.join(&co.dockerfile))
        .map_err(|e| format!("read {}: {e}", co.dockerfile))?;
    if sha256_hex(&df_bytes) != co.dockerfile_sha256 {
        return Err(format!(
            "{}: configuration Dockerfile digest mismatch",
            source.id
        ));
    }
    let df_text = String::from_utf8_lossy(&df_bytes);
    let instrs: Vec<&str> = df_text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if instrs.len() != 2
        || !instrs[0].starts_with("FROM ")
        || !instrs[0].ends_with(&format!("@{}", art.path))
        || !instrs[1].starts_with("COPY ")
        || !instrs[1].ends_with(&format!(" {}", co.installed_at))
    {
        return Err(format!(
            "{}: configuration Dockerfile violates 2-instruction FROM+COPY rule",
            source.id
        ));
    }
    let cfg_bytes = fs::read(query_dir.join(&co.configuration_file))
        .map_err(|e| format!("read {}: {e}", co.configuration_file))?;
    if sha256_hex(&cfg_bytes) != co.configuration_file_sha256 {
        return Err(format!(
            "{}: configuration file {} digest mismatch",
            source.id, co.configuration_file
        ));
    }
    if sha256_hex(CONFIGURATION_OBSERVE_SH) != co.observer_script_sha256 {
        return Err(format!(
            "{}: embedded configuration_observe.sh digest mismatch",
            source.id
        ));
    }
    Ok(co)
}

#[derive(Default)]
struct RawObservedScenario {
    ready: bool,
    status: String,
    err: String,
}

struct ConfigObservations {
    control_sha256: String,
    version: String,
    revision: String,
    scenarios: BTreeMap<String, RawObservedScenario>,
}

struct ConfigFixture {
    name: String,
    features: Vec<String>,
    config: String,
}

fn run_configuration_observer(
    runtime: &str,
    image_ref: &str,
    fixtures: &[ConfigFixture],
) -> Result<ConfigObservations, String> {
    if !Path::new(runtime).is_absolute() {
        return Err("absolute OCI runtime path required".to_owned());
    }
    let seq = CONFIG_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_dir =
        std::env::temp_dir().join(format!("sp-config-oracle-{}-{seq}", std::process::id()));
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("create config tmp dir: {e}"))?;
    let write_ro = |name: &str, bytes: &[u8]| -> Result<(), String> {
        let p = tmp_dir.join(name);
        fs::write(&p, bytes).map_err(|e| format!("write {name}: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o444));
        }
        Ok(())
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o755));
    }
    write_ro("observe.sh", CONFIGURATION_OBSERVE_SH)?;
    let mut index = String::new();
    for f in fixtures {
        let flags = if f.features.is_empty() {
            String::new()
        } else {
            format!("--enable-feature={}", f.features.join(","))
        };
        write_ro(&format!("{}.yml", f.name), f.config.as_bytes())?;
        write_ro(
            &format!("{}.flags", f.name),
            format!("{flags}\n").as_bytes(),
        )?;
        index.push_str(&f.name);
        index.push('\n');
    }
    write_ro("index", index.as_bytes())?;
    let cidfile = tmp_dir.join("container-id");

    let args = vec![
        "run".to_owned(),
        "--rm".to_owned(),
        format!("--cidfile={}", cidfile.display()),
        "--network=none".to_owned(),
        "--read-only".to_owned(),
        "--cap-drop=ALL".to_owned(),
        "--security-opt=no-new-privileges".to_owned(),
        "--pids-limit=128".to_owned(),
        "--memory=512m".to_owned(),
        "--cpus=1".to_owned(),
        "--user=65534:65534".to_owned(),
        "--tmpfs=/tmp:rw,noexec,nosuid,size=268435456".to_owned(),
        format!(
            "--mount=type=bind,src={},dst=/fixture,readonly",
            tmp_dir.display()
        ),
        "--entrypoint=/bin/sh".to_owned(),
        image_ref.to_owned(),
        "/fixture/observe.sh".to_owned(),
    ];

    let mut child = Command::new(runtime)
        .args(&args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            let _ = fs::remove_dir_all(&tmp_dir);
            format!("spawn configuration oracle: {e}")
        })?;
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();
    let (stdout_res, stderr_res) = std::thread::scope(|s| {
        let err_h = s.spawn(move || match child_stderr {
            Some(ep) => read_bounded(ep, MAX_ORACLE_OUTPUT_BYTES),
            None => Ok(Vec::new()),
        });
        let out_res = match child_stdout {
            Some(op) => read_bounded(op, MAX_ORACLE_OUTPUT_BYTES),
            None => Ok(Vec::new()),
        };
        let e_res = err_h
            .join()
            .unwrap_or_else(|_| Err("config oracle stderr panicked".to_owned()));
        (out_res, e_res)
    });
    let status = child
        .wait()
        .map_err(|e| format!("wait configuration oracle: {e}"));
    cleanup_container(runtime, &cidfile);
    let _ = fs::remove_dir_all(&tmp_dir);

    let status = status?;
    let stdout = stdout_res?;
    let stderr = stderr_res?;
    if !status.success() {
        return Err(format!(
            "configuration oracle failed ({status}): {}",
            String::from_utf8_lossy(&stderr)
        ));
    }

    let text = String::from_utf8_lossy(&stdout);
    let mut out = ConfigObservations {
        control_sha256: String::new(),
        version: String::new(),
        revision: String::new(),
        scenarios: BTreeMap::new(),
    };
    let mut current = String::new();
    let mut section = String::new();
    let mut done = false;

    for line in text.lines() {
        if let Some(v) = line.strip_prefix("@@control-sha256 ") {
            out.control_sha256 = v.trim().to_owned();
        } else if let Some(v) = line.strip_prefix("@@version ") {
            out.version = v.to_owned();
        } else if let Some(v) = line.strip_prefix("@@revision ") {
            out.revision = v.trim().to_owned();
        } else if let Some(name) = line.strip_prefix("@@begin ") {
            current = name.to_owned();
            section.clear();
            if out.scenarios.contains_key(&current) {
                return Err(format!("configuration oracle observed {current} twice"));
            }
            out.scenarios
                .insert(current.clone(), RawObservedScenario::default());
        } else if line == "@@ready" {
            if let Some(sc) = out.scenarios.get_mut(&current) {
                sc.ready = true;
            }
        } else if line == "@@status" {
            section = "status".to_owned();
        } else if line == "@@exited" {
            section = "exited".to_owned();
        } else if line.starts_with("@@end ") {
            current.clear();
            section.clear();
        } else if line == "@@done" {
            done = true;
        } else if section == "status" && !line.is_empty() {
            if let Some(sc) = out.scenarios.get_mut(&current) {
                sc.status.push_str(line);
            }
        } else if section == "exited" && !line.is_empty() {
            #[derive(Deserialize)]
            struct LogErr {
                #[serde(default)]
                err: String,
            }
            if let Ok(entry) = serde_json::from_str::<LogErr>(line)
                && !entry.err.is_empty()
                && let Some(sc) = out.scenarios.get_mut(&current)
                && sc.err.is_empty()
            {
                sc.err = entry.err;
            }
        }
    }
    if !done {
        return Err("configuration oracle did not finish (missing @@done)".to_owned());
    }
    for name in std::iter::once("control").chain(fixtures.iter().map(|f| f.name.as_str())) {
        let Some(sc) = out.scenarios.get(name) else {
            return Err(format!("configuration oracle did not observe {name}"));
        };
        if sc.ready && sc.status.is_empty() {
            return Err(format!("configuration oracle {name}: ready without status"));
        }
        if !sc.ready && sc.err.is_empty() {
            return Err(format!("configuration oracle {name}: exited without error"));
        }
    }
    Ok(out)
}

fn parse_prom_duration_ns(text: &str) -> Result<i64, String> {
    if text.is_empty() || text == "0s" || text == "0" {
        return Ok(0);
    }
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut total = 0i64;
    while i < bytes.len() {
        let d_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == d_start {
            return Err(format!("unparsable reference duration {text:?}"));
        }
        let n: i64 = text[d_start..i]
            .parse()
            .map_err(|_| format!("unparsable reference duration {text:?}"))?;
        let u_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let mult: i64 = match &text[u_start..i] {
            "y" => 365 * 24 * 3_600_000_000_000,
            "w" => 7 * 24 * 3_600_000_000_000,
            "d" => 24 * 3_600_000_000_000,
            "h" => 3_600_000_000_000,
            "m" => 60_000_000_000,
            "s" => 1_000_000_000,
            "ms" => 1_000_000,
            _ => return Err(format!("unparsable reference duration {text:?}")),
        };
        total = total.saturating_add(n.saturating_mul(mult));
    }
    Ok(total)
}

fn parse_prom_bytes(text: &str) -> Result<i64, String> {
    if text.is_empty() {
        return Ok(0);
    }
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut total = 0i64;
    while i < bytes.len() {
        let d_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == d_start {
            return Err(format!("unparsable reference size {text:?}"));
        }
        let n: i64 = text[d_start..i]
            .parse()
            .map_err(|_| format!("unparsable reference size {text:?}"))?;
        let u_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let mult: i64 = match &text[u_start..i] {
            "EiB" => 1i64 << 60,
            "PiB" => 1i64 << 50,
            "TiB" => 1i64 << 40,
            "GiB" => 1i64 << 30,
            "MiB" => 1i64 << 20,
            "KiB" => 1i64 << 10,
            "B" => 1,
            _ => return Err(format!("unparsable reference size {text:?}")),
        };
        total = total.saturating_add(n.saturating_mul(mult));
    }
    Ok(total)
}

fn project_reference_configuration(
    profile_id: &str,
    status_json: &str,
) -> Result<ConfigurationObservation, String> {
    #[derive(Deserialize)]
    struct StatusData {
        yaml: String,
    }
    #[derive(Deserialize)]
    struct StatusResp {
        status: String,
        data: StatusData,
    }
    let st: StatusResp = serde_json::from_str(status_json)
        .map_err(|e| format!("decode reference status JSON: {e}"))?;
    if st.status != "success" || st.data.yaml.is_empty() {
        return Err("reference served no effective configuration".to_owned());
    }

    #[derive(Default, Deserialize)]
    struct PromGlobal {
        #[serde(default)]
        scrape_interval: String,
        #[serde(default)]
        scrape_timeout: String,
        #[serde(default)]
        evaluation_interval: String,
        #[serde(default)]
        scrape_protocols: Option<Vec<String>>,
        #[serde(default)]
        scrape_native_histograms: bool,
        #[serde(default)]
        metric_name_validation_scheme: String,
        #[serde(default)]
        body_size_limit: String,
        #[serde(default)]
        sample_limit: u64,
        #[serde(default)]
        target_limit: u64,
        #[serde(default)]
        label_limit: u64,
        #[serde(default)]
        label_name_length_limit: u64,
        #[serde(default)]
        label_value_length_limit: u64,
        #[serde(default)]
        keep_dropped_targets: u64,
    }
    #[derive(Default, Deserialize)]
    struct PromJob {
        #[serde(default)]
        job_name: String,
        #[serde(default)]
        honor_labels: bool,
        #[serde(default)]
        honor_timestamps: bool,
        #[serde(default)]
        track_timestamps_staleness: bool,
        #[serde(default)]
        scrape_interval: String,
        #[serde(default)]
        scrape_timeout: String,
        #[serde(default)]
        scrape_protocols: Option<Vec<String>>,
        #[serde(default)]
        fallback_scrape_protocol: String,
        #[serde(default)]
        scrape_native_histograms: bool,
        #[serde(default)]
        metric_name_validation_scheme: String,
        #[serde(default)]
        metric_name_escaping_scheme: String,
        #[serde(default)]
        body_size_limit: String,
        #[serde(default)]
        sample_limit: u64,
        #[serde(default)]
        target_limit: u64,
        #[serde(default)]
        label_limit: u64,
        #[serde(default)]
        label_name_length_limit: u64,
        #[serde(default)]
        label_value_length_limit: u64,
        #[serde(default)]
        keep_dropped_targets: u64,
    }
    #[derive(Default, Deserialize)]
    struct PromStatusCfg {
        #[serde(default)]
        global: PromGlobal,
        #[serde(default)]
        scrape_configs: Vec<PromJob>,
    }

    let cfg: PromStatusCfg = serde_saphyr::from_str(&st.data.yaml)
        .map_err(|e| format!("parse reference effective YAML: {e}"))?;
    let is_3135 = profile_id == PROFILE_PROMQL_3_13_5;
    let mut vals = BTreeMap::new();
    let fmt_list = |opt: &Option<Vec<String>>| -> String {
        match opt {
            None => "<unset>".to_owned(),
            Some(v) => v.join(","),
        }
    };

    vals.insert(
        "global.scrape_interval".to_owned(),
        parse_prom_duration_ns(&cfg.global.scrape_interval)?.to_string(),
    );
    vals.insert(
        "global.scrape_timeout".to_owned(),
        parse_prom_duration_ns(&cfg.global.scrape_timeout)?.to_string(),
    );
    vals.insert(
        "global.evaluation_interval".to_owned(),
        parse_prom_duration_ns(&cfg.global.evaluation_interval)?.to_string(),
    );
    vals.insert(
        "global.scrape_protocols".to_owned(),
        fmt_list(&cfg.global.scrape_protocols),
    );
    vals.insert(
        "global.body_size_limit".to_owned(),
        parse_prom_bytes(&cfg.global.body_size_limit)?.to_string(),
    );
    vals.insert(
        "global.sample_limit".to_owned(),
        cfg.global.sample_limit.to_string(),
    );
    vals.insert(
        "global.target_limit".to_owned(),
        cfg.global.target_limit.to_string(),
    );
    vals.insert(
        "global.label_limit".to_owned(),
        cfg.global.label_limit.to_string(),
    );
    vals.insert(
        "global.label_name_length_limit".to_owned(),
        cfg.global.label_name_length_limit.to_string(),
    );
    vals.insert(
        "global.label_value_length_limit".to_owned(),
        cfg.global.label_value_length_limit.to_string(),
    );
    vals.insert(
        "global.keep_dropped_targets".to_owned(),
        cfg.global.keep_dropped_targets.to_string(),
    );
    if is_3135 {
        vals.insert(
            "global.scrape_native_histograms".to_owned(),
            cfg.global.scrape_native_histograms.to_string(),
        );
        vals.insert(
            "global.metric_name_validation_scheme".to_owned(),
            cfg.global.metric_name_validation_scheme.clone(),
        );
    }

    let mut names = Vec::with_capacity(cfg.scrape_configs.len());
    for j in &cfg.scrape_configs {
        names.push(j.job_name.clone());
        let p = format!("job:{}", j.job_name);
        vals.insert(
            format!("{p}.scrape_interval"),
            parse_prom_duration_ns(&j.scrape_interval)?.to_string(),
        );
        vals.insert(
            format!("{p}.scrape_timeout"),
            parse_prom_duration_ns(&j.scrape_timeout)?.to_string(),
        );
        vals.insert(
            format!("{p}.scrape_protocols"),
            fmt_list(&j.scrape_protocols),
        );
        vals.insert(
            format!("{p}.fallback_scrape_protocol"),
            if j.fallback_scrape_protocol.is_empty() {
                "<unset>".to_owned()
            } else {
                j.fallback_scrape_protocol.clone()
            },
        );
        vals.insert(format!("{p}.honor_labels"), j.honor_labels.to_string());
        vals.insert(
            format!("{p}.honor_timestamps"),
            j.honor_timestamps.to_string(),
        );
        vals.insert(
            format!("{p}.track_timestamps_staleness"),
            j.track_timestamps_staleness.to_string(),
        );
        vals.insert(
            format!("{p}.body_size_limit"),
            parse_prom_bytes(&j.body_size_limit)?.to_string(),
        );
        vals.insert(format!("{p}.sample_limit"), j.sample_limit.to_string());
        vals.insert(format!("{p}.target_limit"), j.target_limit.to_string());
        vals.insert(format!("{p}.label_limit"), j.label_limit.to_string());
        vals.insert(
            format!("{p}.label_name_length_limit"),
            j.label_name_length_limit.to_string(),
        );
        vals.insert(
            format!("{p}.label_value_length_limit"),
            j.label_value_length_limit.to_string(),
        );
        vals.insert(
            format!("{p}.keep_dropped_targets"),
            j.keep_dropped_targets.to_string(),
        );
        if is_3135 {
            vals.insert(
                format!("{p}.scrape_native_histograms"),
                j.scrape_native_histograms.to_string(),
            );
            vals.insert(
                format!("{p}.metric_name_validation_scheme"),
                j.metric_name_validation_scheme.clone(),
            );
            vals.insert(
                format!("{p}.metric_name_escaping_scheme"),
                j.metric_name_escaping_scheme.clone(),
            );
        }
    }
    vals.insert("jobs".to_owned(), names.join(","));
    Ok(ConfigurationObservation {
        accepted: true,
        error_family: String::new(),
        values: vals,
    })
}

fn classify_reference_configuration_error(text: &str) -> Result<String, String> {
    let trimmed = text.trim();
    let msg = if let Some(rest) = trimmed.strip_prefix("parsing YAML file ")
        && let Some((_, after)) = rest.split_once(": ")
    {
        after
    } else {
        trimmed
    };
    let mut scope = "global".to_owned();
    if let Some(pos) = msg.find("for scrape config with job name \"") {
        let rest = &msg[pos + "for scrape config with job name \"".len()..];
        if let Some(end) = rest.find('"') {
            scope = format!("job:{}", &rest[..end]);
        }
    }
    let family = if msg.starts_with("global scrape timeout greater than scrape interval")
        || msg.starts_with("scrape timeout greater than scrape interval for scrape config")
    {
        sp_query::promql::config::PROM_CONFIG_TIMEOUT_EXCEEDS_INTERVAL
    } else if msg.starts_with("scrape_protocols cannot be empty") {
        sp_query::promql::config::PROM_CONFIG_PROTOCOLS_EMPTY
    } else if msg.starts_with("duplicated protocol in scrape_protocols") {
        sp_query::promql::config::PROM_CONFIG_PROTOCOLS_DUPLICATE
    } else if msg.starts_with("scrape_protocols: unknown scrape protocol") {
        sp_query::promql::config::PROM_CONFIG_PROTOCOLS_UNKNOWN
    } else if msg.starts_with("invalid fallback_scrape_protocol") {
        sp_query::promql::config::PROM_CONFIG_FALLBACK_UNKNOWN
    } else if msg.starts_with("not a valid duration string")
        || (msg.starts_with("unknown unit") && msg.contains("in duration"))
    {
        scope = "document".to_owned();
        sp_query::promql::config::PROM_CONFIG_INVALID_DURATION
    } else if msg.starts_with("units: ") {
        scope = "document".to_owned();
        sp_query::promql::config::PROM_CONFIG_INVALID_SIZE
    } else if msg.starts_with("yaml: unmarshal errors:") {
        scope = "document".to_owned();
        let first = msg
            .lines()
            .skip(1)
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("");
        if first.contains("not found in type") {
            sp_query::promql::config::PROM_CONFIG_UNKNOWN_FIELD
        } else if first.contains("cannot unmarshal") || first.contains("already set") {
            sp_query::promql::config::PROM_CONFIG_INVALID_VALUE
        } else {
            return Err(format!("unclassified reference YAML error {first:?}"));
        }
    } else if msg.starts_with("unrecognized ValidationScheme") {
        scope = "document".to_owned();
        sp_query::promql::config::PROM_CONFIG_VALIDATION_UNKNOWN
    } else if msg.starts_with("unknown scrape config name escaping method") {
        scope = "scrape".to_owned();
        sp_query::promql::config::PROM_CONFIG_ESCAPING_UNKNOWN
    } else if msg.starts_with("unknown global name escaping method") {
        scope = "global".to_owned();
        sp_query::promql::config::PROM_CONFIG_ESCAPING_UNKNOWN
    } else if msg
        .starts_with("utf8 metric names requested but validation scheme is not set to UTF8")
    {
        scope = "scrape".to_owned();
        sp_query::promql::config::PROM_CONFIG_ESCAPING_NEEDS_UTF8
    } else {
        return Err(format!(
            "unclassified reference configuration error {msg:?}"
        ));
    };
    Ok(format!("{family}@{scope}"))
}

fn parse_prom_version_line(line: &str) -> Option<(String, String)> {
    let rest = line.strip_prefix("prometheus, version ")?;
    let (ver, tail) = rest.split_once(" (branch: ")?;
    let (_, rev_part) = tail.split_once("revision: ")?;
    let rev = rev_part.split(')').next()?;
    if rev.len() == 40 && rev.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Some((ver.to_owned(), rev.to_owned()))
    } else {
        None
    }
}

pub fn run_promql_configuration_phase(
    lock: &SourceLock,
    query_dir: &Path,
    cases_paths: &[&Path],
    runtime: &str,
) -> Result<ConfigurationPhaseReport, String> {
    validate_source_lock(lock)?;
    let _ = load_inventory(lock, query_dir.join("obligations.json"), query_dir)?;
    if cases_paths.is_empty() {
        return Err("configuration case files required".to_owned());
    }

    #[derive(Deserialize)]
    struct ConfigSuite {
        phase: String,
        cases: Vec<ConfigurationCase>,
    }
    let mut all_cases = Vec::new();
    for path in cases_paths {
        let key = case_lock_key(path);
        let suite: ConfigSuite = read_locked_json(lock, &key, path)?;
        if suite.phase != "configuration" || suite.cases.is_empty() {
            return Err(format!("invalid configuration suite {}", path.display()));
        }
        all_cases.extend(suite.cases);
    }

    let mut by_profile: BTreeMap<String, Vec<ConfigurationCase>> = BTreeMap::new();
    for c in all_cases {
        for pid in &c.profiles {
            by_profile.entry(pid.clone()).or_default().push(c.clone());
        }
    }
    if by_profile.len() != 2 {
        return Err("configuration comparison requires both PromQL profiles".to_owned());
    }

    let mut report = ConfigurationPhaseReport {
        phase: "configuration".to_owned(),
        provenance: ObservationProvenance::OciOracle,
        cases: Vec::new(),
        compared: 0,
        scenarios: 0,
        failed: 0,
    };

    for source in &lock.profiles {
        let Some(rows) = by_profile.get(&source.id) else {
            continue;
        };
        let co = verify_configuration_oracle(query_dir, source)?;
        let control_bytes = fs::read(query_dir.join(&co.configuration_file))
            .map_err(|e| format!("read {}: {e}", co.configuration_file))?;
        let control_yaml = String::from_utf8(control_bytes)
            .map_err(|e| format!("utf8 {}: {e}", co.configuration_file))?;

        let mut fixtures = Vec::new();
        for (i, c) in rows.iter().enumerate() {
            for (j, s) in c.scenarios.iter().enumerate() {
                fixtures.push(ConfigFixture {
                    name: format!("s{i:03}-{j:03}"),
                    features: s.features.clone(),
                    config: s.config.clone(),
                });
            }
        }
        let (image_ref, rebuilt) = resolve_oracle_image(
            runtime,
            &co.image_id,
            &co.image,
            co.content_identity.as_ref(),
        )?;
        let observed = run_configuration_observer(runtime, &image_ref, &fixtures)?;
        let want_ver = source
            .id
            .strip_prefix("promql-prometheus-")
            .unwrap_or(&source.id);
        let Some((got_ver, got_rev)) = parse_prom_version_line(&observed.version) else {
            return Err(format!(
                "{}: unparsable configuration oracle version {:?}",
                source.id, observed.version
            ));
        };
        if got_ver != want_ver || got_rev != source.commit || observed.revision != source.commit {
            return Err(format!(
                "{}: observed binary {} ({}) is not pinned {}",
                source.id, got_ver, got_rev, source.commit
            ));
        }
        if observed.control_sha256 != co.configuration_file_sha256 {
            return Err(format!(
                "{}: image control file sha256 {} != lock {}",
                source.id, observed.control_sha256, co.configuration_file_sha256
            ));
        }
        let mut identity = OracleIdentity {
            profile: source.id.clone(),
            revision: got_rev,
            version: got_ver,
            image_sha256: co
                .image_id
                .strip_prefix("sha256:")
                .unwrap_or(&co.image_id)
                .to_owned(),
            configuration_sha256: co.configuration_file_sha256.clone(),
            resolved_image_id: String::new(),
            identity_basis: String::new(),
        };
        if rebuilt {
            identity.resolved_image_id = image_ref;
            identity.identity_basis = IDENTITY_BASIS_CONTENT.to_owned();
        }

        let project = |name: &str| -> Result<ConfigurationObservation, String> {
            let sc = &observed.scenarios[name];
            if sc.ready {
                project_reference_configuration(&source.id, &sc.status)
            } else {
                let error_family = classify_reference_configuration_error(&sc.err)?;
                Ok(ConfigurationObservation {
                    accepted: false,
                    error_family,
                    values: BTreeMap::new(),
                })
            }
        };

        // Control scenario verification
        let ctl_sc = ConfigurationScenario {
            name: "control".to_owned(),
            features: Vec::new(),
            config: control_yaml,
            accepted: true,
            error_family: String::new(),
        };
        let ctl_ref = project("control")?;
        let ctl_own = observe_owned_configuration(&source.id, &[], &ctl_sc.config);
        let ctl_diffs = compare_configuration(&ctl_sc, &ctl_ref, &ctl_own);
        if !ctl_diffs.is_empty() {
            let msg: Vec<String> = ctl_diffs
                .iter()
                .map(|m| format!("{}: ref={}, own={}", m.field, m.want, m.got))
                .collect();
            return Err(format!(
                "{}: configuration oracle control failed: {}",
                source.id,
                msg.join("; ")
            ));
        }

        for (i, c) in rows.iter().enumerate() {
            let mut case_mismatches = Vec::new();
            let mut sc_comps = Vec::new();
            for (j, s) in c.scenarios.iter().enumerate() {
                let name = format!("s{i:03}-{j:03}");
                let reference = project(&name)?;
                let owned = observe_owned_configuration(&source.id, &s.features, &s.config);
                let diffs: Vec<String> = compare_configuration(s, &reference, &owned)
                    .into_iter()
                    .map(|m| format!("{}: ref={}, own={}", m.field, m.want, m.got))
                    .collect();
                report.scenarios += 1;
                for d in &diffs {
                    case_mismatches.push(format!("{}: {d}", s.name));
                }
                sc_comps.push(ConfigurationScenarioComparison {
                    name: s.name.clone(),
                    reference,
                    owned,
                    mismatches: diffs,
                });
            }
            report.compared += 1;
            if !case_mismatches.is_empty() {
                report.failed += 1;
            }
            report.cases.push(ConfigurationCaseComparison {
                id: c.id.clone(),
                profile: source.id.clone(),
                oracle: Some(identity.clone()),
                scenarios: sc_comps,
                mismatches: case_mismatches,
            });
        }
    }

    Ok(report)
}

// ---------------------------------------------------------------------------
// 4. LogQL Phase (syntax, pipeline, syntax,pipeline, logql-template, logql-metric)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogQLCaseComparison {
    pub id: String,
    pub profile_identity: String,
    pub feature_set: String,
    pub oracle: Option<OracleIdentity>,
    pub owned: LogQLObservation,
    pub reference: LogQLObservation,
    pub mismatches: Vec<Mismatch>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogQLPhaseReport {
    pub phase: String,
    pub provenance: ObservationProvenance,
    pub compared: usize,
    pub failed: usize,
    pub cases: Vec<LogQLCaseComparison>,
    pub reference_compiler: String,
    pub reference_source_sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub controlled_timezone_sha256: String,
}

#[derive(Deserialize)]
struct LogQLBatch {
    profile: String,
    commit: String,
    compiler: String,
    source_sha256: String,
    #[serde(default)]
    timezone_sha256: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    observations: Vec<LogQLObservation>,
}

fn format_unix_ns_in_zone(ns: i64, zone: &Zone, layout: &str) -> String {
    let secs = ns.div_euclid(1_000_000_000);
    let nanos = ns.rem_euclid(1_000_000_000) as u32;
    let (off, _, abbr) = zone.offset_at(secs);
    let zt = sp_gofmt::zoned_from_unix(secs, nanos, off, abbr);
    sp_gofmt::format_time_layout(&zt, layout)
}

fn compare_logql_clock(
    c: &LogQLCase,
    a: &LogQLObservation,
    b: &LogQLObservation,
) -> Result<(), String> {
    let Some(ref clk) = c.clock_observation else {
        return Err("undeclared clock observation".to_owned());
    };
    let zone = if c.timezone.is_empty() || c.timezone == "UTC" {
        Zone::utc()
    } else {
        Zone::load(&c.timezone).map_err(|e| format!("load timezone {}: {e}", c.timezone))?
    };
    let check_one = |o: &LogQLObservation| -> Result<(String, String), String> {
        let lo: i64 = o
            .clock_start_ns
            .parse()
            .map_err(|_| format!("invalid clock_start_ns {:?}", o.clock_start_ns))?;
        let hi: i64 = o
            .clock_end_ns
            .parse()
            .map_err(|_| format!("invalid clock_end_ns {:?}", o.clock_end_ns))?;
        if hi < lo {
            return Err("invalid wall-clock bracket (hi < lo)".to_owned());
        }
        let out_text = if let Some(ref p) = o.pipeline {
            &p.line
        } else {
            &o.output
        };
        match clk.kind.as_str() {
            "unix" | "unix-seconds" => {
                let n: i64 = out_text
                    .parse()
                    .map_err(|_| format!("non-integer unix clock output {out_text:?}"))?;
                let lo_s = lo.div_euclid(1_000_000_000);
                let hi_s = hi.div_euclid(1_000_000_000);
                if n < lo_s || n > hi_s {
                    return Err(format!(
                        "now observation {n} outside process wall bracket [{lo_s}, {hi_s}]"
                    ));
                }
                Ok((String::new(), String::new()))
            }
            "calendar" => {
                if clk.layout.is_empty() {
                    return Err("calendar observation requires layout".to_owned());
                }
                let left = format_unix_ns_in_zone(lo, &zone, &clk.layout);
                let right = format_unix_ns_in_zone(hi, &zone, &clk.layout);
                if out_text != &left && out_text != &right {
                    return Err(format!(
                        "calendar now {out_text:?} outside wall bracket [{left:?}, {right:?}]"
                    ));
                }
                if hi - lo > 1_000_000_000 {
                    return Err("calendar wall-clock bracket > 1s".to_owned());
                }
                Ok((left, right))
            }
            other => Err(format!("unsupported clock observation kind {other:?}")),
        }
    };
    let (al, ah) = check_one(a)?;
    let (bl, bh) = check_one(b)?;
    let a_out = a.pipeline.as_ref().map_or(a.output.as_str(), |p| &p.line);
    let b_out = b.pipeline.as_ref().map_or(b.output.as_str(), |p| &p.line);
    if clk.kind == "calendar" && al == ah && bl == bh && al == bl && a_out != b_out {
        return Err(format!(
            "calendar outputs differ inside same unit: {a_out:?} vs {b_out:?}"
        ));
    }
    Ok(())
}

fn check_logql_authored(c: &LogQLCase, o: &LogQLObservation) -> Vec<Mismatch> {
    let mut out = Vec::new();
    if let Some(acc) = c.expected.accepted
        && acc != o.accepted
    {
        out.push(Mismatch::new(
            "authored.accepted",
            acc.to_string(),
            o.accepted.to_string(),
        ));
    }
    if !c.expected.r#type.is_empty() && o.result_type != c.expected.r#type {
        out.push(Mismatch::new(
            "authored.type",
            &c.expected.r#type,
            &o.result_type,
        ));
    }
    if !c.expected.category.is_empty() {
        let got_cat = o.error.as_ref().map_or("<none>", |e| e.category.as_str());
        if got_cat != c.expected.category {
            out.push(Mismatch::new(
                "authored.category",
                &c.expected.category,
                got_cat,
            ));
        }
    }
    if let Some(want_ret) = c.expected.retained {
        let Some(ref pipe) = o.pipeline else {
            out.push(Mismatch::new("authored.pipeline", "required", "none"));
            return out;
        };
        if want_ret != pipe.retained {
            out.push(Mismatch::new(
                "authored.retained",
                want_ret.to_string(),
                pipe.retained.to_string(),
            ));
        }
        if let Some(ref want_line) = c.expected.line
            && want_line != &pipe.line
        {
            out.push(Mismatch::new("authored.line", want_line, &pipe.line));
        }
        let mut lbl_map = BTreeMap::new();
        for l in pipe.labels.as_deref().unwrap_or(&[]) {
            lbl_map.insert(l.name.as_str(), l.value.as_str());
        }
        for want_l in &c.expected.labels_subset {
            if lbl_map.get(want_l.name.as_str()).copied() != Some(want_l.value.as_str()) {
                out.push(Mismatch::new(
                    format!("authored.label.{}", want_l.name),
                    &want_l.value,
                    format!("{:?}", lbl_map.get(want_l.name.as_str())),
                ));
            }
        }
        for abs in &c.expected.absent_labels {
            if let Some(v) = lbl_map.get(abs.as_str()) {
                out.push(Mismatch::new(
                    format!("authored.absent-label.{abs}"),
                    "absent",
                    *v,
                ));
            }
        }
        if let Some(ref want_ub) = c.expected.unwrapped_bits
            && pipe.unwrapped_bits.as_deref() != Some(want_ub.as_str())
        {
            out.push(Mismatch::new(
                "authored.unwrap",
                want_ub,
                format!("{:?}", pipe.unwrapped_bits),
            ));
        }
    }
    out
}

pub fn run_logql_phase(
    lock: &SourceLock,
    query_dir: &Path,
    cases_path: &Path,
    profile_dir: Option<&Path>,
    runtime: &str,
    phase: &str,
) -> Result<LogQLPhaseReport, String> {
    validate_source_lock(lock)?;
    let _ = load_inventory(lock, query_dir.join("obligations.json"), query_dir)?;
    let registry = load_locked_registry(lock, profile_dir)?;
    let source = find_source_profile(lock, PROFILE_LOGQL_3_5_2)?.clone();
    let cfg = read_profile_configuration(&source, query_dir)?;

    let wanted: BTreeSet<&str> = phase.split(',').collect();
    for &p in &wanted {
        if !matches!(p, "syntax" | "pipeline" | "logql-template" | "logql-metric") {
            return Err(format!("unknown LogQL comparison phase {p:?}"));
        }
    }

    let key = case_lock_key(cases_path);
    let raw_bytes = read_locked_bytes(lock, &key, cases_path)?;
    let doc: Value = serde_json::from_slice(&raw_bytes)
        .map_err(|e| format!("decode {}: {e}", cases_path.display()))?;
    let doc_phase = doc
        .get("phase")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let raw_cases = doc
        .get("cases")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing cases array in {}", cases_path.display()))?;

    let mut groups: BTreeMap<Vec<String>, Vec<(LogQLCase, Value)>> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut observed_phases = BTreeSet::new();
    let mut total_rows = 0usize;

    for rc in raw_cases {
        let mut tc: LogQLCase = serde_json::from_value(rc.clone())
            .map_err(|e| format!("decode LogQL case in {}: {e}", cases_path.display()))?;
        if tc.phase.is_empty() {
            tc.phase = doc_phase.clone();
        }
        if !wanted.contains(tc.phase.as_str()) {
            continue;
        }
        if tc.id.is_empty() || tc.profiles != vec![PROFILE_LOGQL_3_5_2.to_owned()] {
            return Err(format!("unscoped LogQL case {:?}", tc.id));
        }
        if !seen.insert(tc.id.clone()) {
            return Err(format!("duplicate LogQL case {}", tc.id));
        }
        observed_phases.insert(tc.phase.clone());
        total_rows += 1;

        let mut enabled = tc.enabled_features.clone();
        enabled.sort();
        let mut raw_with_phase = rc.clone();
        if let Some(obj) = raw_with_phase.as_object_mut() {
            obj.entry("phase".to_owned())
                .or_insert_with(|| Value::String(tc.phase.clone()));
        }
        groups
            .entry(enabled)
            .or_default()
            .push((tc, raw_with_phase));
    }

    if observed_phases.len() != wanted.len() || total_rows == 0 {
        return Err(format!(
            "requested LogQL phase {phase} has no applicable rows in {}",
            cases_path.display()
        ));
    }

    let mut report = LogQLPhaseReport {
        phase: phase.to_owned(),
        provenance: ObservationProvenance::OciOracle,
        compared: 0,
        failed: 0,
        cases: Vec::new(),
        reference_compiler: String::new(),
        reference_source_sha256: String::new(),
        controlled_timezone_sha256: String::new(),
    };

    let tz_digest = sp_model::timezone::dataset_digest();

    for (enabled, rows) in groups {
        let enabled_refs: Vec<&str> = enabled.iter().map(String::as_str).collect();
        let profile = registry
            .resolve_enabled(PROFILE_LOGQL_3_5_2, &enabled_refs)
            .map_err(|e| format!("resolve LogQL {enabled:?}: {e}"))?;
        let lookback = profile
            .config_i64("instant_log_lookback_ns")
            .unwrap_or(600_000_000_000);
        let sketch_heap = profile
            .config_i64("count_min_sketch_heap_size")
            .unwrap_or(1000);
        let needs_tz = profile
            .configuration
            .contains_key("timezone_dataset_sha256")
            || rows.iter().any(|(c, _)| c.phase == "logql-template");

        let raw_list: Vec<Value> = rows.iter().map(|(_, r)| r.clone()).collect();
        let mut logql_in = Map::new();
        logql_in.insert("profile".to_owned(), Value::String(profile.id.clone()));
        logql_in.insert("commit".to_owned(), Value::String(profile.commit.clone()));
        logql_in.insert(
            "profile_identity".to_owned(),
            Value::String(profile.identity.clone()),
        );
        logql_in.insert(
            "feature_set".to_owned(),
            Value::String(profile.active_feature_set.id.clone()),
        );
        logql_in.insert(
            "configuration_hash".to_owned(),
            Value::String(profile.configuration_hash.clone()),
        );
        logql_in.insert(
            "enabled_features".to_owned(),
            serde_json::to_value(&profile.active_feature_set.enabled).unwrap(),
        );
        logql_in.insert("phase".to_owned(), Value::String(phase.to_owned()));
        if needs_tz {
            logql_in.insert(
                "timezone_sha256".to_owned(),
                Value::String(tz_digest.clone()),
            );
        }
        logql_in.insert("cases".to_owned(), Value::Array(raw_list));
        logql_in.insert(
            "lookback_ns".to_owned(),
            Value::String(lookback.to_string()),
        );
        logql_in.insert("sketch_heap".to_owned(), Value::from(sketch_heap));

        let payload = serde_json::to_vec(&serde_json::json!({
            "phase": phase,
            "logql": Value::Object(logql_in),
        }))
        .map_err(|e| e.to_string())?;

        let actual = run_oracle(&OracleRun {
            profile: source.clone(),
            input: payload,
            configuration: cfg.clone(),
            runtime: runtime.to_owned(),
        })?;
        if actual.kind != "logql" {
            return Err(format!("expected logql oracle batch, got {}", actual.kind));
        }
        let batch: LogQLBatch = match actual.logql {
            Some(v) => {
                serde_json::from_value(v).map_err(|e| format!("decode logql oracle batch: {e}"))?
            }
            None => return Err("missing native logql oracle batch".to_owned()),
        };
        if batch.profile != PROFILE_LOGQL_3_5_2
            || batch.commit != source.commit
            || batch.source_sha256 != source.source_sha256
            || batch.observations.len() != rows.len()
        {
            return Err(format!(
                "logql batch identity/count mismatch: obs={}/{}",
                batch.observations.len(),
                rows.len()
            ));
        }
        report.reference_compiler = batch.compiler;
        report.reference_source_sha256 = batch.source_sha256;
        if needs_tz && !batch.timezone_sha256.is_empty() && batch.timezone_sha256 != tz_digest {
            return Err(format!(
                "logql timezone dataset digest mismatch: oracle={}, owned={tz_digest}",
                batch.timezone_sha256
            ));
        }
        if !batch.timezone_sha256.is_empty() {
            report.controlled_timezone_sha256 = batch.timezone_sha256;
        }

        for ((c, _), reference) in rows.into_iter().zip(batch.observations) {
            let owned = observe_owned_logql(&c, &profile)?;
            let mut diff = compare_logql(&reference, &owned);
            if c.clock_observation.is_some() && reference.error.is_none() && owned.error.is_none() {
                match compare_logql_clock(&c, &reference, &owned) {
                    Err(e) => diff.push(Mismatch::new(
                        "clock.observation",
                        "declared real-wall bracket",
                        e,
                    )),
                    Ok(()) => {
                        diff.retain(|m| m.field != "output" && m.field != "pipeline");
                        if let (Some(rp), Some(op)) = (&reference.pipeline, &owned.pipeline) {
                            let mut a = rp.clone();
                            let mut b = op.clone();
                            a.line.clear();
                            b.line.clear();
                            if a != b {
                                diff.push(Mismatch::new(
                                    "pipeline.except-clock-line",
                                    format!("{a:?}"),
                                    format!("{b:?}"),
                                ));
                            }
                        }
                    }
                }
            }
            diff.extend(check_logql_authored(&c, &owned));
            report.compared += 1;
            if !diff.is_empty() {
                report.failed += 1;
            }
            report.cases.push(LogQLCaseComparison {
                id: c.id,
                profile_identity: profile.identity.clone(),
                feature_set: profile.active_feature_set.id.clone(),
                oracle: actual.oracle.clone(),
                owned,
                reference,
                mismatches: diff,
            });
        }
    }

    if report.compared == 0 || report.compared != total_rows {
        return Err("unobserved applicable LogQL rows".to_owned());
    }
    Ok(report)
}

// ---------------------------------------------------------------------------
// 5. Full Release Phase Execution across all release-cases.json files
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReleasePhaseFileSummary {
    pub path: String,
    pub language: String,
    pub phase: String,
    pub compared: usize,
    pub failed: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReleaseRowFailure {
    pub file: String,
    pub phase: String,
    pub profile: String,
    pub id: String,
    pub problems: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReleasePhasesReport {
    pub provenance: ObservationProvenance,
    pub files_total: usize,
    pub files_executed: usize,
    pub total_rows: usize,
    pub matched_rows: usize,
    pub mismatched_rows: usize,
    pub unrun_rows: usize,
    pub profiles_observed: BTreeSet<String>,
    pub file_summaries: Vec<ReleasePhaseFileSummary>,
    #[serde(default)]
    pub failures: Vec<ReleaseRowFailure>,
}

/// Runs EVERY locked file in `conformance/query/release-cases.json` against the real OCI oracles
/// and owned `sp-query` engines, failing closed on ANY mismatch, unrun row, missing `OracleIdentity`,
/// or duplicate observation across files (`O63-1`, `O109-11`).
pub fn run_release_phases(
    lock: &SourceLock,
    query_dir: &Path,
    profile_dir: Option<&Path>,
    runtime: &str,
    manifest: &ReleaseCaseManifest,
) -> Result<ReleasePhasesReport, String> {
    validate_source_lock(lock)?;
    let _ = load_inventory(lock, query_dir.join("obligations.json"), query_dir)?;
    let _ = load_locked_registry(lock, profile_dir)?;
    if manifest.schema != "soundpost-query-release-cases/1" || manifest.files.is_empty() {
        return Err("invalid release-cases.json manifest".to_owned());
    }

    let mut out = ReleasePhasesReport {
        provenance: ObservationProvenance::OciOracle,
        files_total: manifest.files.len(),
        files_executed: 0,
        total_rows: 0,
        matched_rows: 0,
        mismatched_rows: 0,
        unrun_rows: 0,
        profiles_observed: BTreeSet::new(),
        file_summaries: Vec::with_capacity(manifest.files.len()),
        failures: Vec::new(),
    };

    let mut seen_rows: BTreeSet<(String, String)> = BTreeSet::new();

    for f in &manifest.files {
        let full_path = query_dir.join(&f.path);
        let tag = format!("{}:{}", f.language, f.phase);
        match (f.language.as_str(), f.phase.as_str()) {
            ("promql", "syntax") => {
                match run_promql_syntax_phase(lock, query_dir, &full_path, profile_dir, runtime) {
                    Ok(rep) => {
                        out.files_executed += 1;
                        let mut file_failed = 0usize;
                        for c in &rep.cases {
                            out.total_rows += 1;
                            out.profiles_observed.insert(c.profile.clone());
                            let mut probs = c.mismatches.clone();
                            if c.oracle.is_none() {
                                probs.push("missing verified OracleIdentity".to_owned());
                            }
                            if !seen_rows.insert((c.profile.clone(), c.id.clone())) {
                                probs.push("observed by two case files".to_owned());
                            }
                            if probs.is_empty() {
                                out.matched_rows += 1;
                            } else {
                                out.mismatched_rows += 1;
                                file_failed += 1;
                                out.failures.push(ReleaseRowFailure {
                                    file: f.path.clone(),
                                    phase: tag.clone(),
                                    profile: c.profile.clone(),
                                    id: c.id.clone(),
                                    problems: probs,
                                });
                            }
                        }
                        out.file_summaries.push(ReleasePhaseFileSummary {
                            path: f.path.clone(),
                            language: f.language.clone(),
                            phase: f.phase.clone(),
                            compared: rep.compared,
                            failed: file_failed,
                            error: String::new(),
                        });
                    }
                    Err(e) => {
                        out.unrun_rows += 1;
                        out.file_summaries.push(ReleasePhaseFileSummary {
                            path: f.path.clone(),
                            language: f.language.clone(),
                            phase: f.phase.clone(),
                            compared: 0,
                            failed: 0,
                            error: e,
                        });
                    }
                }
            }
            ("promql", "configuration") => {
                match run_promql_configuration_phase(
                    lock,
                    query_dir,
                    &[full_path.as_path()],
                    runtime,
                ) {
                    Ok(rep) => {
                        out.files_executed += 1;
                        let mut file_failed = 0usize;
                        for c in &rep.cases {
                            out.total_rows += 1;
                            out.profiles_observed.insert(c.profile.clone());
                            let mut probs = c.mismatches.clone();
                            if c.oracle.is_none() {
                                probs.push("missing verified OracleIdentity".to_owned());
                            }
                            if !seen_rows.insert((c.profile.clone(), c.id.clone())) {
                                probs.push("observed by two case files".to_owned());
                            }
                            if probs.is_empty() {
                                out.matched_rows += 1;
                            } else {
                                out.mismatched_rows += 1;
                                file_failed += 1;
                                out.failures.push(ReleaseRowFailure {
                                    file: f.path.clone(),
                                    phase: tag.clone(),
                                    profile: c.profile.clone(),
                                    id: c.id.clone(),
                                    problems: probs,
                                });
                            }
                        }
                        out.file_summaries.push(ReleasePhaseFileSummary {
                            path: f.path.clone(),
                            language: f.language.clone(),
                            phase: f.phase.clone(),
                            compared: rep.compared,
                            failed: file_failed,
                            error: String::new(),
                        });
                    }
                    Err(e) => {
                        out.unrun_rows += 1;
                        out.file_summaries.push(ReleasePhaseFileSummary {
                            path: f.path.clone(),
                            language: f.language.clone(),
                            phase: f.phase.clone(),
                            compared: 0,
                            failed: 0,
                            error: e,
                        });
                    }
                }
            }
            ("promql", "evaluation") => {
                match run_promql_evaluation_phase(
                    lock,
                    query_dir,
                    &[full_path.as_path()],
                    profile_dir,
                    runtime,
                ) {
                    Ok(rep) => {
                        out.files_executed += 1;
                        let mut file_failed = 0usize;
                        for c in &rep.cases {
                            out.total_rows += 1;
                            out.profiles_observed.insert(c.profile.clone());
                            let mut probs: Vec<String> = c
                                .mismatches
                                .iter()
                                .map(|m| format!("{}: ref={}, own={}", m.field, m.want, m.got))
                                .collect();
                            if c.oracle.is_none() {
                                probs.push("missing verified OracleIdentity".to_owned());
                            }
                            if !seen_rows.insert((c.profile.clone(), c.id.clone())) {
                                probs.push("observed by two case files".to_owned());
                            }
                            if probs.is_empty() {
                                out.matched_rows += 1;
                            } else {
                                out.mismatched_rows += 1;
                                file_failed += 1;
                                out.failures.push(ReleaseRowFailure {
                                    file: f.path.clone(),
                                    phase: tag.clone(),
                                    profile: c.profile.clone(),
                                    id: c.id.clone(),
                                    problems: probs,
                                });
                            }
                        }
                        out.file_summaries.push(ReleasePhaseFileSummary {
                            path: f.path.clone(),
                            language: f.language.clone(),
                            phase: f.phase.clone(),
                            compared: rep.compared,
                            failed: file_failed,
                            error: String::new(),
                        });
                    }
                    Err(e) => {
                        out.unrun_rows += 1;
                        out.file_summaries.push(ReleasePhaseFileSummary {
                            path: f.path.clone(),
                            language: f.language.clone(),
                            phase: f.phase.clone(),
                            compared: 0,
                            failed: 0,
                            error: e,
                        });
                    }
                }
            }
            ("logql", p) => {
                match run_logql_phase(lock, query_dir, &full_path, profile_dir, runtime, p) {
                    Ok(rep) => {
                        out.files_executed += 1;
                        let mut file_failed = 0usize;
                        for c in &rep.cases {
                            out.total_rows += 1;
                            out.profiles_observed.insert(PROFILE_LOGQL_3_5_2.to_owned());
                            let mut probs: Vec<String> = c
                                .mismatches
                                .iter()
                                .map(|m| format!("{}: ref={}, own={}", m.field, m.want, m.got))
                                .collect();
                            if c.oracle.is_none() {
                                probs.push("missing verified OracleIdentity".to_owned());
                            }
                            if !seen_rows.insert((PROFILE_LOGQL_3_5_2.to_owned(), c.id.clone())) {
                                probs.push("observed by two case files".to_owned());
                            }
                            if probs.is_empty() {
                                out.matched_rows += 1;
                            } else {
                                out.mismatched_rows += 1;
                                file_failed += 1;
                                out.failures.push(ReleaseRowFailure {
                                    file: f.path.clone(),
                                    phase: tag.clone(),
                                    profile: PROFILE_LOGQL_3_5_2.to_owned(),
                                    id: c.id.clone(),
                                    problems: probs,
                                });
                            }
                        }
                        out.file_summaries.push(ReleasePhaseFileSummary {
                            path: f.path.clone(),
                            language: f.language.clone(),
                            phase: f.phase.clone(),
                            compared: rep.compared,
                            failed: file_failed,
                            error: String::new(),
                        });
                    }
                    Err(e) => {
                        out.unrun_rows += 1;
                        out.file_summaries.push(ReleasePhaseFileSummary {
                            path: f.path.clone(),
                            language: f.language.clone(),
                            phase: f.phase.clone(),
                            compared: 0,
                            failed: 0,
                            error: e,
                        });
                    }
                }
            }
            (lang, ph) => {
                return Err(format!(
                    "unsupported language/phase {lang}/{ph} in {}",
                    f.path
                ));
            }
        }
    }

    Ok(out)
}
