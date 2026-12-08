// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Pinned query language profile manifests and deterministic feature-set resolution
//! (`plan4` Task 4.3, obligations `D8-1`, `R04-1`).
//!
//! Supported pinned profiles:
//! - `promql-prometheus-3.1.0` (4 feature sets: 2 boolean gates)
//! - `promql-prometheus-3.13.5` (128 feature sets: 7 boolean gates)
//! - `logql-loki-3.5.2` (64 feature sets: 6 boolean gates)
//!
//! Unknown profiles, unknown/unimplemented feature gates, and incomplete manifests
//! fail closed.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sp_model::{format_hash_hex, sha256};

use crate::syntax::QueryError;

pub const PROFILE_PROMQL_3_1_0: &str = "promql-prometheus-3.1.0";
pub const PROFILE_PROMQL_3_13_5: &str = "promql-prometheus-3.13.5";
pub const PROFILE_LOGQL_3_5_2: &str = "logql-loki-3.5.2";

pub const COMMIT_PROMQL_3_1_0: &str = "7086161a93b262aa0949dbf2aba15a5a7b13e0a3";
pub const COMMIT_PROMQL_3_13_5: &str = "f497435984d1ca1d84cda5ed309387ac2eb1f8f6";
pub const COMMIT_LOGQL_3_5_2: &str = "257d2f62bf8a81b44dea6fe88968d1d28c8e01e7";

pub const PROMQL_3_1_0_GATES: &[&str] = &[
    "promql-delayed-name-removal",
    "promql-experimental-functions",
];

pub const PROMQL_3_13_5_GATES: &[&str] = &[
    "promql-binop-fill-modifiers",
    "promql-delayed-name-removal",
    "promql-duration-expr",
    "promql-experimental-functions",
    "promql-extended-range-selectors",
    "type-and-unit-labels",
    "use-start-timestamps",
];

pub const LOGQL_3_5_2_GATES: &[&str] = &[
    "approx_topk",
    "multi-variant-queries",
    "shard-first_over_time",
    "shard-last_over_time",
    "shard-quantile_over_time",
    "structured-metadata-admission",
];

/// Pinned commit for a known profile ID, or `None` for any unknown profile.
pub fn pinned_commit(profile_id: &str) -> Option<&'static str> {
    match profile_id {
        PROFILE_PROMQL_3_1_0 => Some(COMMIT_PROMQL_3_1_0),
        PROFILE_PROMQL_3_13_5 => Some(COMMIT_PROMQL_3_13_5),
        PROFILE_LOGQL_3_5_2 => Some(COMMIT_LOGQL_3_5_2),
        _ => None,
    }
}

/// Known boolean semantic gates for a pinned profile.
pub fn known_gates(profile_id: &str) -> Option<&'static [&'static str]> {
    match profile_id {
        PROFILE_PROMQL_3_1_0 => Some(PROMQL_3_1_0_GATES),
        PROFILE_PROMQL_3_13_5 => Some(PROMQL_3_13_5_GATES),
        PROFILE_LOGQL_3_5_2 => Some(LOGQL_3_5_2_GATES),
        _ => None,
    }
}

/// One registered feature set within a pinned profile manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureSet {
    pub id: String,
    #[serde(default)]
    pub enabled: Vec<String>,
}

/// A pinned query language profile manifest, optionally resolved to a concrete feature set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub commit: String,
    pub manifest_version: u32,
    #[serde(default)]
    pub feature_sets: Vec<FeatureSet>,
    #[serde(default)]
    pub configuration: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub obligations: Vec<String>,
    #[serde(default)]
    pub complete: bool,
    /// Populated by `Registry::resolve`; never trusted from disk manifests.
    #[serde(skip)]
    pub active_feature_set: FeatureSet,
    #[serde(skip)]
    pub configuration_hash: String,
    #[serde(skip)]
    pub identity: String,
}

impl Profile {
    /// Reports whether `gate` is enabled in this resolved profile.
    pub fn has_feature(&self, gate: &str) -> bool {
        if gate.is_empty() {
            return true;
        }
        self.active_feature_set.enabled.iter().any(|g| g == gate)
    }

    /// Validates that this profile matches a known pinned release and that all
    /// enabled gates belong to that release's known gate set.
    pub fn validate_pinned(&self) -> Result<(), QueryError> {
        let Some(commit) = pinned_commit(&self.id) else {
            return Err(QueryError::profile(format!("unknown profile {}", self.id)));
        };
        if self.commit != commit || self.manifest_version != 1 {
            return Err(QueryError::profile(format!(
                "invalid pinned profile {}",
                self.id
            )));
        }
        let gates = known_gates(&self.id).unwrap_or(&[]);
        for g in &self.active_feature_set.enabled {
            if !gates.contains(&g.as_str()) {
                return Err(QueryError::profile(format!(
                    "unknown or unimplemented feature gate {g} for {}",
                    self.id
                )));
            }
        }
        Ok(())
    }

    /// Returns a configuration string value if present (either as bare JSON string
    /// or as `{"default": "..."}` manifest object).
    pub fn config_string(&self, key: &str) -> Option<String> {
        let val = self.configuration.get(key)?;
        if let Some(s) = val.as_str() {
            return Some(s.to_owned());
        }
        if let Some(obj) = val.as_object()
            && let Some(def) = obj.get("default")
        {
            if let Some(s) = def.as_str() {
                return Some(s.to_owned());
            }
            if let Some(b) = def.as_bool() {
                return Some(b.to_string());
            }
            if let Some(n) = def.as_i64() {
                return Some(n.to_string());
            }
        }
        None
    }

    /// Returns a configuration `i64` if present.
    pub fn config_i64(&self, key: &str) -> Option<i64> {
        let val = self.configuration.get(key)?;
        if let Some(n) = val.as_i64() {
            return Some(n);
        }
        if let Some(s) = val.as_str() {
            return s.parse::<i64>().ok();
        }
        if let Some(obj) = val.as_object()
            && let Some(def) = obj.get("default")
        {
            if let Some(n) = def.as_i64() {
                return Some(n);
            }
            if let Some(s) = def.as_str() {
                return s.parse::<i64>().ok();
            }
        }
        None
    }

    /// Returns a boolean configuration switch, falling back to `default` when absent.
    pub fn config_bool(&self, key: &str, default: bool) -> bool {
        let Some(val) = self.configuration.get(key) else {
            return default;
        };
        if let Some(b) = val.as_bool() {
            return b;
        }
        if let Some(s) = val.as_str() {
            return match s {
                "true" => true,
                "false" => false,
                _ => default,
            };
        }
        if let Some(obj) = val.as_object()
            && let Some(def) = obj.get("default")
        {
            if let Some(b) = def.as_bool() {
                return b;
            }
            if let Some(s) = def.as_str() {
                return match s {
                    "true" => true,
                    "false" => false,
                    _ => default,
                };
            }
        }
        default
    }

    /// Returns the Go regex edition corresponding to this pinned profile.
    pub fn regex_edition(&self) -> Result<sp_goregex::Edition, QueryError> {
        match self.id.as_str() {
            PROFILE_PROMQL_3_1_0 => Ok(sp_goregex::Edition::Go123),
            PROFILE_LOGQL_3_5_2 => Ok(sp_goregex::Edition::Go124),
            PROFILE_PROMQL_3_13_5 => Ok(sp_goregex::Edition::Go126),
            _ => Err(QueryError::profile(format!("unknown profile {}", self.id))),
        }
    }

    /// Recomputes deterministic `configuration_hash` and `identity`, matching Go
    /// `encoding/json.Marshal` HTML escaping (`<`, `>`, `&`, U+2028, U+2029) and
    /// `nil`-slice encoding for empty feature lists (`internal/query/profile/registry.go`).
    pub fn recompute_identity(&mut self) -> Result<(), QueryError> {
        let cfg_raw = serde_json::to_vec(&self.configuration)
            .map_err(|e| QueryError::profile(format!("configuration marshal failed: {e}")))?;
        let cfg_bytes = go_json_escape(&cfg_raw);
        self.configuration_hash = format_hash_hex(&sha256(&cfg_bytes));

        #[derive(Serialize)]
        struct GoFeatureSet<'a> {
            id: &'a str,
            enabled: Option<&'a [String]>,
        }
        #[derive(Serialize)]
        struct IdentityPayload<'a> {
            #[serde(rename = "ID")]
            id: &'a str,
            #[serde(rename = "Commit")]
            commit: &'a str,
            #[serde(rename = "ManifestVersion")]
            manifest_version: u32,
            #[serde(rename = "FeatureSet")]
            feature_set: GoFeatureSet<'a>,
            #[serde(rename = "ConfigurationHash")]
            configuration_hash: &'a str,
        }
        let payload = IdentityPayload {
            id: &self.id,
            commit: &self.commit,
            manifest_version: self.manifest_version,
            feature_set: GoFeatureSet {
                id: &self.active_feature_set.id,
                enabled: if self.active_feature_set.enabled.is_empty() {
                    None
                } else {
                    Some(self.active_feature_set.enabled.as_slice())
                },
            },
            configuration_hash: &self.configuration_hash,
        };
        let id_raw = serde_json::to_vec(&payload)
            .map_err(|e| QueryError::profile(format!("identity marshal failed: {e}")))?;
        let id_bytes = go_json_escape(&id_raw);
        self.identity = format_hash_hex(&sha256(&id_bytes));
        Ok(())
    }
}

/// Applies Go `encoding/json.Marshal` HTML/line-separator escapes (`<`, `>`, `&`, U+2028, U+2029)
/// to compact UTF-8 JSON bytes produced by `serde_json::to_vec`.
fn go_json_escape(bytes: &[u8]) -> Vec<u8> {
    let Ok(s) = std::str::from_utf8(bytes) else {
        return bytes.to_vec();
    };
    let mut out = Vec::with_capacity(bytes.len() + 16);
    for ch in s.chars() {
        match ch {
            '<' => out.extend_from_slice(b"\\u003c"),
            '>' => out.extend_from_slice(b"\\u003e"),
            '&' => out.extend_from_slice(b"\\u0026"),
            '\u{2028}' => out.extend_from_slice(b"\\u2028"),
            '\u{2029}' => out.extend_from_slice(b"\\u2029"),
            _ => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out
}

/// Registry of pinned query language profiles.
#[derive(Clone, Debug, Default)]
pub struct Registry {
    profiles: BTreeMap<String, Profile>,
}

impl Registry {
    /// Loads and validates all 3 pinned profile manifests from JSON texts (sans-IO).
    pub fn from_json_manifests(manifests: &[&str]) -> Result<Self, QueryError> {
        let mut profiles = BTreeMap::new();
        for text in manifests {
            let p: Profile = serde_json::from_str(text)
                .map_err(|e| QueryError::profile(format!("invalid manifest json: {e}")))?;
            let Some(commit) = pinned_commit(&p.id) else {
                return Err(QueryError::profile(format!(
                    "invalid pinned profile {}",
                    p.id
                )));
            };
            if p.commit != commit || p.manifest_version != 1 {
                return Err(QueryError::profile(format!(
                    "invalid pinned profile {}",
                    p.id
                )));
            }
            if profiles.contains_key(&p.id) {
                return Err(QueryError::profile(format!("duplicate profile {}", p.id)));
            }
            let allowed_gates = known_gates(&p.id).unwrap_or(&[]);
            let mut seen_sets = BTreeSet::new();
            for set in &p.feature_sets {
                if set.id.is_empty() || !seen_sets.insert(set.id.clone()) {
                    return Err(QueryError::profile(format!(
                        "duplicate or empty feature set in {}",
                        p.id
                    )));
                }
                for gate in &set.enabled {
                    if !allowed_gates.contains(&gate.as_str()) {
                        return Err(QueryError::profile(format!(
                            "unimplemented feature gate {gate} in {}",
                            p.id
                        )));
                    }
                }
            }
            let expected_sets = 1usize << allowed_gates.len();
            if p.complete
                && (p.feature_sets.len() != expected_sets
                    || p.obligations.is_empty()
                    || p.configuration.is_empty())
            {
                return Err(QueryError::profile(format!(
                    "accepted profile {} lacks complete feature sets ({}/{}), configuration, or obligations",
                    p.id,
                    p.feature_sets.len(),
                    expected_sets
                )));
            }
            profiles.insert(p.id.clone(), p);
        }
        if profiles.len() != 3 {
            return Err(QueryError::profile("missing pinned profiles"));
        }
        Ok(Self { profiles })
    }

    /// Constructs the built-in pinned registry covering all 3 profiles and all
    /// `4 + 128 + 64 = 196` feature-set combinations (sans-IO, no filesystem access).
    pub fn builtin() -> Self {
        let mut profiles = BTreeMap::new();
        profiles.insert(
            PROFILE_PROMQL_3_1_0.to_owned(),
            build_builtin_profile(
                PROFILE_PROMQL_3_1_0,
                COMMIT_PROMQL_3_1_0,
                PROMQL_3_1_0_GATES,
                builtin_promql_config(),
            ),
        );
        profiles.insert(
            PROFILE_PROMQL_3_13_5.to_owned(),
            build_builtin_profile(
                PROFILE_PROMQL_3_13_5,
                COMMIT_PROMQL_3_13_5,
                PROMQL_3_13_5_GATES,
                builtin_promql_config(),
            ),
        );
        profiles.insert(
            PROFILE_LOGQL_3_5_2.to_owned(),
            build_builtin_profile(
                PROFILE_LOGQL_3_5_2,
                COMMIT_LOGQL_3_5_2,
                LOGQL_3_5_2_GATES,
                builtin_logql_config(),
            ),
        );
        Self { profiles }
    }

    /// Lists all complete profiles ordered by profile identifier.
    pub fn profiles(&self) -> Vec<Profile> {
        self.profiles
            .values()
            .filter(|p| p.complete)
            .map(|p| Profile {
                id: p.id.clone(),
                commit: p.commit.clone(),
                manifest_version: p.manifest_version,
                feature_sets: p.feature_sets.clone(),
                configuration: BTreeMap::new(),
                obligations: Vec::new(),
                complete: true,
                active_feature_set: FeatureSet::default(),
                configuration_hash: String::new(),
                identity: String::new(),
            })
            .collect()
    }

    /// Resolves a profile by exact `(profile_id, feature_set_id)`.
    pub fn resolve(&self, id: &str, feature_set_id: &str) -> Result<Profile, QueryError> {
        let p = self
            .profiles
            .get(id)
            .ok_or_else(|| QueryError::profile(format!("unknown profile {id}")))?;
        if !p.complete {
            return Err(QueryError::profile(format!(
                "profile inventory not accepted: {id}"
            )));
        }
        let set = p
            .feature_sets
            .iter()
            .find(|s| s.id == feature_set_id)
            .ok_or_else(|| {
                QueryError::profile(format!("unregistered feature set {feature_set_id}"))
            })?;
        self.materialize(p, set)
    }

    /// Resolves a profile by its exact set of enabled boolean gates.
    /// Rejects any unknown or unimplemented gate cleanly (fail-closed).
    pub fn resolve_enabled(&self, id: &str, enabled: &[&str]) -> Result<Profile, QueryError> {
        let p = self
            .profiles
            .get(id)
            .ok_or_else(|| QueryError::profile(format!("unknown profile {id}")))?;
        if !p.complete {
            return Err(QueryError::profile(format!(
                "profile inventory not accepted: {id}"
            )));
        }
        let allowed = known_gates(id).unwrap_or(&[]);
        let mut want = BTreeSet::new();
        for &g in enabled {
            if !allowed.contains(&g) {
                return Err(QueryError::profile(format!(
                    "unknown or unimplemented feature gate {g} for {id}"
                )));
            }
            want.insert(g.to_owned());
        }
        let want_vec: Vec<String> = want.into_iter().collect();
        let set = p
            .feature_sets
            .iter()
            .find(|s| {
                let mut cur = s.enabled.clone();
                cur.sort();
                cur == want_vec
            })
            .ok_or_else(|| {
                QueryError::profile(format!("unregistered feature set for {id}: {want_vec:?}"))
            })?;
        self.materialize(p, set)
    }

    /// Returns the default (empty enabled gates) feature set ID for a profile.
    pub fn default_feature_set_id(&self, id: &str) -> Result<String, QueryError> {
        let resolved = self.resolve_enabled(id, &[])?;
        Ok(resolved.active_feature_set.id)
    }

    fn materialize(&self, p: &Profile, set: &FeatureSet) -> Result<Profile, QueryError> {
        let mut out = p.clone();
        let mut enabled = set.enabled.clone();
        enabled.sort();
        out.active_feature_set = FeatureSet {
            id: set.id.clone(),
            enabled,
        };
        out.validate_pinned()?;
        out.recompute_identity()?;
        Ok(out)
    }
}

fn build_builtin_profile(
    id: &str,
    commit: &str,
    gates: &[&str],
    configuration: BTreeMap<String, serde_json::Value>,
) -> Profile {
    let count = 1usize << gates.len();
    let mut feature_sets = Vec::with_capacity(count);
    for mask in 0..count {
        let mut enabled = Vec::new();
        for (bit, &gate) in gates.iter().enumerate() {
            if (mask & (1usize << bit)) != 0 {
                enabled.push(gate.to_owned());
            }
        }
        enabled.sort();
        let digest = format_hash_hex(&sha256(format!("{id}|{}", enabled.join(",")).as_bytes()));
        let fs_id = if id == PROFILE_LOGQL_3_5_2 {
            format!("features-{digest}")
        } else {
            format!("{id}/semantic-sha256-{digest}")
        };
        feature_sets.push(FeatureSet { id: fs_id, enabled });
    }
    Profile {
        id: id.to_owned(),
        commit: commit.to_owned(),
        manifest_version: 1,
        feature_sets,
        configuration,
        obligations: vec![format!("{id}/builtin")],
        complete: true,
        active_feature_set: FeatureSet::default(),
        configuration_hash: String::new(),
        identity: String::new(),
    }
}

fn builtin_promql_config() -> BTreeMap<String, serde_json::Value> {
    let mut cfg = BTreeMap::new();
    cfg.insert(
        "lookback_delta_ns".to_owned(),
        serde_json::Value::String("300000000000".to_owned()),
    );
    cfg.insert(
        "default_subquery_step_ns".to_owned(),
        serde_json::Value::String("60000000000".to_owned()),
    );
    cfg.insert(
        "query.max-samples".to_owned(),
        serde_json::json!({"default": "50000000"}),
    );
    cfg.insert(
        "engine.enable-at-modifier".to_owned(),
        serde_json::json!({"default": "true"}),
    );
    cfg.insert(
        "engine.enable-negative-offset".to_owned(),
        serde_json::json!({"default": "true"}),
    );
    cfg.insert(
        "engine.enable-per-step-stats".to_owned(),
        serde_json::json!({"default": "false"}),
    );
    cfg
}

fn builtin_logql_config() -> BTreeMap<String, serde_json::Value> {
    let mut cfg = BTreeMap::new();
    cfg.insert(
        "instant_log_lookback_ns".to_owned(),
        serde_json::Value::String("30000000000".to_owned()),
    );
    cfg.insert(
        "count_min_sketch_heap_size".to_owned(),
        serde_json::Value::String("10000".to_owned()),
    );
    cfg.insert(
        "multi_variant_queries".to_owned(),
        serde_json::Value::Bool(false),
    );
    cfg
}
