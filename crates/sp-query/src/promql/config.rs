// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Prometheus configuration-phase scrape/global inheritance resolver
//! (`plan4` Task 4.4 / 4.5, obligation `O29-1`).
//!
//! Pure sans-IO resolver matching pinned Prometheus 3.1.0 and 3.13.5 YAML configuration
//! loading, validation, global inheritance, protocol defaults, and refusal families.

use std::collections::{BTreeMap, BTreeSet};

use crate::profile::{PROFILE_PROMQL_3_1_0, PROFILE_PROMQL_3_13_5};

pub const PROM_CONFIG_TIMEOUT_EXCEEDS_INTERVAL: &str = "timeout_exceeds_interval";
pub const PROM_CONFIG_PROTOCOLS_EMPTY: &str = "protocols_empty";
pub const PROM_CONFIG_PROTOCOLS_DUPLICATE: &str = "protocols_duplicate";
pub const PROM_CONFIG_PROTOCOLS_UNKNOWN: &str = "protocols_unknown";
pub const PROM_CONFIG_FALLBACK_UNKNOWN: &str = "fallback_protocol_unknown";
pub const PROM_CONFIG_INVALID_DURATION: &str = "invalid_duration";
pub const PROM_CONFIG_INVALID_SIZE: &str = "invalid_size";
pub const PROM_CONFIG_INVALID_VALUE: &str = "invalid_value";
pub const PROM_CONFIG_UNKNOWN_FIELD: &str = "unknown_field";
pub const PROM_CONFIG_VALIDATION_UNKNOWN: &str = "validation_scheme_unknown";
pub const PROM_CONFIG_ESCAPING_UNKNOWN: &str = "escaping_scheme_unknown";
pub const PROM_CONFIG_ESCAPING_NEEDS_UTF8: &str = "escaping_requires_utf8";

const PROTOCOLS_DEFAULT: &[&str] = &[
    "OpenMetricsText1.0.0",
    "OpenMetricsText0.0.1",
    "PrometheusText1.0.0",
    "PrometheusText0.0.4",
];

const PROTOCOLS_PROTO: &[&str] = &[
    "PrometheusProto",
    "OpenMetricsText1.0.0",
    "OpenMetricsText0.0.1",
    "PrometheusText1.0.0",
    "PrometheusText0.0.4",
];

fn is_known_protocol(p: &str) -> bool {
    matches!(
        p,
        "PrometheusProto"
            | "PrometheusText0.0.4"
            | "PrometheusText1.0.0"
            | "OpenMetricsText0.0.1"
            | "OpenMetricsText1.0.0"
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrometheusConfigProfile {
    Prom310,
    Prom3135,
}

impl PrometheusConfigProfile {
    pub fn from_profile_id(id: &str) -> Option<Self> {
        match id {
            PROFILE_PROMQL_3_1_0 => Some(Self::Prom310),
            PROFILE_PROMQL_3_13_5 => Some(Self::Prom3135),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrometheusConfigError {
    pub family: &'static str,
    pub scope: String,
}

impl PrometheusConfigError {
    pub fn reason(&self) -> String {
        format!("{}@{}", self.family, self.scope)
    }
}

impl core::fmt::Display for PrometheusConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "prometheus configuration: {} ({})",
            self.family, self.scope
        )
    }
}

impl std::error::Error for PrometheusConfigError {}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrometheusLimits {
    pub body_size_bytes: i64,
    pub sample: u64,
    pub target: u64,
    pub label: u64,
    pub label_name_length: u64,
    pub label_value_length: u64,
    pub keep_dropped_targets: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrometheusGlobalSettings {
    pub scrape_interval_ns: i64,
    pub scrape_timeout_ns: i64,
    pub evaluation_interval_ns: i64,
    pub scrape_protocols: Option<Vec<String>>,
    pub limits: PrometheusLimits,
    pub scrape_native_histograms: bool,
    pub metric_name_validation: String,
    pub metric_name_escaping: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrometheusScrapeJob {
    pub name: String,
    pub scrape_interval_ns: i64,
    pub scrape_timeout_ns: i64,
    pub scrape_protocols: Vec<String>,
    pub fallback_protocol: String,
    pub honor_labels: bool,
    pub honor_timestamps: bool,
    pub track_timestamps_staleness: bool,
    pub limits: PrometheusLimits,
    pub scrape_native_histograms: bool,
    pub metric_name_validation: String,
    pub metric_name_escaping: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrometheusScrapeResolution {
    pub global: PrometheusGlobalSettings,
    pub jobs: Vec<PrometheusScrapeJob>,
}

impl PrometheusScrapeResolution {
    /// Flattens the resolved settings into the canonical conformance observation map.
    pub fn flatten(&self, profile: PrometheusConfigProfile) -> BTreeMap<String, String> {
        let mut v = BTreeMap::new();
        let insert_limits =
            |v: &mut BTreeMap<String, String>, prefix: &str, l: &PrometheusLimits| {
                v.insert(
                    format!("{prefix}.body_size_limit"),
                    l.body_size_bytes.to_string(),
                );
                v.insert(format!("{prefix}.sample_limit"), l.sample.to_string());
                v.insert(format!("{prefix}.target_limit"), l.target.to_string());
                v.insert(format!("{prefix}.label_limit"), l.label.to_string());
                v.insert(
                    format!("{prefix}.label_name_length_limit"),
                    l.label_name_length.to_string(),
                );
                v.insert(
                    format!("{prefix}.label_value_length_limit"),
                    l.label_value_length.to_string(),
                );
                v.insert(
                    format!("{prefix}.keep_dropped_targets"),
                    l.keep_dropped_targets.to_string(),
                );
            };
        let g = &self.global;
        v.insert(
            "global.scrape_interval".to_owned(),
            g.scrape_interval_ns.to_string(),
        );
        v.insert(
            "global.scrape_timeout".to_owned(),
            g.scrape_timeout_ns.to_string(),
        );
        v.insert(
            "global.evaluation_interval".to_owned(),
            g.evaluation_interval_ns.to_string(),
        );
        v.insert(
            "global.scrape_protocols".to_owned(),
            match &g.scrape_protocols {
                None => "<unset>".to_owned(),
                Some(list) => list.join(","),
            },
        );
        insert_limits(&mut v, "global", &g.limits);
        if profile == PrometheusConfigProfile::Prom3135 {
            v.insert(
                "global.scrape_native_histograms".to_owned(),
                g.scrape_native_histograms.to_string(),
            );
            v.insert(
                "global.metric_name_validation_scheme".to_owned(),
                g.metric_name_validation.clone(),
            );
        }
        let mut names = Vec::with_capacity(self.jobs.len());
        for j in &self.jobs {
            names.push(j.name.clone());
            let p = format!("job:{}", j.name);
            v.insert(
                format!("{p}.scrape_interval"),
                j.scrape_interval_ns.to_string(),
            );
            v.insert(
                format!("{p}.scrape_timeout"),
                j.scrape_timeout_ns.to_string(),
            );
            v.insert(
                format!("{p}.scrape_protocols"),
                j.scrape_protocols.join(","),
            );
            v.insert(
                format!("{p}.fallback_scrape_protocol"),
                if j.fallback_protocol.is_empty() {
                    "<unset>".to_owned()
                } else {
                    j.fallback_protocol.clone()
                },
            );
            v.insert(format!("{p}.honor_labels"), j.honor_labels.to_string());
            v.insert(
                format!("{p}.honor_timestamps"),
                j.honor_timestamps.to_string(),
            );
            v.insert(
                format!("{p}.track_timestamps_staleness"),
                j.track_timestamps_staleness.to_string(),
            );
            insert_limits(&mut v, &p, &j.limits);
            if profile == PrometheusConfigProfile::Prom3135 {
                v.insert(
                    format!("{p}.scrape_native_histograms"),
                    j.scrape_native_histograms.to_string(),
                );
                v.insert(
                    format!("{p}.metric_name_validation_scheme"),
                    j.metric_name_validation.clone(),
                );
                v.insert(
                    format!("{p}.metric_name_escaping_scheme"),
                    j.metric_name_escaping.clone(),
                );
            }
        }
        v.insert("jobs".to_owned(), names.join(","));
        v
    }
}

fn proto_first_default(profile: PrometheusConfigProfile, features: &[&str]) -> bool {
    features.iter().any(|&f| match profile {
        PrometheusConfigProfile::Prom310 => {
            f == "native-histograms" || f == "created-timestamp-zero-ingestion"
        }
        PrometheusConfigProfile::Prom3135 => {
            f == "created-timestamp-zero-ingestion" || f == "st-storage"
        }
    })
}

fn default_global_protocols(profile: PrometheusConfigProfile, features: &[&str]) -> Vec<String> {
    if proto_first_default(profile, features) {
        PROTOCOLS_PROTO.iter().map(|&s| s.to_owned()).collect()
    } else {
        PROTOCOLS_DEFAULT.iter().map(|&s| s.to_owned()).collect()
    }
}

fn validate_protocols(list: &[String], scope: &str) -> Result<(), PrometheusConfigError> {
    if list.is_empty() {
        return Err(PrometheusConfigError {
            family: PROM_CONFIG_PROTOCOLS_EMPTY,
            scope: scope.to_owned(),
        });
    }
    let mut seen = BTreeSet::new();
    for p in list {
        let folded = p.to_ascii_lowercase();
        if !seen.insert(folded) {
            return Err(PrometheusConfigError {
                family: PROM_CONFIG_PROTOCOLS_DUPLICATE,
                scope: scope.to_owned(),
            });
        }
        if !is_known_protocol(p) {
            return Err(PrometheusConfigError {
                family: PROM_CONFIG_PROTOCOLS_UNKNOWN,
                scope: scope.to_owned(),
            });
        }
    }
    Ok(())
}

/// Parses a Prometheus YAML configuration document via `serde-saphyr` and resolves
/// global + per-job settings under `profile` and `features` (`O29-1`).
pub fn resolve_prometheus_scrape_config(
    profile: PrometheusConfigProfile,
    features: &[&str],
    raw: &str,
) -> Result<PrometheusScrapeResolution, PrometheusConfigError> {
    // Empty/whitespace/comment-only document parses as null.
    let trimmed = raw.trim();
    let doc: serde_json::Value = if trimmed.is_empty() {
        serde_json::Value::Null
    } else {
        serde_saphyr::from_str::<serde_json::Value>(raw).map_err(|_| PrometheusConfigError {
            family: PROM_CONFIG_INVALID_VALUE,
            scope: "document".to_owned(),
        })?
    };

    let mut decoder = PromDecoder {
        profile,
        type_err: None,
    };
    let mut global_raw = PromGlobalRaw::default();
    let mut jobs_raw = Vec::new();
    let mut global_seen = false;

    match &doc {
        serde_json::Value::Null => {}
        serde_json::Value::Object(map) => {
            // Walk document keys. Note: serde_json::Map preserves insertion order or sorted order
            // depending on features, so check global first if present then scrape_configs.
            if let Some(gv) = map.get("global") {
                global_seen = true;
                let before = decoder.type_err.is_some();
                global_raw = decoder.decode_global(gv)?;
                let global_valid = decoder.type_err.is_some() == before;
                if global_valid {
                    decoder.validate_global(&mut global_raw, features)?;
                }
            }
            if let Some(sv) = map.get("scrape_configs") {
                match sv {
                    serde_json::Value::Null => {}
                    serde_json::Value::Array(items) => {
                        for item in items {
                            let j = decoder.decode_job(item)?;
                            jobs_raw.push(j);
                        }
                    }
                    _ => decoder.set_type_error(PROM_CONFIG_INVALID_VALUE),
                }
            }
        }
        _ => decoder.set_type_error(PROM_CONFIG_INVALID_VALUE),
    }

    if let Some(err) = decoder.type_err {
        return Err(err);
    }
    if !global_seen {
        decoder.validate_global(&mut global_raw, features)?;
    }

    let global = decoder.global_settings(&global_raw, features);
    let mut jobs = Vec::with_capacity(jobs_raw.len());
    for j in jobs_raw {
        jobs.push(decoder.resolve_job(&j, &global)?);
    }
    Ok(PrometheusScrapeResolution { global, jobs })
}

#[derive(Default)]
struct PromGlobalRaw {
    interval_ns: i64,
    timeout_ns: i64,
    evaluation_ns: i64,
    protocols: Vec<String>,
    protocols_set: bool,
    limits: PrometheusLimits,
    native: Option<bool>,
    validation: String,
    escaping: String,
}

struct PromJobRaw {
    name: String,
    interval_ns: i64,
    timeout_ns: i64,
    protocols: Vec<String>,
    protocols_set: bool,
    fallback: String,
    honor_labels: bool,
    honor_timestamps: bool,
    track_staleness: bool,
    limits: PrometheusLimits,
    native: Option<bool>,
    validation: String,
    escaping: String,
}

impl Default for PromJobRaw {
    fn default() -> Self {
        Self {
            name: String::new(),
            interval_ns: 0,
            timeout_ns: 0,
            protocols: Vec::new(),
            protocols_set: false,
            fallback: String::new(),
            honor_labels: false,
            honor_timestamps: true,
            track_staleness: false,
            limits: PrometheusLimits::default(),
            native: None,
            validation: String::new(),
            escaping: String::new(),
        }
    }
}

struct PromDecoder {
    profile: PrometheusConfigProfile,
    type_err: Option<PrometheusConfigError>,
}

impl PromDecoder {
    fn set_type_error(&mut self, family: &'static str) {
        if self.type_err.is_none() {
            self.type_err = Some(PrometheusConfigError {
                family,
                scope: "document".to_owned(),
            });
        }
    }

    fn known_3135_only(&self, key: &str) -> bool {
        if self.profile == PrometheusConfigProfile::Prom3135 {
            return false;
        }
        matches!(
            key,
            "scrape_native_histograms" | "metric_name_escaping_scheme" | "extra_scrape_metrics"
        )
    }

    fn as_scalar_string(&mut self, v: &serde_json::Value) -> Option<String> {
        match v {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Number(n) => Some(n.to_string()),
            serde_json::Value::Bool(b) => Some(b.to_string()),
            _ => {
                self.set_type_error(PROM_CONFIG_INVALID_VALUE);
                None
            }
        }
    }

    fn decode_duration(&mut self, v: &serde_json::Value) -> Result<i64, PrometheusConfigError> {
        if v.is_null() {
            return Ok(0);
        }
        let Some(s) = self.as_scalar_string(v) else {
            return Ok(0);
        };
        parse_prom_duration_ns(&s).ok_or_else(|| PrometheusConfigError {
            family: PROM_CONFIG_INVALID_DURATION,
            scope: "document".to_owned(),
        })
    }

    fn decode_uint(&mut self, v: &serde_json::Value) -> u64 {
        if v.is_null() {
            return 0;
        }
        if let Some(n) = v.as_u64() {
            return n;
        }
        self.set_type_error(PROM_CONFIG_INVALID_VALUE);
        0
    }

    fn decode_bool(&mut self, v: &serde_json::Value, def: bool) -> bool {
        if v.is_null() {
            return false;
        }
        if let Some(b) = v.as_bool() {
            return b;
        }
        self.set_type_error(PROM_CONFIG_INVALID_VALUE);
        def
    }

    fn decode_bool_ptr(&mut self, v: &serde_json::Value) -> Option<bool> {
        if v.is_null() {
            return None;
        }
        Some(self.decode_bool(v, false))
    }

    fn decode_size(&mut self, v: &serde_json::Value) -> Result<i64, PrometheusConfigError> {
        if v.is_null() {
            return Ok(0);
        }
        let Some(s) = self.as_scalar_string(v) else {
            return Ok(0);
        };
        parse_prom_bytes(&s).ok_or_else(|| PrometheusConfigError {
            family: PROM_CONFIG_INVALID_SIZE,
            scope: "document".to_owned(),
        })
    }

    fn decode_text(&mut self, v: &serde_json::Value) -> String {
        if v.is_null() {
            return String::new();
        }
        self.as_scalar_string(v).unwrap_or_default()
    }

    fn decode_protocols(&mut self, v: &serde_json::Value) -> (Vec<String>, bool) {
        if v.is_null() {
            return (Vec::new(), false);
        }
        let Some(arr) = v.as_array() else {
            self.set_type_error(PROM_CONFIG_INVALID_VALUE);
            return (Vec::new(), false);
        };
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            if let Some(s) = self.as_scalar_string(item) {
                out.push(s);
            }
        }
        (out, true)
    }

    fn decode_limit(
        &mut self,
        key: &str,
        v: &serde_json::Value,
        l: &mut PrometheusLimits,
    ) -> Result<bool, PrometheusConfigError> {
        match key {
            "body_size_limit" => l.body_size_bytes = self.decode_size(v)?,
            "sample_limit" => l.sample = self.decode_uint(v),
            "target_limit" => l.target = self.decode_uint(v),
            "label_limit" => l.label = self.decode_uint(v),
            "label_name_length_limit" => l.label_name_length = self.decode_uint(v),
            "label_value_length_limit" => l.label_value_length = self.decode_uint(v),
            "keep_dropped_targets" => l.keep_dropped_targets = self.decode_uint(v),
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn decode_validation_scheme(
        &mut self,
        v: &serde_json::Value,
    ) -> Result<String, PrometheusConfigError> {
        let s = self.decode_text(v);
        match s.as_str() {
            "" | "utf8" | "legacy" => Ok(s),
            _ => Err(PrometheusConfigError {
                family: PROM_CONFIG_VALIDATION_UNKNOWN,
                scope: "document".to_owned(),
            }),
        }
    }

    fn decode_global(
        &mut self,
        v: &serde_json::Value,
    ) -> Result<PromGlobalRaw, PrometheusConfigError> {
        let mut g = PromGlobalRaw::default();
        if v.is_null() {
            return Ok(g);
        }
        let Some(map) = v.as_object() else {
            self.set_type_error(PROM_CONFIG_INVALID_VALUE);
            return Ok(g);
        };
        for (key, val) in map {
            match key.as_str() {
                "scrape_interval" => g.interval_ns = self.decode_duration(val)?,
                "scrape_timeout" => g.timeout_ns = self.decode_duration(val)?,
                "evaluation_interval" => g.evaluation_ns = self.decode_duration(val)?,
                "scrape_protocols" => {
                    let (ps, set) = self.decode_protocols(val);
                    g.protocols = ps;
                    g.protocols_set = set;
                }
                "scrape_native_histograms" => {
                    if self.known_3135_only(key) {
                        self.set_type_error(PROM_CONFIG_UNKNOWN_FIELD);
                    } else {
                        g.native = self.decode_bool_ptr(val);
                    }
                }
                "metric_name_validation_scheme" => {
                    if self.profile == PrometheusConfigProfile::Prom3135 {
                        g.validation = self.decode_validation_scheme(val)?;
                    }
                }
                "metric_name_escaping_scheme" => {
                    if self.known_3135_only(key) {
                        self.set_type_error(PROM_CONFIG_UNKNOWN_FIELD);
                    } else {
                        g.escaping = self.decode_text(val);
                    }
                }
                other => {
                    if self.known_3135_only(other)
                        || matches!(
                            other,
                            "honor_labels"
                                | "honor_timestamps"
                                | "track_timestamps_staleness"
                                | "job_name"
                                | "fallback_scrape_protocol"
                        )
                    {
                        self.set_type_error(PROM_CONFIG_UNKNOWN_FIELD);
                    } else {
                        self.decode_limit(other, val, &mut g.limits)?;
                    }
                }
            }
        }
        Ok(g)
    }

    fn decode_job(&mut self, v: &serde_json::Value) -> Result<PromJobRaw, PrometheusConfigError> {
        let mut j = PromJobRaw::default();
        if v.is_null() {
            return Ok(j);
        }
        let Some(map) = v.as_object() else {
            self.set_type_error(PROM_CONFIG_INVALID_VALUE);
            return Ok(j);
        };
        for (key, val) in map {
            match key.as_str() {
                "job_name" => j.name = self.decode_text(val),
                "scrape_interval" => j.interval_ns = self.decode_duration(val)?,
                "scrape_timeout" => j.timeout_ns = self.decode_duration(val)?,
                "scrape_protocols" => {
                    let (ps, set) = self.decode_protocols(val);
                    j.protocols = ps;
                    j.protocols_set = set;
                }
                "fallback_scrape_protocol" => j.fallback = self.decode_text(val),
                "honor_labels" => j.honor_labels = self.decode_bool(val, false),
                "honor_timestamps" => j.honor_timestamps = self.decode_bool(val, true),
                "track_timestamps_staleness" => j.track_staleness = self.decode_bool(val, false),
                "scrape_native_histograms" => {
                    if self.known_3135_only(key) {
                        self.set_type_error(PROM_CONFIG_UNKNOWN_FIELD);
                    } else {
                        j.native = self.decode_bool_ptr(val);
                    }
                }
                "metric_name_validation_scheme" => {
                    if self.profile == PrometheusConfigProfile::Prom3135 {
                        j.validation = self.decode_validation_scheme(val)?;
                    }
                }
                "metric_name_escaping_scheme" => {
                    if self.known_3135_only(key) {
                        self.set_type_error(PROM_CONFIG_UNKNOWN_FIELD);
                    } else {
                        j.escaping = self.decode_text(val);
                    }
                }
                other => {
                    if self.known_3135_only(other) {
                        self.set_type_error(PROM_CONFIG_UNKNOWN_FIELD);
                    } else {
                        self.decode_limit(other, val, &mut j.limits)?;
                    }
                }
            }
        }
        Ok(j)
    }

    fn validate_global(
        &self,
        g: &mut PromGlobalRaw,
        features: &[&str],
    ) -> Result<(), PrometheusConfigError> {
        const MINUTE_NS: i64 = 60_000_000_000;
        const TEN_SEC_NS: i64 = 10_000_000_000;
        if g.interval_ns == 0 {
            g.interval_ns = MINUTE_NS;
        }
        if g.timeout_ns > g.interval_ns {
            return Err(PrometheusConfigError {
                family: PROM_CONFIG_TIMEOUT_EXCEEDS_INTERVAL,
                scope: "global".to_owned(),
            });
        }
        if g.timeout_ns == 0 {
            g.timeout_ns = TEN_SEC_NS.min(g.interval_ns);
        }
        if g.evaluation_ns == 0 {
            g.evaluation_ns = MINUTE_NS;
        }
        match self.profile {
            PrometheusConfigProfile::Prom310 => {
                if !g.protocols_set {
                    g.protocols = default_global_protocols(self.profile, features);
                }
                validate_protocols(&g.protocols, "global")?;
            }
            PrometheusConfigProfile::Prom3135 => {
                if !g.protocols_set && proto_first_default(self.profile, features) {
                    g.protocols = PROTOCOLS_PROTO.iter().map(|&s| s.to_owned()).collect();
                    g.protocols_set = true;
                }
                if g.protocols_set {
                    validate_protocols(&g.protocols, "global")?;
                }
            }
        }
        Ok(())
    }

    fn global_settings(&self, g: &PromGlobalRaw, features: &[&str]) -> PrometheusGlobalSettings {
        let mut out = PrometheusGlobalSettings {
            scrape_interval_ns: g.interval_ns,
            scrape_timeout_ns: g.timeout_ns,
            evaluation_interval_ns: g.evaluation_ns,
            scrape_protocols: None,
            limits: g.limits.clone(),
            scrape_native_histograms: false,
            metric_name_validation: String::new(),
            metric_name_escaping: String::new(),
        };
        match self.profile {
            PrometheusConfigProfile::Prom310 => {
                out.scrape_protocols = Some(if g.protocols_set || !g.protocols.is_empty() {
                    g.protocols.clone()
                } else {
                    default_global_protocols(self.profile, features)
                });
            }
            PrometheusConfigProfile::Prom3135 => {
                if g.protocols_set {
                    out.scrape_protocols = Some(g.protocols.clone());
                }
                out.scrape_native_histograms = g.native.unwrap_or(false);
                out.metric_name_validation = if g.validation.is_empty() {
                    "utf8".to_owned()
                } else {
                    g.validation.clone()
                };
                out.metric_name_escaping = g.escaping.clone();
            }
        }
        out
    }

    fn resolve_job(
        &self,
        j: &PromJobRaw,
        g: &PrometheusGlobalSettings,
    ) -> Result<PrometheusScrapeJob, PrometheusConfigError> {
        let scope = format!("job:{}", j.name);
        let scrape_interval_ns = if j.interval_ns == 0 {
            g.scrape_interval_ns
        } else {
            j.interval_ns
        };
        if j.timeout_ns > scrape_interval_ns {
            return Err(PrometheusConfigError {
                family: PROM_CONFIG_TIMEOUT_EXCEEDS_INTERVAL,
                scope,
            });
        }
        let scrape_timeout_ns = if j.timeout_ns == 0 {
            g.scrape_timeout_ns.min(scrape_interval_ns)
        } else {
            j.timeout_ns
        };
        let inherit = |local: u64, glob: u64| if local == 0 { glob } else { local };
        let limits = PrometheusLimits {
            body_size_bytes: if j.limits.body_size_bytes == 0 {
                g.limits.body_size_bytes
            } else {
                j.limits.body_size_bytes
            },
            sample: inherit(j.limits.sample, g.limits.sample),
            target: inherit(j.limits.target, g.limits.target),
            label: inherit(j.limits.label, g.limits.label),
            label_name_length: inherit(j.limits.label_name_length, g.limits.label_name_length),
            label_value_length: inherit(j.limits.label_value_length, g.limits.label_value_length),
            keep_dropped_targets: inherit(
                j.limits.keep_dropped_targets,
                g.limits.keep_dropped_targets,
            ),
        };
        let mut scrape_native_histograms = false;
        let scrape_protocols = match self.profile {
            PrometheusConfigProfile::Prom310 => {
                if j.protocols_set {
                    j.protocols.clone()
                } else {
                    g.scrape_protocols.clone().unwrap_or_default()
                }
            }
            PrometheusConfigProfile::Prom3135 => {
                scrape_native_histograms = j.native.unwrap_or(g.scrape_native_histograms);
                if j.protocols_set {
                    j.protocols.clone()
                } else if let Some(gp) = &g.scrape_protocols {
                    gp.clone()
                } else if scrape_native_histograms {
                    PROTOCOLS_PROTO.iter().map(|&s| s.to_owned()).collect()
                } else {
                    PROTOCOLS_DEFAULT.iter().map(|&s| s.to_owned()).collect()
                }
            }
        };
        validate_protocols(&scrape_protocols, &scope)?;
        if !j.fallback.is_empty() && !is_known_protocol(&j.fallback) {
            return Err(PrometheusConfigError {
                family: PROM_CONFIG_FALLBACK_UNKNOWN,
                scope,
            });
        }
        let mut out = PrometheusScrapeJob {
            name: j.name.clone(),
            scrape_interval_ns,
            scrape_timeout_ns,
            scrape_protocols,
            fallback_protocol: j.fallback.clone(),
            honor_labels: j.honor_labels,
            honor_timestamps: j.honor_timestamps,
            track_timestamps_staleness: j.track_staleness,
            limits,
            scrape_native_histograms,
            metric_name_validation: String::new(),
            metric_name_escaping: String::new(),
        };
        if self.profile == PrometheusConfigProfile::Prom3135 {
            let local_unset = j.validation.is_empty();
            out.metric_name_validation = if local_unset {
                g.metric_name_validation.clone()
            } else {
                j.validation.clone()
            };
            let global_escaping = match g.metric_name_escaping.as_str() {
                "" => {
                    if g.metric_name_validation == "legacy" {
                        "underscores"
                    } else {
                        "allow-utf-8"
                    }
                }
                s @ ("allow-utf-8" | "underscores" | "dots" | "values") => s,
                _ => {
                    return Err(PrometheusConfigError {
                        family: PROM_CONFIG_ESCAPING_UNKNOWN,
                        scope: "global".to_owned(),
                    });
                }
            };
            out.metric_name_escaping = if j.escaping.is_empty() {
                if local_unset {
                    global_escaping.to_owned()
                } else if out.metric_name_validation == "legacy" {
                    "underscores".to_owned()
                } else {
                    "allow-utf-8".to_owned()
                }
            } else {
                j.escaping.clone()
            };
            match out.metric_name_escaping.as_str() {
                "allow-utf-8" => {
                    if out.metric_name_validation != "utf8" {
                        return Err(PrometheusConfigError {
                            family: PROM_CONFIG_ESCAPING_NEEDS_UTF8,
                            scope: "scrape".to_owned(),
                        });
                    }
                }
                "underscores" | "dots" | "values" => {}
                _ => {
                    return Err(PrometheusConfigError {
                        family: PROM_CONFIG_ESCAPING_UNKNOWN,
                        scope: "scrape".to_owned(),
                    });
                }
            }
        }
        Ok(out)
    }
}

pub fn parse_prom_duration_ns(s: &str) -> Option<i64> {
    if s == "0" {
        return Some(0);
    }
    if s.is_empty() {
        return None;
    }
    const UNITS: &[(&str, i64)] = &[
        ("y", 365 * 24 * 3600 * 1_000_000_000),
        ("w", 7 * 24 * 3600 * 1_000_000_000),
        ("d", 24 * 3600 * 1_000_000_000),
        ("h", 3600 * 1_000_000_000),
        ("m", 60 * 1_000_000_000),
        ("s", 1_000_000_000),
        ("ms", 1_000_000),
    ];
    let mut rest = s;
    let mut total = 0i64;
    let mut next_u = 0usize;
    while !rest.is_empty() {
        let digits_end = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits_end == 0 {
            return None;
        }
        let n: i64 = rest[..digits_end].parse().ok()?;
        rest = &rest[digits_end..];
        let mut matched = None;
        for (idx, &(suffix, mult)) in UNITS.iter().enumerate().skip(next_u) {
            if rest.starts_with(suffix) && !(suffix == "m" && rest.starts_with("ms")) {
                matched = Some((idx, suffix.len(), mult));
                break;
            }
        }
        let (idx, slen, mult) = matched?;
        rest = &rest[slen..];
        next_u = idx + 1;
        let term = n.checked_mul(mult)?;
        total = total.checked_add(term)?;
    }
    Some(total)
}

pub fn parse_prom_bytes(s: &str) -> Option<i64> {
    if s == "0" {
        return Some(0);
    }
    if s.is_empty() {
        return None;
    }
    const UNITS: &[(&str, i64)] = &[
        ("EiB", 1i64 << 60),
        ("PiB", 1i64 << 50),
        ("TiB", 1i64 << 40),
        ("GiB", 1i64 << 30),
        ("MiB", 1i64 << 20),
        ("KiB", 1i64 << 10),
        ("EB", 1i64 << 60),
        ("PB", 1i64 << 50),
        ("TB", 1i64 << 40),
        ("GB", 1i64 << 30),
        ("MB", 1i64 << 20),
        ("KB", 1i64 << 10),
        ("B", 1),
    ];
    let mut rest = s;
    let mut total = 0i64;
    while !rest.is_empty() {
        let digits_end = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits_end == 0 {
            return None;
        }
        let n: i64 = rest[..digits_end].parse().ok()?;
        rest = &rest[digits_end..];
        let mut mult = 0i64;
        for &(suffix, m) in UNITS {
            if let Some(after) = rest.strip_prefix(suffix) {
                mult = m;
                rest = after;
                break;
            }
        }
        if mult == 0 {
            return None;
        }
        let term = n.checked_mul(mult)?;
        total = total.checked_add(term)?;
    }
    Some(total)
}
