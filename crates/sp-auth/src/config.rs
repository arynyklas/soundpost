// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Strict `serde-saphyr` YAML parser, validator, redacted credential types (`SecretRef`,
//! `Endpoint`), and distributed `NodeConfig` JSON renderer for `InstallConfig` (`O111-1`).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_saphyr::{DuplicateKeyPolicy, MergeKeyPolicy, Options, from_str_with_options};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::encoding::{is_exact_https_origin, is_valid_dns_hostname, parse_host_port};
use crate::seal::is_valid_key_id;

/// Required distributed replication factor.
pub const DISTRIBUTED_REPLICATION_FACTOR: u32 = 3;
/// Maximum allowed signal retention in days.
pub const MAX_RETENTION_DAYS: u32 = 3650;
/// Maximum allowed backup retention in days.
pub const MAX_BACKUP_RETENTION_DAYS: u32 = 30;

const REDACTED_TEXT: &str = "[redacted]";

const RETENTION_SIGNALS: [&str; 7] = [
    "metric",
    "log",
    "span",
    "error",
    "job_attempt",
    "replay_chunk",
    "profile_chunk",
];

/// Errors returned when parsing or validating an [`InstallConfig`].
///
/// Validation errors never echo secret values. YAML parse errors preserve 1-indexed line and
/// column diagnostics (`O111-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// Strict YAML parse error (syntax, unknown field, duplicate key, multiple documents, alias bomb).
    Yaml {
        line: Option<u64>,
        column: Option<u64>,
        message: String,
    },
    /// Typed schema validation error naming only the field path and rule code.
    Validation { field: String, rule: &'static str },
}

impl ConfigError {
    fn validation(field: impl Into<String>, rule: &'static str) -> ConfigError {
        ConfigError::Validation {
            field: field.into(),
            rule,
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Yaml {
                line: Some(line),
                column: Some(col),
                message,
            } => write!(
                f,
                "config: yaml error at line {line}, column {col}: {message}"
            ),
            ConfigError::Yaml { message, .. } => write!(f, "config: yaml error: {message}"),
            ConfigError::Validation { field, rule } => write!(f, "config: {field}: {rule}"),
        }
    }
}

impl core::error::Error for ConfigError {}

/// A secret reference (`env:NAME`, `file:/abs/path`, or `k8s:secret/key`).
///
/// Redacted in `Debug`, `Display`, and `Serialize`, and zeroized on drop.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretRef(String);

impl SecretRef {
    pub fn new(raw: impl Into<String>) -> SecretRef {
        SecretRef(raw.into())
    }

    pub fn is_set(&self) -> bool {
        !self.0.is_empty()
    }

    /// Returns the raw reference text for resolution only; never log it.
    pub fn reveal(&self) -> &str {
        &self.0
    }

    /// Validates that the reference has one of the three allowed schemes (`env:`, `file:`, `k8s:`).
    pub fn is_valid(&self) -> bool {
        let Some((scheme, target)) = self.0.split_once(':') else {
            return false;
        };
        match scheme {
            "env" => is_valid_env_name(target),
            "file" => {
                target.starts_with('/')
                    && !target.contains("..")
                    && !target.contains(['\0', '\n', '\r'])
            }
            "k8s" => is_valid_k8s_ref(target),
            _ => false,
        }
    }

    /// Returns the filesystem path when this is a valid `file:` reference.
    pub fn file_path(&self) -> Option<&str> {
        if self.is_valid() {
            self.0.strip_prefix("file:")
        } else {
            None
        }
    }
}

impl Drop for SecretRef {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SecretRef {}

impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretRef({REDACTED_TEXT:?})")
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_TEXT)
    }
}

impl Serialize for SecretRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.0.is_empty() {
            serializer.serialize_str("")
        } else {
            serializer.serialize_str(REDACTED_TEXT)
        }
    }
}

impl<'de> Deserialize<'de> for SecretRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(SecretRef(s))
    }
}

/// An endpoint URL whose userinfo, query string, and fragment are redacted in `Debug`, `Display`,
/// and `Serialize`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Endpoint(String);

impl Endpoint {
    pub fn new(raw: impl Into<String>) -> Endpoint {
        Endpoint(raw.into())
    }

    /// Returns the raw configured endpoint (for dialing only; never log).
    pub fn reveal(&self) -> &str {
        &self.0
    }

    /// Returns the redacted form (`scheme://host[:port]/path`, or `"[redacted]"` if malformed).
    pub fn redacted(&self) -> String {
        if self.0.is_empty() {
            return String::new();
        }
        let Some((scheme, rest)) = self.0.split_once("://") else {
            return REDACTED_TEXT.to_owned();
        };
        if scheme.is_empty() {
            return REDACTED_TEXT.to_owned();
        }
        let before_qf = rest.split(['?', '#']).next().unwrap_or("");
        let (authority, path) = match before_qf.find('/') {
            Some(idx) => (&before_qf[..idx], &before_qf[idx..]),
            None => (before_qf, ""),
        };
        let host_port = match authority.rsplit_once('@') {
            Some((_, hp)) => hp,
            None => authority,
        };
        if host_port.is_empty() || parse_host_port(host_port).is_none() {
            return REDACTED_TEXT.to_owned();
        }
        format!("{scheme}://{host_port}{path}")
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for Endpoint {}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Endpoint({:?})", self.redacted())
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted())
    }
}

impl Serialize for Endpoint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.redacted())
    }
}

impl<'de> Deserialize<'de> for Endpoint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(Endpoint(s))
    }
}

/// Installation mode (`single` or `distributed`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Single,
    Distributed,
}

impl Mode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Mode::Single => "single",
            Mode::Distributed => "distributed",
        }
    }
}

/// Operator failure-domain attestation (`simulated` or `physical`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Placement {
    #[default]
    #[serde(skip_deserializing)]
    Unset,
    Simulated,
    Physical,
}

impl Placement {
    pub const fn as_str(self) -> &'static str {
        match self {
            Placement::Unset => "",
            Placement::Simulated => "simulated",
            Placement::Physical => "physical",
        }
    }
}

/// Backup target mode (`none`, `local`, `offhost`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupMode {
    #[default]
    None,
    Local,
    Offhost,
}

impl BackupMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            BackupMode::None => "none",
            BackupMode::Local => "local",
            BackupMode::Offhost => "offhost",
        }
    }
}

/// Complete typed installation YAML schema (`O111-1`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallConfig {
    pub mode: Mode,
    pub replication_factor: u32,
    #[serde(default)]
    pub cluster: ClusterConfig,
    pub nodes: Vec<NodeMemberConfig>,
    pub listen: ListenConfig,
    #[serde(default)]
    pub sources: Vec<SourcePolicyConfig>,
    pub quotas: QuotasConfig,
    pub retention: RetentionConfig,
    #[serde(default)]
    pub backup: BackupConfig,
    #[serde(default)]
    pub collector_grants: Vec<CollectorGrantConfig>,
}

impl InstallConfig {
    /// Safe, loggable summary of the installation (never prints credentials).
    pub fn summary(&self) -> String {
        let ids: Vec<&str> = self.nodes.iter().map(|n| n.identity.as_str()).collect();
        format!(
            "mode={} rf={} placement={} nodes={} backup={}",
            self.mode.as_str(),
            self.replication_factor,
            self.cluster.placement.as_str(),
            ids.join(","),
            self.backup.mode.as_str()
        )
    }

    /// Parses one strict YAML document via `serde-saphyr` rejecting unknown fields, duplicate keys,
    /// multiple documents, merge keys, and alias bombs, preserving line/column diagnostics (`O111-1`).
    pub fn parse_yaml(raw: &str) -> Result<InstallConfig, ConfigError> {
        let mut opts = Options::default();
        opts.duplicate_keys = DuplicateKeyPolicy::Error;
        opts.merge_keys = MergeKeyPolicy::Error;
        opts.strict_booleans = true;
        opts.with_snippet = false;
        opts.crop_radius = 0;
        opts.alias_limits.max_total_replayed_events = 256;
        opts.alias_limits.max_replay_stack_depth = 8;
        opts.alias_limits.max_alias_expansions_per_anchor = 16;
        if let Some(ref mut budget) = opts.budget {
            budget.max_events = 16_384;
            budget.max_aliases = 16;
            budget.max_anchors = 16;
            budget.max_recorded_anchor_events = 512;
            budget.flow_nesting_limit = 16;
        }
        from_str_with_options::<InstallConfig>(raw, opts).map_err(|err| {
            let loc = err.location();
            ConfigError::Yaml {
                line: loc.map(|l| l.line()),
                column: loc.map(|l| l.column()),
                message: sanitize_yaml_error(&err.to_string()),
            }
        })
    }

    /// Validates all offline installation invariants in deterministic order.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_shape()?;
        self.validate_placement()?;
        self.validate_trust()?;
        self.validate_public()?;
        self.validate_sources()?;
        self.validate_backup()?;
        Ok(())
    }

    fn validate_shape(&self) -> Result<(), ConfigError> {
        match self.mode {
            Mode::Single => {
                if self.replication_factor != 1 {
                    return Err(ConfigError::validation(
                        "replication_factor",
                        "single_mode_is_exactly_one",
                    ));
                }
                if self.nodes.len() != 1 || self.nodes[0].learner {
                    return Err(ConfigError::validation(
                        "nodes",
                        "single_mode_needs_exactly_one_voter",
                    ));
                }
            }
            Mode::Distributed => {
                if self.replication_factor != DISTRIBUTED_REPLICATION_FACTOR {
                    return Err(ConfigError::validation("replication_factor", "must_be_3"));
                }
                if !matches!(
                    self.cluster.placement,
                    Placement::Simulated | Placement::Physical
                ) {
                    return Err(ConfigError::validation(
                        "cluster.placement",
                        "must_be_simulated_or_physical",
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_placement(&self) -> Result<(), ConfigError> {
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut domains = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        let mut devices = BTreeSet::new();
        let mut volumes = BTreeSet::new();

        for (i, n) in self.nodes.iter().enumerate() {
            let field = format!("nodes[{i}]");
            if n.id == 0 || !ids.insert(n.id) {
                return Err(ConfigError::validation(
                    format!("{field}.id"),
                    "must_be_nonzero_and_unique",
                ));
            }
            if !is_valid_identity_name(&n.identity) || !names.insert(n.identity.as_str()) {
                return Err(ConfigError::validation(
                    format!("{field}.identity"),
                    "must_be_a_unique_dns_label",
                ));
            }
            if n.failure_domain.is_empty() || !domains.insert(n.failure_domain.as_str()) {
                return Err(ConfigError::validation(
                    format!("{field}.failure_domain"),
                    "must_be_set_and_unique_per_voter",
                ));
            }
            let Some(canonical_peer) = canonical_https_host_port(n.peer_address.reveal()) else {
                return Err(ConfigError::validation(
                    format!("{field}.peer_address"),
                    "must_be_a_unique_https_host_port",
                ));
            };
            if !addresses.insert(canonical_peer) {
                return Err(ConfigError::validation(
                    format!("{field}.peer_address"),
                    "must_be_a_unique_https_host_port",
                ));
            }
            if !is_valid_host_port(&n.peer_listen) {
                return Err(ConfigError::validation(
                    format!("{field}.peer_listen"),
                    "must_be_host_port",
                ));
            }
            if n.disk.id.is_empty() || !devices.insert(n.disk.id.as_str()) {
                return Err(ConfigError::validation(
                    format!("{field}.disk.id"),
                    "must_be_set_and_unique",
                ));
            }
            if n.disk.volume.is_empty() || !volumes.insert(n.disk.volume.as_str()) {
                return Err(ConfigError::validation(
                    format!("{field}.disk.volume"),
                    "must_be_set_and_unique",
                ));
            }
            if !is_clean_abs_posix_path(&n.disk.path) {
                return Err(ConfigError::validation(
                    format!("{field}.disk.path"),
                    "must_be_a_clean_absolute_path",
                ));
            }
            if n.disk.capacity_bytes == 0 {
                return Err(ConfigError::validation(
                    format!("{field}.disk.capacity_bytes"),
                    "must_be_positive",
                ));
            }
            for prev in &self.nodes[..i] {
                if paths_nested(&prev.disk.path, &n.disk.path) {
                    return Err(ConfigError::validation(
                        format!("{field}.disk.path"),
                        "data_trees_must_not_contain_each_other",
                    ));
                }
            }
        }

        if self.mode == Mode::Distributed {
            if self.nodes.len() != DISTRIBUTED_REPLICATION_FACTOR as usize {
                return Err(ConfigError::validation(
                    "nodes",
                    "distributed_needs_exactly_three_voters",
                ));
            }
            for (i, n) in self.nodes.iter().enumerate() {
                if n.learner {
                    return Err(ConfigError::validation(
                        format!("nodes[{i}].learner"),
                        "initial_members_are_voters",
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_trust(&self) -> Result<(), ConfigError> {
        if self.mode != Mode::Distributed {
            return Ok(());
        }
        if !is_clean_abs_posix_path(&self.cluster.ca) {
            return Err(ConfigError::validation(
                "cluster.ca",
                "must_be_an_absolute_path",
            ));
        }
        if self.cluster.seed.file_path().is_none() {
            return Err(ConfigError::validation(
                "cluster.seed",
                "must_be_a_file_reference",
            ));
        }
        if self.cluster.members_revision == 0 {
            return Err(ConfigError::validation(
                "cluster.members_revision",
                "must_be_positive",
            ));
        }
        let mut leader = false;
        let mut certs = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for (i, n) in self.nodes.iter().enumerate() {
            let field = format!("nodes[{i}]");
            if !is_clean_abs_posix_path(&n.certificate) || !certs.insert(n.certificate.as_str()) {
                return Err(ConfigError::validation(
                    format!("{field}.certificate"),
                    "must_be_an_absolute_path_unique_per_member",
                ));
            }
            let Some(key_path) = n.private_key.file_path() else {
                return Err(ConfigError::validation(
                    format!("{field}.private_key"),
                    "must_be_a_file_reference_unique_per_member",
                ));
            };
            if !keys.insert(key_path) {
                return Err(ConfigError::validation(
                    format!("{field}.private_key"),
                    "must_be_a_file_reference_unique_per_member",
                ));
            }
            if n.id == self.cluster.initial_leader && !n.learner {
                leader = true;
            }
        }
        if !leader {
            return Err(ConfigError::validation(
                "cluster.initial_leader",
                "must_be_a_voter",
            ));
        }
        Ok(())
    }

    fn validate_public(&self) -> Result<(), ConfigError> {
        if !is_valid_host_port(&self.listen.address) {
            return Err(ConfigError::validation(
                "listen.address",
                "must_be_host_port",
            ));
        }
        if self.listen.public_origins.is_empty() {
            return Err(ConfigError::validation(
                "listen.public_origins",
                "at_least_one_origin_required",
            ));
        }
        for (i, origin) in self.listen.public_origins.iter().enumerate() {
            if !is_exact_https_origin(origin) {
                return Err(ConfigError::validation(
                    format!("listen.public_origins[{i}]"),
                    "must_be_an_exact_https_origin",
                ));
            }
        }
        Ok(())
    }

    fn validate_sources(&self) -> Result<(), ConfigError> {
        let mut seen = BTreeSet::new();
        for (i, s) in self.sources.iter().enumerate() {
            let field = format!("sources[{i}]");
            if !is_valid_source_id(&s.id) || !seen.insert(s.id.as_str()) {
                return Err(ConfigError::validation(
                    format!("{field}.id"),
                    "must_be_unique_and_well_formed",
                ));
            }
            match s.class.as_str() {
                "private" => {
                    if !s.origins.is_empty() {
                        return Err(ConfigError::validation(
                            format!("{field}.origins"),
                            "private_source_has_no_browser_origin",
                        ));
                    }
                }
                "browser" => {
                    if s.origins.is_empty() {
                        return Err(ConfigError::validation(
                            format!("{field}.origins"),
                            "browser_source_needs_exact_origins",
                        ));
                    }
                    for (j, origin) in s.origins.iter().enumerate() {
                        if !is_exact_https_origin(origin) {
                            return Err(ConfigError::validation(
                                format!("{field}.origins[{j}]"),
                                "must_be_an_exact_https_origin",
                            ));
                        }
                    }
                }
                _ => {
                    return Err(ConfigError::validation(
                        format!("{field}.class"),
                        "must_be_private_or_browser",
                    ));
                }
            }
        }
        if self.quotas.max_bytes_per_source == 0 || self.quotas.max_series_per_source == 0 {
            return Err(ConfigError::validation("quotas", "limits_must_be_positive"));
        }
        if self.retention.days.is_empty() {
            return Err(ConfigError::validation(
                "retention.days",
                "at_least_one_signal_required",
            ));
        }
        for (k, &days) in &self.retention.days {
            if !RETENTION_SIGNALS.contains(&k.as_str()) || days == 0 || days > MAX_RETENTION_DAYS {
                let safe = if is_valid_source_id(k) || is_valid_identity_name(k) {
                    k.as_str()
                } else {
                    "?"
                };
                return Err(ConfigError::validation(
                    format!("retention.days.{safe}"),
                    "unknown_signal_or_days_outside_1_to_3650",
                ));
            }
        }
        for (i, g) in self.collector_grants.iter().enumerate() {
            let field = format!("collector_grants[{i}]");
            if !is_valid_source_id(&g.collector)
                || !seen.contains(g.source.as_str())
                || g.kinds.is_empty()
            {
                return Err(ConfigError::validation(
                    field,
                    "needs_a_collector_a_declared_source_and_kinds",
                ));
            }
            for k in &g.kinds {
                if !RETENTION_SIGNALS.contains(&k.as_str()) {
                    return Err(ConfigError::validation(
                        format!("{field}.kinds"),
                        "unknown_signal",
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_backup(&self) -> Result<(), ConfigError> {
        let b = &self.backup;
        match b.mode {
            BackupMode::None => return Ok(()),
            BackupMode::Local => {
                if !is_clean_abs_posix_path(&b.local.dir) {
                    return Err(ConfigError::validation(
                        "backup.local.dir",
                        "must_be_a_clean_absolute_path",
                    ));
                }
                if b.retention_days == 0 || b.retention_days > MAX_BACKUP_RETENTION_DAYS {
                    return Err(ConfigError::validation(
                        "backup.retention_days",
                        "between_1_and_30",
                    ));
                }
                return Ok(());
            }
            BackupMode::Offhost => {}
        }
        self.validate_store("backup.destination", &b.destination)?;
        self.validate_store("backup.authority.store", &b.authority.store)?;
        if same_store(&b.destination, &b.authority.store) {
            return Err(ConfigError::validation(
                "backup.authority.store",
                "must_not_be_the_backup_destination",
            ));
        }
        if b.authority.store.kind == "s3" {
            if b.authority.store.access_key.reveal() == b.destination.access_key.reveal() {
                return Err(ConfigError::validation(
                    "backup.authority.store.access_key",
                    "must_not_share_credentials_with_the_backup_destination",
                ));
            }
            if b.authority.store.secret_key.reveal() == b.destination.secret_key.reveal() {
                return Err(ConfigError::validation(
                    "backup.authority.store.secret_key",
                    "must_not_share_credentials_with_the_backup_destination",
                ));
            }
        }
        if !b.authority.keys.is_valid() {
            return Err(ConfigError::validation(
                "backup.authority.keys",
                "must_be_a_secret_reference",
            ));
        }
        if !b.authority.restricted_keys.is_valid()
            || b.authority.restricted_keys.reveal() == b.authority.keys.reveal()
        {
            return Err(ConfigError::validation(
                "backup.authority.restricted_keys",
                "must_be_a_separate_secret_reference",
            ));
        }
        if !self
            .nodes
            .iter()
            .any(|n| n.identity == b.authority.signing_node)
        {
            return Err(ConfigError::validation(
                "backup.authority.signing_node",
                "must_be_a_member_identity",
            ));
        }
        if !b.authority.capabilities.conditional_create {
            return Err(ConfigError::validation(
                "backup.authority.capabilities.conditional_create",
                "must_be_declared",
            ));
        }
        if !b.authority.capabilities.fresh_head {
            return Err(ConfigError::validation(
                "backup.authority.capabilities.fresh_head",
                "must_be_declared",
            ));
        }
        if !b.authority.capabilities.restricted_restore {
            return Err(ConfigError::validation(
                "backup.authority.capabilities.restricted_restore",
                "must_be_declared",
            ));
        }
        if !is_valid_key_id(&b.data_kek_id) {
            return Err(ConfigError::validation(
                "backup.data_kek_id",
                "must_be_an_identifier",
            ));
        }
        if !is_valid_key_id(&b.secret_kek_id) || b.secret_kek_id == b.data_kek_id {
            return Err(ConfigError::validation(
                "backup.secret_kek_id",
                "must_be_an_identifier_different_from_the_data_kek",
            ));
        }
        if b.retention_days == 0 || b.retention_days > MAX_BACKUP_RETENTION_DAYS {
            return Err(ConfigError::validation(
                "backup.retention_days",
                "between_1_and_30",
            ));
        }
        Ok(())
    }

    fn validate_store(&self, field: &str, s: &StoreConfig) -> Result<(), ConfigError> {
        match s.kind.as_str() {
            "s3" => {
                if parse_https_host_port_endpoint(s.endpoint.reveal()).is_none() {
                    return Err(ConfigError::validation(
                        format!("{field}.endpoint"),
                        "must_be_an_https_endpoint_without_credentials",
                    ));
                }
                if s.bucket.is_empty() || s.bucket.contains(['/', '\\', ' ']) {
                    return Err(ConfigError::validation(
                        format!("{field}.bucket"),
                        "must_be_a_bucket_name",
                    ));
                }
                if !s.prefix.is_empty()
                    && (s.prefix.starts_with('/')
                        || s.prefix.contains("..")
                        || s.prefix.contains('\\'))
                {
                    return Err(ConfigError::validation(
                        format!("{field}.prefix"),
                        "must_be_a_relative_prefix",
                    ));
                }
                if !s.access_key.is_valid() {
                    return Err(ConfigError::validation(
                        format!("{field}.access_key"),
                        "must_be_a_secret_reference",
                    ));
                }
                if !s.secret_key.is_valid() {
                    return Err(ConfigError::validation(
                        format!("{field}.secret_key"),
                        "must_be_a_secret_reference",
                    ));
                }
            }
            "dir" => {
                if s.device_id.is_empty() {
                    return Err(ConfigError::validation(
                        format!("{field}.device_id"),
                        "must_name_the_backing_device",
                    ));
                }
                if self.nodes.iter().any(|n| n.disk.id == s.device_id) {
                    return Err(ConfigError::validation(
                        format!("{field}.device_id"),
                        "must_differ_from_every_node_disk",
                    ));
                }
                if !is_clean_abs_posix_path(&s.path) {
                    return Err(ConfigError::validation(
                        format!("{field}.path"),
                        "must_be_a_clean_absolute_path",
                    ));
                }
                for n in &self.nodes {
                    if s.path == n.disk.path || paths_nested(&s.path, &n.disk.path) {
                        return Err(ConfigError::validation(
                            format!("{field}.path"),
                            "must_not_overlap_a_node_data_path",
                        ));
                    }
                }
            }
            _ => {
                return Err(ConfigError::validation(
                    format!("{field}.kind"),
                    "must_be_s3_or_dir",
                ));
            }
        }
        Ok(())
    }

    /// Renders per-node JSON configuration files for distributed deployments.
    ///
    /// Refuses non-distributed or invalid configurations.
    pub fn render_node_configs(&self) -> Result<BTreeMap<u64, String>, ConfigError> {
        if self.mode != Mode::Distributed {
            return Err(ConfigError::validation(
                "mode",
                "node_files_exist_only_for_distributed",
            ));
        }
        self.validate()?;
        let seed = self
            .cluster
            .seed
            .file_path()
            .ok_or_else(|| ConfigError::validation("cluster.seed", "must_be_a_file_reference"))?
            .to_owned();
        let members = ClusterMembers {
            revision: self.cluster.members_revision,
            nodes: self
                .nodes
                .iter()
                .map(|n| ClusterMember {
                    id: n.id,
                    address: n.peer_address.reveal().to_owned(),
                    node_identity: n.identity.clone(),
                    failure_domain: n.failure_domain.clone(),
                    learner: n.learner,
                })
                .collect(),
        };
        let mut out = BTreeMap::new();
        for n in &self.nodes {
            let private_key = n
                .private_key
                .file_path()
                .ok_or_else(|| ConfigError::validation("private_key", "must_be_a_file_reference"))?
                .to_owned();
            let node_cfg = NodeConfig {
                node_id: n.id,
                peer_listen: n.peer_listen.clone(),
                certificate: n.certificate.clone(),
                private_key,
                ca: self.cluster.ca.clone(),
                seed: seed.clone(),
                members: members.clone(),
                initial_leader: self.cluster.initial_leader,
            };
            let mut json = serde_json::to_string_pretty(&node_cfg)
                .map_err(|_| ConfigError::validation("node_config", "json_serialization_failed"))?;
            json.push('\n');
            out.insert(n.id, json);
        }
        Ok(out)
    }
}

impl fmt::Debug for InstallConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InstallConfig({})", self.summary())
    }
}

impl fmt::Display for InstallConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.summary())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterConfig {
    #[serde(default)]
    pub placement: Placement,
    #[serde(default)]
    pub ca: String,
    #[serde(default)]
    pub seed: SecretRef,
    #[serde(default)]
    pub initial_leader: u64,
    #[serde(default)]
    pub members_revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeMemberConfig {
    pub id: u64,
    pub identity: String,
    pub failure_domain: String,
    #[serde(default)]
    pub learner: bool,
    pub peer_address: Endpoint,
    pub peer_listen: String,
    pub disk: DiskConfig,
    #[serde(default)]
    pub certificate: String,
    #[serde(default)]
    pub private_key: SecretRef,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskConfig {
    pub id: String,
    pub volume: String,
    pub path: String,
    pub capacity_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenConfig {
    pub address: String,
    pub public_origins: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcePolicyConfig {
    pub id: String,
    pub class: String,
    #[serde(default)]
    pub origins: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotasConfig {
    pub max_bytes_per_source: u64,
    pub max_series_per_source: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionConfig {
    pub days: BTreeMap<String, u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorGrantConfig {
    pub collector: String,
    pub source: String,
    pub kinds: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupConfig {
    #[serde(default)]
    pub mode: BackupMode,
    #[serde(default)]
    pub local: LocalBackupConfig,
    #[serde(default)]
    pub destination: StoreConfig,
    #[serde(default)]
    pub authority: AuthorityConfig,
    #[serde(default)]
    pub data_kek_id: String,
    #[serde(default)]
    pub secret_kek_id: String,
    #[serde(default)]
    pub retention_days: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalBackupConfig {
    #[serde(default)]
    pub dir: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreConfig {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub endpoint: Endpoint,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub bucket: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub access_key: SecretRef,
    #[serde(default)]
    pub secret_key: SecretRef,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub device_id: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityConfig {
    #[serde(default)]
    pub store: StoreConfig,
    #[serde(default)]
    pub keys: SecretRef,
    #[serde(default)]
    pub restricted_keys: SecretRef,
    #[serde(default)]
    pub signing_node: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub capabilities: AuthorityCapabilities,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityCapabilities {
    #[serde(default)]
    pub conditional_create: bool,
    #[serde(default)]
    pub fresh_head: bool,
    #[serde(default)]
    pub restricted_restore: bool,
}

/// Rendered per-node JSON consumed by `soundpost serve --mode distributed --cluster-config`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub node_id: u64,
    pub peer_listen: String,
    pub certificate: String,
    pub private_key: String,
    pub ca: String,
    pub seed: String,
    pub members: ClusterMembers,
    pub initial_leader: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterMembers {
    pub revision: u64,
    pub nodes: Vec<ClusterMember>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterMember {
    pub id: u64,
    pub address: String,
    pub node_identity: String,
    pub failure_domain: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub learner: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_valid_identity_name(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 63 {
        return false;
    }
    let ok_end = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    ok_end(b[0]) && ok_end(b[b.len() - 1]) && b.iter().all(|&c| ok_end(c) || c == b'-')
}

fn is_valid_source_id(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 63 {
        return false;
    }
    (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..].iter().all(|&c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

fn is_valid_env_name(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 128 {
        return false;
    }
    (b[0].is_ascii_uppercase() || b[0] == b'_')
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}

fn is_valid_k8s_ref(s: &str) -> bool {
    let Some((secret, key)) = s.split_once('/') else {
        return false;
    };
    let sb = secret.as_bytes();
    let kb = key.as_bytes();
    if sb.is_empty() || sb.len() > 253 || kb.is_empty() || kb.len() > 253 {
        return false;
    }
    let ok_s_end = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    ok_s_end(sb[0])
        && ok_s_end(sb[sb.len() - 1])
        && sb.iter().all(|&c| ok_s_end(c) || matches!(c, b'.' | b'-'))
        && kb
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn is_valid_host_port(s: &str) -> bool {
    matches!(parse_host_port(s), Some((_, Some(_))))
}

fn parse_https_host_port_endpoint(raw: &str) -> Option<&str> {
    let rest = raw.strip_prefix("https://")?;
    let stripped = rest.strip_suffix('/').unwrap_or(rest);
    if stripped.is_empty()
        || stripped.contains(['/', '?', '#', '@', '\\', '%'])
        || stripped.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return None;
    }
    let (host, _) = parse_host_port(stripped)?;
    if !stripped.starts_with('[')
        && host.parse::<core::net::Ipv4Addr>().is_err()
        && !is_valid_dns_hostname(host)
    {
        return None;
    }
    Some(stripped)
}

fn canonical_https_host_port(raw: &str) -> Option<(String, u16)> {
    let authority = parse_https_host_port_endpoint(raw)?;
    let (host, port) = parse_host_port(authority)?;
    Some((host.to_ascii_lowercase(), port.unwrap_or(443)))
}

fn is_clean_abs_posix_path(path: &str) -> bool {
    if !path.starts_with('/') || path.contains(['\0', '\n', '\r', '\\']) {
        return false;
    }
    if path == "/" {
        return true;
    }
    if path.ends_with('/') || path.contains("//") {
        return false;
    }
    !path.split('/').skip(1).any(|seg| seg == "." || seg == "..")
}

fn paths_nested(a: &str, b: &str) -> bool {
    if a == b {
        return false;
    }
    let a_prefix = if a == "/" {
        "/".to_owned()
    } else {
        format!("{a}/")
    };
    let b_prefix = if b == "/" {
        "/".to_owned()
    } else {
        format!("{b}/")
    };
    b.starts_with(&a_prefix) || a.starts_with(&b_prefix)
}

fn same_store(a: &StoreConfig, b: &StoreConfig) -> bool {
    if a.kind != b.kind {
        return false;
    }
    if a.kind == "dir" {
        return a.device_id == b.device_id || a.path == b.path || paths_nested(&a.path, &b.path);
    }
    let Some(ha) = canonical_https_host_port(a.endpoint.reveal()) else {
        return false;
    };
    let Some(hb) = canonical_https_host_port(b.endpoint.reveal()) else {
        return false;
    };
    if ha != hb || a.bucket != b.bucket {
        return false;
    }
    let pa = a.prefix.trim_matches('/');
    let pb = b.prefix.trim_matches('/');
    pa.is_empty()
        || pb.is_empty()
        || pa == pb
        || pa.starts_with(&format!("{pb}/"))
        || pb.starts_with(&format!("{pa}/"))
}

fn sanitize_yaml_error(raw: &str) -> String {
    // Keep only the first line, redact quoted and backticked spans (which could echo raw secret
    // scalars from serde/serde-saphyr diagnostics), and strip control characters.
    let first = raw.lines().next().unwrap_or("invalid YAML").trim();
    let mut out = String::with_capacity(first.len().min(256));
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in first.chars() {
        if out.len() >= 256 {
            break;
        }
        if ch.is_control() {
            continue;
        }
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' && q != '`' {
                escaped = true;
            } else if ch == q {
                quote = None;
                out.push_str(REDACTED_TEXT);
            }
            continue;
        }
        if matches!(ch, '"' | '`' | '\'') {
            quote = Some(ch);
            continue;
        }
        out.push(ch);
    }
    if quote.is_some() {
        out.push_str(REDACTED_TEXT);
    }
    if out.is_empty() {
        "invalid YAML".to_owned()
    } else {
        out
    }
}
