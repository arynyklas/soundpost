// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Content-locked manifest loading and SHA-256 verification (`C06-4`, `D8-1`, `O63-1`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Exact pinned upstream commits for all three query language profiles.
pub const PINNED_PROFILES: [(&str, &str); 3] = [
    (
        "promql-prometheus-3.1.0",
        "7086161a93b262aa0949dbf2aba15a5a7b13e0a3",
    ),
    (
        "promql-prometheus-3.13.5",
        "f497435984d1ca1d84cda5ed309387ac2eb1f8f6",
    ),
    (
        "logql-loki-3.5.2",
        "257d2f62bf8a81b44dea6fe88968d1d28c8e01e7",
    ),
];

/// Returns the pinned commit hash for `profile_id`, if registered.
pub fn expected_commit(profile_id: &str) -> Option<&'static str> {
    PINNED_PROFILES
        .iter()
        .find(|(id, _)| *id == profile_id)
        .map(|(_, c)| *c)
}

/// Computes lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use core::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentFileHash {
    pub path: String,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentIdentity {
    pub architecture: String,
    pub entrypoint: Vec<String>,
    pub files: Vec<ContentFileHash>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    pub path: String,
    pub sha256: String,
    pub architecture: String,
    pub adapter: String,
    pub configuration_sha256: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub content_identity: Option<ContentIdentity>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigurationOracle {
    pub image: String,
    pub image_id: String,
    pub base_image_id: String,
    pub architecture: String,
    #[serde(default)]
    pub base_layers: usize,
    #[serde(default)]
    pub added_layer_diff_id: String,
    pub dockerfile: String,
    pub dockerfile_sha256: String,
    pub configuration_file: String,
    pub configuration_file_sha256: String,
    pub installed_at: String,
    pub observer_script: String,
    pub observer_script_sha256: String,
    #[serde(default)]
    pub content_identity: Option<ContentIdentity>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceProfile {
    pub id: String,
    pub commit: String,
    pub source_url: String,
    pub source_sha256: String,
    pub license: String,
    pub configuration_path: String,
    #[serde(default)]
    pub configuration_sha256: String,
    pub artifact: Option<Artifact>,
    #[serde(default)]
    pub configuration_oracle: Option<ConfigurationOracle>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLock {
    pub manifest_version: u32,
    pub profiles: Vec<SourceProfile>,
    #[serde(skip)]
    pub ledger_path: String,
    pub ledger_sha256: String,
    #[serde(default)]
    pub inventory_files: BTreeMap<String, String>,
    #[serde(default)]
    pub profile_files: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Obligation {
    pub id: String,
    pub kind: String,
    pub profile: String,
    #[serde(default)]
    pub gate: String,
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub semantic_rule: String,
    #[serde(default)]
    pub source_refs: Vec<String>,
    #[serde(default)]
    pub implementation: String,
    #[serde(default)]
    pub positive_cases: Vec<String>,
    #[serde(default)]
    pub negative_cases: Vec<String>,
    #[serde(default)]
    pub interaction_cases: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObligationLedger {
    pub manifest_version: u32,
    pub complete: bool,
    #[serde(default)]
    pub missing: Vec<String>,
    #[serde(default)]
    pub obligations: Vec<Obligation>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventorySummary {
    pub complete: bool,
    pub obligations: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleasePolicy {
    pub schema: String,
    pub require_locked: bool,
    pub require_zero_unbound: bool,
    pub require_zero_skips: bool,
    pub require_zero_mismatches: bool,
    pub require_zero_unrun: bool,
    pub require_oracle_observation: bool,
    pub require_lossless_input_normalization: bool,
    pub all_profiles: Vec<String>,
    #[serde(default)]
    pub required_persistence: Vec<String>,
    #[serde(default)]
    pub required_isolation: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseCaseFile {
    pub path: String,
    pub language: String,
    pub phase: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseCaseManifest {
    pub schema: String,
    pub files: Vec<ReleaseCaseFile>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateDomains {
    #[serde(default)]
    pub schema: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Reads and deserializes a JSON file from disk.
pub fn read_json<T: DeserializeOwned>(path: impl AsRef<Path>) -> Result<T, String> {
    let raw =
        fs::read(path.as_ref()).map_err(|e| format!("read {}: {e}", path.as_ref().display()))?;
    serde_json::from_slice(&raw).map_err(|e| format!("decode {}: {e}", path.as_ref().display()))
}

/// Validates a [`SourceLock`] fail-closed: exact manifest version, all 3 pinned profiles
/// with matching commit hashes, valid SHA-256 digests, and locked oracle artifacts.
pub fn validate_source_lock(lock: &SourceLock) -> Result<(), String> {
    if lock.manifest_version != 1 {
        return Err(format!(
            "unsupported source-lock manifest_version {}",
            lock.manifest_version
        ));
    }
    if !is_valid_sha256_hex(&lock.ledger_sha256) {
        return Err("invalid ledger_sha256 in source-lock".to_owned());
    }
    let mut seen = BTreeSet::new();
    for p in &lock.profiles {
        let Some(want_commit) = expected_commit(&p.id) else {
            return Err(format!("unknown pinned profile {}", p.id));
        };
        if p.commit != want_commit {
            return Err(format!(
                "profile {} commit mismatch: got {}, want {}",
                p.id, p.commit, want_commit
            ));
        }
        if !seen.insert(p.id.as_str()) {
            return Err(format!("duplicate profile {} in source-lock", p.id));
        }
        if !is_valid_sha256_hex(&p.source_sha256) {
            return Err(format!("invalid source_sha256 for {}", p.id));
        }
        let Some(ref art) = p.artifact else {
            return Err(format!("missing locked artifact for {}", p.id));
        };
        if art.adapter != "oci-semantic-json-v1"
            || art.architecture != "linux/amd64"
            || !is_valid_sha256_hex(&art.sha256)
            || art.path != format!("sha256:{}", art.sha256)
            || !is_valid_sha256_hex(&art.configuration_sha256)
        {
            return Err(format!("invalid locked OCI artifact for {}", p.id));
        }
    }
    if seen.len() != PINNED_PROFILES.len() {
        return Err(format!(
            "source-lock missing pinned profiles: have {}, want {}",
            seen.len(),
            PINNED_PROFILES.len()
        ));
    }
    for (k, v) in &lock.inventory_files {
        if !is_valid_sha256_hex(v) {
            return Err(format!("invalid inventory_files digest for {k}"));
        }
    }
    for (k, v) in &lock.profile_files {
        if !is_valid_sha256_hex(v) {
            return Err(format!("invalid profile_files digest for {k}"));
        }
    }
    Ok(())
}

/// Reads `path` only after proving its SHA-256 matches `lock.inventory_files[key]`.
pub fn read_locked_bytes(
    lock: &SourceLock,
    key: &str,
    path: impl AsRef<Path>,
) -> Result<Vec<u8>, String> {
    let want = lock
        .inventory_files
        .get(key)
        .ok_or_else(|| format!("missing content lock for {key}"))?;
    if !is_valid_sha256_hex(want) {
        return Err(format!("invalid content lock digest for {key}"));
    }
    let raw =
        fs::read(path.as_ref()).map_err(|e| format!("read {}: {e}", path.as_ref().display()))?;
    let got = sha256_hex(&raw);
    if &got != want {
        return Err(format!(
            "locked content changed: {key} (got {got}, want {want})"
        ));
    }
    Ok(raw)
}

/// Reads and decodes a content-locked JSON file after verifying its SHA-256 digest.
pub fn read_locked_json<T: DeserializeOwned>(
    lock: &SourceLock,
    key: &str,
    path: impl AsRef<Path>,
) -> Result<T, String> {
    let raw = read_locked_bytes(lock, key, path.as_ref())?;
    serde_json::from_slice(&raw)
        .map_err(|e| format!("decode locked {}: {e}", path.as_ref().display()))
}

/// Loads and validates the content-locked obligation ledger and verifies all locked inventory files
/// relative to `query_dir`.
pub fn load_inventory(
    lock: &SourceLock,
    ledger_path: impl AsRef<Path>,
    query_dir: impl AsRef<Path>,
) -> Result<ObligationLedger, String> {
    validate_source_lock(lock)?;
    let raw = fs::read(ledger_path.as_ref())
        .map_err(|e| format!("read ledger {}: {e}", ledger_path.as_ref().display()))?;
    let got_ledger = sha256_hex(&raw);
    if got_ledger != lock.ledger_sha256 {
        return Err(format!(
            "obligation ledger digest mismatch: got {got_ledger}, want {}",
            lock.ledger_sha256
        ));
    }
    let ledger: ObligationLedger =
        serde_json::from_slice(&raw).map_err(|e| format!("decode ledger: {e}"))?;
    if ledger.manifest_version != 1 {
        return Err(format!(
            "unsupported ledger manifest_version {}",
            ledger.manifest_version
        ));
    }
    if !ledger.complete || !ledger.missing.is_empty() || ledger.obligations.is_empty() {
        return Err(format!(
            "obligation ledger incomplete (complete={}, missing={})",
            ledger.complete,
            ledger.missing.len()
        ));
    }
    let qdir = query_dir.as_ref();
    for (rel, want) in &lock.inventory_files {
        let full = qdir.join(rel);
        let bytes = fs::read(&full)
            .map_err(|e| format!("missing locked inventory file {}: {e}", full.display()))?;
        let got = sha256_hex(&bytes);
        if &got != want {
            return Err(format!(
                "locked inventory file drift: {rel} (got {got}, want {want})"
            ));
        }
    }
    for ob in &ledger.obligations {
        if ob.id.is_empty() || ob.profile.is_empty() || ob.implementation.is_empty() {
            return Err(format!("unbound obligation in ledger: {}", ob.id));
        }
    }
    Ok(ledger)
}
