// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Scoped, epoch-fenced chunked exports and restricted-source cache keying (`D4-7`, `C05-7`).
//!
//! Every export result and cache entry is keyed by `(org_id, visibility_fingerprint, policy_epoch,
//! delete_generation)` and checked against the organization's current policy epoch and delete
//! generation BEFORE every read or chunk release. Shared project actions alone NEVER share a
//! restricted-source cache key (`D4-7`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{WorkflowError, WorkflowResult, sha256_parts};

/// Default chunk size for streamed export payloads: 64 KiB.
pub const EXPORT_CHUNK_BYTES: usize = 64 * 1024;
/// Maximum total bytes in one export payload: 8 MiB.
pub const EXPORT_MAX_BYTES: usize = 8 * 1024 * 1024;
/// Default export grant TTL: 10 minutes.
pub const DEFAULT_GRANT_TTL_NS: i64 = 10 * 60 * 1_000_000_000;

/// Resident export limits per principal, per org, and globally.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportLimits {
    pub per_principal: usize,
    pub per_org: usize,
    pub global: usize,
    pub grant_ttl_ns: i64,
}

impl Default for ExportLimits {
    fn default() -> Self {
        Self {
            per_principal: 4,
            per_org: 8,
            global: 32,
            grant_ttl_ns: DEFAULT_GRANT_TTL_NS,
        }
    }
}

/// Canonical cache/result key enforcing `D4-7`:
/// includes `org_id`, `visibility_fingerprint` (capturing project grants + restricted-source
/// visibility grants), `policy_epoch`, and `delete_generation`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ScopedCacheKey {
    pub org_id: String,
    pub visibility_fingerprint: [u8; 32],
    pub policy_epoch: u64,
    pub delete_generation: u64,
    pub selector_hash: [u8; 32],
}

/// Computes a visibility fingerprint from a caller's project grants AND restricted-source grants
/// (`D4-7`: two principals with identical project grants but different restricted-source access
/// MUST produce distinct fingerprints so they can never share a restricted-source cache entry).
pub fn visibility_fingerprint(
    org_id: &str,
    project_grants: &[&str],
    restricted_source_grants: &[&str],
) -> [u8; 32] {
    let mut projects: Vec<&str> = project_grants.to_vec();
    projects.sort_unstable();
    projects.dedup();

    let mut restricted: Vec<&str> = restricted_source_grants.to_vec();
    restricted.sort_unstable();
    restricted.dedup();

    let mut buf = Vec::new();
    buf.extend_from_slice(b"soundpost.visibility.v1\0");
    buf.extend_from_slice((org_id.len() as u32).to_be_bytes().as_slice());
    buf.extend_from_slice(org_id.as_bytes());
    buf.extend_from_slice((projects.len() as u32).to_be_bytes().as_slice());
    for p in projects {
        buf.extend_from_slice((p.len() as u32).to_be_bytes().as_slice());
        buf.extend_from_slice(p.as_bytes());
    }
    buf.extend_from_slice(b"\x01restricted\0");
    buf.extend_from_slice((restricted.len() as u32).to_be_bytes().as_slice());
    for r in restricted {
        buf.extend_from_slice((r.len() as u32).to_be_bytes().as_slice());
        buf.extend_from_slice(r.as_bytes());
    }
    sha256_parts(&[&buf])
}

/// Closed export selector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportRequest {
    pub org_id: String,
    pub project_id: String,
    pub principal_id: String,
    pub signal: String,
    pub restricted_source: Option<String>,
    pub start_ns: i64,
    pub end_ns: i64,
}

impl ExportRequest {
    pub fn selector_hash(&self) -> [u8; 32] {
        let src = self.restricted_source.as_deref().unwrap_or("");
        sha256_parts(&[
            b"soundpost.export.selector.v1\0",
            self.org_id.as_bytes(),
            b"\0",
            self.project_id.as_bytes(),
            b"\0",
            self.signal.as_bytes(),
            b"\0",
            src.as_bytes(),
            b"\0",
            &self.start_ns.to_be_bytes(),
            &self.end_ns.to_be_bytes(),
        ])
    }
}

/// One streamed chunk returned by an export grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportChunk {
    pub index: usize,
    pub last: bool,
    pub data: Vec<u8>,
}

/// Export operation metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportGrant {
    pub export_id: String,
    pub key: ScopedCacheKey,
    pub total_chunks: usize,
    pub expires_at_ns: i64,
}

#[derive(Clone, Debug)]
struct ExportEntry {
    export_id: String,
    principal_id: String,
    key: ScopedCacheKey,
    chunks: Vec<Vec<u8>>,
    expires_at_ns: i64,
}

/// Authoritative epoch/generation snapshot checked before serving any cached export or chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrgEpochSnapshot {
    pub policy_epoch: u64,
    pub delete_generation: u64,
}

/// Sans-IO export manager enforcing `D4-7` epoch/visibility fencing and bounded resident budgets.
#[derive(Clone, Debug)]
pub struct ExportManager {
    limits: ExportLimits,
    entries: BTreeMap<String, ExportEntry>,
    cache_index: BTreeMap<ScopedCacheKey, String>,
    next_seq: u64,
}

impl ExportManager {
    pub fn new(limits: ExportLimits) -> WorkflowResult<Self> {
        if limits.per_principal == 0
            || limits.per_org < limits.per_principal
            || limits.global < limits.per_org
            || limits.grant_ttl_ns <= 0
        {
            return Err(WorkflowError::Invalid("export_limits_invalid"));
        }
        Ok(Self {
            limits,
            entries: BTreeMap::new(),
            cache_index: BTreeMap::new(),
            next_seq: 1,
        })
    }

    /// Reclaims expired export entries as of `now_ns`.
    pub fn sweep(&mut self, now_ns: i64) -> usize {
        let expired: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, e)| now_ns >= e.expires_at_ns)
            .map(|(id, _)| id.clone())
            .collect();
        let count = expired.len();
        for id in expired {
            if let Some(entry) = self.entries.remove(&id) {
                self.cache_index.remove(&entry.key);
            }
        }
        count
    }

    /// Creates or reuses an epoch-and-visibility-keyed export grant (`D4-7`).
    pub fn create_export(
        &mut self,
        req: &ExportRequest,
        vis_fp: [u8; 32],
        epoch: OrgEpochSnapshot,
        payload: &[u8],
        now_ns: i64,
    ) -> WorkflowResult<ExportGrant> {
        if req.org_id.is_empty()
            || req.project_id.is_empty()
            || req.principal_id.is_empty()
            || req.signal.is_empty()
            || req.end_ns < req.start_ns
            || now_ns <= 0
        {
            return Err(WorkflowError::Invalid("export_request_invalid"));
        }
        if payload.len() > EXPORT_MAX_BYTES {
            return Err(WorkflowError::Quota("export_payload_too_large"));
        }

        self.sweep(now_ns);

        let key = ScopedCacheKey {
            org_id: req.org_id.clone(),
            visibility_fingerprint: vis_fp,
            policy_epoch: epoch.policy_epoch,
            delete_generation: epoch.delete_generation,
            selector_hash: req.selector_hash(),
        };

        // Reuse cached export ONLY if exact org + visibility_fingerprint + current epoch +
        // current delete_generation + selector match (`D4-7`).
        if let Some(existing_id) = self.cache_index.get(&key)
            && let Some(entry) = self.entries.get(existing_id)
            && now_ns < entry.expires_at_ns
        {
            return Ok(ExportGrant {
                export_id: entry.export_id.clone(),
                key: entry.key.clone(),
                total_chunks: entry.chunks.len(),
                expires_at_ns: entry.expires_at_ns,
            });
        }

        // Enforce per-principal, per-org, and global limits.
        if self.entries.len() >= self.limits.global {
            return Err(WorkflowError::Quota("export_global_limit_exceeded"));
        }
        let org_count = self
            .entries
            .values()
            .filter(|e| e.key.org_id == req.org_id)
            .count();
        if org_count >= self.limits.per_org {
            return Err(WorkflowError::Quota("export_org_limit_exceeded"));
        }
        let principal_count = self
            .entries
            .values()
            .filter(|e| e.key.org_id == req.org_id && e.principal_id == req.principal_id)
            .count();
        if principal_count >= self.limits.per_principal {
            return Err(WorkflowError::Quota("export_principal_limit_exceeded"));
        }

        let chunks: Vec<Vec<u8>> = if payload.is_empty() {
            vec![Vec::new()]
        } else {
            payload
                .chunks(EXPORT_CHUNK_BYTES)
                .map(|c| c.to_vec())
                .collect()
        };

        let export_id = format!("exp-{:016x}", self.next_seq);
        self.next_seq += 1;
        let expires_at_ns = now_ns.saturating_add(self.limits.grant_ttl_ns);

        let entry = ExportEntry {
            export_id: export_id.clone(),
            principal_id: req.principal_id.clone(),
            key: key.clone(),
            chunks,
            expires_at_ns,
        };
        let total_chunks = entry.chunks.len();
        self.cache_index.insert(key.clone(), export_id.clone());
        self.entries.insert(export_id.clone(), entry);

        Ok(ExportGrant {
            export_id,
            key,
            total_chunks,
            expires_at_ns,
        })
    }

    /// Reads one chunk after revalidating caller visibility fingerprint, current policy epoch,
    /// current delete generation, and expiry (`D4-7`).
    pub fn read_chunk(
        &self,
        export_id: &str,
        org_id: &str,
        vis_fp: [u8; 32],
        current_epoch: OrgEpochSnapshot,
        chunk_index: usize,
        now_ns: i64,
    ) -> WorkflowResult<ExportChunk> {
        let entry = self
            .entries
            .get(export_id)
            .ok_or(WorkflowError::NotFound("export_not_found"))?;
        if entry.key.org_id != org_id || entry.key.visibility_fingerprint != vis_fp {
            return Err(WorkflowError::NotFound("export_scope_mismatch"));
        }
        if now_ns >= entry.expires_at_ns {
            return Err(WorkflowError::Stale("export_grant_expired"));
        }
        if entry.key.policy_epoch != current_epoch.policy_epoch {
            return Err(WorkflowError::Stale("export_policy_epoch_stale"));
        }
        if entry.key.delete_generation != current_epoch.delete_generation {
            return Err(WorkflowError::Stale("export_delete_generation_stale"));
        }
        let data = entry
            .chunks
            .get(chunk_index)
            .ok_or(WorkflowError::NotFound("export_chunk_out_of_range"))?;
        Ok(ExportChunk {
            index: chunk_index,
            last: chunk_index + 1 == entry.chunks.len(),
            data: data.clone(),
        })
    }

    /// Looks up a cached export strictly matching `(org_id, vis_fp, current_epoch, selector_hash)`.
    pub fn lookup_cached(
        &self,
        org_id: &str,
        vis_fp: [u8; 32],
        current_epoch: OrgEpochSnapshot,
        selector_hash: [u8; 32],
        now_ns: i64,
    ) -> Option<ExportGrant> {
        let key = ScopedCacheKey {
            org_id: org_id.to_owned(),
            visibility_fingerprint: vis_fp,
            policy_epoch: current_epoch.policy_epoch,
            delete_generation: current_epoch.delete_generation,
            selector_hash,
        };
        let id = self.cache_index.get(&key)?;
        let entry = self.entries.get(id)?;
        if now_ns >= entry.expires_at_ns {
            return None;
        }
        Some(ExportGrant {
            export_id: entry.export_id.clone(),
            key: entry.key.clone(),
            total_chunks: entry.chunks.len(),
            expires_at_ns: entry.expires_at_ns,
        })
    }
}
