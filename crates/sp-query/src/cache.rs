// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Bounded scoped query result and index-block cache (`plan4` Task 4.6, obligations `D4-7`, `O51-1`).
//!
//! Cache keys include `(org, visibility_fingerprint, policy_epoch, delete_generation,
//! profile_identity, query_text, params)` and NEVER include shard topology. Every lookup
//! revalidates policy epoch and delete generation before returning a hit, restricted sources
//! are isolated by visibility fingerprint, every entry carries `computed_at_ns`, and erasure
//! invalidates affected entries immediately.

use std::collections::{HashMap, VecDeque};

use sp_auth::{PolicyEpoch, Scope, VisibilityFingerprint};
use sp_model::Id;

/// Cache key — strictly scoped to organization, visibility fingerprint, policy epoch,
/// delete generation, profile identity, query text, and canonical request parameters.
/// Shard topology is deliberately excluded (`O51-1`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub org: Id,
    pub visibility: VisibilityFingerprint,
    pub policy_epoch: PolicyEpoch,
    pub delete_generation: u64,
    pub profile_identity: String,
    pub query: String,
    pub params: String,
}

/// Authorization & erasure state snapshot captured on a cache miss so a stale computation
/// can never fill the cache after a policy change or deletion (`D4-7`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheFillTicket {
    pub key: CacheKey,
    pub org: Id,
    pub policy_epoch: PolicyEpoch,
    pub delete_generation: u64,
}

/// Cached payload with explicit `computed_at_ns` timestamp (`O51-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheEntry {
    pub payload: Vec<u8>,
    pub computed_at_ns: i64,
    pub policy_epoch: PolicyEpoch,
    pub delete_generation: u64,
}

/// Result of a [`ScopedCache::lookup`] call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CacheLookup {
    Hit(CacheEntry),
    Miss(CacheFillTicket),
}

/// Policy epoch and erasure generation oracle consulted on every cache lookup and store.
pub trait CacheEpochOracle {
    fn current_policy_epoch(&self, org: Id) -> PolicyEpoch;
    fn current_delete_generation(&self, org: Id) -> u64;
}

/// Bounded LRU-style scoped query & index-block cache (`D4-7`, `O51-1`).
pub struct ScopedCache {
    max_bytes: usize,
    max_entries: usize,
    used_bytes: usize,
    entries: HashMap<CacheKey, CacheEntry>,
    order: VecDeque<CacheKey>,
    hits: u64,
    misses: u64,
    evictions: u64,
    epoch_rejections: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub entries: usize,
    pub used_bytes: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub epoch_rejections: u64,
}

impl ScopedCache {
    pub fn new(max_bytes: usize, max_entries: usize) -> Self {
        Self {
            max_bytes,
            max_entries: max_entries.max(1),
            used_bytes: 0,
            entries: HashMap::new(),
            order: VecDeque::new(),
            hits: 0,
            misses: 0,
            evictions: 0,
            epoch_rejections: 0,
        }
    }

    /// Looks up a cached entry after revalidating the caller's policy epoch and delete generation.
    /// Returns `Miss` (with a fill ticket) if absent or if the caller's scope lags current policy.
    pub fn lookup(
        &mut self,
        scope: &Scope,
        oracle: &dyn CacheEpochOracle,
        profile_identity: &str,
        query: &str,
        params: &str,
    ) -> CacheLookup {
        let org = scope.org();
        let current_epoch = oracle.current_policy_epoch(org);
        let delete_gen = oracle.current_delete_generation(org);

        let key = CacheKey {
            org,
            visibility: scope.fingerprint(),
            policy_epoch: scope.policy_epoch(),
            delete_generation: delete_gen,
            profile_identity: profile_identity.to_string(),
            query: query.to_string(),
            params: params.to_string(),
        };

        // Scope issued under an older policy epoch must never receive a cached hit (`D4-7`).
        if scope.policy_epoch() != current_epoch {
            self.epoch_rejections += 1;
            self.misses += 1;
            return CacheLookup::Miss(CacheFillTicket {
                key,
                org,
                policy_epoch: current_epoch,
                delete_generation: delete_gen,
            });
        }

        if let Some(entry) = self.entries.get(&key)
            && entry.policy_epoch == current_epoch
            && entry.delete_generation == delete_gen
        {
            let cloned = entry.clone();
            if let Some(pos) = self.order.iter().position(|k| k == &key) {
                self.order.remove(pos);
                self.order.push_back(key);
            }
            self.hits += 1;
            return CacheLookup::Hit(cloned);
        }

        self.misses += 1;
        CacheLookup::Miss(CacheFillTicket {
            key,
            org,
            policy_epoch: current_epoch,
            delete_generation: delete_gen,
        })
    }

    /// Stores a complete computed payload if and only if policy epoch and delete generation
    /// have not advanced since the miss ticket was issued and the payload fits the cache cap.
    pub fn store(
        &mut self,
        scope: &Scope,
        oracle: &dyn CacheEpochOracle,
        ticket: CacheFillTicket,
        payload: Vec<u8>,
        computed_at_ns: i64,
    ) -> bool {
        if payload.is_empty() || payload.len() > self.max_bytes {
            return false;
        }
        let org = scope.org();
        if org != ticket.org || scope.fingerprint() != ticket.key.visibility {
            return false;
        }
        let current_epoch = oracle.current_policy_epoch(org);
        let current_delete = oracle.current_delete_generation(org);
        if current_epoch != ticket.policy_epoch
            || current_delete != ticket.delete_generation
            || scope.policy_epoch() != current_epoch
        {
            self.epoch_rejections += 1;
            return false;
        }

        let entry_size = entry_overhead(&ticket.key, payload.len());
        if entry_size > self.max_bytes {
            return false;
        }

        if let Some(old) = self.entries.remove(&ticket.key) {
            self.used_bytes = self
                .used_bytes
                .saturating_sub(entry_overhead(&ticket.key, old.payload.len()));
            self.order.retain(|k| k != &ticket.key);
        }

        while (self.used_bytes + entry_size > self.max_bytes
            || self.entries.len() >= self.max_entries)
            && let Some(evicted_key) = self.order.pop_front()
        {
            if let Some(evicted) = self.entries.remove(&evicted_key) {
                self.used_bytes = self
                    .used_bytes
                    .saturating_sub(entry_overhead(&evicted_key, evicted.payload.len()));
                self.evictions += 1;
            }
        }

        if self.used_bytes + entry_size > self.max_bytes {
            return false;
        }

        self.used_bytes += entry_size;
        self.order.push_back(ticket.key.clone());
        self.entries.insert(
            ticket.key,
            CacheEntry {
                payload,
                computed_at_ns,
                policy_epoch: current_epoch,
                delete_generation: current_delete,
            },
        );
        true
    }

    /// Immediately invalidates all cached entries belonging to `org` (e.g., on erasure or
    /// bulk policy revocation) (`D4-7`, `O51-1`).
    pub fn invalidate_org(&mut self, org: Id) -> usize {
        let mut removed = 0usize;
        self.order.retain(|k| k.org != org);
        self.entries.retain(|k, v| {
            if k.org == org {
                self.used_bytes = self
                    .used_bytes
                    .saturating_sub(entry_overhead(k, v.payload.len()));
                removed += 1;
                false
            } else {
                true
            }
        });
        removed
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            entries: self.entries.len(),
            used_bytes: self.used_bytes,
            hits: self.hits,
            misses: self.misses,
            evictions: self.evictions,
            epoch_rejections: self.epoch_rejections,
        }
    }
}

fn entry_overhead(key: &CacheKey, payload_len: usize) -> usize {
    payload_len + key.profile_identity.len() + key.query.len() + key.params.len() + 128
}
