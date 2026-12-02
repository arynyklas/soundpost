//! In-memory Raft `Storage` read seam with bounded payload cache and async miss path (Task 2.11).
//!
//! # Zero I/O inside `raft::Storage` (Global Constraint 2, finding F9)
//!
//! Every `raft::Storage` method (`initial_state`, `first_index`, `last_index`, `term`, `entries`,
//! `snapshot`) answers strictly from memory with ZERO disk I/O:
//!
//! * The canonical term table covers `first_index - 1 ..= last_index` in O(1) memory (`anchor` +
//!   per-index terms), so `term(idx)` always succeeds without disk reads even when older applied
//!   entry payloads were evicted from the cache.
//! * Entries above `applied_cut` (`applied_cut + 1 ..= last_index` — covering unpersisted entries,
//!   committed-but-unapplied entries, and unapplied conf-change scans) are **pinned** in memory
//!   and never evicted, so synchronous `raft-rs` reads (`GetEntriesContext::can_async() == false`:
//!   `GenReady`, `TransferLeader`, `CommitByVote`) never miss.
//! * Applied entries (`<= applied_cut`) may be evicted under [`CacheLimits`]. When `entries()`
//!   misses on an evicted range:
//!   - if `context.can_async()` is `true` (`SendAppend`), it queues a [`FetchRequest`] stamped
//!     with `(generation, term, low, high, max_size, ctx)` and returns
//!     `StorageError::LogTemporarilyUnavailable`;
//!   - if `context.can_async()` is `false`, it NEVER returns `LogTemporarilyUnavailable`
//!     (returning `StorageError::Unavailable` instead).

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use raft::eraftpb::{ConfState, Entry, HardState, Snapshot, SnapshotMetadata};
use raft::util::limit_size;
use raft::{Error, GetEntriesContext, RaftState, Result, Storage, StorageError};

/// Bounded in-memory payload cache limits for [`ReplicaStorage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheLimits {
    pub max_entries: usize,
    pub max_bytes: usize,
}

impl Default for CacheLimits {
    fn default() -> CacheLimits {
        CacheLimits {
            max_entries: 4096,
            max_bytes: 32 * 1024 * 1024,
        }
    }
}

/// An asynchronous entry fetch request emitted when `Storage::entries` misses on an async-capable
/// context. Carries `(generation, term, low, high)` so stale completions from another term or
/// owner generation are dropped (`a_late_fetch_from_another_term_is_dropped`).
#[derive(Clone, Debug)]
pub struct FetchRequest {
    pub generation: u64,
    pub term: u64,
    pub low: u64,
    pub high: u64,
    pub max_size: Option<u64>,
    pub ctx: GetEntriesContext,
}

/// Why [`ReplicaStorage::append`] refused a batch of entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageAppendError {
    Compacted { first_index: u64, got: u64 },
    Gap { last_index: u64, got: u64 },
    CommittedPrefix { committed: u64, got: u64 },
}

struct Inner {
    hard_state: HardState,
    conf_state: ConfState,
    snapshot: SnapshotMetadata,
    /// Full in-memory term table for `first_index..=last_index`, contiguous:
    /// `terms[i]` is the term of `snapshot.index + 1 + i`.
    terms: VecDeque<u64>,
    /// Bounded in-memory payload cache keyed by log index.
    /// Invariant: every index in `(applied_cut + 1)..=last_index` is ALWAYS present here.
    cached: BTreeMap<u64, Entry>,
    cached_bytes: usize,
    /// Temporary pin for recently fetched entries until `on_entries_fetched` consumes them.
    fetched_pinned: BTreeMap<u64, Entry>,
    limits: CacheLimits,
    committed_floor: u64,
    applied_cut: u64,
    /// Current owner generation and Raft term stamped onto emitted [`FetchRequest`]s.
    generation: u64,
    current_term: u64,
    pending_fetches: Vec<FetchRequest>,
    prepared_snapshot: Option<Snapshot>,
    prepared_snapshots_for: BTreeMap<u64, Snapshot>,
    pending_snapshot_requests: Vec<(u64, u64)>,
}

fn entry_bytes(e: &Entry) -> usize {
    e.data.len() + e.context.len() + 32
}

impl Inner {
    fn first_index(&self) -> u64 {
        self.snapshot.index.saturating_add(1)
    }

    fn last_index(&self) -> u64 {
        self.snapshot.index + self.terms.len() as u64
    }

    fn term_at(&self, idx: u64) -> Option<u64> {
        if idx == self.snapshot.index {
            return Some(self.snapshot.term);
        }
        let offset = idx.checked_sub(self.first_index())?;
        let slot = usize::try_from(offset).ok()?;
        self.terms.get(slot).copied()
    }

    fn insert_cache(&mut self, e: Entry) {
        let idx = e.index;
        let bytes = entry_bytes(&e);
        if let Some(old) = self.cached.insert(idx, e) {
            self.cached_bytes = self.cached_bytes.saturating_sub(entry_bytes(&old));
        }
        self.cached_bytes = self.cached_bytes.saturating_add(bytes);
    }

    fn evict_if_over_budget(&mut self) {
        // Never evict any entry above `applied_cut`: unpersisted, committed-unapplied and
        // pending-conf scan entries stay pinned in memory.
        let evict_ceiling = self.applied_cut;
        while self.cached.len() > self.limits.max_entries
            || self.cached_bytes > self.limits.max_bytes
        {
            let Some(&oldest_idx) = self.cached.keys().next() else {
                break;
            };
            if oldest_idx > evict_ceiling {
                break;
            }
            if let Some(removed) = self.cached.remove(&oldest_idx) {
                self.cached_bytes = self.cached_bytes.saturating_sub(entry_bytes(&removed));
            }
        }
    }
}

/// Shared in-memory `raft::Storage` view owned alongside `SeamedNode<ReplicaStorage>`.
#[derive(Clone)]
pub struct ReplicaStorage {
    inner: Arc<Mutex<Inner>>,
}

impl ReplicaStorage {
    /// Creates an empty storage initialized with `voters` and default [`CacheLimits`].
    pub fn new(voters: &[u64]) -> ReplicaStorage {
        ReplicaStorage::with_cache_limits(voters, CacheLimits::default())
    }

    /// Creates an empty storage initialized with `voters` and explicit [`CacheLimits`].
    pub fn with_cache_limits(voters: &[u64], limits: CacheLimits) -> ReplicaStorage {
        let conf_state = ConfState {
            voters: voters.to_vec(),
            ..ConfState::default()
        };
        ReplicaStorage {
            inner: Arc::new(Mutex::new(Inner {
                hard_state: HardState::default(),
                conf_state,
                snapshot: SnapshotMetadata::default(),
                terms: VecDeque::new(),
                cached: BTreeMap::new(),
                cached_bytes: 0,
                fetched_pinned: BTreeMap::new(),
                limits,
                committed_floor: 0,
                applied_cut: 0,
                generation: 1,
                current_term: 0,
                pending_fetches: Vec::new(),
                prepared_snapshot: None,
                prepared_snapshots_for: BTreeMap::new(),
                pending_snapshot_requests: Vec::new(),
            })),
        }
    }

    /// Builds a [`ReplicaStorage`] from recovered durable state (WAL entries, hard state, conf
    /// state, snapshot metadata, and durable applied cut). Validates contiguity and bounds.
    pub fn from_recovered(
        snapshot: SnapshotMetadata,
        hard_state: HardState,
        conf_state: ConfState,
        entries: Vec<Entry>,
        applied_cut: u64,
        limits: CacheLimits,
    ) -> std::result::Result<ReplicaStorage, String> {
        let mut terms = VecDeque::with_capacity(entries.len());
        let mut expected = snapshot.index.saturating_add(1);
        for e in &entries {
            if e.index != expected {
                return Err(format!(
                    "non-contiguous recovered entries: expected index {expected}, got {}",
                    e.index
                ));
            }
            terms.push_back(e.term);
            expected = expected.saturating_add(1);
        }
        let last_index = snapshot.index + terms.len() as u64;
        if hard_state.commit > last_index {
            return Err(format!(
                "recovered commit {} exceeds recovered last index {last_index}",
                hard_state.commit
            ));
        }
        if applied_cut > hard_state.commit {
            return Err(format!(
                "recovered applied cut {applied_cut} exceeds recovered commit {}",
                hard_state.commit
            ));
        }
        if applied_cut < snapshot.index {
            return Err(format!(
                "recovered applied cut {applied_cut} is below snapshot index {}",
                snapshot.index
            ));
        }
        let mut inner = Inner {
            current_term: hard_state.term,
            committed_floor: hard_state.commit,
            hard_state,
            conf_state,
            snapshot,
            terms,
            cached: BTreeMap::new(),
            cached_bytes: 0,
            fetched_pinned: BTreeMap::new(),
            limits,
            applied_cut,
            generation: 1,
            pending_fetches: Vec::new(),
            prepared_snapshot: None,
            prepared_snapshots_for: BTreeMap::new(),
            pending_snapshot_requests: Vec::new(),
        };
        for e in entries {
            inner.insert_cache(e);
        }
        inner.evict_if_over_budget();
        Ok(ReplicaStorage {
            inner: Arc::new(Mutex::new(inner)),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().expect("replica storage poisoned")
    }

    /// Updates the `(generation, term)` stamped onto any asynchronous [`FetchRequest`].
    pub fn set_generation_and_term(&self, generation: u64, term: u64) {
        let mut inner = self.lock();
        inner.generation = generation;
        inner.current_term = term;
    }

    pub fn first_index_now(&self) -> u64 {
        self.lock().first_index()
    }

    pub fn last_index_now(&self) -> u64 {
        self.lock().last_index()
    }

    pub fn term_now(&self, idx: u64) -> Option<u64> {
        self.lock().term_at(idx)
    }

    pub fn entry_cached(&self, idx: u64) -> Option<Entry> {
        let inner = self.lock();
        inner
            .cached
            .get(&idx)
            .or_else(|| inner.fetched_pinned.get(&idx))
            .cloned()
    }

    pub fn cached_count(&self) -> usize {
        self.lock().cached.len()
    }

    pub fn hard_state_now(&self) -> HardState {
        self.lock().hard_state.clone()
    }

    pub fn conf_state_now(&self) -> ConfState {
        self.lock().conf_state.clone()
    }

    pub fn applied_cut_now(&self) -> u64 {
        self.lock().applied_cut
    }

    /// Raises the committed floor below which `append` refuses to truncate.
    pub fn note_committed(&self, index: u64) {
        let mut inner = self.lock();
        inner.committed_floor = inner.committed_floor.max(index);
    }

    /// Advances the durable applied cut (the eviction pin floor) and evicts excess applied entries.
    pub fn set_applied_cut(&self, applied: u64) {
        let mut inner = self.lock();
        if applied > inner.applied_cut {
            inner.applied_cut = applied;
            inner.committed_floor = inner.committed_floor.max(applied);
            inner.evict_if_over_budget();
        }
    }

    /// Evicts cached entry payloads at or below `upto.min(applied_cut)` while keeping the canonical
    /// in-memory term table intact. Entries above `applied_cut` remain pinned.
    pub fn evict_applied_below(&self, upto: u64) {
        let mut inner = self.lock();
        let ceiling = upto.min(inner.applied_cut);
        let keys: Vec<u64> = inner.cached.range(..=ceiling).map(|(&k, _)| k).collect();
        for k in keys {
            if let Some(removed) = inner.cached.remove(&k) {
                inner.cached_bytes = inner.cached_bytes.saturating_sub(entry_bytes(&removed));
            }
        }
        inner.fetched_pinned.retain(|&idx, _| idx > ceiling);
    }

    /// Inserts asynchronously fetched entries into memory after verifying each entry's `(index,
    /// term)` matches the canonical term table. Returns the number of accepted entries.
    pub fn insert_fetched(&self, entries: &[Entry]) -> usize {
        let mut inner = self.lock();
        let mut accepted = 0usize;
        for e in entries {
            if inner.term_at(e.index) == Some(e.term) && e.index >= inner.first_index() {
                inner.fetched_pinned.insert(e.index, e.clone());
                inner.insert_cache(e.clone());
                accepted += 1;
            }
        }
        accepted
    }

    /// Clears temporary fetch pins after `on_entries_fetched` completes and enforces cache limits.
    pub fn release_fetch_pins(&self) {
        let mut inner = self.lock();
        inner.fetched_pinned.clear();
        inner.evict_if_over_budget();
    }

    /// Appends `ents` to the in-memory log view (truncating any conflicting uncommitted suffix).
    /// Returns `Ok(Some(first_index))` if an uncommitted suffix was truncated, `Ok(None)` otherwise.
    /// Refuses any hole, compacted start, or truncation at or below `committed_floor`.
    pub fn append(&self, ents: &[Entry]) -> std::result::Result<Option<u64>, StorageAppendError> {
        let mut inner = self.lock();
        let Some(first) = ents.first() else {
            return Ok(None);
        };
        let first_idx = inner.first_index();
        let last_idx = inner.last_index();
        if first.index < first_idx {
            return Err(StorageAppendError::Compacted {
                first_index: first_idx,
                got: first.index,
            });
        }
        if first.index > last_idx.saturating_add(1) {
            return Err(StorageAppendError::Gap {
                last_index: last_idx,
                got: first.index,
            });
        }
        if first.index <= inner.committed_floor {
            return Err(StorageAppendError::CommittedPrefix {
                committed: inner.committed_floor,
                got: first.index,
            });
        }
        // Validate strict contiguity of the entire incoming batch before mutating `terms` or
        // `cached` so a malformed batch can never desynchronize `terms` from entry indices.
        let mut expected = first.index;
        for e in ents {
            if e.index != expected {
                return Err(StorageAppendError::Gap {
                    last_index: expected.saturating_sub(1),
                    got: e.index,
                });
            }
            expected = expected.saturating_add(1);
        }
        let keep = (first.index - first_idx) as usize;
        let truncated_from = (keep < inner.terms.len()).then_some(first.index);
        if keep < inner.terms.len() {
            inner.terms.truncate(keep);
            let stale_keys: Vec<u64> = inner.cached.range(first.index..).map(|(&k, _)| k).collect();
            for k in stale_keys {
                if let Some(removed) = inner.cached.remove(&k) {
                    inner.cached_bytes = inner.cached_bytes.saturating_sub(entry_bytes(&removed));
                }
            }
            inner.fetched_pinned.retain(|&idx, _| idx < first.index);
        }
        for e in ents {
            inner.terms.push_back(e.term);
            inner.insert_cache(e.clone());
        }
        inner.evict_if_over_budget();
        Ok(truncated_from)
    }

    pub fn set_hard_state(&self, hs: HardState) {
        let mut inner = self.lock();
        inner.current_term = inner.current_term.max(hs.term);
        inner.hard_state = hs;
    }

    pub fn set_conf_state(&self, cs: ConfState) {
        self.lock().conf_state = cs;
    }

    /// Installs a snapshot into the in-memory view (accepts `meta.index >= snapshot.index` per
    /// audit finding F6; never rolls back `hard_state.commit`).
    pub fn apply_snapshot(&self, snapshot: &Snapshot) -> Result<()> {
        let mut inner = self.lock();
        let meta = snapshot.get_metadata();
        if meta.index < inner.snapshot.index {
            return Err(Error::Store(StorageError::SnapshotOutOfDate));
        }
        inner.snapshot = meta.clone();
        inner.terms.clear();
        inner.cached.clear();
        inner.cached_bytes = 0;
        inner.fetched_pinned.clear();
        inner.conf_state = meta.get_conf_state().clone();
        inner.hard_state.term = inner.hard_state.term.max(meta.term);
        inner.hard_state.commit = inner.hard_state.commit.max(meta.index);
        inner.current_term = inner.current_term.max(meta.term);
        inner.committed_floor = inner.committed_floor.max(meta.index);
        inner.applied_cut = inner.applied_cut.max(meta.index);
        Ok(())
    }

    /// Compacts the log before `new_first_index`, preserving `term(new_first_index - 1)` as the
    /// anchor term. Never compacts past `applied_cut + 1`.
    pub fn compact(&self, new_first_index: u64) {
        let mut inner = self.lock();
        let cur_first = inner.first_index();
        if new_first_index <= cur_first {
            return;
        }
        let max_compact = inner
            .applied_cut
            .saturating_add(1)
            .min(inner.last_index() + 1);
        let target = new_first_index.min(max_compact);
        if target <= cur_first {
            return;
        }
        let new_anchor = target - 1;
        let new_anchor_term = inner.term_at(new_anchor).expect("anchor term exists");
        let drop_count = (target - cur_first) as usize;
        for _ in 0..drop_count {
            inner.terms.pop_front();
        }
        inner.snapshot.index = new_anchor;
        inner.snapshot.term = new_anchor_term;
        let stale: Vec<u64> = inner.cached.range(..target).map(|(&k, _)| k).collect();
        for k in stale {
            if let Some(removed) = inner.cached.remove(&k) {
                inner.cached_bytes = inner.cached_bytes.saturating_sub(entry_bytes(&removed));
            }
        }
        inner.fetched_pinned.retain(|&idx, _| idx >= target);
    }

    /// Makes a prepared snapshot available in memory for `Storage::snapshot`.
    pub fn prepare_snapshot(&self, snapshot: Snapshot) {
        self.lock().prepared_snapshot = Some(snapshot);
    }

    /// Makes a per-peer prepared snapshot (carrying that target's compact transfer token)
    /// available in memory for `Storage::snapshot(request_index, to)`.
    pub fn prepare_snapshot_for(&self, to: u64, snapshot: Snapshot) {
        self.lock().prepared_snapshots_for.insert(to, snapshot);
    }

    /// Clears any per-peer prepared snapshot after `report_snapshot` closes the transfer.
    pub fn clear_prepared_snapshot_for(&self, to: u64) {
        self.lock().prepared_snapshots_for.remove(&to);
    }

    pub fn clear_prepared_snapshot(&self) {
        let mut inner = self.lock();
        inner.prepared_snapshot = None;
        inner.prepared_snapshots_for.clear();
    }

    /// Drains all pending asynchronous entry fetch requests recorded by `Storage::entries`.
    pub fn take_fetches(&self) -> Vec<FetchRequest> {
        std::mem::take(&mut self.lock().pending_fetches)
    }

    /// Drains all `(request_index, to)` snapshot requests recorded by `Storage::snapshot`.
    pub fn take_snapshot_requests(&self) -> Vec<(u64, u64)> {
        std::mem::take(&mut self.lock().pending_snapshot_requests)
    }
}

impl Storage for ReplicaStorage {
    fn initial_state(&self) -> Result<RaftState> {
        let inner = self.lock();
        Ok(RaftState::new(
            inner.hard_state.clone(),
            inner.conf_state.clone(),
        ))
    }

    fn entries(
        &self,
        low: u64,
        high: u64,
        max_size: impl Into<Option<u64>>,
        context: GetEntriesContext,
    ) -> Result<Vec<Entry>> {
        let mut inner = self.lock();
        let max_size = max_size.into();
        if low < inner.first_index() {
            return Err(Error::Store(StorageError::Compacted));
        }
        if high > inner.last_index().saturating_add(1) {
            return Err(Error::Store(StorageError::Unavailable));
        }
        let mut ents = Vec::with_capacity((high.saturating_sub(low)) as usize);
        let mut missing = false;
        for idx in low..high {
            if let Some(e) = inner
                .cached
                .get(&idx)
                .or_else(|| inner.fetched_pinned.get(&idx))
            {
                ents.push(e.clone());
            } else {
                missing = true;
                break;
            }
        }
        if missing {
            if context.can_async() {
                let req = FetchRequest {
                    generation: inner.generation,
                    term: inner.current_term,
                    low,
                    high,
                    max_size,
                    ctx: context,
                };
                inner.pending_fetches.push(req);
                return Err(Error::Store(StorageError::LogTemporarilyUnavailable));
            }
            // Non-async callers MUST NEVER receive `LogTemporarilyUnavailable` (raft-rs calls
            // `fatal!`). Unapplied entries are pinned so raft-rs non-async scans never miss.
            return Err(Error::Store(StorageError::Unavailable));
        }
        limit_size(&mut ents, max_size);
        Ok(ents)
    }

    fn term(&self, idx: u64) -> Result<u64> {
        let inner = self.lock();
        if idx == inner.snapshot.index {
            return Ok(inner.snapshot.term);
        }
        if idx < inner.first_index() {
            return Err(Error::Store(StorageError::Compacted));
        }
        inner
            .term_at(idx)
            .ok_or(Error::Store(StorageError::Unavailable))
    }

    fn first_index(&self) -> Result<u64> {
        Ok(self.lock().first_index())
    }

    fn last_index(&self) -> Result<u64> {
        Ok(self.lock().last_index())
    }

    fn snapshot(&self, request_index: u64, to: u64) -> Result<Snapshot> {
        let mut inner = self.lock();
        if let Some(snap) = inner.prepared_snapshots_for.get(&to)
            && snap.get_metadata().index >= request_index
        {
            return Ok(snap.clone());
        }
        if let Some(snap) = &inner.prepared_snapshot
            && snap.get_metadata().index >= request_index
        {
            return Ok(snap.clone());
        }
        inner.pending_snapshot_requests.push((request_index, to));
        Err(Error::Store(StorageError::SnapshotTemporarilyUnavailable))
    }
}
