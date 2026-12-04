//! A memory `Storage` for the audit and the seam only (Task 2.1).
//!
//! It models the contract the audit tests rather than the engine's storage (Task 2.8 owns that): `append` truncates a
//! conflicting suffix and refuses to touch the committed prefix, `term` answers for `first_index - 1..=last_index`,
//! `entries` can answer `LogTemporarilyUnavailable` and `snapshot` can answer `SnapshotTemporarilyUnavailable`. Every
//! method the library calls is logged with the scope the caller named (`set_scope`), so a test can show that the
//! library consults the storage from inside `tick`, `step` and `ready`: each answer must be in memory, with no I/O.
//!
//! Handles are cheap clones of one shared state, as the owner thread keeps one beside the `RawNode`.

use std::sync::{Arc, Mutex, MutexGuard};

use raft::eraftpb::{ConfState, Entry, HardState, Snapshot, SnapshotMetadata};
use raft::util::limit_size;
use raft::{Error, GetEntriesContext, RaftState, Result, Storage, StorageError};

/// A `Storage` method the library called.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Method {
    InitialState,
    Entries,
    Term,
    FirstIndex,
    LastIndex,
    Snapshot,
}

/// One logged call and the scope that was current when it was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub method: Method,
    pub scope: &'static str,
    /// `low` of `entries`, the index of `term`, the request index of `snapshot`; 0 for the others.
    pub arg: u64,
}

/// What `append` did to the stored log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Appended {
    /// The first index whose stored entry was replaced or cut (the log had entries there), if any.
    pub truncated_from: Option<u64>,
}

/// Why `append` refused entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppendRefusal {
    /// The first entry is below `first_index`.
    Compacted { first_index: u64, got: u64 },
    /// The first entry leaves a hole after `last_index`.
    Gap { last_index: u64, got: u64 },
    /// The first entry is at or below an index the owner has noted as committed.
    CommittedPrefix { committed: u64, got: u64 },
}

#[derive(Default)]
struct Inner {
    hard_state: HardState,
    conf_state: ConfState,
    /// Metadata of the installed snapshot: the log starts at `snapshot.index + 1`.
    snapshot: SnapshotMetadata,
    entries: Vec<Entry>,
    log_unavailable: bool,
    snapshot_unavailable: bool,
    fetches: Vec<GetEntriesContext>,
    prepared_snapshot: Option<Snapshot>,
    snapshot_requests: Vec<(u64, u64)>,
    calls: Vec<Call>,
    scope: &'static str,
    committed_floor: u64,
}

impl Inner {
    fn first_index(&self) -> u64 {
        self.snapshot.index + 1
    }

    fn last_index(&self) -> u64 {
        self.entries.last().map_or(self.snapshot.index, |e| e.index)
    }

    fn log(&mut self, method: Method, arg: u64) {
        let scope = self.scope;
        self.calls.push(Call { method, scope, arg });
    }
}

/// The audit's memory storage; clones share one state.
#[derive(Clone, Default)]
pub struct AuditStorage {
    inner: Arc<Mutex<Inner>>,
}

impl AuditStorage {
    /// An empty storage whose configuration has `voters` and no learners.
    pub fn new(voters: &[u64]) -> AuditStorage {
        let store = AuditStorage::default();
        {
            let mut inner = store.lock();
            inner.conf_state.voters = voters.to_vec();
            inner.scope = "new";
        }
        store
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().expect("audit storage poisoned")
    }

    /// Names the library entry point the following calls belong to (`"tick"`, `"step"`, `"ready"`, `"other"`).
    pub fn set_scope(&self, scope: &'static str) {
        self.lock().scope = scope;
    }

    /// Every call logged so far.
    pub fn calls(&self) -> Vec<Call> {
        self.lock().calls.clone()
    }

    /// Removes and returns every call logged so far.
    pub fn take_calls(&self) -> Vec<Call> {
        std::mem::take(&mut self.lock().calls)
    }

    pub fn first_index_now(&self) -> u64 {
        self.lock().first_index()
    }

    pub fn last_index_now(&self) -> u64 {
        self.lock().last_index()
    }

    /// The stored entry at `index`, if the log holds it.
    pub fn entry(&self, index: u64) -> Option<Entry> {
        let inner = self.lock();
        if index < inner.first_index() || index > inner.last_index() {
            return None;
        }
        Some(inner.entries[(index - inner.first_index()) as usize].clone())
    }

    /// Every stored entry.
    pub fn all_entries(&self) -> Vec<Entry> {
        self.lock().entries.clone()
    }

    pub fn hard_state_now(&self) -> HardState {
        self.lock().hard_state.clone()
    }

    pub fn conf_state_now(&self) -> ConfState {
        self.lock().conf_state.clone()
    }

    /// Raises the index the stored log must never be cut at or below (the owner calls it for what it has seen
    /// committed or applied).
    pub fn note_committed(&self, index: u64) {
        let mut inner = self.lock();
        inner.committed_floor = inner.committed_floor.max(index);
    }

    /// Appends `ents`, replacing any conflicting suffix; refuses a hole, a compacted start and a cut of the committed
    /// prefix.
    pub fn append(&self, ents: &[Entry]) -> std::result::Result<Appended, AppendRefusal> {
        let mut inner = self.lock();
        let Some(first) = ents.first() else {
            return Ok(Appended {
                truncated_from: None,
            });
        };
        if first.index < inner.first_index() {
            return Err(AppendRefusal::Compacted {
                first_index: inner.first_index(),
                got: first.index,
            });
        }
        if first.index > inner.last_index() + 1 {
            return Err(AppendRefusal::Gap {
                last_index: inner.last_index(),
                got: first.index,
            });
        }
        if first.index <= inner.committed_floor {
            return Err(AppendRefusal::CommittedPrefix {
                committed: inner.committed_floor,
                got: first.index,
            });
        }
        let at = (first.index - inner.first_index()) as usize;
        let truncated_from = (at < inner.entries.len()).then_some(first.index);
        inner.entries.truncate(at);
        inner.entries.extend_from_slice(ents);
        Ok(Appended { truncated_from })
    }

    pub fn set_hard_state(&self, hs: HardState) {
        self.lock().hard_state = hs;
    }

    pub fn set_conf_state(&self, cs: ConfState) {
        self.lock().conf_state = cs;
    }

    /// Installs a snapshot: the log restarts after its index and the persisted configuration is the snapshot's.
    pub fn apply_snapshot(&self, snapshot: &Snapshot) -> Result<()> {
        let mut inner = self.lock();
        let meta = snapshot.get_metadata();
        // A snapshot at the index of the one already installed is accepted: `request_snapshot` can ask for one at the
        // follower's own last index (the library's `MemStorage` refuses it; a real storage must not).
        if meta.index < inner.snapshot.index {
            return Err(Error::Store(StorageError::SnapshotOutOfDate));
        }
        inner.snapshot = meta.clone();
        inner.entries.clear();
        inner.conf_state = meta.get_conf_state().clone();
        inner.hard_state.term = inner.hard_state.term.max(meta.term);
        inner.hard_state.commit = inner.hard_state.commit.max(meta.index);
        inner.committed_floor = inner.committed_floor.max(meta.index);
        Ok(())
    }

    /// Discards the log before `index` (never above the applied index: the owner's rule).
    pub fn compact(&self, index: u64) {
        let mut inner = self.lock();
        if index <= inner.first_index() {
            return;
        }
        assert!(
            index <= inner.last_index() + 1,
            "compact past the log: {index} > {}",
            inner.last_index() + 1
        );
        let cut = (index - inner.first_index()) as usize;
        let term = inner.entries[cut - 1].term;
        inner.entries.drain(..cut);
        inner.snapshot.index = index - 1;
        inner.snapshot.term = term;
    }

    /// The snapshot `Storage::snapshot` will serve once it is prepared (the data of the snapshot is the owner's: a
    /// transfer token, never state).
    pub fn prepare_snapshot(&self, snapshot: Snapshot) {
        self.lock().prepared_snapshot = Some(snapshot);
    }

    /// Makes `Storage::snapshot` answer `SnapshotTemporarilyUnavailable` while set.
    pub fn set_snapshot_unavailable(&self, on: bool) {
        self.lock().snapshot_unavailable = on;
    }

    /// The `(request_index, to)` of every `Storage::snapshot` call so far.
    pub fn snapshot_requests(&self) -> Vec<(u64, u64)> {
        self.lock().snapshot_requests.clone()
    }

    /// Makes `Storage::entries` answer `LogTemporarilyUnavailable` to a caller that can fetch asynchronously.
    pub fn set_log_unavailable(&self, on: bool) {
        self.lock().log_unavailable = on;
    }

    /// The contexts of the fetches that were answered `LogTemporarilyUnavailable`, for `on_entries_fetched`.
    pub fn take_fetches(&self) -> Vec<GetEntriesContext> {
        std::mem::take(&mut self.lock().fetches)
    }
}

impl Storage for AuditStorage {
    fn initial_state(&self) -> Result<RaftState> {
        let mut inner = self.lock();
        inner.log(Method::InitialState, 0);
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
        inner.log(Method::Entries, low);
        if low < inner.first_index() {
            return Err(Error::Store(StorageError::Compacted));
        }
        assert!(
            high <= inner.last_index() + 1,
            "entries({low}, {high}) past last index {}",
            inner.last_index()
        );
        if inner.log_unavailable && context.can_async() {
            inner.fetches.push(context);
            return Err(Error::Store(StorageError::LogTemporarilyUnavailable));
        }
        let offset = inner.first_index();
        let mut ents = inner.entries[(low - offset) as usize..(high - offset) as usize].to_vec();
        limit_size(&mut ents, max_size.into());
        Ok(ents)
    }

    fn term(&self, idx: u64) -> Result<u64> {
        let mut inner = self.lock();
        inner.log(Method::Term, idx);
        if idx == inner.snapshot.index {
            return Ok(inner.snapshot.term);
        }
        if idx < inner.first_index() {
            return Err(Error::Store(StorageError::Compacted));
        }
        if idx > inner.last_index() {
            return Err(Error::Store(StorageError::Unavailable));
        }
        Ok(inner.entries[(idx - inner.first_index()) as usize].term)
    }

    fn first_index(&self) -> Result<u64> {
        let mut inner = self.lock();
        inner.log(Method::FirstIndex, 0);
        Ok(inner.first_index())
    }

    fn last_index(&self) -> Result<u64> {
        let mut inner = self.lock();
        inner.log(Method::LastIndex, 0);
        Ok(inner.last_index())
    }

    fn snapshot(&self, request_index: u64, to: u64) -> Result<Snapshot> {
        let mut inner = self.lock();
        inner.log(Method::Snapshot, request_index);
        inner.snapshot_requests.push((request_index, to));
        if inner.snapshot_unavailable {
            return Err(Error::Store(StorageError::SnapshotTemporarilyUnavailable));
        }
        match &inner.prepared_snapshot {
            Some(s) if s.get_metadata().index >= request_index => Ok(s.clone()),
            _ => Err(Error::Store(StorageError::SnapshotTemporarilyUnavailable)),
        }
    }
}
