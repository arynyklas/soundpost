//! File handles of segments (sealed segments and the WAL), held only by bounded, short leases (row `O109-9`:
//! "reclamation waits for file handles to close").
//!
//! A read of a segment leases the handle of its file for the length of one positional read: the table keeps at most
//! `max_open` handles open **or being opened** (room is reserved before the file is opened, the least recently used idle
//! handle is closed to make it), and refuses (a retryable `overloaded`) when every handle is leased and no room is left,
//! so a flood of reads cannot hold the process's descriptors. Acquiring a lease never waits: it succeeds or is refused at
//! once. Nothing else holds a handle: a scan holds none between its pages, so a pin never keeps a file open.
//! Reclamation of a superseded file (Task 1.8) calls [`FileLeases::drain`], which fences new opens while it runs (they
//! are refused, retryable), closes the idle handles and waits, as long as its context allows, for the leases still out
//! and the opens still going on.
//!
//! The bound is on **open handles**, not on the entries of a cache: a handle is counted from the moment its file is
//! opened to the moment the handle is dropped, whoever holds it ([`FileLeases::open_handles`] is that count). A handle
//! is closed only when it is idle, so a read in flight never holds a handle the table has let go of, and the count never
//! exceeds the bound.
//!
//! Opening a file takes the write domain's disk mutex (the handle is made under it, once); that is done with the table
//! unlocked, so a lease of an open file never waits behind it, and so never behind an `fsync` (ruling R-21).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use sp_durablefs::FileReader;
use sp_model::{Cause, Ctx, Fault, Refusal};
use sp_sim::{Clock, DiskError};

use crate::slots::POLL;
use crate::store::read_fault;

/// An open file, counted while it lives.
struct Handle {
    reader: FileReader,
    live: Arc<AtomicUsize>,
}

impl Handle {
    fn new(reader: FileReader, live: &Arc<AtomicUsize>) -> Handle {
        live.fetch_add(1, Ordering::SeqCst);
        Handle {
            reader,
            live: live.clone(),
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

struct Entry {
    handle: Arc<Handle>,
    leases: usize,
    /// When the handle was last leased (a counter, for the least-recently-used choice).
    used: u64,
}

struct State {
    open: BTreeMap<String, Entry>,
    /// Handles being opened: they count against the bound already.
    opening: usize,
    /// Drains in progress: while there is one, no new handle is opened.
    draining: usize,
    tick: u64,
    /// The readers of this table belong to a replaced file generation: nothing is opened or leased, for good.
    retired: bool,
    /// The files being opened, with how many opens each: held as much as a handle is.
    opening_paths: BTreeMap<String, usize>,
}

/// The open handles of a group's segment files.
pub(crate) struct FileLeases {
    max_open: usize,
    state: Mutex<State>,
    released: Condvar,
    /// The handles alive now (opened and not yet dropped).
    live: Arc<AtomicUsize>,
}

/// A handle leased for one read; dropping it ends the lease (the handle is let go before the lease is counted out, so a
/// drain that sees no lease sees no handle of it either).
pub(crate) struct Lease<'a> {
    table: &'a FileLeases,
    path: String,
    handle: Option<Arc<Handle>>,
}

impl Lease<'_> {
    pub fn reader(&self) -> &FileReader {
        &self
            .handle
            .as_deref()
            .expect("a lease holds its handle until it is dropped")
            .reader
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        drop(self.handle.take());
        let mut state = self.table.lock();
        let retired = state.retired;
        let remove = if let Some(entry) = state.open.get_mut(&self.path) {
            entry.leases = entry.leases.saturating_sub(1);
            retired && entry.leases == 0
        } else {
            false
        };
        if remove {
            state.open.remove(&self.path);
        }
        drop(state);
        self.table.released.notify_all();
    }
}

/// Counts a drain while it runs (also when its context ends it).
struct Draining<'a>(&'a FileLeases);

impl Drop for Draining<'_> {
    fn drop(&mut self) {
        self.0.lock().draining -= 1;
        self.0.released.notify_all();
    }
}

/// Why a lease was not given.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LeaseError {
    /// Every handle is leased (or a drain is on): come back (retryable).
    Refused,
    /// The table belongs to a file generation an erasure replaced: it opens and leases nothing any more.
    Retired,
    /// The file could not be opened.
    Open(DiskError),
}

impl From<LeaseError> for Fault {
    fn from(e: LeaseError) -> Fault {
        match e {
            LeaseError::Refused => Fault::from(Cause::RetryableRefusal(Refusal::Overloaded)),
            LeaseError::Retired => Fault::from(Cause::ReadBehind),
            LeaseError::Open(e) => read_fault(e),
        }
    }
}

impl FileLeases {
    pub fn new(max_open: usize) -> FileLeases {
        FileLeases {
            max_open,
            state: Mutex::new(State {
                open: BTreeMap::new(),
                opening: 0,
                draining: 0,
                tick: 0,
                retired: false,
                opening_paths: BTreeMap::new(),
            }),
            released: Condvar::new(),
            live: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The file handles alive now, and the opens going on: counted when a file begins to be opened and when its handle
    /// is dropped.
    pub fn open_handles(&self) -> usize {
        let state = self.lock();
        state.opening + self.live.load(Ordering::SeqCst)
    }

    /// The files that have a handle open now, idle or leased, and the files being opened (after a drain: the files a
    /// read still holds or is about to hold). Keys as they were leased.
    pub fn open_paths(&self) -> Vec<String> {
        let state = self.lock();
        let mut paths: Vec<String> = state.open.keys().cloned().collect();
        paths.extend(
            state
                .opening_paths
                .keys()
                .filter(|path| !state.open.contains_key(*path))
                .cloned(),
        );
        paths
    }

    /// Retires the table for good (the readers of a replaced file generation): from now on nothing is opened or leased,
    /// the check being made under the same mutex as every open and every lease, so an open either began before (it is
    /// counted, listed and waited for) or is refused. Reads that hold a lease go on until they end it.
    pub fn retire(&self) {
        let mut state = self.lock();
        state.retired = true;
        state.open.retain(|_, entry| entry.leases > 0);
        drop(state);
        self.released.notify_all();
    }

    /// Leases the handle of `path`, opening the file with `open` when no handle is open.
    pub fn lease(
        &self,
        path: &str,
        open: impl FnOnce() -> Result<FileReader, DiskError>,
    ) -> Result<Lease<'_>, LeaseError> {
        {
            let mut state = self.lock();
            state.tick += 1;
            if state.retired {
                return Err(LeaseError::Retired);
            }
            let tick = state.tick;
            if let Some(entry) = state.open.get_mut(path) {
                entry.leases += 1;
                entry.used = tick;
                return Ok(Lease {
                    table: self,
                    path: path.to_owned(),
                    handle: Some(entry.handle.clone()),
                });
            }
            if state.draining > 0 {
                return Err(LeaseError::Refused);
            }
            // room first: a handle being opened counts, so the bound holds whatever the reads do at once
            while state.open.len() + state.opening >= self.max_open {
                let idle = state
                    .open
                    .iter()
                    .filter(|(_, e)| e.leases == 0)
                    .min_by_key(|(_, e)| e.used)
                    .map(|(name, _)| name.clone());
                match idle {
                    // an idle entry is the only holder of its handle: removing it closes the file
                    Some(name) => {
                        state.open.remove(&name);
                    }
                    None => return Err(LeaseError::Refused),
                }
            }
            state.opening += 1;
            *state.opening_paths.entry(path.to_owned()).or_default() += 1;
        }
        // not open: made with the table unlocked
        let opened = open();
        let mut state = self.lock();
        state.opening -= 1;
        if let Some(count) = state.opening_paths.get_mut(path) {
            *count -= 1;
            if *count == 0 {
                state.opening_paths.remove(path);
            }
        }
        let reader = match opened {
            Ok(reader) => reader,
            Err(e) => {
                drop(state);
                self.released.notify_all();
                return Err(LeaseError::Open(e));
            }
        };
        state.tick += 1;
        let tick = state.tick;
        let entry = state.open.entry(path.to_owned()).or_insert(Entry {
            handle: Arc::new(Handle::new(reader, &self.live)),
            leases: 0,
            used: tick,
        });
        entry.leases += 1;
        entry.used = tick;
        Ok(Lease {
            table: self,
            path: path.to_owned(),
            handle: Some(entry.handle.clone()),
        })
    }

    /// Closes an idle handle for `path` if no read holds a lease on it and no open is in progress.
    /// Returns `true` when no handle or open remains on `path` (safe to unlink once no view pins it).
    pub fn try_close_idle(&self, path: &str) -> bool {
        let mut state = self.lock();
        if state.opening_paths.contains_key(path) {
            return false;
        }
        if let Some(entry) = state.open.get(path) {
            if entry.leases > 0 {
                return false;
            }
            state.open.remove(path);
        }
        true
    }

    /// Fences new opens, closes every idle handle and waits until no lease is out and no open is going on (at most as long
    /// as `ctx` allows: `cancelled` or `timeout`): what reclamation of superseded files waits for.
    pub fn drain(&self, ctx: &Ctx, clock: &dyn Clock) -> Result<(), Fault> {
        self.lock().draining += 1;
        let _draining = Draining(self);
        let mut state = self.lock();
        loop {
            state.open.retain(|_, entry| entry.leases > 0);
            if state.open.is_empty() && state.opening == 0 {
                return Ok(());
            }
            ctx.check(clock)?;
            state = self
                .released
                .wait_timeout(state, POLL)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::time::Duration;

    /// An open that is going on holds a file as much as a handle does: it is listed, counted, and a drain whose context
    /// ends meanwhile does not say the table is drained. (Observed from inside the open: nothing is spawned here.)
    #[test]
    fn an_open_in_progress_is_listed_counted_and_waited_for() {
        let table = FileLeases::new(4);
        let clock = sp_sim::SimClock::new(sp_sim::Wall::from_nanos(0));
        let opened = table.lease("gen-1/a.seg", || {
            assert_eq!(table.open_paths(), vec!["gen-1/a.seg".to_owned()]);
            assert_eq!(table.open_handles(), 1);
            let ctx = Ctx::background().child(&clock, Duration::from_secs(1));
            clock.advance_to(clock.now_mono().plus(Duration::from_secs(120)));
            assert!(
                table.drain(&ctx, &clock).is_err(),
                "a drain returned while an open was in progress"
            );
            Err(DiskError::NotFound)
        });
        assert!(matches!(opened, Err(LeaseError::Open(DiskError::NotFound))));
        assert!(table.open_paths().is_empty());
        assert_eq!(table.open_handles(), 0);
        table.drain(&Ctx::background(), &clock).expect("drained");
    }

    /// A retired table (the readers of a replaced file generation) opens nothing and leases nothing, ever.
    #[test]
    fn a_retired_table_opens_nothing_after_it_is_retired() {
        let table = FileLeases::new(4);
        table.retire();
        let mut called = false;
        let leased = table.lease("gen-1/a.seg", || {
            called = true;
            Err(DiskError::NotFound)
        });
        assert!(
            matches!(leased, Err(LeaseError::Retired)),
            "{:?}",
            leased.err()
        );
        assert!(!called, "a retired table opened a file");
    }

    /// A read that meets the descriptor limit is a retryable unavailable, never `corrupt` (ruling R-34).
    #[test]
    fn a_read_refused_for_descriptors_is_overloaded_never_corrupt() {
        let table = FileLeases::new(4);
        let leased = table.lease("gen-1/a.seg", || Err(DiskError::Exhausted));
        let fault = Fault::from(leased.err().expect("a refusal"));
        assert_ne!(fault.code(), sp_model::Code::Corrupt);
        assert_eq!(fault.code(), sp_model::Code::Unavailable);
        assert!(fault.retryable());
    }
}
