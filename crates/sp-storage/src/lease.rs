//! File handles of sealed segments, held only by bounded, short leases (row `O109-9`: "reclamation waits for file
//! handles to close").
//!
//! A read of a sealed segment leases the handle of its file for the length of one positional read: the table keeps at
//! most [`crate::store::MAX_OPEN_HANDLES`] handles open, closes the least recently used idle one to make room, and
//! refuses (a retryable `overloaded`) when every handle is leased and no room is left, so a flood of reads cannot hold
//! the process's descriptors. Nothing else holds a handle: a scan holds none between its pages, so a pin never keeps a
//! file open. Reclamation of a superseded file (Task 1.8) calls [`FileLeases::drain`], which closes the idle handles and
//! waits, as long as its context allows, for the leases still out.
//!
//! Opening a file takes the write domain's disk mutex (the handle is made under it, once); that is done with the table
//! unlocked, so a lease of an open file never waits behind it, and so never behind an `fsync` (ruling R-21).

use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use sp_durablefs::FileReader;
use sp_model::{Cause, Ctx, Fault, Refusal};
use sp_sim::{Clock, DiskError};

use crate::slots::POLL;

struct Entry {
    reader: Arc<FileReader>,
    leases: usize,
    /// When the handle was last leased (a counter, for the least-recently-used choice).
    used: u64,
}

struct State {
    open: BTreeMap<String, Entry>,
    tick: u64,
}

/// The open handles of a group's sealed segment files.
pub(crate) struct FileLeases {
    max_open: usize,
    state: Mutex<State>,
    released: Condvar,
}

/// A handle leased for one read; dropping it ends the lease.
pub(crate) struct Lease<'a> {
    table: &'a FileLeases,
    path: String,
    reader: Arc<FileReader>,
}

impl Lease<'_> {
    pub fn reader(&self) -> &FileReader {
        &self.reader
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let mut state = self.table.lock();
        if let Some(entry) = state.open.get_mut(&self.path) {
            entry.leases = entry.leases.saturating_sub(1);
        }
        drop(state);
        self.table.released.notify_all();
    }
}

impl FileLeases {
    pub fn new(max_open: usize) -> FileLeases {
        FileLeases {
            max_open,
            state: Mutex::new(State {
                open: BTreeMap::new(),
                tick: 0,
            }),
            released: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The handles open now.
    pub fn open_handles(&self) -> usize {
        self.lock().open.len()
    }

    /// Leases the handle of `path`, opening the file with `open` when no handle is open.
    pub fn lease(
        &self,
        path: &str,
        open: impl FnOnce() -> Result<FileReader, DiskError>,
    ) -> Result<Lease<'_>, Fault> {
        {
            let mut state = self.lock();
            state.tick += 1;
            let tick = state.tick;
            if let Some(entry) = state.open.get_mut(path) {
                entry.leases += 1;
                entry.used = tick;
                return Ok(Lease {
                    table: self,
                    path: path.to_owned(),
                    reader: entry.reader.clone(),
                });
            }
        }
        // not open: made with the table unlocked
        let reader = Arc::new(open().map_err(|e| match e {
            DiskError::Latched => Fault::from(Cause::Latched),
            _ => Fault::from(Cause::Corrupt),
        })?);
        let mut state = self.lock();
        state.tick += 1;
        let tick = state.tick;
        if let Some(entry) = state.open.get_mut(path) {
            // another read opened it meanwhile: its handle is the one kept, this one is closed on drop
            entry.leases += 1;
            entry.used = tick;
            return Ok(Lease {
                table: self,
                path: path.to_owned(),
                reader: entry.reader.clone(),
            });
        }
        while state.open.len() >= self.max_open {
            let idle = state
                .open
                .iter()
                .filter(|(_, e)| e.leases == 0)
                .min_by_key(|(_, e)| e.used)
                .map(|(name, _)| name.clone());
            match idle {
                Some(name) => {
                    state.open.remove(&name);
                }
                // every handle is leased: the bound holds, the read is refused and may be retried
                None => return Err(Fault::from(Cause::RetryableRefusal(Refusal::Overloaded))),
            }
        }
        state.open.insert(
            path.to_owned(),
            Entry {
                reader: reader.clone(),
                leases: 1,
                used: tick,
            },
        );
        Ok(Lease {
            table: self,
            path: path.to_owned(),
            reader,
        })
    }

    /// Closes every idle handle and waits until no lease is out (at most as long as `ctx` allows: `cancelled` or
    /// `timeout`): what reclamation of superseded files waits for.
    pub fn drain(&self, ctx: &Ctx, clock: &dyn Clock) -> Result<(), Fault> {
        let mut state = self.lock();
        loop {
            state.open.retain(|_, entry| entry.leases > 0);
            if state.open.is_empty() {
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
