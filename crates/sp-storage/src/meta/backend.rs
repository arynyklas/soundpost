//! The [`redb::StorageBackend`] over a write-domain member: the seam between the metadata database and the synchronous
//! [`sp_sim::Disk`] primitives (the simulator in tests, `sp_durablefs::LinuxDisk` in production).
//!
//! Every call of the backend is **one step under the domain's disk mutex**: it goes through the
//! [`sp_durablefs::Member`] handle, whose gate checks the shared latch and the owner epoch and performs the operation
//! under the domain's single mutex (rulings R-14 and R-16). The adapter adds two rules of its own:
//!
//! * **A failure latches the domain before it is returned, in the same step.** An error of any call (a failed write,
//!   resize, sync or read, a short write) is an unknown persistence outcome for the metadata file. The handle is
//!   opened with [`sp_durablefs::LatchPolicy::AnyError`], so the domain's gate latches the whole domain (and writes the
//!   `UNCERTAIN` marker, best effort) **under the same acquisition of the domain's mutex as the failing call**: no
//!   other member can run between the failure and its latch. The adapter latches itself too and only then returns the
//!   error to `redb`, which marks the database failed (`PreviousIo`). A failure that the gate itself reported (the
//!   domain was latched by another member, or acknowledged since) latches the adapter only.
//! * **After a latch nothing reaches the disk.** Every later call, including the writes and syncs `redb` makes while
//!   it is dropped (it records a clean shutdown and its allocator state when it closes), is refused here, without
//!   touching the disk. `close` itself only releases the file handle; it changes nothing on the medium.
//!
//! The backend is `Send + Sync` because the trait asks for it (`redb` may use it from any thread); the disk sits
//! behind this adapter's own mutex, taken before the domain's, never the other way round. The byte-range lock methods
//! keep their `Unsupported` default: the domain owns its directory for its whole lifetime (`Domain::open`, ruling
//! R-13), which is the lock, and `redb` runs in its exclusive-writer mode.

use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use redb::{BackendError, StorageBackend};
use sp_durablefs::{LatchPolicy, Member, MemberGate};
use sp_sim::{Disk, DiskError, DiskResult};

struct State<M: Member> {
    /// The domain handle. `None` once [`Shared::take_disk`] gave it back.
    disk: Option<M>,
    /// The open database file. `None` once `redb` closed the backend.
    file: Option<M::File>,
    /// The first failure the adapter saw.
    cause: Option<DiskError>,
}

/// What the backend and the store share: the disk handle, the open file and the latch of the adapter.
pub(crate) struct Shared<M: Member> {
    state: Mutex<State<M>>,
    latched: Arc<AtomicBool>,
}

impl<M: Member> Shared<M> {
    pub(crate) fn new(mut disk: M, file: M::File) -> Arc<Shared<M>> {
        disk.set_latch_policy(LatchPolicy::AnyError);
        Arc::new(Shared {
            state: Mutex::new(State {
                disk: Some(disk),
                file: Some(file),
                cause: None,
            }),
            latched: Arc::new(AtomicBool::new(false)),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State<M>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The latch flag, readable without a lock (a transaction reads it to say why an operation failed).
    pub(crate) fn latch_flag(&self) -> Arc<AtomicBool> {
        self.latched.clone()
    }

    /// Whether this adapter latched (a failed call, or a refusal by the gate).
    pub(crate) fn is_latched(&self) -> bool {
        self.latched.load(Ordering::SeqCst)
    }

    /// The first failure of the adapter, if it latched.
    pub(crate) fn cause(&self) -> Option<DiskError> {
        self.lock().cause.clone()
    }

    /// What the domain says, read under its mutex: a latched adapter is latched whatever the domain says, and a
    /// handle that was given back serves nothing.
    pub(crate) fn gate(&self) -> MemberGate {
        let state = self.lock();
        let Some(disk) = state.disk.as_ref() else {
            return MemberGate::Latched;
        };
        match disk.gate() {
            MemberGate::Ready if self.is_latched() => MemberGate::Latched,
            gate => gate,
        }
    }

    /// Gives the domain handle back; every later call of the backend is refused.
    pub(crate) fn take_disk(&self) -> Option<M> {
        let mut guard = self.lock();
        let state = &mut *guard;
        if let (Some(disk), Some(file)) = (state.disk.as_mut(), state.file.take()) {
            disk.close(file);
        }
        state.disk.take()
    }

    /// One operation on the disk and the file, under the adapter's mutex and (inside the member) the domain's.
    ///
    /// A latched adapter refuses without touching the disk. A failure latches the adapter and, unless the gate
    /// itself refused, the domain, before it is returned.
    pub(crate) fn call<R>(
        &self,
        op: &'static str,
        f: impl FnOnce(&mut M, M::File) -> DiskResult<R>,
    ) -> DiskResult<R> {
        let mut guard = self.lock();
        if self.is_latched() {
            return Err(DiskError::Latched);
        }
        let State { disk, file, cause } = &mut *guard;
        let (Some(disk), Some(file)) = (disk.as_mut(), *file) else {
            return Err(DiskError::StaleHandle);
        };
        match f(disk, file) {
            Ok(value) => Ok(value),
            Err(e) => {
                // the restart barrier opens directories to sync them: a refusal for resources there synced nothing only
                // if the domain did not latch; if the domain already latched (e.g. `sync_data` or `sync_dir` failed
                // with `Exhausted`), latch the adapter too so the caller never treats it as retryable (ruling R-34)
                if e == DiskError::Exhausted
                    && op == "restart barrier"
                    && disk.gate() == MemberGate::Ready
                {
                    return Err(e);
                }
                self.latched.store(true, Ordering::SeqCst);
                if cause.is_none() {
                    *cause = Some(e.clone());
                }
                // The handle's `AnyError` policy latched the domain inside the failing call's own critical
                // section. This is only for an error the gate never saw (a refused path): not a gap a member can use,
                // because nothing of this store ran between.
                if !matches!(e, DiskError::Latched) && disk.gate() == MemberGate::Ready {
                    disk.latch_domain(&format!(
                        "a metadata store {op} failed ({e}); acknowledge after a reboot\n"
                    ));
                }
                Err(e)
            }
        }
    }

    /// The restart barrier (controller ruling R-18): the database file and every directory up to the root of the disk
    /// are synced, so that nothing a process restart can read from the page cache is reported before it is durable.
    pub(crate) fn sync_barrier(&self, dir: &Path) -> DiskResult<()> {
        self.call("restart barrier", |disk, file| {
            disk.sync_data(file)?;
            for ancestor in dir.ancestors() {
                disk.sync_dir_barrier(ancestor)?;
            }
            Ok(())
        })
    }
}

/// Syncs `dir` and every directory above it up to the root of the disk: each makes the entry of the one below it
/// durable.
pub(crate) fn sync_dir_chain<D: Disk>(disk: &mut D, dir: &Path) -> DiskResult<()> {
    for ancestor in dir.ancestors() {
        disk.sync_dir(ancestor)?;
    }
    Ok(())
}

/// The storage backend of one metadata database: a handle on [`Shared`].
pub(crate) struct Backend<M: Member>(pub(crate) Arc<Shared<M>>);

impl<M: Member> fmt::Debug for Backend<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainBackend")
            .field("latched", &self.0.is_latched())
            .finish()
    }
}

fn backend_error(e: DiskError) -> BackendError {
    BackendError::Other(Box::new(e))
}

impl<M> StorageBackend for Backend<M>
where
    M: Member + Send + 'static,
    M::File: Send + 'static,
{
    fn len(&self) -> Result<u64, BackendError> {
        self.0
            .call("length query", |disk, file| disk.len(file))
            .map_err(backend_error)
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        self.0
            .call("read", |disk, file| disk.read_exact_at(file, offset, out))
            .map_err(backend_error)
    }

    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        self.0
            .call("resize", |disk, file| disk.set_len(file, len))
            .map_err(backend_error)
    }

    fn sync_data(&self) -> Result<(), BackendError> {
        self.0
            .call("sync", |disk, file| disk.sync_data(file))
            .map_err(backend_error)
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        self.0
            .call("write", |disk, file| disk.write_all_at(file, offset, data))
            .map_err(backend_error)
    }

    /// Releases the file handle. Nothing is written or synced here (and nothing is refused: a close changes nothing
    /// on the medium); what `redb` writes while it shuts down went through [`StorageBackend::write`] and
    /// [`StorageBackend::sync_data`] before, and a latched adapter refused it there.
    fn close(&self) -> Result<(), BackendError> {
        let mut guard = self.0.lock();
        let state = &mut *guard;
        if let (Some(disk), Some(file)) = (state.disk.as_mut(), state.file.take()) {
            disk.close(file);
        }
        Ok(())
    }
}
