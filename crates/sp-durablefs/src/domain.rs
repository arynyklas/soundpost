//! One owner per write domain, by construction (controller ruling R-16).
//!
//! A write domain is a directory. [`Domain::open`] is the only way to obtain a [`DomainDisk`], and the generation
//! roots ([`crate::GenerationRoot`]) and the group WALs of `sp-storage` can only be opened on one: their opening
//! functions take a [`DomainDisk`] (the sealed trait [`Member`]). So:
//!
//! * **One lifetime lock (R-13).** `Domain::open` takes the exclusive, non-waiting `flock(2)` on `<dir>/LOCK` through
//!   the disk it is given and holds it until the last handle is dropped; a second opener, in this process or another,
//!   gets [`Error::Owned`]. The owners opened on it take no file lock of their own: each takes an in-process lock on
//!   its own name (the generation root, each WAL directory), so two roots or two owners of one WAL cannot coexist
//!   either ([`Error::Owned`] / `GroupError::Owned`).
//! * **One latch (R-14).** Every owner of the domain shares one latch: when any of them latches (a failed sync, an
//!   uncertain publication) the [`DomainDisk`] refuses every later call of every owner with
//!   [`sp_sim::DiskError::Latched`], so a failure in the root latches the WALs and the other way round.
//! * **One UNCERTAIN state (R-15).** The in-process quarantine is keyed by the domain directory for all of them, and
//!   an owner that latches writes the `UNCERTAIN` marker into the domain directory; every owner's open refuses it
//!   until the operator acknowledges after a host reboot.
//!
//! The disk is behind a mutex: each call locks it for the duration of that call, so the owners of a domain take turns.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sp_sim::{Disk, DiskError, DiskResult};

use crate::generation::LOCK_FILE;
use crate::{DurableDisk, Error, Owner};

mod sealed {
    pub trait Sealed {}
}

/// A [`DurableDisk`] that is a handle of a [`Domain`]: the only kind an owner of a write domain can be opened on.
/// Sealed: it is implemented for [`DomainDisk`] alone.
pub trait Member: DurableDisk + sealed::Sealed {}

struct Inner<D: DurableDisk> {
    disk: Mutex<D>,
    dir: PathBuf,
    key: Option<String>,
    latched: AtomicBool,
    /// The names of the owners opened on the domain (in-process locks).
    locks: Arc<Mutex<BTreeSet<PathBuf>>>,
    /// The lifetime lock of the directory.
    _owner: Owner,
}

/// A handle on the disk of a [`Domain`]. Cloning shares the domain: every clone refuses once any owner latched.
pub struct DomainDisk<D: DurableDisk>(Arc<Inner<D>>);

impl<D: DurableDisk> Clone for DomainDisk<D> {
    fn clone(&self) -> DomainDisk<D> {
        DomainDisk(self.0.clone())
    }
}

impl<D: DurableDisk> sealed::Sealed for DomainDisk<D> {}
impl<D: DurableDisk> Member for DomainDisk<D> {}

/// The write domain in a directory, opened once: holds the lifetime lock and the disk.
pub struct Domain<D: DurableDisk> {
    handle: DomainDisk<D>,
}

impl<D: DurableDisk> Domain<D> {
    /// Opens the write domain whose files live in `dir` of `disk` and takes ownership of both: the exclusive,
    /// non-waiting lock on `<dir>/LOCK` is held until the domain and every [`DomainDisk`] taken from it are dropped
    /// ([`Error::Owned`] for a second opener). Nothing else is read: the owners check the `UNCERTAIN` marker when
    /// they open.
    pub fn open(mut disk: D, dir: impl Into<PathBuf>) -> Result<Domain<D>, Error> {
        let dir = dir.into();
        let owner = disk
            .lock_owner(&dir.join(LOCK_FILE))
            .map_err(Error::Disk)?
            .ok_or(Error::Owned)?;
        let key = disk.domain_key(&dir);
        Ok(Domain {
            handle: DomainDisk(Arc::new(Inner {
                disk: Mutex::new(disk),
                dir,
                key,
                latched: AtomicBool::new(false),
                locks: Arc::new(Mutex::new(BTreeSet::new())),
                _owner: owner,
            })),
        })
    }

    /// A handle for an owner to be opened on: `GenerationRoot::open(domain.disk(), ..)`, the WAL of a group.
    pub fn disk(&self) -> DomainDisk<D> {
        self.handle.clone()
    }

    pub fn dir(&self) -> &Path {
        &self.handle.0.dir
    }

    /// Gives the disk back once nothing else uses it (every owner opened on this domain was dropped or returned its
    /// handle), releasing the lifetime lock: how a test, or a restart inside one process, reopens a domain. `Err`
    /// hands the domain back while another handle is alive.
    pub fn into_disk(self) -> Result<D, Domain<D>> {
        match Arc::try_unwrap(self.handle.0) {
            Ok(inner) => Ok(inner
                .disk
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner)),
            Err(shared) => Err(Domain {
                handle: DomainDisk(shared),
            }),
        }
    }

    /// Whether an owner of the domain latched it and it was not acknowledged.
    pub fn is_latched(&self) -> bool {
        self.handle.0.latched.load(Ordering::SeqCst)
    }
}

struct VirtualLock {
    locks: Arc<Mutex<BTreeSet<PathBuf>>>,
    path: PathBuf,
}

impl Drop for VirtualLock {
    fn drop(&mut self) {
        self.locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.path);
    }
}

impl<D: DurableDisk> DomainDisk<D> {
    fn disk(&self) -> MutexGuard<'_, D> {
        self.0.disk.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn live(&self) -> DiskResult<()> {
        if self.0.latched.load(Ordering::SeqCst) {
            Err(DiskError::Latched)
        } else {
            Ok(())
        }
    }
}

impl<D: DurableDisk> Disk for DomainDisk<D> {
    type File = D::File;

    fn create(&mut self, path: &Path) -> DiskResult<D::File> {
        self.live()?;
        self.disk().create(path)
    }
    fn open(&mut self, path: &Path) -> DiskResult<D::File> {
        self.live()?;
        self.disk().open(path)
    }
    fn len(&self, file: D::File) -> DiskResult<u64> {
        self.live()?;
        self.disk().len(file)
    }
    fn set_len(&mut self, file: D::File, len: u64) -> DiskResult<()> {
        self.live()?;
        self.disk().set_len(file, len)
    }
    fn read_exact_at(&mut self, file: D::File, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.live()?;
        self.disk().read_exact_at(file, offset, buf)
    }
    fn write_all_at(&mut self, file: D::File, offset: u64, data: &[u8]) -> DiskResult<()> {
        self.live()?;
        self.disk().write_all_at(file, offset, data)
    }
    fn sync_data(&mut self, file: D::File) -> DiskResult<()> {
        self.live()?;
        self.disk().sync_data(file)
    }
    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        self.live()?;
        self.disk().sync_dir(dir)
    }
    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        self.live()?;
        self.disk().rename(from, to)
    }
    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        self.live()?;
        self.disk().remove(path)
    }
    fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.live()?;
        self.disk().list(dir)
    }
    fn bytes_submitted(&self) -> u64 {
        self.disk().bytes_submitted()
    }
}

impl<D: DurableDisk> DurableDisk for DomainDisk<D> {
    fn close(&mut self, file: D::File) {
        self.disk().close(file);
    }

    /// The domain's file lock is held by the [`Domain`]; here the lock is the in-process one on `path`, so a second
    /// owner of the same name (a second root, a second owner of one WAL) fails at once.
    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<Owner>> {
        let mut held = self.0.locks.lock().unwrap_or_else(PoisonError::into_inner);
        if !held.insert(path.to_owned()) {
            return Ok(None);
        }
        Ok(Some(Owner::new(VirtualLock {
            locks: self.0.locks.clone(),
            path: path.to_owned(),
        })))
    }

    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.live()?;
        self.disk().list_other(dir)
    }

    /// One key for every directory of the domain: the quarantine is the domain's, not a subdirectory's.
    fn domain_key(&self, _dir: &Path) -> Option<String> {
        self.0.key.clone()
    }

    fn logical_block_size(&self, dir: &Path) -> DiskResult<Option<u32>> {
        self.disk().logical_block_size(dir)
    }

    fn domain_dir(&self) -> Option<PathBuf> {
        Some(self.0.dir.clone())
    }

    fn on_latch(&mut self) {
        self.0.latched.store(true, Ordering::SeqCst);
    }

    fn on_acknowledge(&mut self) {
        self.0.latched.store(false, Ordering::SeqCst);
    }
}
