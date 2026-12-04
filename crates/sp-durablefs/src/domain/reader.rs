//! Lock-free readers of a write domain (ruling R-21): see [`ReadableMember`] and [`FileReader`].

use std::path::Path;
use std::sync::Arc;

use sp_sim::{Disk, DiskError, DiskResult};

use super::{DomainDisk, Member, State};
use crate::{DurableDisk, ReadHandle};

/// A [`Member`] that can hand out readers (the handle of a write domain over a disk that is `Send`).
pub trait ReadableMember: Member {
    /// Opens the file `path` for positional reads that do **not** take the domain's disk mutex (ruling R-21): the
    /// latch and the owner epoch are checked, and the file opened, under the mutex, once; every read of the reader then
    /// checks the latch and the epoch without it, reads on the reader's own file handle, and checks them again before
    /// it returns data. A disk that cannot give a lock-free handle ([`DurableDisk::reader`] answers `None`) is read
    /// under the mutex, through the same interface.
    fn open_reader(&self, path: &Path) -> DiskResult<FileReader>;
}

trait ReadImpl: Send + Sync {
    fn len(&self) -> DiskResult<u64>;
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> DiskResult<()>;
}

struct DirectRead(ReadHandle);

impl ReadImpl for DirectRead {
    fn len(&self) -> DiskResult<u64> {
        self.0.size()
    }
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.0.read_exact_at(offset, buf)
    }
}

/// The fallback of a disk with no lock-free handle: every call goes through the gated, locked path.
struct LockedRead<D: DurableDisk> {
    disk: DomainDisk<D>,
    file: D::File,
}

impl<D> ReadImpl for LockedRead<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn len(&self) -> DiskResult<u64> {
        Disk::len(&self.disk, self.file)
    }
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.disk.clone().read_exact_at(self.file, offset, buf)
    }
}

impl<D: DurableDisk> Drop for LockedRead<D> {
    fn drop(&mut self) {
        self.disk.inner.core().disk.close(self.file);
    }
}

/// A file opened for reads that do not wait for the disk mutex (ruling R-21). Every read checks the domain's latch
/// and owner epoch before and after the positional read and returns nothing if either changed: a read by locator that
/// raced a latch or an acknowledgement never returns data.
pub struct FileReader {
    imp: Box<dyn ReadImpl>,
    state: Arc<State>,
    epoch: u64,
    direct: bool,
}

impl FileReader {
    fn gate(&self) -> DiskResult<()> {
        if self.state.epoch() != self.epoch || self.state.latched() {
            Err(DiskError::Latched)
        } else {
            Ok(())
        }
    }

    /// The current length of the file.
    pub fn size(&self) -> DiskResult<u64> {
        self.gate()?;
        let len = self.imp.len()?;
        self.gate()?;
        Ok(len)
    }

    /// Reads `buf.len()` bytes at `offset`.
    pub fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.gate()?;
        self.imp.read_exact_at(offset, buf)?;
        self.gate()
    }

    /// Whether reads use a handle of their own (and never the disk mutex).
    pub fn is_direct(&self) -> bool {
        self.direct
    }

    /// Whether the latch or the epoch changed since this reader was opened.
    pub fn is_refused(&self) -> bool {
        self.gate().is_err()
    }
}
enum Opened<F> {
    Direct(ReadHandle),
    File(F),
}

impl<D> ReadableMember for DomainDisk<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn open_reader(&self, path: &Path) -> DiskResult<FileReader> {
        // Under the disk mutex, once: the latch, the epoch, the path check and the open of the reader's own handle.
        let opened = self.gated_with(Some(path), false, super::Call::Open, |disk| {
            let file = disk.open(path)?;
            match disk.reader(file) {
                Ok(Some(handle)) => {
                    disk.close(file);
                    Ok(Opened::Direct(handle))
                }
                Ok(None) => Ok(Opened::File(file)),
                Err(e) => {
                    disk.close(file);
                    Err(e)
                }
            }
        })?;
        let (imp, direct): (Box<dyn ReadImpl>, bool) = match opened {
            Opened::Direct(handle) => (Box::new(DirectRead(handle)), true),
            Opened::File(file) => (
                Box::new(LockedRead {
                    disk: self.clone(),
                    file,
                }),
                false,
            ),
        };
        Ok(FileReader {
            imp,
            state: self.inner.state.clone(),
            epoch: self.epoch,
            direct,
        })
    }
}
