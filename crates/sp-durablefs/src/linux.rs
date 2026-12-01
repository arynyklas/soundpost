//! [`LinuxDisk`]: the [`sp_sim::Disk`] over a directory of a real (ext4) file system.
//!
//! Everything is std: `File::sync_data` is `fdatasync`, a directory is synced by opening it and calling `sync_all`
//! (`fsync` on the directory descriptor), positional I/O is `FileExt`. No `unsafe` is needed and none is allowed
//! (`unsafe_code = "deny"` in the manifest).
//!
//! Paths are relative to the root of the disk and follow the simulator's rules, so one body of code runs on both: the
//! components `.` and a leading `/` are the root itself, `..` and a prefix are [`DiskError::InvalidPath`], and
//! directories are implicit: `create` makes the missing parents and `list` of a directory that does not exist is
//! empty. The root is a trusted tree: a symbolic link inside it is followed.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use sp_sim::{Disk, DiskError, DiskResult};

use crate::{DurableDisk, Owner, PositionalRead, ReadHandle};

/// A handle on an open file of a [`LinuxDisk`]. A handle is valid until it is closed; its slot may then be reused,
/// and the old handle is stale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxFile {
    slot: u32,
    serial: u32,
}

struct Slot {
    file: Option<File>,
    /// The device and inode of the file: what a failed sync latches, so that reopening the file does not clear it.
    id: (u64, u64),
    /// Incremented when the slot is released, so that a handle of an earlier occupant is stale.
    serial: u32,
}

/// A directory of the real file system as a [`Disk`].
pub struct LinuxDisk {
    root: PathBuf,
    slots: Vec<Slot>,
    free: Vec<u32>,
    submitted: u64,
    /// The files whose `sync_data` failed, by device and inode. The latch belongs to the file, not to a handle: the
    /// kernel may have dropped the dirty pages of a file whose writeback failed, so a later successful `fsync`
    /// through a fresh descriptor would certify nothing. It lasts as long as this disk (the process restart is the
    /// recovery) and is seen by every handle of it, whatever name opened the file.
    latched: BTreeSet<(u64, u64)>,
}

/// What a failed call means for the [`Disk`] contract. An error that no variant names (an I/O error, a full disk, no
/// permission) is [`DiskError::DiskLost`]: the device cannot be trusted with the call, and the callers treat it as fatal
/// for what depends on it. A resource limit (`ENOMEM`, `ENFILE`, `EMFILE`) is [`DiskError::Exhausted`] (ruling R-34).
fn map_io(e: &std::io::Error) -> DiskError {
    // no descriptors or memory left (ENOMEM, ENFILE, EMFILE): a resource limit, not a lost device (ruling R-34)
    if matches!(e.raw_os_error(), Some(12 | 23 | 24)) {
        return DiskError::Exhausted;
    }
    match e.kind() {
        ErrorKind::NotFound => DiskError::NotFound,
        ErrorKind::AlreadyExists => DiskError::AlreadyExists,
        ErrorKind::InvalidInput
        | ErrorKind::InvalidFilename
        | ErrorKind::IsADirectory
        | ErrorKind::NotADirectory => DiskError::InvalidPath,
        ErrorKind::UnexpectedEof => DiskError::UnexpectedEof,
        _ => DiskError::DiskLost,
    }
}

/// The logical block size of the block device `dev` (a `st_dev`), from sysfs: `/sys/dev/block/<major>:<minor>/queue`,
/// or the queue of the whole disk for a partition (`../queue`). `None` when the device is anonymous (major 0; tmpfs,
/// overlay, btrfs subvolumes) or sysfs does not say: nothing is guessed. A value is returned as reported, even one
/// above 4096, so that the caller can refuse it.
fn sysfs_block_size(dev: u64) -> Option<u32> {
    // The glibc `major()` and `minor()` of a 64-bit `dev_t`.
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    if major == 0 {
        return None;
    }
    let device = PathBuf::from(format!("/sys/dev/block/{major}:{minor}"));
    [device.join("queue"), device.join("../queue")]
        .iter()
        .find_map(|queue| {
            let text = fs::read_to_string(queue.join("logical_block_size")).ok()?;
            text.trim().parse::<u32>().ok()
        })
}

impl LinuxDisk {
    /// A disk rooted at `root` (created if missing). Every path of the [`Disk`] calls is relative to it. The root is
    /// resolved to an absolute canonical path here, once (a root that cannot be resolved is refused), and every later
    /// call uses that path: a change of the working directory, or a symbolic link retargeted afterwards, cannot
    /// redirect the disk's I/O, or the domain lock taken through it, away from the directory it was built for.
    pub fn new(root: impl Into<PathBuf>) -> std::io::Result<LinuxDisk> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        let root = root.canonicalize()?;
        // The disk's own root entry, and the entry of every directory above it, must be durable before anything below
        // is acknowledged: an in-disk sync cannot certify them. They are synced on every open, not only when this call
        // made the directory: that it exists proves nothing about whether another process's `create_dir_all` of it
        // has reached the medium (or failed to), and the sync is cheap. An entry that cannot be synced is an error.
        for ancestor in root.ancestors() {
            File::open(ancestor)?.sync_all()?;
        }
        Ok(LinuxDisk {
            root,
            slots: Vec::new(),
            free: Vec::new(),
            submitted: 0,
            latched: BTreeSet::new(),
        })
    }

    /// The directory `path` names, below the root.
    fn resolve(&self, path: &Path) -> DiskResult<PathBuf> {
        let mut out = self.root.clone();
        for component in path.components() {
            match component {
                Component::Normal(part) => out.push(part),
                Component::CurDir | Component::RootDir => {}
                Component::ParentDir | Component::Prefix(_) => return Err(DiskError::InvalidPath),
            }
        }
        Ok(out)
    }

    /// The file `path` names: at least one component, so never the root itself.
    fn resolve_file(&self, path: &Path) -> DiskResult<PathBuf> {
        let named = path
            .components()
            .any(|component| matches!(component, Component::Normal(_)));
        if named {
            self.resolve(path)
        } else {
            Err(DiskError::InvalidPath)
        }
    }

    fn insert(&mut self, file: File) -> DiskResult<LinuxFile> {
        let meta = file.metadata().map_err(|e| map_io(&e))?;
        let id = (meta.dev(), meta.ino());
        if let Some(slot) = self.free.pop() {
            let entry = &mut self.slots[slot as usize];
            entry.file = Some(file);
            entry.id = id;
            return Ok(LinuxFile {
                slot,
                serial: entry.serial,
            });
        }
        let slot = u32::try_from(self.slots.len()).map_err(|_| DiskError::DiskLost)?;
        self.slots.push(Slot {
            file: Some(file),
            id,
            serial: 0,
        });
        Ok(LinuxFile { slot, serial: 0 })
    }

    fn slot(&self, handle: LinuxFile) -> DiskResult<&Slot> {
        match self.slots.get(handle.slot as usize) {
            Some(slot) if slot.serial == handle.serial && slot.file.is_some() => Ok(slot),
            _ => Err(DiskError::StaleHandle),
        }
    }

    fn file(&self, handle: LinuxFile) -> DiskResult<&File> {
        self.slot(handle)?
            .file
            .as_ref()
            .ok_or(DiskError::StaleHandle)
    }

    /// Creates a new file of `len` bytes of real, zero-filled storage (the zeros are written and synced, so the
    /// blocks are allocated and a later write cannot fail with `ENOSPC` for want of them). The directory entry is the
    /// caller's to sync.
    pub fn preallocate(&mut self, path: &Path, len: u64) -> DiskResult<LinuxFile> {
        const CHUNK: u64 = 1 << 20;
        let handle = self.create(path)?;
        let zeros = vec![0u8; usize::try_from(len.min(CHUNK)).map_err(|_| DiskError::DiskLost)?];
        let mut done = 0u64;
        let mut result = Ok(());
        while done < len && result.is_ok() {
            let step = usize::try_from((len - done).min(CHUNK)).unwrap_or(zeros.len());
            result = self.write_all_at(handle, done, &zeros[..step]);
            done += step as u64;
        }
        if result.is_ok() {
            result = self.sync_data(handle);
        }
        match result {
            Ok(()) => Ok(handle),
            Err(e) => {
                // The caller learns of the failure from `e`; a half-allocated file must not stay behind to be
                // mistaken for a finished one, so it is removed (a failure of the removal changes nothing for it).
                self.close(handle);
                let _ = self.remove(path);
                Err(e)
            }
        }
    }
}

/// A duplicated descriptor of an open file, read with `pread(2)`: it does not touch the disk's tables, and it stays
/// valid after the disk's own handle is closed (ruling R-21).
struct LinuxReader(File);

fn map_read_io(e: &std::io::Error) -> DiskError {
    if matches!(e.raw_os_error(), Some(12 | 23 | 24)) {
        return DiskError::Exhausted;
    }
    match e.kind() {
        ErrorKind::UnexpectedEof => DiskError::UnexpectedEof,
        _ => DiskError::ReadFailed,
    }
}

fn map_write_io(e: &std::io::Error, done: usize) -> DiskError {
    // ENOSPC (28), EDQUOT (122), EIO (5), or StorageFull: full/lost disk latches, never ShortWrite.
    if matches!(e.raw_os_error(), Some(5 | 28 | 122)) || e.kind() == ErrorKind::StorageFull {
        return DiskError::DiskLost;
    }
    // ENOMEM (12) before any byte was written: resource exhaustion (ruling R-34).
    if done == 0 && e.raw_os_error() == Some(12) {
        return DiskError::Exhausted;
    }
    DiskError::ShortWrite { written: done }
}

impl PositionalRead for LinuxReader {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        FileExt::read_exact_at(&self.0, buf, offset).map_err(|e| map_read_io(&e))
    }

    fn size(&self) -> DiskResult<u64> {
        self.0.metadata().map(|m| m.len()).map_err(|e| map_io(&e))
    }
}

impl DurableDisk for LinuxDisk {
    fn require_descriptors(&self, needed: u64) -> Result<(), crate::NofileError> {
        crate::ensure_descriptors(needed)
    }

    fn close(&mut self, file: LinuxFile) {
        if self.slot(file).is_err() {
            return;
        }
        let entry = &mut self.slots[file.slot as usize];
        entry.file = None;
        entry.serial = entry.serial.wrapping_add(1);
        self.free.push(file.slot);
    }

    fn reader(&mut self, file: LinuxFile) -> DiskResult<Option<ReadHandle>> {
        let duplicate = self.file(file)?.try_clone().map_err(|e| map_io(&e))?;
        Ok(Some(Arc::new(LinuxReader(duplicate))))
    }

    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<Owner>> {
        let full = self.resolve_file(path)?;
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|e| map_io(&e))?;
        }
        // `create(true)` without `create_new`: processes that race to make the lock file all get it.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&full)
            .map_err(|e| map_io(&e))?;
        // `flock(2)` locks the open file description, so every `File` opened separately, in this process or another,
        // excludes the others. It is released when this descriptor closes (the `Owner` is dropped, or the process
        // dies), so a crashed owner never leaves the domain locked.
        match file.try_lock() {
            Ok(()) => Ok(Some(Owner::new(file))),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(e)) => Err(map_io(&e)),
        }
    }

    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        let full = self.resolve(dir)?;
        let entries = match fs::read_dir(&full) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(map_io(&e)),
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| map_io(&e))?;
            if !entry.file_type().map_err(|e| map_io(&e))?.is_file() {
                names.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    fn domain_key(&self, dir: &Path) -> Option<String> {
        let full = self.resolve(dir).ok()?;
        let full = full.canonicalize().unwrap_or(full);
        Some(full.to_string_lossy().into_owned())
    }

    fn confined(&self, path: &Path) -> DiskResult<()> {
        // Every existing component, the last one included, must be what it names: a link (to a sibling, to another
        // domain, out of the root) is refused wherever it stands (ruling R-19). The check and the use are two steps:
        // it keeps honest aliases out, it is not a defence against someone who can rewrite the domain's own
        // directories while it runs.
        let mut out = self.root.clone();
        for component in path.components() {
            match component {
                Component::Normal(part) => {
                    out.push(part);
                    match fs::symlink_metadata(&out) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            return Err(DiskError::InvalidPath);
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == ErrorKind::NotFound => {}
                        Err(e) => return Err(map_io(&e)),
                    }
                }
                Component::CurDir | Component::RootDir => {}
                Component::ParentDir | Component::Prefix(_) => return Err(DiskError::InvalidPath),
            }
        }
        Ok(())
    }

    fn exists_above_root(&self, name: &str) -> DiskResult<bool> {
        Ok(self
            .root
            .ancestors()
            .skip(1)
            .any(|dir| fs::symlink_metadata(dir.join(name)).is_ok()))
    }

    fn entry_exists(&self, path: &Path) -> DiskResult<bool> {
        // `lstat` takes no descriptor: it answers when `open` and `opendir` are refused for want of one
        match fs::symlink_metadata(self.resolve_file(path)?) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(map_io(&e)),
        }
    }

    fn file_exists(&mut self, path: &Path) -> DiskResult<bool> {
        // `lstat` needs neither write permission (`O_RDWR`) nor a file descriptor and never follows symlinks.
        let full = match self.resolve_file(path) {
            Ok(full) => full,
            Err(DiskError::InvalidPath) => return Ok(false),
            Err(e) => return Err(e),
        };
        match fs::symlink_metadata(&full) {
            Ok(meta) => Ok(meta.file_type().is_file()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(map_io(&e)),
        }
    }

    fn clear_latched(&mut self) {
        self.latched.clear();
    }

    fn logical_block_size(&self, dir: &Path) -> DiskResult<Option<u32>> {
        // The device of the nearest directory of the path that exists.
        let mut path = self.resolve(dir)?;
        let meta = loop {
            match fs::metadata(&path) {
                Ok(meta) => break meta,
                Err(e) if e.kind() == ErrorKind::NotFound && path != self.root => {
                    path.pop();
                }
                Err(e) => return Err(map_io(&e)),
            }
        };
        Ok(sysfs_block_size(meta.dev()))
    }
}

impl Disk for LinuxDisk {
    type File = LinuxFile;

    fn create(&mut self, path: &Path) -> DiskResult<LinuxFile> {
        let full = self.resolve_file(path)?;
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|e| map_io(&e))?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&full)
            .map_err(|e| map_io(&e))?;
        self.insert(file)
    }

    fn open(&mut self, path: &Path) -> DiskResult<LinuxFile> {
        let full = self.resolve_file(path)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&full)
            .map_err(|e| map_io(&e))?;
        self.insert(file)
    }

    fn len(&self, file: LinuxFile) -> DiskResult<u64> {
        self.file(file)?
            .metadata()
            .map(|meta| meta.len())
            .map_err(|e| map_io(&e))
    }

    fn set_len(&mut self, file: LinuxFile, len: u64) -> DiskResult<()> {
        self.file(file)?.set_len(len).map_err(|e| map_io(&e))
    }

    fn read_exact_at(&mut self, file: LinuxFile, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.file(file)?
            .read_exact_at(buf, offset)
            .map_err(|e| map_read_io(&e))
    }

    fn write_all_at(&mut self, file: LinuxFile, offset: u64, data: &[u8]) -> DiskResult<()> {
        self.submitted += data.len() as u64;
        let handle = self.file(file)?;
        let mut done = 0usize;
        while done < data.len() {
            let at = offset
                .checked_add(done as u64)
                .ok_or(DiskError::ShortWrite { written: done })?;
            match handle.write_at(&data[done..], at) {
                Ok(0) => return Err(DiskError::ShortWrite { written: done }),
                Ok(n) => done += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(map_write_io(&e, done)),
            }
        }
        Ok(())
    }

    fn sync_data(&mut self, file: LinuxFile) -> DiskResult<()> {
        self.slot(file)?;
        let entry = &self.slots[file.slot as usize];
        let id = entry.id;
        if self.latched.contains(&id) {
            return Err(DiskError::Latched);
        }
        let synced = entry
            .file
            .as_ref()
            .ok_or(DiskError::StaleHandle)?
            .sync_data();
        match synced {
            Ok(()) => Ok(()),
            Err(_) => {
                // The kernel may have dropped the dirty pages: whether the data reached the medium is unknown,
                // and a later success would not certify it.
                self.latched.insert(id);
                Err(DiskError::SyncFailed)
            }
        }
    }

    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        let full = self.resolve(dir)?;
        let handle = File::open(&full).map_err(|e| map_io(&e))?;
        handle.sync_all().map_err(|_| DiskError::SyncFailed)
    }

    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        let from = self.resolve_file(from)?;
        let to = self.resolve_file(to)?;
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent).map_err(|e| map_io(&e))?;
        }
        fs::rename(&from, &to).map_err(|e| map_io(&e))
    }

    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        let full = self.resolve_file(path)?;
        fs::remove_file(&full).map_err(|e| map_io(&e))
    }

    fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
        let full = self.resolve(dir)?;
        let entries = match fs::read_dir(&full) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(map_io(&e)),
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| map_io(&e))?;
            if entry.file_type().map_err(|e| map_io(&e))?.is_file() {
                names.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    fn bytes_submitted(&self) -> u64 {
        self.submitted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Domain, Member};

    fn tmp_dir(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "sp-linux-unit-{label}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&p).expect("mkdir");
        p
    }

    #[test]
    fn write_all_at_maps_enospc_to_disk_lost_not_short_write() {
        let base = tmp_dir("enospc");
        let mut disk = LinuxDisk::new(&base).expect("disk");
        let dev_full = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/full")
            .expect("/dev/full");
        let handle = disk.insert(dev_full).expect("insert");
        let err = disk.write_all_at(handle, 0, b"hello").unwrap_err();
        disk.close(handle);
        let _ = fs::remove_dir_all(&base);
        assert_eq!(
            err,
            DiskError::DiskLost,
            "ENOSPC on write_all_at must map to DiskLost, got {err:?}"
        );
    }

    #[test]
    fn acknowledge_uncertain_clears_linux_disk_latched_inodes() {
        let base = tmp_dir("ack-latched");
        let mut disk = LinuxDisk::new(&base).expect("disk");
        let handle = disk.create(Path::new("w/f")).expect("create");
        let id = disk.slot(handle).expect("slot").id;
        disk.latched.insert(id);
        assert_eq!(disk.sync_data(handle), Err(DiskError::Latched));
        disk.close(handle);

        let dom = Domain::open(disk, "w").expect("domain");
        dom.disk().latch_domain("simulated sync failure");
        dom.acknowledge_uncertain().expect("ack");
        let mut fresh = dom.disk();
        let reopened = fresh.open(Path::new("w/f")).expect("open");
        let synced = fresh.sync_data(reopened);
        fresh.close(reopened);
        drop(fresh);
        drop(dom);
        let _ = fs::remove_dir_all(&base);
        assert_eq!(
            synced,
            Ok(()),
            "in-process acknowledge_uncertain must clear LinuxDisk.latched, got {synced:?}"
        );
    }

    #[test]
    fn map_read_io_and_map_write_io_classify_enomem_enospc_edquot_eio_and_partial_writes() {
        // Read mapping: ENOMEM(12), ENFILE(23), EMFILE(24) -> Exhausted; UnexpectedEof; EIO -> ReadFailed.
        for errno in [12, 23, 24] {
            let err = std::io::Error::from_raw_os_error(errno);
            assert_eq!(map_read_io(&err), DiskError::Exhausted, "errno={errno}");
        }
        assert_eq!(
            map_read_io(&std::io::Error::new(ErrorKind::UnexpectedEof, "eof")),
            DiskError::UnexpectedEof
        );
        assert_eq!(
            map_read_io(&std::io::Error::from_raw_os_error(5)),
            DiskError::ReadFailed
        );

        // Write mapping: EIO(5), ENOSPC(28), EDQUOT(122), StorageFull -> DiskLost regardless of done.
        for errno in [5, 28, 122] {
            let err = std::io::Error::from_raw_os_error(errno);
            assert_eq!(map_write_io(&err, 0), DiskError::DiskLost, "errno={errno}");
            assert_eq!(map_write_io(&err, 64), DiskError::DiskLost, "errno={errno}");
        }
        assert_eq!(
            map_write_io(&std::io::Error::new(ErrorKind::StorageFull, "full"), 16),
            DiskError::DiskLost
        );

        // ENOMEM(12): done == 0 -> Exhausted; done > 0 -> ShortWrite { written: done }.
        let enomem = std::io::Error::from_raw_os_error(12);
        assert_eq!(map_write_io(&enomem, 0), DiskError::Exhausted);
        assert_eq!(
            map_write_io(&enomem, 12),
            DiskError::ShortWrite { written: 12 }
        );
    }
}
