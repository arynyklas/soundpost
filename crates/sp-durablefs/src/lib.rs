//! The production disk seam: [`LinuxDisk`] (the [`sp_sim::Disk`] over a real file system), [`replace_atomically`],
//! generation roots ([`GenerationRoot`]) and the crash-point harness ([`CrashPoints`]).
//!
//! `sp_sim::Disk` is the synchronous file-primitive trait that drivers and adapters call on their I/O worker threads;
//! `sp_sim::SimDisk` models its fault semantics (what a power loss leaves of unsynced data and unsynced directory
//! operations). Everything here is written against that trait, so one body of code runs under the simulator at every
//! operation boundary and, through [`LinuxDisk`], on ext4 where the crash tests kill the process at named points.
//!
//! This crate is a driver/adapter, not a core: it owns the production I/O (`cargo xtask lint-seams` does not list it).
//!
//! # Durability rules this crate follows
//!
//! * Data is durable after `sync_data` of the file; a name (create, rename, remove) is durable after `sync_dir` of
//!   every directory it touches, and a new directory's own entry after `sync_dir` of its parent. Nothing here relies
//!   on the order in which a file system happens to persist unsynced operations.
//! * A failed sync is an unknown persistence outcome: it is never retried to certify the old write. Callers get an
//!   error that says whether the old state is certain ([`ReplaceError`], [`Error::PublicationUncertain`]).

use std::path::Path;
use std::sync::Arc;

use sp_sim::{Disk, DiskError, DiskResult, SimDisk, SimFile};

mod crashpoints;
mod nofile;
pub use nofile::{NofileError, ensure_descriptors};
mod statvfs;
pub use statvfs::{LinuxPressureMeter, disk_space_from_statvfs_fields, statvfs_space};
mod domain;
mod generation;
#[cfg(target_os = "linux")]
mod linux;

pub use crashpoints::{
    BLOCK_LIMIT, CHILD_ENV, CrashPoints, GENERATION_POINTS, HookCrash, KillHarness, NoCrash,
    REPLACE_POINTS, RESULT_PREFIX, Running, child_scenario, report_result,
};
pub use domain::{
    ChildNameError, Domain, DomainDisk, FileReader, LatchPolicy, Member, MemberGate,
    ReadableMember, child_dir, validate_child,
};
#[cfg(feature = "testing")]
pub use generation::raw;
pub use generation::{
    BackgroundPass, CURRENT_FILE, Committed, CorruptKind, Corruption, Error, FULL_PASS_INTERVAL_MS,
    FullReason, Generation, GenerationRoot, LivePaths, MANIFEST_FANOUT, MANIFEST_FILE,
    MAX_MANIFEST_SEGMENTS, MERGE_BUDGET_ENTRIES, ManifestSegment, MutableFile, Opened,
    PassProgress, Publication, SealedFile, UNCERTAIN_FILE, VERIFIED_FILE, Verification,
    VerifiedSet, pick_merge, pick_merge_forced, sealed_path,
};
#[cfg(target_os = "linux")]
pub use linux::{LinuxDisk, LinuxFile};

/// A held lock: dropping it releases the lock (and, for a process that dies, the system does).
pub struct Owner {
    _guard: Box<dyn std::any::Any + Send>,
}

impl Owner {
    /// An owner whose lock is released when `guard` is dropped.
    pub fn new(guard: impl std::any::Any + Send) -> Owner {
        Owner {
            _guard: Box::new(guard),
        }
    }
}

/// Positional reads on an open file that need no `&mut` access to the disk: what a lock-free reader of a write domain
/// is made of (ruling R-21). Implementations are `Send + Sync`; a read does not change the file.
pub trait PositionalRead: Send + Sync {
    /// Reads exactly `buf.len()` bytes at `offset`.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> DiskResult<()>;
    /// The current length of the file.
    fn size(&self) -> DiskResult<u64>;
}

/// A shared positional reader.
pub type ReadHandle = Arc<dyn PositionalRead>;

/// A [`Disk`] with what this crate needs beyond the simulator's primitives: releasing handles, the lifetime lock of a
/// write domain, and two questions about a directory.
///
/// `sp_sim::Disk` has no close: a simulated handle is a plain number. A real file handle holds a file descriptor, so
/// the code of this crate, which opens many short-lived handles, releases each one through this trait. [`SimDisk`]
/// implements it as a no-op, `LinuxDisk` drops the descriptor.
pub trait DurableDisk: Disk {
    /// Releases `file`. A stale or already released handle is ignored.
    fn close(&mut self, file: Self::File);

    /// A positional reader on the open file `file`, with a handle of its own that stays valid after `file` is closed
    /// and does not touch this disk again (ruling R-21: a read by locator must not wait behind an `fsync` of the same
    /// domain). `None` when the disk cannot give one: the reads then go through the disk, under the domain's mutex.
    fn reader(&mut self, file: Self::File) -> DiskResult<Option<ReadHandle>> {
        let _ = file;
        Ok(None)
    }

    /// Takes the lifetime owner lock of a write domain on the file at `path` (created if missing) without waiting:
    /// `Some` is the lock, held until the [`Owner`] is dropped, `None` means another holder has it (ruling R-13: a
    /// write domain is owned by exactly one process for its whole lifetime). The holders it excludes are other
    /// disks of this process, other processes and other objects: `LinuxDisk` uses `flock(2)` on a file description
    /// of its own, which the system releases when the process dies. A [`SimDisk`] is owned by one `&mut` borrow,
    /// which is already exclusive, so its lock always succeeds and holds nothing.
    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<Owner>>;

    /// The names of the entries of `dir` that are not regular files (directories, symbolic links, devices): what
    /// [`Disk::list`] leaves out. The simulator's directories are implicit; it answers the ones that hold a file.
    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        let _ = dir;
        Ok(Vec::new())
    }

    /// A key that names the directory `dir` for every disk of the process that reaches the same files, or `None`
    /// when the disk is private to its owner (the simulator). A domain whose publication was uncertain is
    /// quarantined under this key for the rest of the process.
    fn domain_key(&self, dir: &Path) -> Option<String> {
        let _ = dir;
        None
    }

    /// The logical block size of the device under `dir`, in bytes, as far as the disk can determine it (`None` when
    /// it cannot: nothing is guessed). The value is a fact about the device, not a promise of atomic persistence: a
    /// WAL records it and refuses a device above 4096, and its correctness does not depend on it (controller ruling
    /// R-17, `docs/storage/format-v1.md`). A value above 4096 is answered as it is, so that the creator can refuse it.
    /// [`SimDisk`] answers its configured sector size.
    fn logical_block_size(&self, dir: &Path) -> DiskResult<Option<u32>> {
        let _ = dir;
        Ok(None)
    }

    /// Makes sure this process may hold `needed` file descriptors (ruling R-34): raises the soft limit up to the lower of
    /// the hard limit and `needed` when it is below, and refuses with the numbers when the hard limit is below `needed`.
    /// The simulator has no limit.
    fn require_descriptors(&self, needed: u64) -> Result<(), NofileError> {
        let _ = needed;
        Ok(())
    }

    /// Whether `path` can be used without following a symbolic link: `Err(InvalidPath)` when any existing component
    /// of it below the disk's root is a link (ruling R-19: an alias must not reach another directory). A disk
    /// without links answers `Ok`; `LinuxDisk` refuses links in every path it resolves, this only asks the question.
    fn confined(&self, path: &Path) -> DiskResult<()> {
        let _ = path;
        Ok(())
    }

    /// Whether a directory strictly above the disk's root contains an entry named `name`: the part of the ancestor
    /// search for a domain identity file that the disk's own paths cannot express (`LinuxDisk`: every directory up
    /// to `/`). A disk with nothing above its root answers `false`.
    fn exists_above_root(&self, name: &str) -> DiskResult<bool> {
        let _ = name;
        Ok(false)
    }

    /// Whether `path` names an entry now, asked **without opening it** (a disk that has no descriptor left can still
    /// answer): what a refused `create` is checked against before the domain calls its outcome known (ruling R-39: a
    /// create that was refused made no entry). The default looks for the name in the listing of its directory; a
    /// missing directory has no entry. `LinuxDisk` asks the file system with `lstat`.
    fn entry_exists(&self, path: &Path) -> DiskResult<bool> {
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return Ok(false);
        };
        match self.list(dir) {
            Ok(names) => Ok(names.iter().any(|n| name == std::ffi::OsStr::new(n))),
            Err(DiskError::NotFound) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Whether `path` exists as a regular file, checked without requiring write permission (`O_RDWR`).
    /// A link or a path refusal is `Ok(false)`; real I/O errors are returned.
    fn file_exists(&mut self, path: &Path) -> DiskResult<bool> {
        match self.open(path) {
            Ok(file) => {
                self.close(file);
                Ok(true)
            }
            Err(DiskError::NotFound | DiskError::InvalidPath) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Clears any per-inode sync latches held by this disk instance after an explicit
    /// `Domain::acknowledge_uncertain`.
    fn clear_latched(&mut self) {}

    /// Syncs `dir` as part of an open-time restart barrier (ruling R-18), where no filesystem mutation was made by
    /// this operation: on a `DomainDisk`, `DiskError::Exhausted` (`EMFILE` when opening the directory) does not latch
    /// the domain (ruling R-34), whereas a failed `fsync` still latches. Post-mutation directory syncs must use
    /// [`Disk::sync_dir`].
    fn sync_dir_barrier(&mut self, dir: &Path) -> DiskResult<()> {
        self.sync_dir(dir)
    }
}

impl DurableDisk for SimDisk {
    fn close(&mut self, _file: SimFile) {}

    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<Owner>> {
        let _ = path;
        Ok(Some(Owner::new(())))
    }

    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.list_dirs(dir)
    }

    fn logical_block_size(&self, dir: &Path) -> DiskResult<Option<u32>> {
        let _ = dir;
        Ok(u32::try_from(self.sector_size()).ok())
    }
}

/// Why [`replace_atomically`] failed, and what is known about the old content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplaceError {
    /// The target was not touched: the failure came before the rename, or the rename said it did nothing (no such
    /// file, invalid path). The old content (or the absence of the file) is what every crash leaves.
    Unchanged(DiskError),
    /// The rename failed with an I/O error, or it was issued and a directory sync failed: a crash may leave the old
    /// or the new content, never a torn file. The caller must not assume either until it reads the target again
    /// after a restart.
    Uncertain(DiskError),
}

impl core::fmt::Display for ReplaceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ReplaceError::Unchanged(e) => write!(f, "replace failed, the target is unchanged: {e}"),
            ReplaceError::Uncertain(e) => {
                write!(f, "replace failed, the outcome is uncertain: {e}")
            }
        }
    }
}

impl std::error::Error for ReplaceError {}

/// The crash points a replace reports (`None`: this replace has no such point).
pub(crate) struct Points {
    pub temp_written: Option<&'static str>,
    pub temp_synced: Option<&'static str>,
    pub renamed: Option<&'static str>,
    pub dir_synced: Option<&'static str>,
}

/// The points of a plain [`replace_atomically_with`].
const REPLACE: Points = Points {
    temp_written: Some("temp_written"),
    temp_synced: Some("temp_synced"),
    renamed: Some("renamed"),
    dir_synced: Some("dir_synced"),
};

/// Atomically replaces `dir/name` with `bytes`: write a temporary file, sync it, rename it over the target and sync
/// the directory. After a crash at any point the target holds the old content or the new content, never a torn mix;
/// once this returns `Ok` only the new content is possible.
pub fn replace_atomically<D: DurableDisk>(
    disk: &mut D,
    dir: &Path,
    name: &str,
    bytes: &[u8],
) -> Result<(), ReplaceError> {
    replace_atomically_with(disk, &NoCrash, dir, name, bytes)
}

/// [`replace_atomically`] with crash points ([`REPLACE_POINTS`]).
pub fn replace_atomically_with<D: DurableDisk, C: CrashPoints>(
    disk: &mut D,
    crash: &C,
    dir: &Path,
    name: &str,
    bytes: &[u8],
) -> Result<(), ReplaceError> {
    replace_with_points(disk, crash, dir, name, bytes, &REPLACE)
}

pub(crate) fn replace_with_points<D: DurableDisk, C: CrashPoints>(
    disk: &mut D,
    crash: &C,
    dir: &Path,
    name: &str,
    bytes: &[u8],
    points: &Points,
) -> Result<(), ReplaceError> {
    let hit = |point: Option<&'static str>| {
        if let Some(point) = point {
            crash.hit(point);
        }
    };
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
        return Err(ReplaceError::Unchanged(DiskError::InvalidPath));
    }
    let target = dir.join(name);
    let temp = dir.join(format!("{name}.tmp"));

    // A temporary file that an earlier crash left behind is removed, never reused: its content and its sync state
    // are unknown (and a failed sync latched it).
    match disk.remove(&temp) {
        Ok(()) | Err(DiskError::NotFound) => {}
        Err(e) => return Err(ReplaceError::Unchanged(e)),
    }
    let file = disk.create(&temp).map_err(ReplaceError::Unchanged)?;
    if let Err(e) = disk.write_all_at(file, 0, bytes) {
        disk.close(file);
        return Err(ReplaceError::Unchanged(e));
    }
    hit(points.temp_written);
    let synced = disk.sync_data(file);
    disk.close(file);
    synced.map_err(ReplaceError::Unchanged)?;
    hit(points.temp_synced);
    // Only an error that says nothing was attempted leaves the target alone. Any other failure of `rename` (an I/O
    // error) is outside the guarantee that a failed rename leaves the destination as it was: the outcome is unknown.
    disk.rename(&temp, &target).map_err(|e| match e {
        DiskError::NotFound | DiskError::InvalidPath | DiskError::AlreadyExists => {
            ReplaceError::Unchanged(e)
        }
        other => ReplaceError::Uncertain(other),
    })?;
    hit(points.renamed);
    // The entry of the target in `dir`, and the entry of each directory that may be new in its parent, up to the root
    // of the disk (which the owner of the disk provisioned durably): a replace into a new directory is not
    // acknowledged while the directory itself could still vanish.
    sync_dir_chain(disk, dir).map_err(ReplaceError::Uncertain)?;
    hit(points.dir_synced);
    Ok(())
}

/// Reads the whole file at `path`.
pub fn read_file<D: DurableDisk>(disk: &mut D, path: &Path) -> DiskResult<Vec<u8>> {
    let file = disk.open(path)?;
    let result = read_open_file(disk, file);
    disk.close(file);
    result
}

fn read_open_file<D: Disk>(disk: &mut D, file: D::File) -> DiskResult<Vec<u8>> {
    let len = usize::try_from(disk.len(file)?).map_err(|_| DiskError::UnexpectedEof)?;
    let mut buf = vec![0u8; len];
    disk.read_exact_at(file, 0, &mut buf)?;
    Ok(buf)
}

/// Syncs `dir` and every directory above it up to the root of the disk: each makes the entry of the one below it
/// durable. A path with a new directory in it needs all of them.
pub(crate) fn sync_dir_chain<D: Disk>(disk: &mut D, dir: &Path) -> DiskResult<()> {
    for ancestor in dir.ancestors() {
        disk.sync_dir(ancestor)?;
    }
    Ok(())
}
