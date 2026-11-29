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

use sp_sim::{Disk, DiskError, DiskResult, SimDisk, SimFile};

mod crashpoints;
mod generation;
#[cfg(target_os = "linux")]
mod linux;

pub use crashpoints::{
    CHILD_ENV, CrashPoints, GENERATION_POINTS, HookCrash, KillHarness, NoCrash, REPLACE_POINTS,
    RESULT_PREFIX, child_scenario, report_result,
};
pub use generation::{
    BackgroundPass, CURRENT_FILE, Committed, CorruptKind, Corruption, Error, FULL_PASS_INTERVAL_MS,
    FullReason, Generation, GenerationRoot, MutableFile, Opened, PassProgress, Publication,
    SealedFile, VERIFIED_FILE, Verification, VerifiedSet, sealed_path,
};
#[cfg(target_os = "linux")]
pub use linux::{LinuxDisk, LinuxFile};

/// A [`Disk`] whose open handles can be released.
///
/// `sp_sim::Disk` has no close: a simulated handle is a plain number. A real file handle holds a file descriptor, so
/// the code of this crate, which opens many short-lived handles, releases each one through this trait. [`SimDisk`]
/// implements it as a no-op, `LinuxDisk` drops the descriptor.
pub trait DurableDisk: Disk {
    /// Releases `file`. A stale or already released handle is ignored.
    fn close(&mut self, file: Self::File);
}

impl DurableDisk for SimDisk {
    fn close(&mut self, _file: SimFile) {}
}

/// Why [`replace_atomically`] failed, and what is known about the old content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplaceError {
    /// The target was not touched: the failure came before the rename. The old content (or the absence of the file)
    /// is what every crash leaves.
    Unchanged(DiskError),
    /// The rename was issued and the directory sync failed: a crash may leave the old or the new content, never a
    /// torn file. The caller must not assume either until it reads the target again after a restart.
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
    disk.rename(&temp, &target)
        .map_err(ReplaceError::Unchanged)?;
    hit(points.renamed);
    disk.sync_dir(dir).map_err(ReplaceError::Uncertain)?;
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
