//! The latch of a write domain that is not a generation root (controller rulings R-14 and R-15), for owners such as
//! the WAL of a group that follow the [`crate::GenerationRoot`] pattern.
//!
//! After a failed sync the owner calls [`mark_uncertain`]: the directory is quarantined for the rest of the process and
//! a small `UNCERTAIN` marker is written and synced, best effort. [`check_uncertain`] (made by every open) refuses a
//! directory that carries either, until the operator acknowledges it with [`clear_uncertain`], called after a host
//! reboot or a page-cache drop. The limit stated in the `generation` module documentation applies unchanged: the
//! marker is best effort, and nothing here can tell a rebooted host from one that was not.

use std::path::Path;

use sp_sim::{DiskError, DiskResult};

use crate::generation::{check_quarantine, quarantine, unquarantine};
use crate::{DurableDisk, UNCERTAIN_FILE, replace_atomically, sync_dir_chain};

/// Why [`check_uncertain`] refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UncertainError {
    /// The directory was latched by an earlier run or by this process and is not acknowledged.
    NeedsAcknowledgement,
    Disk(DiskError),
}

impl core::fmt::Display for UncertainError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            UncertainError::NeedsAcknowledgement => {
                write!(f, "a sync failed here earlier; acknowledge after a reboot")
            }
            UncertainError::Disk(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for UncertainError {}

/// Refuses a directory that an earlier run (or this process) latched, until it is acknowledged.
pub fn check_uncertain<D: DurableDisk>(disk: &mut D, dir: &Path) -> Result<(), UncertainError> {
    check_quarantine(disk, dir).map_err(|_| UncertainError::NeedsAcknowledgement)?;
    match disk.open(&dir.join(UNCERTAIN_FILE)) {
        Ok(marker) => {
            disk.close(marker);
            Err(UncertainError::NeedsAcknowledgement)
        }
        Err(DiskError::NotFound) => Ok(()),
        Err(e) => Err(UncertainError::Disk(e)),
    }
}

/// A sync failed (or an outcome is uncertain) in `dir`: quarantines it in this process and writes and syncs the
/// `UNCERTAIN` marker with `note` as its text. The marker is best effort (the disk is failing); the quarantine is what
/// remains when it cannot be written.
pub fn mark_uncertain<D: DurableDisk>(disk: &mut D, dir: &Path, note: &str) {
    quarantine(disk, dir);
    let _ = replace_atomically(disk, dir, UNCERTAIN_FILE, note.as_bytes());
}

/// The operator's acknowledgement (after a host reboot or a page-cache drop): removes the marker, syncing the
/// directory, and then lifts the quarantine.
pub fn clear_uncertain<D: DurableDisk>(disk: &mut D, dir: &Path) -> DiskResult<()> {
    match disk.remove(&dir.join(UNCERTAIN_FILE)) {
        Ok(()) | Err(DiskError::NotFound) => {}
        Err(e) => return Err(e),
    }
    sync_dir_chain(disk, dir)?;
    unquarantine(disk, dir);
    Ok(())
}
