//! Production disk-space metering via `rustix::fs::statvfs` (`plan2` Task 2.19; PR-11, `D12-2`).
//!
//! Uses safe Rust through `rustix` (zero `unsafe` blocks, no subprocesses). On non-Linux targets
//! returns [`sp_sim::MeterError::Unavailable`], failing closed per PR-11.

use std::path::{Path, PathBuf};

use sp_sim::{DiskSpace, MeterError, PressureMeter};

/// Converts raw `statvfs` block counters into a validated [`DiskSpace`].
///
/// Uses `f_frsize` (falling back to `f_bsize` when `f_frsize == 0`) and unprivileged `f_bavail`.
/// Never clamps `f_bavail > f_blocks` to a false safe reading: any zero capacity, impossible
/// `f_bavail > f_blocks`, or `u64` byte overflow fails closed with [`MeterError::InvalidReading`].
pub fn disk_space_from_statvfs_fields(
    f_blocks: u64,
    f_bavail: u64,
    f_frsize: u64,
    f_bsize: u64,
) -> Result<DiskSpace, MeterError> {
    let unit = if f_frsize > 0 { f_frsize } else { f_bsize };
    if unit == 0 || f_blocks == 0 || f_bavail > f_blocks {
        return Err(MeterError::InvalidReading);
    }
    let total_bytes = u64::try_from(u128::from(f_blocks) * u128::from(unit))
        .map_err(|_| MeterError::InvalidReading)?;
    let available_bytes = u64::try_from(u128::from(f_bavail) * u128::from(unit))
        .map_err(|_| MeterError::InvalidReading)?;
    DiskSpace::new(total_bytes, available_bytes)
}

/// Probes filesystem capacity and unprivileged available space for `path` using `statvfs(2)`.
///
/// Uses `f_frsize` (falling back to `f_bsize` when `f_frsize == 0`) and `f_bavail` (space
/// available to unprivileged writers, excluding root-reserved blocks). Returns
/// [`MeterError::InvalidReading`] if the reported capacity is zero, `f_bavail > f_blocks`, or
/// byte conversion overflows `u64`.
#[cfg(target_os = "linux")]
pub fn statvfs_space(path: &Path) -> Result<DiskSpace, MeterError> {
    let st = rustix::fs::statvfs(path).map_err(|_| MeterError::Io)?;
    disk_space_from_statvfs_fields(st.f_blocks, st.f_bavail, st.f_frsize, st.f_bsize)
}

/// Without Linux `statvfs` support, the meter fails closed as unavailable.
#[cfg(not(target_os = "linux"))]
pub fn statvfs_space(_path: &Path) -> Result<DiskSpace, MeterError> {
    Err(MeterError::Unavailable)
}

/// Production [`PressureMeter`] backed by `rustix::fs::statvfs` on a configured data directory.
#[derive(Clone, Debug)]
pub struct LinuxPressureMeter {
    path: PathBuf,
}

impl LinuxPressureMeter {
    /// Creates a production disk-pressure meter targeting the filesystem holding `path`.
    pub fn new(path: impl Into<PathBuf>) -> LinuxPressureMeter {
        LinuxPressureMeter { path: path.into() }
    }

    /// The path probed by this meter.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl PressureMeter for LinuxPressureMeter {
    fn sample(&self) -> Result<DiskSpace, MeterError> {
        statvfs_space(&self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statvfs_fields_reject_impossible_bavail_above_blocks_instead_of_clamping_safe() {
        assert_eq!(
            disk_space_from_statvfs_fields(1000, 1001, 4096, 4096),
            Err(MeterError::InvalidReading)
        );
    }

    #[test]
    fn statvfs_fields_fall_back_to_bsize_and_reject_zero_or_overflow() {
        let ok = disk_space_from_statvfs_fields(100, 25, 0, 4096).expect("fallback to f_bsize");
        assert_eq!(
            ok,
            DiskSpace {
                total_bytes: 409_600,
                available_bytes: 102_400,
            }
        );
        assert_eq!(
            disk_space_from_statvfs_fields(100, 25, 0, 0),
            Err(MeterError::InvalidReading)
        );
        assert_eq!(
            disk_space_from_statvfs_fields(0, 0, 4096, 4096),
            Err(MeterError::InvalidReading)
        );
        assert_eq!(
            disk_space_from_statvfs_fields(u64::MAX, 1, 2, 2),
            Err(MeterError::InvalidReading)
        );
    }
}
