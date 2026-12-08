//! Simulated disk-space metering seam (`plan2` Task 2.19; PR-11, `D12-2`, `D12-15`, `D12-16`).
//!
//! Cores never call `statvfs` directly (`cargo xtask lint-seams`). Production drivers supply
//! `sp_durablefs::LinuxPressureMeter` (via `rustix::fs::statvfs`), and simulation supplies
//! [`SimPressureMeter`], both behind [`PressureMeter`].

use core::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Raw filesystem capacity snapshot returned by a [`PressureMeter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskSpace {
    /// Total filesystem capacity in bytes (`f_blocks * f_frsize`).
    pub total_bytes: u64,
    /// Unprivileged available space in bytes (`f_bavail * f_frsize`).
    pub available_bytes: u64,
}

impl DiskSpace {
    /// Validates and constructs a [`DiskSpace`] reading.
    pub const fn new(total_bytes: u64, available_bytes: u64) -> Result<DiskSpace, MeterError> {
        if total_bytes == 0 || available_bytes > total_bytes {
            return Err(MeterError::InvalidReading);
        }
        Ok(DiskSpace {
            total_bytes,
            available_bytes,
        })
    }

    /// Validates and constructs a [`DiskSpace`] reading from `(total_bytes, used_bytes)`.
    pub const fn from_used(total_bytes: u64, used_bytes: u64) -> Result<DiskSpace, MeterError> {
        if total_bytes == 0 || used_bytes > total_bytes {
            return Err(MeterError::InvalidReading);
        }
        Ok(DiskSpace {
            total_bytes,
            available_bytes: total_bytes - used_bytes,
        })
    }

    /// Whether this reading has nonzero capacity and `available_bytes <= total_bytes`.
    pub const fn is_valid(self) -> bool {
        self.total_bytes > 0 && self.available_bytes <= self.total_bytes
    }

    /// Bytes currently used (`total_bytes - available_bytes`).
    pub const fn used_bytes(self) -> u64 {
        self.total_bytes.saturating_sub(self.available_bytes)
    }

    /// Used fraction in basis points (`0..=10_000`, where `8_000` = `80.00%`).
    pub const fn used_bps(self) -> u16 {
        if self.total_bytes == 0 {
            return 10_000;
        }
        let bps = (self.used_bytes() as u128).saturating_mul(10_000) / (self.total_bytes as u128);
        if bps > 10_000 { 10_000 } else { bps as u16 }
    }

    /// Integer percentage used (`0..=100`, floored).
    pub const fn used_percent(self) -> u8 {
        if self.total_bytes == 0 {
            return 100;
        }
        let pct = (self.used_bytes() as u128).saturating_mul(100) / (self.total_bytes as u128);
        if pct > 100 { 100 } else { pct as u8 }
    }

    /// Exact comparison `used / total >= pct / 100` using integer cross-multiplication (no float rounding).
    pub const fn at_or_above_pct(self, pct: u8) -> bool {
        if self.total_bytes == 0 {
            return true;
        }
        (self.used_bytes() as u128).saturating_mul(100)
            >= (pct as u128).saturating_mul(self.total_bytes as u128)
    }

    /// Exact comparison `used / total <= pct / 100` using integer cross-multiplication (no float rounding).
    pub const fn at_or_below_pct(self, pct: u8) -> bool {
        if self.total_bytes == 0 {
            return false;
        }
        (self.used_bytes() as u128).saturating_mul(100)
            <= (pct as u128).saturating_mul(self.total_bytes as u128)
    }
}

/// Why a [`PressureMeter`] probe failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MeterError {
    /// The platform or backend cannot query disk space.
    Unavailable,
    /// The underlying OS probe (`statvfs`) returned an error.
    Io,
    /// The probe returned impossible values (`total_bytes == 0` or `available_bytes > total_bytes`).
    InvalidReading,
    /// Deterministic fault injected by a test or simulation.
    Injected,
}

impl fmt::Display for MeterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MeterError::Unavailable => write!(f, "disk pressure meter unavailable"),
            MeterError::Io => write!(f, "disk pressure meter I/O error"),
            MeterError::InvalidReading => write!(f, "disk pressure meter invalid reading"),
            MeterError::Injected => write!(f, "disk pressure meter injected failure"),
        }
    }
}

impl std::error::Error for MeterError {}

/// Pure disk-space sampling seam (`plan2` Task 2.19).
///
/// Production uses `sp_durablefs::LinuxPressureMeter` (`rustix::fs::statvfs`); simulation uses
/// [`SimPressureMeter`].
pub trait PressureMeter: Send + Sync {
    /// Reads current filesystem capacity and available space.
    fn sample(&self) -> Result<DiskSpace, MeterError>;
}

#[derive(Debug)]
struct SimMeterState {
    space: DiskSpace,
    fail_next: Option<MeterError>,
    persistent_fail: Option<MeterError>,
    samples: u64,
}

/// Deterministic, shareable simulated [`PressureMeter`] for unit and cluster simulations.
#[derive(Clone, Debug)]
pub struct SimPressureMeter {
    inner: Arc<Mutex<SimMeterState>>,
}

impl SimPressureMeter {
    /// Creates a meter initialized with `(total_bytes, available_bytes)`.
    pub fn new(total_bytes: u64, available_bytes: u64) -> SimPressureMeter {
        SimPressureMeter {
            inner: Arc::new(Mutex::new(SimMeterState {
                space: DiskSpace {
                    total_bytes,
                    available_bytes,
                },
                fail_next: None,
                persistent_fail: None,
                samples: 0,
            })),
        }
    }

    /// Creates a meter initialized with `(total_bytes, used_bytes)`.
    pub fn from_used(total_bytes: u64, used_bytes: u64) -> SimPressureMeter {
        Self::new(total_bytes, total_bytes.saturating_sub(used_bytes))
    }

    /// Creates a meter initialized at `used_percent`% of `total_bytes`.
    pub fn from_percent(total_bytes: u64, used_percent: u8) -> SimPressureMeter {
        let pct = used_percent.min(100) as u128;
        let used = ((total_bytes as u128).saturating_mul(pct) / 100) as u64;
        Self::from_used(total_bytes, used)
    }

    fn lock(&self) -> MutexGuard<'_, SimMeterState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets raw `(total_bytes, available_bytes)` (may intentionally be invalid to test fail-closed handling).
    pub fn set_space(&self, total_bytes: u64, available_bytes: u64) {
        self.lock().space = DiskSpace {
            total_bytes,
            available_bytes,
        };
    }

    /// Sets used bytes while keeping `total_bytes` unchanged.
    pub fn set_used(&self, used_bytes: u64) {
        let mut g = self.lock();
        let total = g.space.total_bytes;
        g.space.available_bytes = total.saturating_sub(used_bytes);
    }

    /// Sets usage to `used_percent`% of current `total_bytes`.
    pub fn set_used_percent(&self, used_percent: u8) {
        let mut g = self.lock();
        let total = g.space.total_bytes;
        let pct = used_percent.min(100) as u128;
        let used = ((total as u128).saturating_mul(pct) / 100) as u64;
        g.space.available_bytes = total.saturating_sub(used);
    }

    /// Sets usage in basis points (`0..=10_000`, e.g. `7801` = `78.01%`) of current `total_bytes`.
    pub fn set_used_bps(&self, used_bps: u16) {
        let mut g = self.lock();
        let total = g.space.total_bytes;
        let bps = used_bps.min(10_000) as u128;
        let used = ((total as u128).saturating_mul(bps) / 10_000) as u64;
        g.space.available_bytes = total.saturating_sub(used);
    }

    /// Attempts to consume `bytes` of remaining space. Returns `true` if space was available and consumed,
    /// or `false` (leaving `available_bytes` unchanged) if `bytes > available_bytes`.
    pub fn try_consume(&self, bytes: u64) -> bool {
        let mut g = self.lock();
        if bytes > g.space.available_bytes {
            return false;
        }
        g.space.available_bytes -= bytes;
        true
    }

    /// Consumes up to `bytes` of remaining space, saturating at `0`.
    pub fn consume_saturating(&self, bytes: u64) {
        let mut g = self.lock();
        g.space.available_bytes = g.space.available_bytes.saturating_sub(bytes);
    }

    /// Releases `bytes` back to available space, capped at `total_bytes`.
    pub fn release(&self, bytes: u64) {
        let mut g = self.lock();
        let total = g.space.total_bytes;
        g.space.available_bytes = g.space.available_bytes.saturating_add(bytes).min(total);
    }

    /// Arms a one-shot failure returned by the very next [`PressureMeter::sample`] call.
    pub fn fail_next(&self, err: MeterError) {
        self.lock().fail_next = Some(err);
    }

    /// Sets or clears a persistent failure returned by every [`PressureMeter::sample`] call.
    pub fn set_failing(&self, err: Option<MeterError>) {
        self.lock().persistent_fail = err;
    }

    /// Current configured [`DiskSpace`].
    pub fn current_space(&self) -> DiskSpace {
        self.lock().space
    }

    /// Total number of [`PressureMeter::sample`] calls observed so far.
    pub fn sample_count(&self) -> u64 {
        self.lock().samples
    }
}

impl PressureMeter for SimPressureMeter {
    fn sample(&self) -> Result<DiskSpace, MeterError> {
        let mut g = self.lock();
        g.samples = g.samples.saturating_add(1);
        if let Some(err) = g.fail_next.take() {
            return Err(err);
        }
        if let Some(err) = g.persistent_fail {
            return Err(err);
        }
        if !g.space.is_valid() {
            return Err(MeterError::InvalidReading);
        }
        Ok(g.space)
    }
}
