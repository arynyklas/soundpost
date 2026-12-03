//! Disk pressure classes, hysteresis, fail-closed meter policy, and reserved capacity
//! (`plan2` Task 2.19; D112 PR-11, obligations `D12-2`, `D12-15`, `D12-16`).
//!
//! Pure sans-IO core scanned by `cargo xtask lint-seams` (no ambient clock, filesystem, threads,
//! sockets, or randomness). Production drivers supply [`sp_durablefs::LinuxPressureMeter`]
//! (`rustix::fs::statvfs`); simulation supplies [`sp_sim::SimPressureMeter`].
//!
//! # PR-11 Policy Summary
//!
//! * **80% (`Warn`):** emit visible capacity warning; exit hysteresis at `<= 78%`.
//! * **90% (`DenyLow`):** deny new low-priority telemetry admissions (`replay_chunk`,
//!   `profile_chunk`, `span`); standard telemetry (`metric`, `log`, `error`, `job_attempt`,
//!   `capability`, `loss`, `condition`) remains admitted; exit hysteresis at `<= 88%`.
//! * **95% (`DenyAll`):** hard-deny all telemetry admissions before exhausting the 5% consensus
//!   and audit reserve; exit hysteresis at `<= 93%`.
//! * **Meter failure:** never persist a false safe reading; the very first failure clears the
//!   cached safe usage reading, enters at least `DenyLow` (preserving `DenyAll` if already
//!   active), and marks the node unready until a fresh valid reading succeeds.
//! * **Reserved capacity:** control, audit, receipt lookups, and consensus traffic continue while
//!   telemetry is denied until the reserve is exhausted.
//! * **Retention invariant:** disk pressure never silently shortens per-signal retention or dedup
//!   deadlines and never triggers early expiration.

use core::fmt;
use std::sync::Arc;

use sp_model::{Cause, Fault, NormalizedBatch, Refusal, Signal, Stage};
pub use sp_sim::{DiskSpace, MeterError, PressureMeter, SimPressureMeter};

/// Disk usage percentage that enters [`PressureClass::Warn`] (PR-11).
pub const WARN_ENTER_PCT: u8 = 80;
/// Disk usage percentage at or below which [`PressureClass::Warn`] exits to `Normal` (2-point hysteresis).
pub const WARN_EXIT_PCT: u8 = 78;

/// Disk usage percentage that enters [`PressureClass::DenyLow`] (PR-11).
pub const DENY_LOW_ENTER_PCT: u8 = 90;
/// Disk usage percentage at or below which [`PressureClass::DenyLow`] exits (2-point hysteresis).
pub const DENY_LOW_EXIT_PCT: u8 = 88;

/// Disk usage percentage that enters [`PressureClass::DenyAll`] (PR-11).
pub const DENY_ALL_ENTER_PCT: u8 = 95;
/// Disk usage percentage at or below which [`PressureClass::DenyAll`] exits (2-point hysteresis).
pub const DENY_ALL_EXIT_PCT: u8 = 93;

/// Hysteresis band width in percentage points (PR-11).
pub const HYSTERESIS_PCT: u8 = 2;

/// Default reserved filesystem capacity percentage above [`DENY_ALL_ENTER_PCT`] for consensus,
/// control, audit, and receipt lookups (`D12-15`).
pub const RESERVE_PCT: u8 = 100 - DENY_ALL_ENTER_PCT;

/// Disk-pressure class ordered by severity (PR-11 / D112).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum PressureClass {
    /// Below warning threshold.
    #[default]
    Normal = 0,
    /// At or above 80% (exits at `<= 78%`): visible capacity warning, all telemetry admitted.
    Warn = 1,
    /// At or above 90% (exits at `<= 88%`), or on first meter failure: denies low-priority
    /// telemetry (`replay_chunk`, `profile_chunk`, `span`).
    DenyLow = 2,
    /// At or above 95% (exits at `<= 93%`): hard-denies all telemetry admissions while keeping
    /// the consensus/audit/control/receipt reserve active.
    DenyAll = 3,
}

impl PressureClass {
    /// Stable lowercase status string.
    pub const fn as_str(self) -> &'static str {
        match self {
            PressureClass::Normal => "normal",
            PressureClass::Warn => "warn",
            PressureClass::DenyLow => "deny_low",
            PressureClass::DenyAll => "deny_all",
        }
    }

    /// Corresponding visible telemetry intake-loss status (`D12-16`).
    pub const fn intake_loss(self) -> IntakeLoss {
        match self {
            PressureClass::Normal | PressureClass::Warn => IntakeLoss::None,
            PressureClass::DenyLow => IntakeLoss::LowPriorityDenied,
            PressureClass::DenyAll => IntakeLoss::AllTelemetryDenied,
        }
    }
}

impl fmt::Display for PressureClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Visible typed intake-loss state reported alongside capacity warnings (`D12-16`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum IntakeLoss {
    /// No telemetry admissions are currently denied by disk pressure.
    #[default]
    None,
    /// Low-priority telemetry (`replay_chunk`, `profile_chunk`, `span`) is currently denied.
    LowPriorityDenied,
    /// All telemetry admissions are hard-denied to protect the consensus and audit reserve.
    AllTelemetryDenied,
}

impl IntakeLoss {
    pub const fn as_str(self) -> &'static str {
        match self {
            IntakeLoss::None => "none",
            IntakeLoss::LowPriorityDenied => "low_priority_denied",
            IntakeLoss::AllTelemetryDenied => "all_telemetry_denied",
        }
    }
}

impl fmt::Display for IntakeLoss {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Admission priority tier for disk-pressure gating (`D12-2`, `D12-15`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AdmissionPriority {
    /// Denied at [`PressureClass::DenyLow`] (90%) and above: `replay_chunk`, `profile_chunk`, `span`.
    LowPriorityTelemetry,
    /// Denied at [`PressureClass::DenyAll`] (95%): `metric`, `log`, `error`, `job_attempt`,
    /// `capability`, `loss`, `condition`.
    StandardTelemetry,
    /// Control, audit, receipt lookups, and consensus traffic: allowed until the reserve is exhausted.
    Reserved,
}

/// Exhaustive classification of every [`Signal`] variant under PR-11 (no wildcard arm).
pub const fn signal_priority(signal: Signal) -> AdmissionPriority {
    match signal {
        Signal::ReplayChunk | Signal::ProfileChunk | Signal::Span => {
            AdmissionPriority::LowPriorityTelemetry
        }
        Signal::Metric
        | Signal::Log
        | Signal::Error
        | Signal::JobAttempt
        | Signal::Capability
        | Signal::Loss
        | Signal::Condition => AdmissionPriority::StandardTelemetry,
    }
}

/// Whether `signal` belongs to the PR-11 90% low-priority denial set (`replay_chunk`,
/// `profile_chunk`, `span`).
pub const fn is_low_priority_signal(signal: Signal) -> bool {
    matches!(
        signal_priority(signal),
        AdmissionPriority::LowPriorityTelemetry
    )
}

/// Returns the first low-priority signal in `signals`, if any.
pub fn first_low_priority_signal(signals: &[Signal]) -> Option<Signal> {
    signals.iter().copied().find(|&s| is_low_priority_signal(s))
}

/// Effective priority of a telemetry batch (atomic per batch: if any record is low-priority,
/// the whole batch is classified as [`AdmissionPriority::LowPriorityTelemetry`]).
pub fn batch_priority(batch: &NormalizedBatch) -> AdmissionPriority {
    if batch.records.iter().any(|r| is_low_priority_signal(r.kind)) {
        AdmissionPriority::LowPriorityTelemetry
    } else {
        AdmissionPriority::StandardTelemetry
    }
}

/// Typed admission refusal produced by disk-pressure or reserve gating (`D12-2`, `D12-15`, `D12-16`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PressureRefusal {
    /// Denied at 90% (`DenyLow`) or meter failure because the admission contains a low-priority signal.
    LowPriorityDenied {
        class: PressureClass,
        signal: Signal,
        used_bps: Option<u16>,
        meter_failed: bool,
    },
    /// Denied at 95% (`DenyAll`) because all telemetry admissions are hard-denied.
    AllTelemetryDenied {
        class: PressureClass,
        used_bps: Option<u16>,
        meter_failed: bool,
    },
    /// Reserved capacity for control, audit, or consensus writes is exhausted.
    ReserveExhausted {
        available_bytes: u64,
        required_bytes: u64,
    },
}

impl PressureRefusal {
    /// Maps this typed pressure refusal to the public domain [`Cause`].
    pub const fn to_cause(self) -> Cause {
        match self {
            PressureRefusal::LowPriorityDenied { .. }
            | PressureRefusal::AllTelemetryDenied { .. } => {
                Cause::RetryableRefusal(Refusal::Overloaded)
            }
            PressureRefusal::ReserveExhausted { .. } => Cause::FailedClosed,
        }
    }

    /// Maps this typed pressure refusal to a [`Fault`] at [`Stage::NotCommitted`].
    pub fn to_fault(self) -> Fault {
        Fault::at(Stage::NotCommitted, self.to_cause())
    }
}

impl fmt::Display for PressureRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PressureRefusal::LowPriorityDenied {
                class,
                signal,
                used_bps,
                meter_failed,
            } => write!(
                f,
                "disk pressure {class} denied low-priority signal {} (used_bps={used_bps:?}, meter_failed={meter_failed})",
                signal.as_str()
            ),
            PressureRefusal::AllTelemetryDenied {
                class,
                used_bps,
                meter_failed,
            } => write!(
                f,
                "disk pressure {class} hard-denied telemetry admission (used_bps={used_bps:?}, meter_failed={meter_failed})"
            ),
            PressureRefusal::ReserveExhausted {
                available_bytes,
                required_bytes,
            } => write!(
                f,
                "reserved disk capacity exhausted (available={available_bytes}, required={required_bytes})"
            ),
        }
    }
}

impl std::error::Error for PressureRefusal {}

/// Outcome of checking an admission request against current disk pressure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionDecision {
    /// Admitted; `warning` is `true` whenever `class >= PressureClass::Warn`.
    Allow { class: PressureClass, warning: bool },
    /// Denied before any write with a typed [`PressureRefusal`].
    Deny(PressureRefusal),
}

impl AdmissionDecision {
    pub const fn is_allowed(self) -> bool {
        matches!(self, AdmissionDecision::Allow { .. })
    }

    pub const fn refusal(self) -> Option<PressureRefusal> {
        match self {
            AdmissionDecision::Allow { .. } => None,
            AdmissionDecision::Deny(r) => Some(r),
        }
    }
}

/// Monotonic observable counters of disk-pressure transitions, meter failures, and admission
/// decisions (`D12-16`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PressureCounters {
    pub samples_ok: u64,
    pub meter_failures: u64,
    pub warn_entries: u64,
    pub deny_low_entries: u64,
    pub deny_all_entries: u64,
    pub low_priority_denied: u64,
    pub all_telemetry_denied: u64,
    pub reserved_admitted: u64,
    pub reserved_denied: u64,
}

/// Visible typed disk-pressure status snapshot (`D12-2`, `D12-15`, `D12-16`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PressureStatus {
    /// Current effective pressure class (hysteresis-adjusted and fail-closed on meter error).
    pub class: PressureClass,
    /// Last valid disk reading; always `None` when `meter_failed` is `true` so a failing meter
    /// never persists a false safe reading (PR-11).
    pub usage: Option<DiskSpace>,
    /// Used fraction in basis points (`0..=10_000`); `None` when `meter_failed` or unsampled.
    pub used_bps: Option<u16>,
    /// Integer used percentage (`0..=100`); `None` when `meter_failed` or unsampled.
    pub used_percent: Option<u8>,
    /// Whether the most recent meter probe failed (marks the node unready per PR-11).
    pub meter_failed: bool,
    /// Typed error from the failed meter probe, if any.
    pub last_error: Option<MeterError>,
    /// Visible capacity-warning flag (`class >= PressureClass::Warn`, `D12-16`).
    pub capacity_warning: bool,
    /// Visible typed intake-loss state (`D12-16`).
    pub intake_loss: IntakeLoss,
    /// Configured or derived (5% of total) reserved bytes for consensus, control, and audit.
    pub reserve_bytes: u64,
    /// Remaining available bytes inside the reserve window (`None` if meter failed or unsampled).
    pub reserve_remaining_bytes: Option<u64>,
    /// True when a valid sample reports zero available bytes (reserve completely exhausted).
    pub reserve_exhausted: bool,
    /// Monotonic transition, meter-failure, and admission counters.
    pub counters: PressureCounters,
}

impl PressureStatus {
    /// Whether this pressure state marks the node unready (PR-11: meter failure).
    pub const fn is_node_unready(&self) -> bool {
        self.meter_failed
    }

    /// Whether any telemetry intake is currently being denied.
    pub const fn has_intake_loss(&self) -> bool {
        !matches!(self.intake_loss, IntakeLoss::None)
    }
}

/// Computes the next [`PressureClass`] from `current` and a valid `space` reading using exact
/// integer arithmetic and PR-11's 2-point hysteresis band (80/78, 90/88, 95/93).
pub const fn next_pressure_class(current: PressureClass, space: DiskSpace) -> PressureClass {
    if space.at_or_above_pct(DENY_ALL_ENTER_PCT) {
        PressureClass::DenyAll
    } else if space.at_or_above_pct(DENY_LOW_ENTER_PCT) {
        match current {
            PressureClass::DenyAll if !space.at_or_below_pct(DENY_ALL_EXIT_PCT) => {
                PressureClass::DenyAll
            }
            _ => PressureClass::DenyLow,
        }
    } else if space.at_or_above_pct(WARN_ENTER_PCT) {
        match current {
            PressureClass::DenyAll | PressureClass::DenyLow
                if !space.at_or_below_pct(DENY_LOW_EXIT_PCT) =>
            {
                PressureClass::DenyLow
            }
            _ => PressureClass::Warn,
        }
    } else {
        match current {
            PressureClass::Normal => PressureClass::Normal,
            PressureClass::Warn | PressureClass::DenyLow | PressureClass::DenyAll => {
                if space.at_or_below_pct(WARN_EXIT_PCT) {
                    PressureClass::Normal
                } else {
                    PressureClass::Warn
                }
            }
        }
    }
}

/// Stateful PR-11 disk-pressure tracker combining a [`PressureMeter`], 2-point hysteresis,
/// fail-closed meter-failure handling, reserved-capacity accounting, and typed status counters.
pub struct PressureTracker {
    meter: Option<Arc<dyn PressureMeter>>,
    class: PressureClass,
    usage: Option<DiskSpace>,
    meter_failed: bool,
    last_error: Option<MeterError>,
    explicit_reserve_bytes: Option<u64>,
    last_total_bytes: u64,
    counters: PressureCounters,
}

impl fmt::Debug for PressureTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PressureTracker")
            .field("has_meter", &self.meter.is_some())
            .field("class", &self.class)
            .field("usage", &self.usage)
            .field("meter_failed", &self.meter_failed)
            .field("last_error", &self.last_error)
            .field("counters", &self.counters)
            .finish()
    }
}

impl PressureTracker {
    /// Creates a tracker backed by `meter` (reserve defaults to 5% of total filesystem bytes).
    pub fn new(meter: Arc<dyn PressureMeter>) -> PressureTracker {
        PressureTracker {
            meter: Some(meter),
            class: PressureClass::Normal,
            usage: None,
            meter_failed: false,
            last_error: None,
            explicit_reserve_bytes: None,
            last_total_bytes: 0,
            counters: PressureCounters::default(),
        }
    }

    /// Creates a tracker backed by `meter` with an explicit reserved byte ceiling.
    pub fn with_reserve_bytes(
        meter: Arc<dyn PressureMeter>,
        reserve_bytes: u64,
    ) -> PressureTracker {
        let mut tracker = Self::new(meter);
        tracker.explicit_reserve_bytes = Some(reserve_bytes);
        tracker
    }

    /// Creates a manually driven tracker (fed via [`PressureTracker::observe`]) with no meter.
    pub fn manual() -> PressureTracker {
        PressureTracker {
            meter: None,
            class: PressureClass::Normal,
            usage: None,
            meter_failed: false,
            last_error: None,
            explicit_reserve_bytes: None,
            last_total_bytes: 0,
            counters: PressureCounters::default(),
        }
    }

    /// Samples the configured [`PressureMeter`] and updates pressure state. If no meter is
    /// configured, returns the current [`PressureStatus`] unchanged.
    pub fn sample(&mut self) -> PressureStatus {
        let Some(meter) = self.meter.clone() else {
            return self.status();
        };
        let reading = meter.sample();
        self.observe(reading)
    }

    /// Feeds one meter reading (or meter error) into the hysteresis state machine.
    pub fn observe(&mut self, reading: Result<DiskSpace, MeterError>) -> PressureStatus {
        let checked = match reading {
            Ok(space) if space.is_valid() => Ok(space),
            Ok(_) => Err(MeterError::InvalidReading),
            Err(err) => Err(err),
        };
        match checked {
            Ok(space) => {
                self.meter_failed = false;
                self.last_error = None;
                self.usage = Some(space);
                self.last_total_bytes = space.total_bytes;
                self.counters.samples_ok = self.counters.samples_ok.saturating_add(1);
                let next = next_pressure_class(self.class, space);
                self.record_transition(next);
            }
            Err(err) => {
                // PR-11: a failing meter never persists a false safe reading; the very first
                // failure is treated as the 90% deny class (without downgrading an already active
                // 95% DenyAll) and marks the node unready.
                self.meter_failed = true;
                self.last_error = Some(err);
                self.usage = None;
                self.counters.meter_failures = self.counters.meter_failures.saturating_add(1);
                let next = if self.class > PressureClass::DenyLow {
                    self.class
                } else {
                    PressureClass::DenyLow
                };
                self.record_transition(next);
            }
        }
        self.status()
    }

    fn record_transition(&mut self, next: PressureClass) {
        if next != self.class {
            match next {
                PressureClass::Normal => {}
                PressureClass::Warn => {
                    self.counters.warn_entries = self.counters.warn_entries.saturating_add(1);
                }
                PressureClass::DenyLow => {
                    self.counters.deny_low_entries =
                        self.counters.deny_low_entries.saturating_add(1);
                }
                PressureClass::DenyAll => {
                    self.counters.deny_all_entries =
                        self.counters.deny_all_entries.saturating_add(1);
                }
            }
            self.class = next;
        }
    }

    /// Current effective [`PressureClass`].
    pub const fn class(&self) -> PressureClass {
        self.class
    }

    /// Whether the meter is currently in a failed state (marks the node unready, PR-11).
    pub const fn is_meter_failed(&self) -> bool {
        self.meter_failed
    }

    /// Derived or explicitly configured reserve size in bytes.
    pub const fn reserve_bytes(&self) -> u64 {
        match self.explicit_reserve_bytes {
            Some(bytes) => bytes,
            None => {
                ((self.last_total_bytes as u128).saturating_mul(RESERVE_PCT as u128) / 100) as u64
            }
        }
    }

    /// Visible typed status snapshot (`D12-16`).
    pub fn status(&self) -> PressureStatus {
        let reserve_bytes = self.reserve_bytes();
        let (used_bps, used_percent, reserve_remaining_bytes, reserve_exhausted) = match self.usage
        {
            Some(space) => (
                Some(space.used_bps()),
                Some(space.used_percent()),
                Some(space.available_bytes.min(reserve_bytes)),
                space.available_bytes == 0,
            ),
            None => (None, None, None, false),
        };
        PressureStatus {
            class: self.class,
            usage: self.usage,
            used_bps,
            used_percent,
            meter_failed: self.meter_failed,
            last_error: self.last_error,
            capacity_warning: self.class >= PressureClass::Warn,
            intake_loss: self.class.intake_loss(),
            reserve_bytes,
            reserve_remaining_bytes,
            reserve_exhausted,
            counters: self.counters,
        }
    }

    /// Evaluates telemetry admission for an iterator of record signals under the current class.
    pub fn evaluate_signal_iter<I>(&mut self, mut signals: I) -> AdmissionDecision
    where
        I: Iterator<Item = Signal>,
    {
        let used_bps = self.usage.map(DiskSpace::used_bps);
        match self.class {
            PressureClass::Normal => AdmissionDecision::Allow {
                class: PressureClass::Normal,
                warning: false,
            },
            PressureClass::Warn => AdmissionDecision::Allow {
                class: PressureClass::Warn,
                warning: true,
            },
            PressureClass::DenyLow => {
                if let Some(signal) = signals.find(|&s| is_low_priority_signal(s)) {
                    self.counters.low_priority_denied =
                        self.counters.low_priority_denied.saturating_add(1);
                    AdmissionDecision::Deny(PressureRefusal::LowPriorityDenied {
                        class: PressureClass::DenyLow,
                        signal,
                        used_bps,
                        meter_failed: self.meter_failed,
                    })
                } else {
                    AdmissionDecision::Allow {
                        class: PressureClass::DenyLow,
                        warning: true,
                    }
                }
            }
            PressureClass::DenyAll => {
                self.counters.all_telemetry_denied =
                    self.counters.all_telemetry_denied.saturating_add(1);
                AdmissionDecision::Deny(PressureRefusal::AllTelemetryDenied {
                    class: PressureClass::DenyAll,
                    used_bps,
                    meter_failed: self.meter_failed,
                })
            }
        }
    }

    /// Evaluates telemetry admission for a slice of signals.
    pub fn evaluate_signals(&mut self, signals: &[Signal]) -> AdmissionDecision {
        self.evaluate_signal_iter(signals.iter().copied())
    }

    /// Evaluates telemetry admission for a [`NormalizedBatch`].
    pub fn evaluate_batch(&mut self, batch: &NormalizedBatch) -> AdmissionDecision {
        self.evaluate_signal_iter(batch.records.iter().map(|r| r.kind))
    }

    /// Evaluates reserved traffic (control, audit, receipt lookups, and consensus) against
    /// remaining reserved capacity (`D12-15`).
    ///
    /// Read-only operations (`required_bytes == 0`, such as receipt lookups) are always permitted
    /// under disk pressure. Writes of `required_bytes > 0` continue under `Warn`, `DenyLow`, and
    /// `DenyAll` until the remaining available space can no longer fit `required_bytes`.
    pub fn evaluate_reserved(&mut self, required_bytes: u64) -> AdmissionDecision {
        if required_bytes > 0
            && let Some(space) = self.usage
            && space.available_bytes < required_bytes
        {
            self.counters.reserved_denied = self.counters.reserved_denied.saturating_add(1);
            return AdmissionDecision::Deny(PressureRefusal::ReserveExhausted {
                available_bytes: space.available_bytes,
                required_bytes,
            });
        }
        self.counters.reserved_admitted = self.counters.reserved_admitted.saturating_add(1);
        AdmissionDecision::Allow {
            class: self.class,
            warning: self.class >= PressureClass::Warn,
        }
    }
}
