//! Pure sans-IO hung-disk watchdog and node-level readiness types (`D7.1-16`, `D7.1-29`, R-27, R-31).
//!
//! This module is part of the `sp-storage` core scanned by `cargo xtask lint-seams`: it never reads
//! the system clock, spawns threads, or performs I/O. Time enters strictly as monotonic nanosecond
//! timestamps (`u64`) supplied by the driver or simulator clock.
//!
//! # Guarantees
//!
//! * **Named domains (data and control):** [`DomainName`] represents both data route slots
//!   (`"slot-00"`..`"slot-63"`) and the control write domain (`"control"`), so [`Readiness::Unready`]
//!   and [`NodeReadiness`] represent disk-level events uniformly across every domain on a node.
//! * **Matching-operation clearing only:** every tracked disk operation receives a unique monotonic
//!   [`WatchdogOpId`]. Completing a newer or unrelated operation on the same or another domain NEVER
//!   clears an older in-flight operation that is still overdue.
//! * **Never latches:** a hung disk is a transient liveness failure, not a failed `fsync` (R-31).
//!   The watchdog never latches any domain; once all overdue operations return, the domain clears
//!   cleanly.
//! * **Independent deadline polling:** [`DiskWatchdog::poll`] is a pure O(in-flight) scan over
//!   tracked operations, designed to be called from a dedicated monitor loop or virtual clock
//!   completely independent of worker pools so saturated/blocked pools never blind the watchdog.

use core::fmt;
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};

use sp_model::RouteSlot;

/// Default watchdog bound for a single disk write or sync operation (30 seconds).
pub const DEFAULT_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(30);

/// Canonical name of a write domain on a node: a data route slot (`"slot-00"`..`"slot-63"`),
/// the control write domain (`"control"`), or an explicit named write domain.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainName(String);

impl DomainName {
    /// Canonical name of the node's control write domain (`"control"`).
    pub fn control() -> DomainName {
        DomainName("control".to_owned())
    }

    /// Canonical name of a data route-slot write domain (`"slot-00"`..`"slot-63"`).
    pub fn slot(slot: RouteSlot) -> DomainName {
        DomainName(format!("slot-{:02}", slot.get()))
    }

    /// Constructs a write domain name from an explicit label.
    pub fn new(name: impl Into<String>) -> DomainName {
        DomainName(name.into())
    }

    /// Returns the string representation of this domain name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` iff this domain is the control write domain (`"control"`).
    pub fn is_control(&self) -> bool {
        self.0 == "control"
    }

    /// Parses the data [`RouteSlot`] if this domain is a canonical `"slot-NN"` name.
    pub fn as_slot(&self) -> Option<RouteSlot> {
        let rest = self.0.strip_prefix("slot-")?;
        if rest.len() != 2 || !rest.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n: u16 = rest.parse().ok()?;
        RouteSlot::new(n).ok()
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<RouteSlot> for DomainName {
    fn from(slot: RouteSlot) -> DomainName {
        DomainName::slot(slot)
    }
}

impl PartialEq<str> for DomainName {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for DomainName {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// Whether the node serves (design section 7.1; controller rulings R-27 and R-31; `D7.1-16`, `D7.1-29`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Readiness {
    Ready,
    /// The node is not ready: the affected write domains by name (data slots and/or `"control"`,
    /// empty when the node is closing or when the pressure meter failed) and the primary reason.
    Unready {
        domains: Vec<DomainName>,
        reason: UnreadyReason,
    },
}

impl Readiness {
    /// Returns `true` iff the node is ready.
    pub fn is_ready(&self) -> bool {
        matches!(self, Readiness::Ready)
    }

    /// Returns the affected domain names (`&[]` when `Ready` or when the reason is node-wide).
    pub fn domains(&self) -> &[DomainName] {
        match self {
            Readiness::Ready => &[],
            Readiness::Unready { domains, .. } => domains,
        }
    }

    /// Returns the unready reason if unready, or `None` if ready.
    pub fn reason(&self) -> Option<UnreadyReason> {
        match self {
            Readiness::Ready => None,
            Readiness::Unready { reason, .. } => Some(*reason),
        }
    }
}

/// Why the node is unready.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnreadyReason {
    /// A write domain is permanently latched: a sync failed or the disk is full (rulings R-14 and
    /// R-15), or the group's owner failed closed. The latched domain refuses its operations;
    /// healthy independent domains keep serving (R-27, `D7.1-29`).
    Latched,
    /// One or more in-flight disk writes or syncs have not returned within the watchdog bound
    /// (ruling R-31, `D7.1-16`). Nothing is latched; readiness clears when the overdue operations
    /// complete.
    Hung,
    /// The disk-pressure meter failed: treated as the 90% deny class and marks the node unready
    /// so a failing meter never persists a false safe reading (PR-11, `D12-2`, `D12-16`).
    PressureMeterFailed,
    /// The engine/node is closing.
    Closing,
}

/// Classification of a disk operation tracked by [`DiskWatchdog`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiskOpKind {
    Write,
    Sync,
    Other,
}

/// Unique monotonic identifier for a single in-flight disk operation tracked by [`DiskWatchdog`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WatchdogOpId(u64);

impl WatchdogOpId {
    /// Returns the raw nonzero numeric identifier.
    pub fn get(self) -> u64 {
        self.0
    }
}

/// Configuration for [`DiskWatchdog`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatchdogConfig {
    /// Maximum time a write or sync may stay in flight before marking its domain hung.
    pub op_timeout: Duration,
}

impl WatchdogConfig {
    /// Creates a watchdog configuration with the given operation timeout bound.
    pub fn new(op_timeout: Duration) -> WatchdogConfig {
        WatchdogConfig { op_timeout }
    }

    fn timeout_ns(self) -> u64 {
        u64::try_from(self.op_timeout.as_nanos()).unwrap_or(u64::MAX)
    }
}

impl Default for WatchdogConfig {
    fn default() -> WatchdogConfig {
        WatchdogConfig {
            op_timeout: DEFAULT_WATCHDOG_TIMEOUT,
        }
    }
}

/// Details of one currently overdue in-flight disk operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverdueOp {
    pub id: WatchdogOpId,
    pub domain: DomainName,
    pub kind: DiskOpKind,
    pub started_ns: u64,
    pub elapsed_ns: u64,
}

/// Snapshot of [`DiskWatchdog`] state produced by [`DiskWatchdog::poll`] or updated on completion.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WatchdogStatus {
    /// Sorted, deduplicated names of domains with at least one overdue in-flight operation.
    pub hung_domains: Vec<DomainName>,
    /// All currently overdue operations, ordered deterministically by [`WatchdogOpId`].
    pub overdue_ops: Vec<OverdueOp>,
    /// Total number of currently tracked in-flight disk operations.
    pub in_flight: usize,
    /// Monotonic timestamp (nanoseconds) of the last poll.
    pub polled_at_ns: u64,
}

impl WatchdogStatus {
    /// Returns `true` iff at least one domain currently has an overdue operation.
    pub fn is_hung(&self) -> bool {
        !self.hung_domains.is_empty()
    }

    /// Returns `true` iff `domain` currently has at least one overdue operation.
    pub fn is_domain_hung(&self, domain: &DomainName) -> bool {
        self.hung_domains.binary_search(domain).is_ok()
    }
}

/// Detailed node-level readiness surface aggregating closing state, latched domains, hung-disk
/// watchdog state, and disk-pressure meter health across both data domains and `"control"` for
/// Phase 3 health reporting (`D7.1-16`, `D7.1-29`, R-27, R-31).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeReadiness {
    /// Top-level readiness summary (`Closing > Latched > Hung > PressureMeterFailed > Ready`).
    pub summary: Readiness,
    pub closing: bool,
    /// Sorted, deduplicated names of permanently latched write domains.
    pub latched_domains: Vec<DomainName>,
    /// Sorted, deduplicated names of write domains with overdue in-flight disk operations.
    pub hung_domains: Vec<DomainName>,
    /// Overdue in-flight disk operations currently reported by the watchdog.
    pub overdue_ops: Vec<OverdueOp>,
    pub pressure_meter_failed: bool,
}

impl NodeReadiness {
    /// Builds a deterministic [`NodeReadiness`] snapshot from its component health signals.
    pub fn compute(
        closing: bool,
        mut latched_domains: Vec<DomainName>,
        watchdog: WatchdogStatus,
        pressure_meter_failed: bool,
    ) -> NodeReadiness {
        latched_domains.sort();
        latched_domains.dedup();
        let mut hung_domains = watchdog.hung_domains;
        hung_domains.sort();
        hung_domains.dedup();

        let summary = if closing {
            Readiness::Unready {
                domains: Vec::new(),
                reason: UnreadyReason::Closing,
            }
        } else if !latched_domains.is_empty() {
            Readiness::Unready {
                domains: latched_domains.clone(),
                reason: UnreadyReason::Latched,
            }
        } else if !hung_domains.is_empty() {
            Readiness::Unready {
                domains: hung_domains.clone(),
                reason: UnreadyReason::Hung,
            }
        } else if pressure_meter_failed {
            Readiness::Unready {
                domains: Vec::new(),
                reason: UnreadyReason::PressureMeterFailed,
            }
        } else {
            Readiness::Ready
        };

        NodeReadiness {
            summary,
            closing,
            latched_domains,
            hung_domains,
            overdue_ops: watchdog.overdue_ops,
            pressure_meter_failed,
        }
    }

    /// Returns `true` iff the node is ready.
    pub fn is_ready(&self) -> bool {
        self.summary.is_ready()
    }
}

#[derive(Clone, Debug)]
struct ActiveOp {
    domain: DomainName,
    kind: DiskOpKind,
    started_ns: u64,
}

/// Pure sans-IO hung-disk watchdog tracking in-flight disk writes and syncs across all write
/// domains of a node (`D7.1-16`, R-31).
#[derive(Clone, Debug)]
pub struct DiskWatchdog {
    config: WatchdogConfig,
    next_id: u64,
    active: BTreeMap<WatchdogOpId, ActiveOp>,
    last_status: WatchdogStatus,
}

impl DiskWatchdog {
    /// Creates a new watchdog with `config`.
    pub fn new(config: WatchdogConfig) -> DiskWatchdog {
        DiskWatchdog {
            config,
            next_id: 1,
            active: BTreeMap::new(),
            last_status: WatchdogStatus::default(),
        }
    }

    /// Returns the active watchdog configuration.
    pub fn config(&self) -> WatchdogConfig {
        self.config
    }

    /// Updates the watchdog configuration (effective on the next [`DiskWatchdog::poll`]).
    pub fn set_config(&mut self, config: WatchdogConfig) {
        self.config = config;
    }

    /// Records the start of a disk operation on `domain` at monotonic timestamp `now_ns`,
    /// returning its unique [`WatchdogOpId`].
    pub fn begin(&mut self, domain: DomainName, kind: DiskOpKind, now_ns: u64) -> WatchdogOpId {
        let id = WatchdogOpId(self.next_id);
        self.next_id = self.next_id.checked_add(1).unwrap_or(1);
        self.active.insert(
            id,
            ActiveOp {
                domain,
                kind,
                started_ns: now_ns,
            },
        );
        self.last_status.in_flight = self.active.len();
        id
    }

    /// Completes ONLY the matching `op_id`. Completing another operation (even on the same domain)
    /// NEVER clears an older still-overdue operation. Returns `true` iff `op_id` was active.
    pub fn complete(&mut self, op_id: WatchdogOpId) -> bool {
        if self.active.remove(&op_id).is_none() {
            return false;
        }
        self.last_status.in_flight = self.active.len();
        let before_len = self.last_status.overdue_ops.len();
        self.last_status.overdue_ops.retain(|op| op.id != op_id);
        if self.last_status.overdue_ops.len() != before_len {
            let mut domains = BTreeSet::new();
            for op in &self.last_status.overdue_ops {
                domains.insert(op.domain.clone());
            }
            self.last_status.hung_domains = domains.into_iter().collect();
        }
        true
    }

    /// Completes ONLY the matching `op_id` and immediately re-evaluates all remaining in-flight
    /// operations at `now_ns` so completing an older overdue op never flickers cached status to
    /// healthy when another in-flight op has already crossed [`WatchdogConfig::op_timeout`].
    /// Returns `true` iff `op_id` was active.
    pub fn complete_at(&mut self, op_id: WatchdogOpId, now_ns: u64) -> bool {
        if self.active.remove(&op_id).is_none() {
            return false;
        }
        let _ = self.poll(now_ns);
        true
    }

    /// Evaluates every active operation against [`WatchdogConfig::op_timeout`] at monotonic
    /// timestamp `now_ns`, updates the cached status, and returns the deterministic snapshot.
    /// Never latches any domain.
    pub fn poll(&mut self, now_ns: u64) -> WatchdogStatus {
        let timeout_ns = self.config.timeout_ns();
        let mut hung_set = BTreeSet::new();
        let mut overdue_ops = Vec::new();
        for (&id, op) in &self.active {
            let elapsed_ns = now_ns.saturating_sub(op.started_ns);
            if elapsed_ns >= timeout_ns {
                hung_set.insert(op.domain.clone());
                overdue_ops.push(OverdueOp {
                    id,
                    domain: op.domain.clone(),
                    kind: op.kind,
                    started_ns: op.started_ns,
                    elapsed_ns,
                });
            }
        }
        let status = WatchdogStatus {
            hung_domains: hung_set.into_iter().collect(),
            overdue_ops,
            in_flight: self.active.len(),
            polled_at_ns: now_ns,
        };
        self.last_status = status.clone();
        status
    }

    /// Returns the most recently computed [`WatchdogStatus`] (updated by `poll` and `complete`).
    pub fn status(&self) -> WatchdogStatus {
        self.last_status.clone()
    }

    /// Returns the number of currently tracked in-flight operations.
    pub fn in_flight(&self) -> usize {
        self.active.len()
    }

    /// Returns `true` iff `op_id` is still in flight.
    pub fn is_active(&self, op_id: WatchdogOpId) -> bool {
        self.active.contains_key(&op_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_name_round_trips_slots_and_control() {
        let ctl = DomainName::control();
        assert_eq!(ctl, "control");
        assert!(ctl.is_control());
        assert_eq!(ctl.as_slot(), None);

        for raw in 0..64u16 {
            let slot = RouteSlot::new(raw).expect("valid slot");
            let name = DomainName::slot(slot);
            assert!(!name.is_control());
            assert_eq!(name.as_slot(), Some(slot));
            assert_eq!(name.as_str(), format!("slot-{raw:02}"));
        }

        assert_eq!(DomainName::new("slot-64").as_slot(), None);
        assert_eq!(DomainName::new("slot-1").as_slot(), None);
        assert_eq!(DomainName::new("custom").as_slot(), None);
    }

    #[test]
    fn matching_op_only_clears_overdue_domain_and_never_latches() {
        let timeout = Duration::from_millis(500);
        let t_ns = 500_000_000u64;
        let mut wd = DiskWatchdog::new(WatchdogConfig::new(timeout));
        let s0 = DomainName::slot(RouteSlot::new(0).unwrap());
        let ctl = DomainName::control();

        let op1 = wd.begin(s0.clone(), DiskOpKind::Sync, 100);
        let op_ctl = wd.begin(ctl.clone(), DiskOpKind::Write, 200);
        assert!(!wd.poll(100 + t_ns - 1).is_hung());

        let st = wd.poll(200 + t_ns);
        assert_eq!(st.hung_domains, vec![ctl.clone(), s0.clone()]);
        assert_eq!(st.overdue_ops.len(), 2);

        // Starting and completing a newer fast op on the SAME domain must NOT clear `op1`!
        let op2_fast = wd.begin(s0.clone(), DiskOpKind::Write, 200 + t_ns + 10);
        assert!(wd.complete(op2_fast));
        assert!(!wd.complete(op2_fast));
        let after_fast = wd.status();
        assert!(after_fast.is_domain_hung(&s0));
        assert!(after_fast.is_domain_hung(&ctl));
        assert_eq!(after_fast.overdue_ops.len(), 2);

        // Completing `op1` clears ONLY `s0`; `control` remains hung until `op_ctl` completes.
        assert!(wd.complete(op1));
        assert!(!wd.status().is_domain_hung(&s0));
        assert!(wd.status().is_domain_hung(&ctl));

        assert!(wd.complete(op_ctl));
        assert!(!wd.status().is_hung());
        assert_eq!(wd.in_flight(), 0);
        assert!(!wd.poll(200 + t_ns * 10).is_hung());
    }

    #[test]
    fn node_readiness_priority_and_aggregation() {
        let s1 = DomainName::slot(RouteSlot::new(1).unwrap());
        let ctl = DomainName::control();
        let hung_status = WatchdogStatus {
            hung_domains: vec![s1.clone()],
            overdue_ops: vec![OverdueOp {
                id: WatchdogOpId(1),
                domain: s1.clone(),
                kind: DiskOpKind::Sync,
                started_ns: 0,
                elapsed_ns: 1_000,
            }],
            in_flight: 1,
            polled_at_ns: 1_000,
        };

        let r_hung = NodeReadiness::compute(false, Vec::new(), hung_status.clone(), true);
        assert_eq!(
            r_hung.summary,
            Readiness::Unready {
                domains: vec![s1.clone()],
                reason: UnreadyReason::Hung,
            }
        );
        assert!(r_hung.pressure_meter_failed);

        let r_latched = NodeReadiness::compute(false, vec![ctl.clone()], hung_status.clone(), true);
        assert_eq!(
            r_latched.summary,
            Readiness::Unready {
                domains: vec![ctl.clone()],
                reason: UnreadyReason::Latched,
            }
        );
        assert_eq!(r_latched.hung_domains, vec![s1]);

        let r_closing = NodeReadiness::compute(true, vec![ctl], hung_status, true);
        assert_eq!(
            r_closing.summary,
            Readiness::Unready {
                domains: Vec::new(),
                reason: UnreadyReason::Closing,
            }
        );
    }

    #[test]
    fn complete_at_reevaluates_remaining_ops_without_false_clear() {
        let mut wd = DiskWatchdog::new(WatchdogConfig::new(Duration::from_millis(500)));
        let s0 = DomainName::slot(RouteSlot::new(0).unwrap());
        let op1 = wd.begin(s0.clone(), DiskOpKind::Sync, 0);
        let op2 = wd.begin(s0.clone(), DiskOpKind::Write, 100_000_000);
        let st1 = wd.poll(500_000_000);
        assert_eq!(st1.overdue_ops.len(), 1);
        assert_eq!(st1.overdue_ops[0].id, op1);

        // At 650ms, op2 is also overdue (>= 500ms); completing op1 at 650ms keeps s0 hung on op2.
        assert!(wd.complete_at(op1, 650_000_000));
        let st2 = wd.status();
        assert_eq!(st2.hung_domains, vec![s0]);
        assert_eq!(st2.overdue_ops.len(), 1);
        assert_eq!(st2.overdue_ops[0].id, op2);

        assert!(wd.complete_at(op2, 700_000_000));
        assert!(!wd.status().is_hung());
    }
}
