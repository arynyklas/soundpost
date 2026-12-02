//! Time. Cores read time only through [`Clock`]; the simulation's [`SimClock`] moves only when the executor moves it
//! to the next event, so a run never waits and never depends on the machine's speed.

use core::time::Duration;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// A point on the monotonic clock, in nanoseconds since the clock started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mono(u64);

impl Mono {
    pub const ZERO: Mono = Mono(0);

    pub const fn from_nanos(nanos: u64) -> Mono {
        Mono(nanos)
    }

    pub const fn as_nanos(self) -> u64 {
        self.0
    }

    /// This instant plus `d`, saturating.
    pub fn plus(self, d: Duration) -> Mono {
        Mono(
            self.0
                .saturating_add(u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)),
        )
    }

    /// The time from `earlier` to this instant; zero if `earlier` is later.
    pub fn since(self, earlier: Mono) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }
}

/// A wall-clock time, in nanoseconds since the Unix epoch. It can jump; never use it to measure intervals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Wall(u64);

impl Wall {
    pub const fn from_nanos(nanos: u64) -> Wall {
        Wall(nanos)
    }

    pub const fn as_nanos(self) -> u64 {
        self.0
    }
}

/// The two clocks a core may read.
pub trait Clock {
    fn now_mono(&self) -> Mono;
    fn now_wall(&self) -> Wall;
}

/// Wall time at which a simulated run starts: 2023-11-14T22:13:20Z.
pub const DEFAULT_WALL_BASE: Wall = Wall(1_700_000_000_000_000_000);

// Atomics and an `Arc`, not `Cell` and `Rc`: a [`SimClock`] (and so a `SimDisk`, whose trace holds one) is `Send +
// Sync`, because the disk of a write domain is reached through `redb`'s `Send + Sync` storage backend. The simulation
// is still single-threaded: every access is `Relaxed`, and the clock keeps exactly one writer (the executor that
// advances it): `advance_to` and `step_wall` are a load and a store, not an atomic update, so concurrent writers could
// move time backwards or lose a step. Readers on other threads are fine.
#[derive(Debug)]
struct State {
    mono: AtomicU64,
    wall_base: u64,
    wall_skew: AtomicI64,
}

/// The virtual clock of a simulation. Clones share one time.
#[derive(Clone, Debug)]
pub struct SimClock {
    state: Arc<State>,
}

impl SimClock {
    /// A clock at monotonic time zero whose wall clock reads `wall_base` there.
    pub fn new(wall_base: Wall) -> SimClock {
        SimClock {
            state: Arc::new(State {
                mono: AtomicU64::new(0),
                wall_base: wall_base.0,
                wall_skew: AtomicI64::new(0),
            }),
        }
    }

    /// Moves the monotonic clock forward to `to`. Time never goes backwards: asking for an earlier time is a bug of
    /// the caller.
    pub fn advance_to(&self, to: Mono) {
        let now = self.state.mono.load(Ordering::Relaxed);
        assert!(
            to.0 >= now,
            "the monotonic clock cannot go back from {now} ns to {} ns",
            to.0
        );
        self.state.mono.store(to.0, Ordering::Relaxed);
    }

    /// Steps the wall clock by `delta_nanos` (negative: backwards) without touching the monotonic clock, like an
    /// NTP step or an operator setting the date.
    pub fn step_wall(&self, delta_nanos: i64) {
        let skew = self.state.wall_skew.load(Ordering::Relaxed);
        self.state
            .wall_skew
            .store(skew.saturating_add(delta_nanos), Ordering::Relaxed);
    }
}

impl Clock for SimClock {
    fn now_mono(&self) -> Mono {
        Mono(self.state.mono.load(Ordering::Relaxed))
    }

    fn now_wall(&self) -> Wall {
        let nanos = i128::from(self.state.wall_base)
            + i128::from(self.state.mono.load(Ordering::Relaxed))
            + i128::from(self.state.wall_skew.load(Ordering::Relaxed));
        Wall(u64::try_from(nanos.max(0)).unwrap_or(u64::MAX))
    }
}

/// Parts-per-million denominator for clock drift arithmetic (exact integer math, no floating point).
const PPM_BASE: u128 = 1_000_000;

/// Per-node clock skew relative to the cluster's virtual clock.
///
/// * `mono_offset_ns`: non-negative starting offset of the node's monotonic clock (e.g. a node that booted earlier).
/// * `wall_offset_ns`: signed wall-clock offset relative to cluster wall time (NTP skew).
/// * `drift_ppm`: rate drift in parts per million (`0` = nominal, `+10_000` = 1% faster, `-10_000` = 1% slower).
///   Must be strictly greater than `-1_000_000` so monotonic time always advances with cluster time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockSkew {
    pub mono_offset_ns: u64,
    pub wall_offset_ns: i64,
    pub drift_ppm: i32,
}

impl ClockSkew {
    fn rate_ppm(self) -> u128 {
        let rate = 1_000_000i64 + i64::from(self.drift_ppm);
        assert!(
            rate > 0,
            "clock drift_ppm ({}) must be strictly greater than -1_000_000",
            self.drift_ppm
        );
        rate as u128
    }
}

#[derive(Debug)]
struct NodeClockState {
    /// Anchor on the cluster monotonic clock where `drift_ppm` last took effect.
    anchor_cluster_ns: u64,
    /// Elapsed scaled nanoseconds accumulated on this node's clock up to `anchor_cluster_ns`.
    anchor_elapsed_ns: u64,
    mono_offset_ns: u64,
    wall_offset_ns: i64,
    drift_ppm: i32,
}

impl NodeClockState {
    fn rate(&self) -> u128 {
        (1_000_000i64 + i64::from(self.drift_ppm)) as u128
    }

    fn elapsed_at(&self, cluster_ns: u64) -> u64 {
        let delta = cluster_ns.saturating_sub(self.anchor_cluster_ns);
        let scaled = (u128::from(delta) * self.rate()) / PPM_BASE;
        let scaled = u64::try_from(scaled).unwrap_or(u64::MAX);
        self.anchor_elapsed_ns.saturating_add(scaled)
    }

    fn mono_at(&self, cluster_ns: u64) -> Mono {
        Mono(
            self.mono_offset_ns
                .saturating_add(self.elapsed_at(cluster_ns)),
        )
    }

    /// Smallest cluster monotonic instant `>= cluster_now` at which this node's monotonic clock has advanced by at
    /// least `local_after` from its reading at `cluster_now`.
    fn cluster_due_after(&self, cluster_now: u64, local_after: Duration) -> Mono {
        let local_after_ns = u128::from(u64::try_from(local_after.as_nanos()).unwrap_or(u64::MAX));
        if local_after_ns == 0 {
            return Mono(cluster_now);
        }
        let current_elapsed = u128::from(self.elapsed_at(cluster_now));
        let target_elapsed = current_elapsed.saturating_add(local_after_ns);
        let need_since_anchor = target_elapsed.saturating_sub(u128::from(self.anchor_elapsed_ns));
        let rate = self.rate();
        let cluster_delta = need_since_anchor.saturating_mul(PPM_BASE).div_ceil(rate);
        let cluster_delta = u64::try_from(cluster_delta).unwrap_or(u64::MAX);
        let due = self.anchor_cluster_ns.saturating_add(cluster_delta);
        Mono(due.max(cluster_now))
    }

    /// Smallest cluster monotonic instant `>= cluster_now` at which this node's monotonic clock reaches at least
    /// `local_target`.
    fn cluster_due_for_local(&self, cluster_now: u64, local_target: Mono) -> Mono {
        let current = self.mono_at(cluster_now);
        if local_target <= current {
            return Mono(cluster_now);
        }
        let target_elapsed =
            u128::from(local_target.as_nanos().saturating_sub(self.mono_offset_ns));
        let need_since_anchor = target_elapsed.saturating_sub(u128::from(self.anchor_elapsed_ns));
        let rate = self.rate();
        let cluster_delta = need_since_anchor.saturating_mul(PPM_BASE).div_ceil(rate);
        let cluster_delta = u64::try_from(cluster_delta).unwrap_or(u64::MAX);
        let due = self.anchor_cluster_ns.saturating_add(cluster_delta);
        Mono(due.max(cluster_now))
    }
}

/// A per-node virtual clock derived from the cluster's [`SimClock`] with its own offset and drift.
///
/// Clones share one skew state and follow the same underlying cluster clock. Changing drift anchors the current
/// reading so monotonic time never moves backwards.
#[derive(Clone, Debug)]
pub struct NodeClock {
    cluster: SimClock,
    state: Arc<Mutex<NodeClockState>>,
}

impl NodeClock {
    pub fn new(cluster: SimClock, skew: ClockSkew) -> NodeClock {
        let _ = skew.rate_ppm();
        let now = cluster.now_mono().as_nanos();
        NodeClock {
            cluster,
            state: Arc::new(Mutex::new(NodeClockState {
                anchor_cluster_ns: now,
                anchor_elapsed_ns: 0,
                mono_offset_ns: skew.mono_offset_ns,
                wall_offset_ns: skew.wall_offset_ns,
                drift_ppm: skew.drift_ppm,
            })),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, NodeClockState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Current skew parameters of this node.
    pub fn skew(&self) -> ClockSkew {
        let st = self.lock();
        ClockSkew {
            mono_offset_ns: st.mono_offset_ns,
            wall_offset_ns: st.wall_offset_ns,
            drift_ppm: st.drift_ppm,
        }
    }

    /// Updates this node's rate drift without moving monotonic time backwards.
    pub fn set_drift(&self, drift_ppm: i32) {
        let _ = ClockSkew {
            drift_ppm,
            ..ClockSkew::default()
        }
        .rate_ppm();
        let cluster_now = self.cluster.now_mono().as_nanos();
        let mut st = self.lock();
        let elapsed = st.elapsed_at(cluster_now);
        st.anchor_cluster_ns = cluster_now;
        st.anchor_elapsed_ns = elapsed;
        st.drift_ppm = drift_ppm;
    }

    /// Steps this node's wall clock by `delta_nanos` without affecting other nodes or monotonic time.
    pub fn step_wall(&self, delta_nanos: i64) {
        let mut st = self.lock();
        st.wall_offset_ns = st.wall_offset_ns.saturating_add(delta_nanos);
    }

    /// Converts a local timer duration `after` into the cluster monotonic time at which it becomes due.
    pub fn cluster_due_after(&self, after: Duration) -> Mono {
        let cluster_now = self.cluster.now_mono().as_nanos();
        self.lock().cluster_due_after(cluster_now, after)
    }

    /// Converts an absolute local monotonic deadline `local_target` into the cluster monotonic time at which this
    /// node's monotonic clock reaches it.
    pub fn cluster_due_for_local(&self, local_target: Mono) -> Mono {
        let cluster_now = self.cluster.now_mono().as_nanos();
        self.lock().cluster_due_for_local(cluster_now, local_target)
    }
}

impl Clock for NodeClock {
    fn now_mono(&self) -> Mono {
        let cluster_now = self.cluster.now_mono().as_nanos();
        self.lock().mono_at(cluster_now)
    }

    fn now_wall(&self) -> Wall {
        let cluster_now = self.cluster.now_mono().as_nanos();
        let cluster_wall_skew = self.cluster.state.wall_skew.load(Ordering::Relaxed);
        let st = self.lock();
        let elapsed = st.elapsed_at(cluster_now);
        let nanos = i128::from(self.cluster.state.wall_base)
            + i128::from(elapsed)
            + i128::from(cluster_wall_skew)
            + i128::from(st.wall_offset_ns);
        Wall(u64::try_from(nanos.max(0)).unwrap_or(u64::MAX))
    }
}
