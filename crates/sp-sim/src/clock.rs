//! Time. Cores read time only through [`Clock`]; the simulation's [`SimClock`] moves only when the executor moves it
//! to the next event, so a run never waits and never depends on the machine's speed.

use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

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
