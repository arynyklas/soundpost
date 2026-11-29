//! Time. Cores read time only through [`Clock`]; the simulation's [`SimClock`] moves only when the executor moves it
//! to the next event, so a run never waits and never depends on the machine's speed.

use core::time::Duration;
use std::cell::Cell;
use std::rc::Rc;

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

#[derive(Debug)]
struct State {
    mono: Cell<u64>,
    wall_base: u64,
    wall_skew: Cell<i64>,
}

/// The virtual clock of a simulation. Clones share one time.
#[derive(Clone, Debug)]
pub struct SimClock {
    state: Rc<State>,
}

impl SimClock {
    /// A clock at monotonic time zero whose wall clock reads `wall_base` there.
    pub fn new(wall_base: Wall) -> SimClock {
        SimClock {
            state: Rc::new(State {
                mono: Cell::new(0),
                wall_base: wall_base.0,
                wall_skew: Cell::new(0),
            }),
        }
    }

    /// Moves the monotonic clock forward to `to`. Time never goes backwards: asking for an earlier time is a bug of
    /// the caller.
    pub fn advance_to(&self, to: Mono) {
        let now = self.state.mono.get();
        assert!(
            to.0 >= now,
            "the monotonic clock cannot go back from {now} ns to {} ns",
            to.0
        );
        self.state.mono.set(to.0);
    }

    /// Steps the wall clock by `delta_nanos` (negative: backwards) without touching the monotonic clock, like an
    /// NTP step or an operator setting the date.
    pub fn step_wall(&self, delta_nanos: i64) {
        self.state
            .wall_skew
            .set(self.state.wall_skew.get().saturating_add(delta_nanos));
    }
}

impl Clock for SimClock {
    fn now_mono(&self) -> Mono {
        Mono(self.state.mono.get())
    }

    fn now_wall(&self) -> Wall {
        let nanos = i128::from(self.state.wall_base)
            + i128::from(self.state.mono.get())
            + i128::from(self.state.wall_skew.get());
        Wall(u64::try_from(nanos.max(0)).unwrap_or(u64::MAX))
    }
}
