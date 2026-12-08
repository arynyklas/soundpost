//! The deterministic simulator core.
//!
//! Soundpost's durability-critical cores are sans-IO state machines: they consume events and emit actions, and never
//! read the clock, draw ambient randomness, touch files or open sockets (`cargo xtask lint-seams` enforces it for
//! the crates it lists, this one included). A driver executes the actions. In production a driver is an owner event
//! loop with bounded I/O worker pools; in simulation it is this crate:
//!
//! * [`SimClock`] and [`Clock`]: a virtual clock that moves only to the next event.
//! * [`SimRng`], [`Rng`] and [`Seed`]: seeded randomness, forked by name per component.
//! * [`SimDisk`] and [`Disk`]: an in-memory disk with the crash and fault model of the [`disk`] module.
//! * [`SimNet`]: per-link drop, duplicate, reorder, delay and partition.
//! * [`World`] and [`sim`]: the single-threaded executor, completions that carry a [`CompletionId`], and campaigns
//!   whose failures print `SP_SIM_SEED=<seed> SP_SIM_SUITE=<suite>` and the build digest.
//! * [`history`]: the history of client-visible operations a run records, and its linearizability and durability
//!   checkers, whose counterexamples carry the seed and shrink deterministically.
//!
//! A suite that is cited as `sim` evidence is registered in `docs/obligations/suites.md`: the suite table names its
//! kind and owning crate, and the registry table beneath it lists each test of the suite (`cargo xtask obligations
//! check` refuses a citation the registry does not list and a listing no test cites). The same seed replays the same
//! run: set `SP_SIM_SEED` and `SP_SIM_SUITE` to the values a failure printed.

pub mod clock;
pub mod cluster;
pub mod disk;
pub mod exec;
mod harness;
pub mod history;
pub mod net;
pub mod pressure;
pub mod rng;
pub mod schedule;
pub mod seed;
pub mod trace;

pub use clock::{Clock, ClockSkew, DEFAULT_WALL_BASE, Mono, NodeClock, SimClock, Wall};
pub use cluster::{
    Cluster, ClusterConfig, ClusterEvent, ClusterNode, ClusterSuite, NodeConfig, NodeIdentity,
};
pub use disk::{CrashPolicy, Disk, DiskConfig, DiskError, DiskResult, Faults, SimDisk, SimFile};
pub use exec::{
    Completion, CompletionId, Event, Suite, TimerId, World, WorldConfig, valid_suite_name,
};
pub use net::{Delivery, NetConfig, NodeId, SimNet};
pub use pressure::{DiskSpace, MeterError, PressureMeter, SimPressureMeter};
pub use rng::{Rng, SimRng};
pub use schedule::{
    EventOutcome, ReplayReport, Schedule, ScheduleClaim, ScheduleDriver, ScheduleError,
    ScheduleEvent, ScheduleModel,
};
pub use seed::Seed;
pub use trace::Trace;

/// Running suites: one run, or a campaign over a seed budget, with replay by `SP_SIM_SEED` and `SP_SIM_SUITE`.
pub mod sim {
    pub use crate::exec::{
        Outcome, Replay, UNBOUND, assert_campaign, build_digest, campaign, campaign_over,
        check_deterministic, evidence, run, run_reporting, seeds,
    };
}
