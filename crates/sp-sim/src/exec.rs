//! The single-threaded executor: a virtual clock, a seeded event queue and the simulated disk and network, driven
//! one event at a time.
//!
//! A suite is a function of a [`World`]. It issues actions (disk calls, completions, timers, messages), then pulls
//! the next event with [`World::next_event`], which moves the virtual clock to the event's due time and hands the
//! event over. Nothing waits and nothing runs concurrently, so a run is a pure function of its seed: [`run`] with the
//! same seed and suite yields the same trace, byte for byte.
//!
//! # The determinism contract
//!
//! The trace records each completion's result with `Debug`. A result type whose `Debug` output is not a function of
//! its value (a raw pointer, an unordered map, an address) makes traces differ between runs of one seed; use plain
//! data. Disk paths are `/`-separated names; a path component that is not UTF-8 is converted lossily, so keep
//! simulated paths UTF-8. The disk trace carries the length and a hash of every recovered file and the network trace
//! a hash of every payload, so two runs that recover or deliver different bytes of equal length differ in the trace.
//!
//! # Completions
//!
//! A driver feeds the result of an action back to its core as a [`Completion`] carrying the identity of the
//! operation, `{incarnation, group, generation, seq, op}`. The executor delivers completions in a seeded order, and
//! delivers them after a crash of their issuer too: a crash starts the next incarnation
//! ([`World::crash`]) but does not recall what was in flight, and the restarted core drops a completion whose
//! incarnation, group generation or sequence is stale. Timers are volatile and die with the incarnation; messages
//! in flight stay in the network.

use core::fmt::Debug;
use core::ops::Range;
use core::time::Duration;
use std::collections::BTreeMap;
use std::panic::{self, AssertUnwindSafe};

use crate::clock::{Clock, DEFAULT_WALL_BASE, Mono, SimClock, Wall};
use crate::disk::{CrashPolicy, DiskConfig, SimDisk};
use crate::net::{Delivery, NetConfig, SimNet};
use crate::rng::{Rng, SimRng};
use crate::seed::{Seed, fnv1a};
use crate::trace::Trace;

/// The identity of one asynchronous operation, carried by its completion.
///
/// * `incarnation`: the life of the node that issued it; a crash and restart starts the next one.
/// * `group`: the replication group or other unit the operation belongs to.
/// * `generation`: the generation of that unit's state (a leadership term, a reopened store).
/// * `seq`: the issuer's sequence number of the operation.
/// * `op`: the operation within the sequence number (a batch's several writes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompletionId {
    pub incarnation: u64,
    pub group: u64,
    pub generation: u64,
    pub seq: u64,
    pub op: u64,
}

/// The result of an operation and the identity of the operation it answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Completion<R> {
    pub id: CompletionId,
    pub result: R,
}

/// A timer set with [`World::set_timer`] or [`crate::Cluster::set_timer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimerId(pub(crate) u64);

impl TimerId {
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// What the executor hands to the suite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event<R> {
    Completion(Completion<R>),
    Timer(TimerId),
    Message(Delivery),
}

/// Parameters of a simulated world.
#[derive(Clone, Debug)]
pub struct WorldConfig {
    /// What the wall clock reads at monotonic time zero.
    pub wall_base: Wall,
    /// A completion arrives a seeded `0..=completion_jitter_ns` after it is issued (plus any delay it asked for).
    pub completion_jitter_ns: u64,
    pub disk: DiskConfig,
    /// The parameters every link of the network starts with.
    pub net: NetConfig,
}

impl Default for WorldConfig {
    fn default() -> WorldConfig {
        WorldConfig {
            wall_base: DEFAULT_WALL_BASE,
            completion_jitter_ns: 2_000_000,
            disk: DiskConfig::default(),
            net: NetConfig::default(),
        }
    }
}

#[derive(Debug)]
enum Item<R> {
    Completion(Completion<R>),
    Timer(TimerId),
}

/// Everything one simulated run owns.
pub struct World<R> {
    seed: Seed,
    clock: SimClock,
    trace: Trace,
    /// Scheduling: delays, jitter and the order of simultaneous events.
    scheduler: SimRng,
    /// The suite's own draws, a stream apart so that suite code cannot perturb the schedule.
    suite_rng: SimRng,
    /// The simulated disk (a driver's [`crate::Disk`]).
    pub disk: SimDisk,
    /// The simulated network.
    pub net: SimNet,
    /// Pending completions and timers by `(due, tie-break draw, issue order)`.
    agenda: BTreeMap<(Mono, u64, u64), Item<R>>,
    issued: u64,
    incarnation: u64,
    next_timer: u64,
    jitter_ns: u64,
}

impl<R: Debug> World<R> {
    pub fn new(seed: Seed, config: WorldConfig) -> World<R> {
        let clock = SimClock::new(config.wall_base);
        let trace = Trace::new(clock.clone());
        World {
            seed,
            disk: SimDisk::new(config.disk, seed, trace.clone()),
            net: SimNet::new(config.net, seed, clock.clone(), trace.clone()),
            scheduler: seed.fork("exec").rng(),
            suite_rng: seed.fork("suite").rng(),
            clock,
            trace,
            agenda: BTreeMap::new(),
            issued: 0,
            incarnation: 0,
            next_timer: 0,
            jitter_ns: config.completion_jitter_ns,
        }
    }

    pub fn seed(&self) -> Seed {
        self.seed
    }

    pub fn clock(&self) -> &SimClock {
        &self.clock
    }

    pub fn now_mono(&self) -> Mono {
        self.clock.now_mono()
    }

    pub fn now_wall(&self) -> Wall {
        self.clock.now_wall()
    }

    pub fn trace(&self) -> &Trace {
        &self.trace
    }

    /// The suite's seeded stream.
    pub fn rng(&mut self) -> &mut SimRng {
        &mut self.suite_rng
    }

    /// The current incarnation of the node under test: zero at the start, one more after each [`World::crash`].
    pub fn incarnation(&self) -> u64 {
        self.incarnation
    }

    /// Events not yet delivered: completions, timers and messages in flight.
    pub fn pending_events(&self) -> usize {
        self.agenda.len() + self.net.in_flight()
    }

    fn schedule(&mut self, due: Mono, item: Item<R>) {
        let tie = self.scheduler.next_u64();
        self.issued += 1;
        self.agenda.insert((due, tie, self.issued), item);
    }

    /// Issues a completion that arrives after a seeded delay.
    pub fn submit(&mut self, id: CompletionId, result: R) {
        self.submit_after(Duration::ZERO, id, result);
    }

    /// Issues a completion that arrives `delay` plus a seeded delay from now (a disk or network operation of that
    /// latency).
    pub fn submit_after(&mut self, delay: Duration, id: CompletionId, result: R) {
        let jitter = if self.jitter_ns > 0 {
            self.scheduler.between(0, self.jitter_ns)
        } else {
            0
        };
        let due = self
            .now_mono()
            .plus(delay)
            .plus(Duration::from_nanos(jitter));
        self.trace
            .event("exec", format_args!("submit {id:?} due={}", due.as_nanos()));
        self.schedule(due, Item::Completion(Completion { id, result }));
    }

    /// Sets a timer that fires `after` from now.
    pub fn set_timer(&mut self, after: Duration) -> TimerId {
        self.next_timer += 1;
        let timer = TimerId(self.next_timer);
        let due = self.now_mono().plus(after);
        self.trace.event(
            "exec",
            format_args!("timer {} due={}", timer.0, due.as_nanos()),
        );
        self.schedule(due, Item::Timer(timer));
        timer
    }

    /// Power loss and restart of the node under test: the disk crashes per `policy`, the next incarnation begins and
    /// the timers of the old one are gone. Completions and messages already in flight are not recalled; they arrive
    /// later, naming the incarnation that issued them. Returns the new incarnation.
    pub fn crash(&mut self, policy: CrashPolicy) -> u64 {
        self.disk.crash(policy);
        self.incarnation += 1;
        let before = self.agenda.len();
        self.agenda
            .retain(|_, item| !matches!(item, Item::Timer(_)));
        self.trace.event(
            "exec",
            format_args!(
                "crash incarnation={} timers_dropped={}",
                self.incarnation,
                before - self.agenda.len()
            ),
        );
        self.incarnation
    }

    /// The next event in time order, with the clock moved to its due time; `None` when nothing is pending.
    /// Completions and timers due at the same instant come in a seeded order; at the same instant an agenda event
    /// comes before a message.
    pub fn next_event(&mut self) -> Option<Event<R>> {
        let agenda_due = self.agenda.first_key_value().map(|(key, _)| key.0);
        let net_due = self.net.next_due();
        let take_agenda = match (agenda_due, net_due) {
            (None, None) => return None,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (Some(a), Some(n)) => a <= n,
        };
        if take_agenda {
            let ((due, _, _), item) = self.agenda.pop_first()?;
            self.clock.advance_to(due.max(self.now_mono()));
            match item {
                Item::Completion(c) => {
                    self.trace.event(
                        "event",
                        format_args!("completion {:?} result={:?}", c.id, c.result),
                    );
                    Some(Event::Completion(c))
                }
                Item::Timer(t) => {
                    self.trace.event("event", format_args!("timer {}", t.0));
                    Some(Event::Timer(t))
                }
            }
        } else {
            let due = net_due?;
            self.clock.advance_to(due.max(self.now_mono()));
            let delivery = self.net.pop_next()?;
            self.trace.event(
                "event",
                format_args!(
                    "message {}->{} len={}",
                    delivery.from,
                    delivery.to,
                    delivery.payload.len()
                ),
            );
            Some(Event::Message(delivery))
        }
    }
}

/// Whether `name` is a legal suite name: lowercase letters, digits and `-`, as `docs/obligations/suites.md` requires.
pub fn valid_suite_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// A named, seed-driven test body. Register its name in `docs/obligations/suites.md` before citing it as evidence.
pub struct Suite<R> {
    name: &'static str,
    config: WorldConfig,
    body: fn(&mut World<R>) -> Result<(), String>,
}

impl<R> Suite<R> {
    /// A suite named `name` (see [`valid_suite_name`]) that runs `body` in a default world.
    pub fn new(name: &'static str, body: fn(&mut World<R>) -> Result<(), String>) -> Suite<R> {
        assert!(
            valid_suite_name(name),
            "`{name}` is not a suite name: lowercase letters, digits and `-` only"
        );
        Suite {
            name,
            config: WorldConfig::default(),
            body,
        }
    }

    /// The same suite in a world with `config`.
    pub fn with_config(mut self, config: WorldConfig) -> Suite<R> {
        self.config = config;
        self
    }

    pub fn name(&self) -> &'static str {
        self.name
    }
}

/// The result of one run.
#[derive(Debug)]
pub struct Outcome {
    pub seed: u64,
    pub suite: String,
    /// The failure message of the suite, or the text of its panic.
    pub failure: Option<String>,
    /// The trace of the whole run.
    pub trace: Vec<u8>,
}

impl Outcome {
    /// The one-line repro of this run: set these variables and run the suite again.
    pub fn repro_line(&self, build_digest: &str) -> String {
        format!(
            "SP_SIM_SEED={} SP_SIM_SUITE={} SP_BUILD_DIGEST={build_digest}",
            self.seed, self.suite
        )
    }

    /// What a failed run prints: the failure and its repro line, and a note when the run is not bound to a build.
    pub fn failure_report(&self, build_digest: &str) -> Option<String> {
        self.failure.as_ref().map(|failure| {
            let note = if build_digest == UNBOUND {
                "\nnote: SP_BUILD_DIGEST is unbound: this run is not bound to a build, so it is not reproducible evidence"
            } else {
                ""
            };
            format!(
                "simulation failed: {failure}\nrepro: {}{note}",
                self.repro_line(build_digest)
            )
        })
    }

    /// Panics with the failure report if the run failed.
    pub fn assert_ok(&self) {
        if let Some(report) = self.failure_report(&build_digest()) {
            panic!("{report}");
        }
    }

    /// FNV-1a of the trace: a cheap identity for comparing runs.
    pub fn trace_digest(&self) -> u64 {
        fnv1a(&self.trace)
    }
}

/// What a run without `SP_BUILD_DIGEST` reports as its build digest: the run is bound to no build.
pub const UNBOUND: &str = "unbound";

/// The identity of the code under test, from `SP_BUILD_DIGEST` (the phase gate sets it), or [`UNBOUND`].
pub fn build_digest() -> String {
    std::env::var("SP_BUILD_DIGEST")
        .ok()
        .filter(|digest| !digest.is_empty())
        .unwrap_or_else(|| UNBOUND.to_owned())
}

/// Runs `suite` twice with `seed` and checks that both runs succeed and leave the same trace, byte for byte. A
/// failure, or a difference, is returned as a report that carries the full repro line (seed, suite and build digest).
pub fn check_deterministic<R: Debug>(suite: &Suite<R>, seed: u64) -> Result<(), String> {
    let first = run(seed, suite);
    let second = run(seed, suite);
    let digest = build_digest();
    if let Some(report) = first.failure_report(&digest) {
        return Err(report);
    }
    if let Some(report) = second.failure_report(&digest) {
        return Err(report);
    }
    if first.trace != second.trace {
        let at = first
            .trace
            .iter()
            .zip(&second.trace)
            .position(|(a, b)| a != b)
            .unwrap_or_else(|| first.trace.len().min(second.trace.len()));
        let line = first.repro_line(&digest);
        let note = if digest == UNBOUND {
            "\nnote: SP_BUILD_DIGEST is unbound: this run is not bound to a build, so it is not reproducible evidence"
        } else {
            ""
        };
        return Err(format!(
            "simulation failed: the same seed produced different traces (first difference at byte {at} of {} and {})\nrepro: {line}{note}",
            first.trace.len(),
            second.trace.len()
        ));
    }
    Ok(())
}

pub(crate) fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_owned()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "a non-text panic payload".to_owned()
    }
}

/// Runs `suite` once with `seed`. A failure, or a panic (also while building the world), is reported with its repro
/// line on standard error and in the [`Outcome`].
pub fn run<R: Debug>(seed: u64, suite: &Suite<R>) -> Outcome {
    run_reporting(seed, suite, &mut |report| eprintln!("{report}"))
}

/// [`run`] with the failure report handed to `sink` instead of standard error.
pub fn run_reporting<R: Debug>(seed: u64, suite: &Suite<R>, sink: &mut dyn FnMut(&str)) -> Outcome {
    let config = suite.config.clone();
    let built = panic::catch_unwind(AssertUnwindSafe(|| World::new(Seed(seed), config)));
    let (failure, trace) = match built {
        Err(payload) => (
            Some(format!(
                "panicked while building the world: {}",
                panic_text(payload.as_ref())
            )),
            Vec::new(),
        ),
        Ok(mut world) => {
            let body = suite.body;
            let result = panic::catch_unwind(AssertUnwindSafe(|| body(&mut world)));
            let failure = match result {
                Ok(Ok(())) => None,
                Ok(Err(message)) => Some(message),
                Err(payload) => Some(format!("panicked: {}", panic_text(payload.as_ref()))),
            };
            (failure, world.trace.bytes())
        }
    };
    let outcome = Outcome {
        seed,
        suite: suite.name.to_owned(),
        failure,
        trace,
    };
    if let Some(report) = outcome.failure_report(&build_digest()) {
        sink(&report);
    }
    outcome
}

/// Which run to replay: the `SP_SIM_SEED` and `SP_SIM_SUITE` of a repro line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Replay {
    pub seed: Option<u64>,
    pub suite: Option<String>,
}

impl Replay {
    /// The replay the environment asks for; empty when neither variable is set.
    pub fn from_env() -> Replay {
        Replay {
            seed: std::env::var("SP_SIM_SEED")
                .ok()
                .and_then(|seed| seed.trim().parse().ok()),
            suite: std::env::var("SP_SIM_SUITE")
                .ok()
                .filter(|suite| !suite.is_empty()),
        }
    }

    /// The seeds a suite named `suite` runs under this replay: its `budget`, or only the replayed seed, or nothing
    /// when the replay names another suite.
    pub fn seeds(&self, suite: &str, budget: Range<u64>) -> Box<dyn Iterator<Item = u64>> {
        if self.suite.as_deref().is_some_and(|wanted| wanted != suite) {
            return Box::new(core::iter::empty());
        }
        match self.seed {
            Some(seed) => Box::new(core::iter::once(seed)),
            None => Box::new(budget),
        }
    }
}

/// The seeds of `suite` over `budget`, narrowed by `SP_SIM_SEED` and `SP_SIM_SUITE` when the environment replays a
/// failure. Tests that loop over seeds themselves use this so that a printed repro line replays them.
pub fn seeds(suite: &str, budget: Range<u64>) -> Box<dyn Iterator<Item = u64>> {
    Replay::from_env().seeds(suite, budget)
}

/// Runs `suite` over `seeds`, or over the one seed `replay` names (nothing, if it names another suite). Stops at the
/// first failure and returns its report; otherwise the number of runs.
pub fn campaign_over<R: Debug>(
    suite: &Suite<R>,
    seeds: Range<u64>,
    replay: &Replay,
) -> Result<u64, String> {
    let digest = build_digest();
    let mut runs = 0;
    for seed in replay.seeds(suite.name, seeds) {
        let outcome = run(seed, suite);
        runs += 1;
        if let Some(report) = outcome.failure_report(&digest) {
            return Err(report);
        }
    }
    Ok(runs)
}

/// [`campaign_over`] with the replay the environment asks for. This is the developer's loop (replay a failure with
/// `SP_SIM_SEED` and `SP_SIM_SUITE`); evidence uses [`evidence`].
pub fn campaign<R: Debug>(suite: &Suite<R>, seeds: Range<u64>) -> Result<u64, String> {
    campaign_over(suite, seeds, &Replay::from_env())
}

/// Runs the campaign and panics with the report of the first failure.
pub fn assert_campaign<R: Debug>(suite: &Suite<R>, seeds: Range<u64>) -> u64 {
    campaign(suite, seeds).unwrap_or_else(|report| panic!("{report}"))
}

/// The seeds of a campaign shard, `<first>..<end>` (decimal, at least one seed), as `SP_SIM_CAMPAIGN` names them.
pub(crate) fn parse_shard(text: &str) -> Result<Range<u64>, String> {
    let shard = text
        .split_once("..")
        .and_then(|(first, end)| Some(first.parse::<u64>().ok()?..end.parse::<u64>().ok()?))
        .filter(|shard| !shard.is_empty());
    shard.ok_or_else(|| {
        format!("SP_SIM_CAMPAIGN={text:?} is not `<first>..<end>` with first < end (decimal seeds)")
    })
}

/// The campaign a `sim` test cites as evidence: every seed of `seeds`, whatever `SP_SIM_SEED` and `SP_SIM_SUITE`
/// say (replay never shrinks evidence), at least one seed, and a record of the suite name, the number of runs and
/// the seeds in the file `SP_SIM_EVIDENCE` names, which the phase gate reads to check that the suite the registry
/// lists for the test really ran. Panics with the report of the first failure. Returns the number of runs.
///
/// `SP_SIM_CAMPAIGN=<first>..<end>` is the one thing that changes the seeds: a seed campaign (Task 1.9) runs the
/// suite over a shard of its campaign budget, one process per shard, and the record names the shard. A malformed
/// or empty shard is a failure, never a pass with fewer seeds. The phase gate removes the variable.
pub fn evidence<R: Debug>(suite: &Suite<R>, seeds: Range<u64>) -> u64 {
    assert!(
        !seeds.is_empty(),
        "the evidence campaign of suite {} has no seeds",
        suite.name
    );
    let seeds = match std::env::var_os("SP_SIM_CAMPAIGN") {
        None => seeds,
        Some(text) => parse_shard(&text.to_string_lossy()).unwrap_or_else(|e| panic!("{e}")),
    };
    let (first, end) = (seeds.start, seeds.end);
    let runs =
        campaign_over(suite, seeds, &Replay::default()).unwrap_or_else(|report| panic!("{report}"));
    crate::harness::record_evidence(suite.name, runs, first, end, &build_digest())
        .unwrap_or_else(|e| panic!("cannot record the evidence of suite {}: {e}", suite.name));
    runs
}
