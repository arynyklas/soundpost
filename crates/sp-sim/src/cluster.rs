//! Multi-node deterministic cluster harness.
//!
//! A [`Cluster`] hosts `N` simulated nodes connected by a shared [`SimNet`] and driven by a single-threaded virtual
//! clock. Each node owns:
//!
//! * its own [`SimDisk`] with an independent RNG stream forked from the cluster seed;
//! * its own [`NodeClock`] with configurable monotonic offset, wall-clock offset and rate drift;
//! * its durable identity (`member_incarnation`, `raft_id`) and its ephemeral `owner_generation`.
//!
//! # Crash/restart versus disk wipe
//!
//! * **Crash and restart** ([`Cluster::crash_node`] + [`Cluster::restart_node`], or
//!   [`Cluster::crash_and_restart_node`]) changes **only** the ephemeral `owner_generation`; the durable
//!   `member_incarnation` and `raft_id` stay unchanged. Volatile timers of the crashed node are dropped, while
//!   in-flight completions remain deliverable after restart and are flagged stale (`owner_generation` mismatch).
//! * **Disk wipe** ([`Cluster::wipe_disk`]) replaces the disk with an empty one, increments `member_incarnation`,
//!   allocates a strictly monotonic, never-reused `raft_id`, and advances `owner_generation`.
//!
//! # Fault injection and history verification
//!
//! * Per-link and asymmetric partitions (`cluster.net.cut(a, b)`), drop, duplicate, reorder and delay.
//! * Stalled disk ([`Cluster::stall_disk`]): disk completions on the stalled node never complete before the stated
//!   virtual deadline, while all other nodes continue undisturbed.
//! * Slow apply ([`Cluster::set_apply_delay`]): adds virtual latency to apply completions on the targeted node.
//! * History checking ([`run_with_history`], [`evidence_with_history`]): runs client histories (appends, receipt
//!   lookups, reads, per-node durable outcomes and per-node recoveries) through [`check_durable`] and
//!   [`check_linearizable`], shrinking any counterexample deterministically and printing `SP_SIM_SEED`,
//!   `SP_SIM_SUITE` and `SP_BUILD_DIGEST`.

use core::fmt::Debug;
use core::ops::Range;
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{self, AssertUnwindSafe};

use crate::clock::{Clock, ClockSkew, DEFAULT_WALL_BASE, Mono, NodeClock, SimClock, Wall};
use crate::disk::{CrashPolicy, DiskConfig, SimDisk};
use crate::exec::{
    Completion, CompletionId, Outcome, Replay, TimerId, UNBOUND, build_digest, panic_text,
    parse_shard, valid_suite_name,
};
use crate::history::{History, Model, check_durable, check_linearizable};
use crate::net::{Delivery, NetConfig, NodeId, SimNet};
use crate::rng::{Rng, SimRng};
use crate::seed::Seed;
use crate::trace::Trace;

/// Durable and ephemeral identity of one cluster node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeIdentity {
    pub node: NodeId,
    /// Durable disk/member incarnation: preserved across crash+restart, incremented only by `wipe_disk`.
    pub member_incarnation: u64,
    /// Durable Raft member ID: preserved across crash+restart, monotonically reallocated only by `wipe_disk`.
    pub raft_id: u64,
    /// Ephemeral owner generation: incremented on every crash+restart and on `wipe_disk`.
    pub owner_generation: u64,
}

/// Configuration of one node in a [`Cluster`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeConfig {
    pub id: NodeId,
    pub disk: DiskConfig,
    pub clock_skew: ClockSkew,
    pub initial_incarnation: u64,
    pub initial_raft_id: u64,
    pub apply_delay: Duration,
}

impl NodeConfig {
    /// Default configuration for node `id` (incarnation 1, raft ID equal to `id`, nominal clock).
    pub fn new(id: NodeId) -> NodeConfig {
        NodeConfig {
            id,
            disk: DiskConfig::default(),
            clock_skew: ClockSkew::default(),
            initial_incarnation: 1,
            initial_raft_id: u64::from(id),
            apply_delay: Duration::ZERO,
        }
    }
}

/// Configuration of a [`Cluster`].
#[derive(Clone, Debug)]
pub struct ClusterConfig {
    pub nodes: Vec<NodeConfig>,
    pub wall_base: Wall,
    pub completion_jitter_ns: u64,
    pub net: NetConfig,
}

impl ClusterConfig {
    /// A cluster of `n` nodes with IDs `1..=n` and default per-node configuration.
    pub fn with_nodes(n: usize) -> ClusterConfig {
        assert!(n > 0, "a cluster needs at least one node");
        let nodes = (1..=n)
            .map(|i| NodeConfig::new(u32::try_from(i).expect("node count fits u32")))
            .collect();
        ClusterConfig {
            nodes,
            wall_base: DEFAULT_WALL_BASE,
            completion_jitter_ns: 2_000_000,
            net: NetConfig::default(),
        }
    }
}

impl Default for ClusterConfig {
    fn default() -> ClusterConfig {
        ClusterConfig::with_nodes(3)
    }
}

/// One node owned by a [`Cluster`].
pub struct ClusterNode {
    id: NodeId,
    pub disk: SimDisk,
    clock: NodeClock,
    member_incarnation: u64,
    raft_id: u64,
    owner_generation: u64,
    running: bool,
    disk_stalled_until: Option<Mono>,
    apply_delay: Duration,
    /// Per-node scheduler RNG so one node's timers or skew never perturb another node's draws.
    sched_rng: SimRng,
    /// Per-node driver RNG stream.
    rng: SimRng,
    issued: u64,
    next_timer: u64,
}

impl ClusterNode {
    pub fn id(&self) -> NodeId {
        self.id
    }

    pub fn clock(&self) -> &NodeClock {
        &self.clock
    }

    pub fn member_incarnation(&self) -> u64 {
        self.member_incarnation
    }

    pub fn raft_id(&self) -> u64 {
        self.raft_id
    }

    pub fn owner_generation(&self) -> u64 {
        self.owner_generation
    }

    pub fn identity(&self) -> NodeIdentity {
        NodeIdentity {
            node: self.id,
            member_incarnation: self.member_incarnation,
            raft_id: self.raft_id,
            owner_generation: self.owner_generation,
        }
    }

    pub fn is_running(&self) -> bool {
        self.running
    }

    pub fn is_disk_stalled(&self, now: Mono) -> bool {
        self.disk_stalled_until.is_some_and(|until| now < until)
    }

    pub fn disk_stalled_until(&self) -> Option<Mono> {
        self.disk_stalled_until
    }

    pub fn apply_delay(&self) -> Duration {
        self.apply_delay
    }

    /// This node's independent seeded RNG stream.
    pub fn rng(&mut self) -> &mut SimRng {
        &mut self.rng
    }
}

/// Events delivered by [`Cluster::next_event`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClusterEvent<R> {
    Completion {
        node: NodeId,
        completion: Completion<R>,
        /// `true` when the completion's `(incarnation, generation)` no longer matches the node's current
        /// `(member_incarnation, owner_generation)`.
        stale: bool,
    },
    Timer {
        node: NodeId,
        timer: TimerId,
    },
    Message(Delivery),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompletionKind {
    Disk,
    Apply,
    Other,
}

#[derive(Debug)]
enum AgendaItem<R> {
    Completion {
        node: NodeId,
        kind: CompletionKind,
        /// Originally scheduled due time before any disk stall postponement.
        original_due: Mono,
        completion: Completion<R>,
    },
    Timer {
        node: NodeId,
        timer: TimerId,
        /// Target deadline on `node`'s own local monotonic clock.
        local_due: Mono,
    },
}

#[derive(Debug)]
struct HeldCompletion<R> {
    original_due: Mono,
    due: Mono,
    kind: CompletionKind,
    completion: Completion<R>,
}

/// An N-node deterministic simulated cluster.
pub struct Cluster<R> {
    seed: Seed,
    clock: SimClock,
    trace: Trace,
    suite_rng: SimRng,
    nodes: BTreeMap<NodeId, ClusterNode>,
    next_raft_id: u64,
    pub net: SimNet,
    history: History,
    /// Pending completions and timers keyed by `(due, per-node tie draw, node, per-node issue seq)`.
    agenda: BTreeMap<(Mono, u64, NodeId, u64), AgendaItem<R>>,
    /// In-flight completions held while their issuer node is crashed; re-scheduled on restart or disk wipe.
    held_completions: BTreeMap<NodeId, Vec<HeldCompletion<R>>>,
    jitter_ns: u64,
}

impl<R: Debug> Cluster<R> {
    pub fn new(seed: Seed, config: ClusterConfig) -> Cluster<R> {
        assert!(
            !config.nodes.is_empty(),
            "a cluster needs at least one node"
        );
        let clock = SimClock::new(config.wall_base);
        let trace = Trace::new(clock.clone());
        let mut nodes = BTreeMap::new();
        let mut seen_raft_ids = BTreeSet::new();
        let mut max_raft_id = 0u64;

        for nc in config.nodes {
            assert!(
                !nodes.contains_key(&nc.id),
                "duplicate node id {} in ClusterConfig",
                nc.id
            );
            assert!(
                nc.initial_raft_id > 0,
                "initial_raft_id for node {} must be non-zero",
                nc.id
            );
            assert!(
                seen_raft_ids.insert(nc.initial_raft_id),
                "duplicate initial_raft_id {} in ClusterConfig",
                nc.initial_raft_id
            );
            max_raft_id = max_raft_id.max(nc.initial_raft_id);

            let disk_seed = seed.fork(&format!("disk-{}", nc.id));
            let sched_seed = seed.fork(&format!("sched-{}", nc.id));
            let node_seed = seed.fork(&format!("node-{}", nc.id));
            let node_clock = NodeClock::new(clock.clone(), nc.clock_skew);
            let disk = SimDisk::new(nc.disk, disk_seed, trace.clone());

            nodes.insert(
                nc.id,
                ClusterNode {
                    id: nc.id,
                    disk,
                    clock: node_clock,
                    member_incarnation: nc.initial_incarnation,
                    raft_id: nc.initial_raft_id,
                    owner_generation: 1,
                    running: true,
                    disk_stalled_until: None,
                    apply_delay: nc.apply_delay,
                    sched_rng: sched_seed.rng(),
                    rng: node_seed.rng(),
                    issued: 0,
                    next_timer: 0,
                },
            );
        }

        let net = SimNet::new(config.net, seed, clock.clone(), trace.clone());
        Cluster {
            seed,
            clock,
            trace,
            suite_rng: seed.fork("cluster-suite").rng(),
            nodes,
            next_raft_id: max_raft_id.saturating_add(1),
            net,
            history: History::with_seed(seed),
            agenda: BTreeMap::new(),
            held_completions: BTreeMap::new(),
            jitter_ns: config.completion_jitter_ns,
        }
    }

    pub fn seed(&self) -> Seed {
        self.seed
    }

    /// The cluster-wide virtual reference clock.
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

    /// Suite-level seeded RNG stream (independent of per-node streams).
    pub fn rng(&mut self) -> &mut SimRng {
        &mut self.suite_rng
    }

    pub fn history(&self) -> &History {
        &self.history
    }

    pub fn history_mut(&mut self) -> &mut History {
        &mut self.history
    }

    /// Runs `check_durable` and `check_linearizable` over the cluster's recorded [`History`], shrinking any violation
    /// deterministically.
    pub fn check_history<M: Model>(&self, model: &M) -> Result<(), String> {
        if let Err(cex) = check_durable(&self.history) {
            let shrunk = cex.shrink(check_durable);
            return Err(format!("durability check failed:\n{shrunk}"));
        }
        if let Err(cex) = check_linearizable(&self.history, model) {
            let shrunk = cex.shrink(|h| check_linearizable(h, model));
            return Err(format!("linearizability check failed:\n{shrunk}"));
        }
        Ok(())
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn node_ids(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.nodes.keys().copied()
    }

    pub fn node(&self, id: NodeId) -> &ClusterNode {
        self.nodes
            .get(&id)
            .unwrap_or_else(|| panic!("unknown cluster node {id}"))
    }

    pub fn node_mut(&mut self, id: NodeId) -> &mut ClusterNode {
        self.nodes
            .get_mut(&id)
            .unwrap_or_else(|| panic!("unknown cluster node {id}"))
    }

    /// Builds a [`CompletionId`] stamped with `node`'s current durable `member_incarnation` and ephemeral
    /// `owner_generation`.
    pub fn completion_id(&self, node: NodeId, group: u64, seq: u64, op: u64) -> CompletionId {
        let n = self.node(node);
        CompletionId {
            incarnation: n.member_incarnation,
            group,
            generation: n.owner_generation,
            seq,
            op,
        }
    }

    /// Whether `id` is stale for `node` (`node` is currently crashed, or `id`'s durable `member_incarnation` or
    /// ephemeral `owner_generation` no longer matches `node`'s current identity).
    pub fn is_completion_stale(&self, node: NodeId, id: CompletionId) -> bool {
        let n = self.node(node);
        !n.running || id.incarnation != n.member_incarnation || id.generation != n.owner_generation
    }

    fn schedule_for(&mut self, node: NodeId, due: Mono, item: AgendaItem<R>) {
        let n = self.node_mut(node);
        let tie = n.sched_rng.next_u64();
        n.issued += 1;
        let seq = n.issued;
        self.agenda.insert((due, tie, node, seq), item);
    }

    fn submit_kind(
        &mut self,
        node: NodeId,
        kind: CompletionKind,
        delay: Duration,
        id: CompletionId,
        result: R,
    ) {
        let now = self.now_mono();
        let jitter_ns = self.jitter_ns;
        let (running, jitter, extra_delay, stall_until) = {
            let n = self.node_mut(node);
            let j = if jitter_ns > 0 {
                n.sched_rng.between(0, jitter_ns)
            } else {
                0
            };
            let extra = match kind {
                CompletionKind::Apply => n.apply_delay,
                CompletionKind::Disk | CompletionKind::Other => Duration::ZERO,
            };
            let stall = match kind {
                CompletionKind::Disk => n.disk_stalled_until,
                CompletionKind::Apply | CompletionKind::Other => None,
            };
            (n.running, j, extra, stall)
        };
        let original_due = now
            .plus(delay)
            .plus(extra_delay)
            .plus(Duration::from_nanos(jitter));
        let due = if let Some(until) = stall_until
            && original_due < until
        {
            until.plus(Duration::from_nanos(jitter))
        } else {
            original_due
        };
        self.trace.event(
            "cluster",
            format_args!(
                "submit node={node} kind={kind:?} id={id:?} due={}",
                due.as_nanos()
            ),
        );
        let completion = Completion { id, result };
        if running {
            self.schedule_for(
                node,
                due,
                AgendaItem::Completion {
                    node,
                    kind,
                    original_due,
                    completion,
                },
            );
        } else {
            self.held_completions
                .entry(node)
                .or_default()
                .push(HeldCompletion {
                    original_due,
                    due,
                    kind,
                    completion,
                });
        }
    }

    /// Submits a generic asynchronous completion for `node`.
    pub fn submit(&mut self, node: NodeId, id: CompletionId, result: R) {
        self.submit_after(node, Duration::ZERO, id, result);
    }

    /// Submits a generic asynchronous completion for `node` with base `delay`.
    pub fn submit_after(&mut self, node: NodeId, delay: Duration, id: CompletionId, result: R) {
        self.submit_kind(node, CompletionKind::Other, delay, id, result);
    }

    /// Submits a disk completion for `node` (subject to [`Cluster::stall_disk`]).
    pub fn submit_disk(&mut self, node: NodeId, id: CompletionId, result: R) {
        self.submit_disk_after(node, Duration::ZERO, id, result);
    }

    /// Submits a disk completion for `node` with base `delay` (subject to [`Cluster::stall_disk`]).
    pub fn submit_disk_after(
        &mut self,
        node: NodeId,
        delay: Duration,
        id: CompletionId,
        result: R,
    ) {
        self.submit_kind(node, CompletionKind::Disk, delay, id, result);
    }

    /// Submits an apply completion for `node` (subject to [`Cluster::set_apply_delay`]).
    pub fn submit_apply(&mut self, node: NodeId, id: CompletionId, result: R) {
        self.submit_apply_after(node, Duration::ZERO, id, result);
    }

    /// Submits an apply completion for `node` with base `delay` (subject to [`Cluster::set_apply_delay`]).
    pub fn submit_apply_after(
        &mut self,
        node: NodeId,
        delay: Duration,
        id: CompletionId,
        result: R,
    ) {
        self.submit_kind(node, CompletionKind::Apply, delay, id, result);
    }

    /// Sets a timer on `node` for `after` in **`node`'s own local monotonic clock**.
    pub fn set_timer(&mut self, node: NodeId, after: Duration) -> TimerId {
        let (timer, local_due, due) = {
            let n = self.node_mut(node);
            n.next_timer += 1;
            let timer = TimerId(n.next_timer);
            let local_due = n.clock.now_mono().plus(after);
            let due = n.clock.cluster_due_for_local(local_due);
            (timer, local_due, due)
        };
        self.trace.event(
            "cluster",
            format_args!(
                "timer node={node} id={} due={}",
                timer.raw(),
                due.as_nanos()
            ),
        );
        self.schedule_for(
            node,
            due,
            AgendaItem::Timer {
                node,
                timer,
                local_due,
            },
        );
        timer
    }

    /// Updates `node`'s monotonic/wall clock drift and reschedules any pending timers of `node` so each fires at its
    /// originally requested local monotonic deadline.
    pub fn set_clock_drift(&mut self, node: NodeId, drift_ppm: i32) {
        self.node(node).clock.set_drift(drift_ppm);
        let to_move: Vec<(Mono, u64, NodeId, u64)> = self
            .agenda
            .iter()
            .filter_map(|(k, item)| match item {
                AgendaItem::Timer { node: n, .. } if *n == node => Some(*k),
                _ => None,
            })
            .collect();
        let rescheduled = to_move.len();
        for key in to_move {
            if let Some(AgendaItem::Timer {
                node: n,
                timer,
                local_due,
            }) = self.agenda.remove(&key)
            {
                let new_due = self.node(n).clock.cluster_due_for_local(local_due);
                self.agenda.insert(
                    (new_due, key.1, key.2, key.3),
                    AgendaItem::Timer {
                        node: n,
                        timer,
                        local_due,
                    },
                );
            }
        }
        self.trace.event(
            "cluster",
            format_args!("clock-drift node={node} drift_ppm={drift_ppm} rescheduled={rescheduled}"),
        );
    }

    /// Stalls `node`'s disk for `duration` of virtual time: no disk completion for `node` (including ones already in
    /// flight) will complete before `now_mono() + duration`. All other nodes continue undisturbed.
    pub fn stall_disk(&mut self, node: NodeId, duration: Duration) {
        let until = self.now_mono().plus(duration);
        let prev = self.node(node).disk_stalled_until;
        let target = prev.map_or(until, |p| p.max(until));
        self.node_mut(node).disk_stalled_until = Some(target);

        // Postpone any in-flight disk completions for `node` due before `target`.
        let to_move: Vec<(Mono, u64, NodeId, u64)> = self
            .agenda
            .iter()
            .filter_map(|(k, item)| match item {
                AgendaItem::Completion {
                    node: n,
                    kind: CompletionKind::Disk,
                    ..
                } if *n == node && k.0 < target => Some(*k),
                _ => None,
            })
            .collect();
        let mut moved = to_move.len();
        let jitter_ns = self.jitter_ns;
        for key in to_move {
            if let Some(item) = self.agenda.remove(&key) {
                let jitter = if jitter_ns > 0 {
                    self.node_mut(node).sched_rng.between(0, jitter_ns)
                } else {
                    0
                };
                let new_due = target.plus(Duration::from_nanos(jitter));
                self.schedule_for(node, new_due, item);
            }
        }
        if let Some(held) = self.held_completions.get_mut(&node) {
            let mut held_moved = 0usize;
            for h in held.iter_mut() {
                if h.kind == CompletionKind::Disk && h.due < target {
                    h.due = target;
                    held_moved += 1;
                }
            }
            moved += held_moved;
        }
        self.trace.event(
            "cluster",
            format_args!(
                "stall-disk node={node} until={} postponed={moved}",
                target.as_nanos()
            ),
        );
    }

    /// Clears a disk stall on `node`, allowing stalled disk completions to resume at their original due time (or
    /// promptly if their original due time already passed), without firing un-stalled future completions early.
    pub fn unstall_disk(&mut self, node: NodeId) {
        self.node_mut(node).disk_stalled_until = None;
        let now = self.now_mono();
        let to_release: Vec<(Mono, u64, NodeId, u64)> = self
            .agenda
            .iter()
            .filter_map(|(k, item)| match item {
                AgendaItem::Completion {
                    node: n,
                    kind: CompletionKind::Disk,
                    original_due,
                    ..
                } if *n == node && k.0 > *original_due => Some(*k),
                _ => None,
            })
            .collect();
        let released = to_release.len();
        let jitter_ns = self.jitter_ns;
        for key in to_release {
            if let Some(item) = self.agenda.remove(&key) {
                let original_due = match &item {
                    AgendaItem::Completion { original_due, .. } => *original_due,
                    AgendaItem::Timer { .. } => unreachable!(),
                };
                let new_due = if original_due <= now {
                    let jitter = if jitter_ns > 0 {
                        self.node_mut(node).sched_rng.between(0, jitter_ns)
                    } else {
                        0
                    };
                    now.plus(Duration::from_nanos(jitter))
                } else {
                    original_due
                };
                self.schedule_for(node, new_due, item);
            }
        }
        if let Some(held) = self.held_completions.get_mut(&node) {
            for h in held.iter_mut() {
                if h.kind == CompletionKind::Disk && h.due > h.original_due {
                    h.due = h.original_due;
                }
            }
        }
        self.trace.event(
            "cluster",
            format_args!("unstall-disk node={node} released={released}"),
        );
    }

    /// Sets an extra virtual latency added to apply completions on `node` (slow-apply fault).
    pub fn set_apply_delay(&mut self, node: NodeId, delay: Duration) {
        self.node_mut(node).apply_delay = delay;
        self.trace.event(
            "cluster",
            format_args!("slow-apply node={node} delay_ns={}", delay.as_nanos()),
        );
    }

    fn release_held_completions(&mut self, node: NodeId) {
        let Some(held) = self.held_completions.remove(&node) else {
            return;
        };
        let now = self.now_mono();
        let jitter_ns = self.jitter_ns;
        let stall_until = self.node(node).disk_stalled_until;
        for h in held {
            let mut due = if h.due < now {
                let jitter = if jitter_ns > 0 {
                    self.node_mut(node).sched_rng.between(0, jitter_ns)
                } else {
                    0
                };
                now.plus(Duration::from_nanos(jitter))
            } else {
                h.due
            };
            if h.kind == CompletionKind::Disk
                && let Some(until) = stall_until
                && due < until
            {
                let jitter = if jitter_ns > 0 {
                    self.node_mut(node).sched_rng.between(0, jitter_ns)
                } else {
                    0
                };
                due = until.plus(Duration::from_nanos(jitter));
            }
            self.schedule_for(
                node,
                due,
                AgendaItem::Completion {
                    node,
                    kind: h.kind,
                    original_due: h.original_due,
                    completion: h.completion,
                },
            );
        }
    }

    /// Power loss / crash of `node`: crashes its disk per `policy`, marks it not running, drops its volatile timers
    /// and holds its in-flight completions until restart (or disk wipe) so they are delivered after restart and
    /// identified as stale. Its durable `member_incarnation` and `raft_id` are preserved.
    pub fn crash_node(&mut self, node: NodeId, policy: CrashPolicy) {
        {
            let n = self.node_mut(node);
            n.disk.crash(policy);
            n.running = false;
        }
        let keys_for_node: Vec<(Mono, u64, NodeId, u64)> = self
            .agenda
            .iter()
            .filter_map(|(k, item)| match item {
                AgendaItem::Timer { node: n, .. } | AgendaItem::Completion { node: n, .. }
                    if *n == node =>
                {
                    Some(*k)
                }
                _ => None,
            })
            .collect();
        let mut timers_dropped = 0usize;
        for key in keys_for_node {
            if let Some(item) = self.agenda.remove(&key) {
                match item {
                    AgendaItem::Timer { .. } => timers_dropped += 1,
                    AgendaItem::Completion {
                        kind,
                        original_due,
                        completion,
                        ..
                    } => {
                        self.held_completions
                            .entry(node)
                            .or_default()
                            .push(HeldCompletion {
                                original_due,
                                due: key.0,
                                kind,
                                completion,
                            });
                    }
                }
            }
        }
        let ident = self.node(node).identity();
        self.trace.event(
            "cluster",
            format_args!(
                "crash node={node} policy={policy:?} incarnation={} raft_id={} owner_gen={} timers_dropped={timers_dropped}",
                ident.member_incarnation, ident.raft_id, ident.owner_generation
            ),
        );
    }

    /// Restarts a crashed `node`: increments ONLY its ephemeral `owner_generation`, preserving its durable
    /// `member_incarnation` and `raft_id`, and releases held pre-crash completions for delivery as stale.
    pub fn restart_node(&mut self, node: NodeId) -> NodeIdentity {
        let ident = {
            let n = self.node_mut(node);
            assert!(
                !n.running,
                "cannot restart node {node} that is already running"
            );
            n.running = true;
            n.owner_generation = n.owner_generation.saturating_add(1);
            n.identity()
        };
        self.release_held_completions(node);
        self.trace.event(
            "cluster",
            format_args!(
                "restart node={node} incarnation={} raft_id={} owner_gen={}",
                ident.member_incarnation, ident.raft_id, ident.owner_generation
            ),
        );
        ident
    }

    /// Crashes and immediately restarts `node`, returning its new [`NodeIdentity`] (same `member_incarnation` and
    /// `raft_id`, incremented `owner_generation`).
    pub fn crash_and_restart_node(&mut self, node: NodeId, policy: CrashPolicy) -> NodeIdentity {
        self.crash_node(node, policy);
        self.restart_node(node)
    }

    /// Wipes `node`'s disk and brings it back empty under a new durable `member_incarnation`, a new monotonically
    /// allocated `raft_id` and a new ephemeral `owner_generation`. Drops volatile timers of `node` and clears any disk
    /// stall on the old disk.
    pub fn wipe_disk(&mut self, node: NodeId) -> NodeIdentity {
        let new_raft_id = self.next_raft_id;
        self.next_raft_id = self.next_raft_id.saturating_add(1);
        let ident = {
            let n = self.node_mut(node);
            n.disk.replace_disk();
            n.member_incarnation = n.member_incarnation.saturating_add(1);
            n.raft_id = new_raft_id;
            n.owner_generation = n.owner_generation.saturating_add(1);
            n.disk_stalled_until = None;
            n.running = true;
            n.identity()
        };
        let before = self.agenda.len();
        self.agenda
            .retain(|_, item| !matches!(item, AgendaItem::Timer { node: n, .. } if *n == node));
        let timers_dropped = before - self.agenda.len();
        self.release_held_completions(node);
        self.trace.event(
            "cluster",
            format_args!(
                "wipe node={node} incarnation={} raft_id={} owner_gen={} timers_dropped={timers_dropped}",
                ident.member_incarnation, ident.raft_id, ident.owner_generation
            ),
        );
        ident
    }

    /// Number of pending agenda items plus network messages in flight.
    pub fn pending_events(&self) -> usize {
        self.agenda.len() + self.net.in_flight()
    }

    /// Advances the cluster clock to the next pending deliverable event and delivers it, or returns `None` when
    /// quiescent. Messages addressed to a crashed node are dropped; timers whose node slowed its clock dynamically
    /// are rescheduled to their local deadline without firing early.
    pub fn next_event(&mut self) -> Option<ClusterEvent<R>> {
        loop {
            let agenda_due = self.agenda.first_key_value().map(|(k, _)| k.0);
            let net_due = self.net.next_due();
            let take_agenda = match (agenda_due, net_due) {
                (None, None) => return None,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (Some(a), Some(n)) => a <= n,
            };
            if take_agenda {
                let (key, item) = self.agenda.pop_first()?;
                let due = key.0;
                self.clock.advance_to(due.max(self.now_mono()));
                match item {
                    AgendaItem::Completion {
                        node, completion, ..
                    } => {
                        let stale = self.is_completion_stale(node, completion.id);
                        self.trace.event(
                            "event",
                            format_args!(
                                "completion node={node} id={:?} stale={stale} result={:?}",
                                completion.id, completion.result
                            ),
                        );
                        return Some(ClusterEvent::Completion {
                            node,
                            completion,
                            stale,
                        });
                    }
                    AgendaItem::Timer {
                        node,
                        timer,
                        local_due,
                    } => {
                        if self.node(node).clock.now_mono() < local_due {
                            let new_due = self.node(node).clock.cluster_due_for_local(local_due);
                            self.agenda.insert(
                                (new_due, key.1, key.2, key.3),
                                AgendaItem::Timer {
                                    node,
                                    timer,
                                    local_due,
                                },
                            );
                            continue;
                        }
                        self.trace.event(
                            "event",
                            format_args!("timer node={node} id={}", timer.raw()),
                        );
                        return Some(ClusterEvent::Timer { node, timer });
                    }
                }
            } else {
                let due = net_due?;
                self.clock.advance_to(due.max(self.now_mono()));
                let delivery = self.net.pop_next()?;
                if self.nodes.get(&delivery.to).is_some_and(|n| !n.running) {
                    self.trace.event(
                        "cluster",
                        format_args!(
                            "drop-down {}->{} len={}",
                            delivery.from,
                            delivery.to,
                            delivery.payload.len()
                        ),
                    );
                    continue;
                }
                self.trace.event(
                    "event",
                    format_args!(
                        "message {}->{} len={}",
                        delivery.from,
                        delivery.to,
                        delivery.payload.len()
                    ),
                );
                return Some(ClusterEvent::Message(delivery));
            }
        }
    }
}

/// A named, seed-driven cluster simulation suite. Register its name in `docs/obligations/suites.md` before citing it
/// as `sim` evidence.
pub struct ClusterSuite<R> {
    name: &'static str,
    config: ClusterConfig,
    body: fn(&mut Cluster<R>) -> Result<(), String>,
}

impl<R> ClusterSuite<R> {
    pub fn new(name: &'static str, body: fn(&mut Cluster<R>) -> Result<(), String>) -> Self {
        assert!(
            valid_suite_name(name),
            "`{name}` is not a suite name: lowercase letters, digits and `-` only"
        );
        ClusterSuite {
            name,
            config: ClusterConfig::default(),
            body,
        }
    }

    pub fn with_config(mut self, config: ClusterConfig) -> Self {
        self.config = config;
        self
    }

    pub fn name(&self) -> &'static str {
        self.name
    }
}

/// Runs `suite` once with `seed`, printing the repro line (`SP_SIM_SEED`, `SP_SIM_SUITE`, `SP_BUILD_DIGEST`) to
/// standard error on failure.
pub fn run<R: Debug>(seed: u64, suite: &ClusterSuite<R>) -> Outcome {
    run_reporting(seed, suite, &mut |report| eprintln!("{report}"))
}

/// [`run`] with the failure report handed to `sink` instead of standard error.
pub fn run_reporting<R: Debug>(
    seed: u64,
    suite: &ClusterSuite<R>,
    sink: &mut dyn FnMut(&str),
) -> Outcome {
    let config = suite.config.clone();
    let built = panic::catch_unwind(AssertUnwindSafe(|| Cluster::new(Seed(seed), config)));
    let (failure, trace) = match built {
        Err(payload) => (
            Some(format!(
                "panicked while building the cluster: {}",
                panic_text(payload.as_ref())
            )),
            Vec::new(),
        ),
        Ok(mut cluster) => {
            let body = suite.body;
            let result = panic::catch_unwind(AssertUnwindSafe(|| body(&mut cluster)));
            let failure = match result {
                Ok(Ok(())) => None,
                Ok(Err(message)) => Some(message),
                Err(payload) => Some(format!("panicked: {}", panic_text(payload.as_ref()))),
            };
            (failure, cluster.trace.bytes())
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

/// Runs `suite` with `seed`, then validates the cluster's recorded [`History`] with [`check_durable`] and
/// [`check_linearizable`] against `model` (shrinking any counterexample). Failures print `SP_SIM_SEED`,
/// `SP_SIM_SUITE` and `SP_BUILD_DIGEST`.
pub fn run_with_history<R: Debug, M: Model>(
    seed: u64,
    suite: &ClusterSuite<R>,
    model: &M,
) -> Outcome {
    run_with_history_reporting(seed, suite, model, &mut |report| eprintln!("{report}"))
}

/// [`run_with_history`] with the failure report handed to `sink`.
pub fn run_with_history_reporting<R: Debug, M: Model>(
    seed: u64,
    suite: &ClusterSuite<R>,
    model: &M,
    sink: &mut dyn FnMut(&str),
) -> Outcome {
    let config = suite.config.clone();
    let built = panic::catch_unwind(AssertUnwindSafe(|| Cluster::new(Seed(seed), config)));
    let (failure, trace) = match built {
        Err(payload) => (
            Some(format!(
                "panicked while building the cluster: {}",
                panic_text(payload.as_ref())
            )),
            Vec::new(),
        ),
        Ok(mut cluster) => {
            let body = suite.body;
            let result = panic::catch_unwind(AssertUnwindSafe(|| body(&mut cluster)));
            let failure = match result {
                Ok(Ok(())) => {
                    match panic::catch_unwind(AssertUnwindSafe(|| cluster.check_history(model))) {
                        Ok(Ok(())) => None,
                        Ok(Err(message)) => Some(message),
                        Err(payload) => Some(format!(
                            "panicked while checking history: {}",
                            panic_text(payload.as_ref())
                        )),
                    }
                }
                Ok(Err(message)) => Some(message),
                Err(payload) => Some(format!("panicked: {}", panic_text(payload.as_ref()))),
            };
            (failure, cluster.trace.bytes())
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

/// Runs `suite` twice with `seed` and asserts both succeed and produce byte-for-byte identical cluster traces.
pub fn check_deterministic<R: Debug>(suite: &ClusterSuite<R>, seed: u64) -> Result<(), String> {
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
            "simulation failed: the same seed produced different cluster traces (first difference at byte {at} of {} and {})\nrepro: {line}{note}",
            first.trace.len(),
            second.trace.len()
        ));
    }
    Ok(())
}

/// Runs `suite` over `seeds`, or over the seed selected by `replay`.
pub fn campaign_over<R: Debug>(
    suite: &ClusterSuite<R>,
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

/// [`campaign_over`] using `SP_SIM_SEED` and `SP_SIM_SUITE` from the environment.
pub fn campaign<R: Debug>(suite: &ClusterSuite<R>, seeds: Range<u64>) -> Result<u64, String> {
    campaign_over(suite, seeds, &Replay::from_env())
}

/// Runs [`campaign`] and panics with the repro report on the first failure.
pub fn assert_campaign<R: Debug>(suite: &ClusterSuite<R>, seeds: Range<u64>) -> u64 {
    campaign(suite, seeds).unwrap_or_else(|report| panic!("{report}"))
}

/// Evidence campaign for a registered `sim` cluster suite (respects `SP_SIM_CAMPAIGN`, ignores `SP_SIM_SEED` and
/// `SP_SIM_SUITE`, records `SP_SIM_EVIDENCE` for the phase gate).
pub fn evidence<R: Debug>(suite: &ClusterSuite<R>, seeds: Range<u64>) -> u64 {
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

/// Runs `suite` with history checking over `seeds`, or over the seed selected by `replay`.
pub fn campaign_with_history_over<R: Debug, M: Model>(
    suite: &ClusterSuite<R>,
    model: &M,
    seeds: Range<u64>,
    replay: &Replay,
) -> Result<u64, String> {
    let digest = build_digest();
    let mut runs = 0;
    for seed in replay.seeds(suite.name, seeds) {
        let outcome = run_with_history(seed, suite, model);
        runs += 1;
        if let Some(report) = outcome.failure_report(&digest) {
            return Err(report);
        }
    }
    Ok(runs)
}

/// [`campaign_with_history_over`] using `SP_SIM_SEED` and `SP_SIM_SUITE` from the environment.
pub fn campaign_with_history<R: Debug, M: Model>(
    suite: &ClusterSuite<R>,
    model: &M,
    seeds: Range<u64>,
) -> Result<u64, String> {
    campaign_with_history_over(suite, model, seeds, &Replay::from_env())
}

/// Evidence campaign that also runs [`check_durable`] and [`check_linearizable`] against `model` on every seed.
pub fn evidence_with_history<R: Debug, M: Model>(
    suite: &ClusterSuite<R>,
    model: &M,
    seeds: Range<u64>,
) -> u64 {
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
    let digest = build_digest();
    let mut runs = 0u64;
    for seed in first..end {
        let outcome = run_with_history(seed, suite, model);
        runs += 1;
        if let Some(report) = outcome.failure_report(&digest) {
            panic!("{report}");
        }
    }
    crate::harness::record_evidence(suite.name, runs, first, end, &digest)
        .unwrap_or_else(|e| panic!("cannot record the evidence of suite {}: {e}", suite.name));
    runs
}
