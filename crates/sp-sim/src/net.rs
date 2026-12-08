//! The simulated network: per-link drop, duplicate, reorder, delay and partition, all from a seeded stream.
//!
//! Messages are byte strings between numbered nodes. A message sent on a cut link is dropped, and so is one that is
//! in flight when its link is cut. Messages that are due at the same instant arrive in send order, so a link with a
//! fixed delay and no faults is FIFO; jitter and the reorder fault are what reorder.

use std::collections::{BTreeMap, BTreeSet};

use crate::clock::{Clock, Mono, SimClock};
use crate::rng::{Rng, SimRng};
use crate::seed::{Seed, fnv1a};
use crate::trace::Trace;

/// A node of the simulated network.
pub type NodeId = u32;

/// Fault and delay parameters of a link. Probabilities are per million messages.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetConfig {
    /// A message is lost.
    pub drop_ppm: u32,
    /// A message arrives twice (two independent delays).
    pub duplicate_ppm: u32,
    /// The least time a message spends in flight.
    pub min_delay_ns: u64,
    /// Extra random delay, uniform in `0..=jitter_ns`.
    pub jitter_ns: u64,
    /// A message is held back by a further `reorder_delay_ns`, letting later messages overtake it.
    pub reorder_ppm: u32,
    pub reorder_delay_ns: u64,
}

/// A message arriving at its destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub from: NodeId,
    pub to: NodeId,
    pub payload: Vec<u8>,
    pub sent_at: Mono,
    pub due: Mono,
}

#[derive(Debug)]
pub struct SimNet {
    clock: SimClock,
    trace: Trace,
    rng: SimRng,
    default: NetConfig,
    links: BTreeMap<(NodeId, NodeId), NetConfig>,
    cut: BTreeSet<(NodeId, NodeId)>,
    /// In flight, by `(due, send sequence)`.
    queue: BTreeMap<(Mono, u64), Delivery>,
    sequence: u64,
}

impl SimNet {
    /// A network whose links all use `default`; its randomness is the stream `net` forked from `seed`.
    pub fn new(default: NetConfig, seed: Seed, clock: SimClock, trace: Trace) -> SimNet {
        SimNet {
            clock,
            trace,
            rng: seed.fork("net").rng(),
            default,
            links: BTreeMap::new(),
            cut: BTreeSet::new(),
            queue: BTreeMap::new(),
            sequence: 0,
        }
    }

    /// Overrides the parameters of the directed link `from -> to`.
    pub fn set_link(&mut self, from: NodeId, to: NodeId, config: NetConfig) {
        self.links.insert((from, to), config);
    }

    /// Cuts the directed link `from -> to`; the reverse direction is untouched (an asymmetric partition). What is
    /// in flight on the link is lost at once, even if the link is healed before it was due.
    pub fn cut(&mut self, from: NodeId, to: NodeId) {
        self.cut.insert((from, to));
        let before = self.queue.len();
        self.queue
            .retain(|_, delivery| !(delivery.from == from && delivery.to == to));
        self.trace.event(
            "net",
            format_args!(
                "cut {from}->{to} lost_in_flight={}",
                before - self.queue.len()
            ),
        );
    }

    /// Restores the directed link `from -> to`.
    pub fn heal(&mut self, from: NodeId, to: NodeId) {
        self.cut.remove(&(from, to));
        self.trace.event("net", format_args!("heal {from}->{to}"));
    }

    /// Whether the directed link `from -> to` is currently cut.
    pub fn is_cut(&self, from: NodeId, to: NodeId) -> bool {
        self.cut.contains(&(from, to))
    }

    /// Cuts every link between `node` and every other node in `peers`, in both directions.
    pub fn isolate(&mut self, node: NodeId, peers: &[NodeId]) {
        for &peer in peers {
            if peer != node {
                self.cut(node, peer);
                self.cut(peer, node);
            }
        }
    }

    /// Heals every link between `node` and every other node in `peers`, in both directions.
    pub fn heal_node(&mut self, node: NodeId, peers: &[NodeId]) {
        for &peer in peers {
            if peer != node {
                self.heal(node, peer);
                self.heal(peer, node);
            }
        }
    }

    /// Cuts every link between a node of `a` and a node of `b`, in both directions.
    pub fn partition(&mut self, a: &[NodeId], b: &[NodeId]) {
        for x in a {
            for y in b {
                self.cut(*x, *y);
                self.cut(*y, *x);
            }
        }
    }

    /// Restores every link.
    pub fn heal_all(&mut self) {
        self.cut.clear();
        self.trace.event("net", format_args!("heal all"));
    }

    /// Sends `payload` from `from` to `to` at the current time, subject to the link's faults.
    pub fn send(&mut self, from: NodeId, to: NodeId, payload: Vec<u8>) {
        let cfg = self.links.get(&(from, to)).unwrap_or(&self.default).clone();
        self.trace.event(
            "net",
            format_args!(
                "send {from}->{to} len={} hash={:016x}",
                payload.len(),
                fnv1a(&payload)
            ),
        );
        let lost = self.rng.chance_ppm(cfg.drop_ppm);
        let doubled = self.rng.chance_ppm(cfg.duplicate_ppm);
        if self.cut.contains(&(from, to)) {
            self.trace
                .event("net", format_args!("drop cut {from}->{to}"));
            return;
        }
        if lost {
            self.trace
                .event("net", format_args!("drop lost {from}->{to}"));
            return;
        }
        let copies = if doubled { 2 } else { 1 };
        if doubled {
            self.trace
                .event("net", format_args!("duplicate {from}->{to}"));
        }
        let sent_at = self.clock.now_mono();
        for _ in 0..copies {
            let mut delay = cfg.min_delay_ns;
            if cfg.jitter_ns > 0 {
                delay = delay.saturating_add(self.rng.between(0, cfg.jitter_ns));
            }
            if self.rng.chance_ppm(cfg.reorder_ppm) {
                delay = delay.saturating_add(cfg.reorder_delay_ns);
            }
            let due = Mono::from_nanos(sent_at.as_nanos().saturating_add(delay));
            self.sequence += 1;
            self.queue.insert(
                (due, self.sequence),
                Delivery {
                    from,
                    to,
                    payload: payload.clone(),
                    sent_at,
                    due,
                },
            );
        }
    }

    /// The due time of the next message that will arrive.
    pub fn next_due(&self) -> Option<Mono> {
        self.queue
            .first_key_value()
            .map(|(_, delivery)| delivery.due)
    }

    /// The next message in delivery order. The caller moves the clock to `due` before handing it to its node.
    pub fn pop_next(&mut self) -> Option<Delivery> {
        let (_, delivery) = self.queue.pop_first()?;
        self.trace.event(
            "net",
            format_args!(
                "deliver {}->{} len={} hash={:016x} due={}",
                delivery.from,
                delivery.to,
                delivery.payload.len(),
                fnv1a(&delivery.payload),
                delivery.due.as_nanos()
            ),
        );
        Some(delivery)
    }

    /// Messages in flight.
    pub fn in_flight(&self) -> usize {
        self.queue.len()
    }

    /// Iterates over messages currently in flight in delivery order.
    pub fn peek_in_flight(&self) -> impl Iterator<Item = &Delivery> {
        self.queue.values()
    }

    /// Removes and returns the earliest in-flight message matching `predicate`, recording its delivery in the trace.
    pub fn deliver_matching<F>(&mut self, mut predicate: F) -> Option<Delivery>
    where
        F: FnMut(&Delivery) -> bool,
    {
        let key = self
            .queue
            .iter()
            .find(|(_, d)| predicate(d))
            .map(|(k, _)| *k)?;
        let delivery = self.queue.remove(&key)?;
        self.trace.event(
            "net",
            format_args!(
                "deliver-matched {}->{} len={} hash={:016x} due={}",
                delivery.from,
                delivery.to,
                delivery.payload.len(),
                fnv1a(&delivery.payload),
                delivery.due.as_nanos()
            ),
        );
        Some(delivery)
    }

    /// Removes and drops the earliest in-flight message matching `predicate`.
    pub fn drop_matching<F>(&mut self, mut predicate: F) -> Option<Delivery>
    where
        F: FnMut(&Delivery) -> bool,
    {
        let key = self
            .queue
            .iter()
            .find(|(_, d)| predicate(d))
            .map(|(k, _)| *k)?;
        let delivery = self.queue.remove(&key)?;
        self.trace.event(
            "net",
            format_args!(
                "drop-matched {}->{} len={} hash={:016x}",
                delivery.from,
                delivery.to,
                delivery.payload.len(),
                fnv1a(&delivery.payload)
            ),
        );
        Some(delivery)
    }

    /// Duplicates the earliest in-flight message matching `predicate`, enqueuing a second copy.
    pub fn duplicate_matching<F>(&mut self, mut predicate: F) -> bool
    where
        F: FnMut(&Delivery) -> bool,
    {
        let Some(copy) = self.queue.values().find(|d| predicate(d)).cloned() else {
            return false;
        };
        self.sequence += 1;
        let due = copy.due;
        self.trace.event(
            "net",
            format_args!(
                "duplicate-matched {}->{} len={} hash={:016x}",
                copy.from,
                copy.to,
                copy.payload.len(),
                fnv1a(&copy.payload)
            ),
        );
        self.queue.insert((due, self.sequence), copy);
        true
    }
}
