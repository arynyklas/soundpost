//! The simulated network: per-link drop, duplicate, reorder, delay and partition, all from a seeded stream.
//!
//! Messages are byte strings between numbered nodes. A message sent on a cut link is dropped, and so is one that is
//! in flight when its link is cut. Messages that are due at the same instant arrive in send order, so a link with a
//! fixed delay and no faults is FIFO; jitter and the reorder fault are what reorder.

use std::collections::{BTreeMap, BTreeSet};

use crate::clock::{Clock, Mono, SimClock};
use crate::rng::{Rng, SimRng};
use crate::seed::Seed;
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

    /// Cuts the directed link `from -> to`; the reverse direction is untouched (an asymmetric partition).
    pub fn cut(&mut self, from: NodeId, to: NodeId) {
        self.cut.insert((from, to));
        self.trace.event("net", format_args!("cut {from}->{to}"));
    }

    /// Restores the directed link `from -> to`.
    pub fn heal(&mut self, from: NodeId, to: NodeId) {
        self.cut.remove(&(from, to));
        self.trace.event("net", format_args!("heal {from}->{to}"));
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
            format_args!("send {from}->{to} len={}", payload.len()),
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

    /// The due time of the next message that will arrive. Messages in flight on a link that is now cut are dropped
    /// here.
    pub fn next_due(&mut self) -> Option<Mono> {
        while let Some((key, delivery)) = self.queue.first_key_value() {
            if self.cut.contains(&(delivery.from, delivery.to)) {
                let (from, to) = (delivery.from, delivery.to);
                let key = *key;
                self.queue.remove(&key);
                self.trace
                    .event("net", format_args!("drop in-flight {from}->{to}"));
                continue;
            }
            return Some(delivery.due);
        }
        None
    }

    /// The next message in delivery order. The caller moves the clock to `due` before handing it to its node.
    pub fn pop_next(&mut self) -> Option<Delivery> {
        self.next_due()?;
        let (_, delivery) = self.queue.pop_first()?;
        self.trace.event(
            "net",
            format_args!(
                "deliver {}->{} len={} due={}",
                delivery.from,
                delivery.to,
                delivery.payload.len(),
                delivery.due.as_nanos()
            ),
        );
        Some(delivery)
    }

    /// Messages in flight.
    pub fn in_flight(&self) -> usize {
        self.queue.len()
    }
}
