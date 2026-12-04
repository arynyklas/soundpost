// Soundpost patch P2 (third_party/raft-rs/PATCHES.md): the election-timeout draw is injected.
//
// Upstream draws the randomized election timeout from the thread-local `rand` generator inside
// `Raft::reset_randomized_election_timeout`. That is the only use of randomness in the library and it cannot be
// seeded, so a simulation could not replay a run. This module replaces it with a trait object that `Raft` calls at the
// same single place; the hidden `rand` call and the `rand` dependency are gone.

/// The source of randomized election timeouts, called once per `Raft::reset_randomized_election_timeout`.
///
/// `next` returns a value in `min..max` (the half-open range `[min_election_tick, max_election_tick)`); a value
/// outside it is a contract violation and panics at the call site, as `set_randomized_election_timeout` already
/// does. The arguments name the draw: the node, the group (opaque to raft: it is the value given at construction),
/// the term the node is resetting to, and the range.
pub trait TimeoutSource: Send {
    /// Draws the next timeout for `node` of `group` at `term`, in `min..max`.
    fn next(&mut self, node: u64, group: u64, term: u64, min: usize, max: usize) -> usize;
}

/// A deterministic source for `Raft::new` and `RawNode::new`, which keep their upstream signatures so that the
/// upstream test suites run unchanged: a splitmix64 stream seeded by the node id. Production and simulation inject
/// their own source with `Raft::with_timeout_source`; this one is not a security or fairness mechanism.
#[derive(Debug, Clone)]
pub struct DefaultTimeoutSource {
    state: u64,
}

impl DefaultTimeoutSource {
    /// A source whose stream is determined by `seed`.
    pub fn new(seed: u64) -> Self {
        DefaultTimeoutSource { state: seed }
    }
}

impl TimeoutSource for DefaultTimeoutSource {
    fn next(&mut self, _node: u64, _group: u64, _term: u64, min: usize, max: usize) -> usize {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        min + (z % (max - min) as u64) as usize
    }
}
