//! The deterministic election seam (PR-1 patch P2) and the audited construction of a raft node.
//!
//! raft-rs draws its randomized election timeout in exactly one place, `Raft::reset_randomized_election_timeout`. The
//! pinned crate (`third_party/raft-rs`) hands that draw to a [`TimeoutSource`] injected at construction, so a
//! simulation seeds it from [`sp_sim::Rng`] ([`RngTimeouts`]) and replays a run, and no wrapper has to re-set the
//! timeout after the library has already drawn one. [`SeamedNode`] is the one way this crate builds a node: it refuses
//! a configuration outside the audited profile ([`validate_profile`]) and always injects the source.

use std::fmt;
use std::sync::{Arc, Mutex};

use raft::{Config, RawNode, ReadOnlyOption, Storage};
pub use raft::{DefaultTimeoutSource, TimeoutSource};
use sp_sim::Rng;

/// Upper bound of `max_inflight_msgs` the profile accepts (a placeholder of the audit; Task 2.11 sets the product value
/// from measurements and keeps it bounded).
pub const MAX_INFLIGHT_MSGS_LIMIT: usize = 4096;

/// Upper bound of `max_committed_size_per_ready` the profile accepts: 64 MiB (a placeholder of the audit).
pub const MAX_COMMITTED_SIZE_PER_READY_LIMIT: u64 = 64 * 1024 * 1024;

/// A [`TimeoutSource`] that draws from an [`Rng`]: uniform in `min..max`, one `Rng` draw per call.
#[derive(Debug, Clone)]
pub struct RngTimeouts<R> {
    rng: R,
}

impl<R: Rng + Send> RngTimeouts<R> {
    pub fn new(rng: R) -> RngTimeouts<R> {
        RngTimeouts { rng }
    }
}

impl<R: Rng + Send> TimeoutSource for RngTimeouts<R> {
    fn next(&mut self, _node: u64, _group: u64, _term: u64, min: usize, max: usize) -> usize {
        assert!(min < max, "empty election timeout range {min}..{max}");
        min + self.rng.below((max - min) as u64) as usize
    }
}

/// One call of the library to its [`TimeoutSource`], as made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draw {
    pub node: u64,
    pub group: u64,
    pub term: u64,
    pub min: usize,
    pub max: usize,
    pub value: usize,
}

/// A shared, ordered log of [`Draw`]s.
#[derive(Debug, Clone, Default)]
pub struct DrawLog {
    draws: Arc<Mutex<Vec<Draw>>>,
}

impl DrawLog {
    pub fn new() -> DrawLog {
        DrawLog::default()
    }

    /// Every draw so far, in order.
    pub fn all(&self) -> Vec<Draw> {
        self.draws.lock().expect("draw log poisoned").clone()
    }

    /// The number of draws so far.
    pub fn len(&self) -> usize {
        self.draws.lock().expect("draw log poisoned").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes and returns every draw so far.
    pub fn take(&self) -> Vec<Draw> {
        std::mem::take(&mut *self.draws.lock().expect("draw log poisoned"))
    }

    fn push(&self, draw: Draw) {
        self.draws.lock().expect("draw log poisoned").push(draw);
    }
}

/// A [`TimeoutSource`] that records each call of the library, then answers with its inner source.
#[derive(Debug, Clone)]
pub struct Recording<S> {
    inner: S,
    log: DrawLog,
}

impl<S: TimeoutSource> Recording<S> {
    pub fn new(inner: S, log: DrawLog) -> Recording<S> {
        Recording { inner, log }
    }
}

impl<S: TimeoutSource> TimeoutSource for Recording<S> {
    fn next(&mut self, node: u64, group: u64, term: u64, min: usize, max: usize) -> usize {
        let value = self.inner.next(node, group, term, min, max);
        self.log.push(Draw {
            node,
            group,
            term,
            min,
            max,
            value,
        });
        value
    }
}

/// Why a configuration is outside the audited profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileRefusal {
    /// `ReadOnlyOption::LeaseBased` depends on clocks; reads use `Safe`.
    LeaseBasedRead,
    /// Entries would be applied before they are persisted (`max_apply_unpersisted_log_limit` above 0).
    ApplyBeforePersist(u64),
    PreVoteOff,
    CheckQuorumOff,
    /// `skip_bcast_commit` delays followers learning a commit; the profile keeps it off.
    SkipBcastCommit,
    /// `max_inflight_msgs` is 0 or above [`MAX_INFLIGHT_MSGS_LIMIT`].
    InflightUnbounded(usize),
    /// `max_committed_size_per_ready` is 0 or above [`MAX_COMMITTED_SIZE_PER_READY_LIMIT`].
    CommittedPerReadyUnbounded(u64),
    /// A follower would forward proposals; calls go to the leader instead.
    ProposalForwardingOn,
}

impl fmt::Display for ProfileRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProfileRefusal::LeaseBasedRead => write!(f, "read_only_option LeaseBased is refused"),
            ProfileRefusal::ApplyBeforePersist(n) => {
                write!(f, "max_apply_unpersisted_log_limit {n} must be 0")
            }
            ProfileRefusal::PreVoteOff => write!(f, "pre_vote must be on"),
            ProfileRefusal::CheckQuorumOff => write!(f, "check_quorum must be on"),
            ProfileRefusal::SkipBcastCommit => write!(f, "skip_bcast_commit must be off"),
            ProfileRefusal::InflightUnbounded(n) => write!(
                f,
                "max_inflight_msgs {n} must be in 1..={MAX_INFLIGHT_MSGS_LIMIT}"
            ),
            ProfileRefusal::CommittedPerReadyUnbounded(n) => write!(
                f,
                "max_committed_size_per_ready {n} must be in 1..={MAX_COMMITTED_SIZE_PER_READY_LIMIT}"
            ),
            ProfileRefusal::ProposalForwardingOn => {
                write!(f, "disable_proposal_forwarding must be on")
            }
        }
    }
}

impl std::error::Error for ProfileRefusal {}

/// Checks `config` against the profile the audit (`docs/support/raft-audit.md`) established, first refusal first.
pub fn validate_profile(config: &Config) -> Result<(), ProfileRefusal> {
    if config.read_only_option != ReadOnlyOption::Safe {
        return Err(ProfileRefusal::LeaseBasedRead);
    }
    if config.max_apply_unpersisted_log_limit != 0 {
        return Err(ProfileRefusal::ApplyBeforePersist(
            config.max_apply_unpersisted_log_limit,
        ));
    }
    if !config.pre_vote {
        return Err(ProfileRefusal::PreVoteOff);
    }
    if !config.check_quorum {
        return Err(ProfileRefusal::CheckQuorumOff);
    }
    if config.skip_bcast_commit {
        return Err(ProfileRefusal::SkipBcastCommit);
    }
    if config.max_inflight_msgs == 0 || config.max_inflight_msgs > MAX_INFLIGHT_MSGS_LIMIT {
        return Err(ProfileRefusal::InflightUnbounded(config.max_inflight_msgs));
    }
    if config.max_committed_size_per_ready == 0
        || config.max_committed_size_per_ready > MAX_COMMITTED_SIZE_PER_READY_LIMIT
    {
        return Err(ProfileRefusal::CommittedPerReadyUnbounded(
            config.max_committed_size_per_ready,
        ));
    }
    if !config.disable_proposal_forwarding {
        return Err(ProfileRefusal::ProposalForwardingOn);
    }
    Ok(())
}

/// Why a [`SeamedNode`] could not be built.
#[derive(Debug)]
pub enum SeamError {
    Profile(ProfileRefusal),
    Raft(raft::Error),
}

impl fmt::Display for SeamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SeamError::Profile(p) => write!(f, "configuration outside the audited profile: {p}"),
            SeamError::Raft(e) => write!(f, "raft refused the node: {e}"),
        }
    }
}

impl std::error::Error for SeamError {}

/// A raft node built with an injected election-timeout source and a configuration inside the audited profile.
pub struct SeamedNode<S: Storage> {
    node: RawNode<S>,
    group: u64,
}

impl<S: Storage> SeamedNode<S> {
    /// Builds the node of `group`. The library calls `source` for its first timeout while it is built (it becomes a
    /// follower), and again at every later reset.
    pub fn new(
        config: &Config,
        store: S,
        group: u64,
        source: Box<dyn TimeoutSource>,
    ) -> Result<SeamedNode<S>, SeamError> {
        validate_profile(config).map_err(SeamError::Profile)?;
        let logger = slog::Logger::root(slog::Discard, slog::o!());
        let node = RawNode::with_timeout_source(config, store, &logger, group, source)
            .map_err(SeamError::Raft)?;
        Ok(SeamedNode { node, group })
    }

    pub fn group(&self) -> u64 {
        self.group
    }

    pub fn raw(&self) -> &RawNode<S> {
        &self.node
    }

    pub fn raw_mut(&mut self) -> &mut RawNode<S> {
        &mut self.node
    }

    pub fn into_raw(self) -> RawNode<S> {
        self.node
    }
}
