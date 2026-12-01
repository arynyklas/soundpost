//! The deterministic election seam (PR-1 patch P2) and the audited construction of a raft node.
//!
//! raft-rs draws its randomized election timeout in exactly one place, `Raft::reset_randomized_election_timeout`. The
//! pinned crate (`third_party/raft-rs`) hands that draw to a [`TimeoutSource`] injected at construction, so a
//! simulation seeds it from [`sp_sim::Rng`] ([`RngTimeouts`]) and replays a run, and no wrapper has to re-set the
//! timeout after the library has already drawn one. [`SeamedNode`] is the one way this crate builds a node: it refuses
//! a configuration outside the audited profile ([`validate_profile`]) and always injects the source.

use std::fmt;
use std::sync::{Arc, Mutex};

use raft::eraftpb::{ConfChangeV2, ConfState, Message, Snapshot};
use raft::{
    Config, GetEntriesContext, LightReady, RawNode, ReadOnlyOption, Ready, SnapshotStatus,
    StateRole, Status, Storage,
};
pub use raft::{DefaultTimeoutSource, TimeoutSource};
use sp_sim::Rng;

/// Upper bound of `max_inflight_msgs` the profile accepts (a placeholder of the audit; Task 2.11 sets the product value
/// from measurements and keeps it bounded).
pub const MAX_INFLIGHT_MSGS_LIMIT: usize = 4096;

/// Upper bound of `max_committed_size_per_ready` the profile accepts: 64 MiB (a placeholder of the audit).
pub const MAX_COMMITTED_SIZE_PER_READY_LIMIT: u64 = 64 * 1024 * 1024;

/// Upper bound of `max_size_per_msg` the profile accepts: 16 MiB (a placeholder of the audit).
pub const MAX_SIZE_PER_MSG_LIMIT: u64 = 16 * 1024 * 1024;

/// Upper bound of `max_uncommitted_size` the profile accepts: 256 MiB (a placeholder of the audit).
pub const MAX_UNCOMMITTED_SIZE_LIMIT: u64 = 256 * 1024 * 1024;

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
    /// `batch_append` merges appends to a follower into one message; the profile keeps it off (plan 2, Task 2.1,
    /// configuration item 10).
    BatchAppend,
    /// `max_inflight_msgs` is 0 or above [`MAX_INFLIGHT_MSGS_LIMIT`].
    InflightUnbounded(usize),
    /// `max_committed_size_per_ready` is 0 or above [`MAX_COMMITTED_SIZE_PER_READY_LIMIT`].
    CommittedPerReadyUnbounded(u64),
    /// `max_size_per_msg` is 0 or above [`MAX_SIZE_PER_MSG_LIMIT`].
    MaxSizePerMsgUnbounded(u64),
    /// `max_uncommitted_size` is 0 or above [`MAX_UNCOMMITTED_SIZE_LIMIT`].
    MaxUncommittedSizeUnbounded(u64),
    /// `config.id` is 0 (which `raft-rs` rejects with a panic in `RawNode::new`).
    ZeroNodeId,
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
            ProfileRefusal::BatchAppend => write!(f, "batch_append must be off"),
            ProfileRefusal::InflightUnbounded(n) => write!(
                f,
                "max_inflight_msgs {n} must be in 1..={MAX_INFLIGHT_MSGS_LIMIT}"
            ),
            ProfileRefusal::CommittedPerReadyUnbounded(n) => write!(
                f,
                "max_committed_size_per_ready {n} must be in 1..={MAX_COMMITTED_SIZE_PER_READY_LIMIT}"
            ),
            ProfileRefusal::MaxSizePerMsgUnbounded(n) => write!(
                f,
                "max_size_per_msg {n} must be in 1..={MAX_SIZE_PER_MSG_LIMIT}"
            ),
            ProfileRefusal::MaxUncommittedSizeUnbounded(n) => write!(
                f,
                "max_uncommitted_size {n} must be in 1..={MAX_UNCOMMITTED_SIZE_LIMIT}"
            ),
            ProfileRefusal::ZeroNodeId => write!(f, "node id must be nonzero"),
            ProfileRefusal::ProposalForwardingOn => {
                write!(f, "disable_proposal_forwarding must be on")
            }
        }
    }
}

impl std::error::Error for ProfileRefusal {}

/// Checks `config` against the profile the audit (`docs/support/raft-audit.md`) established, first refusal first.
pub fn validate_profile(config: &Config) -> Result<(), ProfileRefusal> {
    if config.id == 0 {
        return Err(ProfileRefusal::ZeroNodeId);
    }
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
    if config.batch_append {
        return Err(ProfileRefusal::BatchAppend);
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
    if config.max_size_per_msg == 0 || config.max_size_per_msg > MAX_SIZE_PER_MSG_LIMIT {
        return Err(ProfileRefusal::MaxSizePerMsgUnbounded(
            config.max_size_per_msg,
        ));
    }
    if config.max_uncommitted_size == 0 || config.max_uncommitted_size > MAX_UNCOMMITTED_SIZE_LIMIT
    {
        return Err(ProfileRefusal::MaxUncommittedSizeUnbounded(
            config.max_uncommitted_size,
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

/// The audited configuration as a value: what `validate_profile` accepts, with the placeholder bounds of the audit
/// (Task 2.11 sets the product numbers from measurements and keeps them inside the profile).
pub fn audited_config(id: u64) -> Config {
    Config {
        id,
        election_tick: 10,
        heartbeat_tick: 2,
        max_size_per_msg: 1 << 20,
        max_inflight_msgs: 256,
        check_quorum: true,
        pre_vote: true,
        read_only_option: ReadOnlyOption::Safe,
        skip_bcast_commit: false,
        batch_append: false,
        max_uncommitted_size: 64 << 20,
        max_committed_size_per_ready: 1 << 20,
        max_apply_unpersisted_log_limit: 0,
        disable_proposal_forwarding: true,
        ..Config::default()
    }
}

/// Why a call of a [`SeamedNode`] was not made or did not succeed.
#[derive(Debug)]
pub enum CallError {
    /// A `Ready` was taken and not yet advanced: the library forbids `tick`, `step`, `propose*`, `campaign`, a second
    /// `ready` and every other message-handling call in between (a `step` that changes the hard state makes `advance`
    /// panic), so the seam refuses them before they reach it.
    ReadyOutstanding,
    Raft(raft::Error),
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CallError::ReadyOutstanding => {
                write!(f, "a Ready is outstanding: advance it before the next call")
            }
            CallError::Raft(e) => write!(f, "raft refused the call: {e}"),
        }
    }
}

impl std::error::Error for CallError {}

impl From<raft::Error> for CallError {
    fn from(e: raft::Error) -> CallError {
        CallError::Raft(e)
    }
}

/// What [`SeamedNode::leave_joint_if_stuck`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JointLeave {
    /// The node's configuration is not joint: nothing to leave.
    NotJoint,
    /// Only the leader proposes the leave.
    NotLeader,
    /// A configuration change is still in flight (the library's own automatic leave included): wait for it to apply.
    ChangePending,
    /// The leave (an empty `ConfChangeV2`) was proposed: wait for the applied configuration.
    Proposed,
}

/// The settings of the audited profile that a running node lets one read back, first refusal first. The library can
/// reset some of them as a side effect of a role change (`become_follower` writes the apply-before-persist limit), so
/// [`SeamedNode`] checks them after every call.
fn runtime_profile<S: Storage>(node: &RawNode<S>) -> Result<(), ProfileRefusal> {
    let raft = &node.raft;
    if raft.read_only.option != ReadOnlyOption::Safe {
        return Err(ProfileRefusal::LeaseBasedRead);
    }
    if raft.raft_log.max_apply_unpersisted_log_limit != 0 {
        return Err(ProfileRefusal::ApplyBeforePersist(
            raft.raft_log.max_apply_unpersisted_log_limit,
        ));
    }
    if !raft.pre_vote {
        return Err(ProfileRefusal::PreVoteOff);
    }
    if !raft.check_quorum {
        return Err(ProfileRefusal::CheckQuorumOff);
    }
    if raft.max_inflight == 0 || raft.max_inflight > MAX_INFLIGHT_MSGS_LIMIT {
        return Err(ProfileRefusal::InflightUnbounded(raft.max_inflight));
    }
    Ok(())
}

/// A raft node built with an injected election-timeout source and a configuration inside the audited profile.
///
/// The node is private: no safe API returns it, the `Raft` inside it or its log, so nothing outside this module can
/// reach `Raft::set_max_apply_unpersisted_log_limit` (which makes a leader deliver committed entries it has not been
/// told are persisted), `Raft::set_check_quorum`, `RawNode::set_batch_append` and the like, or interleave `step` with
/// an outstanding `Ready`. Everything the adapter needs is a method here, and each method that can change the node
/// re-checks the readable settings of the profile ([`SeamedNode::verify_profile`]) before it returns.
/// [`SeamedNode::raw`] is a shared view for reads only.
///
/// # No exclusive access to the library node
///
/// The following compile, so the negative cases below fail for the line that differs and not for an unrelated reason:
///
/// ```
/// use raft::StateRole;
/// use sp_replica::audit_storage::AuditStorage;
/// use sp_replica::seam::{DefaultTimeoutSource, SeamedNode, audited_config};
///
/// let store = AuditStorage::new(&[1, 2, 3]);
/// let mut node =
///     SeamedNode::new(&audited_config(1), store, 1, Box::new(DefaultTimeoutSource::new(1))).unwrap();
/// assert_eq!(node.raw().raft.state, StateRole::Follower);
/// let _ = node.tick();
/// assert_eq!(node.raw().raft.raft_log.max_apply_unpersisted_log_limit, 0);
/// ```
///
/// There is no `raw_mut`:
///
/// ```compile_fail,E0599
/// use sp_replica::audit_storage::AuditStorage;
/// use sp_replica::seam::{DefaultTimeoutSource, SeamedNode, audited_config};
///
/// let store = AuditStorage::new(&[1, 2, 3]);
/// let mut node =
///     SeamedNode::new(&audited_config(1), store, 1, Box::new(DefaultTimeoutSource::new(1))).unwrap();
/// let _ = node.raw_mut();
/// ```
///
/// There is no `into_raw`:
///
/// ```compile_fail,E0599
/// use sp_replica::audit_storage::AuditStorage;
/// use sp_replica::seam::{DefaultTimeoutSource, SeamedNode, audited_config};
///
/// let store = AuditStorage::new(&[1, 2, 3]);
/// let node =
///     SeamedNode::new(&audited_config(1), store, 1, Box::new(DefaultTimeoutSource::new(1))).unwrap();
/// let _ = node.into_raw();
/// ```
///
/// The field is private:
///
/// ```compile_fail,E0616
/// use sp_replica::audit_storage::AuditStorage;
/// use sp_replica::seam::{DefaultTimeoutSource, SeamedNode, audited_config};
///
/// let store = AuditStorage::new(&[1, 2, 3]);
/// let mut node =
///     SeamedNode::new(&audited_config(1), store, 1, Box::new(DefaultTimeoutSource::new(1))).unwrap();
/// let _ = &mut node.node;
/// ```
///
/// The shared view does not allow a mutating call on the library's `Raft`:
///
/// ```compile_fail,E0596
/// use sp_replica::audit_storage::AuditStorage;
/// use sp_replica::seam::{DefaultTimeoutSource, SeamedNode, audited_config};
///
/// let store = AuditStorage::new(&[1, 2, 3]);
/// let node =
///     SeamedNode::new(&audited_config(1), store, 1, Box::new(DefaultTimeoutSource::new(1))).unwrap();
/// node.raw().raft.set_max_apply_unpersisted_log_limit(1);
/// ```
///
/// Nor an assignment to the public field of its log:
///
/// ```compile_fail,E0594
/// use sp_replica::audit_storage::AuditStorage;
/// use sp_replica::seam::{DefaultTimeoutSource, SeamedNode, audited_config};
///
/// let store = AuditStorage::new(&[1, 2, 3]);
/// let node =
///     SeamedNode::new(&audited_config(1), store, 1, Box::new(DefaultTimeoutSource::new(1))).unwrap();
/// node.raw().raft.raft_log.max_apply_unpersisted_log_limit = 1;
/// ```
pub struct SeamedNode<S: Storage> {
    node: RawNode<S>,
    group: u64,
    ready_outstanding: bool,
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
        let node = SeamedNode {
            node,
            group,
            ready_outstanding: false,
        };
        node.guard();
        Ok(node)
    }

    pub fn group(&self) -> u64 {
        self.group
    }

    /// A shared view of the library node, for reads (role, term, indexes, progress, the drawn timeout). Nothing can be
    /// changed through it: every mutating method of the library takes `&mut`.
    pub fn raw(&self) -> &RawNode<S> {
        &self.node
    }

    /// The storage the node was built with.
    pub fn store(&self) -> &S {
        self.node.store()
    }

    /// Whether the readable settings of the audited profile still hold in the running node.
    pub fn verify_profile(&self) -> Result<(), ProfileRefusal> {
        runtime_profile(&self.node)
    }

    /// Panics when a setting of the profile changed. The seam never changes them, so this is the guard that makes a
    /// future library change (or a bug here) loud: it runs after every call that can change the node.
    #[track_caller]
    fn guard(&self) {
        if let Err(refusal) = runtime_profile(&self.node) {
            panic!("the audited profile no longer holds in the running node: {refusal}");
        }
    }

    fn idle(&self) -> Result<(), CallError> {
        if self.ready_outstanding {
            Err(CallError::ReadyOutstanding)
        } else {
            Ok(())
        }
    }

    /// One logical tick. Refused while a `Ready` is outstanding.
    pub fn tick(&mut self) -> Result<bool, CallError> {
        self.idle()?;
        let ticked = self.node.tick();
        self.guard();
        Ok(ticked)
    }

    /// Starts an election now (`MsgHup`).
    pub fn campaign(&mut self) -> Result<(), CallError> {
        self.idle()?;
        let result = self.node.campaign();
        self.guard();
        result.map_err(CallError::from)
    }

    /// Proposes `data` to the leader's log (a follower drops it: the profile disables forwarding).
    pub fn propose(&mut self, context: Vec<u8>, data: Vec<u8>) -> Result<(), CallError> {
        self.idle()?;
        let result = self.node.propose(context, data);
        self.guard();
        result.map_err(CallError::from)
    }

    /// Proposes a membership change. The change takes effect at [`SeamedNode::apply_conf_change`], when it is applied.
    pub fn propose_conf_change(
        &mut self,
        context: Vec<u8>,
        change: ConfChangeV2,
    ) -> Result<(), CallError> {
        self.idle()?;
        let result = self.node.propose_conf_change(context, change);
        self.guard();
        result.map_err(CallError::from)
    }

    /// The controller's recovery for a joint configuration that is never left: when the node is the leader of a joint
    /// configuration and no change is in flight, proposes the leave (an empty `ConfChangeV2`). The library leaves a
    /// joint configuration by itself only with `auto_leave` and only through a leader's own apply of the change
    /// (`Raft::commit_apply_internal`; its `TODO` names the case of a leader that steps down first), and never an
    /// explicit one: the membership controller (Task 2.14) calls this after every applied change and on every leader
    /// change.
    pub fn leave_joint_if_stuck(&mut self) -> Result<JointLeave, CallError> {
        self.idle()?;
        let raft = &self.node.raft;
        if raft.prs().conf().to_conf_state().voters_outgoing.is_empty() {
            return Ok(JointLeave::NotJoint);
        }
        if raft.state != StateRole::Leader {
            return Ok(JointLeave::NotLeader);
        }
        if raft.has_pending_conf() {
            return Ok(JointLeave::ChangePending);
        }
        let result = self
            .node
            .propose_conf_change(Vec::new(), ConfChangeV2::default());
        self.guard();
        result.map_err(CallError::from)?;
        Ok(JointLeave::Proposed)
    }

    /// Applies a committed membership change at the applier (allowed while a `Ready` is outstanding: the documented
    /// loop applies the committed entries of a `Ready` before it advances).
    pub fn apply_conf_change(&mut self, change: &ConfChangeV2) -> Result<ConfState, CallError> {
        let result = self.node.apply_conf_change(change);
        self.guard();
        result.map_err(CallError::from)
    }

    /// Steps a message of a peer.
    pub fn step(&mut self, message: Message) -> Result<(), CallError> {
        self.idle()?;
        let result = self.node.step(message);
        self.guard();
        result.map_err(CallError::from)
    }

    /// Broadcasts a heartbeat round now.
    pub fn ping(&mut self) -> Result<(), CallError> {
        self.idle()?;
        self.node.ping();
        self.guard();
        Ok(())
    }

    /// Starts a Safe ReadIndex round with `context` as the request key.
    pub fn read_index(&mut self, context: Vec<u8>) -> Result<(), CallError> {
        self.idle()?;
        self.node.read_index(context);
        self.guard();
        Ok(())
    }

    /// Asks the leader to hand leadership to `transferee`.
    pub fn transfer_leader(&mut self, transferee: u64) -> Result<(), CallError> {
        self.idle()?;
        self.node.transfer_leader(transferee);
        self.guard();
        Ok(())
    }

    pub fn report_unreachable(&mut self, id: u64) -> Result<(), CallError> {
        self.idle()?;
        self.node.report_unreachable(id);
        self.guard();
        Ok(())
    }

    pub fn report_snapshot(&mut self, id: u64, status: SnapshotStatus) -> Result<(), CallError> {
        self.idle()?;
        self.node.report_snapshot(id, status);
        self.guard();
        Ok(())
    }

    pub fn request_snapshot(&mut self) -> Result<(), CallError> {
        self.idle()?;
        let result = self.node.request_snapshot();
        self.guard();
        result.map_err(CallError::from)
    }

    /// A callback of the owner when entries it was asked for asynchronously are ready.
    pub fn on_entries_fetched(&mut self, context: GetEntriesContext) -> Result<(), CallError> {
        self.idle()?;
        self.node.on_entries_fetched(context);
        self.guard();
        Ok(())
    }

    pub fn has_ready(&self) -> bool {
        self.node.has_ready()
    }

    /// Takes the next `Ready`. Refused while a previous one is outstanding; the node is idle again after
    /// [`SeamedNode::advance`] or [`SeamedNode::advance_append_async`].
    pub fn ready(&mut self) -> Result<Ready, CallError> {
        self.idle()?;
        let ready = self.node.ready();
        self.ready_outstanding = true;
        self.guard();
        Ok(ready)
    }

    /// Completes a `Ready` whose entries and hard state were written, synchronously.
    pub fn advance(&mut self, ready: Ready) -> LightReady {
        let light = self.node.advance(ready);
        self.ready_outstanding = false;
        self.guard();
        light
    }

    /// Completes a `Ready` whose entries were handed to the storage but whose persistence is acknowledged later
    /// ([`SeamedNode::on_persist_ready`]).
    pub fn advance_append_async(&mut self, ready: Ready) {
        self.node.advance_append_async(ready);
        self.ready_outstanding = false;
        self.guard();
    }

    /// Acknowledges that everything up to the `Ready` numbered `number` is persisted (cumulative).
    pub fn on_persist_ready(&mut self, number: u64) -> Result<(), CallError> {
        self.idle()?;
        self.node.on_persist_ready(number);
        self.guard();
        Ok(())
    }

    /// Reports that the entries up to the last committed one of the previous `LightReady` are applied.
    pub fn advance_apply(&mut self) -> Result<(), CallError> {
        self.idle()?;
        self.node.advance_apply();
        self.guard();
        Ok(())
    }

    /// Reports that the entries up to `applied` are applied.
    pub fn advance_apply_to(&mut self, applied: u64) -> Result<(), CallError> {
        self.idle()?;
        self.node.advance_apply_to(applied);
        self.guard();
        Ok(())
    }

    /// The snapshot the node holds in its unstable log, if any.
    pub fn snap(&self) -> Option<&Snapshot> {
        self.node.snap()
    }

    pub fn status(&self) -> Status<'_> {
        self.node.status()
    }
}
