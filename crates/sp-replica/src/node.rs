//! Sans-IO single-group replication core (`ReplicaCore`) and bounded-work owner turn scheduler
//! (`OwnerInbox`) (Task 2.11).
//!
//! # Ready loop (Global Constraint 1, strict PR-2)
//!
//! 1. Every `ReplicaCore` wraps `raft-rs` exclusively through [`SeamedNode`] (never bare
//!    `RawNode::new` or `Raft::new`, finding F12) and never uses `LightReady`.
//! 2. On `has_ready()`, a `Ready` is extracted whole, the in-memory [`ReplicaStorage`] view is
//!    updated with its snapshot/entries/hard-state, and `advance_append_async(rd)` is called at
//!    once before any subsequent `tick`, `step` or `propose`.
//! 3. Any `Ready` that carries entries, a snapshot, a hard-state delta, or `must_sync == true`
//!    emits `Action::Persist` to the group's single WAL owner and holds **all** outgoing messages
//!    (`messages` and `persisted_messages` alike, for both leader and follower — strict PR-2, no
//!    flag) until `Event::Persisted { number, result: Ok(()) }`.
//! 4. On `Event::Persisted { Ok(()) }`, `on_persist_ready(number)` is called, held messages are
//!    released as `Action::Send`, and the next `Ready` is drained (emitting committed, locally
//!    persisted entries as `Action::Apply`).
//! 5. On `Event::Applied { upto, Ok(()) }`, `advance_apply_to(upto)` is called (never before the
//!    apply is durable), the storage eviction pin floor advances, and pending proposals/reads up to
//!    `upto` resolve.
//! 6. On `Event::Persisted { Err(_) }` or `Event::Applied { Err(_) }`, the core latches
//!    immediately, discards all held messages (sending nothing), fails all pending proposals as
//!    `Ambiguous(Latched)`, and refuses all future work as `NotCommitted(Latched)`.

use core::fmt;
use core::time::Duration;
use std::collections::{BTreeMap, VecDeque};

use raft::eraftpb::{
    ConfChangeV2, ConfState, Entry, EntryType, HardState, Message, MessageType, Snapshot,
};
use raft::protocompat::PbMessageExt;
use raft::{Config, GetEntriesContext, ReadOnlyOption, SnapshotStatus, StateRole};
use sp_model::{Cause, Fault, InvalidReason, Outcome, Refusal, Stage};

use crate::errors::{
    ApplyError, CommittedPosition, PersistError, RAFT_MAX_COMMITTED_SIZE_PER_READY,
    RAFT_MAX_SIZE_PER_MSG, RAFT_MAX_UNCOMMITTED_SIZE, ReplicaError, check_entry_bound,
    classify_proposal_drop,
};
use crate::fence::{FenceToken, ProposalTracker, ReadIndexTracker};
use crate::identity::{
    DiskStateKind, IdentityRefusal, MemberOpenCheck, RecoveryAction, validate_replicated_payload,
    verify_member_open,
};
use crate::ready::{PendingReady, ReadyQueue};
use crate::seam::{CallError, JointLeave, ProfileRefusal, SeamedNode, TimeoutSource};
use crate::snapshot::{ControlMembership, conf_state_is_valid_for_local};
use crate::storage::{ReplicaStorage, StorageAppendError};

/// Product Raft tick interval: 100 ms (`plan2` Task 2.11).
pub const TICK_INTERVAL: Duration = Duration::from_millis(100);

/// Product minimum election timeout in ticks: 10 ticks (1.0 s); randomized window is `10..20`
/// ticks (1.0 s to 2.0 s).
pub const ELECTION_TICK: usize = 10;

/// Product upper bound of the randomized election timeout window in ticks: 20 ticks (2.0 s).
pub const MAX_ELECTION_TICK: usize = 20;

/// Product heartbeat interval in ticks: 1 tick (100 ms).
pub const HEARTBEAT_TICK: usize = 1;

/// Maximum allowable tick lag: 20% of the election timeout (200 ms for a 10-tick / 1 s timeout).
pub const MAX_TICK_LAG: Duration = Duration::from_millis(200);

/// Default `max_inflight_msgs` for the product configuration (bounded inside `seam::validate_profile`).
pub const DEFAULT_MAX_INFLIGHT_MSGS: usize = 256;

/// Upper bound on consecutive `has_ready()` drains inside a single `on_event` call.
const MAX_READY_LOOPS: usize = 32;

/// Builds the product `raft::Config` for voter `id` with durable applied cut `applied`.
/// Satisfies `seam::validate_profile` (`pre_vote = true`, `check_quorum = true`,
/// `ReadOnlyOption::Safe`, `disable_proposal_forwarding = true`, `max_apply_unpersisted_log_limit = 0`).
pub fn product_config(id: u64, applied: u64) -> Config {
    Config {
        id,
        election_tick: ELECTION_TICK,
        heartbeat_tick: HEARTBEAT_TICK,
        applied,
        max_size_per_msg: RAFT_MAX_SIZE_PER_MSG,
        max_inflight_msgs: DEFAULT_MAX_INFLIGHT_MSGS,
        check_quorum: true,
        pre_vote: true,
        read_only_option: ReadOnlyOption::Safe,
        skip_bcast_commit: false,
        batch_append: false,
        max_uncommitted_size: RAFT_MAX_UNCOMMITTED_SIZE,
        max_committed_size_per_ready: RAFT_MAX_COMMITTED_SIZE_PER_READY,
        max_apply_unpersisted_log_limit: 0,
        disable_proposal_forwarding: true,
        ..Config::default()
    }
}

/// Configuration for opening a [`ReplicaCore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaConfig {
    pub id: u64,
    pub group: u64,
    pub owner_generation: u64,
    pub applied: u64,
    pub conf_revision: u64,
    pub max_inflight_msgs: usize,
    pub max_committed_size_per_ready: u64,
    pub max_uncommitted_size: u64,
    pub max_size_per_msg: u64,
}

impl ReplicaConfig {
    /// Default product configuration for voter `id` of `group` starting at generation 1, applied 0.
    pub fn new(id: u64, group: u64) -> ReplicaConfig {
        ReplicaConfig {
            id,
            group,
            owner_generation: 1,
            applied: 0,
            conf_revision: 1,
            max_inflight_msgs: DEFAULT_MAX_INFLIGHT_MSGS,
            max_committed_size_per_ready: RAFT_MAX_COMMITTED_SIZE_PER_READY,
            max_uncommitted_size: RAFT_MAX_UNCOMMITTED_SIZE,
            max_size_per_msg: RAFT_MAX_SIZE_PER_MSG,
        }
    }

    /// Sets the ephemeral owner generation (incremented on every restart).
    pub fn with_owner_generation(mut self, generation: u64) -> ReplicaConfig {
        self.owner_generation = generation;
        self
    }

    /// Sets the durable applied cut recovered from metadata.
    pub fn with_applied(mut self, applied: u64) -> ReplicaConfig {
        self.applied = applied;
        self
    }

    /// Sets the durable applied configuration revision recovered atomically with `applied`
    /// (PR-8, Task 2.14).
    pub fn with_conf_revision(mut self, conf_revision: u64) -> ReplicaConfig {
        self.conf_revision = conf_revision.max(1);
        self
    }

    fn to_raft_config(&self) -> Config {
        let mut cfg = product_config(self.id, self.applied);
        cfg.max_inflight_msgs = self.max_inflight_msgs;
        cfg.max_committed_size_per_ready = self.max_committed_size_per_ready;
        cfg.max_uncommitted_size = self.max_uncommitted_size;
        cfg.max_size_per_msg = self.max_size_per_msg;
        cfg
    }
}

/// Wire alias for a peer Raft message.
pub type PeerMessage = Message;

/// Events fed into [`ReplicaCore::on_event`].
#[derive(Debug)]
pub enum Event {
    /// One logical Raft tick (100 ms).
    Tick,
    /// An authenticated peer Raft message.
    Message(PeerMessage),
    /// Propose an opaque entry payload (refused if `> MAX_ENTRY` or if this node is not leader).
    Propose { token: u64, payload: Vec<u8> },
    /// Propose a `ConfChangeV2` membership change.
    ProposeConfChange { token: u64, change: ConfChangeV2 },
    /// Caller deadline expired for a pending proposal (deposed leader reports `Ambiguous`).
    ProposalDeadline { token: u64 },
    /// Start a Safe ReadIndex round bound to the current term and applied cut.
    ReadIndex { token: u64 },
    /// Caller deadline expired for a pending ReadIndex round.
    ReadDeadline { token: u64 },
    /// Durable persistence completion from the single WAL owner for `Ready` numbered `number`.
    Persisted {
        generation: u64,
        number: u64,
        result: Result<(), PersistError>,
    },
    /// Durable apply completion covering all committed entries up through `upto`.
    Applied {
        generation: u64,
        upto: u64,
        result: Result<(), ApplyError>,
    },
    /// Completion of an asynchronous `Action::FetchEntries` read off the owner loop.
    EntriesFetched {
        generation: u64,
        term: u64,
        ctx: GetEntriesContext,
        entries: Vec<Entry>,
    },
    /// A prepared snapshot built off the owner loop is ready to serve via `Storage::snapshot`.
    SnapshotBuilt { generation: u64, snapshot: Snapshot },
    /// A per-peer prepared snapshot (carrying that target's compact transfer token) is ready to
    /// serve via `Storage::snapshot(request_index, to)` (`plan2` Task 2.13).
    SnapshotPlanReady {
        generation: u64,
        to: u64,
        snapshot: Snapshot,
    },
    /// Compacts the in-memory `ReplicaStorage` log up to `new_first_index` (matching PR-7
    /// retained-tail `retain_from`), so followers below `new_first_index` trigger snapshots while
    /// followers inside `[new_first_index..]` catch up by log (`D7.1-25`).
    CompactLog { new_first_index: u64 },
    /// Peer transport reported `peer` unreachable (e.g. full queue or closed connection).
    Unreachable { peer: u64 },
    /// Snapshot transfer outcome reported for `peer`.
    SnapshotStatus { peer: u64, ok: bool },
    /// Ask the leader to transfer leadership to `transferee`.
    TransferLeader { transferee: u64 },
    /// Trigger an election (`MsgHup`) directly (used in deterministic tests and schedule replay).
    Campaign,
    /// Controller helper for leaving a stuck joint configuration (audit finding F4).
    LeaveJointIfStuck,
    /// Watchdog notification toggling whether this voter's write domain currently has an overdue
    /// disk write or sync (`D7.1-16`, R-31). Never latches the core; while `hung == true`, the
    /// voter ceases campaigning and emitting heartbeats/votes/acknowledgements so healthy voters
    /// can elect elsewhere, and resumes cleanly when `hung` clears.
    SetDiskHung { hung: bool },
    /// Write-domain latch notification (e.g., from a failed metadata/cut/background-verify sync)
    /// so the voter immediately latches, discards held messages, and ceases all campaigning and
    /// persistence-dependent responses (`D7.1-29`, R-27, R-42).
    DomainLatched { reason: String },
}

/// Actions emitted by [`ReplicaCore::on_event`] for the driver to execute.
#[derive(Debug)]
pub enum Action {
    /// Ordered persistence request for the group's single WAL owner (`GroupCore` / `WalCore`).
    Persist {
        generation: u64,
        number: u64,
        snapshot: Option<Snapshot>,
        entries: Vec<Entry>,
        hard_state: Option<HardState>,
        must_sync: bool,
    },
    /// Outgoing peer message, emitted ONLY after the `Ready` that produced it is certified (PR-2).
    Send { to: u64, message: PeerMessage },
    /// Committed AND locally persisted entries ready for durable state-machine apply.
    Apply {
        generation: u64,
        entries: Vec<Entry>,
    },
    /// Safe ReadIndex confirmed by a quorum in `term` and covered by local durable apply.
    ReadReady { token: u64, index: u64, term: u64 },
    /// Safe ReadIndex failed (quorum lost, term changed, deadline, catching up, or latched).
    ReadFailed { token: u64, fault: Fault },
    /// Terminal outcome for a client proposal token.
    Reply {
        token: u64,
        outcome: Outcome<CommittedPosition>,
    },
    /// Asynchronous WAL read request emitted when `Storage::entries` missed on an async context.
    FetchEntries {
        generation: u64,
        term: u64,
        low: u64,
        high: u64,
        max_size: Option<u64>,
        ctx: GetEntriesContext,
    },
    /// Asynchronous snapshot build request emitted when `Storage::snapshot` was unavailable.
    FetchSnapshot { request_index: u64, to: u64 },
    /// Observed leadership or term transition.
    LeaderChanged { leader: u64, term: u64 },
    /// The core latched after an unknown persistence or apply failure.
    Latched { reason: String },
}

/// Sans-IO Raft replica core for a single group.
pub struct ReplicaCore {
    id: u64,
    group: u64,
    owner_generation: u64,
    node: SeamedNode<ReplicaStorage>,
    storage: ReplicaStorage,
    ready_queue: ReadyQueue,
    proposals: ProposalTracker,
    reads: ReadIndexTracker,
    /// Highest entry index handed to `Action::Apply` (prevents duplicate dispatch).
    apply_dispatched_upto: u64,
    /// Highest entry index durably applied (`advance_apply_to` called up to here).
    applied: u64,
    /// Committed index recovered at open that must be replayed before serving client traffic.
    replay_target: u64,
    /// Applied configuration revision (PR-8, advances on every applied `ConfChangeV2` or snapshot).
    conf_revision: u64,
    /// Committed `ConfChangeV2` entries awaiting `Event::Applied` so `apply_conf_change` executes
    /// at the exact durable apply cut.
    pending_conf_changes: BTreeMap<u64, Vec<u8>>,
    /// Last observed `(leader_id, term, role)` for emitting `LeaderChanged` and fencing.
    last_leader: u64,
    last_term: u64,
    last_role: StateRole,
    /// Log horizon recorded upon becoming leader so orphan-joint recovery (R-40 / F4) retries
    /// `leave_joint_if_stuck` across `handle_applied` even if `EnterJoint` or an earlier
    /// uncommitted entry had not yet been applied at the instant `become_leader` ran.
    orphan_joint_check_upto: Option<u64>,
    /// Last transfer target tried when a leader removed itself by leaving joint consensus, so a
    /// timed-out transfer to a partitioned voter rotates to another active voter on retry.
    last_self_removal_target: Option<u64>,
    max_uncommitted_size: u64,
    latched: bool,
    disk_hung: bool,
    dropped_completions: u64,
    dropped_fetches: u64,
    ignored_snapshots: u64,
    refused_snapshots: u64,
    restore_fast_forwards: u64,
}

/// Why [`ReplicaCore::open_guarded`] refused to open a replica member (`D3-5`, D86).
#[derive(Debug)]
pub enum GuardedOpenError {
    Identity(IdentityRefusal),
    Replica(ReplicaError),
}

impl fmt::Display for GuardedOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GuardedOpenError::Identity(e) => write!(f, "{e}"),
            GuardedOpenError::Replica(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for GuardedOpenError {}

impl ReplicaCore {
    /// Opens a `ReplicaCore` only after verifying member identity, format/layout version,
    /// incarnation, and disk state against `membership` (`D3-5`, D86). An incompatible member or
    /// amnesiac voter (empty, shorter, or foreign state) is refused before `SeamedNode` is ever
    /// constructed and never votes.
    pub fn open_guarded(
        config: ReplicaConfig,
        storage: ReplicaStorage,
        timeout_source: Box<dyn TimeoutSource>,
        check: &MemberOpenCheck,
        membership: &ControlMembership,
    ) -> Result<(ReplicaCore, Vec<Action>), GuardedOpenError> {
        verify_member_open(check, membership).map_err(GuardedOpenError::Identity)?;
        if config.id != check.raft_id {
            return Err(GuardedOpenError::Identity(IdentityRefusal::ForeignState {
                raft_id: config.id,
                expected_cluster: check.expected_cluster_id,
                found_cluster: check.expected_cluster_id,
                expected_node: check.node_id,
                found_node: check.node_id,
                expected_incarnation: check.incarnation,
                found_incarnation: check.incarnation,
                action: RecoveryAction::ReplaceNodeOrRestore,
            }));
        }
        if let DiskStateKind::Valid {
            term,
            last_index,
            commit_index,
            applied_index,
        } = check.disk_state
        {
            let storage_last = storage.last_index_now();
            let hs = storage.hard_state_now();
            if storage_last < last_index {
                return Err(GuardedOpenError::Identity(
                    IdentityRefusal::AmnesiacVoterShorterState {
                        raft_id: check.raft_id,
                        observed_last_index: storage_last,
                        required_min_index: last_index,
                        action: RecoveryAction::ReplaceNodeOrRestore,
                    },
                ));
            }
            if hs.term < term || hs.commit < commit_index {
                return Err(GuardedOpenError::Identity(
                    IdentityRefusal::AmnesiacVoterShorterState {
                        raft_id: check.raft_id,
                        observed_last_index: hs.commit.min(storage_last),
                        required_min_index: commit_index.max(last_index),
                        action: RecoveryAction::ReplaceNodeOrRestore,
                    },
                ));
            }
            if config.applied < applied_index {
                return Err(GuardedOpenError::Identity(
                    IdentityRefusal::AmnesiacVoterShorterState {
                        raft_id: check.raft_id,
                        observed_last_index: config.applied,
                        required_min_index: applied_index,
                        action: RecoveryAction::ReplaceNodeOrRestore,
                    },
                ));
            }
        }
        ReplicaCore::open(config, storage, timeout_source).map_err(GuardedOpenError::Replica)
    }

    /// Opens a `ReplicaCore` over recovered `storage` with an injected [`TimeoutSource`].
    /// Returns the core and any initial startup actions (such as `Action::Apply` for committed
    /// but unapplied entries that must replay before serving).
    pub fn open(
        config: ReplicaConfig,
        storage: ReplicaStorage,
        timeout_source: Box<dyn TimeoutSource>,
    ) -> Result<(ReplicaCore, Vec<Action>), ReplicaError> {
        let hs = storage.hard_state_now();
        let last_index = storage.last_index_now();
        if hs.commit > last_index {
            return Err(ReplicaError::Corrupt(format!(
                "recovered commit {} exceeds last index {last_index}",
                hs.commit
            )));
        }
        if config.applied > hs.commit {
            return Err(ReplicaError::Corrupt(format!(
                "recovered applied cut {} exceeds commit {}",
                config.applied, hs.commit
            )));
        }
        if config.applied < storage.applied_cut_now() {
            return Err(ReplicaError::Corrupt(format!(
                "config applied cut {} is below storage applied cut {}",
                config.applied,
                storage.applied_cut_now()
            )));
        }
        storage.set_generation_and_term(config.owner_generation, hs.term);
        storage.set_applied_cut(config.applied);
        storage.note_committed(hs.commit);

        let raft_cfg = config.to_raft_config();
        let node = SeamedNode::new(&raft_cfg, storage.clone(), config.group, timeout_source)?;
        let init_role = node.raw().raft.state;
        let init_term = node.raw().raft.term;
        let init_leader = node.raw().raft.leader_id;

        let mut core = ReplicaCore {
            id: config.id,
            group: config.group,
            owner_generation: config.owner_generation,
            node,
            storage,
            ready_queue: ReadyQueue::new(last_index),
            proposals: ProposalTracker::new(),
            reads: ReadIndexTracker::new(),
            apply_dispatched_upto: config.applied,
            applied: config.applied,
            replay_target: hs.commit,
            conf_revision: config.conf_revision.max(1),
            pending_conf_changes: BTreeMap::new(),
            last_leader: init_leader,
            last_term: init_term,
            last_role: init_role,
            orphan_joint_check_upto: None,
            last_self_removal_target: None,
            max_uncommitted_size: config.max_uncommitted_size,
            latched: false,
            disk_hung: false,
            dropped_completions: 0,
            dropped_fetches: 0,
            ignored_snapshots: 0,
            refused_snapshots: 0,
            restore_fast_forwards: 0,
        };
        let mut init_actions = Vec::new();
        core.drain_ready(&mut init_actions);
        Ok((core, init_actions))
    }

    /// Consumes one [`Event`] and returns the ordered [`Action`]s it produces.
    pub fn on_event(&mut self, event: Event) -> Vec<Action> {
        let mut out = Vec::new();
        match event {
            Event::Tick => {
                if self.latched || self.disk_hung {
                    return out;
                }
                self.sync_storage_meta();
                if let Err(err) = self.node.tick() {
                    self.latch(format!("tick error: {err}"), &mut out);
                    return out;
                }
                // If this node is still leader after being removed from the voter set (raft-rs
                // `post_conf_change` TODO(tbg)) and no transfer is in progress, re-issue leadership
                // transfer to an active voter (prioritizing `recent_active` and rotating past the
                // previous timed-out target so a partitioned voter cannot cause livelock).
                if self.role() == StateRole::Leader
                    && self.node.raw().raft.lead_transferee.is_none()
                {
                    let cs = self.storage.conf_state_now();
                    let is_active_voter =
                        cs.voters.contains(&self.id) || cs.voters_outgoing.contains(&self.id);
                    if !is_active_voter
                        && let Some(best_voter) =
                            self.best_self_removal_target(self.last_self_removal_target)
                    {
                        self.last_self_removal_target = Some(best_voter);
                        let _ = self.node.transfer_leader(best_voter);
                    }
                }
                // Close any injected stuck `auto_leave` joint configuration if the leader is idle.
                if self.role() == StateRole::Leader
                    && self.is_in_joint()
                    && self.storage.conf_state_now().auto_leave
                    && !self.has_pending_conf()
                {
                    let _ = self.node.leave_joint_if_stuck();
                }
                self.drain_ready(&mut out);
            }
            Event::Message(mut msg) => {
                if self.latched || self.disk_hung {
                    return out;
                }
                self.sync_storage_meta();
                if msg.get_msg_type() == MessageType::MsgSnapshot {
                    let msg_term = msg.term;
                    let cur_term = self.term();
                    if msg_term == 0 || msg_term >= cur_term {
                        let meta = msg.get_snapshot().get_metadata();
                        let snap_idx = meta.index;
                        let commit_before = self.committed_index();
                        if snap_idx <= commit_before {
                            // Snapshot at or below receiver commit is ignored without touching
                            // storage (`D7.1-19`), while still stepping `raft-rs` so higher terms
                            // transition to Follower and persist HardState BEFORE any
                            // `MsgAppendResponse` leaves (strict PR-2, `D7.1-18`).
                            self.ignored_snapshots = self.ignored_snapshots.saturating_add(1);
                            if let Some(snap) = msg.snapshot.as_mut()
                                && let Some(m) = snap.metadata.as_mut()
                            {
                                m.index = 0;
                                m.conf_state = Some(ConfState::default());
                            }
                            let _ = self.node.step(msg);
                            self.drain_ready(&mut out);
                            return out;
                        }
                        if !conf_state_is_valid_for_local(meta.get_conf_state(), self.id) {
                            // Snapshot with invalid ConfState or omitting local Raft ID is refused
                            // without installing or panicking in `confchange::restore` (`D7.1-19`),
                            // while still stepping `raft-rs` under strict PR-2.
                            self.refused_snapshots = self.refused_snapshots.saturating_add(1);
                            if let Some(snap) = msg.snapshot.as_mut()
                                && let Some(m) = snap.metadata.as_mut()
                            {
                                m.conf_state = Some(ConfState::default());
                            }
                            let _ = self.node.step(msg);
                            self.drain_ready(&mut out);
                            return out;
                        }
                        let _ = self.node.step(msg);
                        let commit_after = self.committed_index();
                        let has_pending_snap =
                            self.node.raw().raft.raft_log.unstable.snapshot.is_some();
                        if !has_pending_snap && commit_after > commit_before {
                            // `raft::restore` fast-forwarded a matching log with NO snapshot install!
                            self.restore_fast_forwards =
                                self.restore_fast_forwards.saturating_add(1);
                        }
                        self.drain_ready(&mut out);
                    } else {
                        // Stale-term MsgSnapshot: let raft-rs drop it cleanly.
                        let _ = self.node.step(msg);
                        self.drain_ready(&mut out);
                    }
                } else {
                    // Ignore harmless peer-step rejections (e.g. StepLocalMsg, StepPeerNotFound).
                    let _ = self.node.step(msg);
                    self.drain_ready(&mut out);
                }
            }
            Event::Propose { token, payload } => {
                self.handle_propose(token, payload, &mut out);
            }
            Event::ProposeConfChange { token, change } => {
                self.handle_propose_conf_change(token, change, &mut out);
            }
            Event::ProposalDeadline { token } => {
                if let Some(outcome) = self.proposals.on_deadline(token) {
                    out.push(Action::Reply { token, outcome });
                }
            }
            Event::ReadIndex { token } => {
                self.handle_read_index(token, &mut out);
            }
            Event::ReadDeadline { token } => {
                if let Some(fault) = self.reads.on_deadline(token) {
                    out.push(Action::ReadFailed { token, fault });
                }
            }
            Event::Persisted {
                generation,
                number,
                result,
            } => {
                self.handle_persisted(generation, number, result, &mut out);
            }
            Event::Applied {
                generation,
                upto,
                result,
            } => {
                self.handle_applied(generation, upto, result, &mut out);
            }
            Event::EntriesFetched {
                generation,
                term,
                ctx,
                entries,
            } => {
                self.handle_entries_fetched(generation, term, ctx, entries, &mut out);
            }
            Event::SnapshotBuilt {
                generation,
                snapshot,
            } => {
                if self.latched || generation != self.owner_generation {
                    self.dropped_completions = self.dropped_completions.saturating_add(1);
                    return out;
                }
                self.storage.prepare_snapshot(snapshot);
            }
            Event::SnapshotPlanReady {
                generation,
                to,
                snapshot,
            } => {
                if self.latched || generation != self.owner_generation {
                    self.dropped_completions = self.dropped_completions.saturating_add(1);
                    return out;
                }
                self.storage.prepare_snapshot_for(to, snapshot);
                self.drain_ready(&mut out);
                if self.disk_hung {
                    out.retain(|a| !matches!(a, Action::Send { .. } | Action::ReadReady { .. }));
                }
            }
            Event::CompactLog { new_first_index } => {
                if self.latched {
                    return out;
                }
                self.storage.compact(new_first_index);
            }
            Event::Unreachable { peer } => {
                if self.latched || self.disk_hung {
                    return out;
                }
                self.sync_storage_meta();
                let _ = self.node.report_unreachable(peer);
                self.drain_ready(&mut out);
            }
            Event::SnapshotStatus { peer, ok } => {
                if self.latched {
                    return out;
                }
                self.storage.clear_prepared_snapshot_for(peer);
                self.sync_storage_meta();
                let status = if ok {
                    SnapshotStatus::Finish
                } else {
                    SnapshotStatus::Failure
                };
                let _ = self.node.report_snapshot(peer, status);
                self.drain_ready(&mut out);
                if self.disk_hung {
                    out.retain(|a| !matches!(a, Action::Send { .. } | Action::ReadReady { .. }));
                }
            }
            Event::TransferLeader { transferee } => {
                if self.latched || self.disk_hung {
                    return out;
                }
                self.sync_storage_meta();
                let _ = self.node.transfer_leader(transferee);
                self.drain_ready(&mut out);
            }
            Event::Campaign => {
                if self.latched || self.disk_hung {
                    return out;
                }
                self.sync_storage_meta();
                let _ = self.node.campaign();
                self.drain_ready(&mut out);
            }
            Event::LeaveJointIfStuck => {
                if self.latched || self.disk_hung {
                    return out;
                }
                self.sync_storage_meta();
                if let Ok(JointLeave::Proposed) = self.node.leave_joint_if_stuck() {
                    self.drain_ready(&mut out);
                }
            }
            Event::SetDiskHung { hung } => {
                // Watchdog hung state is transient and never latches the core (R-31, `D7.1-16`).
                // Invalidate any in-flight `ReadIndex` rounds on transition into hung so no
                // pre-hang `ReadState` survives across a disk stall.
                let was_hung = self.disk_hung;
                self.disk_hung = hung;
                if hung && !was_hung && !self.latched {
                    for (token, fault) in self.reads.on_disk_hung() {
                        out.push(Action::ReadFailed { token, fault });
                    }
                }
            }
            Event::DomainLatched { reason } => {
                self.latch(reason, &mut out);
            }
        }
        out
    }

    fn handle_propose(&mut self, token: u64, payload: Vec<u8>, out: &mut Vec<Action>) {
        if self.latched {
            out.push(Action::Reply {
                token,
                outcome: Outcome::not_committed(Cause::Latched),
            });
            return;
        }
        if self.disk_hung {
            out.push(Action::Reply {
                token,
                outcome: Outcome::not_committed(Cause::RetryableRefusal(Refusal::Overloaded)),
            });
            return;
        }
        if !self.is_serving() {
            out.push(Action::Reply {
                token,
                outcome: Outcome::not_committed(Cause::RetryableRefusal(Refusal::CatchingUp)),
            });
            return;
        }
        if check_entry_bound(payload.len()).is_err() {
            out.push(Action::Reply {
                token,
                outcome: Outcome::not_committed(Cause::TooLarge),
            });
            return;
        }
        if validate_replicated_payload(&payload).is_err() {
            // Node-local layout artifacts (`SPGR`, `SPMS`, `CURRENT`, `VERIFIED`) MUST NEVER be
            // replicated through Raft (`O12-1`, `C05-5`).
            out.push(Action::Reply {
                token,
                outcome: Outcome::not_committed(Cause::Invalid(InvalidReason::Batch)),
            });
            return;
        }
        let cs = self.storage.conf_state_now();
        let is_active_voter = cs.voters.contains(&self.id) || cs.voters_outgoing.contains(&self.id);
        if self.role() != StateRole::Leader || !is_active_voter {
            // Proposals to a follower, candidate, or already-removed leader are refused locally,
            // NEVER forwarded.
            out.push(Action::Reply {
                token,
                outcome: Outcome::not_committed(Cause::NoLeader),
            });
            return;
        }
        self.sync_storage_meta();
        let last_before = self.last_index();
        let term = self.term();
        match self.node.propose(Vec::new(), payload) {
            Ok(()) => {
                let assigned = self.last_index();
                if assigned > last_before {
                    self.proposals.track(token, term, assigned);
                } else {
                    out.push(Action::Reply {
                        token,
                        outcome: Outcome::not_committed(Cause::NoLeader),
                    });
                }
                self.drain_ready(out);
            }
            Err(CallError::Raft(raft::Error::ProposalDropped)) => {
                let raft = &self.node.raw().raft;
                let cause = classify_proposal_drop(
                    raft.state,
                    raft.lead_transferee,
                    raft.uncommitted_size() as u64,
                    self.max_uncommitted_size,
                );
                out.push(Action::Reply {
                    token,
                    outcome: Outcome::not_committed(cause),
                });
            }
            Err(_) => {
                out.push(Action::Reply {
                    token,
                    outcome: Outcome::not_committed(Cause::Untyped),
                });
            }
        }
    }

    fn handle_propose_conf_change(
        &mut self,
        token: u64,
        change: ConfChangeV2,
        out: &mut Vec<Action>,
    ) {
        if self.latched {
            out.push(Action::Reply {
                token,
                outcome: Outcome::not_committed(Cause::Latched),
            });
            return;
        }
        if self.disk_hung {
            out.push(Action::Reply {
                token,
                outcome: Outcome::not_committed(Cause::RetryableRefusal(Refusal::Overloaded)),
            });
            return;
        }
        if !self.is_serving() {
            out.push(Action::Reply {
                token,
                outcome: Outcome::not_committed(Cause::RetryableRefusal(Refusal::CatchingUp)),
            });
            return;
        }
        let cs = self.storage.conf_state_now();
        let is_active_voter = cs.voters.contains(&self.id) || cs.voters_outgoing.contains(&self.id);
        if self.role() != StateRole::Leader || !is_active_voter {
            out.push(Action::Reply {
                token,
                outcome: Outcome::not_committed(Cause::NoLeader),
            });
            return;
        }
        // Audit finding F5 (`SingleChangeInFlight`): raft-rs silently replaces a second conf
        // change proposed while one is pending with an empty normal entry and returns `Ok(())`.
        // Refuse overlapping changes cleanly before `propose_conf_change` so callers never observe
        // a false `Committed` reply for a discarded change.
        let is_leave_joint = change.changes.is_empty();
        if self.has_pending_conf() || (!is_leave_joint && self.is_in_joint()) {
            out.push(Action::Reply {
                token,
                outcome: Outcome::not_committed(Cause::Conflict),
            });
            return;
        }
        if let Ok(bytes) = change.write_to_bytes()
            && check_entry_bound(bytes.len()).is_err()
        {
            out.push(Action::Reply {
                token,
                outcome: Outcome::not_committed(Cause::TooLarge),
            });
            return;
        }
        self.sync_storage_meta();
        let last_before = self.last_index();
        let term = self.term();
        match self.node.propose_conf_change(Vec::new(), change) {
            Ok(()) => {
                let assigned = self.last_index();
                if assigned > last_before {
                    self.proposals.track(token, term, assigned);
                } else {
                    out.push(Action::Reply {
                        token,
                        outcome: Outcome::not_committed(Cause::NoLeader),
                    });
                }
                self.drain_ready(out);
            }
            Err(CallError::Raft(raft::Error::ProposalDropped)) => {
                let raft = &self.node.raw().raft;
                let reason = crate::faultmap::classify_proposal_drop_reason(
                    raft.state,
                    raft.lead_transferee,
                    raft.uncommitted_size() as u64,
                    self.max_uncommitted_size,
                    raft.has_pending_conf(),
                );
                let mapped = crate::faultmap::map_fault(
                    crate::faultmap::CallStage::BeforeSend,
                    crate::faultmap::FaultTrigger::ProposalDropped(reason),
                );
                out.push(Action::Reply {
                    token,
                    outcome: mapped.to_outcome(),
                });
            }
            Err(_) => {
                out.push(Action::Reply {
                    token,
                    outcome: Outcome::not_committed(Cause::Untyped),
                });
            }
        }
    }

    fn handle_read_index(&mut self, token: u64, out: &mut Vec<Action>) {
        if self.latched {
            out.push(Action::ReadFailed {
                token,
                fault: Fault::at(Stage::NotCommitted, Cause::Latched),
            });
            return;
        }
        if self.disk_hung {
            out.push(Action::ReadFailed {
                token,
                fault: Fault::at(
                    Stage::NotCommitted,
                    Cause::RetryableRefusal(Refusal::Overloaded),
                ),
            });
            return;
        }
        if !self.is_serving() {
            out.push(Action::ReadFailed {
                token,
                fault: Fault::at(
                    Stage::NotCommitted,
                    Cause::RetryableRefusal(Refusal::CatchingUp),
                ),
            });
            return;
        }
        let role = self.role();
        let term = self.term();
        let leader = self.leader_id();
        let is_leader = role == StateRole::Leader;
        if is_leader {
            let cs = self.storage.conf_state_now();
            let is_active_voter =
                cs.voters.contains(&self.id) || cs.voters_outgoing.contains(&self.id);
            if !is_active_voter {
                out.push(Action::ReadFailed {
                    token,
                    fault: Fault::at(Stage::NotCommitted, Cause::NoLeader),
                });
                return;
            }
        }
        if role == StateRole::Candidate
            || role == StateRole::PreCandidate
            || (!is_leader && leader == 0)
        {
            out.push(Action::ReadFailed {
                token,
                fault: Fault::at(Stage::NotCommitted, Cause::NoLeader),
            });
            return;
        }
        if is_leader && !self.node.raw().raft.commit_to_current_term() {
            // Audit finding F8: raft-rs drops a leader ReadIndex silently before the leader has
            // committed an entry in its current term; refuse retryable NoLeader instead of hanging.
            out.push(Action::ReadFailed {
                token,
                fault: Fault::at(Stage::NotCommitted, Cause::NoLeader),
            });
            return;
        }
        self.sync_storage_meta();
        let ctx = self.reads.begin_for_node(token, self.id, term, is_leader);
        if self.node.read_index(ctx).is_err() {
            self.reads.cancel(token);
            out.push(Action::ReadFailed {
                token,
                fault: Fault::at(Stage::NotCommitted, Cause::Untyped),
            });
            return;
        }
        self.drain_ready(out);
    }

    fn handle_persisted(
        &mut self,
        generation: u64,
        number: u64,
        result: Result<(), PersistError>,
        out: &mut Vec<Action>,
    ) {
        if self.latched || generation != self.owner_generation {
            self.dropped_completions = self.dropped_completions.saturating_add(1);
            return;
        }
        match result {
            Err(err) => {
                if number <= self.ready_queue.certified_ready() {
                    self.dropped_completions = self.dropped_completions.saturating_add(1);
                    return;
                }
                self.latch(format!("persist ready {number} failed: {err}"), out);
            }
            Ok(()) => {
                let Some(batch) = self.ready_queue.complete_upto(number) else {
                    self.dropped_completions = self.dropped_completions.saturating_add(1);
                    return;
                };
                self.sync_storage_meta();
                if let Err(err) = self.node.on_persist_ready(batch.notify_number) {
                    self.latch(format!("on_persist_ready failed: {err}"), out);
                    return;
                }
                // Release held outgoing messages strictly AFTER persistence certification (PR-2),
                // except while this voter's write domain is hung (`D7.1-16`, R-31).
                if !self.disk_hung {
                    for msg in batch.messages {
                        out.push(Action::Send {
                            to: msg.to,
                            message: msg,
                        });
                    }
                }
                // Process held ReadStates strictly AFTER persistence certification.
                let role = self.role();
                let term = self.term();
                if !self.disk_hung {
                    for rs in batch.read_states {
                        if let Some((token, index, rterm)) = self.reads.on_read_state_checked(
                            &rs.request_ctx,
                            rs.index,
                            self.id,
                            role,
                            term,
                            self.applied,
                        ) {
                            out.push(Action::ReadReady {
                                token,
                                index,
                                term: rterm,
                            });
                        }
                    }
                }
                if let Some(snap_idx) = batch.installed_snapshot_index {
                    self.applied = self.applied.max(snap_idx);
                    self.apply_dispatched_upto = self.apply_dispatched_upto.max(snap_idx);
                    self.pending_conf_changes
                        .retain(|&idx, _| idx > self.applied);
                    self.storage.set_applied_cut(self.applied);
                    self.conf_revision = self.conf_revision.saturating_add(1);
                    for (token, outcome) in self.proposals.on_applied(self.applied, role, term) {
                        let outcome = if self.disk_hung && matches!(outcome, Outcome::Applied(_)) {
                            Outcome::ambiguous(Cause::RetryableRefusal(Refusal::Overloaded))
                        } else {
                            outcome
                        };
                        out.push(Action::Reply { token, outcome });
                    }
                    if !self.disk_hung {
                        for (token, index, rterm) in self.reads.on_applied(self.applied, role, term)
                        {
                            out.push(Action::ReadReady {
                                token,
                                index,
                                term: rterm,
                            });
                        }
                    }
                }
                // Pull the next Ready (newly committed-and-persisted entries become available here).
                self.drain_ready(out);
                if self.disk_hung {
                    out.retain(|a| !matches!(a, Action::Send { .. } | Action::ReadReady { .. }));
                }
            }
        }
    }

    fn handle_applied(
        &mut self,
        generation: u64,
        upto: u64,
        result: Result<(), ApplyError>,
        out: &mut Vec<Action>,
    ) {
        if self.latched || generation != self.owner_generation {
            self.dropped_completions = self.dropped_completions.saturating_add(1);
            return;
        }
        if let Err(err) = result {
            self.latch(format!("apply failed: {err}"), out);
            return;
        }
        if upto <= self.applied {
            self.dropped_completions = self.dropped_completions.saturating_add(1);
            return;
        }
        if upto > self.apply_dispatched_upto {
            self.latch(
                format!(
                    "apply upto {upto} exceeds dispatched committed cut {}",
                    self.apply_dispatched_upto
                ),
                out,
            );
            return;
        }

        // Apply any committed ConfChangeV2 entries up through `upto` at the applier.
        let mut removed_self_as_leader = false;
        let cc_indices: Vec<u64> = self
            .pending_conf_changes
            .range((self.applied + 1)..=upto)
            .map(|(&k, _)| k)
            .collect();
        for idx in cc_indices {
            if let Some(bytes) = self.pending_conf_changes.remove(&idx) {
                let mut cc = ConfChangeV2::default();
                if let Err(err) = cc.merge_from_bytes(&bytes) {
                    self.latch(format!("corrupt ConfChangeV2 at {idx}: {err}"), out);
                    return;
                }
                match self.node.apply_conf_change(&cc) {
                    Ok(cs) => {
                        let still_voter =
                            cs.voters.contains(&self.id) || cs.voters_outgoing.contains(&self.id);
                        if self.role() == StateRole::Leader && !still_voter {
                            removed_self_as_leader = true;
                        }
                        self.storage.set_conf_state(cs);
                        self.conf_revision = self.conf_revision.saturating_add(1);
                    }
                    Err(err) => {
                        self.latch(format!("apply_conf_change at {idx} failed: {err}"), out);
                        return;
                    }
                }
            }
        }

        self.sync_storage_meta();
        if let Err(err) = self.node.advance_apply_to(upto) {
            self.latch(format!("advance_apply_to({upto}) failed: {err}"), out);
            return;
        }
        self.applied = upto;
        self.storage.set_applied_cut(upto);

        if removed_self_as_leader && self.role() == StateRole::Leader {
            for (token, fault) in self.reads.invalidate_leader_reads() {
                out.push(Action::ReadFailed { token, fault });
            }
            // `raft-rs` (`post_conf_change`, TODO(tbg)) does NOT step down a leader that just
            // removed itself when leaving a joint configuration. Proactively hand leadership via
            // `transfer_leader` to the best reachable active voter so the new voter set takes over
            // immediately without zombie-leader stall.
            if !self.disk_hung
                && let Some(best_voter) = self.best_self_removal_target(None)
            {
                self.last_self_removal_target = Some(best_voter);
                let _ = self.node.transfer_leader(best_voter);
            }
        }

        // Complete deferred orphan-joint recovery (R-40 / F4): if `become_leader` saw an unapplied
        // `EnterJoint` or pending-conf horizon (`applied < last_index`), retry `leave_joint_if_stuck`
        // once entries apply, and also close any injected stuck `auto_leave` joint state.
        if !self.disk_hung && self.role() == StateRole::Leader {
            if let Some(horizon) = self.orphan_joint_check_upto {
                let leave_res = self.node.leave_joint_if_stuck();
                if matches!(leave_res, Ok(JointLeave::Proposed)) || self.applied >= horizon {
                    self.orphan_joint_check_upto = None;
                }
            } else if self.is_in_joint()
                && self.storage.conf_state_now().auto_leave
                && !self.has_pending_conf()
            {
                let _ = self.node.leave_joint_if_stuck();
            }
        }

        let role = self.role();
        let term = self.term();
        for (token, outcome) in self.proposals.on_applied(upto, role, term) {
            let outcome = if self.disk_hung && matches!(outcome, Outcome::Applied(_)) {
                Outcome::ambiguous(Cause::RetryableRefusal(Refusal::Overloaded))
            } else {
                outcome
            };
            out.push(Action::Reply { token, outcome });
        }
        if !self.disk_hung {
            for (token, index, rterm) in self.reads.on_applied(upto, role, term) {
                out.push(Action::ReadReady {
                    token,
                    index,
                    term: rterm,
                });
            }
        }
        // Drain any follow-up Ready (e.g. paged committed entries or auto-leave conf change).
        self.drain_ready(out);
        if self.disk_hung {
            out.retain(|a| !matches!(a, Action::Send { .. } | Action::ReadReady { .. }));
        }
    }

    fn handle_entries_fetched(
        &mut self,
        generation: u64,
        term: u64,
        ctx: GetEntriesContext,
        entries: Vec<Entry>,
        out: &mut Vec<Action>,
    ) {
        if self.latched {
            self.dropped_fetches = self.dropped_fetches.saturating_add(1);
            return;
        }
        if generation != self.owner_generation || term != self.term() || !ctx.can_async() {
            // Stale fetch completion from another term or owner generation: drop cleanly.
            self.dropped_fetches = self.dropped_fetches.saturating_add(1);
            return;
        }
        self.storage.insert_fetched(&entries);
        self.sync_storage_meta();
        let _ = self.node.on_entries_fetched(ctx);
        self.storage.release_fetch_pins();
        self.drain_ready(out);
        if self.disk_hung {
            out.retain(|a| !matches!(a, Action::Send { .. } | Action::ReadReady { .. }));
        }
    }

    fn sync_storage_meta(&self) {
        self.storage
            .set_generation_and_term(self.owner_generation, self.term());
    }

    fn drain_storage_requests(&self, out: &mut Vec<Action>) {
        for req in self.storage.take_fetches() {
            out.push(Action::FetchEntries {
                generation: req.generation,
                term: req.term,
                low: req.low,
                high: req.high,
                max_size: req.max_size,
                ctx: req.ctx,
            });
        }
        for (request_index, to) in self.storage.take_snapshot_requests() {
            out.push(Action::FetchSnapshot { request_index, to });
        }
    }

    fn check_state_transitions(&mut self, out: &mut Vec<Action>) {
        let role = self.role();
        let term = self.term();
        let leader = self.leader_id();
        let became_leader =
            role == StateRole::Leader && (role != self.last_role || term != self.last_term);
        if role != self.last_role || term != self.last_term {
            self.proposals.on_role_or_term_change(role, term);
            for (token, fault) in self.reads.on_role_or_term_change(role, term) {
                out.push(Action::ReadFailed { token, fault });
            }
        }
        if leader != self.last_leader || term != self.last_term {
            out.push(Action::LeaderChanged { leader, term });
        }
        self.last_role = role;
        self.last_term = term;
        self.last_leader = leader;
        if role != StateRole::Leader {
            self.orphan_joint_check_upto = None;
            self.last_self_removal_target = None;
        } else if became_leader {
            self.last_self_removal_target = None;
            // Mandatory R-40 / audit finding F4 guard: every newly elected leader immediately
            // invokes `SeamedNode::leave_joint_if_stuck`. If an `EnterJoint` or uncommitted entry
            // has not yet applied (`applied < last_index`), record the election horizon so
            // `handle_applied` finishes leaving the orphan joint configuration as soon as it applies.
            match self.node.leave_joint_if_stuck() {
                Ok(JointLeave::Proposed) => {
                    self.orphan_joint_check_upto = None;
                }
                _ => {
                    let horizon = self.last_index();
                    if self.applied < horizon {
                        self.orphan_joint_check_upto = Some(horizon);
                    } else {
                        self.orphan_joint_check_upto = None;
                    }
                }
            }
        }
    }

    /// Picks the best remaining active voter to receive leadership when this leader removed itself
    /// by leaving joint consensus, preferring `recent_active` (reachable) voters with highest
    /// durable `match` index and rotating past `skip` when another active voter exists.
    fn best_self_removal_target(&self, skip: Option<u64>) -> Option<u64> {
        let cs = self.storage.conf_state_now();
        let prs = self.node.raw().raft.prs();
        let candidates: Vec<u64> = cs
            .voters
            .iter()
            .copied()
            .filter(|&v| v != self.id)
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let pick = |allow_skip: bool| {
            candidates
                .iter()
                .copied()
                .filter(|&v| allow_skip || Some(v) != skip)
                .max_by_key(|&v| {
                    let (active, matched) = prs
                        .get(v)
                        .map(|pr| (pr.recent_active, pr.matched))
                        .unwrap_or((false, 0));
                    (active, matched, std::cmp::Reverse(v))
                })
        };
        pick(false).or_else(|| pick(true))
    }

    /// Global Constraint 1 + strict PR-2 Ready driver loop.
    fn drain_ready(&mut self, out: &mut Vec<Action>) {
        self.drain_storage_requests(out);
        self.check_state_transitions(out);

        for _ in 0..MAX_READY_LOOPS {
            if self.latched || !self.node.has_ready() {
                break;
            }
            self.sync_storage_meta();
            let mut rd = match self.node.ready() {
                Ok(rd) => rd,
                Err(err) => {
                    self.latch(format!("ready() failed: {err}"), out);
                    return;
                }
            };
            self.drain_storage_requests(out);

            let number = rd.number();
            let must_sync = rd.must_sync();
            let hs = rd.hs().cloned();
            let entries = rd.take_entries();
            let snapshot = if rd.snapshot().is_empty() {
                None
            } else {
                Some(rd.snapshot().clone())
            };
            let committed_entries = rd.take_committed_entries();
            let mut all_messages = rd.take_messages();
            all_messages.extend(rd.take_persisted_messages());
            let read_states = rd.take_read_states();

            // Update in-memory ReplicaStorage view BEFORE `advance_append_async(rd)`.
            if let Some(ref snap) = snapshot
                && let Err(err) = self.storage.apply_snapshot(snap)
            {
                self.node.advance_append_async(rd);
                self.latch(format!("apply_snapshot failed: {err}"), out);
                return;
            }
            if !entries.is_empty() {
                match self.storage.append(&entries) {
                    Ok(_) => {}
                    Err(StorageAppendError::CommittedPrefix { committed, got }) => {
                        self.node.advance_append_async(rd);
                        self.latch(
                            format!(
                                "refused to truncate committed prefix: committed={committed}, got={got}"
                            ),
                            out,
                        );
                        return;
                    }
                    Err(err) => {
                        self.node.advance_append_async(rd);
                        self.latch(format!("storage append failed: {err:?}"), out);
                        return;
                    }
                }
            }
            if let Some(ref h) = hs {
                self.storage.set_hard_state(h.clone());
                let safe_commit = h.commit.min(self.storage.last_index_now());
                self.storage.note_committed(safe_commit);
            }

            // Always `advance_append_async` (returns `()`). `LightReady` is never used.
            self.node.advance_append_async(rd);
            self.drain_storage_requests(out);
            self.check_state_transitions(out);

            // Committed entries returned in `Ready` are guaranteed `<= min(committed, persisted)`
            // because `max_apply_unpersisted_log_limit == 0` is enforced by `SeamedNode`.
            let mut dispatched_apply = false;
            if !committed_entries.is_empty() {
                let certified_last = self.ready_queue.certified_last_index();
                let mut to_apply = Vec::new();
                for e in committed_entries {
                    if e.index > certified_last {
                        self.latch(
                            format!(
                                "committed entry {} exceeds locally certified last index {certified_last}",
                                e.index
                            ),
                            out,
                        );
                        return;
                    }
                    if e.index <= self.apply_dispatched_upto {
                        continue;
                    }
                    self.storage.note_committed(e.index);
                    if e.get_entry_type() == EntryType::EntryConfChangeV2 {
                        self.pending_conf_changes.insert(e.index, e.data.clone());
                    }
                    for (token, outcome) in self.proposals.on_committed_entry(e.index, e.term) {
                        out.push(Action::Reply { token, outcome });
                    }
                    self.apply_dispatched_upto = e.index;
                    to_apply.push(e);
                }
                if !to_apply.is_empty() {
                    dispatched_apply = true;
                    out.push(Action::Apply {
                        generation: self.owner_generation,
                        entries: to_apply,
                    });
                }
            }

            // Strict PR-2: any Ready carrying entries, snapshot, hard_state, or must_sync MUST be
            // persisted and certified before ANY of its messages leave.
            let needs_persist =
                must_sync || !entries.is_empty() || snapshot.is_some() || hs.is_some();
            if needs_persist {
                let written_last_index = entries.last().map(|e| e.index);
                let snapshot_index = snapshot.as_ref().map(|s| s.get_metadata().index);
                self.ready_queue.push(PendingReady {
                    number,
                    needs_wal: true,
                    held_messages: all_messages,
                    held_read_states: read_states,
                    written_last_index,
                    snapshot_index,
                });
                out.push(Action::Persist {
                    generation: self.owner_generation,
                    number,
                    snapshot,
                    entries,
                    hard_state: hs,
                    must_sync,
                });
            } else if !self.ready_queue.is_empty() {
                // Earlier write Ready is still in flight; queue behind it so cumulative
                // `on_persist_ready` never certifies ahead of the WAL frontier.
                self.ready_queue.push(PendingReady {
                    number,
                    needs_wal: false,
                    held_messages: all_messages,
                    held_read_states: read_states,
                    written_last_index: None,
                    snapshot_index: None,
                });
            } else {
                // Pure no-write Ready with nothing pending ahead (e.g. heartbeat, pre-vote,
                // heartbeat response, or committed-entries-only Ready): complete in order without
                // touching disk.
                self.ready_queue.note_immediate_ready(number);
                if let Err(err) = self.node.on_persist_ready(number) {
                    self.latch(format!("on_persist_ready({number}) failed: {err}"), out);
                    return;
                }
                for msg in all_messages {
                    out.push(Action::Send {
                        to: msg.to,
                        message: msg,
                    });
                }
                let role = self.role();
                let term = self.term();
                for rs in read_states {
                    if let Some((token, index, rterm)) = self.reads.on_read_state_checked(
                        &rs.request_ctx,
                        rs.index,
                        self.id,
                        role,
                        term,
                        self.applied,
                    ) {
                        out.push(Action::ReadReady {
                            token,
                            index,
                            term: rterm,
                        });
                    }
                }
            }

            // Respect `max_committed_size_per_ready` paging: after dispatching one page of
            // committed entries for durable apply, stop draining further apply pages in this turn
            // so `Event::Applied` drives the next page cleanly.
            if dispatched_apply {
                break;
            }
        }
    }

    fn latch(&mut self, reason: String, out: &mut Vec<Action>) {
        if self.latched {
            return;
        }
        self.latched = true;
        self.ready_queue.discard_all();
        for (token, outcome) in self.proposals.on_latch() {
            out.push(Action::Reply { token, outcome });
        }
        for (token, fault) in self.reads.on_latch() {
            out.push(Action::ReadFailed { token, fault });
        }
        out.push(Action::Latched { reason });
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn group(&self) -> u64 {
        self.group
    }

    pub fn owner_generation(&self) -> u64 {
        self.owner_generation
    }

    pub fn role(&self) -> StateRole {
        self.node.raw().raft.state
    }

    pub fn term(&self) -> u64 {
        self.node.raw().raft.term
    }

    pub fn leader_id(&self) -> u64 {
        self.node.raw().raft.leader_id
    }

    pub fn committed_index(&self) -> u64 {
        self.node.raw().raft.raft_log.committed
    }

    pub fn commit_index(&self) -> u64 {
        self.committed_index()
    }

    pub fn first_index(&self) -> u64 {
        self.storage.first_index_now()
    }

    pub fn ignored_snapshots(&self) -> u64 {
        self.ignored_snapshots
    }

    pub fn refused_snapshots(&self) -> u64 {
        self.refused_snapshots
    }

    pub fn restore_fast_forwards(&self) -> u64 {
        self.restore_fast_forwards
    }

    pub fn applied_index(&self) -> u64 {
        self.applied
    }

    /// Returns the quorum-confirmed commit index for a pending `ReadIndex` token if quorum
    /// confirmation arrived and the round is waiting for local durable apply (`D7.2-4`).
    pub fn confirmed_read_index(&self, token: u64) -> Option<u64> {
        self.reads.confirmed_index(token)
    }

    pub fn persisted_index(&self) -> u64 {
        self.node.raw().raft.raft_log.persisted
    }

    pub fn last_index(&self) -> u64 {
        self.node.raw().raft.raft_log.last_index()
    }

    pub fn conf_state(&self) -> ConfState {
        self.storage.conf_state_now()
    }

    pub fn conf_revision(&self) -> u64 {
        self.conf_revision
    }

    pub fn has_pending_conf(&self) -> bool {
        self.node.raw().raft.has_pending_conf()
    }

    /// True iff this node's current applied configuration is in joint consensus (`voters_outgoing`
    /// non-empty).
    pub fn is_in_joint(&self) -> bool {
        !self.storage.conf_state_now().voters_outgoing.is_empty()
    }

    /// Durable `match` index reported by `raft-rs` progress tracking for `peer`, if known.
    /// Under strict PR-2, a peer's `MsgAppendResponse` leaves only after durable persistence, so
    /// this index reflects durable replication progress (`D7.2-9`).
    pub fn peer_match_index(&self, peer: u64) -> Option<u64> {
        self.node.raw().raft.prs().get(peer).map(|pr| pr.matched)
    }

    /// Directly invokes [`SeamedNode::leave_joint_if_stuck`] (R-40 / finding F4) and drains any
    /// resulting `Ready` actions.
    pub fn leave_joint_if_stuck(&mut self) -> Result<(JointLeave, Vec<Action>), CallError> {
        let mut out = Vec::new();
        if self.latched || self.disk_hung {
            return Ok((JointLeave::NotLeader, out));
        }
        self.sync_storage_meta();
        let status = self.node.leave_joint_if_stuck()?;
        if status == JointLeave::Proposed {
            self.drain_ready(&mut out);
        }
        Ok((status, out))
    }

    pub fn is_latched(&self) -> bool {
        self.latched
    }

    /// Whether the hung-disk watchdog currently marks this voter's write domain hung (transient;
    /// never latched, `D7.1-16`, R-31).
    pub fn is_disk_hung(&self) -> bool {
        self.disk_hung
    }

    /// Whether this voter is ready to participate in elections and persistence-dependent responses
    /// (`!is_latched() && !is_disk_hung()`).
    pub fn is_voter_ready(&self) -> bool {
        !self.latched && !self.disk_hung
    }

    /// Whether startup replay of committed-but-unapplied entries has completed so client proposals
    /// and reads may be served.
    pub fn is_serving(&self) -> bool {
        !self.latched && !self.disk_hung && self.applied >= self.replay_target
    }

    /// Current leadership [`FenceToken`] if this node is the live active-voter leader, `None`
    /// otherwise.
    pub fn fence_token(&self) -> Option<FenceToken> {
        let cs = self.storage.conf_state_now();
        let is_active_voter = cs.voters.contains(&self.id) || cs.voters_outgoing.contains(&self.id);
        if self.is_serving() && self.role() == StateRole::Leader && is_active_voter {
            Some(FenceToken {
                group: self.group,
                term: self.term(),
                revision: self.conf_revision,
            })
        } else {
            None
        }
    }

    pub fn held_message_count(&self) -> usize {
        self.ready_queue.held_message_count()
    }

    pub fn pending_persist_count(&self) -> usize {
        self.ready_queue.pending_count()
    }

    pub fn dropped_completions(&self) -> u64 {
        self.dropped_completions
    }

    pub fn dropped_fetches(&self) -> u64 {
        self.dropped_fetches
    }

    pub fn storage(&self) -> &ReplicaStorage {
        &self.storage
    }

    pub fn verify_profile(&self) -> Result<(), ProfileRefusal> {
        self.node.verify_profile()
    }
}

// ------------------------------------------------------------------------------------------------
// Bounded-work owner turn scheduler (sans-IO, fair priority for ticks, completions, peer progress)
// ------------------------------------------------------------------------------------------------

/// Per-turn work budget for [`OwnerInbox::drive_turn`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TurnBudget {
    pub max_events: usize,
    pub max_bytes: usize,
    pub max_apply_entries: usize,
}

impl Default for TurnBudget {
    fn default() -> TurnBudget {
        TurnBudget {
            max_events: 32,
            max_bytes: 8 * 1024 * 1024,
            max_apply_entries: 64,
        }
    }
}

/// Recorded virtual/logical timestamps of one tick processed by [`OwnerInbox::drive_turn`]:
/// scheduled time, delivered time to `ReplicaCore`, and emitted time of its outbound actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TickTiming {
    pub scheduled_ns: u64,
    pub delivered_ns: u64,
    pub emitted_ns: u64,
}

/// Result of one bounded owner turn.
#[derive(Debug)]
pub struct TurnReport {
    pub actions: Vec<Action>,
    pub ticks: Vec<TickTiming>,
    pub events_processed: usize,
    pub bytes_processed: usize,
}

/// Sans-IO bounded-work owner inbox wrapping a [`ReplicaCore`].
/// Enforces priority lanes with fairness and bounded apply scheduling: (1) ticks, (2) durability/
/// apply/fetch completions, (3) peer messages (with a reserved peer progress slot when peers are
/// waiting so saturated completions cannot starve peers), (4) client proposals and reads, plus
/// bounded apply-entry emission (`TurnBudget::max_apply_entries`) (`O103-1`).
pub struct OwnerInbox {
    core: ReplicaCore,
    max_queue_len: usize,
    max_queue_bytes: usize,
    ticks: VecDeque<u64>,
    completions: VecDeque<Event>,
    peers: VecDeque<(PeerMessage, usize)>,
    peer_bytes: usize,
    clients: VecDeque<(Event, usize)>,
    client_bytes: usize,
    /// Committed-and-persisted entries buffered to honor [`TurnBudget::max_apply_entries`].
    pending_apply: VecDeque<(u64, Entry)>,
}

fn event_byte_estimate(ev: &Event) -> usize {
    match ev {
        Event::Propose { payload, .. } => payload.len(),
        Event::Message(m) => m.entries.iter().map(|e| e.data.len()).sum::<usize>() + 64,
        Event::SnapshotBuilt { snapshot, .. } | Event::SnapshotPlanReady { snapshot, .. } => {
            snapshot.data.len() + 64
        }
        Event::EntriesFetched { entries, .. } => {
            entries.iter().map(|e| e.data.len()).sum::<usize>() + 64
        }
        _ => 64,
    }
}

impl OwnerInbox {
    pub fn new(core: ReplicaCore, max_queue_len: usize, max_queue_bytes: usize) -> OwnerInbox {
        OwnerInbox {
            core,
            max_queue_len,
            max_queue_bytes,
            ticks: VecDeque::new(),
            completions: VecDeque::new(),
            peers: VecDeque::new(),
            peer_bytes: 0,
            clients: VecDeque::new(),
            client_bytes: 0,
            pending_apply: VecDeque::new(),
        }
    }

    pub fn core(&self) -> &ReplicaCore {
        &self.core
    }

    pub fn core_mut(&mut self) -> &mut ReplicaCore {
        &mut self.core
    }

    pub fn pending_apply_entries(&self) -> usize {
        self.pending_apply.len()
    }

    pub fn pending_peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Enqueues a scheduled tick timestamp (never dropped by client/peer pressure).
    pub fn push_tick(&mut self, scheduled_ns: u64) {
        self.ticks.push_back(scheduled_ns);
    }

    /// Enqueues an internal completion (`Persisted`, `Applied`, `EntriesFetched`, `SnapshotBuilt`).
    pub fn push_completion(&mut self, event: Event) {
        self.completions.push_back(event);
    }

    /// Enqueues an inbound peer Raft message if within the bounded peer lane.
    pub fn push_peer(&mut self, msg: PeerMessage) -> Result<(), Box<PeerMessage>> {
        let bytes = msg.entries.iter().map(|e| e.data.len()).sum::<usize>() + 64;
        if self.peers.len() >= self.max_queue_len
            || self.peer_bytes.saturating_add(bytes) > self.max_queue_bytes
        {
            return Err(Box::new(msg));
        }
        self.peer_bytes = self.peer_bytes.saturating_add(bytes);
        self.peers.push_back((msg, bytes));
        Ok(())
    }

    /// Enqueues a client request (`Propose`, `ProposeConfChange`, `ReadIndex`) if within bounds.
    pub fn push_client(&mut self, event: Event) -> Result<(), Box<Event>> {
        let bytes = event_byte_estimate(&event);
        if self.clients.len() >= self.max_queue_len
            || self.client_bytes.saturating_add(bytes) > self.max_queue_bytes
        {
            return Err(Box::new(event));
        }
        self.client_bytes = self.client_bytes.saturating_add(bytes);
        self.clients.push_back((event, bytes));
        Ok(())
    }

    fn route_actions(&mut self, emitted: Vec<Action>, out: &mut Vec<Action>) {
        for act in emitted {
            match act {
                Action::Apply {
                    generation,
                    entries,
                } => {
                    for e in entries {
                        self.pending_apply.push_back((generation, e));
                    }
                }
                Action::Latched { reason } => {
                    self.pending_apply.clear();
                    out.push(Action::Latched { reason });
                }
                other => out.push(other),
            }
        }
    }

    fn flush_bounded_apply(&mut self, max_apply_entries: usize, out: &mut Vec<Action>) {
        if self.core.is_latched() {
            self.pending_apply.clear();
            return;
        }
        let limit = max_apply_entries.max(1);
        let mut batch = Vec::new();
        let mut batch_gen: Option<u64> = None;
        while batch.len() < limit {
            let Some(&(generation, _)) = self.pending_apply.front() else {
                break;
            };
            if batch_gen.is_some_and(|g| g != generation) {
                break;
            }
            let (g, entry) = self.pending_apply.pop_front().expect("front");
            batch_gen = Some(g);
            batch.push(entry);
        }
        if let Some(generation) = batch_gen
            && !batch.is_empty()
        {
            out.push(Action::Apply {
                generation,
                entries: batch,
            });
        }
    }

    /// Processes up to `budget` work in priority order: ticks -> completions -> peers -> clients,
    /// using `now_ns` as the timestamp for tick delivery and emission.
    pub fn drive_turn(&mut self, now_ns: u64, budget: TurnBudget) -> TurnReport {
        self.drive_turn_with_clock(|| now_ns, budget)
    }

    /// Processes up to `budget` work in priority order (ticks -> completions -> peers -> clients),
    /// consulting `clock_ns` separately on tick delivery and tick emission so scheduled, delivered,
    /// and emitted tick timestamps are distinctly recorded, and bounding emitted `Action::Apply`
    /// entries by `budget.max_apply_entries`.
    pub fn drive_turn_with_clock(
        &mut self,
        mut clock_ns: impl FnMut() -> u64,
        budget: TurnBudget,
    ) -> TurnReport {
        let mut actions = Vec::new();
        let mut ticks = Vec::new();
        let mut events_processed = 0usize;
        let mut bytes_processed = 0usize;

        // 1. Ticks first (highest priority, never starved).
        while events_processed < budget.max_events {
            let Some(scheduled_ns) = self.ticks.pop_front() else {
                break;
            };
            let delivered_ns = clock_ns();
            let emitted = self.core.on_event(Event::Tick);
            let emitted_ns = clock_ns();
            self.route_actions(emitted, &mut actions);
            ticks.push(TickTiming {
                scheduled_ns,
                delivered_ns,
                emitted_ns,
            });
            events_processed += 1;
        }

        // 2. Completions second, reserving one slot for peer progress when peers are queued and
        //    remaining event budget allows so saturated completions never starve peer progress.
        let completion_limit =
            if !self.peers.is_empty() && budget.max_events.saturating_sub(events_processed) >= 2 {
                budget.max_events - 1
            } else {
                budget.max_events
            };
        while events_processed < completion_limit {
            let Some(ev) = self.completions.pop_front() else {
                break;
            };
            let bytes = event_byte_estimate(&ev);
            let emitted = self.core.on_event(ev);
            self.route_actions(emitted, &mut actions);
            events_processed += 1;
            bytes_processed = bytes_processed.saturating_add(bytes);
            if bytes_processed >= budget.max_bytes {
                break;
            }
        }

        // 3. Peer messages third (bounded by count and bytes).
        while events_processed < budget.max_events && bytes_processed < budget.max_bytes {
            let Some((msg, bytes)) = self.peers.pop_front() else {
                break;
            };
            self.peer_bytes = self.peer_bytes.saturating_sub(bytes);
            let emitted = self.core.on_event(Event::Message(msg));
            self.route_actions(emitted, &mut actions);
            events_processed += 1;
            bytes_processed = bytes_processed.saturating_add(bytes);
        }

        // 4. Client proposals and reads last (bounded by count and bytes).
        while events_processed < budget.max_events && bytes_processed < budget.max_bytes {
            let Some((ev, bytes)) = self.clients.pop_front() else {
                break;
            };
            self.client_bytes = self.client_bytes.saturating_sub(bytes);
            let emitted = self.core.on_event(ev);
            self.route_actions(emitted, &mut actions);
            events_processed += 1;
            bytes_processed = bytes_processed.saturating_add(bytes);
        }

        // 5. Schedule at most `budget.max_apply_entries` committed-and-persisted entries this turn.
        self.flush_bounded_apply(budget.max_apply_entries, &mut actions);

        TurnReport {
            actions,
            ticks,
            events_processed,
            bytes_processed,
        }
    }
}
