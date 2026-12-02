//! Sans-IO per-group membership controller, safe leader-transfer guard (`D3-1`, R-42), atomic
//! applied-configuration metadata codec, and Version 2 `Membership.tla` schedule replay
//! (`I-rmodel-12`) (Task 2.14).
//!
//! This module performs zero ambient I/O (`cargo xtask lint-seams`).
//!
//! # Guarantees
//!
//! 1. **Safe learner-first workflow (`D7.2-9`):** Add learner -> wait for durable catch-up
//!    (`peer_match_index >= commit_index`, by log inside retained tail or snapshot beyond it) ->
//!    enter joint consensus (`AddNode(new) + RemoveNode(old)`) -> leave joint.
//! 2. **Never remove before catch-up (`D7.2-9`):** Removing a voter directly or promoting a learner
//!    whose durable match is below the commit index is refused with a typed [`MembershipError`].
//! 3. **Single change in flight (`SingleChangeInFlight`, audit F5):** Refuses proposing a new
//!    membership change while `core.has_pending_conf()` or `core.is_in_joint()`.
//! 4. **Orphan joint recovery (R-40 / F4):** [`MembershipController::leave_joint_if_stuck`] and
//!    [`MembershipController::on_leader_or_apply`] invoke [`crate::seam::SeamedNode::leave_joint_if_stuck`]
//!    so an orphan joint configuration after a leader change is always left by the new leader.
//! 5. **Safe leader transfer (`D3-1`, R-42 `G-P2-14`):** [`LeaderTransferGuard`] never picks an
//!    unavailable, latched, stale-contact, or lagging target and enforces a transfer cooldown.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use raft::StateRole;
use raft::eraftpb::{
    ConfChangeSingle, ConfChangeTransition, ConfChangeType, ConfChangeV2, ConfState,
};
use raft::protocompat::PbMessageExt;
use sp_model::{Cause, Fault, Id, InvalidReason, Stage};
use sp_sim::schedule::{
    EventOutcome, MembershipEvent, ReplayReport, Schedule, ScheduleEvent, ScheduleModel,
};
use sp_sim::{Disk, DiskError, Seed, SimRng};

use crate::net::wire::{PEER_LAYOUT_VERSION_V1, PEER_WIRE_VERSION_V1, crc32c};
use crate::node::{Action, Event, ReplicaConfig, ReplicaCore};
use crate::seam::{JointLeave, RngTimeouts};
use crate::snapshot::{ControlMembership, MemberRecord, MemberRole};
use crate::storage::ReplicaStorage;

/// File name of the atomic applied-cut + configuration + revision metadata record.
pub const APPLIED_CONF_FILE: &str = "APPLIED_CONF";

/// Four-byte magic for [`AppliedConfMeta`] (`"SPAC"`).
pub const APPLIED_CONF_MAGIC: [u8; 4] = *b"SPAC";

/// Binary version of [`AppliedConfMeta`].
pub const APPLIED_CONF_VERSION: u16 = 1;

// ------------------------------------------------------------------------------------------------
// Atomic Applied-Cut + Configuration + Revision Metadata Record
// ------------------------------------------------------------------------------------------------

/// Atomic metadata record persisted in the same transaction as a group's durable applied cut so
/// restart recovers the exact `(applied_index, applied_term, conf_revision, conf_state)` at the
/// applied index (Task 2.14, PR-8).
#[derive(Clone, Debug, PartialEq)]
pub struct AppliedConfMeta {
    pub applied_index: u64,
    pub applied_term: u64,
    pub conf_revision: u64,
    pub conf_state: ConfState,
}

impl AppliedConfMeta {
    /// Encodes `self` into its canonical `"SPAC"` v1 byte representation with trailing CRC-32C.
    pub fn encode(&self) -> Vec<u8> {
        let cs_bytes = self
            .conf_state
            .write_to_bytes()
            .expect("ConfState protobuf encode");
        let mut out = Vec::with_capacity(38 + cs_bytes.len());
        out.extend_from_slice(&APPLIED_CONF_MAGIC);
        out.extend_from_slice(&APPLIED_CONF_VERSION.to_le_bytes());
        out.extend_from_slice(&self.applied_index.to_le_bytes());
        out.extend_from_slice(&self.applied_term.to_le_bytes());
        out.extend_from_slice(&self.conf_revision.to_le_bytes());
        out.extend_from_slice(&(cs_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&cs_bytes);
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    /// Strictly decodes and verifies an [`AppliedConfMeta`] byte slice.
    pub fn decode(bytes: &[u8]) -> Result<AppliedConfMeta, String> {
        if bytes.len() < 38 {
            return Err("truncated AppliedConfMeta".to_owned());
        }
        let (body, tail) = bytes.split_at(bytes.len() - 4);
        let want_crc = u32::from_le_bytes(tail.try_into().expect("4 bytes"));
        if crc32c(body) != want_crc {
            return Err("AppliedConfMeta CRC-32C mismatch".to_owned());
        }
        if body[0..4] != APPLIED_CONF_MAGIC {
            return Err("bad AppliedConfMeta magic".to_owned());
        }
        let ver = u16::from_le_bytes([body[4], body[5]]);
        if ver != APPLIED_CONF_VERSION {
            return Err(format!("unsupported AppliedConfMeta version {ver}"));
        }
        let applied_index = u64::from_le_bytes(body[6..14].try_into().expect("8"));
        let applied_term = u64::from_le_bytes(body[14..22].try_into().expect("8"));
        let conf_revision = u64::from_le_bytes(body[22..30].try_into().expect("8"));
        if conf_revision == 0 {
            return Err("AppliedConfMeta conf_revision must be nonzero".to_owned());
        }
        let cs_len = u32::from_le_bytes(body[30..34].try_into().expect("4")) as usize;
        if 34usize.checked_add(cs_len) != Some(body.len()) {
            return Err("AppliedConfMeta length mismatch".to_owned());
        }
        let mut conf_state = ConfState::default();
        conf_state
            .merge_from_bytes(&body[34..34 + cs_len])
            .map_err(|e| format!("decode ConfState in AppliedConfMeta: {e}"))?;
        Ok(AppliedConfMeta {
            applied_index,
            applied_term,
            conf_revision,
            conf_state,
        })
    }

    /// Atomically persists `(applied_index, applied_term, conf_revision, conf_state)` to
    /// `<dir>/APPLIED_CONF` on `disk` (write temp, `sync_data`, rename, `sync_dir`).
    pub fn persist_in_disk<D: Disk>(&self, disk: &mut D, dir: &Path) -> Result<(), String> {
        let encoded = self.encode();
        let tmp = dir.join("APPLIED_CONF.tmp");
        let dst = dir.join(APPLIED_CONF_FILE);
        let _ = disk.remove(&tmp);
        let f = disk
            .create(&tmp)
            .map_err(|e| format!("create APPLIED_CONF.tmp: {e}"))?;
        disk.write_all_at(f, 0, &encoded)
            .map_err(|e| format!("write APPLIED_CONF.tmp: {e}"))?;
        disk.sync_data(f)
            .map_err(|e| format!("sync APPLIED_CONF.tmp: {e}"))?;
        disk.rename(&tmp, &dst)
            .map_err(|e| format!("rename APPLIED_CONF: {e}"))?;
        disk.sync_dir(dir)
            .map_err(|e| format!("sync APPLIED_CONF dir: {e}"))?;
        Ok(())
    }

    /// Loads `<dir>/APPLIED_CONF` from `disk`, returning `Ok(None)` if absent.
    pub fn load_from_disk<D: Disk>(
        disk: &mut D,
        dir: &Path,
    ) -> Result<Option<AppliedConfMeta>, String> {
        let path = dir.join(APPLIED_CONF_FILE);
        match disk.open(&path) {
            Ok(f) => {
                let len = disk.len(f).map_err(|e| format!("len APPLIED_CONF: {e}"))? as usize;
                let mut buf = vec![0u8; len];
                if len > 0 {
                    disk.read_exact_at(f, 0, &mut buf)
                        .map_err(|e| format!("read APPLIED_CONF: {e}"))?;
                }
                Ok(Some(AppliedConfMeta::decode(&buf)?))
            }
            Err(DiskError::NotFound) => Ok(None),
            Err(e) => Err(format!("open APPLIED_CONF: {e}")),
        }
    }
}

// ------------------------------------------------------------------------------------------------
// Membership Controller (`D7.2-9`, `D3-4`, R-40)
// ------------------------------------------------------------------------------------------------

/// Typed refusal returned by [`MembershipController`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MembershipError {
    NotLeader {
        leader: u64,
    },
    ChangeInFlight {
        reason: String,
    },
    RemoveBeforeCatchUp {
        voter: u64,
        reason: String,
    },
    ReplacementNotCaughtUp {
        learner: u64,
        matched: u64,
        required_commit: u64,
    },
    NotALearner {
        raft_id: u64,
    },
    NotAVoter {
        raft_id: u64,
    },
    AlreadyMember {
        raft_id: u64,
    },
    PlacementViolation(String),
    UnauthorizedLearner {
        raft_id: u64,
    },
    CoreLatched,
    InvalidChange(String),
}

impl fmt::Display for MembershipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLeader { leader } => write!(f, "not leader (current leader={leader})"),
            Self::ChangeInFlight { reason } => {
                write!(f, "membership change already in flight: {reason}")
            }
            Self::RemoveBeforeCatchUp { voter, reason } => write!(
                f,
                "refused removing voter {voter} before replacement caught up (D7.2-9): {reason}"
            ),
            Self::ReplacementNotCaughtUp {
                learner,
                matched,
                required_commit,
            } => write!(
                f,
                "refused promoting learner {learner}: durable match {matched} < required commit {required_commit} (D7.2-9)"
            ),
            Self::NotALearner { raft_id } => {
                write!(f, "member {raft_id} is not a current learner")
            }
            Self::NotAVoter { raft_id } => write!(f, "member {raft_id} is not a current voter"),
            Self::AlreadyMember { raft_id } => {
                write!(f, "member {raft_id} is already in the configuration")
            }
            Self::PlacementViolation(msg) => write!(f, "placement invariant violation: {msg}"),
            Self::UnauthorizedLearner { raft_id } => write!(
                f,
                "learner {raft_id} is not authorized in control membership record"
            ),
            Self::CoreLatched => write!(f, "replica core is latched"),
            Self::InvalidChange(msg) => write!(f, "invalid membership change: {msg}"),
        }
    }
}

impl std::error::Error for MembershipError {}

impl From<MembershipError> for Fault {
    fn from(err: MembershipError) -> Fault {
        let cause = match err {
            MembershipError::NotLeader { .. } => Cause::NoLeader,
            MembershipError::CoreLatched => Cause::Latched,
            MembershipError::ChangeInFlight { .. }
            | MembershipError::RemoveBeforeCatchUp { .. }
            | MembershipError::ReplacementNotCaughtUp { .. } => Cause::Conflict,
            _ => Cause::Invalid(InvalidReason::Route),
        };
        Fault::at(Stage::NotCommitted, cause)
    }
}

/// Sans-IO per-group membership controller enforcing single-change-in-flight, learner catch-up
/// before promotion/removal (`D7.2-9`), distinct-node placement, and orphan-joint leave (R-40).
#[derive(Clone, Debug)]
pub struct MembershipController {
    group: u64,
    /// Commit index observed when a learner was added (`learner_id -> min_commit_at_add`).
    learner_add_commit: BTreeMap<u64, u64>,
}

impl MembershipController {
    pub fn new(group: u64) -> MembershipController {
        MembershipController {
            group,
            learner_add_commit: BTreeMap::new(),
        }
    }

    pub const fn group(&self) -> u64 {
        self.group
    }

    /// Returns true iff `core` currently has an unapplied configuration change in flight or is in
    /// a joint configuration (`SingleChangeInFlight`, audit F5).
    pub fn is_in_flight(&self, core: &ReplicaCore) -> bool {
        core.has_pending_conf() || core.is_in_joint()
    }

    fn require_leader_idle(&self, core: &ReplicaCore) -> Result<(), MembershipError> {
        if core.is_latched() {
            return Err(MembershipError::CoreLatched);
        }
        if core.role() != StateRole::Leader {
            return Err(MembershipError::NotLeader {
                leader: core.leader_id(),
            });
        }
        if core.is_in_joint() {
            return Err(MembershipError::ChangeInFlight {
                reason: "configuration is currently in joint consensus".to_owned(),
            });
        }
        if core.has_pending_conf() {
            return Err(MembershipError::ChangeInFlight {
                reason: "an unapplied configuration change is pending".to_owned(),
            });
        }
        Ok(())
    }

    /// Verifies that `learner_id`'s durable `match` index on `core` has reached `required_commit`.
    pub fn check_learner_caught_up(
        core: &ReplicaCore,
        learner_id: u64,
        required_commit: u64,
    ) -> Result<u64, MembershipError> {
        let cs = core.conf_state();
        if !cs.learners.contains(&learner_id) {
            return Err(MembershipError::NotALearner {
                raft_id: learner_id,
            });
        }
        let matched = core.peer_match_index(learner_id).unwrap_or(0);
        if matched < required_commit {
            return Err(MembershipError::ReplacementNotCaughtUp {
                learner: learner_id,
                matched,
                required_commit,
            });
        }
        Ok(matched)
    }

    /// Step 1 of replacement: proposes adding `learner_id` (which must be authorized as a
    /// bootstrapping learner in `membership`) as a Raft learner, recording the current commit
    /// index as its catch-up baseline.
    pub fn propose_add_learner(
        &mut self,
        core: &mut ReplicaCore,
        token: u64,
        learner_id: u64,
        membership: &ControlMembership,
    ) -> Result<Vec<Action>, MembershipError> {
        self.require_leader_idle(core)?;
        if learner_id == 0 {
            return Err(MembershipError::InvalidChange(
                "learner raft_id must be nonzero".to_owned(),
            ));
        }
        let Some(rec) = membership.get(learner_id) else {
            return Err(MembershipError::UnauthorizedLearner {
                raft_id: learner_id,
            });
        };
        if rec.format_version != PEER_WIRE_VERSION_V1
            || rec.layout_version != PEER_LAYOUT_VERSION_V1
        {
            return Err(MembershipError::UnauthorizedLearner {
                raft_id: learner_id,
            });
        }
        let cs = core.conf_state();
        if cs.voters.contains(&learner_id) || cs.learners.contains(&learner_id) {
            return Err(MembershipError::AlreadyMember {
                raft_id: learner_id,
            });
        }
        let change = ConfChangeV2 {
            transition: ConfChangeTransition::Auto as i32,
            changes: vec![ConfChangeSingle {
                change_type: ConfChangeType::AddLearnerNode as i32,
                node_id: learner_id,
            }],
            ..ConfChangeV2::default()
        };
        let commit_now = core.committed_index();
        self.learner_add_commit.insert(learner_id, commit_now);
        Ok(core.on_event(Event::ProposeConfChange { token, change }))
    }

    /// Step 2 of replacement: once `new_learner` has durably caught up (`matched >= commit_index`),
    /// proposes entering **joint consensus** `(C_old, (C_old \ {old_voter}) U {new_learner})`
    /// while validating distinct physical nodes (`node_of`). Refuses if `new_learner` has not
    /// caught up (`D7.2-9`), if another change is in flight, or if two voters would share a node.
    pub fn propose_replace_voter_joint(
        &mut self,
        core: &mut ReplicaCore,
        token: u64,
        old_voter: u64,
        new_learner: u64,
        explicit_leave: bool,
        node_of: &BTreeMap<u64, u64>,
    ) -> Result<Vec<Action>, MembershipError> {
        self.require_leader_idle(core)?;
        let cs = core.conf_state();
        if !cs.voters.contains(&old_voter) {
            return Err(MembershipError::NotAVoter { raft_id: old_voter });
        }
        if !cs.learners.contains(&new_learner) {
            return Err(MembershipError::NotALearner {
                raft_id: new_learner,
            });
        }

        // Catch-up check (`D7.2-9`): durable match of `new_learner` MUST reach current commit
        // index (and at least the commit index at proposal time).
        let min_add = self
            .learner_add_commit
            .get(&new_learner)
            .copied()
            .unwrap_or(0);
        let required_commit = core.committed_index().max(min_add);
        Self::check_learner_caught_up(core, new_learner, required_commit)?;

        // Distinct physical node check for the resulting voter set `(voters \ {old_voter}) U {new_learner}`.
        let mut resulting_nodes = BTreeSet::new();
        for &vid in cs.voters.iter().filter(|&&v| v != old_voter) {
            let phys = node_of.get(&vid).copied().ok_or_else(|| {
                MembershipError::PlacementViolation(format!(
                    "missing physical node mapping for existing voter {vid}"
                ))
            })?;
            if !resulting_nodes.insert(phys) {
                return Err(MembershipError::PlacementViolation(format!(
                    "existing voters already collide on physical node {phys}"
                )));
            }
        }
        let new_phys = node_of.get(&new_learner).copied().ok_or_else(|| {
            MembershipError::PlacementViolation(format!(
                "missing physical node mapping for learner {new_learner}"
            ))
        })?;
        if !resulting_nodes.insert(new_phys) {
            return Err(MembershipError::PlacementViolation(format!(
                "promoting learner {new_learner} places two voters on physical node {new_phys}"
            )));
        }

        // Joint consensus entry: promoting `new_learner` and removing `old_voter` in ONE joint
        // `ConfChangeV2` guarantees overlapping majorities of `C_old` and `C_new`.
        let transition = if explicit_leave {
            ConfChangeTransition::Explicit
        } else {
            ConfChangeTransition::Auto
        };
        let change = ConfChangeV2 {
            transition: transition as i32,
            changes: vec![
                ConfChangeSingle {
                    change_type: ConfChangeType::AddNode as i32,
                    node_id: new_learner,
                },
                ConfChangeSingle {
                    change_type: ConfChangeType::RemoveNode as i32,
                    node_id: old_voter,
                },
            ],
            ..ConfChangeV2::default()
        };
        Ok(core.on_event(Event::ProposeConfChange { token, change }))
    }

    /// Guards voter removal (`D7.2-9`): ALWAYS refuses removing an active voter when no caught-up
    /// replacement exists (`RemoveBeforeCatchUp` / `ReplacementNotCaughtUp`), or when removing
    /// would drop voter count below 3.
    pub fn propose_remove_voter(
        &mut self,
        core: &mut ReplicaCore,
        token: u64,
        old_voter: u64,
        caught_up_replacement: Option<u64>,
    ) -> Result<Vec<Action>, MembershipError> {
        self.require_leader_idle(core)?;
        let cs = core.conf_state();
        if !cs.voters.contains(&old_voter) {
            return Err(MembershipError::NotAVoter { raft_id: old_voter });
        }
        let Some(rep) = caught_up_replacement else {
            return Err(MembershipError::RemoveBeforeCatchUp {
                voter: old_voter,
                reason: "no replacement learner was added and caught up".to_owned(),
            });
        };
        let min_add = self.learner_add_commit.get(&rep).copied().unwrap_or(0);
        let required_commit = core.committed_index().max(min_add);
        if cs.learners.contains(&rep) {
            Self::check_learner_caught_up(core, rep, required_commit)?;
            return Err(MembershipError::RemoveBeforeCatchUp {
                voter: old_voter,
                reason: format!(
                    "replacement {rep} is still a learner; promote via joint consensus first"
                ),
            });
        }
        if !cs.voters.contains(&rep) {
            return Err(MembershipError::RemoveBeforeCatchUp {
                voter: old_voter,
                reason: format!("replacement {rep} is not an active voter"),
            });
        }
        if cs.voters.len() <= 3 {
            return Err(MembershipError::RemoveBeforeCatchUp {
                voter: old_voter,
                reason: format!(
                    "cannot shrink voter set below 3 (current voters={})",
                    cs.voters.len()
                ),
            });
        }
        let change = ConfChangeV2 {
            transition: ConfChangeTransition::Auto as i32,
            changes: vec![ConfChangeSingle {
                change_type: ConfChangeType::RemoveNode as i32,
                node_id: old_voter,
            }],
            ..ConfChangeV2::default()
        };
        Ok(core.on_event(Event::ProposeConfChange { token, change }))
    }

    /// Invokes [`ReplicaCore::leave_joint_if_stuck`] (wrapping `SeamedNode::leave_joint_if_stuck`,
    /// R-40 / audit finding F4) to close any stuck or explicit joint configuration on the leader.
    pub fn leave_joint_if_stuck(
        &mut self,
        core: &mut ReplicaCore,
    ) -> Result<(JointLeave, Vec<Action>), MembershipError> {
        if core.is_latched() {
            return Err(MembershipError::CoreLatched);
        }
        core.leave_joint_if_stuck()
            .map_err(|e| MembershipError::InvalidChange(e.to_string()))
    }

    /// Controller hook invoked on every leader change and every applied configuration change:
    /// closes any orphan joint configuration via `SeamedNode::leave_joint_if_stuck` (R-40).
    pub fn on_leader_or_apply(&mut self, core: &mut ReplicaCore) -> Vec<Action> {
        match self.leave_joint_if_stuck(core) {
            Ok((_, actions)) => actions,
            Err(_) => Vec::new(),
        }
    }
}

// ------------------------------------------------------------------------------------------------
// Safe Leader Transfer Guard (`D3-1`, R-42 `G-P2-14`)
// ------------------------------------------------------------------------------------------------

/// Observed peer health input for [`LeaderTransferGuard::select_transfer_target`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerHealth {
    pub reachable: bool,
    pub latched: bool,
    pub matched: u64,
    pub last_contact_tick: u64,
}

/// Why [`LeaderTransferGuard`] refused initiating a leadership transfer (`D3-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferRefusal {
    NotLeader,
    ChangeInFlight,
    CooldownActive {
        ticks_remaining: u64,
    },
    TargetNotVoter {
        target: u64,
    },
    TargetIsSelf {
        target: u64,
    },
    TargetUnavailable {
        target: u64,
    },
    TargetUnhealthy {
        target: u64,
    },
    TargetLagging {
        target: u64,
        matched: u64,
        required: u64,
    },
    NoHealthyTarget,
}

impl fmt::Display for TransferRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLeader => write!(f, "only the active leader may transfer leadership"),
            Self::ChangeInFlight => {
                write!(
                    f,
                    "cannot transfer leadership while membership change is in flight"
                )
            }
            Self::CooldownActive { ticks_remaining } => write!(
                f,
                "leader transfer cooldown active ({ticks_remaining} ticks remaining)"
            ),
            Self::TargetNotVoter { target } => write!(f, "target {target} is not an active voter"),
            Self::TargetIsSelf { target } => write!(f, "target {target} is already the leader"),
            Self::TargetUnavailable { target } => {
                write!(f, "target {target} is unavailable or stale-contact")
            }
            Self::TargetUnhealthy { target } => {
                write!(f, "target {target} is unhealthy/latched")
            }
            Self::TargetLagging {
                target,
                matched,
                required,
            } => write!(
                f,
                "target {target} is lagging (matched {matched} < required {required})"
            ),
            Self::NoHealthyTarget => {
                write!(f, "no healthy, caught-up voter available for transfer")
            }
        }
    }
}

impl std::error::Error for TransferRefusal {}

/// Operational guard ensuring leader transfer never selects an unavailable or unhealthy target and
/// never induces repeated unnecessary transfer cycles (`D3-1`, controller ruling R-42 `G-P2-14`).
#[derive(Clone, Debug)]
pub struct LeaderTransferGuard {
    cooldown_ticks: u64,
    max_contact_age_ticks: u64,
    last_transfer_tick: Option<u64>,
}

impl LeaderTransferGuard {
    pub fn new(cooldown_ticks: u64, max_contact_age_ticks: u64) -> LeaderTransferGuard {
        LeaderTransferGuard {
            cooldown_ticks,
            max_contact_age_ticks,
            last_transfer_tick: None,
        }
    }

    fn check_candidate(
        &self,
        leader_id: u64,
        voters: &[u64],
        required_match: u64,
        target: u64,
        peers: &BTreeMap<u64, PeerHealth>,
        now_tick: u64,
    ) -> Result<(), TransferRefusal> {
        if target == leader_id {
            return Err(TransferRefusal::TargetIsSelf { target });
        }
        if !voters.contains(&target) {
            return Err(TransferRefusal::TargetNotVoter { target });
        }
        let Some(health) = peers.get(&target) else {
            return Err(TransferRefusal::TargetUnavailable { target });
        };
        if health.latched {
            return Err(TransferRefusal::TargetUnhealthy { target });
        }
        if !health.reachable
            || now_tick.saturating_sub(health.last_contact_tick) > self.max_contact_age_ticks
        {
            return Err(TransferRefusal::TargetUnavailable { target });
        }
        if health.matched < required_match {
            return Err(TransferRefusal::TargetLagging {
                target,
                matched: health.matched,
                required: required_match,
            });
        }
        Ok(())
    }

    /// Selects a safe, healthy, caught-up voter for leadership transfer or returns a typed
    /// [`TransferRefusal`]. Records `now_tick` on success to enforce cooldown against transfer
    /// thrashing.
    pub fn select_transfer_target(
        &mut self,
        core: &ReplicaCore,
        preferred: Option<u64>,
        peers: &BTreeMap<u64, PeerHealth>,
        now_tick: u64,
    ) -> Result<u64, TransferRefusal> {
        if core.role() != StateRole::Leader {
            return Err(TransferRefusal::NotLeader);
        }
        if core.has_pending_conf() || core.is_in_joint() {
            return Err(TransferRefusal::ChangeInFlight);
        }
        if let Some(last) = self.last_transfer_tick {
            let elapsed = now_tick.saturating_sub(last);
            if elapsed < self.cooldown_ticks {
                return Err(TransferRefusal::CooldownActive {
                    ticks_remaining: self.cooldown_ticks - elapsed,
                });
            }
        }
        let cs = core.conf_state();
        let required_match = core.committed_index();
        let leader_id = core.id();

        if let Some(target) = preferred {
            self.check_candidate(
                leader_id,
                &cs.voters,
                required_match,
                target,
                peers,
                now_tick,
            )?;
            self.last_transfer_tick = Some(now_tick);
            return Ok(target);
        }

        // Deterministically pick the eligible healthy voter with the highest durable match
        // (breaking ties by lowest RaftId).
        let mut best: Option<(u64, u64)> = None;
        for &vid in &cs.voters {
            if self
                .check_candidate(leader_id, &cs.voters, required_match, vid, peers, now_tick)
                .is_ok()
            {
                let matched = peers[&vid].matched;
                best = match best {
                    None => Some((matched, vid)),
                    Some((bm, bv)) if matched > bm || (matched == bm && vid < bv) => {
                        Some((matched, vid))
                    }
                    other => other,
                };
            }
        }
        let Some((_, chosen)) = best else {
            return Err(TransferRefusal::NoHealthyTarget);
        };
        self.last_transfer_tick = Some(now_tick);
        Ok(chosen)
    }
}

// ------------------------------------------------------------------------------------------------
// Version 2 `Membership.tla` Schedule Replay (`I-rmodel-12`)
// ------------------------------------------------------------------------------------------------

/// Outcome of replaying a Version 2 `models/schedules/membership/*.json` fixture against real
/// `ReplicaCore`s and [`MembershipController`].
#[derive(Clone, Debug)]
pub struct MembershipScheduleReport {
    pub report: ReplayReport,
    pub refused_promotions: usize,
    pub refused_removals: usize,
    pub joint_entered: bool,
    pub quorum_overlap_preserved: bool,
    pub voters: Vec<u64>,
    pub voters_outgoing: Vec<u64>,
}

fn node_name_to_u64(name: &str) -> u64 {
    name.trim_start_matches('n')
        .parse::<u64>()
        .unwrap_or_else(|_| {
            name.bytes().fold(1u64, |acc, b| {
                acc.wrapping_mul(31).wrapping_add(u64::from(b))
            })
        })
}

fn settle_sched_nodes(
    cores: &mut BTreeMap<u64, ReplicaCore>,
    inbox: &mut Vec<(u64, raft::eraftpb::Message)>,
    blocked_peers: &BTreeSet<u64>,
) -> Result<(), String> {
    for _ in 0..128 {
        let mut progress = false;
        let msgs = std::mem::take(inbox);
        for (to, msg) in msgs {
            if blocked_peers.contains(&msg.from)
                || blocked_peers.contains(&to)
                || !cores.contains_key(&to)
            {
                continue;
            }
            progress = true;
            let acts = cores
                .get_mut(&to)
                .expect("dest")
                .on_event(Event::Message(msg));
            drain_sched_actions(to, acts, cores, inbox)?;
        }
        if !progress {
            break;
        }
    }
    Ok(())
}

fn drain_sched_actions(
    nid: u64,
    initial: Vec<Action>,
    cores: &mut BTreeMap<u64, ReplicaCore>,
    inbox: &mut Vec<(u64, raft::eraftpb::Message)>,
) -> Result<(), String> {
    let mut queue = initial;
    for _ in 0..64 {
        if queue.is_empty() {
            break;
        }
        let batch = std::mem::take(&mut queue);
        for act in batch {
            match act {
                Action::Persist {
                    generation, number, ..
                } => {
                    let post = cores
                        .get_mut(&nid)
                        .expect("node")
                        .on_event(Event::Persisted {
                            generation,
                            number,
                            result: Ok(()),
                        });
                    queue.extend(post);
                }
                Action::Apply {
                    generation,
                    entries,
                } => {
                    if let Some(last) = entries.last() {
                        let post = cores.get_mut(&nid).expect("node").on_event(Event::Applied {
                            generation,
                            upto: last.index,
                            result: Ok(()),
                        });
                        queue.extend(post);
                    }
                }
                Action::Send { to, message } => {
                    inbox.push((to, message));
                }
                Action::Latched { reason } => {
                    return Err(format!("schedule node {nid} latched: {reason}"));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Replays a Version 2 `Membership.tla` schedule (`PromoteBeforeCatchUp.json`,
/// `RemoveBeforePromote.json`, `SkipJointForTwoChanges.json`) against real [`ReplicaCore`]s and
/// [`MembershipController`], counting applied and skipped events and asserting each fixture's
/// safety boundary (`I-rmodel-12`).
pub fn replay_membership_schedule(
    seed: Seed,
    schedule: &Schedule,
) -> Result<MembershipScheduleReport, String> {
    if schedule.model != ScheduleModel::Membership {
        return Err(format!(
            "expected Membership schedule model, got {:?}",
            schedule.model
        ));
    }

    let group_uid = Id::from_bytes([0x5A; 16]).expect("nonzero id");
    let mut cores: BTreeMap<u64, ReplicaCore> = BTreeMap::new();
    let mut node_of: BTreeMap<u64, u64> = BTreeMap::new();
    let mut membership = ControlMembership::new(group_uid);
    for r in 1..=3u64 {
        let (core, _) = ReplicaCore::open(
            ReplicaConfig::new(r, 1),
            ReplicaStorage::new(&[1, 2, 3]),
            Box::new(RngTimeouts::new(SimRng::new(
                seed.fork(&format!("ms-n{r}")),
            ))),
        )
        .map_err(|e| format!("open schedule voter {r}: {e}"))?;
        cores.insert(r, core);
        node_of.insert(r, r);
        membership.upsert(MemberRecord {
            raft_id: r,
            node_id: r,
            incarnation: 1,
            role: MemberRole::Voter,
            format_version: PEER_WIRE_VERSION_V1,
            layout_version: PEER_LAYOUT_VERSION_V1,
        });
    }

    let mut inbox = Vec::new();
    let mut blocked = BTreeSet::new();
    // Elect initial leader 1 (matching `Membership.tla` `Init`: `leader = 1, leaderTerm = 1`).
    let camp = cores.get_mut(&1).expect("n1").on_event(Event::Campaign);
    drain_sched_actions(1, camp, &mut cores, &mut inbox)?;
    settle_sched_nodes(&mut cores, &mut inbox, &blocked)?;
    if cores[&1].role() != StateRole::Leader {
        return Err("initial leader 1 failed to win election in schedule harness".to_owned());
    }

    let mut controller = MembershipController::new(1);
    let mut leader_id = 1u64;
    let mut next_token = 1u64;
    let mut refused_promotions = 0usize;
    let mut refused_removals = 0usize;
    let mut joint_entered = false;
    let mut quorum_overlap_preserved = true;

    let mut applied = 0usize;
    let mut skipped_indices = Vec::new();

    for (idx, ev) in schedule.events.iter().enumerate() {
        let ScheduleEvent::Membership(me) = ev else {
            skipped_indices.push(idx);
            continue;
        };
        let outcome = match me {
            MembershipEvent::AddLearner {
                inc, node, raft_id, ..
            } => {
                let phys_node = node_name_to_u64(node);
                let current_voters = cores[&leader_id].conf_state().voters;
                let (learner_core, _) = ReplicaCore::open(
                    ReplicaConfig::new(*raft_id, 1),
                    ReplicaStorage::new(&current_voters),
                    Box::new(RngTimeouts::new(SimRng::new(
                        seed.fork(&format!("ms-learner-{raft_id}")),
                    ))),
                )
                .map_err(|e| format!("open learner {raft_id}: {e}"))?;
                cores.insert(*raft_id, learner_core);
                node_of.insert(*raft_id, phys_node);
                membership.upsert(MemberRecord {
                    raft_id: *raft_id,
                    node_id: phys_node,
                    incarnation: *inc,
                    role: MemberRole::BootstrappingLearner,
                    format_version: PEER_WIRE_VERSION_V1,
                    layout_version: PEER_LAYOUT_VERSION_V1,
                });
                // Keep newly added learner blocked until `install_snapshot` / `replicate` arrives,
                // mirroring the TLA+ model where `add_learner` does not automatically replicate logs!
                blocked.insert(*raft_id);
                let tok = next_token;
                next_token += 1;
                match controller.propose_add_learner(
                    cores.get_mut(&leader_id).expect("leader"),
                    tok,
                    *raft_id,
                    &membership,
                ) {
                    Ok(acts) => {
                        drain_sched_actions(leader_id, acts, &mut cores, &mut inbox)?;
                        settle_sched_nodes(&mut cores, &mut inbox, &blocked)?;
                        EventOutcome::Applied
                    }
                    Err(_) => EventOutcome::Skipped,
                }
            }
            MembershipEvent::Handshake { format, raft_id } => {
                if format != "v1" {
                    blocked.insert(*raft_id);
                }
                EventOutcome::Applied
            }
            MembershipEvent::InstallSnapshot { raft_id, .. } => {
                // Unblock the bootstrapping learner and catch it up to the leader's current commit
                // (mirroring `InstallSnapshotToLearner` bringing `durIdx[r]` up to `commitIdx`).
                blocked.remove(raft_id);
                for _ in 0..4 {
                    let ids: Vec<u64> = cores.keys().copied().collect();
                    for id in ids {
                        let a = cores.get_mut(&id).expect("c").on_event(Event::Tick);
                        drain_sched_actions(id, a, &mut cores, &mut inbox)?;
                    }
                    settle_sched_nodes(&mut cores, &mut inbox, &blocked)?;
                }
                EventOutcome::Applied
            }
            MembershipEvent::ProposeJoint { new_id, old_id } => {
                let tok = next_token;
                next_token += 1;
                match controller.propose_replace_voter_joint(
                    cores.get_mut(&leader_id).expect("leader"),
                    tok,
                    *old_id,
                    *new_id,
                    true,
                    &node_of,
                ) {
                    Ok(acts) => {
                        drain_sched_actions(leader_id, acts, &mut cores, &mut inbox)?;
                        settle_sched_nodes(&mut cores, &mut inbox, &blocked)?;
                        let cs = cores[&leader_id].conf_state();
                        if !cs.voters_outgoing.is_empty() {
                            joint_entered = true;
                        } else {
                            // If a 2-change replacement ever skipped joint consensus, overlap is broken!
                            quorum_overlap_preserved = false;
                        }
                        EventOutcome::Applied
                    }
                    Err(_) => {
                        refused_promotions += 1;
                        EventOutcome::Skipped
                    }
                }
            }
            MembershipEvent::ProposeRemove { old_id } => {
                let tok = next_token;
                next_token += 1;
                match controller.propose_remove_voter(
                    cores.get_mut(&leader_id).expect("leader"),
                    tok,
                    *old_id,
                    None,
                ) {
                    Ok(acts) => {
                        drain_sched_actions(leader_id, acts, &mut cores, &mut inbox)?;
                        settle_sched_nodes(&mut cores, &mut inbox, &blocked)?;
                        EventOutcome::Applied
                    }
                    Err(_) => {
                        refused_removals += 1;
                        EventOutcome::Skipped
                    }
                }
            }
            MembershipEvent::ProposeLeave { .. } => {
                match controller.leave_joint_if_stuck(cores.get_mut(&leader_id).expect("leader")) {
                    Ok((JointLeave::Proposed, acts)) => {
                        drain_sched_actions(leader_id, acts, &mut cores, &mut inbox)?;
                        settle_sched_nodes(&mut cores, &mut inbox, &blocked)?;
                        EventOutcome::Applied
                    }
                    _ => EventOutcome::Skipped,
                }
            }
            MembershipEvent::ProposeData { term } => {
                let tok = next_token;
                next_token += 1;
                let acts = cores
                    .get_mut(&leader_id)
                    .expect("leader")
                    .on_event(Event::Propose {
                        token: tok,
                        payload: term.to_le_bytes().to_vec(),
                    });
                drain_sched_actions(leader_id, acts, &mut cores, &mut inbox)?;
                settle_sched_nodes(&mut cores, &mut inbox, &blocked)?;
                EventOutcome::Applied
            }
            MembershipEvent::Replicate { raft_id, .. } => {
                blocked.remove(raft_id);
                let tick_acts = cores.get_mut(&leader_id).expect("l").on_event(Event::Tick);
                drain_sched_actions(leader_id, tick_acts, &mut cores, &mut inbox)?;
                settle_sched_nodes(&mut cores, &mut inbox, &blocked)?;
                EventOutcome::Applied
            }
            MembershipEvent::StepDown { leader, .. } => {
                blocked.insert(*leader);
                EventOutcome::Applied
            }
            MembershipEvent::Elect { leader, .. } => {
                blocked.remove(leader);
                let Some(cand) = cores.get_mut(leader) else {
                    skipped_indices.push(idx);
                    continue;
                };
                let acts = cand.on_event(Event::Campaign);
                drain_sched_actions(*leader, acts, &mut cores, &mut inbox)?;
                settle_sched_nodes(&mut cores, &mut inbox, &blocked)?;
                if cores[leader].role() == StateRole::Leader {
                    leader_id = *leader;
                }
                EventOutcome::Applied
            }
            MembershipEvent::WipeVoter { raft_id } | MembershipEvent::BadFormat { raft_id } => {
                blocked.insert(*raft_id);
                EventOutcome::Applied
            }
            MembershipEvent::LagVoter { .. } | MembershipEvent::LocalLayout { .. } => {
                EventOutcome::Applied
            }
        };
        match outcome {
            EventOutcome::Applied => applied += 1,
            EventOutcome::Skipped => skipped_indices.push(idx),
        }
    }

    let final_cs = cores[&leader_id].conf_state();
    let mut voters = final_cs.voters.clone();
    voters.sort_unstable();
    let mut voters_outgoing = final_cs.voters_outgoing.clone();
    voters_outgoing.sort_unstable();

    let total = schedule.events.len();
    let skipped = skipped_indices.len();
    Ok(MembershipScheduleReport {
        report: ReplayReport {
            total,
            applied,
            skipped,
            skipped_indices,
        },
        refused_promotions,
        refused_removals,
        joint_entered,
        quorum_overlap_preserved,
        voters,
        voters_outgoing,
    })
}
