//! Durable per-voter local erasure state machine, durable local erasure debt, legal-hold gate,
//! and voter-local erasure acknowledgements (Task 2.21; design §12, D35, D43, D44, D74, D110,
//! D112 PR-12, R-42; obligations `O110-8`, `O110-19`, `O110-21`, `O110-22`, `O44-1`, `O43-1`,
//! `O43-2`, `O35-1`, `O35-2`, `O74-1`, `O74-2`).
//!
//! Each voter tracks and erases **only its own files** (`D43`):
//!
//! * State machine: `None -> Pending -> Held -> Switched -> Reclaimed`.
//! * Durable local erasure debt (`O35-2`): persisted atomically in `<domain>/ERASE_STATE` so it
//!   survives crash/restart; cleared ONLY when THIS voter completes reclamation of its own files
//!   without any concurrent install or new erasure bumping `debt_epoch` beyond the pass.
//! * Snapshot install (`O35-1`): strictly local; increments `install_counter`, withdraws any
//!   standing acknowledgement, and re-marks durable local erasure debt whenever an erasure era is
//!   active.
//! * Fail-closed legal-hold gate (`O110-22`): queried BEFORE any destructive local rewrite; an
//!   overlapping hold or an unconfirmed control quorum fails closed and erases nothing.
//! * Voter acknowledgement (`O43-1`, `O43-2`): bound to
//!   `(voter, incarnation, generation, cut, install_counter, op_id, coverage_epoch)`, emitted only
//!   in `Reclaimed` with zero held files, zero staged stale snapshot dirs, and zero local debt,
//!   and idempotent with zero idle churn once current.

use std::collections::{BTreeMap, BTreeSet};

use sp_durablefs::{DomainDisk, DurableDisk, Member};
use sp_model::{Cause, Fault, Id, Signal};
use sp_sim::Disk;

use crate::entry::{ErasureModePredicate, Reader, Writer};
use crate::residual::ResidualReport;
use crate::store::{disk_fault, read_fault};
use crate::wal::frame::crc32c;

/// File inside a voter's write domain persisting durable local erasure state and debt (`O35-2`).
/// Holds only IDs, counters, phase, and predicates — NEVER record payloads.
pub const ERASE_STATE_FILE: &str = "ERASE_STATE";

/// Prefix for uncommitted incoming snapshot staging directories on a voter's disk.
pub const STAGED_SNAPSHOT_DIR_PREFIX: &str = "snap-stage-";

/// Default number of deferred suffix checks before transitioning `Pending -> Held` (PR-12).
pub const DEFAULT_DEFER_BOUND: u32 = 2;

const STATE_MAGIC: [u8; 4] = *b"SPES";
const STATE_VERSION: u16 = 1;

const ACK_MAGIC: [u8; 4] = *b"SPEA";
const ACK_VERSION: u16 = 1;

/// Local erasure state machine phases (`ErasureVoters.tla` `EraseStates`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ErasePhase {
    #[default]
    None = 0,
    Pending = 1,
    Held = 2,
    Switched = 3,
    Reclaimed = 4,
}

impl ErasePhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            ErasePhase::None => "none",
            ErasePhase::Pending => "erase_pending",
            ErasePhase::Held => "erase_held",
            ErasePhase::Switched => "erase_switched",
            ErasePhase::Reclaimed => "erase_reclaimed",
        }
    }

    pub const fn from_u8(v: u8) -> Option<ErasePhase> {
        match v {
            0 => Some(ErasePhase::None),
            1 => Some(ErasePhase::Pending),
            2 => Some(ErasePhase::Held),
            3 => Some(ErasePhase::Switched),
            4 => Some(ErasePhase::Reclaimed),
            _ => None,
        }
    }
}

/// Result of querying the fail-closed control-authority legal-hold gate under a quorum-confirmed
/// read before destructive voter-local erasure (`O110-22`, R-42).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LegalHoldCheck {
    /// Control authority confirmed under a quorum-confirmed read that no overlapping hold exists.
    Clear {
        control_term: u64,
        control_read_index: u64,
    },
    /// Control authority confirmed an overlapping legal hold is committed (even if not yet locally
    /// applied on this data voter). Voter MUST block the destructive pass (`erase_held`).
    Held {
        hold_id: Id,
        reason: String,
        control_term: u64,
        control_read_index: u64,
    },
    /// Control authority could not be confirmed under a quorum-confirmed read (partitioned,
    /// unavailable, no leader, or stale). Voter MUST fail closed and erase NOTHING.
    AuthorityUnconfirmed { reason: String },
}

/// Fail-closed legal-hold gate queried by a voter BEFORE executing any destructive local rewrite
/// (`O110-22`).
pub trait LegalHoldGate {
    fn check_legal_hold(&self, predicate: &ErasureModePredicate) -> LegalHoldCheck;
}

/// Simple deterministic [`LegalHoldGate`] returning a fixed decision (useful in tests and
/// non-hold setups).
#[derive(Clone, Debug)]
pub struct StaticLegalHoldGate {
    decision: LegalHoldCheck,
}

impl StaticLegalHoldGate {
    /// Gate that confirms control quorum with no overlapping hold.
    pub fn clear(control_term: u64, control_read_index: u64) -> StaticLegalHoldGate {
        StaticLegalHoldGate {
            decision: LegalHoldCheck::Clear {
                control_term,
                control_read_index,
            },
        }
    }

    /// Gate that reports an overlapping committed legal hold.
    pub fn held(
        hold_id: Id,
        reason: impl Into<String>,
        control_term: u64,
        control_read_index: u64,
    ) -> StaticLegalHoldGate {
        StaticLegalHoldGate {
            decision: LegalHoldCheck::Held {
                hold_id,
                reason: reason.into(),
                control_term,
                control_read_index,
            },
        }
    }

    /// Gate that reports unconfirmed control authority (fail-closed).
    pub fn unconfirmed(reason: impl Into<String>) -> StaticLegalHoldGate {
        StaticLegalHoldGate {
            decision: LegalHoldCheck::AuthorityUnconfirmed {
                reason: reason.into(),
            },
        }
    }
}

impl LegalHoldGate for StaticLegalHoldGate {
    fn check_legal_hold(&self, _predicate: &ErasureModePredicate) -> LegalHoldCheck {
        self.decision.clone()
    }
}

/// One active coordinated erasure operation tracked locally by a voter (`(op_id, coverage_epoch)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoterErasureOp {
    pub op_id: Id,
    pub coverage_epoch: u64,
    pub deny_fence_index: u64,
    pub deny_epoch: u64,
    pub predicate: ErasureModePredicate,
}

/// A voter's own-files erasure acknowledgement (`O43-1`, `O43-2`, `O74-1`, `O74-2`), bound to
/// `(voter, incarnation, generation, cut, install_counter, op_id, coverage_epoch)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VoterErasureAck {
    pub voter: u64,
    pub incarnation: u64,
    pub generation: u64,
    pub cut: u64,
    pub install_counter: u64,
    pub op_id: Id,
    pub coverage_epoch: u64,
}

impl VoterErasureAck {
    /// Fixed encoded byte length of a canonical [`VoterErasureAck`].
    pub const ENCODED_LEN: usize = 4 + 2 + 2 + 8 * 6 + 16 + 4; // 76 bytes

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.raw(&ACK_MAGIC);
        w.u16(ACK_VERSION);
        w.u16(0);
        w.u64(self.voter);
        w.u64(self.incarnation);
        w.u64(self.generation);
        w.u64(self.cut);
        w.u64(self.install_counter);
        w.id(&self.op_id);
        w.u64(self.coverage_epoch);
        let crc = crc32c(&w.0);
        w.u32(crc);
        debug_assert_eq!(w.0.len(), Self::ENCODED_LEN);
        w.0
    }

    pub fn decode(bytes: &[u8]) -> Result<VoterErasureAck, Fault> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(Fault::from(Cause::Corrupt));
        }
        let (body, tail) = bytes.split_at(bytes.len() - 4);
        let want = u32::from_le_bytes(tail.try_into().map_err(|_| Fault::from(Cause::Corrupt))?);
        if crc32c(body) != want {
            return Err(Fault::from(Cause::Corrupt));
        }
        let mut r = Reader::new(body);
        if r.array::<4>()? != ACK_MAGIC || r.u16()? != ACK_VERSION || r.u16()? != 0 {
            return Err(Fault::from(Cause::Corrupt));
        }
        let voter = r.u64()?;
        let incarnation = r.u64()?;
        let generation = r.u64()?;
        let cut = r.u64()?;
        let install_counter = r.u64()?;
        let op_id = r.id()?;
        let coverage_epoch = r.u64()?;
        if voter == 0 || incarnation == 0 || coverage_epoch == 0 {
            return Err(Fault::from(Cause::Corrupt));
        }
        Ok(VoterErasureAck {
            voter,
            incarnation,
            generation,
            cut,
            install_counter,
            op_id,
            coverage_epoch,
        })
    }
}

/// Typed outcome of advancing one step of a voter's local erasure state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VoterEraseStepOutcome {
    /// No active erasure work or already cleanly reclaimed with current acknowledgement.
    Idle,
    /// Switch deferred while a suffix entry may match (`deferred_checks < defer_bound`).
    Pending {
        cut: u64,
        blocking_index: u64,
        deferred_checks: u32,
    },
    /// Switch held after hitting its defer bound (`erase_held`, PR-12) without blocking admission.
    Held {
        reason: String,
        blocking_index: Option<u64>,
    },
    /// Destructive pass blocked by an overlapping committed legal hold (`O110-22`).
    HeldByLegalHold { hold_id: Id, reason: String },
    /// Destructive pass failed closed because control authority could not be quorum-confirmed
    /// (`O110-22`).
    AuthorityUnconfirmed { reason: String },
    /// Generation switched (`erase_switched`); superseded files still held by pinned readers or
    /// guard until reclamation finishes.
    Switched {
        generation: u64,
        cut: u64,
        held_files: usize,
    },
    /// Superseded files and staged stale snapshots reclaimed (`erase_reclaimed`).
    /// `ack` is `Some` only when a NEW acknowledgement is emitted (`None` if already current or
    /// if concurrent debt prevented clearing `local_debt`, preventing idle ack loops `O43-2`).
    Reclaimed {
        ack: Option<VoterErasureAck>,
        files_removed: usize,
        debt_cleared: bool,
    },
}

/// Per-voter residual report naming strictly THIS voter's own files and erasure state (`D43`,
/// `O110-21`, PR-12: no node reads another voter's files).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoterErasureReport {
    pub voter: u64,
    pub incarnation: u64,
    pub file_generation: u64,
    pub install_counter: u64,
    pub local_deny_epoch: u64,
    pub phase: ErasePhase,
    pub held_reason: Option<String>,
    pub local_debt: bool,
    pub staged_stale_dirs: Vec<String>,
    pub residual: ResidualReport,
}

/// Durable intent recorded in `<domain>/ERASE_STATE` BEFORE `GenerationRoot::commit` so crash
/// recovery unambiguously distinguishes a committed coordinated erasure generation switch from a
/// committed snapshot install or an unrelated cut (`O110-8`, `O35-1`, `O35-2`, `O43-1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PendingTransition {
    #[default]
    None,
    /// An `erase_coordinated` generation switch to `target_generation` at `cut`.
    Switch { target_generation: u64, cut: u64 },
    /// A `commit_snapshot_install` to `target_generation` carrying `snap_deny_epoch`.
    Install {
        target_generation: u64,
        snap_deny_epoch: u64,
    },
}

/// Durable per-voter local erasure state machine persisted in `<domain>/ERASE_STATE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoterErasureState {
    pub voter: u64,
    pub incarnation: u64,
    pub file_generation: u64,
    pub install_counter: u64,
    pub local_deny_epoch: u64,
    pub phase: ErasePhase,
    pub active_op: Option<VoterErasureOp>,
    pub cut_at_switch: u64,
    pub deferred_checks: u32,
    pub defer_bound: u32,
    /// Durable local erasure debt (`O35-2`): survives crash/restart and is cleared ONLY by
    /// completing local reclamation on THIS voter's own files with matching `debt_epoch`.
    pub local_debt: bool,
    /// Monotonic debt generation incremented on every new erasure, install, delayed matching WAL
    /// append, or staged stale snapshot so an in-flight pass cannot clear newer concurrent debt.
    pub debt_epoch: u64,
    /// Any uncommitted staged snapshot directories on THIS voter's disk holding matching bytes.
    pub staged_stale_dirs: BTreeSet<String>,
    /// Current standing ack for `active_op` (withdrawn on install, delayed match, or stale stage).
    pub standing_ack: Option<VoterErasureAck>,
    /// `(incarnation, file_generation, install_counter)` of this voter's own completed reclaim.
    pub own_reclaimed: Option<(u64, u64, u64)>,
    /// Typed reason when `phase == ErasePhase::Held`.
    pub held_reason: Option<String>,
    /// Earlier completed operation acknowledgements keyed by `(op_id, coverage_epoch)` (`O74-2`).
    pub completed_ops: BTreeMap<(Id, u64), VoterErasureAck>,
    /// Durable intent written BEFORE `GenerationRoot::commit` so crash recovery distinguishes
    /// committed erasure switches from snapshot installs and unrelated cuts (`O110-8`, `O35-1`).
    pub pending_transition: PendingTransition,
}

impl VoterErasureState {
    /// Creates fresh local erasure state for `(voter, incarnation, file_generation)` with zero
    /// inherited acknowledgements (`ReplacedDiskInheritsNothing`, `O43-1`).
    pub fn new(voter: u64, incarnation: u64, file_generation: u64) -> VoterErasureState {
        VoterErasureState {
            voter,
            incarnation,
            file_generation,
            install_counter: 0,
            local_deny_epoch: 0,
            phase: ErasePhase::None,
            active_op: None,
            cut_at_switch: 0,
            deferred_checks: 0,
            defer_bound: DEFAULT_DEFER_BOUND,
            local_debt: false,
            debt_epoch: 0,
            staged_stale_dirs: BTreeSet::new(),
            standing_ack: None,
            own_reclaimed: None,
            held_reason: None,
            completed_ops: BTreeMap::new(),
            pending_transition: PendingTransition::None,
        }
    }

    pub fn with_defer_bound(mut self, bound: u32) -> VoterErasureState {
        self.defer_bound = bound.max(1);
        self
    }

    /// Returns true if an incoming snapshot carrying `snap_deny_epoch` is stale relative to this
    /// voter's applied deny epoch (`NoReintroductionAfterAck`, `O110-19`).
    pub fn should_refuse_snapshot(&self, snap_deny_epoch: u64) -> bool {
        self.local_deny_epoch > snap_deny_epoch
    }

    /// Records that a Phase 2 `deny_fence` operation has been durably applied on this voter.
    /// Refuses Phase 5 entity-mode predicates with typed non-retryable [`Cause::Unsupported`].
    /// Marks durable local erasure debt (`O35-2`) and enters `ErasePhase::Pending`.
    pub fn on_deny_fence_applied(
        &mut self,
        op: VoterErasureOp,
        has_local_matching_bytes: bool,
    ) -> Result<(), Fault> {
        op.predicate.validate_phase2()?;
        let is_new_op = self
            .active_op
            .is_none_or(|cur| cur.op_id != op.op_id || cur.coverage_epoch != op.coverage_epoch);
        self.local_deny_epoch = self.local_deny_epoch.max(op.deny_epoch);
        self.active_op = Some(op);
        if is_new_op || has_local_matching_bytes || self.local_debt {
            self.phase = ErasePhase::Pending;
            self.deferred_checks = 0;
            self.held_reason = None;
            self.standing_ack = None;
            self.local_debt = true;
            self.debt_epoch = self.debt_epoch.saturating_add(1);
        }
        Ok(())
    }

    /// Records that a delayed pre-fence matching entry landed in this voter's live WAL after an
    /// earlier switch/reclaim/ack. Immediately invalidates any standing ack, marks local erasure
    /// debt (`O35-2`), and re-enters `ErasePhase::Pending` (`ErasureVoters.tla` `ReplicateToVoter`).
    pub fn on_delayed_matching_wal_append(&mut self) -> Option<VoterErasureAck> {
        let withdrawn = self.standing_ack.take();
        self.local_debt = true;
        self.debt_epoch = self.debt_epoch.saturating_add(1);
        self.own_reclaimed = None;
        if self.local_deny_epoch > 0 || self.active_op.is_some() {
            self.phase = ErasePhase::Pending;
            self.deferred_checks = 0;
            self.held_reason = None;
        }
        withdrawn
    }

    /// Records that a staged incoming snapshot directory holding pre-erasure bytes appeared on
    /// this voter's disk. Immediately withdraws any standing ack and marks local debt.
    pub fn on_staged_stale_snapshot(&mut self, dir_name: String) -> Option<VoterErasureAck> {
        self.staged_stale_dirs.insert(dir_name);
        let withdrawn = self.standing_ack.take();
        self.local_debt = true;
        self.debt_epoch = self.debt_epoch.saturating_add(1);
        self.own_reclaimed = None;
        if self.local_deny_epoch > 0 || self.active_op.is_some() {
            self.phase = ErasePhase::Pending;
            self.deferred_checks = 0;
            self.held_reason = None;
        }
        withdrawn
    }

    /// Records that a staged stale snapshot directory has been discarded from this voter's disk.
    pub fn on_discard_staged_snapshot(&mut self, dir_name: &str) {
        self.staged_stale_dirs.remove(dir_name);
    }

    /// Records durable intent BEFORE committing an erasure generation switch (`O110-8`).
    pub fn begin_switch_intent(&mut self, target_generation: u64, cut: u64) {
        self.pending_transition = PendingTransition::Switch {
            target_generation,
            cut,
        };
    }

    /// Records durable intent BEFORE committing a local snapshot install (`O35-1`, `O35-2`).
    pub fn begin_install_intent(&mut self, target_generation: u64, snap_deny_epoch: u64) {
        self.pending_transition = PendingTransition::Install {
            target_generation,
            snap_deny_epoch,
        };
    }

    /// Clears a pending transition intent after an aborted pre-commit operation.
    pub fn clear_pending_transition(&mut self) {
        self.pending_transition = PendingTransition::None;
    }

    /// Reconciles persisted `ERASE_STATE` against the actual live `file_generation` recovered from
    /// `CURRENT` on open (`O110-8`, `O35-1`, `O35-2`, `O43-1`).
    ///
    /// Returns `true` if state changed and should be re-persisted to `<domain>/ERASE_STATE`.
    pub fn reconcile_after_open(&mut self, live_file_generation: u64) -> bool {
        match self.pending_transition {
            PendingTransition::Switch {
                target_generation,
                cut,
            } => {
                self.pending_transition = PendingTransition::None;
                if live_file_generation >= target_generation && self.active_op.is_some() {
                    self.on_switched(live_file_generation, cut);
                } else {
                    self.file_generation = self.file_generation.max(live_file_generation);
                }
                true
            }
            PendingTransition::Install {
                target_generation,
                snap_deny_epoch,
            } => {
                self.pending_transition = PendingTransition::None;
                if live_file_generation >= target_generation {
                    let _ = self.on_snapshot_installed(live_file_generation, snap_deny_epoch);
                } else {
                    self.file_generation = self.file_generation.max(live_file_generation);
                }
                true
            }
            PendingTransition::None => {
                if live_file_generation > self.file_generation {
                    // Untracked generation change (e.g. a non-erasure `cut_retained` while held
                    // by legal hold or matching suffix): NEVER fabricate `on_switched` and NEVER
                    // bypass `Pending`/`Held` checks! If previously `Reclaimed`, conservatively
                    // withdraw standing ack and mark debt so the voter re-verifies on its own files.
                    self.file_generation = live_file_generation;
                    if self.phase == ErasePhase::Reclaimed {
                        self.standing_ack = None;
                        self.own_reclaimed = None;
                        self.local_debt = true;
                        self.debt_epoch = self.debt_epoch.saturating_add(1);
                        self.phase = ErasePhase::Pending;
                    }
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Records a strictly local snapshot install (`O35-1`, `O35-2`):
    /// * Increments `install_counter` and updates `file_generation`.
    /// * Immediately withdraws any standing acknowledgement (`InstallWithdrawsAck`).
    /// * Clears `own_reclaimed` (never trusts earlier record after an install).
    /// * Marks durable local erasure debt and re-enters `Pending` if an erasure era is active.
    pub fn on_snapshot_installed(
        &mut self,
        new_file_generation: u64,
        snap_deny_epoch: u64,
    ) -> Option<VoterErasureAck> {
        self.pending_transition = PendingTransition::None;
        self.install_counter = self.install_counter.saturating_add(1);
        self.file_generation = new_file_generation;
        self.local_deny_epoch = self.local_deny_epoch.max(snap_deny_epoch);
        let withdrawn = self.standing_ack.take();
        self.own_reclaimed = None;
        if self.local_deny_epoch > 0 || self.active_op.is_some() {
            self.local_debt = true;
            self.debt_epoch = self.debt_epoch.saturating_add(1);
            self.phase = ErasePhase::Pending;
            self.deferred_checks = 0;
            self.held_reason = None;
        }
        withdrawn
    }

    /// Records a deferred suffix check when `(cut, last]` has a matching/unproven entry
    /// (`O110-21`, PR-12). Transitions `Pending -> Held` after `defer_bound` without ever blocking
    /// admission.
    pub fn on_suffix_deferred(&mut self, blocking_index: u64) -> ErasePhase {
        self.deferred_checks = self.deferred_checks.saturating_add(1);
        if self.deferred_checks >= self.defer_bound {
            self.phase = ErasePhase::Held;
            self.held_reason = Some(format!("suffix-may-match-at-{blocking_index}"));
        } else {
            self.phase = ErasePhase::Pending;
        }
        self.phase
    }

    /// Records that destructive erasure was blocked by the fail-closed legal-hold gate (`O110-22`).
    pub fn on_legal_hold_blocked(&mut self, reason: String) {
        self.phase = ErasePhase::Held;
        self.held_reason = Some(reason);
    }

    /// Records completion of the generation switch (`CURRENT` swapped to `new_file_generation`).
    /// Superseded files remain until reclamation finishes, so `local_debt` stays set.
    pub fn on_switched(&mut self, new_file_generation: u64, cut: u64) {
        self.pending_transition = PendingTransition::None;
        self.file_generation = new_file_generation;
        self.cut_at_switch = cut;
        self.phase = ErasePhase::Switched;
        self.deferred_checks = 0;
        self.held_reason = None;
    }

    /// Records completion of local reclamation on THIS voter's own files (`O35-2`, `O43-1`).
    ///
    /// Clears `local_debt` ONLY if:
    /// * `remaining_held_files == 0` and `staged_stale_dirs` is empty,
    /// * `live_wal_has_match == false` and `live_snap_has_match == false`, AND
    /// * `self.debt_epoch == pass_debt_epoch` (no concurrent install or new erasure bumped debt
    ///   while this pass was in flight!).
    ///
    /// Returns `true` iff local erasure debt was cleared and the voter reached `Reclaimed`.
    pub fn on_reclaimed(
        &mut self,
        pass_debt_epoch: u64,
        remaining_held_files: usize,
        live_wal_has_match: bool,
        live_snap_has_match: bool,
    ) -> bool {
        if remaining_held_files > 0 || !self.staged_stale_dirs.is_empty() {
            return false;
        }
        if self.debt_epoch != pass_debt_epoch || live_wal_has_match || live_snap_has_match {
            // Concurrent install or new erasure arrived beyond this pass's cut: debt stays!
            self.local_debt = true;
            self.phase = ErasePhase::Pending;
            return false;
        }
        self.local_debt = false;
        self.phase = ErasePhase::Reclaimed;
        self.held_reason = None;
        self.own_reclaimed = Some((self.incarnation, self.file_generation, self.install_counter));
        true
    }

    /// Attempts to emit a voter-local erasure acknowledgement bound to
    /// `(voter, incarnation, generation, cut, install_counter, op_id, coverage_epoch)`.
    ///
    /// Returns `None` if preconditions do not hold OR if the standing ack is already identical
    /// (zero idle churn, `O43-2`).
    pub fn try_build_ack(&mut self, current_applied: u64) -> Option<VoterErasureAck> {
        if self.phase != ErasePhase::Reclaimed
            || self.local_debt
            || !self.staged_stale_dirs.is_empty()
        {
            return None;
        }
        if self.own_reclaimed
            != Some((self.incarnation, self.file_generation, self.install_counter))
        {
            return None;
        }
        let op = self.active_op?;
        if self.cut_at_switch < op.deny_fence_index || self.cut_at_switch > current_applied {
            return None;
        }
        let ack = VoterErasureAck {
            voter: self.voter,
            incarnation: self.incarnation,
            generation: self.file_generation,
            cut: self.cut_at_switch,
            install_counter: self.install_counter,
            op_id: op.op_id,
            coverage_epoch: op.coverage_epoch,
        };
        if self.standing_ack.as_ref() == Some(&ack) {
            return None;
        }
        self.standing_ack = Some(ack.clone());
        self.completed_ops
            .insert((op.op_id, op.coverage_epoch), ack.clone());
        Some(ack)
    }

    /// Encodes this durable local erasure state canonically (`"SPES"` v1 + CRC-32C).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.raw(&STATE_MAGIC);
        w.u16(STATE_VERSION);
        w.u16(0);
        w.u64(self.voter);
        w.u64(self.incarnation);
        w.u64(self.file_generation);
        w.u64(self.install_counter);
        w.u64(self.local_deny_epoch);
        w.u8(self.phase as u8);
        w.u8(u8::from(self.local_debt));
        w.u16(0);
        w.u64(self.cut_at_switch);
        w.u32(self.deferred_checks);
        w.u32(self.defer_bound);
        w.u64(self.debt_epoch);

        match &self.active_op {
            None => w.u8(0),
            Some(op) => {
                w.u8(1);
                w.id(&op.op_id);
                w.u64(op.coverage_epoch);
                w.u64(op.deny_fence_index);
                w.u64(op.deny_epoch);
                encode_predicate(&mut w, &op.predicate);
            }
        }
        match &self.standing_ack {
            None => w.u8(0),
            Some(ack) => {
                w.u8(1);
                w.raw(&ack.encode());
            }
        }
        match self.own_reclaimed {
            None => w.u8(0),
            Some((inc, file_gen, ic)) => {
                w.u8(1);
                w.u64(inc);
                w.u64(file_gen);
                w.u64(ic);
            }
        }
        match &self.held_reason {
            None => w.u16(0),
            Some(reason) => {
                let bytes = reason.as_bytes();
                let len = bytes.len().min(u16::MAX as usize);
                w.u16(len as u16);
                w.raw(&bytes[..len]);
            }
        }
        w.u32(self.staged_stale_dirs.len() as u32);
        for dir in &self.staged_stale_dirs {
            let bytes = dir.as_bytes();
            w.u16(bytes.len().min(u16::MAX as usize) as u16);
            w.raw(&bytes[..bytes.len().min(u16::MAX as usize)]);
        }
        w.u32(self.completed_ops.len() as u32);
        for ack in self.completed_ops.values() {
            w.raw(&ack.encode());
        }
        match self.pending_transition {
            PendingTransition::None => w.u8(0),
            PendingTransition::Switch {
                target_generation,
                cut,
            } => {
                w.u8(1);
                w.u64(target_generation);
                w.u64(cut);
            }
            PendingTransition::Install {
                target_generation,
                snap_deny_epoch,
            } => {
                w.u8(2);
                w.u64(target_generation);
                w.u64(snap_deny_epoch);
            }
        }
        let crc = crc32c(&w.0);
        w.u32(crc);
        w.0
    }

    /// Decodes `"SPES"` v1 with strict CRC-32C and bounds validation.
    pub fn decode(bytes: &[u8]) -> Result<VoterErasureState, Fault> {
        if bytes.len() < 80 {
            return Err(Fault::from(Cause::Corrupt));
        }
        let (body, tail) = bytes.split_at(bytes.len() - 4);
        let want = u32::from_le_bytes(tail.try_into().map_err(|_| Fault::from(Cause::Corrupt))?);
        if crc32c(body) != want {
            return Err(Fault::from(Cause::Corrupt));
        }
        let mut r = Reader::new(body);
        if r.array::<4>()? != STATE_MAGIC || r.u16()? != STATE_VERSION || r.u16()? != 0 {
            return Err(Fault::from(Cause::Corrupt));
        }
        let voter = r.u64()?;
        let incarnation = r.u64()?;
        let file_generation = r.u64()?;
        let install_counter = r.u64()?;
        let local_deny_epoch = r.u64()?;
        let phase = ErasePhase::from_u8(r.u8()?).ok_or_else(|| Fault::from(Cause::Corrupt))?;
        let local_debt = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(Fault::from(Cause::Corrupt)),
        };
        if r.u16()? != 0 {
            return Err(Fault::from(Cause::Corrupt));
        }
        let cut_at_switch = r.u64()?;
        let deferred_checks = r.u32()?;
        let defer_bound = r.u32()?.max(1);
        let debt_epoch = r.u64()?;

        let active_op = match r.u8()? {
            0 => None,
            1 => {
                let op_id = r.id()?;
                let coverage_epoch = r.u64()?;
                let deny_fence_index = r.u64()?;
                let deny_epoch = r.u64()?;
                let predicate = decode_predicate(&mut r)?;
                Some(VoterErasureOp {
                    op_id,
                    coverage_epoch,
                    deny_fence_index,
                    deny_epoch,
                    predicate,
                })
            }
            _ => return Err(Fault::from(Cause::Corrupt)),
        };
        let standing_ack = match r.u8()? {
            0 => None,
            1 => Some(VoterErasureAck::decode(
                r.raw(VoterErasureAck::ENCODED_LEN)?,
            )?),
            _ => return Err(Fault::from(Cause::Corrupt)),
        };
        let own_reclaimed = match r.u8()? {
            0 => None,
            1 => Some((r.u64()?, r.u64()?, r.u64()?)),
            _ => return Err(Fault::from(Cause::Corrupt)),
        };
        let reason_len = usize::from(r.u16()?);
        let held_reason = if reason_len == 0 {
            None
        } else {
            let s = String::from_utf8(r.raw(reason_len)?.to_vec())
                .map_err(|_| Fault::from(Cause::Corrupt))?;
            Some(s)
        };
        let dir_count = r.u32()? as usize;
        if dir_count > 1024 {
            return Err(Fault::from(Cause::Corrupt));
        }
        let mut staged_stale_dirs = BTreeSet::new();
        for _ in 0..dir_count {
            let len = usize::from(r.u16()?);
            let s =
                String::from_utf8(r.raw(len)?.to_vec()).map_err(|_| Fault::from(Cause::Corrupt))?;
            staged_stale_dirs.insert(s);
        }
        let completed_count = r.u32()? as usize;
        if completed_count.saturating_mul(VoterErasureAck::ENCODED_LEN) > r.left() {
            return Err(Fault::from(Cause::Corrupt));
        }
        let mut completed_ops = BTreeMap::new();
        for _ in 0..completed_count {
            let ack = VoterErasureAck::decode(r.raw(VoterErasureAck::ENCODED_LEN)?)?;
            completed_ops.insert((ack.op_id, ack.coverage_epoch), ack);
        }
        let pending_transition = match r.u8()? {
            0 => PendingTransition::None,
            1 => PendingTransition::Switch {
                target_generation: r.u64()?,
                cut: r.u64()?,
            },
            2 => PendingTransition::Install {
                target_generation: r.u64()?,
                snap_deny_epoch: r.u64()?,
            },
            _ => return Err(Fault::from(Cause::Corrupt)),
        };
        if r.left() != 0 {
            return Err(Fault::from(Cause::Corrupt));
        }
        Ok(VoterErasureState {
            voter,
            incarnation,
            file_generation,
            install_counter,
            local_deny_epoch,
            phase,
            active_op,
            cut_at_switch,
            deferred_checks,
            defer_bound,
            local_debt,
            debt_epoch,
            staged_stale_dirs,
            standing_ack,
            own_reclaimed,
            held_reason,
            completed_ops,
            pending_transition,
        })
    }
}

fn encode_predicate(w: &mut Writer, pred: &ErasureModePredicate) {
    match *pred {
        ErasureModePredicate::RetireOrg { org } => {
            w.u8(1);
            w.id(&org);
        }
        ErasureModePredicate::RetireProject { org, project } => {
            w.u8(2);
            w.id(&org);
            w.id(&project);
        }
        ErasureModePredicate::HistoricalRange {
            org,
            project,
            signal,
            start_ns,
            end_ns,
        } => {
            w.u8(3);
            w.id(&org);
            w.id(&project);
            w.u8(signal.code());
            w.i64(start_ns);
            w.i64(end_ns);
        }
        ErasureModePredicate::Entity { .. } => {
            // Entity mode is refused in Phase 2 before persistence; tag 4 never persists.
            w.u8(4);
        }
    }
}

fn decode_predicate(r: &mut Reader<'_>) -> Result<ErasureModePredicate, Fault> {
    match r.u8()? {
        1 => Ok(ErasureModePredicate::RetireOrg { org: r.id()? }),
        2 => Ok(ErasureModePredicate::RetireProject {
            org: r.id()?,
            project: r.id()?,
        }),
        3 => {
            let org = r.id()?;
            let project = r.id()?;
            let signal = Signal::from_code(r.u8()?).ok_or_else(|| Fault::from(Cause::Corrupt))?;
            let start_ns = r.i64()?;
            let end_ns = r.i64()?;
            if start_ns >= end_ns {
                return Err(Fault::from(Cause::Corrupt));
            }
            Ok(ErasureModePredicate::HistoricalRange {
                org,
                project,
                signal,
                start_ns,
                end_ns,
            })
        }
        _ => Err(Fault::from(Cause::Corrupt)),
    }
}

/// Atomically persists `state` into `<domain>/ERASE_STATE` (`O35-2`).
pub fn save_voter_erasure_state<X>(
    disk: &mut DomainDisk<X>,
    state: &VoterErasureState,
) -> Result<(), Fault>
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    disk.replace_in_root(ERASE_STATE_FILE, &state.encode())
        .map_err(|_| Fault::from(Cause::Latched))
}

/// Loads durable local erasure state from `<domain>/ERASE_STATE` if present (`None` on a fresh or
/// replaced disk — `ReplacedDiskInheritsNothing`, `O43-1`).
pub fn load_voter_erasure_state<X>(
    disk: &mut DomainDisk<X>,
) -> Result<Option<VoterErasureState>, Fault>
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    let path = disk.root().join(ERASE_STATE_FILE);
    let Some(file) = disk.open_if_exists(&path).map_err(disk_fault)? else {
        return Ok(None);
    };
    let len = disk.len(file).map_err(read_fault)? as usize;
    let mut bytes = vec![0u8; len];
    if len > 0 {
        disk.read_exact_at(file, 0, &mut bytes)
            .map_err(read_fault)?;
    }
    disk.close(file);
    VoterErasureState::decode(&bytes).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_id(tag: u8, n: u64) -> Id {
        let mut b = [0u8; 16];
        b[0] = tag;
        b[8..16].copy_from_slice(&n.to_be_bytes());
        Id::from_bytes(b).expect("nonzero id")
    }

    #[test]
    fn try_build_ack_refuses_while_switched_before_reclamation_or_with_debt_or_staged_dirs() {
        let mut st = VoterErasureState::new(1, 1, 1);
        let op = VoterErasureOp {
            op_id: test_id(0xAA, 1),
            coverage_epoch: 1,
            deny_fence_index: 5,
            deny_epoch: 2,
            predicate: ErasureModePredicate::RetireProject {
                org: test_id(0x01, 1),
                project: test_id(0x02, 1),
            },
        };
        st.on_deny_fence_applied(op, true).expect("begin op");
        assert!(st.try_build_ack(10).is_none(), "no ack while Pending");

        // Switch generation before reclaiming superseded files: local_debt is still true!
        st.on_switched(2, 8);
        assert_eq!(st.phase, ErasePhase::Switched);
        assert!(st.local_debt);
        assert!(
            st.try_build_ack(10).is_none(),
            "ack MUST NOT be emitted in Switched phase before reclamation completes"
        );

        // Even with a staged stale snapshot dir present, reclamation cannot clear debt or emit ack.
        st.on_staged_stale_snapshot("staged-stale-0".to_owned());
        assert!(st.try_build_ack(10).is_none());
        let debt_epoch = st.debt_epoch;
        assert!(!st.on_reclaimed(debt_epoch, 0, false, false));
        assert!(st.try_build_ack(10).is_none());

        // Clear staged dir, complete reclamation -> now and only now ack is emitted.
        st.on_discard_staged_snapshot("staged-stale-0");
        assert!(st.on_reclaimed(debt_epoch, 0, false, false));
        assert_eq!(st.phase, ErasePhase::Reclaimed);
        let ack = st
            .try_build_ack(10)
            .expect("ack emitted once Reclaimed with zero debt");
        assert_eq!(ack.generation, 2);
        assert_eq!(ack.cut, 8);
    }
}
