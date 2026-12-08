//! Exhaustive `(stage reached × cause) -> (Outcome, retryable, Retry-After)` fault map for
//! leader calls, follower forwarding, Safe ReadIndex, and leadership fences (Task 2.15).
//!
//! Covers obligations `O104-2`, `O104-3`, `O104-4`, and `C05-19`.
//!
//! Every mapping derives its [`Fault`] exclusively through [`Fault::at`], guaranteeing by
//! construction that:
//! - Only producer-known transient faults at `NotCommitted` or `Ambiguous` are retryable;
//! - `Latched`, `Closing`, `FailedClosed`, and `Untyped` transport faults are NEVER retryable and
//!   NEVER carry `Retry-After`;
//! - Ordered apply rejections map to `Stage::AppliedRejected` (non-retryable, no `Retry-After`)
//!   for every leader-call kind;
//! - Cancellation (`Cancelled`), freshness/applied-cursor deadline (`ReadBehind`), quorum-read
//!   timeout (`DeadlineExceeded`), and optimistic precondition refusal (`Conflict`) remain
//!   strictly distinct across forwarding.

use core::time::Duration;

use raft::StateRole;
use sp_model::{Cause, Code, Fault, InvalidReason, Outcome, Refusal, Stage};

/// Default `Retry-After` hint for transient no-leader / quorum-loss / freshness faults (1 s).
pub const RETRY_AFTER_TRANSIENT: Duration = Duration::from_secs(1);

/// Default `Retry-After` hint for transient overload / rate-limit refusals (2 s).
pub const RETRY_AFTER_OVERLOADED: Duration = Duration::from_secs(2);

/// Default `Retry-After` hint for a replica catching up on startup replay (500 ms).
pub const RETRY_AFTER_CATCHING_UP: Duration = Duration::from_millis(500);

/// Execution stage reached when a fault occurred.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CallStage {
    /// Failure occurred before any bytes left for the leader (or locally rejected before proposal).
    BeforeSend,
    /// Wire send completed, but the connection dropped or no reply arrived.
    SendCompletedNoReply,
    /// Proposal was accepted into the leader's Raft log, but commit/apply remained undecided.
    ProposedUndecided,
    /// Proposal committed and was durably rejected in log order by deterministic apply.
    OrderedApplyRejected,
    /// Fault occurred during a Safe ReadIndex or applied-cursor wait.
    ReadFence,
}

/// Specific reason `raft::Error::ProposalDropped` was returned (`docs/support/raft-audit.md`,
/// finding F7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProposalDropReason {
    /// Node is candidate / pre-candidate or has no leader.
    NoLeader,
    /// Proposal targeted a follower with `disable_proposal_forwarding = true`.
    FollowerForwardingDisabled,
    /// Leader is actively transferring leadership (`lead_transferee.is_some()`).
    LeaderTransferring,
    /// Leader exceeded `max_uncommitted_size`.
    UncommittedLimit,
    /// A membership change is already pending (`has_pending_conf`, audit F5).
    PendingConfChange,
    /// Unclassified proposal drop: producer does NOT know it is transient -> non-retryable.
    Unknown,
}

/// Classifies `raft::Error::ProposalDropped` from Raft node state at the moment of the drop
/// (`docs/support/raft-audit.md`, finding F7).
pub fn classify_proposal_drop_reason(
    role: StateRole,
    lead_transferee: Option<u64>,
    uncommitted_size: u64,
    max_uncommitted_size: u64,
    pending_conf: bool,
) -> ProposalDropReason {
    if role == StateRole::Follower {
        return ProposalDropReason::FollowerForwardingDisabled;
    }
    if role != StateRole::Leader {
        return ProposalDropReason::NoLeader;
    }
    if lead_transferee.is_some() {
        return ProposalDropReason::LeaderTransferring;
    }
    if pending_conf {
        return ProposalDropReason::PendingConfChange;
    }
    if max_uncommitted_size > 0 && uncommitted_size >= max_uncommitted_size {
        return ProposalDropReason::UncommittedLimit;
    }
    ProposalDropReason::Unknown
}

/// Typed fault trigger entering the fault map.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FaultTrigger {
    /// Caller has no known leader for the target group.
    NoLeaderKnown,
    /// Target leader is unreachable before send (peer queue full, disconnected, etc.).
    LeaderUnreachable,
    /// Transport connection dropped or reply lost after the send completed.
    TransportDrop {
        idempotent: bool,
        deadline_remaining: bool,
    },
    /// An untyped transport or internal failure (never retryable, never `Retry-After`).
    UntypedTransportFault,
    /// Leader was deposed while an entry was undecided in its log.
    LeaderDeposedUndecided,
    /// Minority leader stepped down via `check_quorum`.
    MinorityLeaderCheckQuorum,
    /// `raft::Error::ProposalDropped` classified via [`classify_proposal_drop_reason`].
    ProposalDropped(ProposalDropReason),
    /// Node or group write domain latched after an unknown persistence/apply outcome.
    NodeLatched,
    /// Node is shutting down.
    NodeClosing,
    /// Node or group failed closed.
    NodeFailedClosed,
    /// Deterministic ordered apply rejected the entry for any leader-call kind.
    OrderedApplyRejection(Cause),
    /// Typed authorization or precondition refusal returned by the leader (`C05-19`).
    LeaderRefusal(Cause),
    /// Quorum lost during a Safe ReadIndex round.
    QuorumLostOnReadFence,
    /// Applied cursor did not reach the requested minimum before the read deadline (e.g. 5 s).
    ReadCursorBehindDeadline,
    /// Caller's hard deadline expired waiting for a quorum read fence.
    ReadFenceTimeout,
    /// Caller cancelled its [`sp_model::Ctx`].
    CallerCancelled,
    /// Node hosts no voter for `slot` (PR-10, `D7.2-4`).
    NonVoterSlotUnsupported { slot: u16 },
}

/// Complete classified result produced by [`map_fault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MappedFault {
    pub stage: Stage,
    pub cause: Cause,
    pub fault: Fault,
    pub retryable: bool,
    pub retry_after: Option<Duration>,
    /// True iff the caller should retry with the exact same idempotency key within its deadline.
    pub retry_with_same_identity: bool,
}

impl MappedFault {
    fn build(stage: Stage, cause: Cause, retry_with_same_identity: bool) -> MappedFault {
        let fault = Fault::at(stage, cause);
        let retryable = fault.retryable();
        let retry_after = if retryable {
            default_retry_after(cause)
        } else {
            None
        };
        MappedFault {
            stage,
            cause,
            fault,
            retryable,
            retry_after,
            retry_with_same_identity: retryable && retry_with_same_identity,
        }
    }

    /// Converts this classification into a typed [`Outcome`] at the exact classified [`Stage`].
    pub fn to_outcome<T>(&self) -> Outcome<T> {
        match self.stage {
            Stage::NotCommitted => Outcome::not_committed(self.cause),
            Stage::Ambiguous => Outcome::ambiguous(self.cause),
            Stage::AppliedRejected => Outcome::applied_rejected(self.cause),
        }
    }
}

/// Returns the default `Retry-After` duration for transient causes, and `None` for every
/// non-retryable cause (including `Latched`, `Closing`, `FailedClosed`, and `Untyped`).
pub const fn default_retry_after(cause: Cause) -> Option<Duration> {
    match cause {
        Cause::NoLeader | Cause::QuorumLostOnReadFence | Cause::ReadBehind => {
            Some(RETRY_AFTER_TRANSIENT)
        }
        Cause::RetryableRefusal(Refusal::Overloaded | Refusal::RateLimited) => {
            Some(RETRY_AFTER_OVERLOADED)
        }
        Cause::RetryableRefusal(Refusal::CatchingUp) => Some(RETRY_AFTER_CATCHING_UP),
        Cause::Latched
        | Cause::Closing
        | Cause::FailedClosed
        | Cause::Invalid(_)
        | Cause::Unauthenticated
        | Cause::Forbidden
        | Cause::Conflict
        | Cause::TooLarge
        | Cause::Unsupported
        | Cause::QuotaExceeded
        | Cause::DeadlineExceeded
        | Cause::Cancelled
        | Cause::NotFound
        | Cause::Corrupt
        | Cause::Untyped => None,
    }
}

/// Maps `(stage reached, trigger)` to a single deterministic [`MappedFault`] (`O104-3`, `O104-4`,
/// `C05-19`).
pub fn map_fault(stage: CallStage, trigger: FaultTrigger) -> MappedFault {
    let default_stage = match stage {
        CallStage::BeforeSend | CallStage::ReadFence => Stage::NotCommitted,
        CallStage::SendCompletedNoReply | CallStage::ProposedUndecided => Stage::Ambiguous,
        CallStage::OrderedApplyRejected => Stage::AppliedRejected,
    };

    match trigger {
        FaultTrigger::NoLeaderKnown
        | FaultTrigger::LeaderUnreachable
        | FaultTrigger::MinorityLeaderCheckQuorum => {
            let s = match stage {
                CallStage::SendCompletedNoReply | CallStage::ProposedUndecided => Stage::Ambiguous,
                _ => Stage::NotCommitted,
            };
            MappedFault::build(s, Cause::NoLeader, false)
        }
        FaultTrigger::TransportDrop {
            idempotent,
            deadline_remaining,
        } => match stage {
            CallStage::BeforeSend | CallStage::ReadFence => {
                MappedFault::build(Stage::NotCommitted, Cause::NoLeader, false)
            }
            CallStage::SendCompletedNoReply | CallStage::ProposedUndecided => {
                if !idempotent {
                    MappedFault::build(Stage::Ambiguous, Cause::Untyped, false)
                } else if deadline_remaining {
                    MappedFault::build(Stage::Ambiguous, Cause::NoLeader, true)
                } else {
                    MappedFault::build(Stage::Ambiguous, Cause::DeadlineExceeded, false)
                }
            }
            CallStage::OrderedApplyRejected => {
                MappedFault::build(Stage::AppliedRejected, Cause::Untyped, false)
            }
        },
        FaultTrigger::UntypedTransportFault => {
            MappedFault::build(default_stage, Cause::Untyped, false)
        }
        FaultTrigger::LeaderDeposedUndecided => {
            MappedFault::build(Stage::Ambiguous, Cause::NoLeader, false)
        }
        FaultTrigger::ProposalDropped(reason) => {
            let cause = match reason {
                ProposalDropReason::NoLeader
                | ProposalDropReason::FollowerForwardingDisabled
                | ProposalDropReason::LeaderTransferring => Cause::NoLeader,
                ProposalDropReason::UncommittedLimit => {
                    Cause::RetryableRefusal(Refusal::Overloaded)
                }
                ProposalDropReason::PendingConfChange => Cause::Conflict,
                ProposalDropReason::Unknown => Cause::Untyped,
            };
            MappedFault::build(Stage::NotCommitted, cause, false)
        }
        FaultTrigger::NodeLatched => MappedFault::build(default_stage, Cause::Latched, false),
        FaultTrigger::NodeClosing => MappedFault::build(default_stage, Cause::Closing, false),
        FaultTrigger::NodeFailedClosed => {
            MappedFault::build(default_stage, Cause::FailedClosed, false)
        }
        FaultTrigger::OrderedApplyRejection(cause) => {
            MappedFault::build(Stage::AppliedRejected, cause, false)
        }
        FaultTrigger::LeaderRefusal(cause) => {
            let s = match stage {
                CallStage::OrderedApplyRejected => Stage::AppliedRejected,
                _ => Stage::NotCommitted,
            };
            MappedFault::build(s, cause, false)
        }
        FaultTrigger::QuorumLostOnReadFence => {
            MappedFault::build(Stage::NotCommitted, Cause::QuorumLostOnReadFence, false)
        }
        FaultTrigger::ReadCursorBehindDeadline => {
            MappedFault::build(Stage::NotCommitted, Cause::ReadBehind, false)
        }
        FaultTrigger::ReadFenceTimeout => {
            MappedFault::build(Stage::NotCommitted, Cause::DeadlineExceeded, false)
        }
        FaultTrigger::CallerCancelled => MappedFault::build(default_stage, Cause::Cancelled, false),
        FaultTrigger::NonVoterSlotUnsupported { .. } => {
            MappedFault::build(Stage::NotCommitted, Cause::Unsupported, false)
        }
    }
}

/// One declarative row of the complete Task 2.15 fault-map verification table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultMapRow {
    pub name: &'static str,
    pub stage: CallStage,
    pub trigger: FaultTrigger,
    pub expected_stage: Stage,
    pub expected_cause: Cause,
    pub expected_code: Code,
    pub expected_retryable: bool,
    pub expected_has_retry_after: bool,
    pub expected_retry_same_identity: bool,
}

/// Returns every normative row of the `(stage reached × cause)` fault-map table (`O104-3`,
/// `O104-4`, `C05-19`).
pub fn fault_map_rows() -> Vec<FaultMapRow> {
    vec![
        FaultMapRow {
            name: "no_leader_known_before_send",
            stage: CallStage::BeforeSend,
            trigger: FaultTrigger::NoLeaderKnown,
            expected_stage: Stage::NotCommitted,
            expected_cause: Cause::NoLeader,
            expected_code: Code::Unavailable,
            expected_retryable: true,
            expected_has_retry_after: true,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "leader_unreachable_before_send",
            stage: CallStage::BeforeSend,
            trigger: FaultTrigger::LeaderUnreachable,
            expected_stage: Stage::NotCommitted,
            expected_cause: Cause::NoLeader,
            expected_code: Code::Unavailable,
            expected_retryable: true,
            expected_has_retry_after: true,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "send_completed_no_reply_non_idempotent",
            stage: CallStage::SendCompletedNoReply,
            trigger: FaultTrigger::TransportDrop {
                idempotent: false,
                deadline_remaining: true,
            },
            expected_stage: Stage::Ambiguous,
            expected_cause: Cause::Untyped,
            expected_code: Code::Unavailable,
            expected_retryable: false,
            expected_has_retry_after: false,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "send_completed_no_reply_idempotent_retry",
            stage: CallStage::SendCompletedNoReply,
            trigger: FaultTrigger::TransportDrop {
                idempotent: true,
                deadline_remaining: true,
            },
            expected_stage: Stage::Ambiguous,
            expected_cause: Cause::NoLeader,
            expected_code: Code::Unavailable,
            expected_retryable: true,
            expected_has_retry_after: true,
            expected_retry_same_identity: true,
        },
        FaultMapRow {
            name: "send_completed_no_reply_idempotent_deadline_exhausted",
            stage: CallStage::SendCompletedNoReply,
            trigger: FaultTrigger::TransportDrop {
                idempotent: true,
                deadline_remaining: false,
            },
            expected_stage: Stage::Ambiguous,
            expected_cause: Cause::DeadlineExceeded,
            expected_code: Code::Timeout,
            expected_retryable: false,
            expected_has_retry_after: false,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "deposed_leader_undecided_entry",
            stage: CallStage::ProposedUndecided,
            trigger: FaultTrigger::LeaderDeposedUndecided,
            expected_stage: Stage::Ambiguous,
            expected_cause: Cause::NoLeader,
            expected_code: Code::Unavailable,
            expected_retryable: true,
            expected_has_retry_after: true,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "proposal_dropped_no_leader",
            stage: CallStage::BeforeSend,
            trigger: FaultTrigger::ProposalDropped(ProposalDropReason::NoLeader),
            expected_stage: Stage::NotCommitted,
            expected_cause: Cause::NoLeader,
            expected_code: Code::Unavailable,
            expected_retryable: true,
            expected_has_retry_after: true,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "proposal_dropped_follower_forwarding_disabled",
            stage: CallStage::BeforeSend,
            trigger: FaultTrigger::ProposalDropped(ProposalDropReason::FollowerForwardingDisabled),
            expected_stage: Stage::NotCommitted,
            expected_cause: Cause::NoLeader,
            expected_code: Code::Unavailable,
            expected_retryable: true,
            expected_has_retry_after: true,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "proposal_dropped_leader_transferring",
            stage: CallStage::BeforeSend,
            trigger: FaultTrigger::ProposalDropped(ProposalDropReason::LeaderTransferring),
            expected_stage: Stage::NotCommitted,
            expected_cause: Cause::NoLeader,
            expected_code: Code::Unavailable,
            expected_retryable: true,
            expected_has_retry_after: true,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "proposal_dropped_uncommitted_limit",
            stage: CallStage::BeforeSend,
            trigger: FaultTrigger::ProposalDropped(ProposalDropReason::UncommittedLimit),
            expected_stage: Stage::NotCommitted,
            expected_cause: Cause::RetryableRefusal(Refusal::Overloaded),
            expected_code: Code::Unavailable,
            expected_retryable: true,
            expected_has_retry_after: true,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "proposal_dropped_pending_conf_change",
            stage: CallStage::BeforeSend,
            trigger: FaultTrigger::ProposalDropped(ProposalDropReason::PendingConfChange),
            expected_stage: Stage::NotCommitted,
            expected_cause: Cause::Conflict,
            expected_code: Code::Conflict,
            expected_retryable: false,
            expected_has_retry_after: false,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "proposal_dropped_unknown",
            stage: CallStage::BeforeSend,
            trigger: FaultTrigger::ProposalDropped(ProposalDropReason::Unknown),
            expected_stage: Stage::NotCommitted,
            expected_cause: Cause::Untyped,
            expected_code: Code::Unavailable,
            expected_retryable: false,
            expected_has_retry_after: false,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "minority_leader_check_quorum",
            stage: CallStage::BeforeSend,
            trigger: FaultTrigger::MinorityLeaderCheckQuorum,
            expected_stage: Stage::NotCommitted,
            expected_cause: Cause::NoLeader,
            expected_code: Code::Unavailable,
            expected_retryable: true,
            expected_has_retry_after: true,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "node_latched_before_send",
            stage: CallStage::BeforeSend,
            trigger: FaultTrigger::NodeLatched,
            expected_stage: Stage::NotCommitted,
            expected_cause: Cause::Latched,
            expected_code: Code::Unavailable,
            expected_retryable: false,
            expected_has_retry_after: false,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "node_closing_before_send",
            stage: CallStage::BeforeSend,
            trigger: FaultTrigger::NodeClosing,
            expected_stage: Stage::NotCommitted,
            expected_cause: Cause::Closing,
            expected_code: Code::Unavailable,
            expected_retryable: false,
            expected_has_retry_after: false,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "node_failed_closed_before_send",
            stage: CallStage::BeforeSend,
            trigger: FaultTrigger::NodeFailedClosed,
            expected_stage: Stage::NotCommitted,
            expected_cause: Cause::FailedClosed,
            expected_code: Code::Unavailable,
            expected_retryable: false,
            expected_has_retry_after: false,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "untyped_transport_fault_after_send",
            stage: CallStage::SendCompletedNoReply,
            trigger: FaultTrigger::UntypedTransportFault,
            expected_stage: Stage::Ambiguous,
            expected_cause: Cause::Untyped,
            expected_code: Code::Unavailable,
            expected_retryable: false,
            expected_has_retry_after: false,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "ordered_apply_rejection_conflict",
            stage: CallStage::OrderedApplyRejected,
            trigger: FaultTrigger::OrderedApplyRejection(Cause::Conflict),
            expected_stage: Stage::AppliedRejected,
            expected_cause: Cause::Conflict,
            expected_code: Code::Conflict,
            expected_retryable: false,
            expected_has_retry_after: false,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "ordered_apply_rejection_invalid_batch",
            stage: CallStage::OrderedApplyRejected,
            trigger: FaultTrigger::OrderedApplyRejection(Cause::Invalid(InvalidReason::Batch)),
            expected_stage: Stage::AppliedRejected,
            expected_cause: Cause::Invalid(InvalidReason::Batch),
            expected_code: Code::Invalid,
            expected_retryable: false,
            expected_has_retry_after: false,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "quorum_lost_on_read_fence",
            stage: CallStage::ReadFence,
            trigger: FaultTrigger::QuorumLostOnReadFence,
            expected_stage: Stage::NotCommitted,
            expected_cause: Cause::QuorumLostOnReadFence,
            expected_code: Code::Unavailable,
            expected_retryable: true,
            expected_has_retry_after: true,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "read_cursor_behind_deadline",
            stage: CallStage::ReadFence,
            trigger: FaultTrigger::ReadCursorBehindDeadline,
            expected_stage: Stage::NotCommitted,
            expected_cause: Cause::ReadBehind,
            expected_code: Code::Stale,
            expected_retryable: true,
            expected_has_retry_after: true,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "read_fence_timeout",
            stage: CallStage::ReadFence,
            trigger: FaultTrigger::ReadFenceTimeout,
            expected_stage: Stage::NotCommitted,
            expected_cause: Cause::DeadlineExceeded,
            expected_code: Code::Timeout,
            expected_retryable: false,
            expected_has_retry_after: false,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "caller_cancelled_read_fence",
            stage: CallStage::ReadFence,
            trigger: FaultTrigger::CallerCancelled,
            expected_stage: Stage::NotCommitted,
            expected_cause: Cause::Cancelled,
            expected_code: Code::Cancelled,
            expected_retryable: false,
            expected_has_retry_after: false,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "leader_refusal_forbidden",
            stage: CallStage::BeforeSend,
            trigger: FaultTrigger::LeaderRefusal(Cause::Forbidden),
            expected_stage: Stage::NotCommitted,
            expected_cause: Cause::Forbidden,
            expected_code: Code::Forbidden,
            expected_retryable: false,
            expected_has_retry_after: false,
            expected_retry_same_identity: false,
        },
        FaultMapRow {
            name: "non_voter_slot_unsupported",
            stage: CallStage::ReadFence,
            trigger: FaultTrigger::NonVoterSlotUnsupported { slot: 0 },
            expected_stage: Stage::NotCommitted,
            expected_cause: Cause::Unsupported,
            expected_code: Code::Unsupported,
            expected_retryable: false,
            expected_has_retry_after: false,
            expected_retry_same_identity: false,
        },
    ]
}
