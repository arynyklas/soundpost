//! Fault-map table tests for leader calls, forwarding, ReadIndex, and fences (Task 2.15).
//!
//! Covers obligations `O104-3`, `O104-4`, and `C05-19` (`production test`).

use core::time::Duration;

use raft::StateRole;
use sp_model::{Cause, Code, InvalidReason, Outcome, Refusal, Stage};
use sp_replica::faultmap::{
    CallStage, FaultTrigger, ProposalDropReason, classify_proposal_drop_reason, fault_map_rows,
    map_fault,
};

// obligation: O104-3
#[test]
fn a_transport_failure_before_the_send_is_no_leader_retryable_and_after_the_send_ambiguous_unless_idempotent()
 {
    // Failure before the send: NotCommitted, retryable NoLeader with Retry-After.
    let before = map_fault(CallStage::BeforeSend, FaultTrigger::LeaderUnreachable);
    assert_eq!(before.stage, Stage::NotCommitted);
    assert_eq!(before.cause, Cause::NoLeader);
    assert_eq!(before.fault.code(), Code::Unavailable);
    assert!(before.retryable);
    assert!(before.retry_after.is_some());
    assert!(!before.retry_with_same_identity);
    assert!(matches!(
        before.to_outcome::<()>(),
        Outcome::NotCommitted(u) if u.retryable() && u.code() == Code::Unavailable
    ));

    // Failure after the send (non-idempotent): Ambiguous, NOT retryable, no Retry-After.
    let after_non_idem = map_fault(
        CallStage::SendCompletedNoReply,
        FaultTrigger::TransportDrop {
            idempotent: false,
            deadline_remaining: true,
        },
    );
    assert_eq!(after_non_idem.stage, Stage::Ambiguous);
    assert_eq!(after_non_idem.cause, Cause::Untyped);
    assert_eq!(after_non_idem.fault.code(), Code::Unavailable);
    assert!(!after_non_idem.retryable);
    assert_eq!(after_non_idem.retry_after, None);
    assert!(!after_non_idem.retry_with_same_identity);
    assert!(matches!(
        after_non_idem.to_outcome::<()>(),
        Outcome::Ambiguous(u) if !u.retryable()
    ));

    // Failure after the send (idempotent, within deadline): retries with the SAME identity.
    let after_idem_retry = map_fault(
        CallStage::SendCompletedNoReply,
        FaultTrigger::TransportDrop {
            idempotent: true,
            deadline_remaining: true,
        },
    );
    assert_eq!(after_idem_retry.stage, Stage::Ambiguous);
    assert_eq!(after_idem_retry.cause, Cause::NoLeader);
    assert!(after_idem_retry.retryable);
    assert!(after_idem_retry.retry_after.is_some());
    assert!(after_idem_retry.retry_with_same_identity);

    // Failure after the send (idempotent, deadline exhausted): finally Ambiguous with same identity.
    let after_idem_done = map_fault(
        CallStage::SendCompletedNoReply,
        FaultTrigger::TransportDrop {
            idempotent: true,
            deadline_remaining: false,
        },
    );
    assert_eq!(after_idem_done.stage, Stage::Ambiguous);
    assert_eq!(after_idem_done.cause, Cause::DeadlineExceeded);
    assert_eq!(after_idem_done.fault.code(), Code::Timeout);
    assert!(!after_idem_done.retryable);
    assert_eq!(after_idem_done.retry_after, None);
    assert!(!after_idem_done.retry_with_same_identity);
}

// obligation: O104-3
#[test]
fn faultmap_row_no_leader_known_before_send_is_not_committed_retryable() {
    let m = map_fault(CallStage::BeforeSend, FaultTrigger::NoLeaderKnown);
    assert_eq!(m.stage, Stage::NotCommitted);
    assert_eq!(m.cause, Cause::NoLeader);
    assert_eq!(m.fault.code(), Code::Unavailable);
    assert!(m.retryable);
    assert!(m.retry_after.is_some_and(|d| d > Duration::ZERO));
}

// obligation: O104-3
#[test]
fn faultmap_row_leader_unreachable_before_send_is_not_committed_retryable() {
    let m = map_fault(CallStage::BeforeSend, FaultTrigger::LeaderUnreachable);
    assert_eq!(m.stage, Stage::NotCommitted);
    assert_eq!(m.cause, Cause::NoLeader);
    assert_eq!(m.fault.code(), Code::Unavailable);
    assert!(m.retryable);
    assert!(m.retry_after.is_some_and(|d| d > Duration::ZERO));
}

// obligation: O104-3
#[test]
fn faultmap_row_send_completed_no_reply_non_idempotent_is_ambiguous_final() {
    let m = map_fault(
        CallStage::SendCompletedNoReply,
        FaultTrigger::TransportDrop {
            idempotent: false,
            deadline_remaining: true,
        },
    );
    assert_eq!(m.stage, Stage::Ambiguous);
    assert_eq!(m.cause, Cause::Untyped);
    assert_eq!(m.fault.code(), Code::Unavailable);
    assert!(!m.retryable);
    assert_eq!(m.retry_after, None);
    assert!(!m.retry_with_same_identity);
}

// obligation: O104-3
#[test]
fn faultmap_row_send_completed_no_reply_idempotent_within_deadline_retries_with_same_identity() {
    let m = map_fault(
        CallStage::SendCompletedNoReply,
        FaultTrigger::TransportDrop {
            idempotent: true,
            deadline_remaining: true,
        },
    );
    assert_eq!(m.stage, Stage::Ambiguous);
    assert_eq!(m.cause, Cause::NoLeader);
    assert_eq!(m.fault.code(), Code::Unavailable);
    assert!(m.retryable);
    assert!(m.retry_after.is_some());
    assert!(m.retry_with_same_identity);
}

// obligation: O104-3
#[test]
fn faultmap_row_send_completed_no_reply_idempotent_deadline_exhausted_is_ambiguous_final() {
    let m = map_fault(
        CallStage::SendCompletedNoReply,
        FaultTrigger::TransportDrop {
            idempotent: true,
            deadline_remaining: false,
        },
    );
    assert_eq!(m.stage, Stage::Ambiguous);
    assert_eq!(m.cause, Cause::DeadlineExceeded);
    assert_eq!(m.fault.code(), Code::Timeout);
    assert!(!m.retryable);
    assert_eq!(m.retry_after, None);
    assert!(!m.retry_with_same_identity);
}

// obligation: O104-3
#[test]
fn faultmap_row_deposed_leader_undecided_entry_is_ambiguous() {
    let m = map_fault(
        CallStage::ProposedUndecided,
        FaultTrigger::LeaderDeposedUndecided,
    );
    assert_eq!(m.stage, Stage::Ambiguous);
    assert_eq!(m.cause, Cause::NoLeader);
    assert_eq!(m.fault.code(), Code::Unavailable);
    assert!(m.retryable);
    assert!(m.retry_after.is_some());
    assert!(matches!(m.to_outcome::<()>(), Outcome::Ambiguous(_)));
}

// obligation: O104-3
#[test]
fn faultmap_row_proposal_dropped_no_leader_and_forwarding_disabled_is_not_committed_retryable() {
    assert_eq!(
        classify_proposal_drop_reason(StateRole::Follower, None, 0, 1024, false),
        ProposalDropReason::FollowerForwardingDisabled
    );
    assert_eq!(
        classify_proposal_drop_reason(StateRole::Candidate, None, 0, 1024, false),
        ProposalDropReason::NoLeader
    );
    for reason in [
        ProposalDropReason::NoLeader,
        ProposalDropReason::FollowerForwardingDisabled,
    ] {
        let m = map_fault(CallStage::BeforeSend, FaultTrigger::ProposalDropped(reason));
        assert_eq!(m.stage, Stage::NotCommitted);
        assert_eq!(m.cause, Cause::NoLeader);
        assert!(m.retryable);
        assert!(m.retry_after.is_some());
    }
}

// obligation: O104-3
#[test]
fn faultmap_row_proposal_dropped_leader_transferring_is_not_committed_retryable() {
    assert_eq!(
        classify_proposal_drop_reason(StateRole::Leader, Some(2), 0, 1024, false),
        ProposalDropReason::LeaderTransferring
    );
    let m = map_fault(
        CallStage::BeforeSend,
        FaultTrigger::ProposalDropped(ProposalDropReason::LeaderTransferring),
    );
    assert_eq!(m.stage, Stage::NotCommitted);
    assert_eq!(m.cause, Cause::NoLeader);
    assert_eq!(m.fault.code(), Code::Unavailable);
    assert!(m.retryable);
    assert!(m.retry_after.is_some());
}

// obligation: O104-3
#[test]
fn faultmap_row_proposal_dropped_uncommitted_limit_is_not_committed_overloaded_retryable() {
    assert_eq!(
        classify_proposal_drop_reason(StateRole::Leader, None, 1024, 1024, false),
        ProposalDropReason::UncommittedLimit
    );
    let m = map_fault(
        CallStage::BeforeSend,
        FaultTrigger::ProposalDropped(ProposalDropReason::UncommittedLimit),
    );
    assert_eq!(m.stage, Stage::NotCommitted);
    assert_eq!(m.cause, Cause::RetryableRefusal(Refusal::Overloaded));
    assert_eq!(m.fault.code(), Code::Unavailable);
    assert!(m.retryable);
    assert!(m.retry_after.is_some());
}

// obligation: O104-3
#[test]
fn faultmap_row_proposal_dropped_pending_conf_change_is_not_committed_conflict_final() {
    assert_eq!(
        classify_proposal_drop_reason(StateRole::Leader, None, 0, 1024, true),
        ProposalDropReason::PendingConfChange
    );
    let m = map_fault(
        CallStage::BeforeSend,
        FaultTrigger::ProposalDropped(ProposalDropReason::PendingConfChange),
    );
    assert_eq!(m.stage, Stage::NotCommitted);
    assert_eq!(m.cause, Cause::Conflict);
    assert_eq!(m.fault.code(), Code::Conflict);
    assert!(!m.retryable);
    assert_eq!(m.retry_after, None);
}

// obligation: O104-3
#[test]
fn faultmap_row_proposal_dropped_unknown_is_not_committed_untyped_final_without_retry_after() {
    assert_eq!(
        classify_proposal_drop_reason(StateRole::Leader, None, 0, 1024, false),
        ProposalDropReason::Unknown
    );
    // `sp_replica::errors::classify_proposal_drop` used by `ReplicaCore` must delegate to the
    // fault map so unknown proposal drops are non-retryable `Cause::Untyped`, never `NoLeader`!
    assert_eq!(
        sp_replica::errors::classify_proposal_drop(StateRole::Leader, None, 0, 1024),
        Cause::Untyped
    );
    assert_eq!(
        sp_replica::errors::classify_proposal_drop(StateRole::Leader, Some(2), 0, 1024),
        Cause::NoLeader
    );
    assert_eq!(
        sp_replica::errors::classify_proposal_drop(StateRole::Leader, None, 1024, 1024),
        Cause::RetryableRefusal(Refusal::Overloaded)
    );
    let m = map_fault(
        CallStage::BeforeSend,
        FaultTrigger::ProposalDropped(ProposalDropReason::Unknown),
    );
    assert_eq!(m.stage, Stage::NotCommitted);
    assert_eq!(m.cause, Cause::Untyped);
    assert_eq!(m.fault.code(), Code::Unavailable);
    assert!(!m.retryable);
    assert_eq!(m.retry_after, None);
}

// obligation: O104-3
#[test]
fn faultmap_row_minority_leader_check_quorum_is_no_leader_retryable() {
    let m = map_fault(
        CallStage::BeforeSend,
        FaultTrigger::MinorityLeaderCheckQuorum,
    );
    assert_eq!(m.stage, Stage::NotCommitted);
    assert_eq!(m.cause, Cause::NoLeader);
    assert_eq!(m.fault.code(), Code::Unavailable);
    assert!(m.retryable);
    assert!(m.retry_after.is_some());
}

// obligation: O104-3
#[test]
fn faultmap_row_latched_closing_failed_closed_are_non_retryable_without_retry_after() {
    for (trigger, expected_cause, expect_latched) in [
        (FaultTrigger::NodeLatched, Cause::Latched, true),
        (FaultTrigger::NodeClosing, Cause::Closing, false),
        (FaultTrigger::NodeFailedClosed, Cause::FailedClosed, false),
    ] {
        for (call_stage, expected_stage) in [
            (CallStage::BeforeSend, Stage::NotCommitted),
            (CallStage::SendCompletedNoReply, Stage::Ambiguous),
            (CallStage::ProposedUndecided, Stage::Ambiguous),
            (CallStage::ReadFence, Stage::NotCommitted),
        ] {
            let m = map_fault(call_stage, trigger);
            assert_eq!(m.stage, expected_stage, "{trigger:?} at {call_stage:?}");
            assert_eq!(m.cause, expected_cause);
            assert_eq!(m.fault.code(), Code::Unavailable);
            assert_eq!(m.fault.latched(), expect_latched);
            assert!(!m.retryable);
            assert_eq!(m.retry_after, None);
        }
    }
}

// obligation: O104-3
#[test]
fn faultmap_row_untyped_transport_fault_is_non_retryable_without_retry_after() {
    let before = map_fault(CallStage::BeforeSend, FaultTrigger::UntypedTransportFault);
    assert_eq!(before.stage, Stage::NotCommitted);
    assert_eq!(before.cause, Cause::Untyped);
    assert_eq!(before.fault.code(), Code::Unavailable);
    assert!(!before.retryable);
    assert_eq!(before.retry_after, None);

    let after = map_fault(
        CallStage::SendCompletedNoReply,
        FaultTrigger::UntypedTransportFault,
    );
    assert_eq!(after.stage, Stage::Ambiguous);
    assert_eq!(after.cause, Cause::Untyped);
    assert_eq!(after.fault.code(), Code::Unavailable);
    assert!(!after.retryable);
    assert_eq!(after.retry_after, None);
}

// obligation: O104-3
#[test]
fn faultmap_row_ordered_apply_rejection_is_applied_rejected_final_for_every_kind() {
    for cause in [
        Cause::Conflict,
        Cause::Forbidden,
        Cause::QuotaExceeded,
        Cause::Invalid(InvalidReason::Batch),
        Cause::ReadBehind,
        Cause::NoLeader, // Even a transient cause at AppliedRejected is NEVER retryable!
    ] {
        let m = map_fault(
            CallStage::OrderedApplyRejected,
            FaultTrigger::OrderedApplyRejection(cause),
        );
        assert_eq!(m.stage, Stage::AppliedRejected);
        assert_eq!(m.cause, cause);
        assert!(!m.retryable);
        assert_eq!(m.retry_after, None);
        assert!(matches!(
            m.to_outcome::<()>(),
            Outcome::AppliedRejected(r) if !r.retryable()
        ));
    }
}

// obligation: O104-3
#[test]
fn faultmap_row_quorum_lost_on_read_fence_is_retryable_with_retry_after() {
    let m = map_fault(CallStage::ReadFence, FaultTrigger::QuorumLostOnReadFence);
    assert_eq!(m.stage, Stage::NotCommitted);
    assert_eq!(m.cause, Cause::QuorumLostOnReadFence);
    assert_eq!(m.fault.code(), Code::Unavailable);
    assert!(m.retryable);
    assert!(m.retry_after.is_some());
}

// obligation: O104-3
#[test]
fn faultmap_row_non_voter_slot_unsupported_is_non_retryable_without_retry_after() {
    let m = map_fault(
        CallStage::ReadFence,
        FaultTrigger::NonVoterSlotUnsupported { slot: 17 },
    );
    assert_eq!(m.stage, Stage::NotCommitted);
    assert_eq!(m.cause, Cause::Unsupported);
    assert_eq!(m.fault.code(), Code::Unsupported);
    assert!(!m.retryable);
    assert_eq!(m.retry_after, None);
}

// obligation: O104-3, O104-4, C05-19
#[test]
fn faultmap_row_cancel_timeout_read_behind_and_conflict_stay_distinct_across_forwarding() {
    let cancelled = map_fault(CallStage::ReadFence, FaultTrigger::CallerCancelled);
    assert_eq!(cancelled.stage, Stage::NotCommitted);
    assert_eq!(cancelled.cause, Cause::Cancelled);
    assert_eq!(cancelled.fault.code(), Code::Cancelled);
    assert!(!cancelled.retryable);
    assert_eq!(cancelled.retry_after, None);

    let read_behind = map_fault(CallStage::ReadFence, FaultTrigger::ReadCursorBehindDeadline);
    assert_eq!(read_behind.stage, Stage::NotCommitted);
    assert_eq!(read_behind.cause, Cause::ReadBehind);
    assert_eq!(read_behind.fault.code(), Code::Stale);
    assert!(read_behind.retryable);
    assert!(read_behind.retry_after.is_some());

    let read_timeout = map_fault(CallStage::ReadFence, FaultTrigger::ReadFenceTimeout);
    assert_eq!(read_timeout.stage, Stage::NotCommitted);
    assert_eq!(read_timeout.cause, Cause::DeadlineExceeded);
    assert_eq!(read_timeout.fault.code(), Code::Timeout);
    assert!(!read_timeout.retryable);
    assert_eq!(read_timeout.retry_after, None);

    let conflict = map_fault(
        CallStage::BeforeSend,
        FaultTrigger::LeaderRefusal(Cause::Conflict),
    );
    assert_eq!(conflict.stage, Stage::NotCommitted);
    assert_eq!(conflict.cause, Cause::Conflict);
    assert_eq!(conflict.fault.code(), Code::Conflict);
    assert!(!conflict.retryable);
    assert_eq!(conflict.retry_after, None);

    let forbidden = map_fault(
        CallStage::BeforeSend,
        FaultTrigger::LeaderRefusal(Cause::Forbidden),
    );
    assert_eq!(forbidden.stage, Stage::NotCommitted);
    assert_eq!(forbidden.cause, Cause::Forbidden);
    assert_eq!(forbidden.fault.code(), Code::Forbidden);
    assert!(!forbidden.retryable);
    assert_eq!(forbidden.retry_after, None);

    // Every one of these codes is mutually distinct and NEVER collapses into NoLeader.
    assert_ne!(cancelled.fault.code(), read_behind.fault.code());
    assert_ne!(cancelled.fault.code(), read_timeout.fault.code());
    assert_ne!(cancelled.fault.code(), conflict.fault.code());
    assert_ne!(read_behind.fault.code(), read_timeout.fault.code());
    assert_ne!(conflict.fault.code(), Code::Unavailable);
    assert_ne!(forbidden.fault.code(), Code::Unavailable);
}

// obligation: O104-3
#[test]
fn faultmap_static_table_matches_every_row_exhaustively() {
    let rows = fault_map_rows();
    assert!(
        rows.len() >= 18,
        "fault map table must enumerate every stage x cause row"
    );
    for row in rows {
        let got = map_fault(row.stage, row.trigger);
        assert_eq!(got.stage, row.expected_stage, "row {}", row.name);
        assert_eq!(got.cause, row.expected_cause, "row {}", row.name);
        assert_eq!(got.fault.code(), row.expected_code, "row {}", row.name);
        assert_eq!(got.retryable, row.expected_retryable, "row {}", row.name);
        assert_eq!(
            got.retry_after.is_some(),
            row.expected_has_retry_after,
            "row {}",
            row.name
        );
        assert_eq!(
            got.retry_with_same_identity, row.expected_retry_same_identity,
            "row {}",
            row.name
        );
        // Invariant: a non-retryable fault NEVER carries Retry-After.
        if !got.retryable {
            assert_eq!(got.retry_after, None, "row {} non-retryable", row.name);
        }
    }
}
