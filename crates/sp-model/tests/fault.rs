//! The fault and outcome model: the code set and envelope of contract C01, and retryability derived from the typed cause
//! and the stage reached (decision D109, plan "Fault classification at the public operation boundary").

use sp_model::{Cause, Code, Fault, FaultEnvelope, Id, InvalidReason, Outcome, Refusal, Stage};

const STAGES: [Stage; 3] = [
    Stage::NotCommitted,
    Stage::Ambiguous,
    Stage::AppliedRejected,
];

/// Every cause, written out by hand. `expected` below matches on it without a wildcard, so a new cause stops this
/// file from compiling until its classification is decided here.
fn every_cause() -> Vec<Cause> {
    vec![
        Cause::NoLeader,
        Cause::QuorumLostOnReadFence,
        Cause::RetryableRefusal(Refusal::Overloaded),
        Cause::RetryableRefusal(Refusal::RateLimited),
        Cause::RetryableRefusal(Refusal::CatchingUp),
        Cause::ReadBehind,
        Cause::Latched,
        Cause::Closing,
        Cause::FailedClosed,
        Cause::Invalid(InvalidReason::Json),
        Cause::Invalid(InvalidReason::Utf8),
        Cause::Invalid(InvalidReason::DuplicateKey),
        Cause::Invalid(InvalidReason::Surrogate),
        Cause::Invalid(InvalidReason::Depth),
        Cause::Invalid(InvalidReason::Id),
        Cause::Invalid(InvalidReason::IntegerOverflow),
        Cause::Invalid(InvalidReason::SpanId),
        Cause::Invalid(InvalidReason::Labels),
        Cause::Unauthenticated,
        Cause::Forbidden,
        Cause::Conflict,
        Cause::TooLarge,
        Cause::Unsupported,
        Cause::QuotaExceeded,
        Cause::DeadlineExceeded,
        Cause::Cancelled,
        Cause::NotFound,
        Cause::Corrupt,
        Cause::Untyped,
    ]
}

/// What the plan says, per cause: the code the public boundary answers with, and whether the producer knows the
/// failure is transient (no leader, a lost quorum on a read fence, an explicitly retryable refusal; R-6: a read that
/// cannot reach its cursor in time is `stale`, retryable).
fn expected(cause: Cause) -> (Code, bool) {
    match cause {
        Cause::NoLeader => (Code::Unavailable, true),
        Cause::QuorumLostOnReadFence => (Code::Unavailable, true),
        Cause::RetryableRefusal(Refusal::Overloaded) => (Code::Unavailable, true),
        Cause::RetryableRefusal(Refusal::RateLimited) => (Code::Quota, true),
        Cause::RetryableRefusal(Refusal::CatchingUp) => (Code::Unavailable, true),
        Cause::ReadBehind => (Code::Stale, true),
        Cause::Latched => (Code::Unavailable, false),
        Cause::Closing => (Code::Unavailable, false),
        Cause::FailedClosed => (Code::Unavailable, false),
        Cause::Invalid(_) => (Code::Invalid, false),
        Cause::Unauthenticated => (Code::Unauthenticated, false),
        Cause::Forbidden => (Code::Forbidden, false),
        Cause::Conflict => (Code::Conflict, false),
        Cause::TooLarge => (Code::TooLarge, false),
        Cause::Unsupported => (Code::Unsupported, false),
        Cause::QuotaExceeded => (Code::Quota, false),
        Cause::DeadlineExceeded => (Code::Timeout, false),
        Cause::Cancelled => (Code::Cancelled, false),
        Cause::NotFound => (Code::NotFound, false),
        Cause::Corrupt => (Code::Corrupt, false),
        Cause::Untyped => (Code::Unavailable, false),
    }
}

fn request_id() -> Id {
    "0123456789abcdef0123456789abcdef".parse().expect("an ID")
}

// obligation: C01-1
#[test]
fn the_fault_code_set_is_exactly_the_contract_strings() {
    let contract = [
        "invalid",
        "unauthenticated",
        "forbidden",
        "conflict",
        "too_large",
        "unsupported",
        "quota",
        "unavailable",
        "timeout",
        "cancelled",
        "stale",
        "not_found",
        "corrupt",
    ];
    let codes = [
        Code::Invalid,
        Code::Unauthenticated,
        Code::Forbidden,
        Code::Conflict,
        Code::TooLarge,
        Code::Unsupported,
        Code::Quota,
        Code::Unavailable,
        Code::Timeout,
        Code::Cancelled,
        Code::Stale,
        Code::NotFound,
        Code::Corrupt,
    ];
    for (code, text) in codes.into_iter().zip(contract) {
        assert_eq!(code.as_str(), text);
        assert_eq!(code.to_string(), text);
    }
    // every cause is answered with one of the thirteen, and with every one of them but none other
    let mut seen: Vec<&str> = every_cause()
        .into_iter()
        .map(|c| Fault::from(c).code().as_str())
        .collect();
    seen.sort_unstable();
    seen.dedup();
    let mut all = contract.to_vec();
    all.sort_unstable();
    assert_eq!(seen, all);
}

// obligation: C01-1
#[test]
fn fault_envelope_matches_the_contract() {
    // C01: a public fault serializes as `{code, retryable, detail, request_id}`; the request ID is supplied by the
    // operation boundary. The bytes are written by hand (tests/fixtures/fault-envelope.json is the first of them).
    let fault = Fault::from(Cause::NoLeader);
    let envelope = FaultEnvelope::new(fault, request_id());
    let fixture = std::fs::read_to_string(format!(
        "{}/tests/fixtures/fault-envelope.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("fixture");
    assert_eq!(envelope.to_json(), fixture);
    assert_eq!(
        envelope.to_json(),
        r#"{"code":"unavailable","retryable":true,"detail":"no_leader","request_id":"0123456789abcdef0123456789abcdef"}"#
    );
    assert_eq!(
        FaultEnvelope::new(Fault::from(Cause::Corrupt), request_id()).to_json(),
        r#"{"code":"corrupt","retryable":false,"detail":"corrupt","request_id":"0123456789abcdef0123456789abcdef"}"#
    );
    assert_eq!(
        FaultEnvelope::new(
            Fault::from(Cause::Invalid(InvalidReason::DuplicateKey)),
            request_id()
        )
        .to_json(),
        r#"{"code":"invalid","retryable":false,"detail":"duplicate_key","request_id":"0123456789abcdef0123456789abcdef"}"#
    );
    assert_eq!(
        FaultEnvelope::new(Fault::from(Cause::ReadBehind), request_id()).to_json(),
        r#"{"code":"stale","retryable":true,"detail":"read_behind","request_id":"0123456789abcdef0123456789abcdef"}"#
    );
    assert_eq!(
        FaultEnvelope::new(Fault::from(Cause::Latched), request_id()).to_json(),
        r#"{"code":"unavailable","retryable":false,"detail":"latched","request_id":"0123456789abcdef0123456789abcdef"}"#
    );
    assert_eq!(envelope.fault(), &fault);
    assert_eq!(envelope.request_id(), request_id());
    // the envelope is the only place that holds the request ID: the fault the producer made has none to read
    assert_eq!(Fault::from(Cause::NoLeader), fault);
}

// obligation: C01-1
#[test]
fn a_safe_detail_is_a_short_reason_code_that_cannot_echo_input() {
    // Public failures carry approved detail only: no body echoes, credential dumps or filesystem paths. The detail is
    // a static reason code, so it is a short lowercase word (letters, digits, underscores) whatever caused the failure.
    for cause in every_cause() {
        let detail = Fault::from(cause).detail();
        assert!(
            !detail.is_empty() && detail.len() <= 32,
            "{cause:?}: {detail}"
        );
        assert!(
            detail
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "{cause:?}: {detail}"
        );
    }
}

// obligation: O109-3
#[test]
fn fail_is_never_retryable_and_transient_takes_only_transient_codes() {
    // For every cause and every stage: the code is the planned one, the fault is retryable exactly when the producer
    // knows the failure is transient and the operation was not applied-and-rejected, and a retryable fault carries only
    // a transient code (a corrupt, invalid, forbidden, conflict ... fault is never retryable).
    for cause in every_cause() {
        let (code, transient) = expected(cause);
        for stage in STAGES {
            let fault = Fault::at(stage, cause);
            assert_eq!(fault.code(), code, "{cause:?} at {stage:?}");
            let want = transient && stage != Stage::AppliedRejected;
            assert_eq!(fault.retryable(), want, "{cause:?} at {stage:?}");
            if fault.retryable() {
                assert!(
                    matches!(fault.code(), Code::Unavailable | Code::Quota | Code::Stale),
                    "{cause:?} at {stage:?} is retryable with {:?}",
                    fault.code()
                );
            }
        }
        assert_eq!(Fault::from(cause), Fault::at(Stage::NotCommitted, cause));
    }
    // the non-transient codes of the contract are never retryable, whatever the cause that raised them
    for cause in [
        Cause::Corrupt,
        Cause::Conflict,
        Cause::Forbidden,
        Cause::Unauthenticated,
        Cause::NotFound,
        Cause::TooLarge,
        Cause::Unsupported,
        Cause::Cancelled,
        Cause::DeadlineExceeded,
        Cause::QuotaExceeded,
        Cause::Untyped,
        Cause::Invalid(InvalidReason::Json),
    ] {
        for stage in STAGES {
            assert!(
                !Fault::at(stage, cause).retryable(),
                "{cause:?} at {stage:?}"
            );
        }
    }
    // the transient causes, at the stages where nothing was applied
    for cause in [
        Cause::NoLeader,
        Cause::QuorumLostOnReadFence,
        Cause::RetryableRefusal(Refusal::Overloaded),
        Cause::RetryableRefusal(Refusal::RateLimited),
        Cause::RetryableRefusal(Refusal::CatchingUp),
        Cause::ReadBehind,
    ] {
        assert!(
            Fault::at(Stage::NotCommitted, cause).retryable(),
            "{cause:?}"
        );
        assert!(Fault::at(Stage::Ambiguous, cause).retryable(), "{cause:?}");
        assert!(
            !Fault::at(Stage::AppliedRejected, cause).retryable(),
            "{cause:?}"
        );
    }
}

// obligation: O109-3
#[test]
fn a_latched_fault_is_never_retryable() {
    for cause in [Cause::Latched, Cause::Closing, Cause::FailedClosed] {
        for stage in STAGES {
            let fault = Fault::at(stage, cause);
            assert!(!fault.retryable(), "{cause:?} at {stage:?}");
            assert_eq!(fault.code(), Code::Unavailable);
            assert!(
                !FaultEnvelope::new(fault, request_id())
                    .to_json()
                    .contains("\"retryable\":true"),
                "{cause:?} at {stage:?}"
            );
        }
    }
    // only a local latch sets the latched flag; the flag is part of the fault, not of the envelope
    assert!(Fault::from(Cause::Latched).latched());
    for cause in every_cause() {
        assert_eq!(
            Fault::from(cause).latched(),
            cause == Cause::Latched,
            "{cause:?}"
        );
    }
    // an ambiguous outcome that latched the engine is not retryable
    match Outcome::<u8>::ambiguous(Cause::Latched) {
        Outcome::Ambiguous(f) => assert!(f.latched() && !f.retryable()),
        other => panic!("{other:?}"),
    }
}

// obligation: O109-3
#[test]
fn an_untyped_failure_is_not_retryable_and_the_outcome_stage_follows_the_constructor() {
    assert!(!Fault::from(Cause::Untyped).retryable());
    match Outcome::<u8>::not_committed(Cause::NoLeader) {
        Outcome::NotCommitted(f) => assert!(f.retryable() && f.code() == Code::Unavailable),
        other => panic!("{other:?}"),
    }
    match Outcome::<u8>::ambiguous(Cause::QuorumLostOnReadFence) {
        Outcome::Ambiguous(f) => assert!(f.retryable()),
        other => panic!("{other:?}"),
    }
    // an ordered durable rejection is final: retrying yields the same answer
    match Outcome::<u8>::applied_rejected(Cause::Conflict) {
        Outcome::AppliedRejected(f) => assert!(!f.retryable() && f.code() == Code::Conflict),
        other => panic!("{other:?}"),
    }
    match Outcome::<u8>::applied_rejected(Cause::NoLeader) {
        Outcome::AppliedRejected(f) => assert!(!f.retryable()),
        other => panic!("{other:?}"),
    }
    let applied = Outcome::Applied(7u8);
    assert_eq!(applied.fault(), None);
    assert_eq!(applied.stage(), None);
    let failed = Outcome::<u8>::ambiguous(Cause::NoLeader);
    assert_eq!(failed.stage(), Some(Stage::Ambiguous));
    assert_eq!(failed.fault().map(Fault::code), Some(Code::Unavailable));
    assert_eq!(
        Outcome::<u8>::not_committed(Cause::Corrupt).stage(),
        Some(Stage::NotCommitted)
    );
    assert_eq!(
        Outcome::<u8>::applied_rejected(Cause::Conflict).stage(),
        Some(Stage::AppliedRejected)
    );
}

// obligation: C01-1
#[test]
fn the_envelope_carries_the_request_id_of_the_boundary_whatever_it_is() {
    // the request ID is the boundary's: serialization must echo whichever ID it is handed, in lowercase hex
    for text in [
        "00000000000000000000000000000001",
        "ffffffffffffffffffffffffffffffff",
        "a1b2c3d4e5f60718293a4b5c6d7e8f90",
        "0123456789abcdef0123456789abcdef",
    ] {
        let id: Id = text.parse().expect("an ID");
        let want = format!(
            "{{\"code\":\"stale\",\"retryable\":true,\"detail\":\"read_behind\",\"request_id\":\"{text}\"}}"
        );
        assert_eq!(
            FaultEnvelope::new(Fault::from(Cause::ReadBehind), id).to_json(),
            want
        );
    }
}

// obligation: O109-3
#[test]
fn a_durably_rejected_operation_is_never_retryable_whatever_its_cause() {
    // Outcome::AppliedRejected can only be made by `applied_rejected`, which classifies at that stage: for every cause
    // (transient ones included) the fault is final and its envelope says `"retryable":false`.
    for cause in every_cause() {
        match Outcome::<u8>::applied_rejected(cause) {
            Outcome::AppliedRejected(rejection) => {
                assert!(!rejection.retryable(), "{cause:?}");
                assert_eq!(rejection.fault().code(), Fault::from(cause).code());
                assert!(
                    FaultEnvelope::new(*rejection.fault(), request_id())
                        .to_json()
                        .contains("\"retryable\":false"),
                    "{cause:?}"
                );
            }
            other => panic!("{other:?}"),
        }
    }
}
