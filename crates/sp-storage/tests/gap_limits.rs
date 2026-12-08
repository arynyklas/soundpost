//! The index space and the frontier sequence are never wrapped (Task 1.8b, Go scenario inventory G3; row `C01-9`).
//!
//! The owner's core is sans-IO, so the test drives it directly on a log that has reached the end of its index space:
//! the refusal must come before any I/O action, with a typed fault that is final, and no acknowledgement may ever carry
//! a cursor that wrapped or repeated.

use sp_model::{Cause, Code, Id, Outcome};
use sp_storage::group::{Action, Event, GroupCore, GroupCoreConfig, ReleaseGate};
use sp_storage::wal::{HardState, Proven};

struct Open;

impl ReleaseGate for Open {
    fn check(&mut self, _token: u64) -> Result<(), Cause> {
        Ok(())
    }
}

/// The proven prefix of a log whose last certified entry is `last_index`, with the frontier at `seq`.
fn proven(last_index: u64, seq: u64) -> Proven {
    Proven {
        group: 7,
        generation: 1,
        unit: 512,
        base_index: last_index,
        base_term: 1,
        seq,
        last: None,
        tail_segment: 0,
        tail_offset: 0,
        last_index,
        last_term: 1,
        hard_state: HardState::default(),
        frames: 0,
    }
}

fn core(proven: &Proven) -> GroupCore {
    let config = GroupCoreConfig {
        group: Id::from_bytes([7; 16]).expect("a group"),
        incarnation: 1,
        segment_bytes: 1 << 20,
    };
    GroupCore::new(config, proven, proven.last_index)
}

fn propose(core: &mut GroupCore, token: u64) -> Vec<Action> {
    core.handle(
        Event::Proposed {
            token,
            payload: vec![1, 2, 3],
        },
        &mut Open,
    )
}

/// The refusal an operation was answered with, when the actions hold nothing but that answer.
fn refused(actions: Vec<Action>) -> Outcome<sp_model::Receipt> {
    match <[Action; 1]>::try_from(actions) {
        Ok([Action::Reply { outcome, .. }]) => outcome,
        Ok([other]) => panic!("expected the refusal alone, got {other:?}"),
        Err(actions) => panic!("a refusal is one answer and no I/O: {actions:?}"),
    }
}

fn assert_typed_and_final(outcome: &Outcome<sp_model::Receipt>) {
    let Outcome::NotCommitted(fault) = outcome else {
        panic!("expected a refusal that committed nothing, got {outcome:?}");
    };
    assert_eq!(fault.code(), Code::Unavailable);
    assert!(!fault.retryable(), "an exhausted space never recovers");
    assert_ne!(
        fault.detail(),
        "unavailable",
        "the refusal is typed, not the untyped failure: {fault:?}"
    );
}

// obligation: C01-9 kind=production
#[test]
fn an_exhausted_index_or_frontier_sequence_is_refused_before_any_io_with_a_typed_final_fault() {
    // the last representable index is still served: the entry gets index u64::MAX - 1, and I/O is asked for
    let mut at_the_edge = core(&proven(u64::MAX - 2, 5));
    let actions = propose(&mut at_the_edge, 1);
    assert!(
        actions.iter().all(|a| matches!(a, Action::Wal(_))) && !actions.is_empty(),
        "the last index is accepted: {actions:?}"
    );
    // the next entry would need index u64::MAX: refused before any I/O, again and again, never wrapped
    for token in 2..5 {
        let outcome = refused(propose(&mut at_the_edge, token));
        assert_typed_and_final(&outcome);
    }

    // a log that already ends at the last representable entry takes no further entry
    let mut full = core(&proven(u64::MAX - 1, 5));
    for token in 1..4 {
        let outcome = refused(propose(&mut full, token));
        assert_typed_and_final(&outcome);
    }
    assert_eq!(full.persisted(), u64::MAX - 1, "nothing was persisted");
    assert_eq!(full.applied(), u64::MAX - 1);

    // the frontier sequence cannot advance: refused before any I/O rather than wrapping
    let mut spent = core(&proven(10, u64::MAX - 1));
    for token in 1..4 {
        let outcome = refused(propose(&mut spent, token));
        assert_typed_and_final(&outcome);
    }
    assert_eq!(spent.persisted(), 10);
}
