//! The outcome of an operation, by the stage it reached.

use crate::fault::{Cause, Fault, Stage};

/// What a caller learns about an operation (plan, "Fault classification at the public operation boundary").
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome<T> {
    /// Nothing was committed.
    NotCommitted(Fault),
    /// It is not known whether the operation committed; the fault may carry a local latch.
    Ambiguous(Fault),
    /// The operation was applied.
    Applied(T),
    /// The operation was applied and durably rejected (an ordered rejection such as a conflict).
    AppliedRejected(Fault),
}

impl<T> Outcome<T> {
    /// Nothing was committed, for `cause`.
    pub fn not_committed(cause: Cause) -> Outcome<T> {
        Outcome::NotCommitted(Fault::at(Stage::NotCommitted, cause))
    }

    /// Whether the operation committed is unknown, for `cause`.
    pub fn ambiguous(cause: Cause) -> Outcome<T> {
        Outcome::Ambiguous(Fault::at(Stage::Ambiguous, cause))
    }

    /// The operation was applied and rejected, for `cause`.
    pub fn applied_rejected(cause: Cause) -> Outcome<T> {
        Outcome::AppliedRejected(Fault::at(Stage::AppliedRejected, cause))
    }

    /// The fault of a failed outcome.
    pub fn fault(&self) -> Option<&Fault> {
        match self {
            Outcome::NotCommitted(f) | Outcome::Ambiguous(f) | Outcome::AppliedRejected(f) => {
                Some(f)
            }
            Outcome::Applied(_) => None,
        }
    }

    /// The stage a failed outcome reached; `None` for an applied one.
    pub fn stage(&self) -> Option<Stage> {
        match self {
            Outcome::NotCommitted(_) => Some(Stage::NotCommitted),
            Outcome::Ambiguous(_) => Some(Stage::Ambiguous),
            Outcome::AppliedRejected(_) => Some(Stage::AppliedRejected),
            Outcome::Applied(_) => None,
        }
    }
}
