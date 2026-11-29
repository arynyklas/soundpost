//! The outcome of an operation, by the stage it reached.
//!
//! A failed outcome holds a [`Failure`], which only this module can make (through [`Outcome::not_committed`],
//! [`Outcome::ambiguous`] and [`Outcome::applied_rejected`]) and which classifies its cause at the stage of the variant
//! that holds it. A durably rejected operation therefore cannot carry a retryable fault, and a fault cannot be moved
//! to a variant of another stage:
//!
//! ```compile_fail,E0308
//! use sp_model::{Cause, Fault, Outcome};
//! // a bare fault is not a failure of any stage
//! let _ = Outcome::<()>::AppliedRejected(Fault::from(Cause::NoLeader));
//! ```
//!
//! ```compile_fail,E0599
//! use sp_model::{Cause, Fault, Failure, Outcome};
//! // and a failure has no public constructor
//! let _: Outcome<()> = Outcome::AppliedRejected(Failure::new(Fault::from(Cause::NoLeader)));
//! ```

use core::ops::Deref;

use crate::fault::{Cause, Fault, Stage};

/// A fault classified at the stage of the outcome variant that holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    stage: Stage,
    fault: Fault,
}

impl Failure {
    fn of(stage: Stage, cause: Cause) -> Failure {
        Failure {
            stage,
            fault: Fault::at(stage, cause),
        }
    }

    pub const fn fault(&self) -> &Fault {
        &self.fault
    }

    pub const fn stage(&self) -> Stage {
        self.stage
    }
}

impl Deref for Failure {
    type Target = Fault;

    fn deref(&self) -> &Fault {
        &self.fault
    }
}

/// What a caller learns about an operation (plan, "Fault classification at the public operation boundary").
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome<T> {
    /// Nothing was committed.
    NotCommitted(Failure),
    /// It is not known whether the operation committed; the fault may carry a local latch.
    Ambiguous(Failure),
    /// The operation was applied.
    Applied(T),
    /// The operation was applied and durably rejected (an ordered rejection such as a conflict): never retryable.
    AppliedRejected(Failure),
}

impl<T> Outcome<T> {
    /// Nothing was committed, for `cause`.
    pub fn not_committed(cause: Cause) -> Outcome<T> {
        Outcome::NotCommitted(Failure::of(Stage::NotCommitted, cause))
    }

    /// Whether the operation committed is unknown, for `cause`.
    pub fn ambiguous(cause: Cause) -> Outcome<T> {
        Outcome::Ambiguous(Failure::of(Stage::Ambiguous, cause))
    }

    /// The operation was applied and rejected, for `cause`.
    pub fn applied_rejected(cause: Cause) -> Outcome<T> {
        Outcome::AppliedRejected(Failure::of(Stage::AppliedRejected, cause))
    }

    /// The fault of a failed outcome.
    pub fn fault(&self) -> Option<&Fault> {
        match self {
            Outcome::NotCommitted(f) | Outcome::Ambiguous(f) | Outcome::AppliedRejected(f) => {
                Some(f.fault())
            }
            Outcome::Applied(_) => None,
        }
    }

    /// The stage a failed outcome reached; `None` for an applied one.
    pub fn stage(&self) -> Option<Stage> {
        match self {
            Outcome::NotCommitted(f) | Outcome::Ambiguous(f) | Outcome::AppliedRejected(f) => {
                Some(f.stage())
            }
            Outcome::Applied(_) => None,
        }
    }
}
