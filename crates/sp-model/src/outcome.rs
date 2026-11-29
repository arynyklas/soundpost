//! The outcome of an operation, by the stage it reached.
//!
//! Each failed variant has its own payload type ([`Uncommitted`], [`Unresolved`], [`Rejected`]). Only this module can
//! make one (through [`Outcome::not_committed`], [`Outcome::ambiguous`] and [`Outcome::applied_rejected`]), each
//! classifies its cause at its own stage, and none converts into another. A durably rejected operation therefore cannot
//! carry a retryable fault, a bare fault is not a failure of any stage, and a payload taken out of one variant cannot
//! be put into another:
//!
//! ```compile_fail,E0308
//! use sp_model::{Cause, Fault, Outcome};
//! // a bare fault is not a failure of any stage
//! let _ = Outcome::<()>::AppliedRejected(Fault::from(Cause::NoLeader));
//! ```
//!
//! ```compile_fail,E0599
//! use sp_model::{Cause, Fault, Outcome, Rejected};
//! // and a failure has no public constructor
//! let _: Outcome<()> = Outcome::AppliedRejected(Rejected::new(Fault::from(Cause::NoLeader)));
//! ```
//!
//! ```compile_fail,E0308
//! use sp_model::{Cause, Outcome};
//! if let Outcome::NotCommitted(f) = Outcome::<()>::not_committed(Cause::NoLeader) {
//!     // a retryable NoLeader failure re-wrapped as a durable rejection
//!     let _rejected = Outcome::<()>::AppliedRejected(f);
//! }
//! ```

use core::ops::Deref;

use crate::fault::{Cause, Fault, Stage};

macro_rules! failure {
    ($(#[$meta:meta])* $name:ident, $stage:expr) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $name(Fault);

        impl $name {
            fn of(cause: Cause) -> $name {
                $name(Fault::at($stage, cause))
            }

            pub const fn fault(&self) -> &Fault {
                &self.0
            }
        }

        impl Deref for $name {
            type Target = Fault;

            fn deref(&self) -> &Fault {
                &self.0
            }
        }
    };
}

failure!(
    /// A fault classified at [`Stage::NotCommitted`].
    Uncommitted,
    Stage::NotCommitted
);
failure!(
    /// A fault classified at [`Stage::Ambiguous`].
    Unresolved,
    Stage::Ambiguous
);
failure!(
    /// A fault classified at [`Stage::AppliedRejected`]: never retryable.
    Rejected,
    Stage::AppliedRejected
);

/// What a caller learns about an operation (plan, "Fault classification at the public operation boundary").
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome<T> {
    /// Nothing was committed.
    NotCommitted(Uncommitted),
    /// It is not known whether the operation committed; the fault may carry a local latch.
    Ambiguous(Unresolved),
    /// The operation was applied.
    Applied(T),
    /// The operation was applied and durably rejected (an ordered rejection such as a conflict): never retryable.
    AppliedRejected(Rejected),
}

impl<T> Outcome<T> {
    /// Nothing was committed, for `cause`.
    pub fn not_committed(cause: Cause) -> Outcome<T> {
        Outcome::NotCommitted(Uncommitted::of(cause))
    }

    /// Whether the operation committed is unknown, for `cause`.
    pub fn ambiguous(cause: Cause) -> Outcome<T> {
        Outcome::Ambiguous(Unresolved::of(cause))
    }

    /// The operation was applied and rejected, for `cause`.
    pub fn applied_rejected(cause: Cause) -> Outcome<T> {
        Outcome::AppliedRejected(Rejected::of(cause))
    }

    /// The fault of a failed outcome.
    pub fn fault(&self) -> Option<&Fault> {
        match self {
            Outcome::NotCommitted(f) => Some(f.fault()),
            Outcome::Ambiguous(f) => Some(f.fault()),
            Outcome::AppliedRejected(f) => Some(f.fault()),
            Outcome::Applied(_) => None,
        }
    }

    /// The stage a failed outcome reached (the variant); `None` for an applied one.
    pub fn stage(&self) -> Option<Stage> {
        match self {
            Outcome::NotCommitted(_) => Some(Stage::NotCommitted),
            Outcome::Ambiguous(_) => Some(Stage::Ambiguous),
            Outcome::AppliedRejected(_) => Some(Stage::AppliedRejected),
            Outcome::Applied(_) => None,
        }
    }
}
