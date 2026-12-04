//! Faults. A [`Fault`] is built only from a typed [`Cause`] and the [`Stage`] the operation had reached, and its
//! retryability is derived from the two by an exhaustive `match`: a failure is retryable only when its producer knows it
//! is transient (no leader, a lost quorum on a read fence, an explicitly retryable refusal, a read that cannot reach its
//! cursor in time) and nothing was applied-and-rejected. A latched, closing or failed-closed engine and an untyped
//! failure are never retryable. There is no constructor that takes a code and a retry flag, and the fields are private,
//! so an invalid combination (a retryable `corrupt`, a non-retryable `no leader`) cannot be written:
//!
//! ```compile_fail,E0599
//! use sp_model::{Code, Fault};
//! // there is no generic "transient(code)" constructor
//! let _ = Fault::transient(Code::Corrupt);
//! ```
//!
//! ```compile_fail,E0599
//! use sp_model::{Code, Fault};
//! // nor one that takes the retry flag
//! let _ = Fault::new(Code::Corrupt, true);
//! ```
//!
//! ```
//! use sp_model::{Cause, Code, Fault, Stage};
//! let fault = Fault::at(Stage::NotCommitted, Cause::NoLeader);
//! assert!(fault.retryable() && fault.code() == Code::Unavailable);
//! assert!(!Fault::from(Cause::Corrupt).retryable());
//! ```

use core::fmt;

use crate::id::Id;

/// The fault codes of contract C01, serialised as their contract strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Code {
    Invalid,
    Unauthenticated,
    Forbidden,
    Conflict,
    TooLarge,
    Unsupported,
    Quota,
    Unavailable,
    Timeout,
    Cancelled,
    Stale,
    NotFound,
    Corrupt,
}

impl Code {
    pub const fn as_str(self) -> &'static str {
        match self {
            Code::Invalid => "invalid",
            Code::Unauthenticated => "unauthenticated",
            Code::Forbidden => "forbidden",
            Code::Conflict => "conflict",
            Code::TooLarge => "too_large",
            Code::Unsupported => "unsupported",
            Code::Quota => "quota",
            Code::Unavailable => "unavailable",
            Code::Timeout => "timeout",
            Code::Cancelled => "cancelled",
            Code::Stale => "stale",
            Code::NotFound => "not_found",
            Code::Corrupt => "corrupt",
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How far an operation got when it failed (plan, "Fault classification at the public operation boundary").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Stage {
    /// Nothing was committed.
    NotCommitted,
    /// It is not known whether the operation committed (optionally the local engine latched: [`Cause::Latched`]).
    Ambiguous,
    /// The operation was applied and durably rejected (a conflict, for instance): retrying gives the same answer.
    AppliedRejected,
}

/// An explicitly retryable refusal: the refusing component says the request may be sent again later.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The node is shedding load (`unavailable`).
    Overloaded,
    /// A rate limit, not a hard quota (`quota`).
    RateLimited,
    /// A replica is applying its log and will serve soon (`unavailable`).
    CatchingUp,
}

/// Why an input was refused as `invalid`. Each is a bounded reason code; none carries any of the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InvalidReason {
    /// Not well-formed JSON (or a structure the grammar does not allow).
    Json,
    /// Not valid UTF-8.
    Utf8,
    /// An object holds the same key twice (after unescaping).
    DuplicateKey,
    /// A lone UTF-16 surrogate escape.
    Surrogate,
    /// Nested deeper than the limit.
    Depth,
    /// Not a canonical nonzero 128-bit ID.
    Id,
    /// Not a canonical nonzero 64-bit span ID.
    SpanId,
    /// A label list that is not sorted with unique names, or a stored one that is malformed.
    Labels,
    /// A normalized batch that breaks the shape the store requires (no records, too many, a payload that does not
    /// match its kind, a number the encoding cannot hold).
    Batch,
    /// A record whose owner key does not hash to the batch's route slot, or a route slot outside the 64 fixed ones.
    Route,
}

impl InvalidReason {
    const fn detail(self) -> &'static str {
        match self {
            InvalidReason::Json => "json",
            InvalidReason::Utf8 => "utf8",
            InvalidReason::DuplicateKey => "duplicate_key",
            InvalidReason::Surrogate => "surrogate",
            InvalidReason::Depth => "depth",
            InvalidReason::Id => "id",
            InvalidReason::SpanId => "span_id",
            InvalidReason::Labels => "labels",
            InvalidReason::Batch => "batch",
            InvalidReason::Route => "route",
        }
    }
}

/// The closed set of typed causes a producer can raise. The code, the safe detail and whether the failure is transient
/// are properties of the cause, decided by exhaustive matches below (no wildcard arm: a new cause does not compile
/// until it is classified).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cause {
    /// No leader is known (`unavailable`, transient).
    NoLeader,
    /// A read fence lost its quorum (`unavailable`, transient).
    QuorumLostOnReadFence,
    /// An explicitly retryable refusal (transient).
    RetryableRefusal(Refusal),
    /// A `read_at_least` that cannot reach its cursor in time (`stale`, transient; controller ruling R-6).
    ReadBehind,
    /// The local engine latched failed after an unknown persistence outcome (`unavailable`, never retryable; sets the
    /// fault's latched flag).
    Latched,
    /// The node is closing (`unavailable`, never retryable).
    Closing,
    /// The engine or group failed closed (`unavailable`, never retryable).
    FailedClosed,
    Invalid(InvalidReason),
    Unauthenticated,
    Forbidden,
    Conflict,
    TooLarge,
    Unsupported,
    /// A hard quota is exhausted (`quota`; a rate limit is [`Refusal::RateLimited`]).
    QuotaExceeded,
    /// The operation's own deadline passed (`timeout`).
    DeadlineExceeded,
    Cancelled,
    NotFound,
    Corrupt,
    /// A failure nothing classified (`unavailable`, never retryable, no `Retry-After`).
    Untyped,
}

impl Cause {
    const fn code(self) -> Code {
        match self {
            Cause::NoLeader
            | Cause::QuorumLostOnReadFence
            | Cause::Latched
            | Cause::Closing
            | Cause::FailedClosed
            | Cause::Untyped => Code::Unavailable,
            Cause::RetryableRefusal(Refusal::Overloaded | Refusal::CatchingUp) => Code::Unavailable,
            Cause::RetryableRefusal(Refusal::RateLimited) => Code::Quota,
            Cause::ReadBehind => Code::Stale,
            Cause::Invalid(_) => Code::Invalid,
            Cause::Unauthenticated => Code::Unauthenticated,
            Cause::Forbidden => Code::Forbidden,
            Cause::Conflict => Code::Conflict,
            Cause::TooLarge => Code::TooLarge,
            Cause::Unsupported => Code::Unsupported,
            Cause::QuotaExceeded => Code::Quota,
            Cause::DeadlineExceeded => Code::Timeout,
            Cause::Cancelled => Code::Cancelled,
            Cause::NotFound => Code::NotFound,
            Cause::Corrupt => Code::Corrupt,
        }
    }

    /// The producer knows this failure is transient: the same request may succeed later.
    const fn transient(self) -> bool {
        match self {
            Cause::NoLeader
            | Cause::QuorumLostOnReadFence
            | Cause::RetryableRefusal(_)
            | Cause::ReadBehind => true,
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
            | Cause::Untyped => false,
        }
    }

    /// A bounded reason code: lowercase letters, digits and underscores, never any of the request.
    const fn detail(self) -> &'static str {
        match self {
            Cause::NoLeader => "no_leader",
            Cause::QuorumLostOnReadFence => "quorum_lost",
            Cause::RetryableRefusal(Refusal::Overloaded) => "overloaded",
            Cause::RetryableRefusal(Refusal::RateLimited) => "rate_limited",
            Cause::RetryableRefusal(Refusal::CatchingUp) => "catching_up",
            Cause::ReadBehind => "read_behind",
            Cause::Latched => "latched",
            Cause::Closing => "closing",
            Cause::FailedClosed => "failed_closed",
            Cause::Invalid(reason) => reason.detail(),
            Cause::Unauthenticated => "unauthenticated",
            Cause::Forbidden => "forbidden",
            Cause::Conflict => "conflict",
            Cause::TooLarge => "too_large",
            Cause::Unsupported => "unsupported",
            Cause::QuotaExceeded => "quota_exceeded",
            Cause::DeadlineExceeded => "timeout",
            Cause::Cancelled => "cancelled",
            Cause::NotFound => "not_found",
            Cause::Corrupt => "corrupt",
            Cause::Untyped => "unavailable",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Retryability {
    Retryable,
    Final,
}

/// A failure at the public operation boundary, without the request ID (that is the boundary's: [`FaultEnvelope`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    code: Code,
    retryability: Retryability,
    detail: &'static str,
    latched: bool,
}

impl Fault {
    /// The fault of `cause` when the operation reached `stage`.
    pub fn at(stage: Stage, cause: Cause) -> Fault {
        let retryability = match (cause.transient(), stage) {
            (true, Stage::NotCommitted | Stage::Ambiguous) => Retryability::Retryable,
            (true, Stage::AppliedRejected) | (false, _) => Retryability::Final,
        };
        Fault {
            code: cause.code(),
            retryability,
            detail: cause.detail(),
            latched: matches!(cause, Cause::Latched),
        }
    }

    pub const fn code(&self) -> Code {
        self.code
    }

    /// The `retryable` of the envelope.
    pub const fn retryable(&self) -> bool {
        matches!(self.retryability, Retryability::Retryable)
    }

    /// The bounded safe detail: a reason code, never a body, a credential or a path.
    pub const fn detail(&self) -> &'static str {
        self.detail
    }

    /// The local engine latched failed with this fault; recovery is required before it serves again.
    pub const fn latched(&self) -> bool {
        self.latched
    }
}

/// A fault raised by a producer that committed nothing (a context check, a parse, an admission refusal): the stage is
/// [`Stage::NotCommitted`]. A producer that may have committed uses [`Fault::at`] with the stage it reached.
impl From<Cause> for Fault {
    fn from(cause: Cause) -> Fault {
        Fault::at(Stage::NotCommitted, cause)
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for Fault {}

/// The public JSON form of a fault: `{"code":..,"retryable":..,"detail":..,"request_id":..}` (contract C01). The request
/// ID comes from the operation boundary, not from the producer of the fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultEnvelope {
    fault: Fault,
    request_id: Id,
}

impl FaultEnvelope {
    pub const fn new(fault: Fault, request_id: Id) -> FaultEnvelope {
        FaultEnvelope { fault, request_id }
    }

    pub const fn fault(&self) -> &Fault {
        &self.fault
    }

    pub const fn request_id(&self) -> Id {
        self.request_id
    }

    /// The envelope as JSON, members in the contract's order. Codes and details are static lowercase reason codes, so
    /// no string needs an escape.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"code\":\"{}\",\"retryable\":{},\"detail\":\"{}\",\"request_id\":\"{}\"}}",
            self.fault.code,
            self.fault.retryable(),
            self.fault.detail,
            self.request_id
        )
    }
}
