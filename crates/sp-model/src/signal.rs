//! The kinds of signal of the ingestion protocol (contract C03): the closed enumeration a record, a receipt deadline and
//! a tombstone name.

/// The number of kinds.
pub const SIGNALS: usize = 10;

/// The kinds of the ingestion protocol, in the order of a receipt's deadline array.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Signal {
    Metric,
    Log,
    Span,
    Error,
    JobAttempt,
    ReplayChunk,
    ProfileChunk,
    Capability,
    Loss,
    Condition,
}

impl Signal {
    /// Every kind, in the order of [`Signal::code`].
    pub const ALL: [Signal; SIGNALS] = [
        Signal::Metric,
        Signal::Log,
        Signal::Span,
        Signal::Error,
        Signal::JobAttempt,
        Signal::ReplayChunk,
        Signal::ProfileChunk,
        Signal::Capability,
        Signal::Loss,
        Signal::Condition,
    ];

    /// The one-byte code: the position in [`Signal::ALL`].
    pub const fn code(self) -> u8 {
        match self {
            Signal::Metric => 0,
            Signal::Log => 1,
            Signal::Span => 2,
            Signal::Error => 3,
            Signal::JobAttempt => 4,
            Signal::ReplayChunk => 5,
            Signal::ProfileChunk => 6,
            Signal::Capability => 7,
            Signal::Loss => 8,
            Signal::Condition => 9,
        }
    }

    /// The kind with this code, if there is one.
    pub fn from_code(code: u8) -> Option<Signal> {
        Signal::ALL.get(usize::from(code)).copied()
    }

    /// The name of the kind on the wire and in the routing hash (contract C03).
    pub const fn as_str(self) -> &'static str {
        match self {
            Signal::Metric => "metric",
            Signal::Log => "log",
            Signal::Span => "span",
            Signal::Error => "error",
            Signal::JobAttempt => "job_attempt",
            Signal::ReplayChunk => "replay_chunk",
            Signal::ProfileChunk => "profile_chunk",
            Signal::Capability => "capability",
            Signal::Loss => "loss",
            Signal::Condition => "condition",
        }
    }

    /// Parses a closed wire signal kind string (contract C03).
    pub fn parse(name: &str) -> Option<Signal> {
        match name {
            "metric" => Some(Signal::Metric),
            "log" => Some(Signal::Log),
            "span" => Some(Signal::Span),
            "error" => Some(Signal::Error),
            "job_attempt" => Some(Signal::JobAttempt),
            "replay_chunk" => Some(Signal::ReplayChunk),
            "profile_chunk" => Some(Signal::ProfileChunk),
            "capability" => Some(Signal::Capability),
            "loss" => Some(Signal::Loss),
            "condition" => Some(Signal::Condition),
            _ => None,
        }
    }
}
