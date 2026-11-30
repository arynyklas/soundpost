//! The descriptor ceiling of a process (ruling R-34): a store holds a bounded number of file descriptors, and a limit below
//! that bound turns reads into failures. [`ensure_descriptors`] reads `RLIMIT_NOFILE`, raises the soft limit up to
//! `min(hard limit, needed)` when it is below what the store needs, and refuses with the numbers when the hard limit is
//! below it.
//!
//! The limits are read and set in process with `rustix::process::{getrlimit, setrlimit}` (safe Rust: no subprocess, no
//! `PATH` dependency, no `unsafe`). Where the soft limit still is below `needed` after the attempt, the answer is the
//! refusal: nothing is guessed.

use std::fmt;

/// Why a process cannot hold the descriptors a store needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NofileError {
    /// The soft limit (after trying to raise it) and the hard limit are below `needed`.
    Below { needed: u64, soft: u64, hard: u64 },
    /// The limit cannot be read on this platform: it is unknown.
    Unreadable,
}

impl fmt::Display for NofileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NofileError::Below { needed, soft, hard } => write!(
                f,
                "the store may need {needed} file descriptors; the limit is {soft} (hard limit {hard})"
            ),
            NofileError::Unreadable => write!(f, "the descriptor limit of the process is unknown"),
        }
    }
}

/// Makes sure the process may hold `needed` descriptors: the soft limit is raised up to `min(hard, needed)` when it is
/// below `needed`; `Err` when the limit stays below it (the hard limit is lower, or the raise was refused).
#[cfg(target_os = "linux")]
pub fn ensure_descriptors(needed: u64) -> Result<(), NofileError> {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

    // `None` is `RLIM_INFINITY`.
    let numbers = |limit: Rlimit| {
        (
            limit.current.unwrap_or(u64::MAX),
            limit.maximum.unwrap_or(u64::MAX),
        )
    };
    let (soft, hard) = numbers(getrlimit(Resource::Nofile));
    if soft >= needed {
        return Ok(());
    }
    if hard >= needed {
        let raised = Rlimit {
            current: Some(needed),
            maximum: getrlimit(Resource::Nofile).maximum,
        };
        // A refused raise is not an error of its own: the limit is read again and the refusal carries the numbers.
        let _ = setrlimit(Resource::Nofile, raised);
    }
    let (soft, hard) = numbers(getrlimit(Resource::Nofile));
    if soft >= needed {
        Ok(())
    } else {
        Err(NofileError::Below { needed, soft, hard })
    }
}

/// Without `getrlimit` the limit is unknown.
#[cfg(not(target_os = "linux"))]
pub fn ensure_descriptors(_needed: u64) -> Result<(), NofileError> {
    Err(NofileError::Unreadable)
}
