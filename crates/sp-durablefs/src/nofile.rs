//! The descriptor ceiling of a process (ruling R-34): a store holds a bounded number of file descriptors, and a limit below
//! that bound turns reads into failures. [`ensure_descriptors`] reads `RLIMIT_NOFILE`, raises the soft limit up to the hard
//! limit when it is below what the store needs, and refuses with the numbers when the hard limit is below it too.
//!
//! Safe code cannot call `setrlimit(2)` (`unsafe` is forbidden here and the workspace has no binding crate), so the raise is
//! made by `prlimit(1)` of util-linux, which sets the limit of this very process. When it is not installed the soft limit
//! stays as it is and the answer is the refusal: nothing is guessed.

use std::fmt;
use std::process::Command;

/// Why a process cannot hold the descriptors a store needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NofileError {
    /// The soft limit (after trying to raise it to the hard limit) and the hard limit are below `needed`.
    Below { needed: u64, soft: u64, hard: u64 },
    /// `/proc/self/limits` cannot be read or parsed: the limit is unknown.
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

/// `(soft, hard)` of `RLIMIT_NOFILE` (`u64::MAX`: unlimited).
fn limits() -> Option<(u64, u64)> {
    let text = std::fs::read_to_string("/proc/self/limits").ok()?;
    let line = text.lines().find(|l| l.starts_with("Max open files"))?;
    let mut words = line.split_whitespace().skip(3);
    let mut next = || -> Option<u64> {
        let word = words.next()?;
        if word == "unlimited" {
            Some(u64::MAX)
        } else {
            word.parse().ok()
        }
    };
    Some((next()?, next()?))
}

/// Makes sure the process may hold `needed` descriptors: the soft limit is raised up to the hard limit when it is below
/// `needed`; `Err` when the limit stays below it.
pub fn ensure_descriptors(needed: u64) -> Result<(), NofileError> {
    let (soft, hard) = limits().ok_or(NofileError::Unreadable)?;
    if soft >= needed {
        return Ok(());
    }
    if hard >= needed {
        let target = hard.min(needed.max(65_536));
        let hard_text = if hard == u64::MAX {
            "unlimited".to_owned()
        } else {
            hard.to_string()
        };
        let _ = Command::new("prlimit")
            .arg("--pid")
            .arg(std::process::id().to_string())
            .arg(format!("--nofile={target}:{hard_text}"))
            .status();
    }
    let (soft, hard) = limits().ok_or(NofileError::Unreadable)?;
    if soft >= needed {
        Ok(())
    } else {
        Err(NofileError::Below { needed, soft, hard })
    }
}
