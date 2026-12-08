//! The trace: an append-only text record of everything a simulated run did. Two runs of one seed must produce the same
//! bytes; when they do not, the first differing line names the divergence.

use core::fmt::{self, Write};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::clock::{Clock, SimClock};
use crate::seed::fnv1a;

/// A shared handle on the trace of one run. Clones append to the same buffer.
#[derive(Clone, Debug)]
pub struct Trace {
    clock: SimClock,
    buf: Arc<Mutex<Vec<u8>>>,
}

impl Trace {
    pub fn new(clock: SimClock) -> Trace {
        Trace {
            clock,
            buf: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// The buffer; a poisoned lock is still a complete buffer (a line is appended in one call).
    fn buf(&self) -> MutexGuard<'_, Vec<u8>> {
        self.buf.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Appends one line `<monotonic ns> <tag> <message>`. A newline inside the message is written as `\n`.
    pub fn event(&self, tag: &str, args: fmt::Arguments<'_>) {
        let mut message = String::new();
        // Writing into a String cannot fail.
        let _ = message.write_fmt(args);
        let mut line = String::with_capacity(message.len() + tag.len() + 24);
        let _ = write!(
            line,
            "{} {} {}",
            self.clock.now_mono().as_nanos(),
            tag,
            message.replace('\n', "\\n")
        );
        line.push('\n');
        self.buf().extend_from_slice(line.as_bytes());
    }

    /// A copy of the trace so far.
    pub fn bytes(&self) -> Vec<u8> {
        self.buf().clone()
    }

    pub fn len(&self) -> usize {
        self.buf().len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf().is_empty()
    }

    /// FNV-1a of the trace so far: a cheap identity for comparing runs.
    pub fn digest(&self) -> u64 {
        fnv1a(&self.buf())
    }
}
