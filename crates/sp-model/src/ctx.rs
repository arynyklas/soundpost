//! The context of one operation: a deadline on the monotonic clock and a cancellation token. Time is read only through
//! the injected [`Clock`], so a simulation drives it with its virtual clock.

use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use sp_sim::{Clock, Mono};

use crate::fault::{Cause, Fault};

#[derive(Debug)]
struct Node {
    cancelled: AtomicBool,
    parent: Option<Arc<Node>>,
}

/// A cancellation flag. Cancelling a token cancels every token derived from it with [`CancelToken::child`]; cancelling a
/// child leaves its parent and siblings alone. Clones share one flag.
#[derive(Clone, Debug)]
pub struct CancelToken {
    node: Arc<Node>,
}

impl CancelToken {
    pub fn new() -> CancelToken {
        CancelToken {
            node: Arc::new(Node {
                cancelled: AtomicBool::new(false),
                parent: None,
            }),
        }
    }

    /// A token that is cancelled when this one is, or when it is cancelled itself.
    pub fn child(&self) -> CancelToken {
        CancelToken {
            node: Arc::new(Node {
                cancelled: AtomicBool::new(false),
                parent: Some(Arc::clone(&self.node)),
            }),
        }
    }

    pub fn cancel(&self) {
        self.node.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        let mut node = Some(&self.node);
        while let Some(n) = node {
            if n.cancelled.load(Ordering::Acquire) {
                return true;
            }
            node = n.parent.as_ref();
        }
        false
    }
}

impl Default for CancelToken {
    fn default() -> CancelToken {
        CancelToken::new()
    }
}

/// A deadline (absent: none) and a cancellation token.
#[derive(Clone, Debug)]
pub struct Ctx {
    deadline: Option<Mono>,
    cancel: CancelToken,
}

impl Ctx {
    /// A context with no deadline that is cancelled only by [`Ctx::cancel`].
    pub fn background() -> Ctx {
        Ctx {
            deadline: None,
            cancel: CancelToken::new(),
        }
    }

    pub fn deadline(&self) -> Option<Mono> {
        self.deadline
    }

    pub fn token(&self) -> &CancelToken {
        &self.cancel
    }

    /// Cancels this context and every context derived from it.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// `Ok` while the operation may go on: `cancelled` once the context or a parent was cancelled, else `timeout` from
    /// the deadline on.
    pub fn check(&self, clock: &dyn Clock) -> Result<(), Fault> {
        if self.cancel.is_cancelled() {
            return Err(Fault::from(Cause::Cancelled));
        }
        if let Some(deadline) = self.deadline
            && clock.now_mono() >= deadline
        {
            return Err(Fault::from(Cause::DeadlineExceeded));
        }
        Ok(())
    }

    /// A derived context whose deadline is the sooner of this one's and `now + d`, and which is cancelled with this one.
    pub fn child(&self, clock: &dyn Clock, d: Duration) -> Ctx {
        let limit = clock.now_mono().plus(d);
        Ctx {
            deadline: Some(match self.deadline {
                Some(parent) => parent.min(limit),
                None => limit,
            }),
            cancel: self.cancel.child(),
        }
    }
}
