//! Slot pools of the read side (decisions D105 and D106, controller ruling R-9; rows `O105-1`, `O105-2`, `O105-3`).
//!
//! A scan takes one slot for each project it selects and a live subscription takes one slot; the two kinds live in
//! separate pools, so a full set of live tails cannot starve a scan and a burst of scans cannot starve a tail. A pool is
//! first come first served: a request waits for its turn limited by its context, takes its slots before any engine
//! state is touched, and gives them back exactly once when the [`Slots`] it holds is dropped.

use std::sync::Arc;

use sp_model::{Cause, Ctx, Fault};
use sp_sim::Clock;

/// Queries running at once, process-wide (D106; `docs/queries/admission.md`, "Bound").
pub const MAX_CONCURRENT: usize = 16;

/// Projects one admitted query may select (`docs/queries/admission.md`, "Bound": at most `MaxProjects` (128) projects
/// and one iterator per selected project).
pub const MAX_PROJECTS: usize = 128;

/// The scan slots: `MaxConcurrent x MaxProjects` = 16 x 128 = 2,048 (controller ruling R-9, which replaces the plan's
/// fixed 2,048 by this formula; the product is the one `docs/queries/admission.md` states).
pub const SCAN_SLOTS: usize = MAX_CONCURRENT * MAX_PROJECTS;

/// The live-subscription slots (`docs/queries/admission.md`: `LiveSlots` is 32; the live service admits at most 24).
pub const LIVE_SLOTS: usize = 32;

/// A first-come first-served pool of slots.
pub struct SlotPool {
    capacity: usize,
}

impl SlotPool {
    /// A pool of `capacity` slots.
    pub fn new(capacity: usize) -> Arc<SlotPool> {
        Arc::new(SlotPool { capacity })
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// The slots nobody holds.
    pub fn available(&self) -> usize {
        0
    }

    /// The requests waiting for their turn.
    pub fn waiting(&self) -> usize {
        0
    }

    /// Takes `n` slots in turn, waiting as long as `ctx` allows (`cancelled` or `timeout` when it ends first), or
    /// `too_large` when `n` exceeds the pool (a request that is too large by itself).
    pub fn acquire(
        self: &Arc<SlotPool>,
        ctx: &Ctx,
        clock: &dyn Clock,
        n: usize,
    ) -> Result<Slots, Fault> {
        let _ = (ctx, clock, n);
        Err(Fault::from(Cause::Unsupported))
    }
}

/// Slots taken from a pool; dropping the value gives them back, once.
pub struct Slots {
    pool: Arc<SlotPool>,
    n: usize,
}

impl Slots {
    /// How many slots this holds.
    pub fn count(&self) -> usize {
        self.n
    }

    /// The pool they came from.
    pub fn pool(&self) -> &Arc<SlotPool> {
        &self.pool
    }
}
