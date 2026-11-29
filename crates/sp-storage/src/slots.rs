//! Slot pools of the read side (decisions D105 and D106, controller ruling R-9; rows `O105-1`, `O105-2`, `O105-3`).
//!
//! A scan takes one slot for each project it selects and a live subscription takes one slot; the two kinds live in
//! separate pools, so a full set of live tails cannot starve a scan and a burst of scans cannot starve a tail. A pool is
//! first come first served: a request waits for its turn limited by its context, takes its slots before any engine
//! state is touched, and gives them back exactly once when the [`Slots`] it holds is dropped.
//!
//! # Sizing
//!
//! `docs/queries/admission.md` ("Bound") states the bound this crate is sized from: an admitted query selects at most
//! `MaxProjects` (128) projects and holds one iterator per selected project, and at most `MaxConcurrent` (16, D106)
//! queries run at once, so the scan pool holds `16 x 128` = 2,048 slots. Query admission refuses limits whose product is
//! larger than the pool, so a query mix that admission accepted never finds the pool too small: it waits for its turn,
//! and only a request that is too large by itself (more than [`MAX_PROJECTS`] projects) is answered `too_large`. The
//! live pool is `LiveSlots` = 32 of the same document (the live service itself admits at most 24 streams).

use core::time::Duration;
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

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

/// How often a request that waits for its turn looks at its context.
pub(crate) const POLL: Duration = Duration::from_millis(5);

struct State {
    free: usize,
    /// The tickets of the requests that wait, in the order they came.
    queue: VecDeque<u64>,
    next_ticket: u64,
}

/// A first-come first-served pool of slots.
pub struct SlotPool {
    capacity: usize,
    state: Mutex<State>,
    changed: Condvar,
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

impl SlotPool {
    /// A pool of `capacity` slots.
    pub fn new(capacity: usize) -> Arc<SlotPool> {
        Arc::new(SlotPool {
            capacity,
            state: Mutex::new(State {
                free: capacity,
                queue: VecDeque::new(),
                next_ticket: 0,
            }),
            changed: Condvar::new(),
        })
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// The slots nobody holds.
    pub fn available(&self) -> usize {
        lock(&self.state).free
    }

    /// The requests waiting for their turn.
    pub fn waiting(&self) -> usize {
        lock(&self.state).queue.len()
    }

    /// Takes `n` slots in turn, waiting as long as `ctx` allows (`cancelled` or `timeout` when it ends first), or
    /// `too_large` when `n` is zero or exceeds the pool (a request that is too large by itself).
    ///
    /// A request is served only when it is first in the queue and the pool holds all `n` slots at once: a request never
    /// holds some of its slots while it waits for the others, so two requests cannot deadlock one another, and one that
    /// needs many slots is not overtaken forever by those that need few.
    pub fn acquire(
        self: &Arc<SlotPool>,
        ctx: &Ctx,
        clock: &dyn Clock,
        n: usize,
    ) -> Result<Slots, Fault> {
        self.acquire_with(ctx, clock, n, &mut || {})
    }

    /// [`SlotPool::acquire`], calling `on_wait` (with no lock held) every time the request has to wait: the caller
    /// retires what it can there (an expired pin that holds slots).
    ///
    /// The context is judged **before** every grant, after every wake: a request whose context is over is never given
    /// a slot, whether it was woken by a release or found the pool free (a cancelled caller touches no state).
    pub fn acquire_with(
        self: &Arc<SlotPool>,
        ctx: &Ctx,
        clock: &dyn Clock,
        n: usize,
        on_wait: &mut dyn FnMut(),
    ) -> Result<Slots, Fault> {
        if n == 0 || n > self.capacity {
            return Err(Fault::from(Cause::TooLarge));
        }
        ctx.check(clock)?;
        let mut state = lock(&self.state);
        let ticket = state.next_ticket;
        state.next_ticket += 1;
        state.queue.push_back(ticket);
        loop {
            if let Err(fault) = ctx.check(clock) {
                state.queue.retain(|queued| *queued != ticket);
                self.changed.notify_all();
                return Err(fault);
            }
            if state.queue.front() == Some(&ticket) && state.free >= n {
                state.free -= n;
                state.queue.pop_front();
                // the next in line may fit in what is left
                self.changed.notify_all();
                return Ok(Slots {
                    pool: self.clone(),
                    n,
                });
            }
            drop(state);
            on_wait();
            state = lock(&self.state);
            state = self
                .changed
                .wait_timeout(state, POLL)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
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

impl Drop for Slots {
    fn drop(&mut self) {
        let mut state = lock(&self.pool.state);
        state.free = (state.free + self.n).min(self.pool.capacity);
        self.pool.changed.notify_all();
    }
}
