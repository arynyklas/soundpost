//! Live subscriptions: a real apply subscription of committed rows (contract C05; rows `C05-3`, `C05-9`, `O97-1`,
//! `O99-1`, `D12-3`).
//!
//! A [`Feed`] is woken by the owner when it publishes a view ([`FeedWake`], registered with the group's
//! [`crate::view::ViewCell`]; nothing polls storage), reads the committed rows it has not delivered from the published
//! view (the window or the sealed segments, whichever holds them now, so a seal in between changes nothing) and hands
//! them out in pages. Rows, gaps, freshness faults and revocation are different items; end of stream is the absence of
//! an item.
//!
//! # Two cursors
//!
//! A feed walks a group with an *internal* cursor: it passes the commits that hold nothing its scope may read without
//! saying so. What it *exports* (the `through` cursor of a page, the [`Progress`] of a page or a gap, a gap's range, the
//! lag) is made of the commits the scope may read that no deny hides, and of nothing else: unrelated traffic of the
//! group moves neither the progress, nor the lag, nor the age of the lag, so it can neither be seen nor make a row the
//! scope may read skipped. Everything exported is built inside the delivery step ([`crate::handoff::deliver`]) against
//! the snapshot that validates it, and the internal cursor only moves after the delivery succeeded: a delivery that fails
//! retryably loses neither a row nor a gap.
//!
//! # Lag (decision D99)
//!
//! A subscriber is at most `lag_commits` commits (of those its scope may read) and `lag_age` behind the tail of a group
//! ([`crate::scan::ReadLimits`]); the age is that of the oldest commit it may read that it has not been given, counted
//! from the moment the owner published it. Inside the limit the commits it has not seen are re-read from the published
//! view, in order, and delivered once. Past it, the stream announces the exact range `from..=to` of commits it skips
//! ([`Gap`]) with the lag it had, and resumes at the live tail: every committed row is delivered or inside an announced
//! gap (decision D97). Every page and every gap carries a [`Progress`] record with the subscriber's current lag.
//!
//! # Handoff
//!
//! Like a scan page, a live page is checked at its handoff, after it was built: the published deny epoch hides the rows
//! of a denied range, and a retired project or a policy epoch newer than the scope's ends the subscription with
//! [`FeedItem::Revoked`], which is final.
//!
//! # Pins
//!
//! The rows staged for a page and the view they were selected from are a pin like a scan's: they are counted
//! ([`crate::engine::Engine::open_pins`]), registered with the engine's reaper and let go of when they are older than the
//! pin budget, whoever holds the feed. The rows are then selected again, and the rows of a commit already given are
//! not given twice (the feed remembers the last row it passed, by entry and ordinal).
//!
//! # Pull only
//!
//! A feed does nothing between calls: the scope, the epoch and the published deny sets are judged at every call of
//! [`Feed::next_item`], and at each look round a group inside a call, never on a timer of the feed's own. A holder that
//! must end a feed within a bound of a revocation (5 s) therefore calls `next_item` at least that often: the periodic
//! call is the duty of the stream owner (the HTTP layer of Phase 3; controller ruling R-25, row `C05-10`), which the
//! storage API cannot carry out for it. What a feed holds while it is not called (its staging and its slot) is bounded
//! by the reaper above.

use core::time::Duration;
use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use sp_auth::Scope;
use sp_model::{Cause, Ctx, Cursor, Fault, Id, InvalidReason, Signal};
use sp_sim::{Clock, Mono};

use crate::access::Reader;
use crate::scan::{Binding, Expire, Page, PinCount, ReadEnv, ReadSite, Selector};
use crate::scan_build::{
    Candidate, MAX_SELECTORS, PageBuf, PinnedGroup, Query, fill, select, survey,
};
use crate::slots::{MAX_PROJECTS, POLL, SlotPool, Slots};
use crate::view::View;

/// The commits one staging of rows covers at most: the rows of a range of commits are selected together, so the memory
/// a feed holds for them is bounded.
const FEED_RANGE_COMMITS: u64 = 64;

/// The publications of a group a feed remembers the time of at most (the oldest is forgotten first, which can only make
/// the age of a lag look younger, never older).
const MAX_PUBLISHES: usize = 1024;

/// What a subscription follows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscribeRequest {
    pub projects: Vec<Id>,
    pub signal: Signal,
    pub selectors: Vec<Selector>,
    /// Where to resume in each group (a group with no cursor starts at its tail).
    pub after: Vec<Cursor>,
}

/// How far a subscriber is behind the tail of a group, counted over the commits its scope may read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    pub group: Id,
    /// The last commit the scope may read that the subscriber is through.
    pub delivered: u64,
    /// The last commit the scope may read.
    pub tail: u64,
    /// How many commits the scope may read the subscriber has not been given.
    pub lag_commits: u64,
    pub lag_age: Duration,
}

/// A range of commits the subscriber skipped: `from..=to` of `group`, exactly, announced before the stream goes on at
/// the live tail. Both ends are commits the scope may read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gap {
    pub group: Id,
    pub from: u64,
    pub to: u64,
    pub progress: Progress,
}

/// A page of the rows of committed entries, with the cursors that say which commits it covers.
#[derive(Clone, Copy, Debug)]
pub struct ChangePage<'a> {
    pub page: Page<'a>,
    /// The cursor of the first and of the last row of the page.
    pub first: Cursor,
    pub last: Cursor,
    /// Every row the subscription selects (what its scope may read, past any gap announced before) of the group up to and
    /// including this commit has been delivered once this page is: the cursor to resume from. It is the last commit the
    /// scope may read that the feed is through, never a cursor of the group's other traffic.
    pub through: Cursor,
    pub progress: Progress,
}

/// What a feed hands out.
#[derive(Debug)]
pub enum FeedItem<'a> {
    Rows(ChangePage<'a>),
    Gap(Gap),
    /// A group cannot be read fresh (it latched, or the handoff gave up for now): rows may be missing until it serves
    /// again.
    Stale(Fault),
    /// The scope's visibility ended (a project it follows was denied, or its policy epoch is behind): final.
    Revoked,
}

struct WakeState {
    /// The last commit each group published.
    cuts: Vec<u64>,
    /// The last commit each group's subscriber is through (the internal cursor).
    delivered: Vec<u64>,
    /// When each group published, by commit: `(cut, when)` in the order of the cuts, for the commits above `delivered`.
    published: Vec<VecDeque<(u64, Mono)>>,
}

/// What the owner of a group wakes a feed with: the commits published, and when.
pub(crate) struct FeedWake {
    state: Mutex<WakeState>,
    changed: Condvar,
    clock: Arc<dyn Clock + Send + Sync>,
}

fn lock(state: &Mutex<WakeState>) -> MutexGuard<'_, WakeState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

impl FeedWake {
    fn new(groups: usize, clock: Arc<dyn Clock + Send + Sync>) -> Arc<FeedWake> {
        Arc::new(FeedWake {
            state: Mutex::new(WakeState {
                cuts: vec![0; groups],
                delivered: vec![0; groups],
                published: vec![VecDeque::new(); groups],
            }),
            changed: Condvar::new(),
            clock,
        })
    }

    /// The owner of group `g` published its view at `cut` (called in the owner's step: it takes the feed's lock for a few
    /// instructions and never waits on anything else).
    pub(crate) fn notify(&self, g: usize, cut: u64) {
        let mut state = lock(&self.state);
        if cut > state.cuts[g] {
            state.cuts[g] = cut;
            let now = self.clock.now_mono();
            let published = &mut state.published[g];
            if published.len() >= MAX_PUBLISHES {
                published.pop_front();
            }
            published.push_back((cut, now));
        }
        drop(state);
        self.changed.notify_all();
    }

    /// The feed starts on group `g` at `delivered`, the group being at `cut`.
    pub(crate) fn begin(&self, g: usize, cut: u64, delivered: u64) {
        let mut state = lock(&self.state);
        state.cuts[g] = cut.max(state.cuts[g]);
        state.delivered[g] = delivered;
        state.published[g].clear();
        if state.cuts[g] > delivered {
            let (cut, now) = (state.cuts[g], self.clock.now_mono());
            state.published[g].push_back((cut, now));
        }
    }

    /// The feed is through commit `upto` of group `g`.
    fn delivered(&self, g: usize, upto: u64) {
        let mut state = lock(&self.state);
        state.delivered[g] = upto;
        while state.published[g]
            .front()
            .is_some_and(|(cut, _)| *cut <= upto)
        {
            state.published[g].pop_front();
        }
    }

    /// How long ago group `g` published `commit` (the first publication that covers it).
    fn age_of(&self, g: usize, commit: u64) -> Duration {
        let state = lock(&self.state);
        state.published[g]
            .iter()
            .find(|(cut, _)| *cut >= commit)
            .map_or(Duration::ZERO, |(_, at)| self.clock.now_mono().since(*at))
    }

    /// Waits until some group has a commit the feed has not passed, at most `timeout`.
    fn wait(&self, timeout: Duration) {
        let state = lock(&self.state);
        if state
            .cuts
            .iter()
            .zip(&state.delivered)
            .any(|(cut, delivered)| cut > delivered)
        {
            return;
        }
        drop(
            self.changed
                .wait_timeout(state, timeout)
                .unwrap_or_else(PoisonError::into_inner),
        );
    }
}

/// The rows of a range of commits of one group, selected and not delivered yet.
#[derive(Default)]
struct Staged {
    pinned: Vec<PinnedGroup>,
    rows: Vec<Candidate>,
    next: usize,
    /// Every commit up to this one is passed when the last of `rows` is.
    through: u64,
    /// When the rows were selected (a staging older than the pin budget is dropped and selected again).
    started: Option<Mono>,
    /// Counts the pin while the staging holds its view.
    _count: Option<PinCount>,
}

/// The staging of one group, shared with the engine's reaper: an expired one of an idle feed is let go from outside.
struct StagedCell {
    slot: Mutex<Staged>,
}

impl Expire for StagedCell {
    fn expire(&self, now: Mono, max: Duration) {
        if let Ok(mut staged) = self.slot.try_lock()
            && staged.started.is_some_and(|at| now.since(at) >= max)
        {
            *staged = Staged::default();
        }
    }
}

struct FeedGroup {
    read_ix: usize,
    /// The internal cursor: every commit up to it was given, announced in a gap, or holds nothing the scope may read.
    delivered: u64,
    /// What is exported: the last commit the scope may read that the feed is through.
    shown: u64,
    /// The last row passed, by entry and ordinal: restaging after an expiry goes on after it.
    passed: (u64, u16),
    staged: Arc<StagedCell>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Open,
    /// Revoked (said once) or closed: every later call is the end of the stream.
    Ended,
}

/// What one look at the feed found.
enum Step {
    End,
    Revoked,
    Stale(Fault),
    Gap(Gap),
    Rows {
        first: Cursor,
        last: Cursor,
        through: Cursor,
        progress: Progress,
    },
    /// The state moved (a range with nothing to deliver was passed): look again.
    Moved,
    Idle,
}

/// A live subscription.
pub struct Feed {
    id: u64,
    env: ReadEnv,
    binding: Binding,
    projects: Vec<Id>,
    signal: Signal,
    query: Query,
    wake: Arc<FeedWake>,
    groups: Vec<FeedGroup>,
    next_group: usize,
    buf: PageBuf,
    state: State,
    /// The subscription's slot: given back when the stream ends, whatever the holder does with the handle.
    slot: Option<Slots>,
}

/// Starts a subscription: its slot first, then the scope, then the registration with every open group.
pub(crate) fn start(
    env: &ReadEnv,
    pool: &Arc<SlotPool>,
    ctx: &Ctx,
    scope: &Scope,
    request: SubscribeRequest,
) -> Result<Feed, Fault> {
    if request.projects.is_empty() {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    if request.projects.len() > MAX_PROJECTS || request.selectors.len() > MAX_SELECTORS {
        return Err(Fault::from(Cause::TooLarge));
    }
    env.reap();
    let slot = pool.acquire_with(ctx, &*env.clock, 1, &mut || env.reap())?;
    let binding = Binding::of(scope);
    let reader = Reader::new(scope);
    let mut projects: Vec<Id> = request
        .projects
        .iter()
        .copied()
        .filter(|p| reader.may_read_any(*p, request.signal))
        .collect();
    projects.sort_unstable();
    projects.dedup();
    let query = Query {
        org: binding.org,
        projects: projects.iter().copied().collect(),
        reader,
        signal: request.signal,
        time: None,
        selectors: request.selectors,
    };
    let mut feed = Feed {
        id: env.ids.fetch_add(1, Ordering::SeqCst),
        env: env.clone(),
        binding,
        projects,
        signal: request.signal,
        query,
        wake: FeedWake::new(env.groups.len(), env.clock.clone()),
        groups: Vec::new(),
        next_group: 0,
        buf: PageBuf::for_signal(request.signal),
        state: State::Open,
        slot: Some(slot),
    };
    for cursor in &request.after {
        if !env.groups.iter().any(|g| g.group == cursor.group) {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Id)));
        }
    }
    if feed.projects.is_empty() {
        // nothing the scope may read: the feed is alive and never has a row
        return Ok(feed);
    }
    crate::handoff::check_visible(&env.deny_sets(), &feed.binding, &feed.projects)?;
    let wake = feed.wake.clone();
    for (read_ix, read) in env.groups.iter().enumerate() {
        let cut = read.cell.subscribe(&wake, read_ix);
        let given = request.after.iter().find(|c| c.group == read.group);
        let delivered = given.map_or(cut, |c| c.index);
        wake.begin(read_ix, cut, delivered);
        let staged = Arc::new(StagedCell {
            slot: Mutex::new(Staged::default()),
        });
        let weak = Arc::downgrade(&staged);
        env.registry
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(weak);
        feed.groups.push(FeedGroup {
            read_ix,
            delivered,
            shown: given.map_or(0, |c| c.index),
            passed: (0, 0),
            staged,
        });
    }
    Ok(feed)
}

impl Feed {
    /// The number the read hooks name this feed by.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The organization, visibility fingerprint and policy epoch this feed is bound to.
    pub fn binding(&self) -> &Binding {
        &self.binding
    }

    /// The next item, waiting for one as long as `ctx` allows; `None` is the end of the stream. An item that is ready
    /// is returned although the deadline of `ctx` passed: a deadline only ends the wait for the next one. A context that
    /// is cancelled, or an engine that closes, while a page is being built ends the stream: nothing of that page is
    /// handed over and the staging, the pin and the slot are back (row `O105-4`). [`FeedItem::Revoked`] is said once;
    /// after it the stream is over (and the subscription's slot is back).
    pub fn next_item(&mut self, ctx: &Ctx) -> Result<Option<FeedItem<'_>>, Fault> {
        loop {
            match self.advance(ctx)? {
                Step::End => return Ok(None),
                Step::Revoked => return Ok(Some(FeedItem::Revoked)),
                Step::Stale(fault) => return Ok(Some(FeedItem::Stale(fault))),
                Step::Gap(gap) => return Ok(Some(FeedItem::Gap(gap))),
                Step::Rows {
                    first,
                    last,
                    through,
                    progress,
                } => {
                    return Ok(Some(FeedItem::Rows(ChangePage {
                        page: self.buf.page(),
                        first,
                        last,
                        through,
                        progress,
                    })));
                }
                Step::Moved => {}
                Step::Idle => {
                    ctx.check(&*self.env.clock)?;
                    self.wake.wait(POLL);
                }
            }
        }
    }

    /// The stream is over: nothing is held for it any more.
    fn end(&mut self) {
        self.state = State::Ended;
        self.groups.clear();
        self.slot = None;
    }

    /// One look at every group, in turn.
    fn advance(&mut self, ctx: &Ctx) -> Result<Step, Fault> {
        if self.state == State::Ended {
            return Ok(Step::End);
        }
        if self.env.closing.load(Ordering::SeqCst) {
            self.end();
            return Ok(Step::End);
        }
        let n = self.groups.len();
        let mut first_pass = true;
        loop {
            if self.env.closing.load(Ordering::SeqCst) {
                self.end();
                return Ok(Step::End);
            }
            if let Err(fault) = ctx.check(&*self.env.clock) {
                if fault.code() == sp_model::Code::Cancelled {
                    self.end();
                    return Err(fault);
                }
                if !first_pass {
                    return Err(fault);
                }
            }
            first_pass = false;
            // the scope and the epoch are looked at again each time round, not only when the call starts
            if crate::handoff::check_visible(&self.env.deny_sets(), &self.binding, &self.projects)
                .is_err()
            {
                return Ok(self.revoke());
            }
            let mut moved = false;
            for k in 0..n {
                let g = (self.next_group + k) % n;
                match self.step(g, ctx) {
                    Ok(Step::Idle) => {}
                    Ok(Step::Moved) => moved = true,
                    Ok(item) => {
                        // a stale handoff (the swap came after the page was built) lets the staging go as well: the
                        // next look selects again from the views now published, the delivery cursors unchanged
                        if matches!(item, Step::Stale(_)) {
                            let staged = self.groups[g].staged.clone();
                            *staged.slot.lock().unwrap_or_else(PoisonError::into_inner) =
                                Staged::default();
                        }
                        self.next_group = (g + 1) % n;
                        return Ok(item);
                    }
                    // the files the page was built from were replaced (an erasure): the staging is let go, so the next
                    // look selects again from the views now published, and the feed says so (nothing was delivered)
                    Err(fault) if fault.code() == sp_model::Code::Stale => {
                        let staged = self.groups[g].staged.clone();
                        *staged.slot.lock().unwrap_or_else(PoisonError::into_inner) =
                            Staged::default();
                        self.next_group = (g + 1) % n;
                        return Ok(Step::Stale(fault));
                    }
                    Err(fault) => {
                        if let Some(group) = self.groups.get(g) {
                            *group
                                .staged
                                .slot
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner) = Staged::default();
                        }
                        self.end();
                        return Err(fault);
                    }
                }
            }
            if !moved {
                return Ok(Step::Idle);
            }
        }
    }

    /// The subscription's visibility ended: it is said once and the stream is over.
    fn revoke(&mut self) -> Step {
        self.end();
        Step::Revoked
    }

    /// What a failed delivery step says: a retired project or an older epoch ends the stream, a domain fault or a
    /// handoff that gave up is a freshness fault (nothing was consumed: the next look starts from the same place).
    fn failed(&mut self, fault: Fault) -> Step {
        if fault.code() == sp_model::Code::Forbidden {
            self.revoke()
        } else {
            Step::Stale(fault)
        }
    }

    /// One look at group `g`.
    fn step(&mut self, g: usize, ctx: &Ctx) -> Result<Step, Fault> {
        let env = self.env.clone();
        let read_ix = self.groups[g].read_ix;
        let read = &env.groups[read_ix];
        if let Err(fault) = read.source.gate() {
            return Ok(Step::Stale(fault));
        }
        let cell = self.groups[g].staged.clone();
        let mut staged = cell.slot.lock().unwrap_or_else(PoisonError::into_inner);
        let now = env.clock.now_mono();
        if staged
            .started
            .is_some_and(|at| now.since(at) >= env.limits.pin_max_age)
        {
            // a staging older than the pin budget is let go: the view it holds is retired, the rows are selected again
            *staged = Staged::default();
        }
        let view = read.cell.current();
        let (delivered, shown) = (self.groups[g].delivered, self.groups[g].shown);
        let pending = staged.next < staged.rows.len();
        if view.cut <= delivered && !pending {
            return Ok(Step::Idle);
        }
        let wake = self.wake.clone();
        // what the scope may read of the commits not passed yet, judged against the snapshot that validates it: the lag
        // limits are applied to this and to nothing else
        let looked = env.deliver(
            &self.binding,
            &self.projects,
            ReadSite::FeedAfterCheck { feed: self.id },
            &[PinnedGroup {
                read_ix,
                view: view.clone(),
            }],
            &mut |sets| Ok(survey(&view, &self.query, sets, shown, delivered)),
        );
        let seen = match looked {
            Ok(seen) => seen,
            Err(fault) => return Ok(self.failed(fault)),
        };
        let lag_commits = seen.above.len() as u64;
        let age = seen
            .above
            .first()
            .map_or(Duration::ZERO, |first| wake.age_of(read_ix, *first));
        if let (Some(from), Some(to)) = (seen.above.first().copied(), seen.above.last().copied())
            && (lag_commits > env.limits.lag_commits || age > env.limits.lag_age)
        {
            // past the lag limit (judged before anything staged is read on): the commits the scope may read that are
            // skipped are announced exactly and the stream resumes at the tail; the cursors move only now that the
            // announcement is built and validated
            *staged = Staged::default();
            let progress = Progress {
                group: read.group,
                delivered: seen.below.map_or(shown, |b| b.max(shown)),
                tail: to,
                lag_commits,
                lag_age: age,
            };
            let state = &mut self.groups[g];
            state.delivered = view.cut;
            state.shown = to;
            wake.delivered(read_ix, view.cut);
            return Ok(Step::Gap(Gap {
                group: read.group,
                from,
                to,
                progress,
            }));
        }
        if seen.above.is_empty() && !pending {
            // nothing the scope may read in the commits not passed: the feed moves on and says nothing
            self.groups[g].delivered = view.cut;
            wake.delivered(read_ix, view.cut);
            return Ok(Step::Moved);
        }
        if pending {
            return self.page(g, &mut staged, &view, &wake, ctx);
        }
        // inside the limit: the rows of the next commits, from the published view
        let upto = view.cut.min(delivered.saturating_add(FEED_RANGE_COMMITS));
        let pinned = vec![PinnedGroup {
            read_ix,
            view: view.clone(),
        }];
        let mut rows = Vec::new();
        select(
            &pinned,
            0..1,
            &self.query,
            Some((delivered, upto)),
            &mut rows,
        )?;
        let passed = self.groups[g].passed;
        rows.retain(|c| (c.index, c.ordinal) > passed);
        rows.sort_unstable_by_key(|c| (c.index, c.ordinal));
        if rows.is_empty() {
            self.groups[g].delivered = upto;
            wake.delivered(read_ix, upto);
            return Ok(Step::Moved);
        }
        *staged = Staged {
            pinned,
            rows,
            next: 0,
            through: upto,
            started: Some(now),
            _count: Some(PinCount::new(&env.pins)),
        };
        self.page(g, &mut staged, &view, &wake, ctx)
    }

    /// The next page of the rows staged for group `g`, delivered through the one delivery path: the mask of the rows, the
    /// progress and the cursor it exports are all made inside the step that validates them.
    fn page(
        &mut self,
        g: usize,
        staged: &mut Staged,
        view: &Arc<View>,
        wake: &Arc<FeedWake>,
        ctx: &Ctx,
    ) -> Result<Step, Fault> {
        let env = self.env.clone();
        let read_ix = self.groups[g].read_ix;
        let group = env.groups[read_ix].group;
        let take = env
            .limits
            .page_rows
            .max(1)
            .min(staged.rows.len() - staged.next);
        let end = staged.next + take;
        let mut unused = 0u64;
        fill(
            &env,
            self.id,
            &staged.pinned,
            &staged.rows[staged.next..end],
            &mut self.buf,
            &mut unused,
        )?;
        env.hooks
            .fire(ReadSite::FeedBeforeHandoff { feed: self.id });
        // a context cancelled, or an engine closed, while the page was being built: nothing of it is handed over and the
        // stream is over, its staging, its pin and its slot given back at once (a deadline that passed meanwhile only ends
        // the wait for the next item, as for an item that was ready)
        if env.closing.load(Ordering::SeqCst) {
            *staged = Staged::default();
            self.end();
            return Ok(Step::End);
        }
        if let Err(fault) = ctx.check(&*env.clock)
            && fault.code() == sp_model::Code::Cancelled
        {
            *staged = Staged::default();
            self.end();
            return Err(fault);
        }
        // where the internal cursor stands once this page is given: before the next undelivered row, or at the end of the
        // staged range
        let internal = if end < staged.rows.len() {
            staged.rows[end].index - 1
        } else {
            staged.through
        };
        let shown = self.groups[g].shown;
        let delivered = self.groups[g].delivered.max(internal);
        let (org, signal) = (self.binding.org, self.signal);
        let (buf, query) = (&self.buf, &self.query);
        let built = env.deliver(
            &self.binding,
            &self.projects,
            ReadSite::FeedAfterCheck { feed: self.id },
            &staged.pinned,
            &mut |sets| {
                let (mask, lost) = buf.mask(sets, org, signal, env.clock.now_wall().as_nanos());
                let seen = survey(view, query, sets, shown, delivered);
                let through = seen.below.map_or(shown, |b| b.max(shown));
                let progress = Progress {
                    group,
                    delivered: through,
                    tail: seen.above.last().copied().unwrap_or(through),
                    lag_commits: seen.above.len() as u64,
                    lag_age: seen
                        .above
                        .first()
                        .map_or(Duration::ZERO, |first| wake.age_of(read_ix, *first)),
                };
                Ok((mask, lost, through, progress))
            },
        );
        let (mask, lost, through, progress) = match built {
            Ok(done) => done,
            Err(fault) => return Ok(self.failed(fault)),
        };
        self.buf.apply_mask(&mask, lost);
        let (first, last) = (self.buf.first(), self.buf.last());
        staged.next = end;
        let passed = &staged.rows[end - 1];
        self.groups[g].passed = (passed.index, passed.ordinal);
        if staged.next >= staged.rows.len() {
            *staged = Staged::default();
        }
        self.groups[g].delivered = delivered;
        self.groups[g].shown = through;
        wake.delivered(read_ix, delivered);
        let (Some(first), Some(last)) = (first, last) else {
            // every row of the page was hidden or past its retention: nothing to hand over
            return Ok(Step::Moved);
        };
        Ok(Step::Rows {
            first,
            last,
            through: Cursor {
                group,
                index: through,
            },
            progress,
        })
    }
}

/// View-backed group handle passed to [`subscribe_views`] for live subscriptions over hosted
/// [`crate::view::ViewCell`]s (e.g. from `sp-replica::engine::ReplicatedNode`).
#[derive(Clone)]
pub struct ViewSubscribeSource {
    pub group: Id,
    pub cell: Arc<crate::view::ViewCell>,
    pub source: Arc<dyn crate::view::RecordSource>,
    pub deny: Arc<crate::deny::DenyEpoch>,
}

struct UnusedReceiptLookup;

impl crate::scan::ReceiptLookup for UnusedReceiptLookup {
    fn lookup_receipt(
        &self,
        _ctx: &Ctx,
        _key: &crate::meta::ReceiptKey,
    ) -> Result<(u64, Option<crate::meta::Receipt>), Fault> {
        Err(Fault::from(Cause::Unsupported))
    }
}

/// Starts a live [`Feed`] directly over hosted group [`ViewSubscribeSource`]s (used by
/// `ReplicatedNode::subscribe` in Phase 3 without duplicating `Feed` logic).
#[allow(clippy::too_many_arguments)]
pub fn subscribe_views(
    sources: Vec<ViewSubscribeSource>,
    clock: Arc<dyn Clock + Send + Sync>,
    closing: Arc<std::sync::atomic::AtomicBool>,
    limits: crate::scan::ReadLimits,
    live_slots: &Arc<SlotPool>,
    ctx: &Ctx,
    scope: &Scope,
    request: SubscribeRequest,
) -> Result<Feed, Fault> {
    if closing.load(Ordering::SeqCst) {
        return Err(Fault::from(Cause::Closing));
    }
    ctx.check(&*clock)?;
    let receipts: Arc<dyn crate::scan::ReceiptLookup> = Arc::new(UnusedReceiptLookup);
    let mut groups = Vec::with_capacity(sources.len());
    let mut epochs = Vec::with_capacity(sources.len());
    for s in sources {
        epochs.push(s.deny.clone());
        groups.push(crate::scan::GroupRead {
            group: s.group,
            cell: s.cell,
            source: s.source,
            deny: s.deny,
            receipts: receipts.clone(),
        });
    }
    let env = ReadEnv {
        clock,
        closing,
        limits,
        groups: Arc::new(groups),
        epochs: Arc::new(epochs),
        hooks: Arc::new(crate::scan::Hooks::default()),
        pins: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        ids: Arc::new(std::sync::atomic::AtomicU64::new(1)),
        registry: Arc::new(Mutex::new(Vec::new())),
    };
    start(&env, live_slots, ctx, scope, request)
}
