//! Live subscriptions: a real apply subscription of committed rows (contract C05; rows `C05-3`, `C05-9`, `O97-1`,
//! `O99-1`, `D12-3`).
//!
//! A [`Feed`] is woken by the owner when it publishes a view ([`FeedWake`], registered with the group's
//! [`crate::view::ViewCell`]; nothing polls storage), reads the committed rows it has not delivered from the published
//! view (the window or the sealed segments, whichever holds them now, so a seal in between changes nothing) and hands
//! them out in pages. Rows, gaps, freshness faults and revocation are different items; end of stream is the absence of
//! an item.
//!
//! # Lag (decision D99)
//!
//! A subscriber is at most `lag_commits` commits and `lag_age` behind the tail of a group ([`crate::scan::ReadLimits`]).
//! Inside the limit the commits it has not seen are re-read from the published view, in order, and delivered once. Past
//! it, the stream announces the exact range `from..=to` of commits it skips ([`Gap`]) with the lag it had, and resumes at
//! the live tail: every committed row is delivered or inside an announced gap (decision D97). Every page and every gap
//! carries a [`Progress`] record with the subscriber's current lag.
//!
//! # Handoff
//!
//! Like a scan page, a live page is checked at its handoff, after it was built: the published deny epoch hides the rows
//! of a denied range, and a retired project or a policy epoch newer than the scope's ends the subscription with
//! [`FeedItem::Revoked`], which is final.

use core::time::Duration;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use sp_auth::Scope;
use sp_model::{Cause, Ctx, Cursor, Fault, Id, InvalidReason, Signal};
use sp_sim::{Clock, Mono};

use crate::scan::{Binding, Page, ReadEnv, ReadSite, Selector};
use crate::scan_build::{
    Candidate, MAX_SELECTORS, PageBuf, PinnedGroup, Query, fill, select, visible_span,
};
use crate::slots::{MAX_PROJECTS, POLL, SlotPool, Slots};

/// The commits one staging of rows covers at most: the rows of a range of commits are selected together, so the memory
/// a feed holds for them is bounded.
const FEED_RANGE_COMMITS: u64 = 64;

/// What a subscription follows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscribeRequest {
    pub projects: Vec<Id>,
    pub signal: Signal,
    pub selectors: Vec<Selector>,
    /// Where to resume in each group (a group with no cursor starts at its tail).
    pub after: Vec<Cursor>,
}

/// How far a subscriber is behind the tail of a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    pub group: Id,
    /// The last commit the subscriber is through.
    pub delivered: u64,
    /// The last commit of the group.
    pub tail: u64,
    pub lag_commits: u64,
    pub lag_age: Duration,
}

/// A range of commits the subscriber skipped: `from..=to` of `group`, exactly, announced before the stream goes on at
/// the live tail.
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
    /// including this commit has been delivered once this page is: the cursor to resume from.
    pub through: Cursor,
    pub progress: Progress,
}

/// What a feed hands out.
#[derive(Debug)]
pub enum FeedItem<'a> {
    Rows(ChangePage<'a>),
    Gap(Gap),
    /// A group cannot be read fresh (it latched): rows may be missing until it serves again.
    Stale(Fault),
    /// The scope's visibility ended (a project it follows was denied, or its policy epoch is behind): final.
    Revoked,
}

struct WakeState {
    /// The last commit each group published.
    cuts: Vec<u64>,
    /// The last commit each group's subscriber is through.
    delivered: Vec<u64>,
    /// When the subscriber of the group first found itself behind the tail (`None`: level).
    behind_since: Vec<Option<Mono>>,
}

/// What the owner of a group wakes a feed with: the commits published, and since when the feed is behind.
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
                behind_since: vec![None; groups],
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
        }
        if state.cuts[g] > state.delivered[g] && state.behind_since[g].is_none() {
            state.behind_since[g] = Some(self.clock.now_mono());
        }
        drop(state);
        self.changed.notify_all();
    }

    /// The feed starts on group `g` at `delivered`, the group being at `cut`.
    pub(crate) fn begin(&self, g: usize, cut: u64, delivered: u64) {
        let mut state = lock(&self.state);
        state.cuts[g] = cut.max(state.cuts[g]);
        state.delivered[g] = delivered;
        state.behind_since[g] = (state.cuts[g] > delivered).then(|| self.clock.now_mono());
    }

    /// The feed is through commit `upto` of group `g`.
    fn delivered(&self, g: usize, upto: u64) {
        let mut state = lock(&self.state);
        state.delivered[g] = upto;
        state.behind_since[g] = if state.cuts[g] > upto {
            state.behind_since[g].or_else(|| Some(self.clock.now_mono()))
        } else {
            None
        };
    }

    /// How long group `g`'s subscriber has been behind the tail.
    fn age(&self, g: usize) -> Duration {
        let state = lock(&self.state);
        state.behind_since[g].map_or(Duration::ZERO, |since| self.clock.now_mono().since(since))
    }

    /// Waits until some group has a commit the feed has not delivered, at most `timeout`.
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
    /// Every commit up to this one is delivered when the last of `rows` is.
    through: u64,
    /// When the rows were selected (a staging older than the pin budget is dropped and selected again).
    started: Option<Mono>,
}

struct FeedGroup {
    read_ix: usize,
    delivered: u64,
    staged: Staged,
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
    let slot = pool.acquire_with(ctx, &*env.clock, 1, &mut || env.reap())?;
    let binding = Binding::of(scope);
    let mut projects: Vec<Id> = request
        .projects
        .iter()
        .copied()
        .filter(|p| scope.allows(*p, sp_auth::Permission::TelemetryRead))
        .collect();
    projects.sort_unstable();
    projects.dedup();
    let query = Query {
        org: binding.org,
        projects: projects.iter().copied().collect(),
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
        let delivered = request
            .after
            .iter()
            .find(|c| c.group == read.group)
            .map_or(cut, |c| c.index);
        wake.begin(read_ix, cut, delivered);
        feed.groups.push(FeedGroup {
            read_ix,
            delivered,
            staged: Staged::default(),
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
    /// is returned whatever `ctx` says: a context that is over only ends the wait for the next one. [`FeedItem::Revoked`]
    /// is said once; after it the stream is over (and the subscription's slot is back).
    pub fn next_item(&mut self, ctx: &Ctx) -> Result<Option<FeedItem<'_>>, Fault> {
        loop {
            match self.advance()? {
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
    fn advance(&mut self) -> Result<Step, Fault> {
        if self.state == State::Ended {
            return Ok(Step::End);
        }
        if self.env.closing.load(Ordering::SeqCst) {
            self.end();
            return Ok(Step::End);
        }
        let n = self.groups.len();
        loop {
            // the scope and the epoch are looked at again each time round, not only when the call starts
            if crate::handoff::check_visible(&self.env.deny_sets(), &self.binding, &self.projects)
                .is_err()
            {
                return Ok(self.revoke());
            }
            let mut moved = false;
            for k in 0..n {
                let g = (self.next_group + k) % n;
                match self.step(g)? {
                    Step::Idle => {}
                    Step::Moved => moved = true,
                    item => {
                        self.next_group = (g + 1) % n;
                        return Ok(item);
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

    /// How far behind group `g` the subscriber is, counted over the entries the scope may read only (an entry of other
    /// traffic is neither a lag nor a tail).
    fn progress(&self, g: usize, delivered: u64, view: &crate::view::View) -> Progress {
        let read_ix = self.groups[g].read_ix;
        let tail = visible_span(view, self.query.org, &self.query.projects, delivered)
            .map_or(delivered, |(_, last)| last.max(delivered));
        Progress {
            group: self.env.groups[read_ix].group,
            delivered,
            tail,
            lag_commits: tail - delivered,
            lag_age: self.wake.age(read_ix),
        }
    }

    /// What a failed delivery step says: a retired project or an older epoch ends the stream, a domain fault is a
    /// freshness fault.
    fn failed(&mut self, fault: Fault) -> Step {
        if fault.code() == sp_model::Code::Forbidden {
            self.revoke()
        } else {
            Step::Stale(fault)
        }
    }

    /// One look at group `g`.
    fn step(&mut self, g: usize) -> Result<Step, Fault> {
        let read_ix = self.groups[g].read_ix;
        let env = self.env.clone();
        let read = &env.groups[read_ix];
        if let Err(fault) = read.source.gate() {
            return Ok(Step::Stale(fault));
        }
        let wake = self.wake.clone();
        let now = env.clock.now_mono();
        let staged = &mut self.groups[g].staged;
        if staged
            .started
            .is_some_and(|at| now.since(at) >= env.limits.pin_max_age)
        {
            // a staging older than the pin budget is let go: the view it holds is retired, the rows are selected again
            *staged = Staged::default();
        }
        let pending = staged.next < staged.rows.len();
        let view = read.cell.current();
        let delivered = self.groups[g].delivered;
        if view.cut <= delivered && !pending {
            return Ok(Step::Idle);
        }
        // past the lag limit (judged before anything staged is read on): the entries the scope may read that are skipped
        // are announced exactly and the stream resumes at the tail; with none to announce the feed just moves on
        let age = wake.age(read_ix);
        if view.cut.saturating_sub(delivered) > env.limits.lag_commits || age > env.limits.lag_age {
            self.groups[g].staged = Staged::default();
            self.groups[g].delivered = view.cut;
            wake.delivered(read_ix, view.cut);
            let Some((from, to)) =
                visible_span(&view, self.query.org, &self.query.projects, delivered)
            else {
                return Ok(Step::Moved);
            };
            // the gap names entries the scope may read: it is delivered like a page
            if let Err(fault) = env.deliver(
                &self.binding,
                &self.projects,
                ReadSite::FeedAfterCheck { feed: self.id },
                &mut |_| Ok(()),
            ) {
                return Ok(self.failed(fault));
            }
            return Ok(Step::Gap(Gap {
                group: read.group,
                from,
                to,
                progress: Progress {
                    group: read.group,
                    delivered,
                    tail: to,
                    lag_commits: to - delivered,
                    lag_age: age,
                },
            }));
        }
        if pending {
            return self.page(g, &wake);
        }
        // inside the limit: the rows of the next commits, from the published view
        let upto = view.cut.min(delivered + FEED_RANGE_COMMITS);
        let pinned = vec![PinnedGroup { read_ix, view }];
        let mut rows = Vec::new();
        select(
            &pinned,
            0..1,
            &self.query,
            Some((delivered, upto)),
            &mut rows,
        )?;
        rows.sort_unstable_by_key(|c| (c.index, c.ordinal));
        if rows.is_empty() {
            self.groups[g].delivered = upto;
            wake.delivered(read_ix, upto);
            return Ok(Step::Moved);
        }
        self.groups[g].staged = Staged {
            pinned,
            rows,
            next: 0,
            through: upto,
            started: Some(now),
        };
        self.page(g, &wake)
    }

    /// The next page of the rows staged for group `g`, delivered through the one delivery path.
    fn page(&mut self, g: usize, wake: &Arc<FeedWake>) -> Result<Step, Fault> {
        let env = self.env.clone();
        let read_ix = self.groups[g].read_ix;
        let read = &env.groups[read_ix];
        let take = {
            let staged = &self.groups[g].staged;
            env.limits
                .page_rows
                .max(1)
                .min(staged.rows.len() - staged.next)
        };
        {
            let staged = &self.groups[g].staged;
            let mut unused = 0u64;
            fill(
                &env,
                self.id,
                &staged.pinned,
                &staged.rows[staged.next..staged.next + take],
                &mut self.buf,
                &mut unused,
            )?;
        }
        env.hooks
            .fire(ReadSite::FeedBeforeHandoff { feed: self.id });
        // the handoff: scope, epoch, deny sets, domain and retention, against one snapshot of the published epochs
        let (org, signal) = (self.binding.org, self.signal);
        let buf = &self.buf;
        let delivered_mask = env.deliver(
            &self.binding,
            &self.projects,
            ReadSite::FeedAfterCheck { feed: self.id },
            &mut |sets| Ok(buf.mask(sets, org, signal, env.clock.now_wall().as_nanos())),
        );
        let (mask, lost) = match delivered_mask {
            Ok(done) => done,
            Err(fault) => return Ok(self.failed(fault)),
        };
        self.buf.apply_mask(&mask, lost);
        let (first, last) = (self.buf.first(), self.buf.last());
        let view = read.cell.current();
        let staged = &mut self.groups[g].staged;
        staged.next += take;
        // every commit before the next undelivered row is delivered with this page; at the end of the staged range, the
        // commits after it that hold nothing the scope may read are passed too
        let through = if staged.next < staged.rows.len() {
            staged.rows[staged.next].index - 1
        } else if visible_span(&view, self.query.org, &self.query.projects, staged.through)
            .is_none()
        {
            view.cut.max(staged.through)
        } else {
            staged.through
        };
        if staged.next >= staged.rows.len() {
            *staged = Staged::default();
        }
        let delivered = self.groups[g].delivered.max(through);
        self.groups[g].delivered = delivered;
        wake.delivered(read_ix, delivered);
        let (Some(first), Some(last)) = (first, last) else {
            // every row of the page was hidden or past its retention: nothing to hand over
            return Ok(Step::Moved);
        };
        Ok(Step::Rows {
            first,
            last,
            through: Cursor {
                group: read.group,
                index: delivered,
            },
            progress: self.progress(g, delivered, &view),
        })
    }
}
