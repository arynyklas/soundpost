//! Scans on pinned immutable views (contract C05; rows `C05-1`, `C05-2`, `C05-4`, `C05-8`, `D7.3-3`, `D4-6`,
//! `O109-9`).
//!
//! A [`Scan`] pins the applied view of every open group (an `Arc` of an immutable [`View`], never a lock guard),
//! selects what the scope may read, and hands out column [`Page`]s that borrow from the scan until the next call. Every
//! page is checked against the published deny epoch and the scope's policy epoch at the moment of its handoff, after it
//! was built; reads, decodes and waiting for a slot hold no lock, so a scan blocked anywhere blocks no append and no
//! other scan (row `C05-2`; the restatement of C05's reader mutex as this guarantee is the amendment note of
//! `docs/protocol/ingestion-v1.md`, decision D110, controller ruling R-8).
//!
//! # Order of a scan
//!
//! 1. the slots ([`crate::slots`]), one for each project the request names, before any engine state is touched;
//! 2. the scope: the projects it holds no `TelemetryRead` grant on are dropped from the selection (a scan of none sees
//!    no row, no count and no watermark, exactly as for a project that does not exist); the policy epoch and the
//!    published deny epoch are checked;
//! 3. the read fence (read-your-ACK), then the pin of each group's view and the selection of the rows from the window
//!    and the indexes of the sealed segments ([`crate::scan_build`]), in the order of time;
//! 4. pages: each is read by locator off the owner loop, checked at its handoff (epoch, deny set, domain), and counted
//!    against the pin's age and byte budget; a pin past either ends the scan with a `stale` fault and is dropped.

use core::time::Duration;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
#[cfg(feature = "testing")]
use std::sync::{Mutex, PoisonError};

use sp_auth::{PolicyEpoch, Scope, VisibilityFingerprint};
use sp_model::{Cause, Ctx, Cursor, Fault, Id, InvalidReason, Signal, Value};
use sp_sim::{Clock, Mono};

use crate::deny::{DenyEpoch, DenySet};
use crate::scan_build::{
    Candidate, MAX_SELECTORS, PageBuf, PinnedGroup, Query, fill, order, select,
};
use crate::slots::{MAX_PROJECTS, POLL, SlotPool, Slots};
use crate::view::{RecordSource, ViewCell};

/// The bounds of the read side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadLimits {
    /// The scan slot pool (`MaxConcurrent x MaxProjects`, ruling R-9).
    pub scan_slots: usize,
    /// The live-subscription slot pool.
    pub live_slots: usize,
    /// How long a scan may keep its pin before the next page is a typed fault.
    pub pin_max_age: Duration,
    /// How many bytes a scan may read through its pin.
    pub pin_max_bytes: u64,
    /// Rows in a page.
    pub page_rows: usize,
    /// A live subscriber more than this many commits behind a group skips to the tail with an announced gap.
    pub lag_commits: u64,
    /// A live subscriber behind for longer than this skips to the tail with an announced gap.
    pub lag_age: Duration,
}

impl Default for ReadLimits {
    fn default() -> ReadLimits {
        ReadLimits {
            scan_slots: crate::slots::SCAN_SLOTS,
            live_slots: crate::slots::LIVE_SLOTS,
            pin_max_age: Duration::from_secs(60),
            pin_max_bytes: 256 << 20,
            page_rows: 1024,
            lag_commits: 4096,
            lag_age: Duration::from_secs(30),
        }
    }
}

/// Where a test may stop a read (feature `testing`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadSite {
    /// A scan or a feed (named by its number) decodes a frame or a segment row.
    Decode { scan: u64 },
    /// A scan built a page and has not handed it over yet.
    BeforeHandoff { scan: u64 },
    /// A feed built a page and has not handed it over yet.
    FeedBeforeHandoff { feed: u64 },
    /// A receipt lookup read the receipt and has not answered yet.
    ReceiptRead { slot: u16 },
    /// A scan filtered its page against a snapshot of the published deny epochs and has not verified that the snapshot
    /// is still current, nor handed the page over.
    ScanAfterCheck { scan: u64 },
    /// The same for a feed.
    FeedAfterCheck { feed: u64 },
    /// The same for a receipt lookup.
    ReceiptAfterCheck { slot: u16 },
}

/// A hook called at a [`ReadSite`] on the thread of the read.
pub type ReadHook = Arc<dyn Fn(ReadSite) + Send + Sync>;

/// The read hook of an engine: a no-op unless the crate is built with the `testing` feature.
#[derive(Default)]
pub(crate) struct Hooks {
    #[cfg(feature = "testing")]
    hook: Mutex<Option<ReadHook>>,
}

impl Hooks {
    #[cfg(feature = "testing")]
    pub(crate) fn set(&self, hook: Option<ReadHook>) {
        *self.hook.lock().unwrap_or_else(PoisonError::into_inner) = hook;
    }

    pub(crate) fn fire(&self, site: ReadSite) {
        #[cfg(feature = "testing")]
        {
            let hook = self
                .hook
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some(hook) = hook {
                hook(site);
            }
        }
        #[cfg(not(feature = "testing"))]
        let _ = site;
    }
}

/// What a read needs of one open group.
pub(crate) struct GroupRead {
    pub group: Id,
    pub cell: Arc<ViewCell>,
    pub source: Arc<dyn RecordSource>,
    pub deny: Arc<DenyEpoch>,
}

/// What the reads of an engine share.
#[derive(Clone)]
pub(crate) struct ReadEnv {
    pub clock: Arc<dyn Clock + Send + Sync>,
    pub closing: Arc<AtomicBool>,
    pub limits: ReadLimits,
    pub groups: Arc<Vec<GroupRead>>,
    pub hooks: Arc<Hooks>,
    pub pins: Arc<AtomicUsize>,
    pub ids: Arc<AtomicU64>,
}

impl ReadEnv {
    /// The deny set each open group has published right now.
    pub(crate) fn deny_sets(&self) -> Vec<Arc<DenySet>> {
        self.groups.iter().map(|g| g.deny.snapshot()).collect()
    }

    /// The handoff check of a scope: the organization's policy epoch must not be newer than the scope's (a retained
    /// scope of an older epoch is refused, whether or not the page it asks for is built already; row `D4-6`), and no
    /// project the scope reads may be retired by a published deny. A node that was told of no newer epoch serves a
    /// scope of any epoch: it cannot know better.
    pub(crate) fn check_visible(
        sets: &[Arc<DenySet>],
        binding: &Binding,
        projects: &[Id],
    ) -> Result<(), Fault> {
        for set in sets {
            if set
                .org_epoch(binding.org)
                .is_some_and(|epoch| epoch > binding.policy_epoch.get())
                || projects
                    .iter()
                    .any(|project| set.denies_project(binding.org, *project))
            {
                return Err(Fault::from(Cause::Forbidden));
            }
        }
        Ok(())
    }
}

/// Which rows of the projects a request selects: by the owner key of the record. A row is selected when any selector
/// matches it; no selector selects every row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selector {
    OwnerKey(Vec<u8>),
    OwnerKeyPrefix(Vec<u8>),
}

/// The cursors a read must reach before it starts (read-your-ACK).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadFence {
    pub min: Vec<Cursor>,
    /// Serve what the view holds when a cursor is not reached in time, with the watermarks saying where it stands.
    pub allow_partial: bool,
}

/// A raw scan of `[start_ns, end_ns)` of one signal in some projects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanRequest {
    pub projects: Vec<Id>,
    pub signal: Signal,
    pub start_ns: i64,
    pub end_ns: i64,
    pub selectors: Vec<Selector>,
    pub fence: ReadFence,
}

/// The identity of a row: the cursor of its entry and its ordinal in the batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RowId {
    pub cursor: Cursor,
    pub ordinal: u16,
}

/// What the organization, the visibility and the policy epoch of a scope were when a reusable state was made for it
/// (a pinned scan, a feed): every handoff checks the current policy epoch against it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub org: Id,
    pub fingerprint: VisibilityFingerprint,
    pub policy_epoch: PolicyEpoch,
}

impl Binding {
    pub(crate) fn of(scope: &Scope) -> Binding {
        Binding {
            org: scope.org(),
            fingerprint: scope.fingerprint(),
            policy_epoch: scope.policy_epoch(),
        }
    }
}

/// What a page could not carry: rows past their retention deadline that were not delivered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Loss {
    pub expired_rows: u32,
}

/// The bodies of a page of a signal other than metrics, in row order.
#[derive(Clone, Copy, Debug)]
pub struct Bodies<'a> {
    ends: &'a [usize],
    bytes: &'a [u8],
}

impl<'a> Bodies<'a> {
    pub(crate) fn new(ends: &'a [usize], bytes: &'a [u8]) -> Bodies<'a> {
        Bodies { ends, bytes }
    }

    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// The body of row `i`.
    pub fn get(&self, i: usize) -> Option<&'a [u8]> {
        let end = *self.ends.get(i)?;
        let start = if i == 0 { 0 } else { self.ends[i - 1] };
        self.bytes.get(start..end)
    }
}

/// The value column of a page.
#[derive(Clone, Copy, Debug)]
pub enum ColumnValues<'a> {
    Samples(&'a [Value]),
    Bodies(Bodies<'a>),
}

/// An immutable column page: row IDs, times, values and loss metadata, borrowed from the scan that built it until the
/// next call on that scan.
#[derive(Clone, Copy, Debug)]
pub struct Page<'a> {
    row_ids: &'a [RowId],
    times: &'a [i64],
    values: ColumnValues<'a>,
    loss: Loss,
}

impl<'a> Page<'a> {
    pub(crate) fn new(
        row_ids: &'a [RowId],
        times: &'a [i64],
        values: ColumnValues<'a>,
        loss: Loss,
    ) -> Page<'a> {
        Page {
            row_ids,
            times,
            values,
            loss,
        }
    }

    pub fn len(&self) -> usize {
        self.row_ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.row_ids.is_empty()
    }

    pub fn row_ids(&self) -> &'a [RowId] {
        self.row_ids
    }

    pub fn times(&self) -> &'a [i64] {
        self.times
    }

    pub fn values(&self) -> ColumnValues<'a> {
        self.values
    }

    pub fn loss(&self) -> Loss {
        self.loss
    }
}

/// Counts a pin while it lives (what [`crate::engine::Engine::open_pins`] reports).
struct PinCount(Arc<AtomicUsize>);

impl PinCount {
    fn new(counter: &Arc<AtomicUsize>) -> PinCount {
        counter.fetch_add(1, Ordering::SeqCst);
        PinCount(counter.clone())
    }
}

impl Drop for PinCount {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Everything a scan holds on the engine's state: the slots, the pinned views and the rows it selected. Dropping it
/// gives all of it back.
struct Pin {
    groups: Vec<PinnedGroup>,
    candidates: Vec<Candidate>,
    next: usize,
    started: Mono,
    /// The bytes read through the pin.
    bytes: u64,
    _slots: Slots,
    _count: PinCount,
}

#[derive(Clone, Copy, Debug)]
enum State {
    Open,
    Done,
    Failed(Fault),
}

/// A scan: a pin on the applied views of the groups and the rows it selected.
pub struct Scan {
    id: u64,
    env: ReadEnv,
    binding: Binding,
    /// The projects the scope may read among those the request names.
    projects: Vec<Id>,
    signal: Signal,
    watermarks: Vec<Cursor>,
    pin: Option<Pin>,
    buf: PageBuf,
    state: State,
}

fn expired() -> Fault {
    // the pin's snapshot is too old to go on with: the read starts again on a fresh one (`stale`, retryable)
    Fault::from(Cause::ReadBehind)
}

fn invalid() -> Fault {
    Fault::from(Cause::Invalid(InvalidReason::Batch))
}

/// Starts a scan (see the module documentation for the order of the steps).
pub(crate) fn start(
    env: &ReadEnv,
    pool: &Arc<SlotPool>,
    ctx: &Ctx,
    scope: &Scope,
    request: ScanRequest,
) -> Result<Scan, Fault> {
    if request.projects.is_empty() || request.start_ns > request.end_ns {
        return Err(invalid());
    }
    // a request that is too large by itself: more projects than a query may select, or more selectors than a request may
    // carry
    if request.projects.len() > MAX_PROJECTS || request.selectors.len() > MAX_SELECTORS {
        return Err(Fault::from(Cause::TooLarge));
    }
    // the slots, first: nothing of the engine is touched while a scan waits for its turn
    let slots = pool.acquire(ctx, &*env.clock, request.projects.len())?;
    let id = env.ids.fetch_add(1, Ordering::SeqCst);
    let binding = Binding::of(scope);
    let wanted: BTreeSet<Id> = request.projects.iter().copied().collect();
    let projects: Vec<Id> = wanted
        .iter()
        .copied()
        .filter(|p| scope.allows(*p, sp_auth::Permission::TelemetryRead))
        .collect();
    let mut scan = Scan {
        id,
        env: env.clone(),
        binding,
        projects,
        watermarks: Vec::new(),
        pin: None,
        signal: request.signal,
        buf: PageBuf::for_signal(request.signal),
        state: State::Open,
    };
    if scan.projects.is_empty() {
        // nothing the scope may read: no row, no count, no watermark, no pin
        drop(slots);
        scan.state = State::Done;
        return Ok(scan);
    }
    ReadEnv::check_visible(&env.deny_sets(), &scan.binding, &scan.projects)?;

    // read-your-ACK: wait for the cursors the request names
    for min in &request.fence.min {
        let Some(read) = env.groups.iter().find(|g| g.group == min.group) else {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Id)));
        };
        while read.cell.current().cut < min.index {
            read.source.gate()?;
            if let Err(fault) = ctx.check(&*env.clock) {
                if request.fence.allow_partial {
                    break;
                }
                return Err(match fault.code() {
                    sp_model::Code::Cancelled => fault,
                    _ => Fault::from(Cause::ReadBehind),
                });
            }
            let _ = read.cell.wait_for(min.index, POLL);
        }
    }

    // the pin: every open group's view, as of now
    let count = PinCount::new(&env.pins);
    let mut groups = Vec::with_capacity(env.groups.len());
    for (read_ix, read) in env.groups.iter().enumerate() {
        read.source.gate()?;
        groups.push(PinnedGroup {
            read_ix,
            view: read.cell.current(),
        });
    }
    let watermarks = groups
        .iter()
        .map(|g| Cursor {
            group: g.view.group,
            index: g.view.cut,
        })
        .collect();
    let query = Query {
        org: scan.binding.org,
        projects: scan.projects.iter().copied().collect(),
        signal: request.signal,
        time: Some((request.start_ns, request.end_ns)),
        selectors: request.selectors,
    };
    let mut candidates = Vec::new();
    select(&groups, 0..groups.len(), &query, None, &mut candidates)?;
    order(&mut candidates);
    scan.watermarks = watermarks;
    scan.pin = Some(Pin {
        groups,
        candidates,
        next: 0,
        started: env.clock.now_mono(),
        bytes: 0,
        _slots: slots,
        _count: count,
    });
    Ok(scan)
}

impl Scan {
    /// The number the read hooks name this scan by.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The organization, visibility fingerprint and policy epoch this scan is bound to.
    pub fn binding(&self) -> &Binding {
        &self.binding
    }

    /// The cursors the pinned views cover, restricted to what the scope may read: none for a scope that holds no grant
    /// on any selected project.
    pub fn watermarks(&self) -> &[Cursor] {
        &self.watermarks
    }

    /// Whether the scan still holds its pin (it lets go at the end of the rows, on a fault and when dropped).
    pub fn is_pinned(&self) -> bool {
        self.pin.is_some()
    }

    /// The next page, `None` at the exhaustion of the rows. A page is never empty; a missing, corrupt or denied page,
    /// a pin past its budget and a retired project are typed faults, never the end of the rows. A fault other than the
    /// end of `ctx` is final for the scan.
    pub fn next_page(&mut self, ctx: &Ctx) -> Result<Option<Page<'_>>, Fault> {
        match self.state {
            State::Failed(fault) => return Err(fault),
            State::Done => return Ok(None),
            State::Open => {}
        }
        ctx.check(&*self.env.clock)?;
        match self.advance() {
            Ok(true) => Ok(Some(self.buf.page())),
            Ok(false) => {
                self.pin = None;
                self.state = State::Done;
                Ok(None)
            }
            Err(fault) => {
                self.pin = None;
                self.state = State::Failed(fault);
                Err(fault)
            }
        }
    }

    /// Builds the next non-empty page into the buffer; `false` when the rows are exhausted.
    fn advance(&mut self) -> Result<bool, Fault> {
        let Scan {
            id,
            env,
            binding,
            projects,
            signal,
            pin,
            buf,
            ..
        } = self;
        let Some(pin) = pin.as_mut() else {
            return Ok(false);
        };
        let limits = &env.limits;
        if env.clock.now_mono().since(pin.started) >= limits.pin_max_age
            || pin.bytes >= limits.pin_max_bytes
        {
            return Err(expired());
        }
        ReadEnv::check_visible(&env.deny_sets(), binding, projects)?;
        loop {
            if pin.next >= pin.candidates.len() {
                return Ok(false);
            }
            let end = (pin.next + limits.page_rows.max(1)).min(pin.candidates.len());
            fill(
                env,
                *id,
                &pin.groups,
                &pin.candidates[pin.next..end],
                buf,
                &mut pin.bytes,
            )?;
            env.hooks.fire(ReadSite::BeforeHandoff { scan: *id });
            // the handoff: the published epoch and the scope, now that the page is built
            let sets = env.deny_sets();
            ReadEnv::check_visible(&sets, binding, projects)?;
            let signal = *signal;
            buf.retain(|project, time| {
                !sets
                    .iter()
                    .any(|set| set.hides(binding.org, project, signal, time))
            });
            for group in &pin.groups {
                env.groups[group.read_ix].source.gate()?;
            }
            pin.next = end;
            if buf.len() > 0 {
                return Ok(true);
            }
        }
    }
}
