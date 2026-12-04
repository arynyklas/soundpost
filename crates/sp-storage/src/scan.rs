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
//! 2. the scope: the projects it holds no permission on that names the signal (ruling R-28: `telemetry.read`,
//!    `profiles.read`, `replay.read`, or `raw.read` with a source's reader grant, module `access`) are dropped from the
//!    selection (a scan of none sees no row, no count and no watermark, exactly as for a project that does not exist);
//!    the policy epoch and the published deny epoch are checked;
//! 3. the read fence (read-your-ACK), then the pin of each group's view and the selection of the rows from the window
//!    and the indexes of the sealed segments ([`crate::scan_build`]), in the order of time;
//! 4. pages: each is read by locator off the owner loop, checked at its handoff (epoch, deny set, domain), and counted
//!    against the pin's age and byte budget; a pin past either ends the scan with a `stale` fault and is dropped.

use core::time::Duration;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use sp_auth::{PolicyEpoch, Scope, VisibilityFingerprint};
use sp_model::{
    BatchHash, Cause, Code, Ctx, Cursor, Fault, Id, InvalidReason, NormalizedBatch, Receipt,
    RouteSlot, Signal, Value,
};
use sp_sim::{Clock, Mono};

use crate::access::Reader;
use crate::deny::{DenyEpoch, DenySet};
use crate::scan_build::{
    Candidate, MAX_SELECTORS, PageBuf, PinnedGroup, Query, fill, order, select, visible_last,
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
    /// A scan's watermarks were checked against a snapshot of the published deny epochs and are not handed over yet.
    WatermarkAfterCheck { scan: u64 },
    /// A scan judged its fence ready and has not pinned the views yet.
    ScanFenceReady { scan: u64 },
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

/// Looks up a stored receipt within one open group for own-receipt read-fence verification
/// (contract C05, controller ruling R-26, obligation `C05-11`).
pub(crate) trait ReceiptLookup: Send + Sync {
    /// Looks up the stored receipt for `key` within this group's current file generation,
    /// returning `(era, Option<meta::Receipt>)`.
    fn lookup_receipt(
        &self,
        ctx: &Ctx,
        key: &crate::meta::ReceiptKey,
    ) -> Result<(u64, Option<crate::meta::Receipt>), Fault>;
}

/// What a read needs of one open group.
pub(crate) struct GroupRead {
    pub group: Id,
    pub cell: Arc<ViewCell>,
    pub source: Arc<dyn RecordSource>,
    pub deny: Arc<DenyEpoch>,
    pub receipts: Arc<dyn ReceiptLookup>,
}

/// What the reads of an engine share.
#[derive(Clone)]
pub(crate) struct ReadEnv {
    pub clock: Arc<dyn Clock + Send + Sync>,
    pub closing: Arc<AtomicBool>,
    pub limits: ReadLimits,
    pub groups: Arc<Vec<GroupRead>>,
    /// The published deny epoch of every open group, in the order of `groups`.
    pub epochs: Arc<Vec<Arc<DenyEpoch>>>,
    pub hooks: Arc<Hooks>,
    pub pins: Arc<AtomicUsize>,
    pub ids: Arc<AtomicU64>,
    /// The holders of pinned views (scans, feeds) that an idle, expired one can be taken from by the reaper.
    pub registry: Arc<Mutex<Vec<Weak<dyn Expire>>>>,
}

impl ReadEnv {
    /// The deny set each open group has published right now.
    pub(crate) fn deny_sets(&self) -> Vec<Arc<DenySet>> {
        self.groups.iter().map(|g| g.deny.snapshot()).collect()
    }

    /// The domain check of every open group.
    pub(crate) fn gate_all(&self) -> Result<(), Fault> {
        self.groups.iter().try_for_each(|g| g.source.gate())
    }

    /// Whether the views a read was built from are still of the file generation their sources serve: an erasure that
    /// replaced it makes them superseded, and what was built from them is the retryable `stale`.
    pub(crate) fn era_of(&self, built: &[PinnedGroup]) -> Result<(), Fault> {
        built.iter().try_for_each(|pinned| {
            if self.groups[pinned.read_ix].source.era() == pinned.view.era {
                Ok(())
            } else {
                Err(Fault::from(Cause::ReadBehind))
            }
        })
    }

    /// The one delivery path ([`crate::handoff::deliver`]) over every open group's epoch; `built` are the views the
    /// answer is built from (their generation is checked at the handoff) and `site` is the test hook between the check
    /// and the verification.
    pub(crate) fn deliver<T>(
        &self,
        binding: &Binding,
        projects: &[Id],
        site: ReadSite,
        built: &[PinnedGroup],
        build: &mut crate::handoff::Build<'_, T>,
    ) -> Result<T, Fault> {
        crate::handoff::deliver(
            &self.epochs,
            binding,
            projects,
            &|| self.gate_all(),
            &|| self.era_of(built),
            &|| self.hooks.fire(site),
            build,
        )
    }

    /// Retires what is pinned past the budget (the holder is idle or slow: its views, its rows and its slots go back at
    /// once; its next call is the `stale` fault). Something that is being used is left to its own check. The engine's
    /// reaper calls this on its own clock, so an idle pin is retired without anyone asking for a slot.
    pub(crate) fn reap(&self) {
        let (now, max) = (self.clock.now_mono(), self.limits.pin_max_age);
        let mut registry = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
        registry.retain(|weak| {
            let Some(held) = weak.upgrade() else {
                return false;
            };
            held.expire(now, max);
            true
        });
    }
}

/// Pinned views that the engine's reaper can let go of once they are older than the pin budget.
pub(crate) trait Expire: Send + Sync {
    /// Lets go of what is held if it was pinned `max` ago or earlier, as of `now` (never waits for a holder in use).
    fn expire(&self, now: Mono, max: Duration);
}

/// Which rows of the projects a request selects: by the owner key of the record. A row is selected when any selector
/// matches it; no selector selects every row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selector {
    OwnerKey(Vec<u8>),
    OwnerKeyPrefix(Vec<u8>),
}

/// Authenticated own-receipt proof for satisfying a read-your-ACK fence on a rowless commit
/// (e.g. collapsed equal-time metric samples or a replay; controller ruling R-26, `C05-11`).
///
/// Carries the caller's full C03 batch dedup identity (`org`, `project`, `source`, `producer`,
/// `slot`, `batch`), the canonical content hash (`original_hash`), and the receipt's applied
/// `cursor`. The storage engine verifies this against the group's stored receipt table under
/// the caller's authenticated scope, policy epoch, deny sets, and file generation (`era`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnReceiptFence {
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub producer: Id,
    pub slot: RouteSlot,
    pub batch: Id,
    pub original_hash: BatchHash,
    pub cursor: Cursor,
}

impl OwnReceiptFence {
    /// Builds an [`OwnReceiptFence`] from a [`NormalizedBatch`] and its applied [`Receipt`].
    pub const fn from_batch_and_receipt(
        batch: &NormalizedBatch,
        receipt: &Receipt,
    ) -> OwnReceiptFence {
        OwnReceiptFence {
            org: batch.org,
            project: batch.project,
            source: batch.source,
            producer: batch.producer,
            slot: batch.slot,
            batch: batch.batch,
            original_hash: batch.hash,
            cursor: receipt.cursor,
        }
    }

    /// Builds an [`OwnReceiptFence`] from a [`crate::receipt::ReceiptRequest`], org ID, and
    /// applied receipt cursor.
    pub const fn from_request_and_cursor(
        org: Id,
        request: &crate::receipt::ReceiptRequest,
        cursor: Cursor,
    ) -> OwnReceiptFence {
        OwnReceiptFence {
            org,
            project: request.project,
            source: request.source,
            producer: request.producer,
            slot: request.slot,
            batch: request.batch,
            original_hash: request.original_hash,
            cursor,
        }
    }
}

/// The cursors a read must reach before it starts (read-your-ACK). A cursor is reached when the last commit the scope may
/// read of the requested projects is at or past it (or when an authenticated [`OwnReceiptFence`] proves a rowless commit
/// of the caller's own scope; controller ruling R-26, `C05-11`). The raw commit count of the group never answers it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadFence {
    pub min: Vec<Cursor>,
    /// Serve what the view holds when a cursor is not reached in time, with the watermarks saying where it stands.
    pub allow_partial: bool,
    /// Optional authenticated own-receipt proof for satisfying a fence on a rowless commit (`C05-11`, R-26).
    pub own_receipt: Option<OwnReceiptFence>,
}

impl ReadFence {
    /// Attaches an authenticated [`OwnReceiptFence`] to this read fence (`C05-11`, R-26).
    pub fn with_own_receipt(mut self, receipt: OwnReceiptFence) -> ReadFence {
        self.own_receipt = Some(receipt);
        self
    }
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

impl ScanRequest {
    /// Attaches an authenticated [`OwnReceiptFence`] to this scan request's read fence (`C05-11`, R-26).
    pub fn with_own_receipt(mut self, receipt: OwnReceiptFence) -> ScanRequest {
        self.fence.own_receipt = Some(receipt);
        self
    }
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
pub(crate) struct PinCount(Arc<AtomicUsize>);

impl PinCount {
    pub(crate) fn new(counter: &Arc<AtomicUsize>) -> PinCount {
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

/// The pin of a scan, shared with the engine's reaper: an expired pin of an idle scan is retired from outside.
pub(crate) struct PinCell {
    slot: Mutex<Option<Pin>>,
    expired: AtomicBool,
}

impl Expire for PinCell {
    fn expire(&self, now: Mono, max: Duration) {
        if let Ok(mut held) = self.slot.try_lock()
            && held
                .as_ref()
                .is_some_and(|pin| now.since(pin.started) >= max)
        {
            *held = None;
            self.expired.store(true, Ordering::SeqCst);
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum State {
    Open,
    Done,
    Failed(Fault),
}

/// Verified own-receipt evidence for one group, bound to the file generation (`era`) it was
/// read from and its dedup deadline (`C05-11`, R-26).
#[derive(Clone, Copy, Debug)]
struct VerifiedOwnReceipt {
    group: Id,
    project: Id,
    index: u64,
    era: u64,
    dedup_until_ns: u64,
}

/// A scan: a pin on the applied views of the groups and the rows it selected.
pub struct Scan {
    id: u64,
    env: ReadEnv,
    binding: Binding,
    /// The projects the scope may read among those the request names.
    projects: Vec<Id>,
    /// What the scan selects, and the permissions of its reader (ruling R-28).
    query: Query,
    signal: Signal,
    watermarks: Vec<Cursor>,
    /// The deny sets the watermarks were made under.
    watermark_sets: Vec<Arc<DenySet>>,
    /// Verified own-receipt cursor if a rowless commit satisfied the scan's read fence (`C05-11`).
    verified_own: Option<VerifiedOwnReceipt>,
    cell: Arc<PinCell>,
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
    env.reap();
    // the slots, first: nothing of the engine is touched while a scan waits for its turn
    let slots = pool.acquire_with(ctx, &*env.clock, request.projects.len(), &mut || {
        env.reap();
    })?;
    let id = env.ids.fetch_add(1, Ordering::SeqCst);
    let binding = Binding::of(scope);
    let reader = Reader::new(scope);
    let wanted: BTreeSet<Id> = request.projects.iter().copied().collect();
    let projects: Vec<Id> = wanted
        .iter()
        .copied()
        .filter(|p| reader.may_read_any(*p, request.signal))
        .collect();
    let query = Query {
        org: binding.org,
        projects: projects.iter().copied().collect(),
        reader,
        signal: request.signal,
        time: Some((request.start_ns, request.end_ns)),
        selectors: request.selectors,
    };
    let mut scan = Scan {
        id,
        env: env.clone(),
        binding,
        projects,
        query,
        signal: request.signal,
        watermarks: Vec::new(),
        watermark_sets: Vec::new(),
        verified_own: None,
        cell: Arc::new(PinCell {
            slot: Mutex::new(None),
            expired: AtomicBool::new(false),
        }),
        buf: PageBuf::for_signal(request.signal),
        state: State::Open,
    };
    if scan.projects.is_empty() {
        // nothing the scope may read: no row, no count, no watermark, no pin
        drop(slots);
        scan.state = State::Done;
        return Ok(scan);
    }
    crate::handoff::check_visible(&env.deny_sets(), &scan.binding, &scan.projects)?;

    // Pre-screen any `own_receipt` against the caller's authenticated scope and requested
    // authorized projects BEFORE touching any group metadata (`C05-11`, R-26): a foreign org,
    // unauthorized project, or mismatched slot/group is never eligible and triggers no lookup.
    let eligible_own: Option<(OwnReceiptFence, crate::meta::ReceiptKey)> =
        request.fence.own_receipt.and_then(|own| {
            if own.org != scan.binding.org
                || !scan.projects.contains(&own.project)
                || crate::store::group_id(own.slot) != own.cursor.group
            {
                return None;
            }
            let req = crate::receipt::ReceiptRequest {
                project: own.project,
                source: own.source,
                producer: own.producer,
                slot: own.slot,
                batch: own.batch,
                original_hash: own.original_hash,
            };
            crate::receipt::identity_of(scan.binding.org, &req)
                .ok()
                .map(|key| (own, key))
        });

    // read-your-ACK: wait for the cursors the request names. A cursor is reached in the terms of the scope: when the last
    // commit the scope may read (of the projects it asked for, no deny hiding it) is at or past it, OR when the caller
    // holds an authenticated own receipt for a rowless commit of its own scope whose stored receipt verifies at or past
    // `min.index` (`C05-11`, R-26). The group's own commit count is never the answer, so that a fence at some other
    // project's commit, or beyond the group, is not told apart from any cursor the scope has not reached, and a scope
    // cannot probe how far a group has got. Readiness is only a reason to go on: it is judged again, with the
    // watermarks, on the snapshot of the delivery step that admits the pins themselves, so a deny or a publication in
    // between cannot admit a scan below its fence.
    let mut late = false;
    let (groups, candidates, started, count, marks, sets, verified_own) = loop {
        let mut verified_own: Option<VerifiedOwnReceipt> = None;
        for min in &request.fence.min {
            if late {
                break;
            }
            let Some(read) = env.groups.iter().find(|g| g.group == min.group) else {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Id)));
            };
            let mut checked_own_era: Option<u64> = None;
            loop {
                if env.closing.load(Ordering::SeqCst) {
                    return Err(Fault::from(Cause::Closing));
                }
                let view = read.cell.current();
                let deny_sets = env.deny_sets();
                let mut reached = visible_last(&view, &scan.query, &deny_sets)
                    .is_some_and(|last| last >= min.index);
                if !reached
                    && checked_own_era != Some(view.era)
                    && let Some((own, ref key)) = eligible_own
                    && own.cursor.group == min.group
                    && own.cursor.index >= min.index
                    && view.cut >= own.cursor.index
                {
                    read.source.gate()?;
                    match read.receipts.lookup_receipt(ctx, key) {
                        Ok((lookup_era, Some(stored))) => {
                            let now_wall = env.clock.now_wall().as_nanos();
                            if lookup_era == view.era
                                && stored.hash == *own.original_hash.as_bytes()
                                && stored.cursor == own.cursor
                                && stored.cursor.group == min.group
                                && stored.cursor.index >= min.index
                                && view.cut >= stored.cursor.index
                                && crate::receipt::is_live(stored.dedup_until_ns, now_wall)
                                && !deny_sets
                                    .iter()
                                    .any(|s| s.denies_project(scan.binding.org, own.project))
                            {
                                verified_own = Some(VerifiedOwnReceipt {
                                    group: min.group,
                                    project: own.project,
                                    index: stored.cursor.index,
                                    era: lookup_era,
                                    dedup_until_ns: stored.dedup_until_ns,
                                });
                                reached = true;
                            } else if lookup_era == view.era {
                                checked_own_era = Some(view.era);
                            }
                        }
                        Ok((lookup_era, None)) => {
                            if lookup_era == view.era {
                                checked_own_era = Some(view.era);
                            }
                        }
                        Err(fault) if fault.code() == Code::Cancelled => return Err(fault),
                        Err(fault) if fault.code() == Code::Timeout => {
                            if request.fence.allow_partial {
                                late = true;
                                break;
                            }
                            return Err(Fault::from(Cause::ReadBehind));
                        }
                        Err(fault) => return Err(fault),
                    }
                }
                if reached {
                    break;
                }
                read.source.gate()?;
                if let Err(fault) = ctx.check(&*env.clock) {
                    if fault.code() == Code::Cancelled {
                        return Err(fault);
                    }
                    if request.fence.allow_partial {
                        late = true;
                        break;
                    }
                    return Err(Fault::from(Cause::ReadBehind));
                }
                let _ = read.cell.wait_for(view.cut.saturating_add(1), POLL);
            }
        }
        env.hooks.fire(ReadSite::ScanFenceReady { scan: id });

        // the pin: every open group's view, as of now
        let started = env.clock.now_mono();
        let count = PinCount::new(&env.pins);
        let mut groups = Vec::with_capacity(env.groups.len());
        for (read_ix, read) in env.groups.iter().enumerate() {
            read.source.gate()?;
            groups.push(PinnedGroup {
                read_ix,
                view: read.cell.current(),
            });
        }
        let mut candidates = Vec::new();
        select(&groups, 0..groups.len(), &scan.query, None, &mut candidates)?;
        order(&mut candidates);
        // the watermarks are the progress of what the scope may read: the last entry of each group that holds a row of a
        // project the scope may read that no deny hides (or a verified own-receipt cursor for a rowless commit of the
        // scope), never the cursor of a group's other traffic; they and the fence's readiness are made inside the
        // delivery step, against the snapshot that validates them
        let (marks, sets, ready) = env.deliver(
            &scan.binding,
            &scan.projects,
            ReadSite::ScanAfterCheck { scan: id },
            &groups,
            &mut |sets| {
                let now_wall = env.clock.now_wall().as_nanos();
                let own_for = |g: &PinnedGroup| -> Option<u64> {
                    let v = verified_own?;
                    if v.group == g.view.group
                        && g.view.era == v.era
                        && g.view.cut >= v.index
                        && crate::receipt::is_live(v.dedup_until_ns, now_wall)
                        && !sets
                            .iter()
                            .any(|s| s.denies_project(scan.binding.org, v.project))
                    {
                        Some(v.index)
                    } else {
                        None
                    }
                };
                let last_of = |group: Id| {
                    groups
                        .iter()
                        .find(|g| g.view.group == group)
                        .and_then(|g| visible_last(&g.view, &scan.query, sets).max(own_for(g)))
                };
                let marks: Vec<Cursor> = groups
                    .iter()
                    .filter_map(|g| {
                        last_of(g.view.group).map(|last| Cursor {
                            group: g.view.group,
                            index: last,
                        })
                    })
                    .collect();
                let ready = request
                    .fence
                    .min
                    .iter()
                    .all(|min| last_of(min.group).is_some_and(|last| last >= min.index));
                Ok((marks, sets.to_vec(), ready))
            },
        )?;
        if ready || late {
            break (
                groups,
                candidates,
                started,
                count,
                marks,
                sets,
                verified_own,
            );
        }
        // not ready on the snapshot that admits the pins: the wait above judges it again (and ends with the context)
    };
    scan.watermarks = marks;
    scan.watermark_sets = sets;
    scan.verified_own = verified_own;
    *scan
        .cell
        .slot
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(Pin {
        groups,
        candidates,
        next: 0,
        started,
        bytes: 0,
        _slots: slots,
        _count: count,
    });
    let weak = Arc::downgrade(&scan.cell);
    env.registry
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(weak);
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

    /// The progress of what the scope may read, recomputed at every call against the current published deny sets and the
    /// scope's policy epoch, through the delivery path: for each group that holds a row of a selected project the scope
    /// may read that no deny hides, the last entry that holds one. A scan that still holds its pin recomputes it from the
    /// views it pinned, so a deny of the same policy epoch that hides the row it stood on moves it. A scan that let go of
    /// its pin keeps no evidence to recompute from: its last answer stands while no deny that touches the projects it
    /// read was published since, and is the retryable fault `stale` after one. Empty for a scope that holds no grant on
    /// any selected project; a project retired, or a policy epoch overtaken, since the scan began is the fault
    /// `forbidden`, and so is a scan that failed.
    pub fn watermarks(&self) -> Result<Vec<Cursor>, Fault> {
        if let State::Failed(fault) = self.state {
            return Err(fault);
        }
        if self.projects.is_empty() {
            return Ok(Vec::new());
        }
        let org = self.binding.org;
        let held = self
            .cell
            .slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.env.deliver(
            &self.binding,
            &self.projects,
            ReadSite::WatermarkAfterCheck { scan: self.id },
            held.as_ref().map_or(&[][..], |pin| &pin.groups[..]),
            &mut |sets| match held.as_ref() {
                Some(pin) => {
                    let now_wall = self.env.clock.now_wall().as_nanos();
                    Ok(pin
                        .groups
                        .iter()
                        .filter_map(|g| {
                            let own = self.verified_own.and_then(|v| {
                                (v.group == g.view.group
                                    && g.view.era == v.era
                                    && g.view.cut >= v.index
                                    && crate::receipt::is_live(v.dedup_until_ns, now_wall)
                                    && !sets.iter().any(|s| s.denies_project(org, v.project)))
                                .then_some(v.index)
                            });
                            visible_last(&g.view, &self.query, sets)
                                .max(own)
                                .map(|last| Cursor {
                                    group: g.view.group,
                                    index: last,
                                })
                        })
                        .collect())
                }
                None if self
                    .watermark_sets
                    .iter()
                    .zip(sets)
                    .all(|(then, now)| now.same_for(then, org, &self.query.projects)) =>
                {
                    Ok(self.watermarks.clone())
                }
                None => Err(Fault::from(Cause::ReadBehind)),
            },
        )
    }

    /// Whether the scan still holds its pin (it lets go at the end of the rows, on a fault, when it is retired as
    /// expired and when dropped).
    pub fn is_pinned(&self) -> bool {
        self.cell
            .slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    fn release(&mut self) {
        *self
            .cell
            .slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// The next page, `None` at the exhaustion of the rows. A page is never empty; a missing, corrupt or denied page,
    /// a pin past its budget and a retired project are typed faults, never the end of the rows. A fault other than the
    /// end of `ctx` is final for the scan, and so is a cancelled `ctx` (the pin and its slots go back at once).
    pub fn next_page(&mut self, ctx: &Ctx) -> Result<Option<Page<'_>>, Fault> {
        match self.state {
            State::Failed(fault) => return Err(fault),
            State::Done => return Ok(None),
            State::Open => {}
        }
        if let Err(fault) = ctx.check(&*self.env.clock) {
            if fault.code() == sp_model::Code::Cancelled {
                self.release();
                self.state = State::Failed(fault);
            }
            return Err(fault);
        }
        match self.advance(ctx) {
            Ok(true) => Ok(Some(self.buf.page())),
            Ok(false) => {
                self.release();
                self.state = State::Done;
                Ok(None)
            }
            // the deadline passed while the page was built: none of it was handed over, and the next call builds it again
            Err(fault) if fault.code() == sp_model::Code::Timeout => Err(fault),
            Err(fault) => {
                self.release();
                self.state = State::Failed(fault);
                Err(fault)
            }
        }
    }

    /// Builds the next non-empty page into the buffer; `false` when the rows are exhausted.
    fn advance(&mut self, ctx: &Ctx) -> Result<bool, Fault> {
        let Scan {
            id,
            env,
            binding,
            projects,
            signal,
            cell,
            buf,
            ..
        } = self;
        let mut held = cell.slot.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(pin) = held.as_mut() else {
            return if cell.expired.load(Ordering::SeqCst) {
                Err(expired())
            } else {
                Ok(false)
            };
        };
        let limits = &env.limits;
        if env.clock.now_mono().since(pin.started) >= limits.pin_max_age
            || pin.bytes >= limits.pin_max_bytes
        {
            return Err(expired());
        }
        loop {
            if pin.next >= pin.candidates.len() {
                return Ok(false);
            }
            let end = (pin.next + limits.page_rows.max(1)).min(pin.candidates.len());
            let before_bytes = pin.bytes;
            if let Err(fault) = fill(
                env,
                *id,
                &pin.groups,
                &pin.candidates[pin.next..end],
                buf,
                &mut pin.bytes,
            ) {
                pin.bytes = before_bytes;
                return Err(fault);
            }
            env.hooks.fire(ReadSite::BeforeHandoff { scan: *id });
            // a context that ended, or an engine that closed, while the page was being built: nothing of it is handed over
            // (row `O105-4`)
            if env.closing.load(Ordering::SeqCst) {
                pin.bytes = before_bytes;
                return Err(Fault::from(Cause::Closing));
            }
            if let Err(fault) = ctx.check(&*env.clock) {
                pin.bytes = before_bytes;
                return Err(fault);
            }
            // the handoff: one step over one snapshot of the published epochs (scope, epoch, deny, domain, retention)
            let (org, signal) = (binding.org, *signal);
            let (mask, lost) = env.deliver(
                binding,
                projects,
                ReadSite::ScanAfterCheck { scan: *id },
                &pin.groups,
                &mut |sets| Ok(buf.mask(sets, org, signal, env.clock.now_wall().as_nanos())),
            )?;
            // the budget is judged at the handoff too: a page built too slowly is not handed over
            if env.clock.now_mono().since(pin.started) >= limits.pin_max_age
                || pin.bytes > limits.pin_max_bytes
            {
                return Err(expired());
            }
            buf.apply_mask(&mask, lost);
            pin.next = end;
            if buf.len() > 0 {
                return Ok(true);
            }
        }
    }
}
