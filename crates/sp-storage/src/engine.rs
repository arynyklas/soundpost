//! The production driver of the single-voter storage engine (host-side: this file owns threads, queues and the clock,
//! which a core never does).
//!
//! The engine is 64 fixed groups, one per route slot ([`sp_model::RouteSlot`]), each a write domain of its own with
//! one logical owner. The owners ([`crate::group::GroupRt`]) run on a bounded set of event loops (a slot is always on
//! the same loop); the loops execute no I/O. The disk work goes to bounded pools:
//!
//! * the **WAL pool**: the actions of each group's WAL core (write, sync, frontier). The core keeps at most one in
//!   flight per group, so the pool holds at most one job per group;
//! * the **metadata pool**: one ordered logical worker per write domain (apply cohorts, cuts, receipt lookups), on a
//!   bounded set of threads whose number is independent of the WAL's (row `I-meta-12`);
//! * the **read pool**: reads by locator ([`crate::store::StoreSource`]), so a read never runs on an owner loop, and
//!   never waits for the disk mutex of its domain behind an `fsync` (ruling R-21).
//!
//! Every queue is bounded by count and by bytes: an append that would exceed the bound of operations in flight, or of
//! the bytes they hold, is refused at once with a retryable refusal, and so is a read or a lookup the queues cannot
//! take. An operation's reply is released by its owner in the step that checks its scope and the published deny epoch
//! ([`crate::group::GroupRt`]).

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use sp_auth::{EraseCapability, Permission, Scope};
use sp_durablefs::{CrashPoints, Domain, DomainDisk, DurableDisk, Member, PassProgress};
use sp_model::{
    Cause, Ctx, Cursor, Fault, Id, InvalidReason, NormalizedBatch, Outcome, ROUTE_SLOTS, Receipt,
    Refusal, RouteSlot,
};
use sp_sim::{Clock, Completion, CompletionId, DiskError, Mono, Wall};

use crate::apply::{EntryRef, Staged};
use crate::compact::{
    CompactionOutcome, CompactionPolicy, CompactionReport, SupersededSegment,
    build_compaction_off_owner, plan_compaction,
};
use crate::cut::CutReport;
use crate::deny::{DeletePredicate, DenyCursor, DenyEpoch, DenySet, fence_payload};
use crate::entry::{ErasureModePredicate, MAX_ENTRY, encode_batch_checked, encoded_batch_len};
use crate::erase::{ErasePredicate, EraseReport, Installed, SlotErasure};
use crate::erase_guard::EraseGuard;
use crate::group::{CutSchedule, Dispatch, GroupCore, GroupCoreConfig, GroupRt, OpMeta};
use crate::live::{Feed, SubscribeRequest};
use crate::pool::{OrderedPool, Pool};
use crate::pressure::{
    AdmissionDecision, PressureMeter, PressureRefusal, PressureStatus, PressureTracker,
};
use crate::receipt::{self, ReceiptRequest};
use crate::residual::{HeldReason, ResidualFile, ResidualReport};
use crate::scan::{
    GroupRead, Hooks, OwnReceiptFence, ReadEnv, ReadLimits, ReadSite, ReceiptLookup, Scan,
    ScanRequest,
};
use crate::segment::Segment;
use crate::slots::SlotPool;
use crate::store::{
    GroupStore, MetaSide, Opened, RetainedCutDone, Retired, SharedCrash, StoreConfig, StoreSource,
    root_fault,
};
#[cfg(feature = "testing")]
use crate::view::ViewHandle;
use crate::view::{RecordSource, ViewCell};
use crate::wal::core::{Action as WalAction, IoResult};
use crate::wal::{RetainPolicy, WalIo};
use crate::watchdog::DiskWatchdog;
pub use crate::watchdog::{
    DEFAULT_WATCHDOG_TIMEOUT, DiskOpKind, DomainName, NodeReadiness, OverdueOp, Readiness,
    UnreadyReason, WatchdogConfig, WatchdogOpId, WatchdogStatus,
};

/// How often a thread that waits on a reply, a lookup or a view looks at its context.
const POLL: Duration = Duration::from_millis(5);

/// The pauses between the repeats of the read-back of an erasure that committed, when it is refused for resources (no
/// descriptor left): the first, doubling up to the last.
const READ_BACK_PAUSE_FIRST: Duration = Duration::from_millis(1);
const READ_BACK_PAUSE_LAST: Duration = Duration::from_millis(64);

/// The owner's own retry of an erasure that published its generation and could not read it back (the descriptor table
/// stayed full until its caller's context ended, ruling R-39): the first attempt is this long after the engine saw the
/// erasure unfinished, and the pause between the attempts doubles up to the last, on the engine's clock. So once the
/// resource is back, the group's admission resumes at most [`ERASE_RESUME_LAST`] later, whether or not anyone calls
/// again; until then every write and cut of the group is refused with the retryable `overloaded` (its `Retry-After` is
/// the boundary's 1 to 3 seconds).
pub const ERASE_RESUME_FIRST: Duration = Duration::from_millis(100);
pub const ERASE_RESUME_LAST: Duration = Duration::from_secs(2);

/// How long after the engine opened (on its own monotonic clock) the first background verification pass starts: the
/// startup pass of rulings R-2 and R-23 does not compete with the first requests, nor with the open itself.
const VERIFY_START_DELAY: Duration = Duration::from_secs(30);

/// The bounds of the engine's threads and queues.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Event loops (slots are spread over them).
    pub loops: usize,
    pub wal_workers: usize,
    pub meta_workers: usize,
    pub read_workers: usize,
    /// Operations in flight (proposed, not yet released) and the payload bytes they hold.
    pub max_ops: usize,
    pub max_bytes: u64,
    /// Reads and lookups queued.
    pub max_reads: usize,
    /// The WAL segment size.
    pub segment_bytes: u64,
    /// Commands between cuts of a group (`u64::MAX`: never cut on its own). The first cut of slot `s` comes `s / 64` of
    /// the way earlier, so the cuts of the 64 groups are staggered.
    pub cut_commands: u64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            loops: 2,
            wal_workers: 4,
            meta_workers: 4,
            read_workers: 4,
            max_ops: 4096,
            max_bytes: 64 << 20,
            max_reads: 1024,
            segment_bytes: 64 << 20,
            cut_commands: 4096,
        }
    }
}

/// What a test sees of every reply (the process-kill witness): the receipt, on the caller's thread.
#[cfg(feature = "testing")]
pub type ReplyWitness = Arc<dyn Fn(&Receipt) + Send + Sync>;

/// Where the answer of a cut goes. It holds one of the bounded places for manual cut requests until the loop drops it
/// (answered, or the group is gone), so a stalled cut and repeated callers cannot grow the owner's table.
struct CutReply {
    tx: mpsc::Sender<Result<Option<CutReport>, Fault>>,
    _place: PendingCut,
}

impl CutReply {
    // the answer of one cut travels once, on a channel that holds one message: its size is no cost
    #[allow(clippy::result_large_err)]
    fn send(
        &self,
        answer: Result<Option<CutReport>, Fault>,
    ) -> Result<(), mpsc::SendError<Result<Option<CutReport>, Fault>>> {
        self.tx.send(answer)
    }
}

struct PendingCut(Arc<AtomicUsize>);

impl Drop for PendingCut {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Default interval between background disk-pressure samples on the engine clock (`plan2` Task 2.19).
pub const DEFAULT_PRESSURE_POLL: Duration = Duration::from_secs(1);

/// Disk-pressure metering configuration for [`Engine::open_with_pressure`] (`plan2` Task 2.19; PR-11).
pub struct PressureConfig {
    /// Disk-space meter (`sp_durablefs::LinuxPressureMeter` in production, `sp_sim::SimPressureMeter` in tests).
    pub meter: Option<Arc<dyn PressureMeter>>,
    /// Optional explicit reserved capacity in bytes (defaults to 5% of total filesystem capacity).
    pub reserve_bytes: Option<u64>,
    /// Minimum monotonic interval between automatic meter polls (`Duration::ZERO` samples on every check).
    pub poll_interval: Duration,
}

impl PressureConfig {
    /// No disk-pressure meter attached (legacy single-voter test default).
    pub fn none() -> PressureConfig {
        PressureConfig {
            meter: None,
            reserve_bytes: None,
            poll_interval: DEFAULT_PRESSURE_POLL,
        }
    }

    /// Configures a disk-pressure meter with default 5% reserve and 1 s poll interval.
    pub fn new(meter: Arc<dyn PressureMeter>) -> PressureConfig {
        PressureConfig {
            meter: Some(meter),
            reserve_bytes: None,
            poll_interval: DEFAULT_PRESSURE_POLL,
        }
    }
}

/// Default interval between independent background hung-disk watchdog polls (`D7.1-16`, R-31).
pub const DEFAULT_WATCHDOG_POLL: Duration = Duration::from_millis(50);

/// Hung-disk watchdog runtime configuration for [`Engine::open_with_watchdog`] (`D7.1-16`, R-31).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatchdogRuntimeConfig {
    /// Bound within which a disk write or sync must return before marking its domain hung.
    pub op_timeout: Duration,
    /// Monotonic interval between independent background watchdog polls (`Duration::ZERO` disables
    /// the background monitor thread so tests can drive [`Engine::poll_watchdog`] deterministically).
    pub poll_interval: Duration,
}

impl WatchdogRuntimeConfig {
    /// Creates a watchdog runtime configuration with explicit timeout and background poll interval.
    pub fn new(op_timeout: Duration, poll_interval: Duration) -> WatchdogRuntimeConfig {
        WatchdogRuntimeConfig {
            op_timeout,
            poll_interval,
        }
    }

    /// Creates a watchdog runtime configuration without a background monitor thread (`poll_interval == 0`).
    pub fn manual(op_timeout: Duration) -> WatchdogRuntimeConfig {
        WatchdogRuntimeConfig {
            op_timeout,
            poll_interval: Duration::ZERO,
        }
    }
}

impl Default for WatchdogRuntimeConfig {
    fn default() -> WatchdogRuntimeConfig {
        WatchdogRuntimeConfig {
            op_timeout: DEFAULT_WATCHDOG_TIMEOUT,
            poll_interval: DEFAULT_WATCHDOG_POLL,
        }
    }
}

/// What an engine is opened with.
pub struct EngineConfig<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    /// The directory (relative to the disk's root) of the groups' write domains: slot `s` lives in `<dir>/g<ss>`.
    pub dir: String,
    /// The disk of a slot's write domain (each domain owns its disk: the lifetime lock and the latch are the domain's).
    pub disks: Box<dyn FnMut(RouteSlot) -> X + Send>,
    pub clock: Arc<dyn Clock + Send + Sync>,
    /// The slots to open: production opens all 64.
    pub slots: Vec<RouteSlot>,
    pub limits: Limits,
    /// The life of this open (a completion of another is dropped).
    pub incarnation: u64,
    pub crash: SharedCrash,
    /// The bounds of the read side: the slot pools, the pin budget and the live lag limit.
    pub reads: ReadLimits,
    /// What decides, when the engine opens, whether a superseded file that a crash left behind may be removed (a legal
    /// hold, a backup being taken): see [`EraseGuard`]. Later reclamations take their guard from the call.
    pub erase_guard: Arc<dyn EraseGuard>,
    /// Called with every receipt on the caller's thread just before `append` returns it: the witness of the
    /// process-kill tests.
    #[cfg(feature = "testing")]
    pub on_reply: Option<ReplyWitness>,
}

impl<X: DurableDisk + Send + 'static> EngineConfig<X>
where
    X::File: Send + Sync + 'static,
{
    /// Constructs an [`EngineConfig`] without exposing feature-gated test hooks in struct literals.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        dir: String,
        disks: Box<dyn FnMut(RouteSlot) -> X + Send>,
        clock: Arc<dyn Clock + Send + Sync>,
        slots: Vec<RouteSlot>,
        limits: Limits,
        incarnation: u64,
        crash: SharedCrash,
        reads: ReadLimits,
        erase_guard: Arc<dyn EraseGuard>,
    ) -> Self {
        Self {
            dir,
            disks,
            clock,
            slots,
            limits,
            incarnation,
            crash,
            reads,
            erase_guard,
            #[cfg(feature = "testing")]
            on_reply: None,
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The paths a guard holds back, with the reasons it gave: what the residual report names as vetoed.
fn vetoes(held: &[ResidualFile]) -> BTreeMap<String, String> {
    let mut vetoed = BTreeMap::new();
    for file in held {
        for reason in &file.held {
            if let HeldReason::Guard(why) = reason {
                vetoed.insert(file.path.clone(), why.clone());
            }
        }
    }
    vetoed
}

/// The answer of one operation, handed from the owner's loop to the thread that waits for it.
struct Waiter {
    answer: Mutex<Option<Outcome<Receipt>>>,
    ready: Condvar,
    /// What the operation holds of the in-flight bounds.
    bytes: u64,
}

impl Waiter {
    fn fill(&self, outcome: Outcome<Receipt>) {
        *lock(&self.answer) = Some(outcome);
        self.ready.notify_all();
    }

    /// Waits for the answer, looking at `ctx` every [`POLL`]. `Err`: the context ended first.
    fn wait(&self, ctx: &Ctx, clock: &dyn Clock) -> Result<Outcome<Receipt>, Fault> {
        let mut answer = lock(&self.answer);
        loop {
            if let Some(outcome) = answer.take() {
                return Ok(outcome);
            }
            ctx.check(clock)?;
            answer = self
                .ready
                .wait_timeout(answer, POLL)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

/// What the loops are told.
enum LoopMsg {
    Propose {
        slot: usize,
        token: u64,
        meta: Option<OpMeta>,
        payload: Vec<u8>,
        waiter: Arc<Waiter>,
    },
    Wal {
        slot: usize,
        completion: Completion<IoResult>,
    },
    Applied {
        slot: usize,
        id: CompletionId,
        result: Result<Staged, Fault>,
    },
    Cut {
        slot: usize,
        result: Result<crate::store::CutResult, Fault>,
    },
    CutNow {
        slot: usize,
        reply: CutReply,
    },
    /// A PR-7 WAL-rotating retained-tail cut is requested on `slot` (the job is in `slot.retained_cut_req`):
    /// admission is paused until the group is quiet, then the WAL rotates and the new view is published.
    CutRetainedNow {
        slot: usize,
    },
    /// The retained-tail cut job finished (its outcome is in `slot.retained_cut_done`).
    CutRetainedDone {
        slot: usize,
    },
    /// An erasure is asked of the owner of this slot (the job is in the slot's `erasing`): admission is stopped, and the
    /// owner starts it when the group is quiet.
    Erase {
        slot: usize,
    },
    /// The erasure job of this slot finished (what it made is in the slot's `erased`).
    Erased {
        slot: usize,
    },
    /// The background retry asks the owner of this slot to finish an erasure that published its generation and was left
    /// unread (see [`ERASE_RESUME_FIRST`]): it starts when no erasure is running or asked.
    Resume {
        slot: usize,
    },
    /// A local compaction committed a new generation: atomically swap its segments into the slot's
    /// published [`View`] without changing `era` or pausing admission (`D7.3-10`).
    Compacted {
        slot: usize,
        era: u64,
        removed: BTreeSet<String>,
        added: Vec<Arc<Segment>>,
        ack: mpsc::SyncSender<()>,
    },
    Stop,
}

/// What an erasure asks of the owner of a slot, and where the answer goes.
struct EraseJob<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    predicate: ErasePredicate,
    /// The caller's context: asked at every stage of the erasure that can still be given up.
    ctx: Ctx,
    /// The caller gave up before the erasure started: it never starts.
    cancelled: Arc<AtomicBool>,
    reply: mpsc::Sender<Result<Done<X>, Fault>>,
}

/// What a finished erasure hands back to its caller: what it did, and the readers of the generation it replaced.
struct Done<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    erased: SlotErasure,
    /// The erasure finished is one an earlier call committed (see `MetaSide::erase`), not the one asked for.
    resumed: bool,
    retired: Retired<X>,
}

/// What the threads that are not the owner use of a group.
struct SlotShared<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    slot: RouteSlot,
    group: Id,
    loop_ix: usize,
    cell: Arc<ViewCell>,
    source: Arc<StoreSource<X>>,
    wal: Mutex<Option<WalIo<DomainDisk<X>, SharedCrash>>>,
    meta: Mutex<Option<MetaSide<X>>>,
    /// The deny set the owner publishes; read by every handoff.
    deny: Arc<DenyEpoch>,
    /// Held for its lifetime lock until the engine is closed.
    domain: Mutex<Option<Domain<X>>>,
    /// Admission is stopped: an erasure waits for the group to go quiet, or runs.
    paused: AtomicBool,
    /// The erasure the owner is to run.
    erasing: Mutex<Option<EraseJob<X>>>,
    /// What the erasure job made, for the owner to install.
    erased: Mutex<Option<Result<Installed<X>, Fault>>>,
    /// A pending PR-7 retained-tail cut request waiting for the slot to go quiet.
    retained_cut_req: Mutex<Option<(RetainPolicy, CutReply)>>,
    /// The result of a PR-7 retained-tail cut job, ready for the owner loop to install.
    retained_cut_done: Mutex<Option<Result<Option<RetainedCutDone<X>>, Fault>>>,
    /// An erasure published its generation and is not installed (its read-back was refused for resources): admission
    /// stays stopped, because this owner still serves the old files, until the owner's own retry (see
    /// [`ERASE_RESUME_FIRST`]) or the next erasure finishes it.
    unfinished: AtomicBool,
    /// The owner's background resume job is currently in flight on the metadata pool (`Engine::close` waits for it).
    resuming: AtomicBool,
    /// What erasures finished without a caller to report them (the owner's background retry, or a resumed erasure whose
    /// asking erasure then failed), until a call of the engine reports them.
    finished: Mutex<Vec<SlotErasure>>,
    /// The readers of the file generations erasures replaced, until their handles are closed.
    retired: Mutex<Vec<Retired<X>>>,
    /// Sealed segments replaced by local compaction, tracked by weak refs so active scans finish safely.
    compacted_superseded: Mutex<Vec<SupersededSegment>>,
    /// The files a guard vetoed at the last reclamation, with its reason.
    vetoed: Mutex<BTreeMap<String, String>>,
    /// The background verification passes that completed, and the fault of the one that found damage.
    passes: AtomicU64,
    verify_fault: Mutex<Option<Fault>>,
}

/// Host-side receipt lookup bridge for [`crate::scan::ReceiptLookup`] (`C05-11`, R-26): queries
/// one slot's metadata store on the bounded `meta_pool` without blocking any owner loop.
struct SlotReceiptLookup<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    slot: Arc<SlotShared<X>>,
    meta_pool: Arc<OrderedPool>,
    clock: Arc<dyn Clock + Send + Sync>,
    closing: Arc<AtomicBool>,
}

impl<X: DurableDisk + Send + 'static> ReceiptLookup for SlotReceiptLookup<X>
where
    X::File: Send + Sync + 'static,
{
    fn lookup_receipt(
        &self,
        ctx: &Ctx,
        key: &crate::meta::ReceiptKey,
    ) -> Result<(u64, Option<crate::meta::Receipt>), Fault> {
        if self.closing.load(Ordering::SeqCst) {
            return Err(refusal(Cause::Closing));
        }
        ctx.check(&*self.clock)?;
        let era = self.slot.source.era();
        let (tx, rx) = mpsc::sync_channel(1);
        let job_slot = self.slot.clone();
        let key = *key;
        self.meta_pool
            .submit(
                self.slot.slot.get(),
                128,
                Box::new(move || {
                    let found = match lock(&job_slot.meta).as_mut() {
                        Some(meta) => meta.lookup(&key),
                        None => Err(Fault::from(Cause::Closing)),
                    };
                    let _ = tx.send(found);
                }),
            )
            .map_err(|_| overloaded())?;
        let found = loop {
            match rx.recv_timeout(POLL) {
                Ok(found) => break found,
                Err(RecvTimeoutError::Timeout) => {
                    if self.closing.load(Ordering::SeqCst) {
                        return Err(refusal(Cause::Closing));
                    }
                    ctx.check(&*self.clock)?;
                }
                Err(RecvTimeoutError::Disconnected) => return Err(refusal(Cause::Closing)),
            }
        }?;
        if self.slot.source.era() != era {
            return Err(Fault::from(Cause::ReadBehind));
        }
        Ok((era, found))
    }
}

struct Counts {
    ops: usize,
    bytes: u64,
}

struct EnginePressure {
    tracker: PressureTracker,
    poll_interval: Duration,
    last_sampled: Mono,
    last_refusal: Option<PressureRefusal>,
}

/// The most recent cut reports retained in memory for [`Engine::cuts`] (bounded to avoid unbounded RSS growth).
const MAX_RETAINED_CUTS: usize = 4096;

fn record_cut(cuts: &mut VecDeque<(RouteSlot, CutReport)>, entry: (RouteSlot, CutReport)) {
    if cuts.len() >= MAX_RETAINED_CUTS {
        cuts.pop_front();
    }
    cuts.push_back(entry);
}

struct Shared<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    slots: Vec<Option<Arc<SlotShared<X>>>>,
    loops: Vec<mpsc::Sender<LoopMsg>>,
    wal_pool: Pool,
    meta_pool: Arc<OrderedPool>,
    read_pool: Arc<Pool>,
    clock: Arc<dyn Clock + Send + Sync>,
    crash: SharedCrash,
    read: ReadEnv,
    scan_slots: Arc<SlotPool>,
    live_slots: Arc<SlotPool>,
    limits: Limits,
    counts: Mutex<Counts>,
    idle: Condvar,
    next_token: AtomicU64,
    /// The life of this open of the engine (it names the operations of its denies).
    incarnation: u64,
    closing: Arc<AtomicBool>,
    cuts_pending: Arc<AtomicUsize>,
    cuts: Mutex<VecDeque<(RouteSlot, CutReport)>>,
    pressure: Mutex<Option<EnginePressure>>,
    watchdog: Mutex<DiskWatchdog>,
    watchdog_polls: AtomicU64,
    #[cfg(feature = "testing")]
    on_reply: Option<ReplyWitness>,
}

/// RAII guard for one in-flight disk operation tracked by the engine's [`DiskWatchdog`].
/// Completing (dropping) this guard clears ONLY its own [`WatchdogOpId`].
struct WatchdogGuard<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    shared: Arc<Shared<X>>,
    op_id: WatchdogOpId,
}

impl<X: DurableDisk + Send + 'static> Drop for WatchdogGuard<X>
where
    X::File: Send + Sync + 'static,
{
    fn drop(&mut self) {
        let now_ns = self.shared.clock.now_mono().as_nanos();
        lock(&self.shared.watchdog).complete_at(self.op_id, now_ns);
    }
}

fn wal_action_kind(action: &WalAction) -> DiskOpKind {
    match action {
        WalAction::Write { .. } | WalAction::WriteFrontier { .. } => DiskOpKind::Write,
        WalAction::Sync { .. } | WalAction::SyncFrontier { .. } | WalAction::Rotate { .. } => {
            DiskOpKind::Sync
        }
    }
}

impl<X: DurableDisk + Send + 'static> Shared<X>
where
    X::File: Send + Sync + 'static,
{
    fn begin_watchdog(self: &Arc<Self>, domain: DomainName, kind: DiskOpKind) -> WatchdogGuard<X> {
        let now_ns = self.clock.now_mono().as_nanos();
        let op_id = lock(&self.watchdog).begin(domain, kind, now_ns);
        WatchdogGuard {
            shared: self.clone(),
            op_id,
        }
    }

    fn slot(&self, slot: RouteSlot) -> Option<&Arc<SlotShared<X>>> {
        self.slots.get(usize::from(slot.get()))?.as_ref()
    }

    /// Takes room for one operation of `bytes` among the operations in flight, or refuses: with `closing` once the
    /// engine is closing, `overloaded` when the bounds are full. The closing check is made under the lock `close` waits
    /// under, so an operation is either counted before `close` looks (and `close` waits for its answer) or refused: none
    /// is accepted after `close` saw nothing in flight, to be sent to a loop that has stopped and never answered.
    fn reserve(&self, bytes: u64) -> Result<(), Cause> {
        let mut counts = lock(&self.counts);
        if self.closing.load(Ordering::SeqCst) {
            return Err(Cause::Closing);
        }
        if counts.ops >= self.limits.max_ops
            || counts.bytes.saturating_add(bytes) > self.limits.max_bytes
        {
            return Err(Cause::RetryableRefusal(Refusal::Overloaded));
        }
        counts.ops += 1;
        counts.bytes += bytes;
        Ok(())
    }

    fn release(&self, bytes: u64) {
        let mut counts = lock(&self.counts);
        counts.ops = counts.ops.saturating_sub(1);
        counts.bytes = counts.bytes.saturating_sub(bytes);
        if counts.ops == 0 {
            self.idle.notify_all();
        }
    }
}

/// The effects of one owner step in production: WAL actions and metadata jobs go to their pools, whose completions come
/// back to the loop as messages, and replies go to the threads that wait for them.
struct Effects<'a, X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    shared: &'a Arc<Shared<X>>,
    slot: Arc<SlotShared<X>>,
    waiters: &'a mut HashMap<u64, Arc<Waiter>>,
    ix: usize,
}

impl<X: DurableDisk + Send + 'static> Dispatch for Effects<'_, X>
where
    X::File: Send + Sync + 'static,
{
    fn wal(&mut self, action: WalAction) {
        let (slot, tx, ix) = (
            self.slot.clone(),
            self.shared.loops[self.slot.loop_ix].clone(),
            self.ix,
        );
        let guard = self
            .shared
            .begin_watchdog(DomainName::slot(slot.slot), wal_action_kind(&action));
        self.shared.wal_pool.submit_internal(Box::new(move || {
            let completion = {
                let _guard = guard;
                match lock(&slot.wal).as_mut() {
                    Some(wal) => wal.execute(&action).ok(),
                    None => None,
                }
                .unwrap_or(Completion {
                    id: action.id(),
                    result: Err(DiskError::Latched),
                })
            };
            let _ = tx.send(LoopMsg::Wal {
                slot: ix,
                completion,
            });
        }));
    }

    fn meta(&mut self, id: CompletionId, entries: Vec<EntryRef>) {
        let (slot, tx, ix) = (
            self.slot.clone(),
            self.shared.loops[self.slot.loop_ix].clone(),
            self.ix,
        );
        let guard = self
            .shared
            .begin_watchdog(DomainName::slot(slot.slot), DiskOpKind::Sync);
        self.shared.meta_pool.submit_internal(
            u16::try_from(ix).unwrap_or(u16::MAX),
            Box::new(move || {
                let result = {
                    let _guard = guard;
                    match lock(&slot.meta).as_mut() {
                        Some(meta) => meta.apply(&entries),
                        None => Err(Fault::from(Cause::Closing)),
                    }
                };
                let _ = tx.send(LoopMsg::Applied {
                    slot: ix,
                    id,
                    result,
                });
            }),
        );
    }

    fn cut(&mut self, limit: u64) {
        let (slot, tx, ix) = (
            self.slot.clone(),
            self.shared.loops[self.slot.loop_ix].clone(),
            self.ix,
        );
        let guard = self
            .shared
            .begin_watchdog(DomainName::slot(slot.slot), DiskOpKind::Sync);
        self.shared.meta_pool.submit_internal(
            u16::try_from(ix).unwrap_or(u16::MAX),
            Box::new(move || {
                let result = {
                    let _guard = guard;
                    match lock(&slot.meta).as_mut() {
                        Some(meta) => meta.cut_with_status(limit),
                        None => Err(Fault::from(Cause::Closing)),
                    }
                };
                let _ = tx.send(LoopMsg::Cut { slot: ix, result });
            }),
        );
    }

    fn reply(&mut self, token: u64, outcome: Outcome<Receipt>) {
        if let Some(waiter) = self.waiters.remove(&token) {
            self.shared.release(waiter.bytes);
            waiter.fill(outcome);
        }
    }

    fn point(&mut self, name: &'static str) {
        self.shared.crash.hit(name);
    }

    fn latch_domain(&mut self) {
        if let Some(domain) = lock(&self.slot.domain).as_ref() {
            domain
                .disk()
                .latch_domain("the owner of the group failed closed");
        }
    }
}

/// Submits one job of an erasure to the metadata pool (where the group's ordered logical worker is): `work` runs with
/// the metadata side and the WAL of the group locked, what it makes is what the owner installs when it gets
/// [`LoopMsg::Erased`], and whether an erasure stays published and unfinished is recorded for the owner.
fn submit_erase_job<X, W>(shared: &Arc<Shared<X>>, slot: &Arc<SlotShared<X>>, ix: usize, work: W)
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
    W: FnOnce(
            &SlotShared<X>,
            &mut MetaSide<X>,
            &mut WalIo<DomainDisk<X>, SharedCrash>,
        ) -> Result<Installed<X>, Fault>
        + Send
        + 'static,
{
    let (job_slot, tx) = (slot.clone(), shared.loops[slot.loop_ix].clone());
    let guard = shared.begin_watchdog(DomainName::slot(slot.slot), DiskOpKind::Sync);
    shared.meta_pool.submit_internal(
        u16::try_from(ix).unwrap_or(u16::MAX),
        Box::new(move || {
            let result = {
                let _guard = guard;
                (|| {
                    let mut meta = lock(&job_slot.meta);
                    let mut wal = lock(&job_slot.wal);
                    let (Some(meta), Some(wal)) = (meta.as_mut(), wal.as_mut()) else {
                        return Err(Fault::from(Cause::Closing));
                    };
                    let done = work(&job_slot, meta, wal);
                    job_slot
                        .unfinished
                        .store(meta.install_pending(), Ordering::SeqCst);
                    done
                })()
            };
            *lock(&job_slot.erased) = Some(result);
            let _ = tx.send(LoopMsg::Erased { slot: ix });
        }),
    );
}

/// Starts the erasure a quiet group was asked for: all its disk work is one job on the metadata pool, and its completion
/// comes back to the owner as [`LoopMsg::Erased`]. `false`: the caller gave up before it started, so nothing runs and
/// admission resumes.
fn start_erase<X: DurableDisk + Send + 'static>(
    shared: &Arc<Shared<X>>,
    slot: &Arc<SlotShared<X>>,
    rt: &GroupRt,
    ix: usize,
) -> bool
where
    X::File: Send + Sync + 'static,
{
    let asked = lock(&slot.erasing).as_ref().map(|job| {
        (
            job.cancelled.load(Ordering::SeqCst) || shared.closing.load(Ordering::SeqCst),
            job.predicate.clone(),
            job.ctx.clone(),
        )
    });
    let Some((false, predicate, ctx)) = asked else {
        drop(lock(&slot.erasing).take());
        slot.paused
            .store(slot.unfinished.load(Ordering::SeqCst), Ordering::SeqCst);
        return false;
    };
    let (hard_state, certified) = (rt.core().hard_state(), rt.core().persisted());
    let (clock, closing) = (shared.clock.clone(), shared.closing.clone());
    submit_erase_job(shared, slot, ix, move |job_slot, meta, wal| {
        let view = job_slot.cell.current();
        meta.erase(
            wal,
            &job_slot.source,
            &view.segments,
            hard_state,
            certified,
            &predicate,
            &|| {
                if closing.load(Ordering::SeqCst) {
                    Err(Fault::from(Cause::Closing))
                } else {
                    ctx.check(&*clock)
                }
            },
            // The read-back of a committed erasure that is refused for resources is repeated while the caller's
            // context lasts, after a pause that doubles (the core has no clock to wait on).
            &|attempt| {
                if closing.load(Ordering::SeqCst) {
                    return Err(Fault::from(Cause::Closing));
                }
                ctx.check(&*clock)?;
                std::thread::sleep(
                    READ_BACK_PAUSE_FIRST
                        .saturating_mul(1u32 << attempt.saturating_sub(1).min(6))
                        .min(READ_BACK_PAUSE_LAST),
                );
                Ok(())
            },
        )
    });
    true
}

/// Starts the owner's own finish of an erasure that published its generation and was left unread: one read-back, with
/// no caller to wait for and no pause (the background retry spaces the attempts). Its completion comes back as
/// [`LoopMsg::Erased`] like an erasure's.
fn start_resume<X: DurableDisk + Send + 'static>(
    shared: &Arc<Shared<X>>,
    slot: &Arc<SlotShared<X>>,
    ix: usize,
) where
    X::File: Send + Sync + 'static,
{
    slot.resuming.store(true, Ordering::SeqCst);
    submit_erase_job(shared, slot, ix, |job_slot, meta, wal| {
        meta.finish_pending(wal, &job_slot.source, &|_| Err(Fault::from(Cause::Closing)))
    });
}

/// Completes a background `start_resume` job. Unlike a caller's erasure, a retryable refusal from the 0-retry probe
/// must never fail a caller's `Engine::erase` that arrived while it was running; instead, the caller's erasure runs
/// next with its own `ctx`-bounded retry loop.
fn finish_resume<X: DurableDisk + Send + 'static>(
    slot: &Arc<SlotShared<X>>,
    rt: &mut GroupRt,
) -> bool
where
    X::File: Send + Sync + 'static,
{
    let outcome = lock(&slot.erased).take();
    let mut run_waiting_caller = false;
    match outcome {
        Some(Ok(Installed {
            proven,
            segments,
            era,
            retired,
            erased,
            ..
        })) => {
            rt.reinstall(&proven, segments, era);
            {
                let mut retired_list = lock(&slot.retired);
                retired_list.retain(|r| r.handles() > 0);
                if retired.handles() > 0 {
                    retired_list.push(retired);
                }
            }
            lock(&slot.finished).push(erased);
            run_waiting_caller = lock(&slot.erasing).is_some();
        }
        Some(Err(fault)) if fault.retryable() => {
            // The 0-retry probe saw transient resource pressure: let a waiting caller run its own bounded retries.
            run_waiting_caller = lock(&slot.erasing).is_some();
        }
        Some(Err(fault)) => {
            if let Some(job) = lock(&slot.erasing).take() {
                let _ = job.reply.send(Err(fault));
            }
        }
        None => {
            if let Some(job) = lock(&slot.erasing).take() {
                let _ = job.reply.send(Err(Fault::from(Cause::Untyped)));
            }
        }
    }
    slot.paused.store(
        slot.unfinished.load(Ordering::SeqCst) || run_waiting_caller,
        Ordering::SeqCst,
    );
    // Clear `resuming` ONLY after `rt.reinstall` and `slot.retired.push` have completed so neither `Engine::reclaim`
    // nor `Engine::close` can observe an installed generation before its retired reader leases are registered.
    slot.resuming.store(false, Ordering::SeqCst);
    run_waiting_caller
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ErasePhase {
    Waiting,
    Erasing,
    Resuming,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RetainedCutPhase {
    Waiting,
    Running,
}

fn start_retained_cut<X: DurableDisk + Send + 'static>(
    shared: &Arc<Shared<X>>,
    slot: &Arc<SlotShared<X>>,
    rt: &GroupRt,
    ix: usize,
) -> bool
where
    X::File: Send + Sync + 'static,
{
    let policy = lock(&slot.retained_cut_req).as_ref().map(|(p, _)| *p);
    let Some(policy) = policy else {
        slot.paused
            .store(slot.unfinished.load(Ordering::SeqCst), Ordering::SeqCst);
        return false;
    };
    if shared.closing.load(Ordering::SeqCst) {
        if let Some((_, reply)) = lock(&slot.retained_cut_req).take() {
            let _ = reply.send(Err(Fault::from(Cause::Closing)));
        }
        slot.paused
            .store(slot.unfinished.load(Ordering::SeqCst), Ordering::SeqCst);
        return false;
    }
    let limit = rt.core().published();
    let wal_core = rt.core().wal();
    let log_index = wal_core.log_index().clone();
    let summaries = wal_core.segment_summaries().to_vec();
    let unit = wal_core.unit();
    let hard_state = wal_core.certified_hard_state();
    let live_last_index = wal_core.certified_last_index();

    let (job_slot, tx) = (slot.clone(), shared.loops[slot.loop_ix].clone());
    let guard = shared.begin_watchdog(DomainName::slot(slot.slot), DiskOpKind::Sync);
    shared.meta_pool.submit_internal(
        u16::try_from(ix).unwrap_or(u16::MAX),
        Box::new(move || {
            let result = {
                let _guard = guard;
                (|| {
                    let mut meta = lock(&job_slot.meta);
                    let mut wal = lock(&job_slot.wal);
                    let (Some(meta), Some(wal)) = (meta.as_mut(), wal.as_mut()) else {
                        return Err(Fault::from(Cause::Closing));
                    };
                    meta.cut_retained_inner(
                        limit,
                        wal,
                        &job_slot.source,
                        policy,
                        &log_index,
                        &summaries,
                        unit,
                        hard_state,
                        live_last_index,
                    )
                })()
            };
            *lock(&job_slot.retained_cut_done) = Some(result);
            let _ = tx.send(LoopMsg::CutRetainedDone { slot: ix });
        }),
    );
    true
}

fn finish_retained_cut<X: DurableDisk + Send + 'static>(
    shared: &Arc<Shared<X>>,
    slot: &Arc<SlotShared<X>>,
    rt: &mut GroupRt,
) where
    X::File: Send + Sync + 'static,
{
    let outcome = lock(&slot.retained_cut_done).take();
    let req = lock(&slot.retained_cut_req).take();
    let answer = match outcome {
        Some(Ok(Some(RetainedCutDone {
            done,
            proven,
            clamped_index,
            retired,
        }))) => {
            rt.reinstall_retained(
                &proven,
                clamped_index,
                &done.segments,
                done.report.cut,
                done.report.wal_generation,
            );
            {
                let mut retired_list = lock(&slot.retired);
                retired_list.retain(|r| r.handles() > 0);
                if retired.handles() > 0 {
                    retired_list.push(retired);
                }
            }
            record_cut(&mut lock(&shared.cuts), (slot.slot, done.report.clone()));
            Ok(Some(done.report))
        }
        Some(Ok(None)) => Ok(None),
        Some(Err(fault)) => Err(fault),
        None => Err(Fault::from(Cause::Untyped)),
    };
    slot.paused
        .store(slot.unfinished.load(Ordering::SeqCst), Ordering::SeqCst);
    if let Some((_, reply)) = req {
        let _ = reply.send(answer);
    }
}

/// Takes over what an erasure job made: the owner is given the new WAL's proven state and the new segments and
/// publishes the new view, then admission resumes and the caller is answered. An erasure finished with no caller (the
/// owner's own retry) is kept for the next call of the engine to report, and its readers are tracked for the
/// reclamation.
fn finish_erase<X: DurableDisk + Send + 'static>(slot: &Arc<SlotShared<X>>, rt: &mut GroupRt)
where
    X::File: Send + Sync + 'static,
{
    let outcome = lock(&slot.erased).take();
    let job = lock(&slot.erasing).take();
    let answer = match outcome {
        Some(Ok(Installed {
            proven,
            segments,
            era,
            retired,
            resumed,
            erased,
        })) => {
            rt.reinstall(&proven, segments, era);
            Ok(Done {
                erased,
                retired,
                resumed,
            })
        }
        Some(Err(fault)) => Err(fault),
        None => Err(Fault::from(Cause::Untyped)),
    };
    // admission stays stopped while an erasure published its generation and is not installed (the owner's retry, or the
    // next erasure of the group, finishes it): the owner's runtime still serves the old files
    slot.paused
        .store(slot.unfinished.load(Ordering::SeqCst), Ordering::SeqCst);
    match job {
        Some(job) => {
            let _ = job.reply.send(answer);
        }
        None => {
            if let Ok(done) = answer {
                lock(&slot.retired).push(done.retired);
                lock(&slot.finished).push(done.erased);
            }
        }
    }
}

/// One event loop: the owners of its slots and the table of the operations they have in flight.
fn run_loop<X: DurableDisk + Send + 'static>(
    shared: Arc<Shared<X>>,
    rx: mpsc::Receiver<LoopMsg>,
    mut owners: HashMap<usize, GroupRt>,
) where
    X::File: Send + Sync + 'static,
{
    let mut waiters: HashMap<u64, Arc<Waiter>> = HashMap::new();
    let mut cut_waiters: HashMap<usize, Vec<CutReply>> = HashMap::new();
    // the slots whose erasure waits for the group to go quiet, runs for a caller, or runs a background resume
    let mut erase_state: HashMap<usize, ErasePhase> = HashMap::new();
    let mut retained_cut_state: HashMap<usize, RetainedCutPhase> = HashMap::new();
    while let Ok(message) = rx.recv() {
        let ix = match &message {
            LoopMsg::Propose { slot, .. }
            | LoopMsg::Wal { slot, .. }
            | LoopMsg::Applied { slot, .. }
            | LoopMsg::Cut { slot, .. }
            | LoopMsg::CutNow { slot, .. }
            | LoopMsg::CutRetainedNow { slot }
            | LoopMsg::CutRetainedDone { slot }
            | LoopMsg::Erase { slot }
            | LoopMsg::Erased { slot }
            | LoopMsg::Resume { slot }
            | LoopMsg::Compacted { slot, .. } => *slot,
            LoopMsg::Stop => break,
        };
        let (Some(rt), Some(slot)) = (
            owners.get_mut(&ix),
            shared.slots.get(ix).and_then(Option::as_ref).cloned(),
        ) else {
            continue;
        };
        match message {
            LoopMsg::Propose {
                token,
                meta,
                payload,
                waiter,
                ..
            } => {
                // admission is stopped while an erasure waits for the group to go quiet and while it runs
                if slot.paused.load(Ordering::SeqCst) {
                    shared.release(waiter.bytes);
                    waiter.fill(Outcome::not_committed(Cause::RetryableRefusal(
                        Refusal::Overloaded,
                    )));
                    continue;
                }
                waiters.insert(token, waiter);
                let mut fx = Effects {
                    shared: &shared,
                    slot,
                    waiters: &mut waiters,
                    ix,
                };
                match meta {
                    Some(meta) => rt.propose(&mut fx, token, meta, payload),
                    None => rt.propose_fence(&mut fx, token, payload),
                }
            }
            LoopMsg::Wal { completion, .. } => {
                let before = rt.core().persisted();
                let mut fx = Effects {
                    shared: &shared,
                    slot,
                    waiters: &mut waiters,
                    ix,
                };
                rt.on_wal(&mut fx, completion);
                let after = rt.core().persisted();
                if after > before && !rt.core().is_latched() {
                    rt.on_commit_advanced(&mut fx, 1, after);
                }
            }
            LoopMsg::Applied { id, result, .. } => {
                let mut fx = Effects {
                    shared: &shared,
                    slot,
                    waiters: &mut waiters,
                    ix,
                };
                rt.on_applied(&mut fx, id, result);
            }
            LoopMsg::Cut { result, .. } => {
                let (report, rt_result) = match result {
                    Ok(crate::store::CutResult::Done(Some(done))) => {
                        (Ok(Some(done.report.clone())), Ok(Some(done)))
                    }
                    Ok(crate::store::CutResult::Done(None)) => (Ok(None), Ok(None)),
                    // Pre-publish staged file read-back mismatch (O110-15): the staged files were discarded and the
                    // previous generation stays serving; report the fault to the caller without latching the group.
                    Ok(crate::store::CutResult::StagedMismatch(fault)) => (Err(fault), Ok(None)),
                    Err(e) => (Err(e), Err(e)),
                };
                let route = slot.slot;
                let mut fx = Effects {
                    shared: &shared,
                    slot,
                    waiters: &mut waiters,
                    ix,
                };
                // the view that holds the sealed segments is published before anyone is told of the cut: a reader that
                // starts at the answer pins it, never the view the cut replaced (an erasure answers in the same order)
                rt.on_cut(&mut fx, rt_result);
                shared.crash.hit("cut_view_published");
                if let Ok(Some(report)) = &report {
                    record_cut(&mut lock(&shared.cuts), (route, report.clone()));
                }
                for waiter in cut_waiters.remove(&ix).unwrap_or_default() {
                    let _ = waiter.send(report.clone());
                }
            }
            LoopMsg::CutNow { reply, .. } => {
                // an erasure stops admission and owns the group until it has installed the new files: a cut asked for
                // meanwhile would run on the old runtime and reach the reinstalled owner (retryable)
                if slot.paused.load(Ordering::SeqCst) {
                    let _ = reply.send(Err(Fault::from(Cause::RetryableRefusal(
                        Refusal::Overloaded,
                    ))));
                    continue;
                }
                if rt.cut_inflight() {
                    // the cut that is running is the one this caller gets the answer of
                    cut_waiters.entry(ix).or_default().push(reply);
                    continue;
                }
                let mut fx = Effects {
                    shared: &shared,
                    slot,
                    waiters: &mut waiters,
                    ix,
                };
                if rt.request_cut(&mut fx) {
                    cut_waiters.entry(ix).or_default().push(reply);
                } else {
                    let _ = reply.send(if rt.core().is_latched() {
                        Err(Fault::from(Cause::Latched))
                    } else {
                        Ok(None)
                    });
                }
            }
            LoopMsg::CutRetainedNow { .. } => {
                retained_cut_state
                    .entry(ix)
                    .or_insert(RetainedCutPhase::Waiting);
            }
            LoopMsg::CutRetainedDone { .. } => {
                retained_cut_state.remove(&ix);
                finish_retained_cut(&shared, &slot, rt);
            }
            LoopMsg::Erase { .. } => {
                // a retry of the owner's own that is running finishes first, then hands off to this caller
                erase_state.entry(ix).or_insert(ErasePhase::Waiting);
            }
            LoopMsg::Erased { .. } => match erase_state.remove(&ix) {
                Some(ErasePhase::Resuming) => {
                    if finish_resume(&slot, rt) {
                        erase_state.insert(ix, ErasePhase::Waiting);
                    }
                }
                _ => finish_erase(&slot, rt),
            },
            LoopMsg::Resume { .. } => {
                if slot.unfinished.load(Ordering::SeqCst)
                    && !erase_state.contains_key(&ix)
                    && lock(&slot.erasing).is_none()
                    && rt.is_quiet()
                {
                    // Set `resuming` BEFORE checking `closing` (paired with `Engine::close` setting `closing` BEFORE
                    // waiting on `resuming`) so `Engine::close` can never send `LoopMsg::Stop` while a resume is in
                    // flight.
                    slot.resuming.store(true, Ordering::SeqCst);
                    if shared.closing.load(Ordering::SeqCst) {
                        slot.resuming.store(false, Ordering::SeqCst);
                    } else {
                        start_resume(&shared, &slot, ix);
                        erase_state.insert(ix, ErasePhase::Resuming);
                    }
                }
            }
            LoopMsg::Compacted {
                era,
                removed,
                added,
                ack,
                ..
            } => {
                rt.on_compact(era, &removed, &added);
                shared.crash.hit("compact_view_published");
                let _ = ack.send(());
            }
            LoopMsg::Stop => break,
        }
        // an erasure that waits starts as soon as the group is quiet
        if erase_state.get(&ix) == Some(&ErasePhase::Waiting)
            && let (Some(rt), Some(slot)) = (
                owners.get(&ix),
                shared.slots.get(ix).and_then(Option::as_ref),
            )
            && rt.is_quiet()
        {
            if start_erase(&shared, slot, rt, ix) {
                erase_state.insert(ix, ErasePhase::Erasing);
            } else {
                erase_state.remove(&ix);
            }
        }
        // a retained-tail cut that waits starts as soon as the group is quiet
        if retained_cut_state.get(&ix) == Some(&RetainedCutPhase::Waiting)
            && let (Some(rt), Some(slot)) = (
                owners.get(&ix),
                shared.slots.get(ix).and_then(Option::as_ref),
            )
            && rt.is_quiet()
        {
            if start_retained_cut(&shared, slot, rt, ix) {
                retained_cut_state.insert(ix, RetainedCutPhase::Running);
            } else {
                retained_cut_state.remove(&ix);
            }
        }
    }
    for (_, waiter) in waiters {
        waiter.fill(Outcome::ambiguous(Cause::Closing));
    }
}

/// The engine.
pub struct Engine<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    shared: Arc<Shared<X>>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    /// One erasure at a time.
    erase_serial: Mutex<()>,
}

fn refusal(cause: Cause) -> Fault {
    Fault::from(cause)
}

fn overloaded() -> Fault {
    refusal(Cause::RetryableRefusal(Refusal::Overloaded))
}

/// What a context that ended says: cancelled, or past its deadline.
fn ctx_cause(fault: &Fault) -> Cause {
    match fault.code() {
        sp_model::Code::Cancelled => Cause::Cancelled,
        _ => Cause::DeadlineExceeded,
    }
}

/// The cause a fault of a group's answer stands for, for the answer of an operation across groups.
fn cause_of(fault: &Fault) -> Cause {
    if fault.latched() {
        return Cause::Latched;
    }
    match (fault.code(), fault.detail()) {
        (sp_model::Code::Cancelled, _) => Cause::Cancelled,
        (sp_model::Code::Timeout, _) => Cause::DeadlineExceeded,
        (sp_model::Code::Forbidden, _) => Cause::Forbidden,
        (sp_model::Code::Unavailable, "closing") => Cause::Closing,
        (sp_model::Code::Unavailable, "overloaded") => Cause::RetryableRefusal(Refusal::Overloaded),
        _ => Cause::Untyped,
    }
}

/// The files of a write domain a group holds open besides its read handles: the WAL segment, the frontier, the metadata
/// database and its lock, the domain lock and identity, a generation being staged.
const DOMAIN_FILES: u64 = 8;

/// What the rest of the process needs (sockets, pools, standard streams, the host's own files).
const PROCESS_HEADROOM: u64 = 512;

/// The most file descriptors an engine over `groups` groups may hold (ruling R-34): per group the sealed-segment handles,
/// the WAL read handles and the files of its write domain, plus the headroom of the process. The limit of the process
/// must be at least this; `Engine::open` raises the soft limit up to the ceiling (when the hard limit allows) or refuses.
pub fn descriptor_ceiling(groups: usize) -> u64 {
    groups as u64
        * (crate::store::MAX_OPEN_HANDLES as u64
            + crate::wal::MAX_OPEN_READERS as u64
            + DOMAIN_FILES)
        + PROCESS_HEADROOM
}

impl<X: DurableDisk + Send + 'static> Engine<X>
where
    X::File: Send + Sync + 'static,
{
    /// Opens every configured group (creating or recovering each) and starts the loops and pools. The engine is not
    /// returned until every group's applied cut has reached its certified commit point and the superseded files that
    /// an interrupted erasure left behind are reclaimed (under [`EngineConfig::erase_guard`]).
    pub fn open(config: EngineConfig<X>) -> Result<Arc<Engine<X>>, Fault> {
        Self::open_with_pressure_and_watchdog(
            config,
            PressureConfig::none(),
            WatchdogRuntimeConfig::default(),
        )
    }

    /// Opens the engine with PR-11 disk-pressure metering and reserved capacity tracking (`plan2` Task 2.19).
    /// When `pressure.meter` is `Some`, an initial sample is taken before returning so a failing meter marks
    /// the node unready immediately and never starts from a false safe reading.
    pub fn open_with_pressure(
        config: EngineConfig<X>,
        pressure: PressureConfig,
    ) -> Result<Arc<Engine<X>>, Fault> {
        Self::open_with_pressure_and_watchdog(config, pressure, WatchdogRuntimeConfig::default())
    }

    /// Opens the engine with an explicit hung-disk watchdog configuration (`plan2` Task 2.22; `D7.1-16`, R-31).
    pub fn open_with_watchdog(
        config: EngineConfig<X>,
        watchdog: WatchdogRuntimeConfig,
    ) -> Result<Arc<Engine<X>>, Fault> {
        Self::open_with_pressure_and_watchdog(config, PressureConfig::none(), watchdog)
    }

    /// Opens the engine with both PR-11 disk-pressure metering and an explicit hung-disk watchdog
    /// configuration (`plan2` Tasks 2.19 and 2.22).
    pub fn open_with_pressure_and_watchdog(
        config: EngineConfig<X>,
        pressure: PressureConfig,
        watchdog: WatchdogRuntimeConfig,
    ) -> Result<Arc<Engine<X>>, Fault> {
        let EngineConfig {
            dir,
            mut disks,
            clock,
            slots,
            limits,
            incarnation,
            crash,
            reads,
            erase_guard,
            #[cfg(feature = "testing")]
            on_reply,
        } = config;
        // ruling R-34: the descriptors this store may need are known; the soft limit is raised up to them, or the
        // open is refused (`unsupported`; the numbers are `sp_durablefs::NofileError`, see `descriptor_ceiling`)
        if let Some(first) = slots.first().copied() {
            (disks)(first)
                .require_descriptors(descriptor_ceiling(slots.len()))
                .map_err(|_| Fault::from(Cause::Unsupported))?;
        }
        let loops = limits.loops.max(1);
        let read_pool = Arc::new(Pool::new(
            "sp-read",
            limits.read_workers,
            limits.max_reads,
            (limits.max_reads as u64).saturating_mul(64 * 1024),
        ));
        // open every group: the owners are collected per loop, the rest is shared
        let mut shared_slots: Vec<Option<Arc<SlotShared<X>>>> =
            (0..ROUTE_SLOTS).map(|_| None).collect();
        let mut owners: Vec<HashMap<usize, GroupRt>> = (0..loops).map(|_| HashMap::new()).collect();
        for slot in slots {
            let ix = usize::from(slot.get());
            if shared_slots.get(ix).is_none_or(Option::is_some) {
                return Err(refusal(Cause::Invalid(InvalidReason::Route)));
            }
            let path = format!("{dir}/g{ix:02}");
            let domain = Domain::open((disks)(slot), &path).map_err(root_fault)?;
            let group = crate::store::group_id(slot);
            let store_config = StoreConfig {
                slot,
                group,
                incarnation,
                segment_bytes: limits.segment_bytes,
                domain: path,
            };
            let Opened {
                wal,
                mut meta,
                proven,
                log_index,
                segment_summaries,
                source,
                view,
                applied,
                report,
                serving,
                deny: opened_deny,
                ..
            } = GroupStore::open(
                domain.disk(),
                &store_config,
                crash.clone(),
                Some(read_pool.clone()),
            )?;
            // a crash between the root's commit and the reclamation of an erasure left the superseded files behind: they go
            // before the group serves, under the guard of the configuration (no read holds a lease yet)
            let reclaimed = meta.reclaim(slot, &BTreeSet::new(), &*erase_guard)?;
            let cell = Arc::new(ViewCell::new(view.clone()));
            // the fences the log holds are published before the group serves: a restart never opens intake without them
            let deny = Arc::new(DenyEpoch::new());
            deny.publish(opened_deny);
            let core = GroupCore::with_wal_state(
                GroupCoreConfig {
                    group,
                    incarnation,
                    segment_bytes: limits.segment_bytes,
                },
                &proven,
                log_index,
                segment_summaries,
                applied,
            );
            let schedule = CutSchedule::staggered(slot, report.sealed_cut, limits.cut_commands);
            let rt = GroupRt::new(
                core,
                cell.clone(),
                view.window.clone(),
                view.segments.clone(),
                deny.clone(),
                serving,
                schedule,
            );
            let loop_ix = ix % loops;
            owners[loop_ix].insert(ix, rt);
            shared_slots[ix] = Some(Arc::new(SlotShared {
                slot,
                group,
                loop_ix,
                cell,
                source,
                wal: Mutex::new(Some(wal)),
                meta: Mutex::new(Some(meta)),
                deny,
                domain: Mutex::new(Some(domain)),
                paused: AtomicBool::new(false),
                erasing: Mutex::new(None),
                erased: Mutex::new(None),
                retained_cut_req: Mutex::new(None),
                retained_cut_done: Mutex::new(None),
                unfinished: AtomicBool::new(false),
                resuming: AtomicBool::new(false),
                finished: Mutex::new(Vec::new()),
                retired: Mutex::new(Vec::new()),
                compacted_superseded: Mutex::new(Vec::new()),
                vetoed: Mutex::new(vetoes(&reclaimed.held)),
                passes: AtomicU64::new(0),
                verify_fault: Mutex::new(None),
            }));
        }

        let mut senders = Vec::with_capacity(loops);
        let mut receivers = Vec::with_capacity(loops);
        for _ in 0..loops {
            let (tx, rx) = mpsc::channel();
            senders.push(tx);
            receivers.push(rx);
        }
        let closing = Arc::new(AtomicBool::new(false));
        let meta_pool = Arc::new(OrderedPool::new(
            "sp-meta",
            limits.meta_workers,
            limits.max_reads.max(16),
            (limits.max_reads as u64).saturating_mul(64 * 1024),
        ));
        let groups: Vec<GroupRead> = shared_slots
            .iter()
            .flatten()
            .map(|s| GroupRead {
                group: s.group,
                cell: s.cell.clone(),
                source: s.source.clone() as Arc<dyn RecordSource>,
                deny: s.deny.clone(),
                receipts: Arc::new(SlotReceiptLookup {
                    slot: s.clone(),
                    meta_pool: meta_pool.clone(),
                    clock: clock.clone(),
                    closing: closing.clone(),
                }) as Arc<dyn ReceiptLookup>,
            })
            .collect();
        let epochs: Vec<Arc<DenyEpoch>> = groups.iter().map(|g| g.deny.clone()).collect();
        let read = ReadEnv {
            clock: clock.clone(),
            closing: closing.clone(),
            limits: reads,
            groups: Arc::new(groups),
            epochs: Arc::new(epochs),
            hooks: Arc::new(Hooks::default()),
            pins: Arc::new(AtomicUsize::new(0)),
            ids: Arc::new(AtomicU64::new(1)),
            registry: Arc::new(Mutex::new(Vec::new())),
        };
        let initial_pressure = pressure.meter.map(|meter| {
            let mut tracker = match pressure.reserve_bytes {
                Some(bytes) => PressureTracker::with_reserve_bytes(meter, bytes),
                None => PressureTracker::new(meter),
            };
            tracker.sample();
            EnginePressure {
                tracker,
                poll_interval: pressure.poll_interval,
                last_sampled: clock.now_mono(),
                last_refusal: None,
            }
        });
        let has_pressure_meter = initial_pressure.is_some();
        let shared = Arc::new(Shared {
            slots: shared_slots,
            loops: senders,
            wal_pool: Pool::new(
                "sp-wal",
                limits.wal_workers,
                ROUTE_SLOTS as usize * 2,
                u64::MAX,
            ),
            meta_pool,
            read_pool,
            clock,
            crash,
            read,
            scan_slots: SlotPool::new(reads.scan_slots),
            live_slots: SlotPool::new(reads.live_slots),
            limits,
            counts: Mutex::new(Counts { ops: 0, bytes: 0 }),
            idle: Condvar::new(),
            next_token: AtomicU64::new(1),
            incarnation,
            closing,
            cuts_pending: Arc::new(AtomicUsize::new(0)),
            cuts: Mutex::new(VecDeque::new()),
            pressure: Mutex::new(initial_pressure),
            watchdog: Mutex::new(DiskWatchdog::new(WatchdogConfig::new(watchdog.op_timeout))),
            watchdog_polls: AtomicU64::new(0),
            #[cfg(feature = "testing")]
            on_reply,
        });
        let mut threads = Vec::with_capacity(loops);
        for (n, (rx, owned)) in receivers.into_iter().zip(owners).enumerate() {
            let shared = shared.clone();
            threads.push(
                std::thread::Builder::new()
                    .name(format!("sp-loop-{n}"))
                    .spawn(move || {
                        if catch_unwind(AssertUnwindSafe(|| run_loop(shared, rx, owned))).is_err() {
                            eprintln!("a storage event loop panicked: stopping the process");
                            std::process::abort();
                        }
                    })
                    .map_err(|_| Fault::from(Cause::Untyped))?,
            );
        }
        // the reaper: a pin (a scan's, a feed's staging) older than the budget is retired on the engine's own clock, so
        // an idle holder cannot keep a view, rows and slots by never calling again
        let read = shared.read.clone();
        threads.push(
            std::thread::Builder::new()
                .name("sp-reaper".to_owned())
                .spawn(move || {
                    while !read.closing.load(Ordering::SeqCst) {
                        read.reap();
                        std::thread::sleep(POLL);
                    }
                })
                .map_err(|_| Fault::from(Cause::Untyped))?,
        );
        // the verification passes (rulings R-2 and R-23): every sealed file is read again at every startup and at least
        // daily, one file of one group per step, never while that group's metadata worker holds its store. The first
        // pass starts [`VERIFY_START_DELAY`] after the engine opened, on its own clock.
        let born = shared.clock.now_mono();
        let verify = shared.clone();
        threads.push(
            std::thread::Builder::new()
                .name("sp-verify".to_owned())
                .spawn(move || {
                    // `born` was read by `open`: a thread that is scheduled late (a loaded host) must not start its
                    // delay after the clock has already moved
                    while !verify.closing.load(Ordering::SeqCst) {
                        if verify.clock.now_mono().since(born) >= VERIFY_START_DELAY {
                            let now_ms = verify.clock.now_wall().as_nanos() / 1_000_000;
                            for slot in verify.slots.iter().flatten() {
                                if lock(&slot.verify_fault).is_some()
                                    || RecordSource::gate(&*slot.source).is_err()
                                {
                                    continue;
                                }
                                let Ok(mut meta) = slot.meta.try_lock() else {
                                    continue;
                                };
                                let Some(meta) = meta.as_mut() else {
                                    continue;
                                };
                                match meta.verify_step(now_ms) {
                                    Ok(Some(PassProgress::Complete)) => {
                                        slot.passes.fetch_add(1, Ordering::SeqCst);
                                    }
                                    Ok(_) => {}
                                    // a refusal for resources (no descriptor left) found no damage: the next step
                                    // starts the pass again
                                    Err(fault) if fault.retryable() => {}
                                    Err(fault) => *lock(&slot.verify_fault) = Some(fault),
                                }
                            }
                        }
                        std::thread::sleep(POLL);
                    }
                })
                .map_err(|_| Fault::from(Cause::Untyped))?,
        );
        // the resumer: an erasure that published its generation and could not read it back is finished by the owner
        // itself, so a caller that gave up cannot leave the group stopped (ruling R-39): while a slot is unfinished
        // the loop is asked to retry, after a pause that doubles from the first to the last, on the engine's clock
        let resume = shared.clone();
        threads.push(
            std::thread::Builder::new()
                .name("sp-resume".to_owned())
                .spawn(move || {
                    let mut plans: HashMap<usize, (Mono, u32)> = HashMap::new();
                    while !resume.closing.load(Ordering::SeqCst) {
                        let now = resume.clock.now_mono();
                        for (ix, slot) in resume.slots.iter().enumerate() {
                            let Some(slot) = slot else { continue };
                            if !slot.unfinished.load(Ordering::SeqCst) {
                                plans.remove(&ix);
                                continue;
                            }
                            let (due, attempts) =
                                plans.entry(ix).or_insert((now.plus(ERASE_RESUME_FIRST), 0));
                            if now >= *due {
                                *attempts += 1;
                                *due = now.plus(
                                    ERASE_RESUME_FIRST
                                        .saturating_mul(1u32 << (*attempts).min(8))
                                        .min(ERASE_RESUME_LAST),
                                );
                                let _ =
                                    resume.loops[slot.loop_ix].send(LoopMsg::Resume { slot: ix });
                            }
                        }
                        std::thread::sleep(POLL);
                    }
                })
                .map_err(|_| Fault::from(Cause::Untyped))?,
        );
        if has_pressure_meter && pressure.poll_interval > Duration::ZERO {
            let pressure_shared = shared.clone();
            threads.push(
                std::thread::Builder::new()
                    .name("sp-pressure".to_owned())
                    .spawn(move || {
                        while !pressure_shared.closing.load(Ordering::SeqCst) {
                            let now = pressure_shared.clock.now_mono();
                            if let Some(state) = lock(&pressure_shared.pressure).as_mut()
                                && now.since(state.last_sampled) >= state.poll_interval
                            {
                                state.tracker.sample();
                                state.last_sampled = now;
                            }
                            std::thread::sleep(POLL);
                        }
                    })
                    .map_err(|_| Fault::from(Cause::Untyped))?,
            );
        }
        // Dedicated hung-disk watchdog monitor thread (`D7.1-16`, R-31): runs completely
        // independently of `wal_pool`, `meta_pool`, `read_pool`, and owner event loops so an
        // exhausted or blocked worker pool never prevents the watchdog from detecting an overdue
        // write or sync. Disabled when `poll_interval == Duration::ZERO` for manual/sim control.
        if watchdog.poll_interval > Duration::ZERO {
            let wd_shared = shared.clone();
            let wd_interval = watchdog.poll_interval;
            let sleep_step = wd_interval.clamp(Duration::from_millis(1), POLL);
            let mut last_polled = wd_shared.clock.now_mono();
            threads.push(
                std::thread::Builder::new()
                    .name("sp-watchdog".to_owned())
                    .spawn(move || {
                        while !wd_shared.closing.load(Ordering::SeqCst) {
                            let now = wd_shared.clock.now_mono();
                            if now.since(last_polled) >= wd_interval {
                                let _ = lock(&wd_shared.watchdog).poll(now.as_nanos());
                                wd_shared.watchdog_polls.fetch_add(1, Ordering::SeqCst);
                                last_polled = now;
                            }
                            std::thread::sleep(sleep_step);
                        }
                    })
                    .map_err(|_| Fault::from(Cause::Untyped))?,
            );
        }
        Ok(Arc::new(Engine {
            shared,
            threads: Mutex::new(threads),
            erase_serial: Mutex::new(()),
        }))
    }

    /// The group identity of a slot (the group of the cursors it issues).
    pub fn group_of(slot: RouteSlot) -> Id {
        crate::store::group_id(slot)
    }

    /// The deny set a slot's owner has published (`None`: the slot is not open).
    pub fn deny_set(&self, slot: RouteSlot) -> Option<Arc<DenySet>> {
        Some(self.shared.slot(slot)?.deny.snapshot())
    }

    /// The scan slot pool.
    pub fn scan_slots(&self) -> &Arc<SlotPool> {
        &self.shared.scan_slots
    }

    /// The live-subscription slot pool.
    pub fn live_slots(&self) -> &Arc<SlotPool> {
        &self.shared.live_slots
    }

    /// The file handles of WAL segments `slot`'s reads have open (`None`: the slot is not open).
    pub fn open_wal_handles(&self, slot: RouteSlot) -> Option<usize> {
        Some(self.shared.slot(slot)?.source.open_wal_handles())
    }

    /// The file handles of sealed segments `slot` has open (`None`: the slot is not open); never more than
    /// [`crate::store::MAX_OPEN_HANDLES`].
    pub fn open_file_handles(&self, slot: RouteSlot) -> Option<usize> {
        Some(self.shared.slot(slot)?.source.open_handles())
    }

    /// Closes the idle file handles of `slot`'s sealed segments, waiting (as long as `ctx` allows) for the leases that
    /// still hold one: what reclamation of superseded files waits for.
    pub fn drain_file_handles(&self, ctx: &Ctx, slot: RouteSlot) -> Result<(), Fault> {
        let Some(group) = self.shared.slot(slot) else {
            return Err(refusal(Cause::Invalid(InvalidReason::Route)));
        };
        group.source.drain_handles(ctx, &*self.shared.clock)
    }

    /// The scans that hold a pin on the applied views right now.
    pub fn open_pins(&self) -> usize {
        self.shared.read.pins.load(Ordering::SeqCst)
    }

    /// Sets the hook the reads call at their [`crate::scan::ReadSite`]s (feature `testing`).
    #[cfg(feature = "testing")]
    pub fn set_read_hook(&self, hook: Option<crate::scan::ReadHook>) {
        self.shared.read.hooks.set(hook);
    }

    /// Commits a deny fence in every open group and publishes its epoch before it reports success (design section 12;
    /// row `D12-13`).
    ///
    /// The fence is an entry of each group's own log: the owner of the group orders it with the writes, it is durable
    /// in the WAL, applied (the metadata store holds the fence) and its epoch published by the owner in the step that
    /// learns of the commit, before the fence is released. The answer is `Applied` only when every open group
    /// released its fence: a group that cannot commit its fence (latched, closing, out of room) makes the whole deny
    /// not done (`Ambiguous` when some fence may have committed, `NotCommitted` when none was proposed), never a silent
    /// skip. The same deny asked again is idempotent.
    pub fn deny(
        &self,
        ctx: &Ctx,
        cap: &EraseCapability,
        predicates: &[DeletePredicate],
    ) -> Outcome<DenyCursor> {
        let shared = &self.shared;
        if shared.closing.load(Ordering::SeqCst) {
            return Outcome::not_committed(Cause::Closing);
        }
        if let Err(fault) = ctx.check(&*shared.clock) {
            return Outcome::not_committed(ctx_cause(&fault));
        }
        // the operation: this life of the engine and a number of it, so two denies never share one
        let token = shared.next_token.fetch_add(1, Ordering::SeqCst);
        let mut operation = [0u8; 16];
        operation[..8].copy_from_slice(&shared.incarnation.to_be_bytes());
        operation[8..].copy_from_slice(&token.to_be_bytes());
        let Ok(operation) = Id::from_bytes(operation) else {
            return Outcome::not_committed(Cause::Untyped);
        };
        let payload = match fence_payload(cap, operation, predicates) {
            Ok(payload) => payload,
            Err(fault) => {
                return Outcome::not_committed(if fault.code() == sp_model::Code::TooLarge {
                    Cause::TooLarge
                } else {
                    Cause::Invalid(InvalidReason::Batch)
                });
            }
        };
        // one fence for each open group, all proposed before any is awaited
        let bytes = payload.len() as u64;
        // Control deletion fences use reserved capacity (`D12-15`): they continue under 80/90/95%
        // disk pressure until the reserved capacity cannot fit the fence payloads.
        let open_slots = shared.slots.iter().flatten().count() as u64;
        let total_fence_bytes = bytes.saturating_mul(open_slots);
        if let Some(state) = lock(&shared.pressure).as_mut() {
            let now = shared.clock.now_mono();
            if now.since(state.last_sampled) >= state.poll_interval {
                state.tracker.sample();
                state.last_sampled = now;
            }
            if let AdmissionDecision::Deny(refusal) =
                state.tracker.evaluate_reserved(total_fence_bytes)
            {
                state.last_refusal = Some(refusal);
                return Outcome::not_committed(refusal.to_cause());
            }
        }
        let mut pending: Vec<(Arc<Waiter>, Id)> = Vec::new();
        for slot in shared.slots.iter().flatten() {
            if let Err(cause) = shared.reserve(bytes) {
                return self.deny_unfinished(ctx, pending, cause);
            }
            let waiter = Arc::new(Waiter {
                answer: Mutex::new(None),
                ready: Condvar::new(),
                bytes,
            });
            let sent = shared.loops[slot.loop_ix].send(LoopMsg::Propose {
                slot: usize::from(slot.slot.get()),
                token: shared.next_token.fetch_add(1, Ordering::SeqCst),
                meta: None,
                payload: payload.clone(),
                waiter: waiter.clone(),
            });
            if sent.is_err() {
                shared.release(bytes);
                return self.deny_unfinished(ctx, pending, Cause::Closing);
            }
            pending.push((waiter, slot.group));
        }
        let mut fences = Vec::with_capacity(pending.len());
        let mut failed: Option<(bool, Cause)> = None;
        for (waiter, _group) in &pending {
            let (committed_maybe, fault) = match waiter.wait(ctx, &*shared.clock) {
                Ok(Outcome::Applied(receipt)) => {
                    fences.push(receipt.cursor);
                    continue;
                }
                Ok(Outcome::NotCommitted(fault)) => (false, *fault.fault()),
                Ok(Outcome::Ambiguous(fault)) => (true, *fault.fault()),
                Ok(Outcome::AppliedRejected(fault)) => (true, *fault.fault()),
                // the context ended with the fence in flight: it may commit
                Err(fault) => (true, fault),
            };
            let cause = cause_of(&fault);
            failed = Some(match failed {
                Some((maybe, first)) => (maybe || committed_maybe, first),
                None => (committed_maybe, cause),
            });
        }
        match failed {
            None => Outcome::Applied(DenyCursor {
                org: cap.org(),
                policy_epoch: cap.policy_epoch(),
                fences,
            }),
            // some other group's fence has committed whatever this one did: the deny is not done, and not nothing
            Some((maybe, cause)) if maybe || !fences.is_empty() => Outcome::ambiguous(cause),
            Some((_, cause)) => Outcome::not_committed(cause),
        }
    }

    /// The answer of a deny that could not propose a fence to every group: the fences already proposed may commit.
    fn deny_unfinished(
        &self,
        ctx: &Ctx,
        pending: Vec<(Arc<Waiter>, Id)>,
        cause: Cause,
    ) -> Outcome<DenyCursor> {
        if pending.is_empty() {
            return Outcome::not_committed(cause);
        }
        for (waiter, _) in &pending {
            let _ = waiter.wait(ctx, &*self.shared.clock);
        }
        Outcome::ambiguous(cause)
    }

    /// A scan of the rows `scope` may read, pinned on the applied views (see [`crate::scan`]).
    pub fn scan(&self, ctx: &Ctx, scope: &Scope, request: ScanRequest) -> Result<Scan, Fault> {
        let shared = &self.shared;
        if shared.closing.load(Ordering::SeqCst) {
            return Err(refusal(Cause::Closing));
        }
        ctx.check(&*shared.clock)?;
        crate::scan::start(&shared.read, &shared.scan_slots, ctx, scope, request)
    }

    /// A scan carrying an authenticated [`OwnReceiptFence`] to satisfy a read-your-ACK fence on a
    /// rowless commit of the caller's own scope (controller ruling R-26, obligation `C05-11`).
    pub fn scan_with_own_receipt(
        &self,
        ctx: &Ctx,
        scope: &Scope,
        request: ScanRequest,
        own_receipt: OwnReceiptFence,
    ) -> Result<Scan, Fault> {
        self.scan(ctx, scope, request.with_own_receipt(own_receipt))
    }

    /// A live subscription to the rows `scope` may read (see [`crate::live`]).
    pub fn subscribe(
        &self,
        ctx: &Ctx,
        scope: &Scope,
        request: SubscribeRequest,
    ) -> Result<Feed, Fault> {
        let shared = &self.shared;
        if shared.closing.load(Ordering::SeqCst) {
            return Err(refusal(Cause::Closing));
        }
        ctx.check(&*shared.clock)?;
        crate::live::start(&shared.read, &shared.live_slots, ctx, scope, request)
    }

    /// The operations proposed and not yet answered (what the bound `max_ops` limits).
    pub fn in_flight(&self) -> usize {
        lock(&self.shared.counts).ops
    }

    /// Appends a batch: the reply is released only after the batch is durable in the WAL, applied (its receipt and the
    /// applied cut committed), published in the applied view and checked against the scope and the published deny
    /// epoch.
    pub fn append(&self, ctx: &Ctx, scope: &Scope, batch: &NormalizedBatch) -> Outcome<Receipt> {
        let shared = &self.shared;
        if shared.closing.load(Ordering::SeqCst) {
            return Outcome::not_committed(Cause::Closing);
        }
        if let Err(fault) = ctx.check(&*shared.clock) {
            return Outcome::not_committed(ctx_cause(&fault));
        }
        let Some(slot) = shared.slot(batch.slot) else {
            return Outcome::not_committed(Cause::Invalid(InvalidReason::Route));
        };
        if slot.paused.load(Ordering::SeqCst) {
            return Outcome::not_committed(Cause::RetryableRefusal(Refusal::Overloaded));
        }
        let allowed = scope.org() == batch.org
            && scope.principal() == batch.source
            && batch.policy_epoch == scope.policy_epoch().get()
            && scope.allows(batch.project, Permission::TelemetryIngest)
            && !slot.deny.denies(batch.org, batch.project);
        if !allowed {
            return Outcome::not_committed(Cause::Forbidden);
        }
        // Refuse proposals above MAX_ENTRY before encoding or proposing (`TooLarge`, non-retryable; `D6-18`).
        if encoded_batch_len(batch) > MAX_ENTRY {
            return Outcome::not_committed(Cause::TooLarge);
        }
        if let Err(reason) = batch.check() {
            return Outcome::not_committed(Cause::Invalid(reason));
        }
        if let Some(state) = lock(&shared.pressure).as_mut() {
            let now = shared.clock.now_mono();
            if now.since(state.last_sampled) >= state.poll_interval {
                state.tracker.sample();
                state.last_sampled = now;
            }
            if let AdmissionDecision::Deny(refusal) = state.tracker.evaluate_batch(batch) {
                state.last_refusal = Some(refusal);
                return Outcome::not_committed(refusal.to_cause());
            }
        }
        let payload = match encode_batch_checked(batch) {
            Ok(payload) => payload,
            Err(_) => return Outcome::not_committed(Cause::TooLarge),
        };
        let bytes = payload.len() as u64;
        if let Err(cause) = shared.reserve(bytes) {
            return Outcome::not_committed(cause);
        }
        let waiter = Arc::new(Waiter {
            answer: Mutex::new(None),
            ready: Condvar::new(),
            bytes,
        });
        let token = shared.next_token.fetch_add(1, Ordering::SeqCst);
        let meta = OpMeta {
            scope: scope.clone(),
            org: batch.org,
            project: batch.project,
            source: batch.source,
        };
        let sent = shared.loops[slot.loop_ix].send(LoopMsg::Propose {
            slot: usize::from(batch.slot.get()),
            token,
            meta: Some(meta),
            payload,
            waiter: waiter.clone(),
        });
        if sent.is_err() {
            shared.release(bytes);
            return Outcome::not_committed(Cause::Closing);
        }
        let outcome = match waiter.wait(ctx, &*shared.clock) {
            Ok(outcome) => outcome,
            // the operation is in flight and may commit: the caller must not retry it as a new one
            Err(fault) => Outcome::ambiguous(ctx_cause(&fault)),
        };
        #[cfg(feature = "testing")]
        if let (Outcome::Applied(receipt), Some(hook)) = (&outcome, &shared.on_reply) {
            hook(receipt);
        }
        if matches!(outcome, Outcome::Applied(_)) {
            shared.crash.hit("reply_sent");
        }
        outcome
    }

    /// The original receipt of a batch, by its identity and original hash: no normalization, no reservation, no append.
    pub fn lookup_receipt(
        &self,
        ctx: &Ctx,
        scope: &Scope,
        request: &ReceiptRequest,
    ) -> Result<Receipt, Fault> {
        let shared = &self.shared;
        if shared.closing.load(Ordering::SeqCst) {
            return Err(refusal(Cause::Closing));
        }
        ctx.check(&*shared.clock)?;
        let Some(slot) = shared.slot(request.slot) else {
            return Err(refusal(Cause::Invalid(InvalidReason::Route)));
        };
        let era = slot.source.era();
        let org = scope.org();
        // the policy epoch is not part of the check: a restrictive change that keeps the grant keeps the receipt
        if scope.principal() != request.source
            || !scope.allows(request.project, Permission::TelemetryIngest)
            || slot.deny.denies(org, request.project)
        {
            return Err(refusal(Cause::Forbidden));
        }
        let key = receipt::identity_of(org, request)?;
        // Historical receipt lookups are read-only reserved traffic (`D12-15`): they continue while
        // telemetry admissions are denied under disk pressure.
        if let Some(state) = lock(&shared.pressure).as_mut() {
            let _ = state.tracker.evaluate_reserved(0);
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let job_slot = slot.clone();
        shared
            .meta_pool
            .submit(
                request.slot.get(),
                128,
                Box::new(move || {
                    let found = match lock(&job_slot.meta).as_mut() {
                        Some(meta) => meta.lookup(&key),
                        None => Err(Fault::from(Cause::Closing)),
                    };
                    let _ = tx.send(found);
                }),
            )
            .map_err(|_| overloaded())?;
        let found = loop {
            match rx.recv_timeout(POLL) {
                Ok(found) => break found,
                Err(RecvTimeoutError::Timeout) => ctx.check(&*shared.clock)?,
                Err(RecvTimeoutError::Disconnected) => return Err(refusal(Cause::Closing)),
            }
        }?;
        // the delivery of the answer (a lookup is fenced like a release): scope, the published deny epoch and the domain
        // are checked against one snapshot, and the published view must cover the cursor of the receipt (row `I-meta-17`)
        shared.read.hooks.fire(ReadSite::ReceiptRead {
            slot: request.slot.get(),
        });
        let binding = crate::scan::Binding {
            org,
            fingerprint: scope.fingerprint(),
            // a restrictive change that keeps the grant keeps the receipt: no policy epoch is asked of a lookup
            policy_epoch: sp_auth::PolicyEpoch::new(u64::MAX),
        };
        let index = found.as_ref().map_or(0, |stored| stored.cursor.index);
        crate::handoff::deliver(
            &shared.read.epochs,
            &binding,
            &[request.project],
            &|| RecordSource::gate(&*slot.source),
            // the receipt was read from the metadata of the file generation the readers served when the lookup began
            &|| {
                if slot.source.era() == era {
                    Ok(())
                } else {
                    Err(Fault::from(Cause::ReadBehind))
                }
            },
            &|| {
                shared.read.hooks.fire(ReadSite::ReceiptAfterCheck {
                    slot: request.slot.get(),
                });
            },
            &mut |_| receipt::fence_lookup(Ok(()), false, index, slot.cell.current().cut),
        )?;
        let Some(stored) = found else {
            return Err(refusal(Cause::NotFound));
        };
        // an identity past its dedup window is absent, whatever hash asks (ruling R-7): expiry before the comparison
        if !receipt::is_live(stored.dedup_until_ns, shared.clock.now_wall().as_nanos()) {
            return Err(refusal(Cause::NotFound));
        }
        if stored.hash != *request.original_hash.as_bytes() {
            return Err(refusal(Cause::Conflict));
        }
        Ok(receipt::from_stored(request.batch, &stored))
    }

    /// The applied view once it covers `min` (read-your-ACK), or the `stale` fault when it does not in time. A wait for a
    /// raw cursor of a group says how far the group has got whatever the scope is, so it is not part of the production
    /// API (feature `testing`): a scan asks for its freshness with a [`crate::scan::ReadFence`], which a scope with no
    /// grant never reaches.
    #[cfg(feature = "testing")]
    pub fn read_at_least(
        &self,
        ctx: &Ctx,
        scope: &Scope,
        min: Cursor,
    ) -> Result<ViewHandle, Fault> {
        let shared = &self.shared;
        let Some(slot) = shared
            .slots
            .iter()
            .flatten()
            .find(|slot| slot.group == min.group)
        else {
            return Err(refusal(Cause::Invalid(InvalidReason::Route)));
        };
        loop {
            RecordSource::gate(&*slot.source)?;
            if let Some(view) = slot.cell.wait_for(min.index, POLL) {
                // the second check, at the handoff of the handle: a latch that came in while the view was awaited
                RecordSource::gate(&*slot.source)?;
                return Ok(ViewHandle::new(
                    view,
                    scope.clone(),
                    slot.source.clone(),
                    shared.clock.clone(),
                    shared.read.epochs.clone(),
                ));
            }
            // not applied yet: wait until the context ends, then say so (never an empty answer)
            if let Err(fault) = ctx.check(&*shared.clock) {
                return Err(match fault.code() {
                    sp_model::Code::Cancelled => fault,
                    _ => refusal(Cause::ReadBehind),
                });
            }
        }
    }

    /// Seals the window of `slot` now (a cut), returning what it did. The answer comes after the view that holds the
    /// sealed segments is published: a read that starts at the answer is served from them.
    pub fn cut_now(&self, ctx: &Ctx, slot: RouteSlot) -> Result<Option<CutReport>, Fault> {
        let shared = &self.shared;
        let Some(group) = shared.slot(slot) else {
            return Err(refusal(Cause::Invalid(InvalidReason::Route)));
        };
        ctx.check(&*shared.clock)?;
        // bounded admission: a request takes one of `max_reads` places until the owner has answered or dropped it
        if shared.cuts_pending.fetch_add(1, Ordering::SeqCst) >= shared.limits.max_reads {
            shared.cuts_pending.fetch_sub(1, Ordering::SeqCst);
            return Err(overloaded());
        }
        let place = PendingCut(shared.cuts_pending.clone());
        let (tx, rx) = mpsc::channel();
        shared.loops[group.loop_ix]
            .send(LoopMsg::CutNow {
                slot: usize::from(slot.get()),
                reply: CutReply { tx, _place: place },
            })
            .map_err(|_| refusal(Cause::Closing))?;
        loop {
            match rx.recv_timeout(POLL) {
                Ok(report) => return report,
                Err(RecvTimeoutError::Timeout) => ctx.check(&*shared.clock)?,
                Err(RecvTimeoutError::Disconnected) => return Err(refusal(Cause::Closing)),
            }
        }
    }

    /// Performs a PR-7 WAL-rotating retained-tail cut on `slot`: pauses admission until the slot is quiet, seals the
    /// window, adopts the bounded retained WAL tail under `policy` without rewriting any entry or rehashing carried
    /// segments, rotates to a new empty live WAL, and publishes the updated view before resuming admission.
    pub fn cut_retained_now(
        &self,
        ctx: &Ctx,
        slot: RouteSlot,
        policy: RetainPolicy,
    ) -> Result<Option<CutReport>, Fault> {
        let shared = &self.shared;
        if shared.closing.load(Ordering::SeqCst) {
            return Err(refusal(Cause::Closing));
        }
        let Some(group) = shared.slot(slot) else {
            return Err(refusal(Cause::Invalid(InvalidReason::Route)));
        };
        ctx.check(&*shared.clock)?;
        if shared.cuts_pending.fetch_add(1, Ordering::SeqCst) >= shared.limits.max_reads {
            shared.cuts_pending.fetch_sub(1, Ordering::SeqCst);
            return Err(overloaded());
        }
        let place = PendingCut(shared.cuts_pending.clone());
        if group
            .paused
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(overloaded());
        }
        let (tx, rx) = mpsc::channel();
        *lock(&group.retained_cut_req) = Some((policy, CutReply { tx, _place: place }));
        if shared.loops[group.loop_ix]
            .send(LoopMsg::CutRetainedNow {
                slot: usize::from(slot.get()),
            })
            .is_err()
        {
            drop(lock(&group.retained_cut_req).take());
            group
                .paused
                .store(group.unfinished.load(Ordering::SeqCst), Ordering::SeqCst);
            return Err(refusal(Cause::Closing));
        }
        loop {
            match rx.recv_timeout(POLL) {
                Ok(report) => return report,
                Err(RecvTimeoutError::Timeout) => ctx.check(&*shared.clock)?,
                Err(RecvTimeoutError::Disconnected) => return Err(refusal(Cause::Closing)),
            }
        }
    }

    /// The most recent cuts the engine made so far, in order, with their slot (bounded to [`MAX_RETAINED_CUTS`]).
    pub fn cuts(&self) -> Vec<(RouteSlot, CutReport)> {
        lock(&self.shared.cuts).iter().cloned().collect()
    }

    /// Runs one local sealed-segment compaction pass on `slot` without pausing admission or
    /// blocking appends, cuts, or scans (`D7.3-10`).
    ///
    /// Phase 1 (planning, reading input segments, deterministic merge/dedup, typed page encoding,
    /// and optional zstd compression) executes completely off the owner loop and outside
    /// `slot.meta`. Phase 2 briefly publishes the new generation atomically via CAS and installs
    /// the compacted segments into the live [`crate::view::View`] without changing `era`.
    /// Returns `Ok(None)` when no segments are eligible or when a concurrent erasure/compaction
    /// superseded the plan.
    pub fn compact_now(
        &self,
        ctx: &Ctx,
        slot: RouteSlot,
        policy: CompactionPolicy,
    ) -> Result<Option<CompactionReport>, Fault> {
        self.compact_with_hook(ctx, slot, policy, || {})
    }

    /// Like [`Engine::compact_now`], invoking `after_build` after Phase 1 finishes (still completely
    /// off-owner and without holding `slot.meta`) and before Phase 2 acquires `slot.meta`.
    pub fn compact_with_hook(
        &self,
        ctx: &Ctx,
        slot: RouteSlot,
        policy: CompactionPolicy,
        after_build: impl FnOnce(),
    ) -> Result<Option<CompactionReport>, Fault> {
        let shared = &self.shared;
        if shared.closing.load(Ordering::SeqCst) {
            return Err(refusal(Cause::Closing));
        }
        ctx.check(&*shared.clock)?;
        let Some(group) = shared.slot(slot) else {
            return Err(refusal(Cause::Invalid(InvalidReason::Route)));
        };
        RecordSource::gate(&*group.source)?;

        // Phase 1: completely off-owner and outside `group.meta` (never pauses admission!).
        let view = group.cell.current();
        let deny = group.deny.snapshot();
        let Some(plan) = plan_compaction(&view, deny, policy) else {
            return Ok(None);
        };
        let plan_era = plan.era;
        let source = group.source.clone();
        let prepared = match build_compaction_off_owner(plan, |path| source.read_full_segment(path))
        {
            Ok(prepared) => prepared,
            Err(err) if source.era() != plan_era || err.code() == sp_model::Code::Stale => {
                return Ok(None);
            }
            Err(err) => return Err(err),
        };
        drop(view);
        after_build();

        ctx.check(&*shared.clock)?;
        if shared.closing.load(Ordering::SeqCst) {
            return Err(refusal(Cause::Closing));
        }

        // Phase 2: brief atomic publication under `group.meta`; swap the view BEFORE releasing
        // `group.meta` so any subsequent erasure sees the post-compaction segment set.
        let _wd_guard = shared.begin_watchdog(DomainName::slot(slot), DiskOpKind::Sync);
        let mut meta_guard = lock(&group.meta);
        let Some(meta) = meta_guard.as_mut() else {
            return Err(refusal(Cause::Closing));
        };
        let era = meta.wal_generation();
        let done = match meta.publish_compaction(prepared)? {
            CompactionOutcome::Superseded => return Ok(None),
            CompactionOutcome::Done(done) => *done,
        };
        drop(_wd_guard);
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        let sent = shared.loops[group.loop_ix].send(LoopMsg::Compacted {
            slot: usize::from(slot.get()),
            era,
            removed: done.removed,
            added: done.added,
            ack: ack_tx,
        });
        if sent.is_ok() {
            let _ = ack_rx.recv();
        }
        lock(&group.compacted_superseded).extend(done.superseded);
        drop(meta_guard);
        Ok(Some(done.report))
    }

    /// Reclaims superseded sealed segment files left behind by compaction on `slot` once no
    /// active scan pins them, no open read handle holds them, and `guard` permits removal.
    pub fn reclaim_compacted(
        &self,
        slot: RouteSlot,
        guard: &dyn EraseGuard,
    ) -> Result<usize, Fault> {
        let shared = &self.shared;
        if shared.closing.load(Ordering::SeqCst) {
            return Err(refusal(Cause::Closing));
        }
        let Some(group) = shared.slot(slot) else {
            return Err(refusal(Cause::Invalid(InvalidReason::Route)));
        };
        let _wd_guard = shared.begin_watchdog(DomainName::slot(slot), DiskOpKind::Sync);
        let mut meta_guard = lock(&group.meta);
        let Some(meta) = meta_guard.as_mut() else {
            return Err(refusal(Cause::Closing));
        };
        let mut superseded = lock(&group.compacted_superseded);
        meta.reclaim_compacted(&group.source, &mut superseded, guard)
    }

    /// Erases the rows the published deny fences of `cap`'s organization hide, physically (design section 12, decision
    /// D110): in each open group, in turn, admission stops, the group goes quiet, the next file generation (a new WAL,
    /// metadata database and sealed segments without the erased rows, and the snapshot they start from) is published by
    /// one compare-and-swap of the generation root and installed, admission resumes, and the superseded files are
    /// removed once the readers of the old generation have closed their handles (waited for as long as `ctx` allows: a
    /// file a read still holds is kept and reported held) and `guard` lets them go. A context that ends before the
    /// generation is published gives the erasure up; after it, the erasure stands and the report names what is held.
    /// Run it again after a crash: the superseded files are found from the domain's own inventory.
    pub fn erase(
        &self,
        ctx: &Ctx,
        cap: &EraseCapability,
        guard: &dyn EraseGuard,
    ) -> Result<EraseReport, Fault> {
        self.erase_rows(ctx, cap, guard, None)
    }

    /// [`Engine::erase`] for the rows whose retention deadline has passed at `now` (the caller's `Clock`): the receipts
    /// stay until their own `dedup_until` (row `D12-12`).
    pub fn erase_expired(
        &self,
        ctx: &Ctx,
        now: Wall,
        cap: &EraseCapability,
        guard: &dyn EraseGuard,
    ) -> Result<EraseReport, Fault> {
        self.erase_rows(ctx, cap, guard, Some(now.as_nanos()))
    }

    /// Physical erasure for an explicit Phase 2 deletion mode (`retire_org`, `retire_project`,
    /// or `historical_range`). Entity-mode predicates (Phase 5, row `O110-20`) are refused with
    /// typed non-retryable [`Cause::Unsupported`] before pausing admission or touching disk
    /// (D112 PR-12, `D6-18`).
    pub fn erase_with_mode(
        &self,
        ctx: &Ctx,
        cap: &EraseCapability,
        mode: &ErasureModePredicate,
        guard: &dyn EraseGuard,
    ) -> Result<EraseReport, Fault> {
        if cap.org() != mode.org() {
            return Err(refusal(Cause::Forbidden));
        }
        let predicate = ErasePredicate::from_mode(mode)?;
        let shared = &self.shared;
        if shared.closing.load(Ordering::SeqCst) {
            return Err(refusal(Cause::Closing));
        }
        ctx.check(&*shared.clock)?;
        let _serial = lock(&self.erase_serial);
        let (mut erasures, mut removed, mut held) = (Vec::new(), 0usize, Vec::new());
        let mut cleanup_ns = 0u64;
        for slot in shared.slots.iter().flatten() {
            let mut done = self.run_erasure(ctx, slot, predicate.clone())?;
            while done.resumed {
                lock(&slot.finished).push(done.erased);
                lock(&slot.retired).push(done.retired);
                done = self.run_erasure(ctx, slot, predicate.clone())?;
            }
            lock(&slot.retired).push(done.retired);
            erasures.extend(lock(&slot.finished).drain(..));
            erasures.push(done.erased);
            let started = shared.clock.now_mono();
            let reclaimed = self.reclaim_slot(ctx, slot, guard)?;
            let took = shared.clock.now_mono().since(started).as_nanos();
            cleanup_ns = cleanup_ns.saturating_add(u64::try_from(took).unwrap_or(u64::MAX));
            removed += reclaimed.removed.len();
            held.extend(reclaimed.held);
        }
        Ok(EraseReport::new(erasures, removed, held, cleanup_ns))
    }

    fn erase_rows(
        &self,
        ctx: &Ctx,
        cap: &EraseCapability,
        guard: &dyn EraseGuard,
        expired_through_ns: Option<u64>,
    ) -> Result<EraseReport, Fault> {
        let shared = &self.shared;
        if shared.closing.load(Ordering::SeqCst) {
            return Err(refusal(Cause::Closing));
        }
        ctx.check(&*shared.clock)?;
        let _serial = lock(&self.erase_serial);
        let (mut erasures, mut removed, mut held) = (Vec::new(), 0usize, Vec::new());
        let mut cleanup_ns = 0u64;
        for slot in shared.slots.iter().flatten() {
            let predicate = ErasePredicate {
                org: cap.org(),
                deny: expired_through_ns.is_none().then(|| slot.deny.snapshot()),
                expired_through_ns,
            };
            let mut done = self.run_erasure(ctx, slot, predicate.clone())?;
            // the call finished an erasure an earlier one committed and could not read back (see
            // `MetaSide::erase`): its report is kept for whoever reports next, so it is not lost when this call's own
            // erasure then fails, and this call's own predicate is erased now
            while done.resumed {
                lock(&slot.finished).push(done.erased);
                lock(&slot.retired).push(done.retired);
                done = self.run_erasure(ctx, slot, predicate.clone())?;
            }
            lock(&slot.retired).push(done.retired);
            erasures.extend(lock(&slot.finished).drain(..));
            erasures.push(done.erased);
            let started = shared.clock.now_mono();
            let reclaimed = self.reclaim_slot(ctx, slot, guard)?;
            let took = shared.clock.now_mono().since(started).as_nanos();
            cleanup_ns = cleanup_ns.saturating_add(u64::try_from(took).unwrap_or(u64::MAX));
            removed += reclaimed.removed.len();
            held.extend(reclaimed.held);
        }
        Ok(EraseReport::new(erasures, removed, held, cleanup_ns))
    }

    /// Asks the owner of `slot` to erase and waits for its answer. The owner stops admission, waits until the group is
    /// quiet, and the erasure runs on the metadata pool. A context that ends first gives up an erasure that has not
    /// published its generation (the answer is the context's fault); one that has published it stands, and its answer
    /// (with the readers of the replaced files, which the reclamation must wait for) is still returned.
    fn run_erasure(
        &self,
        ctx: &Ctx,
        slot: &Arc<SlotShared<X>>,
        predicate: ErasePredicate,
    ) -> Result<Done<X>, Fault> {
        let shared = &self.shared;
        let (tx, rx) = mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        *lock(&slot.erasing) = Some(EraseJob {
            predicate,
            ctx: ctx.clone(),
            cancelled: cancelled.clone(),
            reply: tx,
        });
        // admission stops now: the owner refuses every proposal from here until the new files serve
        slot.paused.store(true, Ordering::SeqCst);
        let asked = if shared.closing.load(Ordering::SeqCst) {
            Err(())
        } else {
            shared.loops[slot.loop_ix]
                .send(LoopMsg::Erase {
                    slot: usize::from(slot.slot.get()),
                })
                .map_err(|_| ())
        };
        if asked.is_err() {
            drop(lock(&slot.erasing).take());
            slot.paused.store(false, Ordering::SeqCst);
            return Err(refusal(Cause::Closing));
        }
        loop {
            match rx.recv_timeout(POLL) {
                Ok(answer) => return answer,
                Err(RecvTimeoutError::Timeout) => {
                    if let Err(fault) = ctx.check(&*shared.clock) {
                        // The owner either gives the erasure up (before it started, or before its generation was
                        // published: its answer is the context's fault) or has published it, and then it stands and
                        // its answer is what the readers of the replaced files are retired with: never dropped.
                        cancelled.store(true, Ordering::SeqCst);
                        return rx.recv().unwrap_or(Err(fault));
                    }
                }
                Err(RecvTimeoutError::Disconnected) => return Err(refusal(Cause::Closing)),
            }
        }
    }

    /// Removes the superseded files of one slot's domain. First the readers of the replaced file generations close
    /// their handles (waited for as long as `ctx` allows; a lease still out when it ends keeps its file, held), then
    /// every superseded file nothing holds and `guard` allows is removed.
    fn reclaim_slot(
        &self,
        ctx: &Ctx,
        slot: &Arc<SlotShared<X>>,
        guard: &dyn EraseGuard,
    ) -> Result<crate::erase::Reclaimed, Fault> {
        // Wait for any in-flight background `sp-resume` (`finish_resume` clears `slot.resuming` only AFTER reinstalling
        // the view and pushing the retired reader leases into `slot.retired`). Re-checking `slot.resuming` while
        // holding `slot.meta` closes the race window between `finish_pending` releasing `slot.meta` and `finish_resume`
        // running on the loop thread.
        let reclaimed = loop {
            while slot.resuming.load(Ordering::SeqCst) {
                if self.shared.closing.load(Ordering::SeqCst) {
                    return Err(refusal(Cause::Closing));
                }
                ctx.check(&*self.shared.clock)?;
                std::thread::sleep(POLL);
            }
            // the readers stay tracked while the reclamation runs: a failure of it (an unlink or a sync, which latches
            // the domain) returns with the set unchanged
            let retired: Vec<Retired<X>> = lock(&slot.retired).clone();
            for readers in &retired {
                // a context that ends leaves the lease out; the files it holds are reported held below
                let _ = readers.drain(ctx, &*self.shared.clock);
            }
            let mut leases: BTreeSet<String> = retired.iter().flat_map(Retired::held).collect();
            let mut meta = lock(&slot.meta);
            if slot.resuming.load(Ordering::SeqCst) {
                drop(meta);
                continue;
            }
            let Some(meta) = meta.as_mut() else {
                return Err(refusal(Cause::Closing));
            };
            let current_era = meta.wal_generation();
            {
                let compacted = lock(&slot.compacted_superseded);
                for entry in compacted.iter() {
                    if entry.is_pinned(current_era)
                        || (entry.era == current_era
                            && !slot.source.try_close_idle_segment(&entry.path))
                    {
                        leases.insert(entry.path.clone());
                    }
                }
            }
            let reclaimed = {
                let _wd_guard = self
                    .shared
                    .begin_watchdog(DomainName::slot(slot.slot), DiskOpKind::Sync);
                meta.reclaim(slot.slot, &leases, guard)?
            };
            let removed_set: BTreeSet<&str> =
                reclaimed.removed.iter().map(|f| f.path.as_str()).collect();
            lock(&slot.compacted_superseded).retain(|entry| {
                entry.era == current_era && !removed_set.contains(entry.path.as_str())
            });
            break reclaimed;
        };
        let gone: Vec<String> = reclaimed.removed.iter().map(|f| f.path.clone()).collect();
        slot.source.forget_retired(&gone);
        // the readers leave the tracked set only when they let go of every handle (and of every open going on): a
        // failure above left the set exactly as it was, so a retry waits for, and reports, the same readers
        lock(&slot.retired).retain(|r| r.handles() > 0);
        *lock(&slot.vetoed) = vetoes(&reclaimed.held);
        Ok(reclaimed)
    }

    /// Removes the superseded files of every open group that nothing holds any more (the reclamation of
    /// [`Engine::erase`] without a new erasure): what a rerun after a crash, or after a hold ended, calls. The report
    /// names the erasures finished since the last report (the owner's own retry of an unread one, or one whose asking
    /// erasure failed).
    pub fn reclaim(&self, ctx: &Ctx, guard: &dyn EraseGuard) -> Result<EraseReport, Fault> {
        let shared = &self.shared;
        if shared.closing.load(Ordering::SeqCst) {
            return Err(refusal(Cause::Closing));
        }
        ctx.check(&*shared.clock)?;
        let _serial = lock(&self.erase_serial);
        let (mut finished, mut removed, mut held) = (Vec::new(), 0usize, Vec::new());
        let started = shared.clock.now_mono();
        for slot in shared.slots.iter().flatten() {
            let reclaimed = self.reclaim_slot(ctx, slot, guard)?;
            finished.extend(lock(&slot.finished).drain(..));
            removed += reclaimed.removed.len();
            held.extend(reclaimed.held);
        }
        let took = shared.clock.now_mono().since(started).as_nanos();
        Ok(EraseReport::new(
            finished,
            removed,
            held,
            u64::try_from(took).unwrap_or(u64::MAX),
        ))
    }

    /// Every file the engine's write domains own, by generation, from the domains' own listings: which are live, which
    /// are superseded, and why a superseded one is still there (a read holds it; a guard vetoed it).
    pub fn residual(&self) -> ResidualReport {
        let mut report = ResidualReport::default();
        for slot in self.shared.slots.iter().flatten() {
            // what the readers of replaced generations still hold, whether or not the domain can be listed (a latched
            // domain cannot): the reclamation keeps waiting for these
            report
                .leased
                .extend(lock(&slot.retired).iter().flat_map(Retired::held));
            let listed = {
                let mut meta = lock(&slot.meta);
                meta.as_mut().map(|meta| meta.inventory(slot.slot))
            };
            let Some(Ok(mut files)) = listed else {
                report.unavailable.push(slot.slot);
                continue;
            };
            let mut leases: Vec<String> =
                lock(&slot.retired).iter().flat_map(Retired::held).collect();
            let current_era = slot.source.era();
            for entry in lock(&slot.compacted_superseded).iter() {
                if entry.is_pinned(current_era) {
                    leases.push(entry.path.clone());
                }
            }
            let vetoed = lock(&slot.vetoed).clone();
            for file in files.iter_mut().filter(|file| !file.live) {
                if leases
                    .iter()
                    .any(|held| *held == file.path || held.ends_with(&format!("/{}", file.path)))
                {
                    file.held.push(HeldReason::Lease);
                }
                if let Some(why) = vetoed.get(&file.path) {
                    file.held.push(HeldReason::Guard(why.clone()));
                }
            }
            report.files.extend(files);
        }
        report
    }

    /// The background verification passes `slot` completed (`None`: the slot is not open) and the fault of the one that
    /// found damage, if any: a store that found its own bit rot fails closed.
    pub fn background_passes(&self, slot: RouteSlot) -> Option<(u64, Option<Fault>)> {
        let group = self.shared.slot(slot)?;
        Some((
            group.passes.load(Ordering::SeqCst),
            *lock(&group.verify_fault),
        ))
    }

    /// Immediately samples the configured disk-pressure meter and returns the updated visible
    /// typed status (`None` if the engine was opened without a pressure meter) (`D12-2`, `D12-16`).
    pub fn sample_pressure(&self) -> Option<PressureStatus> {
        let mut guard = lock(&self.shared.pressure);
        let state = guard.as_mut()?;
        let status = state.tracker.sample();
        state.last_sampled = self.shared.clock.now_mono();
        Some(status)
    }

    /// Returns the current visible typed disk-pressure status without triggering a new probe
    /// (`D12-16`).
    pub fn pressure_status(&self) -> Option<PressureStatus> {
        lock(&self.shared.pressure)
            .as_ref()
            .map(|s| s.tracker.status())
    }

    /// Returns the most recent typed disk-pressure admission refusal, if any (`D12-16`).
    pub fn last_pressure_refusal(&self) -> Option<PressureRefusal> {
        lock(&self.shared.pressure)
            .as_ref()
            .and_then(|s| s.last_refusal)
    }

    /// Evaluates a telemetry batch against the current disk-pressure state without proposing it.
    pub fn check_telemetry_admission(&self, batch: &NormalizedBatch) -> AdmissionDecision {
        let mut guard = lock(&self.shared.pressure);
        match guard.as_mut() {
            Some(state) => {
                let now = self.shared.clock.now_mono();
                if now.since(state.last_sampled) >= state.poll_interval {
                    state.tracker.sample();
                    state.last_sampled = now;
                }
                let decision = state.tracker.evaluate_batch(batch);
                if let AdmissionDecision::Deny(refusal) = decision {
                    state.last_refusal = Some(refusal);
                }
                decision
            }
            None => AdmissionDecision::Allow {
                class: crate::pressure::PressureClass::Normal,
                warning: false,
            },
        }
    }

    /// Immediately evaluates the hung-disk watchdog against the engine's monotonic clock and
    /// returns the deterministic [`WatchdogStatus`] (`D7.1-16`, R-31). Never latches any domain.
    pub fn poll_watchdog(&self) -> WatchdogStatus {
        let now_ns = self.shared.clock.now_mono().as_nanos();
        lock(&self.shared.watchdog).poll(now_ns)
    }

    /// Returns the most recently observed [`WatchdogStatus`] (updated by the dedicated background
    /// `sp-watchdog` thread, by [`Engine::poll_watchdog`], and on every operation completion).
    pub fn watchdog_status(&self) -> WatchdogStatus {
        lock(&self.shared.watchdog).status()
    }

    /// Number of polls completed by the independent `sp-watchdog` background thread.
    pub fn watchdog_polls(&self) -> u64 {
        self.shared.watchdog_polls.load(Ordering::SeqCst)
    }

    /// Begins tracking a disk operation on an external write domain (such as [`DomainName::control`])
    /// in the node's hung-disk watchdog so control-domain hangs surface through [`Engine::readiness`]
    /// and [`Engine::node_readiness`] (`D7.1-16`, R-31).
    pub fn begin_external_disk_op(&self, domain: DomainName, kind: DiskOpKind) -> WatchdogOpId {
        let now_ns = self.shared.clock.now_mono().as_nanos();
        lock(&self.shared.watchdog).begin(domain, kind, now_ns)
    }

    /// Completes ONLY the matching external watchdog operation `op_id` and re-evaluates remaining
    /// active operations on the engine's monotonic clock.
    pub fn complete_external_disk_op(&self, op_id: WatchdogOpId) -> bool {
        let now_ns = self.shared.clock.now_mono().as_nanos();
        lock(&self.shared.watchdog).complete_at(op_id, now_ns)
    }

    /// Full typed node-level readiness snapshot aggregating closing state, latched domains,
    /// hung-disk watchdog status (covering both data slots and `"control"`), and disk-pressure
    /// meter status for the Phase 3 health surface (`D7.1-16`, `D7.1-29`, R-27, R-31, PR-11).
    pub fn node_readiness(&self) -> NodeReadiness {
        let shared = &self.shared;
        let closing = shared.closing.load(Ordering::SeqCst);
        let latched_domains: Vec<DomainName> = shared
            .slots
            .iter()
            .flatten()
            .filter(|slot| {
                RecordSource::gate(&*slot.source).is_err() || lock(&slot.verify_fault).is_some()
            })
            .map(|slot| DomainName::slot(slot.slot))
            .collect();
        let watchdog = self.poll_watchdog();
        let pressure_meter_failed = lock(&shared.pressure)
            .as_ref()
            .is_some_and(|s| s.tracker.is_meter_failed());
        NodeReadiness::compute(closing, latched_domains, watchdog, pressure_meter_failed)
    }

    /// The readiness of the node (design section 7.1, controller rulings R-27 and R-31, PR-11):
    /// `Ready`, or `Unready` naming the affected write domains by [`DomainName`] (data slots and/or
    /// `"control"`) when latched or hung, or `Unready` with [`UnreadyReason::PressureMeterFailed`]
    /// when the disk-pressure meter failed. A closing engine is unready, naming no domain.
    pub fn readiness(&self) -> Readiness {
        self.node_readiness().summary
    }

    /// Waits until no operation is in flight.
    pub fn flush(&self, ctx: &Ctx) -> Result<(), Fault> {
        let shared = &self.shared;
        let mut counts = lock(&shared.counts);
        while counts.ops > 0 {
            ctx.check(&*shared.clock)?;
            counts = shared
                .idle
                .wait_timeout(counts, POLL)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        Ok(())
    }

    /// Refuses new operations, waits for the ones in flight, stops the loops and the pools and closes every group.
    pub fn close(&self) -> Result<(), Fault> {
        let shared = &self.shared;
        shared.closing.store(true, Ordering::SeqCst);
        {
            let mut counts = lock(&shared.counts);
            while counts.ops > 0 {
                counts = shared
                    .idle
                    .wait_timeout(counts, POLL)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
        }
        // an erasure that is running or waits gives up at its next stage once the engine is closing, and its owner (still
        // running) answers its caller: close waits for that, so no caller of an erasure is left without an answer (row
        // `O109-13`)
        for slot in shared.slots.iter().flatten() {
            while lock(&slot.erasing).is_some()
                || lock(&slot.retained_cut_req).is_some()
                || slot.resuming.load(Ordering::SeqCst)
            {
                std::thread::sleep(POLL);
            }
        }
        for tx in &shared.loops {
            let _ = tx.send(LoopMsg::Stop);
        }
        for handle in std::mem::take(&mut *lock(&self.threads)) {
            let _ = handle.join();
        }
        shared.wal_pool.close();
        shared.meta_pool.close();
        shared.read_pool.close();
        let mut result = Ok(());
        for slot in shared.slots.iter().flatten() {
            drop(lock(&slot.wal).take());
            if let Some(meta) = lock(&slot.meta).take()
                && let Err(fault) = meta.close()
            {
                result = Err(fault);
            }
            drop(lock(&slot.domain).take());
        }
        result
    }
}

/// The system clock: the engine's production [`Clock`].
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_mono(&self) -> Mono {
        static START: LazyLock<Instant> = LazyLock::new(Instant::now);
        let start = *START;
        Mono::from_nanos(u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX))
    }

    fn now_wall(&self) -> Wall {
        let since = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        Wall::from_nanos(since)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_cut_bounds_retained_history_to_max_retained_cuts_fifo() {
        let mut cuts = VecDeque::new();
        let slot = RouteSlot::new(0).expect("slot");
        let total = (MAX_RETAINED_CUTS as u64) + 500;
        for cut in 1..=total {
            record_cut(
                &mut cuts,
                (
                    slot,
                    CutReport {
                        cut,
                        generation: cut,
                        frames_read: 0,
                        bytes_read: 0,
                        files: Vec::new(),
                        bytes_written: 0,
                        manifest_segments: 0,
                        merge_generation: None,
                        merge_bytes_written: 0,
                        forced_merges: 0,
                        merge_error: None,
                        record_error: None,
                        retain_from: None,
                        retained_segments: 0,
                        wal_generation: 1,
                    },
                ),
            );
        }
        assert_eq!(cuts.len(), MAX_RETAINED_CUTS);
        assert_eq!(
            cuts.front().unwrap().1.cut,
            total - MAX_RETAINED_CUTS as u64 + 1
        );
        assert_eq!(cuts.back().unwrap().1.cut, total);
    }
}
