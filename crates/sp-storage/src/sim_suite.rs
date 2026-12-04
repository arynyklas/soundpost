//! The simulation driver of a single group (feature `testing`): the same [`GroupRt`] the production loops run, with its
//! effects executed inline on a simulated disk and its completions delivered by the `sp-sim` executor in a seeded
//! order, plus [`Probe`], a disk wrapper that counts operations, stops the process at the Nth one and can hold syncs
//! and reads.
//!
//! "Crash at every operation boundary" is: run a workload with `Probe::stop_at(n)`; from the n-th disk operation on
//! every call fails (the process is dead and nothing it does later reaches the disk), then power-cycle the disk
//! (`SimDisk::crash`) and open the group again. Sweeping `n` over the operations of the workload visits every boundary.

use core::time::Duration;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use sp_auth::Scope;
use sp_durablefs::{Domain, DurableDisk, Member, Owner, PositionalRead, ReadHandle};
use sp_model::{Cause, Fault, Id, Outcome, Receipt, RouteSlot};
use sp_sim::{Clock, Completion, CompletionId, Disk, DiskError, DiskResult, Event, SimDisk, World};

use crate::apply::{EntryOutcome, EntryRef};
use crate::compact::{
    CompactionOutcome, CompactionPolicy, CompactionReport, PreparedCompaction, SupersededSegment,
    build_compaction_off_owner, plan_compaction,
};
use crate::cut::{CutDone, CutReport};
use crate::deny::DenyEpoch;
use crate::erase::{ErasePredicate, EraseReport};
use crate::erase_guard::EraseGuard;
use crate::group::{CutSchedule, Dispatch, GroupCore, GroupCoreConfig, GroupRt, Milestone, OpMeta};
use crate::meta::{self, ReceiptKey};
use crate::residual::ResidualFile;
use crate::store::{
    GroupStore, MetaSide, OpenReport, Opened, SharedCrash, StoreConfig, StoreSource,
};
use crate::view::{ViewCell, ViewHandle};
use crate::wal::core::{Action as WalAction, IoResult};
use crate::wal::{HardState, WalIo};
use sp_durablefs::DomainDisk;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a [`Probe`] holds back: syncs and reads of the readers it hands out, for as long as a test says.
#[derive(Default)]
struct Hold {
    syncs: bool,
    sync_suffix: Option<String>,
    sync_skip: u64,
    reads: bool,
    blocked_syncs: usize,
    blocked_reads: usize,
    disk_reads: bool,
    blocked_disk_reads: usize,
}

/// Refusals with [`DiskError::Exhausted`] (no descriptors or memory left) that a [`Probe`] has armed: the call that
/// fails is the `skip + 1`-th next one on a path that ends with `suffix`. A refusal is spent by its call, unless it is
/// `sticky`: then every matching call from that one on is refused, until it is disarmed (a resource that stays short).
struct ArmedRefusal {
    suffix: String,
    skip: u64,
    sticky: bool,
}

impl ArmedRefusal {
    /// Whether this call is the one that fails (the refusal is spent then, unless it is sticky).
    fn fires(armed: &mut Option<ArmedRefusal>, path: &Path) -> bool {
        let Some(refusal) = armed else {
            return false;
        };
        if !path.to_string_lossy().ends_with(refusal.suffix.as_str()) {
            return false;
        }
        if refusal.skip > 0 {
            refusal.skip -= 1;
            return false;
        }
        if !refusal.sticky {
            *armed = None;
        }
        true
    }
}

/// The refusals a [`Probe`] has armed: of an open, of a listing and of a create.
#[derive(Default)]
struct Exhaust {
    open: Option<ArmedRefusal>,
    list: Option<ArmedRefusal>,
    create: Option<ArmedRefusal>,
    /// The creations that fail with a full disk while armed (`DiskLost`, what `ENOSPC` is).
    full: Option<ArmedRefusal>,
    /// The path of the last call that was refused.
    last: String,
}

/// The shared counters of a [`Probe`].
#[derive(Default)]
pub struct ProbeState {
    ops: AtomicU64,
    stop_at: AtomicU64,
    syncs: AtomicU64,
    dir_syncs: AtomicU64,
    /// The paths the probe has opened or created; a [`ProbeFile`] names its path by position.
    names: Mutex<Vec<String>>,
    /// The `sync_data` calls by path position.
    synced: Mutex<Vec<u64>>,
    /// The `open` calls by path position.
    opened: Mutex<Vec<u64>>,
    hold: Mutex<Hold>,
    wake: Condvar,
    /// The positional readers (file handles) the probe handed out that are alive now, and the most there ever were.
    open_readers: AtomicUsize,
    peak_readers: AtomicUsize,
    /// The next `remove` fails once.
    fail_remove: AtomicBool,
    /// A write to a file with this path suffix stores an altered byte once.
    corrupt_suffix: Mutex<Option<String>>,
    /// The opens and listings that fail with `Exhausted` while armed, and how many calls it refused.
    exhaust: Mutex<Exhaust>,
    exhausted: AtomicU64,
    /// How many creations were refused with a full disk so far.
    fulled: AtomicU64,
}

impl ProbeState {
    pub fn new() -> Arc<ProbeState> {
        let state = ProbeState::default();
        state.stop_at.store(u64::MAX, Ordering::SeqCst);
        Arc::new(state)
    }

    /// The disk mutations so far: creates, writes, truncations, syncs, renames and removes.
    pub fn ops(&self) -> u64 {
        self.ops.load(Ordering::SeqCst)
    }

    /// The file handles (positional readers) the probe handed out that are open now: counted when one is handed out and
    /// when it is dropped, whatever table or cache holds it.
    pub fn open_readers(&self) -> usize {
        self.open_readers.load(Ordering::SeqCst)
    }

    /// The next `remove` the probe is asked for fails once (`DiskLost`) and leaves the file where it is.
    pub fn fail_next_remove(&self) {
        self.fail_remove.store(true, Ordering::SeqCst);
    }

    /// The next `write_all_at` to a file whose path ends with `suffix` stores one altered byte instead of the data
    /// (and reports success): a write that did not take.
    pub fn corrupt_next_write_of(&self, suffix: &str) {
        *lock(&self.corrupt_suffix) = Some(suffix.to_owned());
    }

    /// Arms one refusal: the `skip + 1`-th next `open` of a file whose path ends with `suffix` (every file when it is
    /// empty) fails, once, with [`DiskError::Exhausted`], as `EMFILE` does when no descriptor is left. Nothing else
    /// fails. A sweep over `skip = 0, 1, 2, ...` refuses each open of an operation in turn, whatever file it names.
    pub fn exhaust_next_open(&self, suffix: &str, skip: u64) {
        lock(&self.exhaust).open = Some(ArmedRefusal {
            suffix: suffix.to_owned(),
            skip,
            sticky: false,
        });
    }

    /// As [`ProbeState::exhaust_next_open`], but the refusal stays: the `skip + 1`-th next open of a matching file and
    /// every matching open after it fail, until [`ProbeState::disarm_exhaustion`] (a descriptor table that stays full).
    pub fn exhaust_opens_from(&self, suffix: &str, skip: u64) {
        lock(&self.exhaust).open = Some(ArmedRefusal {
            suffix: suffix.to_owned(),
            skip,
            sticky: true,
        });
    }

    /// As [`ProbeState::exhaust_next_open`], for the listings of directories.
    pub fn exhaust_next_list(&self, suffix: &str, skip: u64) {
        lock(&self.exhaust).list = Some(ArmedRefusal {
            suffix: suffix.to_owned(),
            skip,
            sticky: false,
        });
    }

    /// As [`ProbeState::exhaust_next_open`], for the creation of files: the refused call makes no entry.
    pub fn exhaust_next_create(&self, suffix: &str, skip: u64) {
        lock(&self.exhaust).create = Some(ArmedRefusal {
            suffix: suffix.to_owned(),
            skip,
            sticky: false,
        });
    }

    /// As [`ProbeState::exhaust_next_create`], but the refusal is a **full disk**: the `skip + 1`-th next creation of a
    /// file whose path ends with `suffix` (every file when it is empty) fails, once, with [`DiskError::DiskLost`] (what
    /// `ENOSPC` maps to on a real disk, and what is not a refusal for resources) and makes no entry.
    pub fn full_next_create(&self, suffix: &str, skip: u64) {
        lock(&self.exhaust).full = Some(ArmedRefusal {
            suffix: suffix.to_owned(),
            skip,
            sticky: false,
        });
    }

    /// How many creations were refused as a full disk so far.
    pub fn full_creates(&self) -> u64 {
        self.fulled.load(Ordering::SeqCst)
    }

    /// Disarms what has not fired (and every sticky refusal).
    pub fn disarm_exhaustion(&self) {
        let mut exhaust = lock(&self.exhaust);
        exhaust.open = None;
        exhaust.list = None;
        exhaust.create = None;
        exhaust.full = None;
    }

    /// How many opens, listings and creations were refused with `Exhausted` so far (a test that injects the fault checks
    /// that the code under test met it).
    pub fn exhaustions(&self) -> u64 {
        self.exhausted.load(Ordering::SeqCst)
    }

    /// The path of the last call that was refused with `Exhausted` (empty when none was).
    pub fn last_exhausted(&self) -> String {
        lock(&self.exhaust).last.clone()
    }

    fn exhausted_open(&self, path: &Path) -> DiskResult<()> {
        let mut exhaust = lock(&self.exhaust);
        if ArmedRefusal::fires(&mut exhaust.open, path) {
            exhaust.last = path.to_string_lossy().into_owned();
            self.exhausted.fetch_add(1, Ordering::SeqCst);
            return Err(DiskError::Exhausted);
        }
        Ok(())
    }

    fn exhausted_list(&self, dir: &Path) -> DiskResult<()> {
        let mut exhaust = lock(&self.exhaust);
        if ArmedRefusal::fires(&mut exhaust.list, dir) {
            exhaust.last = dir.to_string_lossy().into_owned();
            self.exhausted.fetch_add(1, Ordering::SeqCst);
            return Err(DiskError::Exhausted);
        }
        Ok(())
    }

    fn exhausted_create(&self, path: &Path) -> DiskResult<()> {
        let mut exhaust = lock(&self.exhaust);
        if ArmedRefusal::fires(&mut exhaust.create, path) {
            exhaust.last = path.to_string_lossy().into_owned();
            self.exhausted.fetch_add(1, Ordering::SeqCst);
            return Err(DiskError::Exhausted);
        }
        Ok(())
    }

    fn full_create(&self, path: &Path) -> DiskResult<()> {
        let mut exhaust = lock(&self.exhaust);
        if ArmedRefusal::fires(&mut exhaust.full, path) {
            exhaust.last = path.to_string_lossy().into_owned();
            self.fulled.fetch_add(1, Ordering::SeqCst);
            return Err(DiskError::DiskLost);
        }
        Ok(())
    }

    /// The data a write to the file at position `name` stores in place of `data`, once, when a corruption is armed for
    /// its path.
    fn altered(&self, name: u32, data: &[u8]) -> Option<Vec<u8>> {
        let mut armed = lock(&self.corrupt_suffix);
        let suffix = armed.as_ref()?;
        let hit = lock(&self.names)
            .get(name as usize)
            .is_some_and(|path| path.ends_with(suffix.as_str()));
        if !hit || data.is_empty() {
            return None;
        }
        *armed = None;
        let mut altered = data.to_vec();
        let at = altered.len() / 2;
        altered[at] ^= 0xA5;
        Some(altered)
    }

    /// The most file handles that were ever open at once.
    pub fn peak_readers(&self) -> usize {
        self.peak_readers.load(Ordering::SeqCst)
    }

    /// The `sync_data` calls so far.
    pub fn syncs(&self) -> u64 {
        self.syncs.load(Ordering::SeqCst)
    }

    pub fn dir_syncs(&self) -> u64 {
        self.dir_syncs.load(Ordering::SeqCst)
    }

    /// The `sync_data` calls on files whose path ends with `suffix`.
    pub fn syncs_of(&self, suffix: &str) -> u64 {
        let names = lock(&self.names);
        let synced = lock(&self.synced);
        names
            .iter()
            .zip(synced.iter())
            .filter(|(name, _)| name.ends_with(suffix))
            .map(|(_, n)| *n)
            .sum()
    }

    /// The `open` calls so far on files whose path ends with `suffix`.
    pub fn opens_of(&self, suffix: &str) -> u64 {
        let names = lock(&self.names);
        let opened = lock(&self.opened);
        names
            .iter()
            .zip(opened.iter())
            .filter(|(name, _)| name.ends_with(suffix))
            .map(|(_, n)| *n)
            .sum()
    }

    /// From the `n`-th mutation on (counting from 1) every call fails: the process is dead.
    pub fn stop_at(&self, n: u64) {
        self.stop_at.store(n, Ordering::SeqCst);
    }

    pub fn is_dead(&self) -> bool {
        self.ops() >= self.stop_at.load(Ordering::SeqCst)
    }

    /// Forgets the counts (not the stop point).
    pub fn reset(&self) {
        self.ops.store(0, Ordering::SeqCst);
        self.syncs.store(0, Ordering::SeqCst);
        self.dir_syncs.store(0, Ordering::SeqCst);
        lock(&self.synced).iter_mut().for_each(|n| *n = 0);
    }

    /// While `on`, every `sync_data` of the probe blocks before it reaches the disk (the domain's mutex is held by the
    /// caller meanwhile): the hook of the test that a read completes while a sync is blocked (ruling R-21).
    pub fn hold_syncs(&self, on: bool) {
        let mut hold = lock(&self.hold);
        hold.syncs = on;
        hold.sync_suffix = None;
        hold.sync_skip = 0;
        drop(hold);
        self.wake.notify_all();
    }

    /// Holds the syncs of files whose path ends with `suffix` (every file when `None`), after letting `skip` of them
    /// through: the hook of the tests that stall one named step (the second manifest write of a cut, which is a merge)
    /// or close an engine at every sync boundary of a cut or an erasure. [`ProbeState::hold_syncs`]`(false)` releases it.
    pub fn hold_syncs_where(&self, suffix: Option<&str>, skip: u64) {
        let mut hold = lock(&self.hold);
        hold.syncs = true;
        hold.sync_suffix = suffix.map(str::to_owned);
        hold.sync_skip = skip;
        drop(hold);
        self.wake.notify_all();
    }

    /// While `on`, every positional read of a reader the probe handed out blocks before it reads (ruling R-21: the hook
    /// of the test that a read whose domain latches during the read returns nothing).
    pub fn hold_reads(&self, on: bool) {
        lock(&self.hold).reads = on;
        self.wake.notify_all();
    }

    /// Waits up to `timeout` until `n` syncs are blocked by [`ProbeState::hold_syncs`]; `false` if they are not.
    pub fn wait_blocked_syncs(&self, n: usize, timeout: Duration) -> bool {
        let guard = lock(&self.hold);
        let (guard, _) = self
            .wake
            .wait_timeout_while(guard, timeout, |hold| hold.blocked_syncs < n)
            .unwrap_or_else(PoisonError::into_inner);
        guard.blocked_syncs >= n
    }

    /// Waits up to `timeout` until `n` reads are blocked by [`ProbeState::hold_reads`]; `false` if they are not.
    pub fn wait_blocked_reads(&self, n: usize, timeout: Duration) -> bool {
        let guard = lock(&self.hold);
        let (guard, _) = self
            .wake
            .wait_timeout_while(guard, timeout, |hold| hold.blocked_reads < n)
            .unwrap_or_else(PoisonError::into_inner);
        guard.blocked_reads >= n
    }

    /// While `on`, every `read_exact_at` of the probe's own disk (the reads the domain's owner makes under its mutex: the
    /// verification pass, recovery) blocks before it reaches the disk. The hook of the test that a stalled verification
    /// pass of one group holds up nothing of the others.
    pub fn hold_disk_reads(&self, on: bool) {
        lock(&self.hold).disk_reads = on;
        self.wake.notify_all();
    }

    /// Waits up to `timeout` until `n` reads are blocked by [`ProbeState::hold_disk_reads`]; `false` if they are not.
    pub fn wait_blocked_disk_reads(&self, n: usize, timeout: Duration) -> bool {
        let guard = lock(&self.hold);
        let (guard, _) = self
            .wake
            .wait_timeout_while(guard, timeout, |hold| hold.blocked_disk_reads < n)
            .unwrap_or_else(PoisonError::into_inner);
        guard.blocked_disk_reads >= n
    }

    fn pass_disk_read(&self) {
        let mut hold = lock(&self.hold);
        if !hold.disk_reads {
            return;
        }
        hold.blocked_disk_reads += 1;
        self.wake.notify_all();
        let mut hold = self
            .wake
            .wait_while(hold, |hold| hold.disk_reads)
            .unwrap_or_else(PoisonError::into_inner);
        hold.blocked_disk_reads -= 1;
    }

    fn pass_sync(&self, name: u32) {
        let mut hold = lock(&self.hold);
        if !hold.syncs {
            return;
        }
        if let Some(suffix) = hold.sync_suffix.clone() {
            let hit = lock(&self.names)
                .get(name as usize)
                .is_some_and(|path| path.ends_with(suffix.as_str()));
            if !hit {
                return;
            }
        }
        if hold.sync_skip > 0 {
            hold.sync_skip -= 1;
            return;
        }
        hold.blocked_syncs += 1;
        self.wake.notify_all();
        let mut hold = self
            .wake
            .wait_while(hold, |hold| hold.syncs)
            .unwrap_or_else(PoisonError::into_inner);
        hold.blocked_syncs -= 1;
    }

    fn pass_read(&self) {
        let mut hold = lock(&self.hold);
        if !hold.reads {
            return;
        }
        hold.blocked_reads += 1;
        self.wake.notify_all();
        let mut hold = self
            .wake
            .wait_while(hold, |hold| hold.reads)
            .unwrap_or_else(PoisonError::into_inner);
        hold.blocked_reads -= 1;
    }

    /// Counts one mutation; fails from the stop point on.
    fn mutate(&self) -> DiskResult<()> {
        let n = self.ops.fetch_add(1, Ordering::SeqCst) + 1;
        if n >= self.stop_at.load(Ordering::SeqCst) {
            return Err(DiskError::DiskLost);
        }
        Ok(())
    }

    /// Fails once the process is dead.
    fn alive(&self) -> DiskResult<()> {
        if self.is_dead() {
            return Err(DiskError::DiskLost);
        }
        Ok(())
    }

    fn name(&self, path: &Path) -> u32 {
        let text = path.to_string_lossy().into_owned();
        let mut names = lock(&self.names);
        let at = match names.iter().position(|n| *n == text) {
            Some(at) => at,
            None => {
                names.push(text);
                lock(&self.synced).push(0);
                lock(&self.opened).push(0);
                names.len() - 1
            }
        };
        u32::try_from(at).unwrap_or(u32::MAX)
    }
}

/// A handle on a file of a [`Probe`].
#[derive(Clone, Copy, Debug)]
pub struct ProbeFile<F> {
    inner: F,
    name: u32,
}

/// A disk that counts the operations of the disk under it and can die at the Nth.
pub struct Probe<X: DurableDisk> {
    inner: X,
    state: Arc<ProbeState>,
}

impl<X: DurableDisk> Probe<X> {
    pub fn new(inner: X, state: Arc<ProbeState>) -> Probe<X> {
        Probe { inner, state }
    }

    pub fn into_inner(self) -> X {
        self.inner
    }

    pub fn state(&self) -> &Arc<ProbeState> {
        &self.state
    }
}

impl<X: DurableDisk> Disk for Probe<X> {
    type File = ProbeFile<X::File>;

    fn create(&mut self, path: &Path) -> DiskResult<Self::File> {
        self.state.exhausted_create(path)?;
        self.state.full_create(path)?;
        self.state.mutate()?;
        let inner = self.inner.create(path)?;
        Ok(ProbeFile {
            inner,
            name: self.state.name(path),
        })
    }
    fn open(&mut self, path: &Path) -> DiskResult<Self::File> {
        self.state.exhausted_open(path)?;
        self.state.alive()?;
        let inner = self.inner.open(path)?;
        let name = self.state.name(path);
        if let Some(n) = lock(&self.state.opened).get_mut(name as usize) {
            *n += 1;
        }
        Ok(ProbeFile { inner, name })
    }
    fn len(&self, file: Self::File) -> DiskResult<u64> {
        self.state.alive()?;
        self.inner.len(file.inner)
    }
    fn set_len(&mut self, file: Self::File, len: u64) -> DiskResult<()> {
        self.state.mutate()?;
        self.inner.set_len(file.inner, len)
    }
    fn read_exact_at(&mut self, file: Self::File, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.state.pass_disk_read();
        self.state.alive()?;
        self.inner.read_exact_at(file.inner, offset, buf)
    }
    fn write_all_at(&mut self, file: Self::File, offset: u64, data: &[u8]) -> DiskResult<()> {
        self.state.mutate()?;
        if let Some(altered) = self.state.altered(file.name, data) {
            return self.inner.write_all_at(file.inner, offset, &altered);
        }
        self.inner.write_all_at(file.inner, offset, data)
    }
    fn sync_data(&mut self, file: Self::File) -> DiskResult<()> {
        self.state.pass_sync(file.name);
        self.state.mutate()?;
        self.state.syncs.fetch_add(1, Ordering::SeqCst);
        if let Some(n) = lock(&self.state.synced).get_mut(file.name as usize) {
            *n += 1;
        }
        self.inner.sync_data(file.inner)
    }
    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        self.state.mutate()?;
        self.state.dir_syncs.fetch_add(1, Ordering::SeqCst);
        self.inner.sync_dir(dir)
    }
    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        self.state.mutate()?;
        self.inner.rename(from, to)
    }
    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        self.state.mutate()?;
        if self.state.fail_remove.swap(false, Ordering::SeqCst) {
            return Err(DiskError::DiskLost);
        }
        self.inner.remove(path)
    }
    fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.state.exhausted_list(dir)?;
        self.state.alive()?;
        self.inner.list(dir)
    }
    fn bytes_submitted(&self) -> u64 {
        self.inner.bytes_submitted()
    }
}

/// A reader handed out by a probe: its reads wait while the probe holds reads.
struct ProbeReader {
    inner: ReadHandle,
    state: Arc<ProbeState>,
}

impl PositionalRead for ProbeReader {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.state.pass_read();
        self.state.alive()?;
        self.inner.read_exact_at(offset, buf)
    }

    fn size(&self) -> DiskResult<u64> {
        self.state.alive()?;
        self.inner.size()
    }
}

impl Drop for ProbeReader {
    fn drop(&mut self) {
        self.state.open_readers.fetch_sub(1, Ordering::SeqCst);
    }
}

impl<X: DurableDisk> DurableDisk for Probe<X> {
    fn require_descriptors(&self, needed: u64) -> Result<(), sp_durablefs::NofileError> {
        self.inner.require_descriptors(needed)
    }
    fn close(&mut self, file: Self::File) {
        self.inner.close(file.inner);
    }
    fn reader(&mut self, file: Self::File) -> DiskResult<Option<ReadHandle>> {
        self.state.alive()?;
        let state = self.state.clone();
        Ok(self.inner.reader(file.inner)?.map(|inner| {
            let now = state.open_readers.fetch_add(1, Ordering::SeqCst) + 1;
            state.peak_readers.fetch_max(now, Ordering::SeqCst);
            let reader: ReadHandle = Arc::new(ProbeReader { inner, state });
            reader
        }))
    }
    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<Owner>> {
        self.inner.lock_owner(path)
    }
    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list_other(dir)
    }
    fn domain_key(&self, dir: &Path) -> Option<String> {
        self.inner.domain_key(dir)
    }
    fn logical_block_size(&self, dir: &Path) -> DiskResult<Option<u32>> {
        self.inner.logical_block_size(dir)
    }
    fn confined(&self, path: &Path) -> DiskResult<()> {
        self.inner.confined(path)
    }
    fn exists_above_root(&self, name: &str) -> DiskResult<bool> {
        self.inner.exists_above_root(name)
    }
    fn entry_exists(&self, path: &Path) -> DiskResult<bool> {
        self.inner.entry_exists(path)
    }
}

/// What a [`SimGroup`] is opened with.
#[derive(Clone, Debug)]
pub struct SimGroupConfig {
    pub slot: RouteSlot,
    pub incarnation: u64,
    pub segment_bytes: u64,
    /// Commands between cuts (`u64::MAX`: only [`SimGroup::cut_now`]).
    pub cut_every: u64,
    /// The operator acknowledges a latched domain (after the host reboot the simulation stands for) before opening it.
    pub acknowledge: bool,
}

/// What the executor delivers to a [`SimGroup`]: the completion of a WAL action (executed when it was issued), or the
/// moment the metadata worker gets to a job (the job runs when the event is delivered, so it can race the WAL: a
/// cohort of entries certified meanwhile waits for the next transaction).
#[derive(Debug)]
pub enum SimEvent {
    Wal(IoResult),
    RunMeta(Vec<EntryRef>),
    /// Seal the window up to this entry.
    RunCut(u64),
}

/// The disk of a simulated group: a probe over a shared simulated disk (the test keeps the shared disk to power-cycle
/// it between incarnations).
pub type SimDiskHandle = Probe<SharedDisk<SimDisk>>;

/// A disk behind a lock, cloneable: the owner of a write domain takes the disk by value, and a test that reopens the
/// domain keeps another handle on the same disk.
pub struct SharedDisk<X: DurableDisk> {
    inner: Arc<Mutex<X>>,
}

impl<X: DurableDisk> Clone for SharedDisk<X> {
    fn clone(&self) -> SharedDisk<X> {
        SharedDisk {
            inner: self.inner.clone(),
        }
    }
}

impl<X: DurableDisk> SharedDisk<X> {
    pub fn new(inner: X) -> SharedDisk<X> {
        SharedDisk {
            inner: Arc::new(Mutex::new(inner)),
        }
    }

    /// Runs `f` on the disk under the lock.
    pub fn with<R>(&self, f: impl FnOnce(&mut X) -> R) -> R {
        f(&mut lock(&self.inner))
    }

    fn with_ref<R>(&self, f: impl FnOnce(&X) -> R) -> R {
        f(&lock(&self.inner))
    }
}

impl<X> Disk for SharedDisk<X>
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    type File = X::File;

    fn create(&mut self, path: &Path) -> DiskResult<Self::File> {
        self.with(|d| d.create(path))
    }
    fn open(&mut self, path: &Path) -> DiskResult<Self::File> {
        self.with(|d| d.open(path))
    }
    fn len(&self, file: Self::File) -> DiskResult<u64> {
        self.with_ref(|d| d.len(file))
    }
    fn set_len(&mut self, file: Self::File, len: u64) -> DiskResult<()> {
        self.with(|d| d.set_len(file, len))
    }
    fn read_exact_at(&mut self, file: Self::File, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.with(|d| d.read_exact_at(file, offset, buf))
    }
    fn write_all_at(&mut self, file: Self::File, offset: u64, data: &[u8]) -> DiskResult<()> {
        self.with(|d| d.write_all_at(file, offset, data))
    }
    fn sync_data(&mut self, file: Self::File) -> DiskResult<()> {
        self.with(|d| d.sync_data(file))
    }
    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        self.with(|d| d.sync_dir(dir))
    }
    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        self.with(|d| d.rename(from, to))
    }
    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        self.with(|d| d.remove(path))
    }
    fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.with_ref(|d| d.list(dir))
    }
    fn bytes_submitted(&self) -> u64 {
        self.with_ref(|d| d.bytes_submitted())
    }
}

/// A reader of a file of a [`SharedDisk`]: it takes the shared disk's own lock for the length of one read (the lock of
/// the simulated medium), never the write domain's mutex above it.
struct SharedReader<X: DurableDisk> {
    inner: Arc<Mutex<X>>,
    file: X::File,
}

impl<X> PositionalRead for SharedReader<X>
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        lock(&self.inner).read_exact_at(self.file, offset, buf)
    }

    fn size(&self) -> DiskResult<u64> {
        lock(&self.inner).len(self.file)
    }
}

impl<X> DurableDisk for SharedDisk<X>
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    fn close(&mut self, file: Self::File) {
        self.with(|d| d.close(file));
    }
    fn reader(&mut self, file: Self::File) -> DiskResult<Option<ReadHandle>> {
        Ok(Some(Arc::new(SharedReader {
            inner: self.inner.clone(),
            file,
        })))
    }
    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<Owner>> {
        self.with(|d| d.lock_owner(path))
    }
    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.with_ref(|d| d.list_other(dir))
    }
    fn domain_key(&self, dir: &Path) -> Option<String> {
        self.with_ref(|d| d.domain_key(dir))
    }
    fn logical_block_size(&self, dir: &Path) -> DiskResult<Option<u32>> {
        self.with_ref(|d| d.logical_block_size(dir))
    }
    fn confined(&self, path: &Path) -> DiskResult<()> {
        self.with_ref(|d| d.confined(path))
    }
    fn exists_above_root(&self, name: &str) -> DiskResult<bool> {
        self.with_ref(|d| d.exists_above_root(name))
    }
    fn entry_exists(&self, path: &Path) -> DiskResult<bool> {
        self.with_ref(|d| d.entry_exists(path))
    }
}

type Wal = WalIo<DomainDisk<SimDiskHandle>, SharedCrash>;

/// The effects of the owner step in the simulation: WAL actions run at once and their completions are scheduled by the
/// executor, a metadata job or a cut is scheduled and runs when its event is delivered, replies and crash points are
/// recorded.
struct Effects<'a> {
    world: &'a mut World<SimEvent>,
    wal: &'a mut Wal,
    replies: &'a mut Vec<(u64, Outcome<Receipt>)>,
    points: &'a mut Vec<&'static str>,
    incarnation: u64,
    wal_group: u64,
    cuts: &'a mut u64,
}

impl Dispatch for Effects<'_> {
    fn wal(&mut self, action: WalAction) {
        let id = action.id();
        let result = match self.wal.execute(&action) {
            Ok(completion) => completion.result,
            Err(_) => Err(DiskError::Latched),
        };
        self.world.submit(id, SimEvent::Wal(result));
    }

    /// The metadata worker gets to a cohort later than the WAL finishes its own work for the entries that follow it (a
    /// metadata commit is several syncs, a WAL group commit two): 25 to 55 ms of virtual time against the executor's
    /// 2 ms of jitter per completion, so the WAL can certify more entries while a cohort waits, and a crash finds
    /// committed entries the metadata store has not applied yet.
    fn meta(&mut self, id: CompletionId, entries: Vec<EntryRef>) {
        let wait = Duration::from_millis(25 + (id.seq % 4) * 10);
        self.world
            .submit_after(wait, id, SimEvent::RunMeta(entries));
    }

    fn cut(&mut self, limit: u64) {
        *self.cuts += 1;
        let id = CompletionId {
            incarnation: self.incarnation,
            group: self.wal_group,
            generation: 0,
            seq: *self.cuts,
            op: 2,
        };
        self.world.submit(id, SimEvent::RunCut(limit));
    }

    fn reply(&mut self, token: u64, outcome: Outcome<Receipt>) {
        self.replies.push((token, outcome));
    }

    fn point(&mut self, name: &'static str) {
        self.points.push(name);
    }
}

/// A group in the simulation: the owner, the I/O objects it dispatches to, and what the test observes.
pub struct SimGroup {
    rt: GroupRt,
    wal: Wal,
    meta: MetaSide<SimDiskHandle>,
    source: Arc<StoreSource<SimDiskHandle>>,
    cell: Arc<ViewCell>,
    clock: Arc<dyn Clock + Send + Sync>,
    state: Arc<ProbeState>,
    report: OpenReport,
    group: Id,
    wal_group: u64,
    incarnation: u64,
    replies: Vec<(u64, Outcome<Receipt>)>,
    points: Vec<&'static str>,
    durable: Vec<(Option<u64>, u64, EntryOutcome)>,
    cut_result: Option<Result<Option<CutReport>, Fault>>,
    cuts: u64,
    /// Test hook: latch the domain right after the next metadata commit returns, before the owner sees its completion.
    latch_after_apply: bool,
    /// Held for its lifetime lock; dropped last.
    _domain: Domain<SimDiskHandle>,
    /// The published deny epoch of the group (a handle reads through it).
    deny: Arc<DenyEpoch>,
    /// Sealed segments replaced by local compaction, tracked by weak refs for deferred reclamation.
    compacted_superseded: Vec<SupersededSegment>,
}

impl SimGroup {
    /// Opens (creating or recovering) the group in the domain `dir` of `disk`.
    pub fn open(
        disk: SimDiskHandle,
        dir: &str,
        config: &SimGroupConfig,
        deny: Arc<DenyEpoch>,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> Result<SimGroup, Fault> {
        SimGroup::open_with_crash(disk, dir, config, deny, clock, SharedCrash::none())
    }

    /// [`SimGroup::open`] with the crash points of the store's disk work (an erasure's `root_committed`, ...) reported to
    /// `crash`.
    pub fn open_with_crash(
        disk: SimDiskHandle,
        dir: &str,
        config: &SimGroupConfig,
        deny: Arc<DenyEpoch>,
        clock: Arc<dyn Clock + Send + Sync>,
        crash: SharedCrash,
    ) -> Result<SimGroup, Fault> {
        let state = disk.state().clone();
        let domain = Domain::open(disk, dir).map_err(|_| Fault::from(Cause::Untyped))?;
        if config.acknowledge {
            domain
                .acknowledge_uncertain()
                .map_err(|_| Fault::from(Cause::Latched))?;
        }
        let group = crate::store::group_id(config.slot);
        let store_config = StoreConfig {
            slot: config.slot,
            group,
            incarnation: config.incarnation,
            segment_bytes: config.segment_bytes,
            domain: dir.to_owned(),
        };
        let Opened {
            wal,
            meta,
            proven,
            log_index,
            segment_summaries,
            source,
            view,
            applied,
            report,
            replayed,
            serving,
            deny: opened_deny,
            ..
        } = GroupStore::open(domain.disk(), &store_config, crash, None)?;
        let cell = Arc::new(ViewCell::new(view.clone()));
        let core = GroupCore::with_wal_state(
            GroupCoreConfig {
                group,
                incarnation: config.incarnation,
                segment_bytes: config.segment_bytes,
            },
            &proven,
            log_index,
            segment_summaries,
            applied,
        );
        let schedule = CutSchedule::staggered(config.slot, report.sealed_cut, config.cut_every);
        // the fences the log holds are published before the group serves (a restart never opens without them)
        deny.publish(opened_deny);
        let handle_deny = deny.clone();
        let rt = GroupRt::new(
            core,
            cell.clone(),
            view.window.clone(),
            view.segments.clone(),
            deny,
            serving,
            schedule,
        );
        Ok(SimGroup {
            rt,
            wal,
            meta,
            source,
            cell,
            clock,
            state,
            report,
            group,
            wal_group: proven.group,
            incarnation: config.incarnation,
            replies: Vec::new(),
            points: Vec::new(),
            // the durable apply transactions of the open itself: no client of this life is behind them
            durable: replayed
                .into_iter()
                .map(|(index, outcome)| (None, index, outcome))
                .collect(),
            cut_result: None,
            latch_after_apply: false,
            cuts: 0,
            _domain: domain,
            deny: handle_deny,
            compacted_superseded: Vec::new(),
        })
    }

    /// Latches the group's write domain, as another member's failure would.
    pub fn latch_domain(&self, note: &str) {
        self._domain.disk().latch_domain(note);
    }

    pub fn report(&self) -> &OpenReport {
        &self.report
    }

    /// The group identity cursors carry.
    pub fn group(&self) -> Id {
        self.group
    }

    /// Runs `f` on the owner with the effects of this simulation.
    fn step<R>(
        &mut self,
        world: &mut World<SimEvent>,
        f: impl FnOnce(&mut GroupRt, &mut Effects<'_>) -> R,
    ) -> R {
        let mut effects = Effects {
            world,
            wal: &mut self.wal,
            replies: &mut self.replies,
            points: &mut self.points,
            incarnation: self.incarnation,
            wal_group: self.wal_group,
            cuts: &mut self.cuts,
        };
        f(&mut self.rt, &mut effects)
    }

    /// A client operation proposes a batch.
    pub fn propose(
        &mut self,
        world: &mut World<SimEvent>,
        token: u64,
        meta: OpMeta,
        payload: Vec<u8>,
    ) {
        self.step(world, |rt, fx| rt.propose(fx, token, meta, payload));
    }

    /// A client operation proposes a deny fence (an encoded fence entry): the owner orders it with the writes.
    pub fn propose_fence(&mut self, world: &mut World<SimEvent>, token: u64, payload: Vec<u8>) {
        self.step(world, |rt, fx| rt.propose_fence(fx, token, payload));
    }

    /// Delivers the next event of the executor to the group; `false` when there is none (or the process is dead).
    pub fn pump(&mut self, world: &mut World<SimEvent>) -> bool {
        if self.state.is_dead() {
            return false;
        }
        let Some(event) = world.next_event() else {
            return false;
        };
        let Event::Completion(completion) = event else {
            return true;
        };
        if completion.id.incarnation != self.incarnation {
            // the completion of a previous life: nothing of this one asked for it
            return true;
        }
        let id = completion.id;
        match completion.result {
            SimEvent::Wal(result) => {
                self.step(world, |rt, fx| {
                    let before = rt.core().persisted();
                    rt.on_wal(fx, Completion { id, result });
                    let after = rt.core().persisted();
                    if after > before && !rt.core().is_latched() {
                        rt.on_commit_advanced(fx, 1, after);
                    }
                });
            }
            SimEvent::RunMeta(entries) => {
                let result = self.meta.apply(&entries);
                if let Ok(staged) = &result {
                    for (index, outcome) in &staged.results {
                        self.durable.push((
                            self.rt.core().token_of(*index),
                            *index,
                            outcome.clone(),
                        ));
                    }
                }
                if std::mem::take(&mut self.latch_after_apply) {
                    // a newer failure of the domain (another member) lands before the owner handles this success
                    self._domain
                        .disk()
                        .latch_domain("a failure after the metadata commit");
                }
                self.step(world, |rt, fx| rt.on_applied(fx, id, result));
            }
            SimEvent::RunCut(limit) => {
                let result: Result<Option<CutDone>, Fault> = self.meta.cut(limit);
                self.cut_result = Some(match &result {
                    Ok(Some(done)) => Ok(Some(done.report.clone())),
                    Ok(None) => Ok(None),
                    Err(e) => Err(*e),
                });
                self.step(world, |rt, fx| rt.on_cut(fx, result));
            }
        }
        true
    }

    /// Pumps until nothing is pending; returns the number of events delivered.
    pub fn run(&mut self, world: &mut World<SimEvent>) -> usize {
        let mut delivered = 0;
        while self.pump(world) {
            delivered += 1;
        }
        delivered
    }

    /// The replies released since the last call, in the order they were released.
    pub fn take_replies(&mut self) -> Vec<(u64, Outcome<Receipt>)> {
        std::mem::take(&mut self.replies)
    }

    /// The crash points reported so far, in order.
    pub fn points(&self) -> Vec<&'static str> {
        self.points.clone()
    }

    /// The milestones the core reached, `(entry index, milestone)`.
    pub fn trace(&self) -> Vec<(u64, Milestone)> {
        self.rt.core().trace().to_vec()
    }

    /// A handle on the published view, with `scope`.
    pub fn handle(&self, scope: Scope) -> ViewHandle {
        ViewHandle::new(
            self.cell.current(),
            scope,
            self.source.clone(),
            self.clock.clone(),
            Arc::new(vec![self.deny.clone()]),
        )
    }

    /// The stored receipt of an identity.
    pub fn lookup(&mut self, key: &ReceiptKey) -> Result<Option<meta::Receipt>, Fault> {
        self.meta.lookup(key)
    }

    /// The stored terminal outcome of entry `index`.
    pub fn outcome(&mut self, index: u64) -> Result<Option<meta::Outcome>, Fault> {
        self.meta.outcome(index)
    }

    /// Seals the window now (a cut); `None` when nothing was applied since the last one.
    pub fn cut_now(&mut self, world: &mut World<SimEvent>) -> Result<Option<CutReport>, Fault> {
        if self.rt.core().is_latched() {
            return Err(Fault::from(Cause::Latched));
        }
        self.cut_result = None;
        if !self.step(world, |rt, fx| rt.request_cut(fx)) {
            return Ok(None);
        }
        while self.cut_result.is_none() {
            if !self.pump(world) {
                break;
            }
        }
        self.cut_result.take().unwrap_or(Ok(None))
    }

    /// The last entry the published view covers.
    pub fn published(&self) -> u64 {
        self.rt.core().published()
    }

    /// The last entry the WAL certified.
    pub fn persisted(&self) -> u64 {
        self.rt.core().persisted()
    }

    /// Test hook: the domain latches right after the next metadata commit returns and before the owner handles its
    /// completion (a newer failure of another member of the domain), the exact interleaving of the release gate.
    pub fn latch_after_next_apply(&mut self) {
        self.latch_after_apply = true;
    }

    /// Whether the group latched.
    pub fn is_latched(&self) -> bool {
        self.rt.core().is_latched()
    }

    /// The durable terminal outcomes witnessed since the last call: the entry, the client operation behind it (`None`
    /// for an entry no client of this incarnation proposed) and what the metadata transaction that committed it
    /// stored. Recorded when that transaction returned, which is the moment a history may say "applied".
    pub fn take_durable(&mut self) -> Vec<(Option<u64>, u64, EntryOutcome)> {
        std::mem::take(&mut self.durable)
    }

    /// Proposes a change of the hard state of the log (a term, a vote): the owner orders it with the entries around it.
    pub fn propose_hard_state(&mut self, world: &mut World<SimEvent>, hard_state: HardState) {
        self.step(world, |rt, fx| rt.propose_hard_state(fx, hard_state));
    }

    /// The hard state the WAL certified.
    pub fn hard_state(&self) -> HardState {
        self.rt.core().hard_state()
    }

    /// Asks for a cut now and does not wait for it: the cut runs when the executor delivers it, so commands proposed
    /// meanwhile are ordered behind it (a cut that seals only part of what is applied by the time it runs). `false`
    /// when none was started.
    pub fn request_cut(&mut self, world: &mut World<SimEvent>) -> bool {
        if self.rt.core().is_latched() {
            return false;
        }
        self.step(world, |rt, fx| rt.request_cut(fx))
    }

    /// The published view (its era is the file generation the group serves).
    pub fn view(&self) -> Arc<crate::view::View> {
        self.cell.current()
    }

    /// Erases what `predicate` names in this group, the whole sequence of [`crate::erase`]: the group goes quiet (the
    /// test is its only client, so nothing is proposed meanwhile), the next file generation is published and installed,
    /// the readers of the old one are drained, and the superseded files `guard` allows are removed. A simulated process
    /// that dies in the middle (the probe's stop) leaves the disk as it was at that operation.
    pub fn erase(
        &mut self,
        world: &mut World<SimEvent>,
        predicate: &ErasePredicate,
        guard: &dyn EraseGuard,
    ) -> Result<EraseReport, Fault> {
        while !self.rt.is_quiet() {
            if !self.pump(world) {
                return Err(Fault::from(Cause::Untyped));
            }
        }
        if self.state.is_dead() {
            return Err(Fault::from(Cause::Latched));
        }
        let view = self.cell.current();
        let installed = self.meta.erase(
            &mut self.wal,
            &self.source,
            &view.segments,
            self.rt.core().hard_state(),
            self.rt.core().persisted(),
            predicate,
            &|| Ok(()),
            // the simulation has no real time to wait on: it repeats a refused read-back a bounded number of times
            &|attempt| {
                if attempt <= 64 {
                    Ok(())
                } else {
                    Err(Fault::from(Cause::DeadlineExceeded))
                }
            },
        )?;
        self.rt
            .reinstall(&installed.proven, installed.segments.clone(), installed.era);
        let _ = installed
            .retired
            .drain(&sp_model::Ctx::background(), &*self.clock);
        let leases: std::collections::BTreeSet<String> =
            installed.retired.held().into_iter().collect();
        let slot = self.meta.config.slot;
        let reclaimed = self.meta.reclaim(slot, &leases, guard)?;
        let gone: Vec<String> = reclaimed.removed.iter().map(|f| f.path.clone()).collect();
        self.source.forget_retired(&gone);
        Ok(EraseReport::new(
            vec![installed.erased],
            reclaimed.removed.len(),
            reclaimed.held,
            0,
        ))
    }

    /// Removes the superseded files of the group's domain that the guard allows (what a rerun after a crash does).
    pub fn reclaim(&mut self, guard: &dyn EraseGuard) -> Result<EraseReport, Fault> {
        let slot = self.meta.config.slot;
        let reclaimed = self
            .meta
            .reclaim(slot, &std::collections::BTreeSet::new(), guard)?;
        Ok(EraseReport::new(
            Vec::new(),
            reclaimed.removed.len(),
            reclaimed.held,
            0,
        ))
    }

    /// Every file of the group's write domain, classified against the live generation.
    pub fn residual(&mut self) -> Result<Vec<ResidualFile>, Fault> {
        let slot = self.meta.config.slot;
        self.meta.inventory(slot)
    }

    /// Runs compaction Phase 1 completely off-owner (without mutating the group or pausing
    /// admission): plans from the current [`crate::view::View`] and builds compacted sealed pages.
    /// A simulation test can hold the returned [`PreparedCompaction`] across arbitrary appends,
    /// cuts, and pinned scans to exercise a stalled compaction worker (`D7.3-10`).
    pub fn start_compaction(
        &self,
        policy: CompactionPolicy,
    ) -> Result<Option<PreparedCompaction>, Fault> {
        if self.state.is_dead() {
            return Err(Fault::from(Cause::Latched));
        }
        let view = self.cell.current();
        let deny = self.deny.snapshot();
        let Some(plan) = plan_compaction(&view, deny, policy) else {
            return Ok(None);
        };
        let plan_era = plan.era;
        let source = self.source.clone();
        let prepared = match build_compaction_off_owner(plan, |path| source.read_full_segment(path))
        {
            Ok(prepared) => prepared,
            Err(err)
                if crate::view::RecordSource::era(&*source) != plan_era
                    || err.code() == sp_model::Code::Stale =>
            {
                return Ok(None);
            }
            Err(err) => return Err(err),
        };
        Ok(Some(prepared))
    }

    /// Runs compaction Phase 2: atomically commits `prepared` via the generation root CAS and
    /// swaps the compacted segments into the live view without changing `era`. Returns `Ok(None)`
    /// if a concurrent erasure or compaction superseded the plan.
    pub fn finish_compaction(
        &mut self,
        prepared: PreparedCompaction,
    ) -> Result<Option<CompactionReport>, Fault> {
        if self.state.is_dead() {
            return Err(Fault::from(Cause::Latched));
        }
        let era = self.meta.wal_generation();
        match self.meta.publish_compaction(prepared)? {
            CompactionOutcome::Superseded => Ok(None),
            CompactionOutcome::Done(done) => {
                let done = *done;
                self.rt.on_compact(era, &done.removed, &done.added);
                self.compacted_superseded.extend(done.superseded);
                Ok(Some(done.report))
            }
        }
    }

    /// Runs one complete local compaction pass (`start_compaction` + `finish_compaction`).
    pub fn compact_now(
        &mut self,
        policy: CompactionPolicy,
    ) -> Result<Option<CompactionReport>, Fault> {
        let Some(prepared) = self.start_compaction(policy)? else {
            return Ok(None);
        };
        self.finish_compaction(prepared)
    }

    /// Reclaims superseded segment files left behind by compaction once no active scan pins them.
    pub fn reclaim_compacted(&mut self, guard: &dyn EraseGuard) -> Result<usize, Fault> {
        self.meta
            .reclaim_compacted(&self.source, &mut self.compacted_superseded, guard)
    }

    /// Direct mutable access to [`MetaSide`] for inspecting metadata tables across reopens.
    pub fn meta_mut(&mut self) -> &mut MetaSide<SimDiskHandle> {
        &mut self.meta
    }
}
