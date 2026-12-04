//! The files of one single-voter group and how they are opened.
//!
//! A group is one **write domain** (a directory owned through one [`sp_durablefs::Domain`]) holding its members, each
//! opened on a handle of the domain with a child name and no path:
//!
//! ```text
//! <domain>/wal/        the group's WAL (frames and the two-slot frontier); `wal-<n>/` after an erasure
//! <domain>/meta/       the metadata database (applied cut, receipts, entry outcomes, tombstone and deny fences);
//!                      `meta-<n>/` after an erasure
//! <domain>/CURRENT     the live generation (root-<n>, gen-<n>/ with the sealed segments and, after an erasure, the
//!                      snapshot the new files start from)
//! ```
//!
//! [`GroupStore::open`] creates a fresh domain or recovers an existing one, and does not return until the applied cut
//! reaches the certified commit point: it replays the committed-but-unapplied entries of the certified WAL prefix
//! (design section 7.1; row `D7.1-10`), which is also what makes the metadata file a cache of the log rather than its
//! authority (ruling R-20: a damaged or rolled-back metadata file is rebuilt from the log, identically, because apply
//! is deterministic). Once an erasure replaced the files (the WAL then starts after a cut and holds no entry below it),
//! the metadata file is rebuilt from the snapshot of the live generation plus the certified WAL suffix (ruling R-22).
//!
//! A domain that has no `CURRENT` was never finished: nothing was ever acknowledged from it, so its half-made members
//! are removed and creation starts again. Once `CURRENT` exists every member must open, or the open refuses.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock, mpsc};

use sp_durablefs::{
    BackgroundPass, CrashPoints, DomainDisk, DurableDisk, Error as RootError, Generation,
    GenerationRoot, MAX_MANIFEST_SEGMENTS, Member, MutableFile, PassProgress, Publication,
    ReadableMember, Verification, read_file, sealed_path,
};
use sp_model::{Cause, Code, Fault, Id, Refusal, Signal, Value};
use sp_sim::{Disk, DiskError};

use crate::apply::{ApplyState, EntryOutcome, EntryRef, Staged};
use crate::cut::{self, CutDone, CutReport};
use crate::deny::DenySet;
use crate::entry::decode_batch;
use crate::lease::FileLeases;
use crate::meta::{self, Applied, MetaError, MetaStore, ReceiptKey, Snapshot};
use crate::pool::Pool;
use crate::segment::{Segment, SegmentSet};
use crate::snapshot::{CONF_STATE_FILE, GenerationSnapshot, SNAPSHOT_FILE, SnapshotConfState};
use crate::view::{RecordSource, View};
#[cfg(feature = "testing")]
use crate::wal::core::WalCore;
use crate::wal::{
    AppendError, CreateError, Frame, GroupConfig, GroupError, HARD_STATE_LEN, HEADER_LEN,
    HardState, Locator, LogIndex, OpenError, Proven, RETAINED_FILE, ReadError, RetainPolicy,
    RetainedManifest, RetainedSegmentMeta, WalIo, WalReader, WalSegmentSummary,
};
use crate::window::{Row, Window};

/// A crash hook that can be cloned into every member of a group and shared across threads.
#[derive(Clone)]
pub struct SharedCrash(Arc<dyn CrashPoints + Send + Sync>);

impl SharedCrash {
    /// The production hook: nothing happens.
    pub fn none() -> SharedCrash {
        SharedCrash(Arc::new(sp_durablefs::NoCrash))
    }

    pub fn new(hook: impl CrashPoints + Send + Sync + 'static) -> SharedCrash {
        SharedCrash(Arc::new(hook))
    }
}

impl CrashPoints for SharedCrash {
    fn hit(&self, point: &'static str) {
        self.0.hit(point);
    }
}

/// The first file generation: the WAL and the metadata database of a domain no erasure has replaced. An erasure starts
/// the next one (a WAL that begins after the cut it chose, and a new metadata database), named by the root of the
/// generation that publishes it.
pub const FIRST_FILE_GENERATION: u64 = 1;

/// The child directories of the first file generation of a group's domain.
pub const WAL_CHILD: &str = "wal";
pub const META_CHILD: &str = "meta";

/// The child directory of the WAL of file generation `generation` (`wal`, then `wal-2`, `wal-3`, ...).
pub fn wal_child(generation: u64) -> String {
    generation_child(WAL_CHILD, generation)
}

/// The child directory of the metadata database of file generation `generation` (`meta`, then `meta-2`, ...).
pub fn meta_child(generation: u64) -> String {
    generation_child(META_CHILD, generation)
}

fn generation_child(base: &str, generation: u64) -> String {
    if generation <= FIRST_FILE_GENERATION {
        base.to_owned()
    } else {
        format!("{base}-{generation}")
    }
}

/// The `(wal_generation, meta_generation)` pair named by a root's mutable files (`None`: not a name this build
/// writes). Erasures advance both together; PR-7 retained-tail cuts advance only `wal_generation`.
fn file_generations_of(mutable: &[MutableFile]) -> Option<(u64, u64)> {
    if mutable.len() != 2 {
        return None;
    }
    let parse_dir = |name: &str, base: &str, suffix: &str| -> Option<u64> {
        let directory = name.strip_suffix(suffix)?;
        if directory == base {
            return Some(FIRST_FILE_GENERATION);
        }
        let prefix = format!("{base}-");
        let generation: u64 = directory.strip_prefix(&prefix)?.parse().ok()?;
        (generation > FIRST_FILE_GENERATION && generation_child(base, generation) == directory)
            .then_some(generation)
    };
    let wal_gen = parse_dir(&mutable[0].name, WAL_CHILD, "/frontier")?;
    let meta_gen = parse_dir(&mutable[1].name, META_CHILD, "/meta.redb")?;
    Some((wal_gen, meta_gen))
}

/// The term of a single voter's log.
pub(crate) const TERM: u64 = 1;

/// How many entries one metadata transaction of a replay applies.
const REPLAY_COHORT: usize = 1024;
/// A cut looks at this many receipts for those past their dedup window (the sweep covers the table over the cuts).
const RECEIPT_SWEEP: usize = 1024;
/// A receipt is removed this long after its `dedup_until` (a day), by the log's own clock.
const RECEIPT_GRACE_NS: u64 = 24 * 3600 * 1_000_000_000;

/// What a group is.
#[derive(Clone, Debug)]
pub struct StoreConfig {
    pub slot: sp_model::RouteSlot,
    /// The group the cursors name.
    pub group: Id,
    /// The life of this open; the completions of another are dropped.
    pub incarnation: u64,
    /// The WAL segment size.
    pub segment_bytes: u64,
    /// The name the generation root records for the domain.
    pub domain: String,
}

/// The group identity of a route slot (what the cursors it issues name): fixed by the slot, so a restart, and a later
/// version, name the same group. The low eight bytes, which the WAL records, are the slot plus one.
pub fn group_id(slot: sp_model::RouteSlot) -> Id {
    let mut bytes = *b"sp-group\0\0\0\0\0\0\0\0";
    bytes[8..].copy_from_slice(&(u64::from(slot.get()) + 1).to_be_bytes());
    Id::from_bytes(bytes).expect("a nonzero id")
}

/// The number the WAL records for a group: the low eight bytes of the group's ID.
pub fn wal_group_of(group: &Id) -> u64 {
    let mut low = [0u8; 8];
    low.copy_from_slice(&group.as_bytes()[8..]);
    u64::from_be_bytes(low)
}

/// What an open found and did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenReport {
    /// The domain was created by this open.
    pub created: bool,
    /// The applied cut the metadata store held when it was opened.
    pub meta_applied: u64,
    /// The cut of the live generation (what the sealed segments cover).
    pub sealed_cut: u64,
    /// The last certified entry of the WAL.
    pub certified: u64,
    /// Entries applied with a metadata commit (committed but not applied) and entries applied again only to rebuild
    /// the window (above the sealed cut, at or below the metadata cut).
    pub replayed_committed: u64,
    pub replayed_verified: u64,
    pub sealed_segments: usize,
    /// How much of the sealed content the generation root read at open (`None` for a domain just created).
    pub verification: Option<Verification>,
    /// The metadata store was damaged (or older than the WAL's base) and was rebuilt: from the whole log while it starts
    /// at index 0 (ruling R-20), else from the snapshot of the live generation plus the certified WAL suffix (R-22).
    pub meta_rebuilt: bool,
    /// The rebuild started from the snapshot of the live generation (the WAL starts after a cut).
    pub meta_from_snapshot: bool,
    /// The file generation of the WAL and the metadata database this open served (`1` until an erasure).
    pub file_generation: u64,
    /// The cut the WAL starts after (`0` until an erasure) and the hard state the open found.
    pub base_index: u64,
    pub hard_state: HardState,
    /// Raft `ConfState` sealed in the live generation's `conf_state.spcs` (present after a snapshot install).
    pub conf_state: Option<SnapshotConfState>,
}

/// The answer to a refused read or open of a file the store needs (ruling R-34): a refusal for want of a resource
/// (`EMFILE`, `ENFILE`, `ENOMEM`: [`DiskError::Exhausted`]) is the retryable overloaded refusal, never damage; a latched
/// domain is `latched`; any other failure to read the file is `corrupt`. This is the one place a [`DiskError`] met while
/// reading or opening becomes a fault: no site decides for itself.
pub(crate) fn read_fault(e: DiskError) -> Fault {
    Fault::from(match e {
        DiskError::Exhausted => Cause::RetryableRefusal(Refusal::Overloaded),
        DiskError::Latched => Cause::Latched,
        _ => Cause::Corrupt,
    })
}

/// The answer to a failed disk call that reads no file the store needs (a listing, a probe): as [`read_fault`] for
/// exhaustion and a latch, and nothing classified otherwise.
pub(crate) fn disk_fault(e: DiskError) -> Fault {
    match e {
        DiskError::Exhausted | DiskError::Latched => read_fault(e),
        _ => Fault::from(Cause::Untyped),
    }
}

/// The answer to a failed removal or sync of the store: a refusal for resources changed nothing and is retryable; any
/// other failure latched the domain.
pub(crate) fn write_fault(e: DiskError) -> Fault {
    match e {
        DiskError::Exhausted => read_fault(e),
        _ => Fault::from(Cause::Latched),
    }
}

pub fn wal_fault(e: GroupError) -> Fault {
    match e {
        GroupError::Read(ReadError::Io(e)) | GroupError::Open(OpenError::Io(e)) => read_fault(e),
        GroupError::Disk(e) | GroupError::Create(CreateError::Io(e))
            if e == DiskError::Exhausted =>
        {
            read_fault(e)
        }
        other => Fault::from(match other {
            GroupError::Latched(_)
            | GroupError::DomainLatched
            | GroupError::NeedsAcknowledgement
            | GroupError::Revoked => Cause::Latched,
            GroupError::HandlesBusy => Cause::RetryableRefusal(Refusal::Overloaded),
            GroupError::Retired => Cause::ReadBehind,
            GroupError::Open(_)
            | GroupError::Read(_)
            | GroupError::Append(AppendError::TruncatesCommitted { .. }) => Cause::Corrupt,
            _ => Cause::Untyped,
        }),
    }
}

/// The fault of a failed update of the verified-set record: a failed sync latched the domain.
fn record_fault(e: &DiskError) -> Fault {
    Fault::from(if matches!(e, DiskError::SyncFailed | DiskError::Latched) {
        Cause::Latched
    } else {
        Cause::Untyped
    })
}

pub fn root_fault(e: RootError) -> Fault {
    Fault::from(match e {
        RootError::Latched
        | RootError::NeedsAcknowledgement
        | RootError::Uncertain
        | RootError::PublicationUncertain(_) => Cause::Latched,
        RootError::Corrupt(_) | RootError::FailedClosed(_) => Cause::Corrupt,
        RootError::Disk(DiskError::Exhausted) => Cause::RetryableRefusal(Refusal::Overloaded),
        _ => Cause::Untyped,
    })
}

pub(crate) fn meta_fault(e: MetaError) -> Fault {
    Fault::from(match e {
        MetaError::NeedsAcknowledgement | MetaError::Disk(_) | MetaError::Revoked => Cause::Latched,
        MetaError::Exhausted => Cause::RetryableRefusal(Refusal::Overloaded),
        MetaError::Corrupt(_) => Cause::Corrupt,
        _ => Cause::Untyped,
    })
}

/// The metadata store, a pinned snapshot of it and the applied cut of the group it holds.
type Probed<X> = (
    MetaStore<DomainDisk<X>, SharedCrash>,
    Snapshot<DomainDisk<X>>,
    u64,
);

/// Opens the metadata store in the child `child` and reads the applied cut of the group: a pinned snapshot and its cut.
fn probe_meta<X>(
    disk: &DomainDisk<X>,
    crash: &SharedCrash,
    group: &Id,
    child: &str,
) -> Result<Probed<X>, MetaFailure>
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    let store = MetaStore::open_with_crash(disk.clone(), child, crash.clone())
        .map_err(MetaFailure::Open)?;
    let snapshot = store.snapshot().map_err(MetaFailure::Read)?;
    let applied = snapshot
        .applied(group)
        .map_err(MetaFailure::Read)?
        .map_or(0, |applied| applied.index);
    Ok((store, snapshot, applied))
}

/// Why the metadata store could not be opened and read.
enum MetaFailure {
    Open(MetaError),
    Read(Fault),
}

impl MetaFailure {
    fn damaged(&self) -> bool {
        match self {
            MetaFailure::Open(e) => matches!(e, MetaError::Corrupt(_)),
            MetaFailure::Read(fault) => fault.code() == Code::Corrupt,
        }
    }

    fn fault(self) -> Fault {
        match self {
            MetaFailure::Open(e) => meta_fault(e),
            MetaFailure::Read(fault) => fault,
        }
    }
}

/// What a read of one record may hold in the read pool's byte budget: a frame's size is not known from its locator.
const READ_ESTIMATE: u64 = 64 * 1024;

/// The most sealed-segment file handles a group keeps open (held only by leases of one read each).
pub const MAX_OPEN_HANDLES: usize = 16;

/// What reads go through for one file generation: the reader of its WAL, the handles of the sealed segment files and
/// the sealed files an erasure superseded (never opened again, whoever asks).
pub(crate) struct SourceInner<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    wal: WalReader<DomainDisk<X>>,
    disk: DomainDisk<X>,
    root: PathBuf,
    /// The handles of the sealed segment files being read: bounded, each held by the lease of one read.
    files: FileLeases,
    /// The file generation of the WAL and the metadata this reads; a view of another one is read no more.
    era: u64,
    retired: Mutex<BTreeSet<String>>,
}

impl<X: DurableDisk + Send + 'static> SourceInner<X>
where
    X::File: Send + Sync + 'static,
{
    fn frame(&self, at: &Locator) -> Result<Vec<u8>, Fault> {
        self.wal
            .read_frame(at)
            .map(|frame| frame.payload)
            .map_err(wal_fault)
    }

    fn segment_bytes(&self, path: &str, offset: u64, len: u32) -> Result<Vec<u8>, Fault> {
        // a file an erasure superseded is not opened again, by any view: a read that names one is the retryable `stale`
        if self
            .retired
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(path)
        {
            return Err(Fault::from(Cause::ReadBehind));
        }
        // a handle is leased for this one read: its first read opens the file under the disk mutex (with the lease
        // table unlocked), every later one reads on the handle that is open
        let lease = self
            .files
            .lease(path, || self.disk.open_reader(&self.root.join(path)))?;
        let mut bytes = vec![0u8; len as usize];
        lease
            .reader()
            .read_exact_at(offset, &mut bytes)
            .map_err(read_fault)?;
        Ok(bytes)
    }

    fn read_full_segment(&self, path: &str) -> Result<Vec<u8>, Fault> {
        if self
            .retired
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(path)
        {
            return Err(Fault::from(Cause::ReadBehind));
        }
        let lease = self
            .files
            .lease(path, || self.disk.open_reader(&self.root.join(path)))?;
        let len = usize::try_from(lease.reader().size().map_err(read_fault)?)
            .map_err(|_| Fault::from(Cause::Corrupt))?;
        let mut bytes = vec![0u8; len];
        if len > 0 {
            lease
                .reader()
                .read_exact_at(0, &mut bytes)
                .map_err(read_fault)?;
        }
        Ok(bytes)
    }
}

/// The readers of a file generation an erasure replaced: what its reclamation waits for before it removes the files.
pub struct Retired<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    inner: Arc<SourceInner<X>>,
}

impl<X: DurableDisk + Send + 'static> Clone for Retired<X>
where
    X::File: Send + Sync + 'static,
{
    fn clone(&self) -> Retired<X> {
        Retired {
            inner: self.inner.clone(),
        }
    }
}

impl<X: DurableDisk + Send + 'static> Retired<X>
where
    X::File: Send + Sync + 'static,
{
    /// Closes the idle handles of the replaced generation and waits, as long as `ctx` allows, for the reads that hold
    /// one. New opens on it are refused meanwhile: they are the new generation's.
    pub(crate) fn drain(
        &self,
        ctx: &sp_model::Ctx,
        clock: &dyn sp_sim::Clock,
    ) -> Result<(), Fault> {
        let files = self.inner.files.drain(ctx, clock);
        let wal = self.inner.wal.drain_handles(ctx, clock);
        files.and(wal)
    }

    /// The files a read still holds a handle on, as the paths the handles were leased under.
    pub fn held(&self) -> Vec<String> {
        let mut held = self.inner.files.open_paths();
        held.extend(self.inner.wal.open_paths());
        held
    }

    /// The handles of the replaced generation that are open now.
    pub fn handles(&self) -> usize {
        self.inner.files.open_handles() + self.inner.wal.open_handles()
    }
}

/// Where a view's records are read from: the WAL frames by locator and the sealed segment files, on handles of their
/// own that never wait for the write domain's disk mutex (ruling R-21), and, in production, on the bounded read pool, so
/// a read never runs on an owner loop. An erasure installs the readers of the next file generation in place.
pub struct StoreSource<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    inner: RwLock<Arc<SourceInner<X>>>,
    pool: Option<Arc<Pool>>,
}

impl<X: DurableDisk + Send + 'static> StoreSource<X>
where
    X::File: Send + Sync + 'static,
{
    pub(crate) fn new(
        wal: WalReader<DomainDisk<X>>,
        disk: DomainDisk<X>,
        root: PathBuf,
        era: u64,
        pool: Option<Arc<Pool>>,
    ) -> StoreSource<X> {
        StoreSource {
            inner: RwLock::new(Arc::new(SourceInner {
                wal,
                disk,
                root,
                files: FileLeases::new(MAX_OPEN_HANDLES),
                era,
                retired: Mutex::new(BTreeSet::new()),
            })),
            pool,
        }
    }

    fn current(&self) -> Arc<SourceInner<X>> {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Installs the readers of file generation `era` (its WAL reader, no handle open) and refuses, from now on, to open
    /// the sealed files in `retire` (and every file retired before). Returns the readers of the generation replaced.
    pub(crate) fn reinstall(
        &self,
        wal: WalReader<DomainDisk<X>>,
        era: u64,
        retire: &[String],
    ) -> Retired<X> {
        let old = self.current();
        let mut retired = old
            .retired
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        retired.extend(retire.iter().cloned());
        let next = Arc::new(SourceInner {
            wal,
            disk: old.disk.clone(),
            root: old.root.clone(),
            files: FileLeases::new(MAX_OPEN_HANDLES),
            era,
            retired: Mutex::new(retired),
        });
        *self.inner.write().unwrap_or_else(PoisonError::into_inner) = next;
        // from here nothing opens or leases a file of the replaced generation, whichever job still holds its readers
        // (a job queued on the read pool before the swap included): the check is made under the table's own mutex, the
        // one every open and every lease takes, so an open either began before (listed, counted, waited for) or is refused
        old.files.retire();
        old.wal.retire();
        Retired { inner: old }
    }

    /// Lets go of the retired paths in `gone` (the files are removed: nothing can open them any more).
    pub fn forget_retired(&self, gone: &[String]) {
        let inner = self.current();
        let mut retired = inner.retired.lock().unwrap_or_else(PoisonError::into_inner);
        for path in gone {
            retired.remove(path);
        }
    }

    /// Reads a complete sealed segment file off-owner through the bounded handle lease table
    /// (outside the domain's disk mutex once opened, ruling R-21).
    pub fn read_full_segment(&self, path: &str) -> Result<Vec<u8>, Fault> {
        let path = path.to_owned();
        self.offloaded(move |inner| inner.read_full_segment(&path))
    }

    /// Closes an idle leased handle for `path` if no active read uses it; returns `true` when
    /// no handle or in-progress open remains on `path`.
    pub(crate) fn try_close_idle_segment(&self, path: &str) -> bool {
        self.current().files.try_close_idle(path)
    }

    /// The handles of sealed segment files open now (never more than [`MAX_OPEN_HANDLES`]).
    pub fn open_handles(&self) -> usize {
        self.current().files.open_handles()
    }

    /// The handles of WAL segments open now (never more than [`crate::wal::io::MAX_OPEN_READERS`]).
    pub fn open_wal_handles(&self) -> usize {
        self.current().wal.open_handles()
    }

    /// Closes the idle handles of sealed segment files and of the WAL (fencing new opens meanwhile) and waits, as long as
    /// `ctx` allows, for the leases still out.
    pub fn drain_handles(
        &self,
        ctx: &sp_model::Ctx,
        clock: &dyn sp_sim::Clock,
    ) -> Result<(), Fault> {
        let inner = self.current();
        // both are drained whatever the first answers: a context that ended leaves the WAL's leases out as well
        let files = inner.files.drain(ctx, clock);
        let wal = inner.wal.drain_handles(ctx, clock);
        files.and(wal)
    }

    /// Runs `read` on the read pool when there is one (a full queue is a retryable refusal at once), else inline.
    fn offloaded<T: Send + 'static>(
        &self,
        read: impl FnOnce(&SourceInner<X>) -> Result<T, Fault> + Send + 'static,
    ) -> Result<T, Fault> {
        let inner = self.current();
        let Some(pool) = &self.pool else {
            return read(&inner);
        };
        let (tx, rx) = mpsc::sync_channel(1);
        pool.submit(
            READ_ESTIMATE,
            Box::new(move || {
                let _ = tx.send(read(&inner));
            }),
        )
        .map_err(|_| Fault::from(Cause::RetryableRefusal(Refusal::Overloaded)))?;
        rx.recv()
            .unwrap_or_else(|_| Err(Fault::from(Cause::Closing)))
    }
}

impl<X: DurableDisk + Send + 'static> RecordSource for StoreSource<X>
where
    X::File: Send + Sync + 'static,
{
    fn gate(&self) -> Result<(), Fault> {
        self.current().wal.gate().map_err(wal_fault)
    }

    fn frame(&self, at: &Locator) -> Result<Vec<u8>, Fault> {
        let at = *at;
        self.offloaded(move |inner| inner.frame(&at))
    }

    fn segment_bytes(&self, path: &str, offset: u64, len: u32) -> Result<Vec<u8>, Fault> {
        let path = path.to_owned();
        self.offloaded(move |inner| inner.segment_bytes(&path, offset, len))
    }

    fn era(&self) -> u64 {
        self.current().era
    }
}

/// The identities of the mutable files a generation root records when WAL and metadata share `file_generation`.
pub(crate) fn mutable_files(group: &Id, file_generation: u64) -> Vec<MutableFile> {
    mutable_files_pair(group, file_generation, file_generation)
}

/// The identities of the mutable files a generation root records for `(wal_generation, meta_generation)`.
pub(crate) fn mutable_files_pair(
    group: &Id,
    wal_generation: u64,
    meta_generation: u64,
) -> Vec<MutableFile> {
    let incarnation = u128::from_be_bytes(*group.as_bytes());
    [
        format!("{}/frontier", wal_child(wal_generation)),
        format!("{}/meta.redb", meta_child(meta_generation)),
    ]
    .into_iter()
    .map(|name| MutableFile {
        name,
        incarnation,
        format_version: 1,
        initial_state: b"empty".to_vec(),
    })
    .collect()
}

/// The metadata side of a group: the metadata store, the apply state, the generation root and a reader of the WAL. One
/// ordered logical worker owns it; it is the only thing that writes the metadata store. (The erasure of
/// [`crate::erase`] works on its fields, which is why they are visible in the crate.)
pub struct MetaSide<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    /// `None` only while an erasure moves to the next database (the store is closed first: a write domain has one).
    pub(crate) store: Option<MetaStore<DomainDisk<X>, SharedCrash>>,
    pub(crate) root: GenerationRoot<DomainDisk<X>, SharedCrash>,
    pub(crate) reader: WalReader<DomainDisk<X>>,
    pub(crate) disk: DomainDisk<X>,
    pub(crate) apply: ApplyState,
    pub(crate) group: Id,
    pub(crate) config: StoreConfig,
    pub(crate) crash: SharedCrash,
    /// The rows applied since the last cut (what the next cut seals).
    pub(crate) unsealed: Vec<Row>,
    /// The generation of the root that is live.
    pub(crate) generation: u64,
    /// The file generation of the live WAL (`1` until an erasure or retained-tail cut rotates it).
    pub(crate) wal_generation: u64,
    /// The file generation of the live metadata database (`1` until an erasure replaces it).
    pub(crate) meta_generation: u64,
    /// The snapshot file of the live generation (`None` until an erasure made one).
    pub(crate) snapshot_path: Option<String>,
    /// The reservation/barrier snapshot file of the live generation (`None` when absent).
    pub(crate) reservation_snapshot_path: Option<String>,
    /// The Raft `ConfState` file of the live generation (`None` until a snapshot install wrote one).
    pub(crate) conf_state_path: Option<String>,
    /// Decoded Raft `ConfState` of the live generation, if present.
    pub(crate) conf_state: Option<SnapshotConfState>,
    /// The retained-tail manifest file of the live generation (`None` when no WAL segments are retained).
    pub(crate) retained_path: Option<String>,
    /// Decoded canonical manifest of the read-only retained WAL segments currently pinned by the live generation.
    pub(crate) retained: Option<RetainedManifest>,
    pub(crate) applied: u64,
    /// The highest admission time of the batches applied: the log's own clock.
    pub(crate) admitted_high: u64,
    /// Where the sweep over the receipts goes on at the next cut.
    pub(crate) receipt_cursor: Option<[u8; meta::RECEIPT_KEY_LEN]>,
    /// The background verification pass that is running (see [`MetaSide::verify_step`]).
    pub(crate) pass: Option<BackgroundPass>,
    /// An erasure whose generation the root published and whose read-back could not be made (the descriptor table stayed
    /// full): the files of the new generation are staged and the root names them, but the old ones are still what this
    /// object serves. The owner's background retry or the next erasure of the group finishes it first (ruling R-34);
    /// the group stays stopped until then, and an open finds the published generation as after a crash at `root_committed`.
    pub(crate) pending: Option<Box<crate::erase::PendingInstall<X>>>,
}

/// Everything an open hands to the driver.
pub struct Opened<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    pub wal: WalIo<DomainDisk<X>, SharedCrash>,
    pub meta: MetaSide<X>,
    pub proven: Proven,
    /// Canonical in-memory log index covering retained read-only WAL segments and the live WAL.
    pub log_index: LogIndex,
    /// Per-segment certified summaries of the live WAL generation (used by PR-7 cuts without rescanning).
    pub segment_summaries: Vec<WalSegmentSummary>,
    /// Reads the records behind the rows of a view (a handle of its own).
    pub source: Arc<StoreSource<X>>,
    /// The view the open rebuilt: the sealed segments and the window above them, at the certified commit point.
    pub view: View,
    pub applied: u64,
    pub report: OpenReport,
    /// The terminal outcomes of the entries this open applied (committed in the log, not applied before the crash), in
    /// log order: the durable apply transactions an observer of the open witnessed.
    pub replayed: Vec<(u64, EntryOutcome)>,
    /// Whether the write domain still serves (not latched, not acknowledged since this open): what the owner reads in
    /// the step that releases a reply.
    pub serving: crate::group::DomainGate,
    /// The deny set the log holds, after the replay: the owner publishes it before the group serves.
    pub deny: Arc<DenySet>,
    /// All surviving certified WAL entries `(index, term, locator, payload)` above `log_index.anchor().0`,
    /// populated by [`GroupStore::open_replicated`] (including any uncommitted suffix above `hard_state.commit`)
    /// so `ReplicaCore` and `GroupCore` recover the full Raft log and locators without double reading.
    pub wal_entries: Vec<(u64, u64, Locator, Vec<u8>)>,
}

/// Opening a group.
pub struct GroupStore;

/// Ruling R-22: whether the WAL is a complete authoritative source to rebuild the metadata from. It is only while it
/// starts at index 0 (nothing was reclaimed); otherwise `corrupt`, and the open deletes nothing.
pub fn check_rebuild_source(wal_base_index: u64) -> Result<(), Fault> {
    if wal_base_index == 0 {
        Ok(())
    } else {
        Err(Fault::from(Cause::Corrupt))
    }
}

/// Removes the files of a half-made child directory (a domain without `CURRENT` was never finished).
pub(crate) fn clear_child<X>(disk: &mut DomainDisk<X>, child: &str) -> Result<(), Fault>
where
    X: DurableDisk + Send + 'static,
{
    let dir = disk.root().join(child);
    let names = match disk.list(&dir) {
        Ok(names) => names,
        Err(DiskError::NotFound) => return Ok(()),
        Err(e) => return Err(disk_fault(e)),
    };
    for name in &names {
        disk.remove_if_exists(&dir.join(name))
            .map_err(write_fault)?;
    }
    if !names.is_empty() {
        disk.sync_dir(&dir).map_err(write_fault)?;
    }
    Ok(())
}

/// What the metadata store is rebuilt from when it is damaged (rulings R-20 and R-22).
enum RebuildSource {
    /// The whole log, replayed from its first entry (it starts at index 0: nothing was ever reclaimed).
    WholeWal,
    /// The snapshot of the live generation; the certified WAL suffix is replayed on top of it.
    Snapshot,
}

/// Whether the metadata store can be rebuilt, and from what: the whole log while it starts at index 0, else the snapshot
/// of the live generation, which must say the WAL's own base. With neither complete the answer is `corrupt` and
/// **nothing has been deleted**: the caller deletes the damaged database only after this returned.
fn rebuild_source(
    wal_base_index: u64,
    snapshot: Option<&GenerationSnapshot>,
) -> Result<RebuildSource, Fault> {
    if check_rebuild_source(wal_base_index).is_ok() {
        return Ok(RebuildSource::WholeWal);
    }
    match snapshot {
        Some(snapshot) if snapshot.base_index == wal_base_index => Ok(RebuildSource::Snapshot),
        _ => Err(Fault::from(Cause::Corrupt)),
    }
}

/// The snapshot file of the live generation, decoded and checked against the WAL it starts: the one snapshot among the
/// sealed files, of this group and `meta_generation`, naming the cut it started from. Returns its path with it.
fn load_snapshot<X>(
    disk: &DomainDisk<X>,
    generation: &Generation,
    group: &Id,
    wal_generation: u64,
    meta_generation: u64,
    proven: &Proven,
) -> Result<(String, GenerationSnapshot), Fault>
where
    X: DurableDisk + Send + 'static,
{
    let suffix = format!("/{SNAPSHOT_FILE}");
    let mut found = generation
        .sealed
        .iter()
        .filter(|file| file.path.ends_with(&suffix));
    let (Some(file), None) = (found.next(), found.next()) else {
        return Err(Fault::from(Cause::Corrupt));
    };
    let mut loader = disk.clone();
    let base = loader.root();
    let bytes = read_file(&mut loader, &base.join(&file.path)).map_err(read_fault)?;
    let snapshot = GenerationSnapshot::decode(&bytes)?;
    let base_ok = if wal_generation == meta_generation {
        snapshot.base_index == proven.base_index && snapshot.base_term == proven.base_term
    } else {
        snapshot.base_index <= proven.base_index
    };
    if snapshot.group != *group || snapshot.file_generation != meta_generation || !base_ok {
        return Err(Fault::from(Cause::Corrupt));
    }
    Ok((file.path.clone(), snapshot))
}

/// Loads `gen-<n>/conf_state.spcs` from the live generation if present (`D7.1-19`, `D7.1-26`).
fn load_conf_state<X>(
    disk: &DomainDisk<X>,
    generation: &Generation,
) -> Result<Option<(String, SnapshotConfState)>, Fault>
where
    X: DurableDisk + Send + 'static,
{
    let suffix = format!("/{CONF_STATE_FILE}");
    let mut found = generation
        .sealed
        .iter()
        .filter(|file| file.path.ends_with(&suffix));
    let Some(file) = found.next() else {
        return Ok(None);
    };
    if found.next().is_some() {
        return Err(Fault::from(Cause::Corrupt));
    }
    let mut loader = disk.clone();
    let base = loader.root();
    let bytes = read_file(&mut loader, &base.join(&file.path)).map_err(read_fault)?;
    let cs = SnapshotConfState::decode(&bytes)?;
    Ok(Some((file.path.clone(), cs)))
}

/// Loads `gen-<n>/reservations.sprl` from the live generation if present (`C12-10`, `C12-14`).
fn load_reservation_snapshot<X>(
    disk: &DomainDisk<X>,
    generation: &Generation,
    group: &Id,
) -> Result<Option<(String, crate::reservation::ReservationSnapshot)>, Fault>
where
    X: DurableDisk + Send + 'static,
{
    let suffix = format!("/{}", crate::reservation::RESERVATION_SNAPSHOT_FILE);
    let mut found = generation
        .sealed
        .iter()
        .filter(|file| file.path.ends_with(&suffix));
    let Some(file) = found.next() else {
        return Ok(None);
    };
    if found.next().is_some() {
        return Err(Fault::from(Cause::Corrupt));
    }
    let mut loader = disk.clone();
    let base = loader.root();
    let bytes = read_file(&mut loader, &base.join(&file.path)).map_err(read_fault)?;
    let snap = crate::reservation::ReservationSnapshot::decode(&bytes)?;
    if snap.group != *group {
        return Err(Fault::from(Cause::Corrupt));
    }
    Ok(Some((file.path.clone(), snap)))
}

/// Whether a sealed file path is an adopted read-only WAL segment from a superseded WAL generation.
pub(crate) fn is_retained_wal_segment(path: &str) -> bool {
    let Some((dir, file)) = path.split_once('/') else {
        return false;
    };
    (dir == WAL_CHILD || dir.starts_with("wal-"))
        && crate::wal::segment::parse_segment_name(file).is_some()
}

/// Loads and cross-checks the retained-tail provenance file (`gen-<n>/retained.sprt`) against the live generation's
/// sealed-file set: every listed retained WAL segment must match its pinned `(len, sha256)` in `generation.sealed` and
/// no orphan adopted WAL segment may appear outside the manifest.
fn load_retained<X>(
    disk: &DomainDisk<X>,
    generation: &Generation,
    group: &Id,
    wal_generation: u64,
) -> Result<Option<(String, RetainedManifest)>, Fault>
where
    X: DurableDisk + Send + 'static,
{
    let suffix = format!("/{RETAINED_FILE}");
    let mut found = generation
        .sealed
        .iter()
        .filter(|file| file.path.ends_with(&suffix));
    let first = found.next();
    if found.next().is_some() {
        return Err(Fault::from(Cause::Corrupt));
    }
    let adopted: std::collections::BTreeMap<&str, (u64, [u8; 32])> = generation
        .sealed
        .iter()
        .filter(|file| is_retained_wal_segment(&file.path))
        .map(|file| (file.path.as_str(), (file.len, file.digest)))
        .collect();
    let Some(file) = first else {
        if !adopted.is_empty() {
            return Err(Fault::from(Cause::Corrupt));
        }
        return Ok(None);
    };
    let mut loader = disk.clone();
    let base = loader.root();
    let bytes = read_file(&mut loader, &base.join(&file.path)).map_err(read_fault)?;
    let manifest = RetainedManifest::decode(&bytes)?;
    if manifest.group != *group || manifest.live_wal_generation != wal_generation {
        return Err(Fault::from(Cause::Corrupt));
    }
    if manifest.segments.len() != adopted.len() {
        return Err(Fault::from(Cause::Corrupt));
    }
    for seg in &manifest.segments {
        let Some(&(sealed_len, sealed_digest)) = adopted.get(seg.path.as_str()) else {
            return Err(Fault::from(Cause::Corrupt));
        };
        if sealed_len != seg.certified_len || sealed_digest != seg.sha256 {
            return Err(Fault::from(Cause::Corrupt));
        }
    }
    Ok(Some((file.path.clone(), manifest)))
}

/// Whether a sealed file is a segment (the files of a generation are segments and, after an erasure, one snapshot).
fn is_segment(path: &str) -> bool {
    path.ends_with(".seg")
}

/// The creation-complete mark of a write domain (a file of the domain root, written last by the creation).
const CREATED_FILE: &str = "CREATED";
/// The identity file of a write domain (ruling R-19).
const DOMAIN_FILE: &str = "DOMAIN";

/// What the creation-complete mark of a domain says: its magic and version, then the bytes of its identity file.
fn creation_mark_of(identity: &[u8]) -> Vec<u8> {
    let mut mark = b"SPCR".to_vec();
    mark.extend_from_slice(&1u32.to_le_bytes());
    mark.extend_from_slice(identity);
    mark
}

/// A file of the domain root: `None` when it is not there, `corrupt` when it cannot be read.
fn read_root_file<X>(disk: &DomainDisk<X>, name: &str) -> Result<Option<Vec<u8>>, Fault>
where
    X: DurableDisk + Send + 'static,
{
    let mut reader = disk.clone();
    let path = reader.root().join(name);
    match read_file(&mut reader, &path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(DiskError::NotFound) => Ok(None),
        Err(e) => Err(read_fault(e)),
    }
}

/// Whether the creation-complete mark is there and says this domain's identity; a mark that does not (another
/// domain's, damaged) is `corrupt`, never taken for an absent one.
fn creation_mark<X>(disk: &DomainDisk<X>) -> Result<bool, Fault>
where
    X: DurableDisk + Send + 'static,
{
    let identity = read_root_file(disk, DOMAIN_FILE)?.ok_or_else(|| Fault::from(Cause::Corrupt))?;
    match read_root_file(disk, CREATED_FILE)? {
        None => Ok(false),
        Some(mark) if mark == creation_mark_of(&identity) => Ok(true),
        Some(_) => Err(Fault::from(Cause::Corrupt)),
    }
}

fn write_creation_mark<X>(disk: &DomainDisk<X>) -> Result<(), Fault>
where
    X: DurableDisk + Send + 'static,
{
    let identity = read_root_file(disk, DOMAIN_FILE)?.ok_or_else(|| Fault::from(Cause::Corrupt))?;
    // a refused create of the temporary file replaced nothing (ruling R-39): the retryable refusal on a healthy domain;
    // every other failure leaves the mark in an unknown state
    match disk
        .clone()
        .replace_in_root(CREATED_FILE, &creation_mark_of(&identity))
    {
        Ok(()) => Ok(()),
        Err(sp_durablefs::ReplaceError::Unchanged(e @ DiskError::Exhausted)) => Err(read_fault(e)),
        Err(_) => Err(Fault::from(Cause::Latched)),
    }
}

/// Whether the member file `name` is in the child directory `dir` of the domain: `corrupt` when it cannot be listed.
fn member_present<X>(disk: &DomainDisk<X>, dir: &str, name: &str) -> Result<bool, Fault>
where
    X: DurableDisk + Send + 'static,
{
    let path = disk.root().join(dir);
    match Disk::list(disk, &path) {
        Ok(names) => Ok(names.iter().any(|n| n == name)),
        Err(DiskError::NotFound) => Ok(false),
        Err(e) => Err(read_fault(e)),
    }
}
impl GroupStore {
    /// Creates or recovers the group in the write domain behind `disk` (a handle of a domain opened by the caller).
    pub fn open<X>(
        disk: DomainDisk<X>,
        config: &StoreConfig,
        crash: SharedCrash,
        reads: Option<Arc<Pool>>,
    ) -> Result<Opened<X>, Fault>
    where
        X: DurableDisk + Send + 'static,
        X::File: Send + Sync + 'static,
    {
        GroupStore::open_with_mode(disk, config, crash, reads, false)
    }

    /// Creates or recovers a replicated Raft group in the write domain behind `disk` (Task 2.16, `D7.1-21`).
    ///
    /// Unlike [`GroupStore::open`], recovery replays committed-unapplied entries strictly up to
    /// `proven.hard_state.commit` (never applying uncommitted suffix entries above `commit`), refuses
    /// any log where `hard_state.commit > proven.last_index` (`Cause::Corrupt`), and populates
    /// [`Opened::wal_entries`] with every surviving certified entry so `ReplicaCore` and `GroupCore`
    /// restore Raft state, `ConfState`, applied cut, and uncommitted suffix consistently before serving.
    pub fn open_replicated<X>(
        disk: DomainDisk<X>,
        config: &StoreConfig,
        crash: SharedCrash,
        reads: Option<Arc<Pool>>,
    ) -> Result<Opened<X>, Fault>
    where
        X: DurableDisk + Send + 'static,
        X::File: Send + Sync + 'static,
    {
        GroupStore::open_with_mode(disk, config, crash, reads, true)
    }

    fn open_with_mode<X>(
        disk: DomainDisk<X>,
        config: &StoreConfig,
        crash: SharedCrash,
        reads: Option<Arc<Pool>>,
        replicated: bool,
    ) -> Result<Opened<X>, Fault>
    where
        X: DurableDisk + Send + 'static,
        X::File: Send + Sync + 'static,
    {
        let wal_group = wal_group_of(&config.group);
        let mut root = GenerationRoot::open_with_crash(disk.clone(), &config.domain, crash.clone())
            .map_err(root_fault)?;
        let current = root.current().map_err(root_fault)?;
        // A domain whose creation completed carries a durable mark (bound to its identity file, ruling R-19): with it, a
        // missing root is not "a creation that never finished" but a loss of what was acknowledged, and the open refuses
        // (`corrupt`) before it deletes or creates anything.
        let marked = creation_mark(&disk)?;
        if marked && current.is_none() {
            return Err(Fault::from(Cause::Corrupt));
        }
        // The file generations of the WAL and the metadata database: the first, or the ones the mutable files of the
        // live root name. A root of another format, of another group or naming files this build does not write is
        // refused.
        let (wal_generation, meta_generation) = match &current {
            None => (FIRST_FILE_GENERATION, FIRST_FILE_GENERATION),
            Some(opened) => match file_generations_of(&opened.generation.mutable) {
                Some((w, m))
                    if opened.generation.mutable == mutable_files_pair(&config.group, w, m) =>
                {
                    (w, m)
                }
                _ => return Err(Fault::from(Cause::Corrupt)),
            },
        };
        // with the mark, the log's frontier a completed creation made is there (the metadata database is derived state
        // and is handled with the rebuild rules below)
        if marked && !member_present(&disk, &wal_child(wal_generation), "frontier")? {
            return Err(Fault::from(Cause::Corrupt));
        }
        let wal_config = GroupConfig {
            group: wal_group,
            generation: wal_generation,
            incarnation: config.incarnation,
            segment_bytes: config.segment_bytes,
        };
        let mut wal = WalIo::open_with_crash(
            disk.clone(),
            &wal_child(wal_generation),
            wal_config,
            crash.clone(),
        )
        .map_err(wal_fault)?;
        let (proven, log_index, segment_summaries, retained, created, opened) = match current {
            None => {
                // A domain that never finished its creation holds nothing anyone was told about: start again.
                let mut clearing = disk.clone();
                for child in [
                    wal_child(FIRST_FILE_GENERATION),
                    meta_child(FIRST_FILE_GENERATION),
                ] {
                    clear_child(&mut clearing, &child)?;
                }
                let init_hs = if replicated {
                    HardState::default()
                } else {
                    HardState {
                        term: TERM,
                        vote: 0,
                        commit: 0,
                    }
                };
                let proven = wal.create(0, 0, init_hs).map_err(wal_fault)?;
                let index = LogIndex::empty(proven.base_index, proven.base_term);
                (proven, index, Vec::new(), None, true, None)
            }
            Some(opened) => {
                let retained =
                    load_retained(&disk, &opened.generation, &config.group, wal_generation)?;
                let recovered = if let Some((_, manifest)) = &retained {
                    let (live_base_index, live_base_term) = wal.peek_base().map_err(wal_fault)?;
                    let retained_index = manifest.replay_segments(
                        &mut disk.clone(),
                        wal_group,
                        live_base_index,
                        live_base_term,
                    )?;
                    wal.recover_with_retained(Some(&retained_index))
                        .map_err(wal_fault)?
                } else {
                    wal.recover().map_err(wal_fault)?
                };
                (
                    recovered.proven,
                    recovered.index,
                    recovered.segment_summaries,
                    retained,
                    false,
                    Some(opened),
                )
            }
        };
        // After an erasure the metadata database and files start from a snapshot: it must be there, be this group's
        // and this metadata generation's, and match the cut it started from. An open that finds otherwise refuses.
        let snapshot = match &opened {
            Some(opened) if meta_generation > FIRST_FILE_GENERATION => Some(load_snapshot(
                &disk,
                &opened.generation,
                &config.group,
                wal_generation,
                meta_generation,
                &proven,
            )?),
            _ => None,
        };
        let conf_state = match &opened {
            Some(opened) => load_conf_state(&disk, &opened.generation)?,
            None => None,
        };
        let reservation_snapshot = match &opened {
            Some(opened) => load_reservation_snapshot(&disk, &opened.generation, &config.group)?,
            None => None,
        };
        let meta_dir = meta_child(meta_generation);
        // The metadata store is derived state (rulings R-20 and R-22): an open that finds it damaged, or older than the
        // log's available base (nothing can replay what the log no longer holds), rebuilds it only from a complete
        // authoritative source: the whole log while it starts at index 1 (`anchor == 0`), else the snapshot of the live
        // generation plus the certified WAL suffix. [`rebuild_source`] refuses (`corrupt`) before anything is deleted
        // when neither is complete.
        // Missing metadata is damage: with the creation mark it is rebuilt when the source is complete (checked before
        // anything is created) and refused otherwise.
        let available_base = log_index.anchor().0;
        if marked && !member_present(&disk, &meta_dir, "meta.redb")? {
            rebuild_source(
                available_base,
                snapshot.as_ref().map(|(_, snapshot)| snapshot),
            )?;
        }
        let first = probe_meta(&disk, &crash, &config.group, &meta_dir);
        let rebuild = opened.is_some()
            && match &first {
                Ok((_, _, applied)) => available_base > 0 && *applied < available_base,
                Err(failure) => failure.damaged(),
            };
        let (store, meta_snapshot, meta_applied, meta_rebuilt, meta_from_snapshot) = if rebuild {
            drop(first);
            let source = rebuild_source(
                available_base,
                snapshot.as_ref().map(|(_, snapshot)| snapshot),
            )?;
            clear_child(&mut disk.clone(), &meta_dir)?;
            let from_snapshot = matches!(source, RebuildSource::Snapshot);
            if let (true, Some((_, snapshot))) = (from_snapshot, &snapshot) {
                let mut fresh = MetaStore::open_with_crash(disk.clone(), &meta_dir, crash.clone())
                    .map_err(meta_fault)?;
                snapshot.restore(&mut fresh)?;
                if let Some((_, rs)) = &reservation_snapshot {
                    fresh.commit(|tx| {
                        for rec in &rs.consumed {
                            tx.put_consumed_reservation(rec)?;
                        }
                        for rec in &rs.cancelled {
                            tx.put_cancel_fence(rec)?;
                        }
                        for rec in &rs.barriers {
                            tx.put_slot_barrier(rec)?;
                        }
                        if rs.effect_cursor > 0 {
                            tx.set_effect_cursor(&config.group, rs.effect_cursor)?;
                        }
                        Ok(())
                    })?;
                }
                fresh.close()?;
            }
            let (store, snapshot, applied) =
                probe_meta(&disk, &crash, &config.group, &meta_dir).map_err(MetaFailure::fault)?;
            (store, snapshot, applied, true, from_snapshot)
        } else {
            let (store, snapshot, applied) = first.map_err(MetaFailure::fault)?;
            (store, snapshot, applied, false, false)
        };
        let retained_ref = retained.as_ref().map(|(_, m)| m);
        let reader = wal.reader().map_err(wal_fault)?.with_retained(retained_ref);

        // the generation: created now, or the live one
        let (generation, sealed_cut, sealed_files, verification) = match &opened {
            None => {
                root.commit(
                    1,
                    None,
                    &Publication {
                        cut: 0,
                        deny_generation: 0,
                        mutable: mutable_files_pair(&config.group, wal_generation, meta_generation),
                        remove: Vec::new(),
                    },
                )
                .map_err(root_fault)?;
                (1, 0, Vec::new(), None)
            }
            Some(opened) => (
                opened.generation.generation,
                opened.generation.cut,
                opened
                    .generation
                    .sealed
                    .iter()
                    .map(|f| f.path.clone())
                    .collect::<Vec<_>>(),
                Some(opened.verification),
            ),
        };

        let mut apply = ApplyState::new(config.group, wal_generation);
        apply.set_sealed_cut(sealed_cut);
        // the fences the metadata store holds; the entries above its applied cut that the open replays add theirs
        let (mut denies, mut tombstones, mut epochs) = (Vec::new(), Vec::new(), Vec::new());
        meta_snapshot.each_deny(|key, deny| denies.push((key, deny)))?;
        meta_snapshot.each_tombstone(|key, tombstone| tombstones.push((key, tombstone)))?;
        meta_snapshot.each_org_epoch(|org, epoch| epochs.push((org, epoch)))?;
        apply.load_deny(DenySet::from_stored(&denies, &tombstones, &epochs));
        meta_snapshot.each_consumed_reservation(|rec| apply.load_consumed_reservation(rec))?;
        meta_snapshot.each_cancel_fence(|rec| apply.load_cancel_fence(rec))?;
        meta_snapshot.each_slot_barrier(|rec| apply.load_slot_barrier(rec))?;
        let persisted_effect_cursor = meta_snapshot.effect_cursor(&config.group)?;
        apply
            .reservations_mut()
            .set_effect_cursor(persisted_effect_cursor);
        let reservation_snapshot_path = if let Some((path, res_snap)) = reservation_snapshot {
            apply.load_reservation_snapshot(&res_snap);
            Some(path)
        } else {
            None
        };
        // If this group previously persisted consumed quota reservations, keep single-use
        // reservation enforcement active automatically across reopens (`C03-8`, `C12-2`).
        if !apply.reservations().consumed_map().is_empty() {
            apply.set_enforce_reservations(true);
        }
        let mut segments = Vec::new();
        let mut loader = disk.clone();
        let base = loader.root();
        for path in sealed_files.iter().filter(|path| is_segment(path)) {
            let bytes = read_file(&mut loader, &base.join(path)).map_err(read_fault)?;
            let segment = Segment::open_with(path, &bytes, |header, row| {
                // Only load samples at or below `meta_applied`; entries above `meta_applied`
                // (e.g. during metadata rebuild or selector rollback) are replayed in log order
                // below and must not see future sealed series or samples ahead of their position.
                if row.index <= meta_applied
                    && header.kind == Signal::Metric
                    && let sp_model::Payload::Sample(value) = &row.record.payload
                {
                    let (key, sample) = ApplyState::sample_key(
                        &header.org,
                        &header.project,
                        &row.record.owner_key,
                        row.record.time_ns,
                        value.clone(),
                    );
                    apply.load_sample(key, sample);
                }
            })?;
            segments.push(Arc::new(segment));
        }

        let certified = proven.last_index;
        if proven.hard_state.commit > certified {
            // hard state names a committed entry that the WAL no longer holds: refuse, never serve (`D7.1-21`)
            return Err(Fault::from(Cause::Corrupt));
        }
        let commit_target = if replicated {
            proven.hard_state.commit
        } else {
            certified
        };
        if meta_applied > commit_target || sealed_cut > commit_target {
            // metadata or a generation that is ahead of the committed log: refuse, never serve
            return Err(Fault::from(Cause::Corrupt));
        }
        let from = meta_applied.min(sealed_cut);
        let frames = reader
            .entries_from_index(&log_index, from, commit_target)
            .map_err(wal_fault)?;
        let entries: Vec<EntryRef> = frames
            .into_iter()
            .map(|(locator, frame)| EntryRef {
                index: locator.index,
                term: locator.term,
                locator,
                payload: Arc::new(frame.payload),
            })
            .collect();
        let wal_entries = if replicated {
            reader
                .entries_from_index(&log_index, available_base, certified)
                .map_err(wal_fault)?
                .into_iter()
                .map(|(locator, frame)| (locator.index, locator.term, locator, frame.payload))
                .collect()
        } else {
            Vec::new()
        };
        let side_reader = wal.reader().map_err(wal_fault)?.with_retained(retained_ref);
        let (retained_path, retained_manifest) = match retained {
            Some((path, manifest)) => (Some(path), Some(manifest)),
            None => (None, None),
        };
        let (conf_state_path, conf_state_val) = match conf_state {
            Some((path, cs)) => (Some(path), Some(cs)),
            None => (None, None),
        };
        let mut side = MetaSide {
            store: Some(store),
            root,
            reader: side_reader,
            disk: disk.clone(),
            apply,
            group: config.group,
            config: config.clone(),
            crash: crash.clone(),
            unsealed: Vec::new(),
            generation,
            wal_generation,
            meta_generation,
            snapshot_path: snapshot.map(|(path, _)| path),
            reservation_snapshot_path,
            conf_state_path,
            conf_state: conf_state_val.clone(),
            retained_path,
            retained: retained_manifest,
            applied: meta_applied,
            admitted_high: 0,
            receipt_cursor: None,
            pass: None,
            pending: None,
        };
        let mut window = Window::empty();
        let mut replayed: Vec<(u64, EntryOutcome)> = Vec::new();
        let mut report = OpenReport {
            created,
            meta_applied,
            sealed_cut,
            certified,
            replayed_committed: 0,
            replayed_verified: 0,
            sealed_segments: segments.len(),
            verification,
            meta_rebuilt,
            meta_from_snapshot,
            file_generation: wal_generation,
            base_index: proven.base_index,
            hard_state: proven.hard_state,
            conf_state: conf_state_val,
        };

        // entries the store applied before: apply them again, to rebuild the window, and check the store against them
        let split = entries.partition_point(|e| e.index <= meta_applied);
        let (verify, commit) = entries.split_at(split);
        if !verify.is_empty() {
            // served from the outcomes the transaction that applied them stored: nothing is decided again
            let staged = side.apply.restore(&meta_snapshot, verify)?;
            side.apply.install(&staged);
            side.admitted_high = side.admitted_high.max(staged.admitted_ns);
            report.replayed_verified = verify.len() as u64;
            replayed.extend(staged.results.iter().cloned());
            side.unsealed.extend(staged.rows.iter().cloned());
            window = window.push(staged.rows);
        }
        drop(meta_snapshot);
        // committed but not applied: applied now, in cohorts, each in one metadata transaction
        for cohort in commit.chunks(REPLAY_COHORT) {
            let staged = side.apply(cohort)?;
            report.replayed_committed += cohort.len() as u64;
            replayed.extend(staged.results.iter().cloned());
            window = window.push(staged.rows);
        }
        // entries at or below the cut of the live generation that the replay applied (the metadata was rebuilt, or rolled
        // back below the cut) wrote outcomes nobody will read: the open does not leave them behind
        if meta_applied < sealed_cut {
            side.prune_outcomes(sealed_cut, 0)?;
        }

        let view = View {
            group: config.group,
            cut: commit_target,
            window,
            segments: Arc::new(SegmentSet { segments }),
            era: wal_generation,
        };
        let source = Arc::new(StoreSource::new(
            reader,
            disk.clone(),
            base,
            wal_generation,
            reads,
        ));
        // the fences the log holds (those of the metadata store and of the entries the open replayed): the owner publishes
        // them before the group serves, so a restart never opens intake without them (row `D12-13`)
        let deny = side.apply.deny_set();
        // the creation is complete: its mark is written last (a domain with this mark that loses its root or its log is
        // refused, never created again over what was acknowledged from it)
        if !marked {
            write_creation_mark(&disk)?;
        }
        Ok(Opened {
            wal,
            meta: side,
            proven,
            log_index,
            segment_summaries,
            source,
            view,
            applied: commit_target,
            report,
            replayed,
            deny,
            serving: {
                let gate = disk.clone();
                Arc::new(move || gate.gate_unlocked() == sp_durablefs::MemberGate::Ready)
            },
            wal_entries,
        })
    }
}

/// Outcome of [`MetaSide::cut_with_status`]: distinguishes a pre-publish staged-file read-back mismatch (`O110-15`,
/// where the staged files are discarded and the previous generation keeps serving) from a live-store failure.
pub(crate) enum CutResult {
    Done(Option<CutDone>),
    StagedMismatch(Fault),
}

/// What a WAL-rotating PR-7 retained-tail cut hands back to the owner loop for atomic installation.
pub(crate) struct RetainedCutDone<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    pub(crate) done: CutDone,
    pub(crate) proven: Proven,
    pub(crate) clamped_index: LogIndex,
    pub(crate) retired: Retired<X>,
}

struct StagedRetained<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    retained: Option<RetainedManifest>,
    wal: WalIo<DomainDisk<X>, SharedCrash>,
    proven: Proven,
}

impl<X: DurableDisk + Send + 'static> MetaSide<X>
where
    X::File: Send + Sync + 'static,
{
    /// Maps a [`RootError`] to a [`Fault`], ensuring `DiskError::Exhausted` is never reported as retryable once the
    /// write domain has already latched (e.g. a post-mutation `sync_dir` failure inside `GenerationRoot`).
    pub(crate) fn map_root_fault(&self, e: RootError) -> Fault {
        if self.disk.gate() != sp_durablefs::MemberGate::Ready
            && matches!(e, RootError::Disk(DiskError::Exhausted))
        {
            return Fault::from(Cause::Latched);
        }
        root_fault(e)
    }

    /// Applies `entries` and commits the metadata transaction (the applied cut, the receipts and the terminal outcome of
    /// every entry): one commit per cohort. The outcomes are removed again by the cut that seals their entries.
    pub fn apply(&mut self, entries: &[EntryRef]) -> Result<Staged, Fault> {
        if entries.is_empty() {
            return Err(Fault::from(Cause::Untyped));
        }
        self.ensure_store()?;
        let apply = &self.apply;
        let group = self.group;
        let file_generation = self.wal_generation;
        let store = self
            .store
            .as_mut()
            .ok_or_else(|| Fault::from(Cause::Closing))?;
        let staged = store.commit(|tx| {
            let staged = apply.run(tx, entries)?;
            for (key, stored) in &staged.receipts {
                tx.put_receipt(key, stored)?;
            }
            for (index, outcome) in &staged.outcomes {
                tx.put_outcome(&group, *index, outcome)?;
            }
            tx.set_applied(
                &group,
                Applied {
                    index: staged.cut,
                    term: staged.term,
                    generation: file_generation,
                },
            )?;
            Ok(staged)
        })?;
        self.apply.install(&staged);
        self.unsealed.extend(staged.rows.iter().cloned());
        self.applied = staged.cut;
        self.admitted_high = self.admitted_high.max(staged.admitted_ns);
        Ok(staged)
    }

    /// Read-only view of the group's deterministic [`ApplyState`] (reservations, cancel fences,
    /// slot barriers, and pending data-to-control effects).
    pub fn apply_state(&self) -> &ApplyState {
        &self.apply
    }

    /// Mutable view of the group's [`ApplyState`] (e.g. enabling strict reservation enforcement or
    /// setting deterministic per-project series/field caps).
    pub fn apply_state_mut(&mut self) -> &mut ApplyState {
        &mut self.apply
    }

    /// Durably checkpoints the data-to-control effect pump cursor in `MetaStore` (`C05-17`).
    pub fn persist_effect_cursor(&mut self, cursor: u64) -> Result<(), Fault> {
        self.ensure_store()?;
        let group = self.group;
        let store = self
            .store
            .as_mut()
            .ok_or_else(|| Fault::from(Cause::Closing))?;
        store.commit(|tx| tx.set_effect_cursor(&group, cursor))?;
        self.apply.reservations_mut().set_effect_cursor(cursor);
        Ok(())
    }

    /// Removes the outcomes of the entries up to `limit` (the entries a cut sealed: an open serves the entries above the
    /// cut only) in a metadata transaction of their own, so that no ACK carries the removal. The same transaction takes
    /// one bounded step of the sweep that removes the receipts past their dedup window for good: a receipt goes only when
    /// its entry is covered by the seal (`cursor.index <= limit`: a replay of the entries above the cut needs theirs) and
    /// its `dedup_until` is a day behind the log's own clock (the highest admission time applied). The step looks at
    /// `RECEIPT_SWEEP` receipts and twice as many as the `sealed` entries of this cut, so the service capacity of the
    /// sweep grows with the entries admitted and a workload that makes no row cannot make the table grow without bound.
    fn prune_outcomes(&mut self, limit: u64, sealed: u64) -> Result<(), Fault> {
        let group = self.group;
        let (cursor, expired_before) = (
            self.receipt_cursor,
            self.admitted_high.saturating_sub(RECEIPT_GRACE_NS),
        );
        let looked_at = RECEIPT_SWEEP
            .saturating_add(usize::try_from(sealed.saturating_mul(2)).unwrap_or(usize::MAX));
        let store = self
            .store
            .as_mut()
            .ok_or_else(|| Fault::from(Cause::Closing))?;
        self.receipt_cursor = store.commit(|tx| {
            tx.remove_outcomes_through(&group, limit)?;
            tx.prune_receipts(cursor, looked_at, expired_before, limit)
        })?;
        Ok(())
    }

    /// Seals the entries up to `limit` into a new generation; `None` when every entry up to it is sealed already. The
    /// generation holds a segment file per group of the rows of those entries, and none at all when the window made no
    /// row (replays, ordered rejections, invalid batches, collapsed samples): it still advances the seal, so that the
    /// outcomes of those entries go with it (review finding O81-1 of Task 1.6). After the cut a manifest merge may follow
    /// as a generation of its own (at most one, bounded by the merge budget); its cost is reported apart, and a failed
    /// merge does not undo the cut.
    pub fn cut(&mut self, limit: u64) -> Result<Option<CutDone>, Fault> {
        match self.cut_with_status(limit)? {
            CutResult::Done(done) => Ok(done),
            CutResult::StagedMismatch(fault) => Err(fault),
        }
    }

    pub(crate) fn cut_with_status(&mut self, limit: u64) -> Result<CutResult, Fault> {
        self.ensure_store()?;
        let prev_sealed = self.apply.sealed_cut();
        if limit <= prev_sealed {
            return Ok(CutResult::Done(None));
        }
        let split = self.unsealed.partition_point(|row| row.index <= limit);
        let rows: Vec<Row> = self.unsealed[..split].to_vec();
        // A cut is never refused for the capacity of the manifest (ruling R-24): a root at the bound is merged first, by
        // forced merges that may exceed the per-cut budget (the cost is amortized over the cuts). A merge that fails here
        // is a fault of the domain and fails the cut before anything of it was staged.
        let before_pre_merges = Disk::bytes_submitted(&self.disk);
        let mut forced_merges = 0u32;
        // above K = half the bound the same cut merges first, tiered and without the budget (ruling R-24: every merge
        // combines segments of one level, so the cost is amortized and a post-cut step cannot be starved)
        while self.root.manifest_segments() > MAX_MANIFEST_SEGMENTS / 2 {
            match self.root.merge_next(Some(self.generation), true) {
                Ok(Some(merged)) => {
                    self.generation = merged.generation;
                    forced_merges += 1;
                }
                Ok(None) => break,
                Err(e) => return Err(root_fault(e)),
            }
        }
        let pre_merge_bytes = Disk::bytes_submitted(&self.disk) - before_pre_merges;
        // Clean up any unpublished staging directories left behind by a crashed compaction or cut
        // before allocating the next generation number so stale files can never collide or be
        // swept into this cut's manifest.
        self.discard_unpublished()?;
        let generation = self
            .root
            .next_generation()
            .map_err(|e| self.map_root_fault(e))?;
        let before = Disk::bytes_submitted(&self.disk);
        let (mut frames_read, mut bytes_read) = (0u64, 0u64);
        let reader = &mut self.reader;
        let built = cut::build(generation, &rows, &mut |locator| {
            let frame = reader.read_frame(locator).map_err(wal_fault)?;
            frames_read += 1;
            bytes_read += frame.payload.len() as u64;
            decode_batch(&frame.payload)
        })?;
        // before the root names them, every new sealed file is read back and must be what was meant to be written
        // (length and content, hence digest): a file that does not leaves the previous generation current and the staged
        // one discarded
        let mut read_back_mismatch = false;
        let staged = (|| {
            for file in &built {
                self.root
                    .stage_file(generation, &file.name, &file.bytes)
                    .map_err(|e| self.map_root_fault(e))?;
            }
            let mut disk = self.disk.clone();
            let base = disk.root();
            for file in &built {
                let found = read_file(&mut disk, &base.join(sealed_path(generation, &file.name)))
                    .map_err(read_fault)?;
                if found != file.bytes {
                    read_back_mismatch = true;
                    return Err(Fault::from(Cause::Corrupt));
                }
            }
            Ok(())
        })();
        if let Err(fault) = staged {
            let _ = self.root.discard(generation);
            if read_back_mismatch {
                return Ok(CutResult::StagedMismatch(fault));
            }
            return Err(fault);
        }
        let publication = Publication {
            cut: limit,
            deny_generation: 0,
            mutable: mutable_files_pair(&self.group, self.wal_generation, self.meta_generation),
            remove: Vec::new(),
        };
        let committed = match self
            .root
            .commit(generation, Some(self.generation), &publication)
        {
            Ok(committed) => committed,
            Err(e) => {
                // a commit that was refused for resources published nothing (it reads `CURRENT` first, and `CURRENT` is
                // replaced last): the previous generation is live and the files staged for this one go, or the next cut
                // would meet them; if the domain already latched, report `Latched` (non-retryable)
                let fault = self.map_root_fault(e);
                if fault.retryable() {
                    let _ = self.root.discard(generation);
                }
                return Err(fault);
            }
        };
        self.generation = generation;
        self.apply.set_sealed_cut(limit);
        self.unsealed.drain(..split);
        // the entries up to the cut are served from the segments now. A crash before this transaction leaves their
        // outcomes behind, and the next cut removes them with its own.
        self.prune_outcomes(limit, limit - prev_sealed)?;
        let bytes_written = Disk::bytes_submitted(&self.disk) - before;
        // the merge is a generation of its own: the cut above is published and stands whatever happens to it
        let before_merge = Disk::bytes_submitted(&self.disk);
        let mut manifest_segments = committed.segments;
        let mut record_error = committed.record_error.as_ref().map(record_fault);
        // the merge takes the next number that is not burned; a fault of its own latches the domain (R-14), the cut above
        // is published and stands
        let merged = self.root.merge_next(Some(generation), false);
        let (merge_generation, merge_error) = match merged {
            Ok(Some(merged)) => {
                self.generation = merged.generation;
                manifest_segments = merged.segments;
                record_error = record_error.or(merged.record_error.as_ref().map(record_fault));
                (Some(merged.generation), None)
            }
            Ok(None) => (None, None),
            Err(e) => (None, Some(self.map_root_fault(e))),
        };
        let report = CutReport {
            cut: limit,
            generation,
            frames_read,
            bytes_read,
            files: built.iter().map(|b| b.name.clone()).collect(),
            bytes_written,
            manifest_segments,
            merge_generation,
            merge_bytes_written: pre_merge_bytes
                + (Disk::bytes_submitted(&self.disk) - before_merge),
            forced_merges,
            merge_error,
            record_error,
            retain_from: self.retained.as_ref().map(|r| r.retain_from),
            retained_segments: self.retained.as_ref().map_or(0, |r| r.segments.len()),
            wal_generation: self.wal_generation,
        };
        Ok(CutResult::Done(Some(CutDone {
            report,
            segments: built.into_iter().map(|b| b.segment).collect(),
        })))
    }

    /// Reads and verifies any WAL frame (from the live WAL or any retained read-only WAL generation) by its locator.
    pub fn read_wal_frame(&self, at: &Locator) -> Result<Frame, Fault> {
        self.reader.read_frame(at).map_err(wal_fault)
    }

    /// The canonical manifest of retained read-only WAL segments pinned by the live generation, if any.
    pub fn retained_manifest(&self) -> Option<&RetainedManifest> {
        self.retained.as_ref()
    }

    /// Performs a WAL-rotating PR-7 retained-tail cut: seals window rows up to `limit`, adopts newly retained read-only
    /// WAL segments from the superseded WAL generation (without rewriting any frame or rehashing already-retained
    /// segments), stages `retained.sprt`, creates the new empty live WAL seeded at `(live_last_index, live_last_term,
    /// hard_state)`, and atomically publishes the new generation.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn cut_retained_inner(
        &mut self,
        limit: u64,
        wal: &mut WalIo<DomainDisk<X>, SharedCrash>,
        source: &StoreSource<X>,
        policy: RetainPolicy,
        log_index: &LogIndex,
        live_summaries: &[WalSegmentSummary],
        live_unit: u32,
        hard_state: HardState,
        live_last_index: u64,
    ) -> Result<Option<RetainedCutDone<X>>, Fault> {
        self.ensure_store()?;
        let prev_sealed = self.apply.sealed_cut();
        if limit <= prev_sealed {
            return Ok(None);
        }
        if limit > live_last_index {
            return Err(Fault::from(Cause::Corrupt));
        }
        let live_last_term = log_index
            .term_at(live_last_index)
            .ok_or_else(|| Fault::from(Cause::Corrupt))?;
        let split = self.unsealed.partition_point(|row| row.index <= limit);
        let rows: Vec<Row> = self.unsealed[..split].to_vec();

        // Forced manifest merges before staging so the root stays within capacity (ruling R-24).
        let before_pre_merges = Disk::bytes_submitted(&self.disk);
        let mut forced_merges = 0u32;
        while self.root.manifest_segments() > MAX_MANIFEST_SEGMENTS / 2 {
            match self.root.merge_next(Some(self.generation), true) {
                Ok(Some(merged)) => {
                    self.generation = merged.generation;
                    forced_merges += 1;
                }
                Ok(None) => break,
                Err(e) => return Err(root_fault(e)),
            }
        }
        let pre_merge_bytes = Disk::bytes_submitted(&self.disk) - before_pre_merges;

        let next_wal_gen = self.wal_generation + 1;
        let next_wal_dir = wal_child(next_wal_gen);
        self.discard_unpublished()?;
        clear_child(&mut self.disk.clone(), &next_wal_dir)?;

        let generation = self
            .root
            .next_generation()
            .map_err(|e| self.map_root_fault(e))?;
        let before = Disk::bytes_submitted(&self.disk);

        // 1. Build new sealed data segments from window rows in (prev_sealed, limit].
        let (mut frames_read, mut bytes_read) = (0u64, 0u64);
        let reader = &self.reader;
        let built = cut::build(generation, &rows, &mut |locator| {
            let frame = reader.read_frame(locator).map_err(wal_fault)?;
            frames_read += 1;
            bytes_read += frame.payload.len() as u64;
            decode_batch(&frame.payload)
        })?;

        // 2. Select retained WAL segments from existing retained + superseded live WAL generation.
        enum Candidate<'a> {
            Existing(RetainedSegmentMeta),
            New(&'a WalSegmentSummary, String),
        }
        impl Candidate<'_> {
            fn predecessor_index(&self) -> u64 {
                match self {
                    Candidate::Existing(m) => m.predecessor_index,
                    Candidate::New(s, _) => s.predecessor_index,
                }
            }
            fn certified_len(&self) -> u64 {
                match self {
                    Candidate::Existing(m) => m.certified_len,
                    Candidate::New(s, _) => s.certified_len,
                }
            }
            fn min_trunc(&self) -> u64 {
                let truncs = match self {
                    Candidate::Existing(m) => &m.truncations,
                    Candidate::New(s, _) => &s.truncations,
                };
                truncs.iter().copied().min().unwrap_or(u64::MAX)
            }
            fn path(&self) -> &str {
                match self {
                    Candidate::Existing(m) => &m.path,
                    Candidate::New(_, p) => p,
                }
            }
        }

        let old_wal_dir = wal_child(self.wal_generation);
        let mut candidates: Vec<Candidate<'_>> = Vec::new();
        if let Some(existing) = &self.retained {
            for seg in &existing.segments {
                candidates.push(Candidate::Existing(seg.clone()));
            }
        }
        for summary in live_summaries {
            if summary.has_frames && summary.certified_len > 0 {
                let path = format!("{old_wal_dir}/seg-{:020}", summary.segment);
                candidates.push(Candidate::New(summary, path));
            }
        }

        let desired = policy
            .desired_retain_from(limit)
            .max(log_index.first_index());
        let keep_start = if desired > live_last_index || candidates.is_empty() {
            candidates.len()
        } else {
            // Compute which suffix starts are self-contained for truncation replay:
            // every Truncate{from} in candidates[k..] needs term(from - 1), so predecessor_index < min_trunc_from[k].
            let n = candidates.len();
            let mut valid_start = vec![false; n];
            let mut suffix_min_trunc = u64::MAX;
            for k in (0..n).rev() {
                suffix_min_trunc = suffix_min_trunc.min(candidates[k].min_trunc());
                valid_start[k] = candidates[k].predecessor_index() < suffix_min_trunc;
            }
            // Largest valid start covering `desired` (`predecessor_index < desired`).
            let mut start = (0..n)
                .rev()
                .find(|&k| valid_start[k] && candidates[k].predecessor_index() < desired)
                .unwrap_or(0);

            // Enforce `max_segments` and `max_bytes` caps by dropping oldest segments without ever dropping
            // uncommitted entries above `limit`.
            let total_bytes_from = |from_k: usize| -> u64 {
                candidates[from_k..]
                    .iter()
                    .fold(0u64, |acc, c| acc.saturating_add(c.certified_len()))
            };
            while start < n
                && ((n - start) > policy.max_segments || total_bytes_from(start) > policy.max_bytes)
            {
                let next_valid = ((start + 1)..n)
                    .find(|&k2| valid_start[k2] && candidates[k2].predecessor_index() <= limit);
                if let Some(k2) = next_valid {
                    start = k2;
                } else if live_last_index <= limit {
                    // No valid non-empty suffix fits within `retain_cap` and no uncommitted entries exist above
                    // `limit`: drop the retained tail completely so `max_segments` and `max_bytes` are enforced.
                    start = n;
                    break;
                } else {
                    break;
                }
            }
            start
        };

        let (effective_retain_from, predecessor_term) = if keep_start >= candidates.len() {
            (live_last_index.saturating_add(1), live_last_term)
        } else {
            let oldest_first = candidates[keep_start].predecessor_index().saturating_add(1);
            let rf = desired.max(oldest_first);
            let pred_idx = rf
                .checked_sub(1)
                .ok_or_else(|| Fault::from(Cause::Corrupt))?;
            let pred_term = log_index
                .term_at(pred_idx)
                .ok_or_else(|| Fault::from(Cause::Corrupt))?;
            (rf, pred_term)
        };

        // Determine paths to remove from the generation root's live sealed set.
        let kept_paths: BTreeSet<&str> = candidates[keep_start..]
            .iter()
            .map(Candidate::path)
            .collect();
        let mut removed_paths: Vec<String> = Vec::new();
        if let Some(old_path) = &self.retained_path {
            removed_paths.push(old_path.clone());
        }
        if let Some(existing) = &self.retained {
            for seg in &existing.segments {
                if !kept_paths.contains(seg.path.as_str()) {
                    removed_paths.push(seg.path.clone());
                }
            }
        }

        // 3. Stage data segments, adopt ONLY newly retained WAL segments (existing ones stay in `held.live` without
        //    rehashing!), stage `retained.sprt`, and create the new empty live WAL.
        let stage_result: Result<StagedRetained<X>, Fault> = (|| {
            for file in &built {
                self.root
                    .stage_file(generation, &file.name, &file.bytes)
                    .map_err(|e| self.map_root_fault(e))?;
            }
            let mut disk = self.disk.clone();
            let base = disk.root();
            for file in &built {
                let found = read_file(&mut disk, &base.join(sealed_path(generation, &file.name)))
                    .map_err(read_fault)?;
                if found != file.bytes {
                    return Err(Fault::from(Cause::Corrupt));
                }
            }

            let mut kept_segments: Vec<RetainedSegmentMeta> =
                Vec::with_capacity(candidates.len().saturating_sub(keep_start));
            for cand in &candidates[keep_start..] {
                match cand {
                    Candidate::Existing(meta) => {
                        // Already in `held.live`: carried forward without re-reading or rehashing!
                        kept_segments.push(meta.clone());
                    }
                    Candidate::New(summary, path) => {
                        let sealed = self
                            .root
                            .adopt_sealed(generation, path)
                            .map_err(|e| self.map_root_fault(e))?;
                        if sealed.len != summary.certified_len {
                            return Err(Fault::from(Cause::Corrupt));
                        }
                        kept_segments.push(RetainedSegmentMeta {
                            path: path.clone(),
                            wal_generation: self.wal_generation,
                            segment: summary.segment,
                            unit: live_unit,
                            certified_len: summary.certified_len,
                            certified_frontier_offset: summary.certified_frontier_offset,
                            certified_frontier_ordinal: summary.certified_frontier_ordinal,
                            certified_frontier_checksum: summary.certified_frontier_checksum,
                            has_entries: summary.has_entries,
                            first_index: summary.first_index,
                            first_term: summary.first_term,
                            last_index: summary.last_index,
                            last_term: summary.last_term,
                            predecessor_index: summary.predecessor_index,
                            predecessor_term: summary.predecessor_term,
                            truncations: summary.truncations.clone(),
                            sha256: sealed.digest,
                        });
                    }
                }
            }

            let new_retained = if kept_segments.is_empty() {
                None
            } else {
                let manifest = RetainedManifest {
                    group: self.group,
                    live_wal_generation: next_wal_gen,
                    retain_from: effective_retain_from,
                    predecessor_term,
                    max_segments: u32::try_from(policy.max_segments).unwrap_or(u32::MAX),
                    max_bytes: policy.max_bytes,
                    segments: kept_segments,
                };
                let encoded = manifest.encode();
                self.root
                    .stage_file(generation, RETAINED_FILE, &encoded)
                    .map_err(|e| self.map_root_fault(e))?;
                let found = read_file(
                    &mut disk,
                    &base.join(sealed_path(generation, RETAINED_FILE)),
                )
                .map_err(read_fault)?;
                if found != encoded {
                    return Err(Fault::from(Cause::Corrupt));
                }
                Some(manifest)
            };

            let new_wal_cfg = GroupConfig {
                group: wal_group_of(&self.group),
                generation: next_wal_gen,
                incarnation: self.config.incarnation,
                segment_bytes: self.config.segment_bytes,
            };
            let mut new_wal = WalIo::open_with_crash(
                self.disk.clone(),
                &next_wal_dir,
                new_wal_cfg,
                self.crash.clone(),
            )
            .map_err(wal_fault)?;
            let new_proven = new_wal
                .create(live_last_index, live_last_term, hard_state)
                .map_err(wal_fault)?;
            Ok(StagedRetained {
                retained: new_retained,
                wal: new_wal,
                proven: new_proven,
            })
        })();

        let StagedRetained {
            retained: new_retained,
            wal: new_wal,
            proven: new_proven,
        } = match stage_result {
            Ok(staged) => staged,
            Err(fault) => {
                let _ = self.root.discard(generation);
                let _ = clear_child(&mut self.disk.clone(), &next_wal_dir);
                return Err(fault);
            }
        };

        let new_meta_reader = match new_wal.reader().map_err(wal_fault) {
            Ok(r) => r.with_retained(new_retained.as_ref()),
            Err(fault) => {
                drop(new_wal.into_disk());
                let _ = self.root.discard(generation);
                let _ = clear_child(&mut self.disk.clone(), &next_wal_dir);
                return Err(fault);
            }
        };
        let new_source_reader = match new_wal.reader().map_err(wal_fault) {
            Ok(r) => r.with_retained(new_retained.as_ref()),
            Err(fault) => {
                drop(new_wal.into_disk());
                let _ = self.root.discard(generation);
                let _ = clear_child(&mut self.disk.clone(), &next_wal_dir);
                return Err(fault);
            }
        };

        // Precompute the clamped LogIndex BEFORE publishing so post-commit installation is infallible and `wal` /
        // `WalCore` can never diverge onto different WAL generations.
        let clamped_index = if new_retained.is_some() {
            let mut idx = log_index.clone();
            match idx.compact_to(effective_retain_from) {
                Ok(()) => idx,
                Err(_) => {
                    drop(new_wal.into_disk());
                    let _ = self.root.discard(generation);
                    let _ = clear_child(&mut self.disk.clone(), &next_wal_dir);
                    return Err(Fault::from(Cause::Corrupt));
                }
            }
        } else {
            LogIndex::empty(live_last_index, live_last_term)
        };

        // 4. Atomic compare-and-swap commit of the generation root: rotates only `wal_generation`.
        let publication = Publication {
            cut: limit,
            deny_generation: 0,
            mutable: mutable_files_pair(&self.group, next_wal_gen, self.meta_generation),
            remove: removed_paths,
        };
        let committed = match self
            .root
            .commit(generation, Some(self.generation), &publication)
        {
            Ok(committed) => committed,
            Err(e) => {
                drop(new_wal.into_disk());
                let fault = self.map_root_fault(e);
                if fault.retryable() {
                    let _ = self.root.discard(generation);
                    let _ = clear_child(&mut self.disk.clone(), &next_wal_dir);
                }
                return Err(fault);
            }
        };

        // 5. Install the new WAL generation, clamped LogIndex and readers (infallible: generation is already live).
        let retained_count = new_retained.as_ref().map_or(0, |m| m.segments.len());
        let old_wal = std::mem::replace(wal, new_wal);
        drop(old_wal.into_disk());
        let retired = source.reinstall(new_source_reader, next_wal_gen, &[]);
        self.reader = new_meta_reader;
        self.generation = generation;
        self.wal_generation = next_wal_gen;
        self.apply.generation = next_wal_gen;
        self.retained_path = new_retained
            .as_ref()
            .map(|_| sealed_path(generation, RETAINED_FILE));
        self.retained = new_retained;
        self.apply.set_sealed_cut(limit);
        self.unsealed.drain(..split);
        // Pruning outcomes is cleanup after the cut is already durable and installed: a transient refusal leaves the
        // outcomes for the next cut, and a non-retryable failure (which latched the domain) is surfaced in
        // `record_error` without aborting `RetainedCutDone` (so `WalCore` never diverges from `WalIo`).
        let prune_error = self
            .prune_outcomes(limit, limit - prev_sealed)
            .err()
            .filter(|f| !f.retryable());
        let bytes_written = Disk::bytes_submitted(&self.disk) - before;

        let before_merge = Disk::bytes_submitted(&self.disk);
        let mut manifest_segments = committed.segments;
        let mut record_error = committed
            .record_error
            .as_ref()
            .map(record_fault)
            .or(prune_error);
        let merged = self.root.merge_next(Some(generation), false);
        let (merge_generation, merge_error) = match merged {
            Ok(Some(merged)) => {
                self.generation = merged.generation;
                manifest_segments = merged.segments;
                record_error = record_error.or(merged.record_error.as_ref().map(record_fault));
                (Some(merged.generation), None)
            }
            Ok(None) => (None, None),
            Err(e) => (None, Some(self.map_root_fault(e))),
        };
        let report = CutReport {
            cut: limit,
            generation,
            frames_read,
            bytes_read,
            files: built.iter().map(|b| b.name.clone()).collect(),
            bytes_written,
            manifest_segments,
            merge_generation,
            merge_bytes_written: pre_merge_bytes
                + (Disk::bytes_submitted(&self.disk) - before_merge),
            forced_merges,
            merge_error,
            record_error,
            retain_from: Some(effective_retain_from),
            retained_segments: retained_count,
            wal_generation: next_wal_gen,
        };
        Ok(Some(RetainedCutDone {
            done: CutDone {
                report,
                segments: built.into_iter().map(|b| b.segment).collect(),
            },
            proven: new_proven,
            clamped_index,
            retired,
        }))
    }

    /// Single-threaded / test entry point for [`MetaSide::cut_retained_inner`]: rotates the WAL and reinstalls `core`.
    #[cfg(feature = "testing")]
    pub fn cut_retained_with_wal(
        &mut self,
        limit: u64,
        wal: &mut WalIo<DomainDisk<X>, SharedCrash>,
        core: &mut WalCore,
        source: &StoreSource<X>,
        policy: RetainPolicy,
    ) -> Result<Option<CutDone>, Fault> {
        let log_index = core.log_index().clone();
        let summaries = core.segment_summaries().to_vec();
        let unit = core.unit();
        let hard_state = core.certified_hard_state();
        let live_last_index = core.certified_last_index();
        let Some(RetainedCutDone {
            done,
            proven,
            clamped_index,
            ..
        }) = self.cut_retained_inner(
            limit,
            wal,
            source,
            policy,
            &log_index,
            &summaries,
            unit,
            hard_state,
            live_last_index,
        )?
        else {
            return Ok(None);
        };
        core.reinstall_after_cut(&proven, clamped_index);
        Ok(Some(done))
    }

    /// The stored receipt of an identity, as of the last commit (a read of the metadata store, not a write).
    pub fn lookup(&mut self, key: &ReceiptKey) -> Result<Option<meta::Receipt>, Fault> {
        self.ensure_store()?;
        self.store
            .as_ref()
            .ok_or_else(|| Fault::from(Cause::Closing))?
            .snapshot()?
            .receipt(key)
    }

    /// The stored terminal outcome of entry `index`, as of the last commit: present from the transaction that applied
    /// the entry until the cut that sealed it removes it (a read of the metadata store, not a write).
    pub fn outcome(&mut self, index: u64) -> Result<Option<meta::Outcome>, Fault> {
        self.ensure_store()?;
        self.store
            .as_ref()
            .ok_or_else(|| Fault::from(Cause::Closing))?
            .snapshot()?
            .outcome(&self.group, index)
    }

    /// The last entry whose effects the metadata holds.
    pub fn applied(&self) -> u64 {
        self.applied
    }

    /// The live generation number recorded in `CURRENT`.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The live WAL file generation number.
    pub fn wal_generation(&self) -> u64 {
        self.wal_generation
    }

    /// The next file generation number that `erase_coordinated` will publish.
    pub fn next_file_generation(&self) -> u64 {
        self.wal_generation.max(self.meta_generation) + 1
    }

    /// The decoded Raft `ConfState` sealed in the live generation, if present.
    pub fn conf_state(&self) -> Option<&SnapshotConfState> {
        self.conf_state.as_ref()
    }

    /// The relative filename of the live generation root (`root-<n>`), if open.
    pub fn live_root_file(&self) -> Option<String> {
        self.root.live_paths().map(|lp| lp.root)
    }

    /// Cloned handle of the underlying domain disk for voter-local metadata persistence
    /// (`ERASE_STATE`, staged snapshot cleanup).
    pub fn disk_handle(&self) -> DomainDisk<X> {
        self.disk.clone()
    }

    /// Reads certified WAL entries strictly in `(from_exclusive, to_inclusive]` from the live WAL
    /// using `log_index` (used to extract the unapplied suffix for coordinated erasure cut proof).
    pub fn read_wal_suffix(
        &self,
        log_index: &LogIndex,
        from_exclusive: u64,
        to_inclusive: u64,
    ) -> Result<Vec<crate::erase_cut::SuffixEntry>, Fault> {
        if to_inclusive <= from_exclusive {
            return Ok(Vec::new());
        }
        let frames = self
            .reader
            .entries_from_index(log_index, from_exclusive, to_inclusive)
            .map_err(wal_fault)?;
        Ok(frames
            .into_iter()
            .map(|(loc, frame)| crate::erase_cut::SuffixEntry {
                index: loc.index,
                term: loc.term,
                payload: frame.payload,
            })
            .collect())
    }

    /// Writes uncommitted incoming snapshot files into `<domain>/snap-stage-<name>/` for testing
    /// and staging stale pre-erasure snapshots (`O110-19`, `ErasureVoters.tla` `StageStaleSnapshot`).
    pub fn stage_incoming_snapshot_dir(
        &mut self,
        dir_suffix: &str,
        files: &[(&str, &[u8])],
    ) -> Result<String, Fault> {
        let dir_name = format!(
            "{}{}",
            crate::erase_voter::STAGED_SNAPSHOT_DIR_PREFIX,
            dir_suffix
        );
        let mut disk = self.disk.clone();
        let dir = sp_durablefs::child_dir(&disk.root(), &dir_name)
            .map_err(|_| Fault::from(Cause::Invalid(sp_model::InvalidReason::Batch)))?;
        for (file_name, bytes) in files {
            let path = dir.join(file_name);
            let f = disk.create(&path).map_err(write_fault)?;
            let res = disk
                .write_all_at(f, 0, bytes)
                .and_then(|()| disk.sync_data(f));
            disk.close(f);
            res.map_err(write_fault)?;
        }
        disk.sync_dir(&dir).map_err(write_fault)?;
        let root = disk.root();
        disk.sync_dir(&root).map_err(write_fault)?;
        Ok(dir_name)
    }

    /// Discards an uncommitted `<domain>/snap-stage-*` directory durably (`DiscardStagedSnapshot`).
    pub fn discard_incoming_snapshot_dir(&mut self, dir_name: &str) -> Result<(), Fault> {
        if !dir_name.starts_with(crate::erase_voter::STAGED_SNAPSHOT_DIR_PREFIX) {
            return Err(Fault::from(Cause::Invalid(sp_model::InvalidReason::Batch)));
        }
        let mut disk = self.disk.clone();
        clear_child(&mut disk, dir_name)
    }

    /// One step of the background verification of the sealed files (rulings R-2 and R-23): when a full pass is due (at
    /// startup and at least daily, by `now_ms`, the wall clock in milliseconds) it re-reads the manifest segments, then
    /// one sealed file per call, and records the new verified point after the last one. `None`: nothing was due, or the
    /// pass belonged to a generation a cut or an erasure replaced meanwhile (it starts again at the next call). A
    /// mismatch fails the root closed (`corrupt`): nothing is served from a store that found its own bit rot.
    pub fn verify_step(&mut self, now_ms: u64) -> Result<Option<PassProgress>, Fault> {
        if self.pass.is_none() {
            if !self.root.pass_due(now_ms) {
                return Ok(None);
            }
            self.pass = self
                .root
                .background_pass()
                .map_err(|e| self.map_root_fault(e))?;
        }
        let Some(pass) = self.pass.as_mut() else {
            return Ok(None);
        };
        match self.root.pass_step(pass, now_ms) {
            Ok(PassProgress::Complete) => {
                self.pass = None;
                Ok(Some(PassProgress::Complete))
            }
            Ok(progress) => Ok(Some(progress)),
            Err(RootError::Invalid(_)) => {
                self.pass = None;
                Ok(None)
            }
            Err(e) => {
                self.pass = None;
                Err(self.map_root_fault(e))
            }
        }
    }

    /// Closes the metadata database cleanly (a latched store refuses, and the error says so).
    pub fn close(self) -> Result<(), Fault> {
        let mut result = match self.store {
            Some(store) => store.close(),
            None => Ok(()),
        };
        if let Some(pending) = self.pending
            && let Err(fault) = pending.close()
        {
            result = Err(fault);
        }
        result
    }
}

/// The lengths a frame adds to its payload (for accounting).
pub const FRAME_OVERHEAD: u64 = HEADER_LEN as u64;

#[allow(dead_code)]
fn _vocabulary(_: Value, _: usize) -> usize {
    HARD_STATE_LEN
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The answer to resource exhaustion (ruling R-34): `unavailable` and transient, never `corrupt`, never a latch.
    fn assert_retryable(fault: &Fault, what: &str) {
        assert_ne!(fault.code(), Code::Corrupt, "{what}");
        assert!(
            fault.code() == Code::Unavailable && fault.retryable(),
            "{what}: {fault:?}"
        );
    }

    #[test]
    fn exhaustion_met_by_the_wal_is_a_retryable_refusal_never_corrupt() {
        let exhausted = || DiskError::Exhausted;
        for (what, error) in [
            ("open", GroupError::Open(OpenError::Io(exhausted()))),
            ("read", GroupError::Read(ReadError::Io(exhausted()))),
            ("create", GroupError::Create(CreateError::Io(exhausted()))),
            ("owner lock", GroupError::Disk(exhausted())),
        ] {
            assert_retryable(&wal_fault(error), what);
        }
        // damage and a latch keep their answers
        assert_eq!(
            wal_fault(GroupError::Open(OpenError::Io(DiskError::ReadFailed))).code(),
            Code::Corrupt
        );
        assert_eq!(
            wal_fault(GroupError::Read(ReadError::Io(DiskError::Latched))).code(),
            Code::Unavailable
        );
        assert!(!wal_fault(GroupError::Read(ReadError::Io(DiskError::Latched))).retryable());
    }

    #[test]
    fn exhaustion_met_by_the_root_or_the_metadata_store_is_a_retryable_refusal() {
        assert_retryable(
            &root_fault(RootError::Disk(DiskError::Exhausted)),
            "the generation root",
        );
        assert_retryable(&meta_fault(MetaError::Exhausted), "the metadata store");
        // any other failed disk call of the metadata store is an unknown outcome: the domain latched
        let latched = meta_fault(MetaError::Disk(DiskError::ReadFailed));
        assert_eq!(latched.code(), Code::Unavailable);
        assert!(!latched.retryable());
    }

    /// The one helper of every read or open of the store: exhaustion is retryable, a latch is a latch, and everything
    /// else that stopped a read is damage.
    #[test]
    fn read_fault_is_retryable_for_exhaustion_latched_for_a_latch_and_corrupt_otherwise() {
        assert_retryable(&read_fault(DiskError::Exhausted), "exhausted");
        let latched = read_fault(DiskError::Latched);
        assert_eq!(latched.code(), Code::Unavailable);
        assert!(!latched.retryable());
        for error in [
            DiskError::ReadFailed,
            DiskError::UnexpectedEof,
            DiskError::DiskLost,
            DiskError::NotFound,
        ] {
            assert_eq!(read_fault(error.clone()).code(), Code::Corrupt, "{error}");
        }
        // a listing or a removal of the store: exhaustion is the same refusal, whatever else was unclassified or latched
        assert_retryable(&disk_fault(DiskError::Exhausted), "listing");
        assert_retryable(&write_fault(DiskError::Exhausted), "removal");
        assert!(!write_fault(DiskError::DiskLost).retryable());
        assert!(!disk_fault(DiskError::DiskLost).retryable());
    }
}
