//! The files of one single-voter group and how they are opened.
//!
//! A group is one **write domain** (a directory owned through one [`sp_durablefs::Domain`]) holding its members, each
//! opened on a handle of the domain with a child name and no path:
//!
//! ```text
//! <domain>/wal/        the group's WAL (frames and the two-slot frontier)
//! <domain>/meta/       the metadata database (applied cut, receipts, entry outcomes, tombstone and deny fences)
//! <domain>/CURRENT     the live generation (root-<n>, gen-<n>/ with the sealed segments)
//! ```
//!
//! [`GroupStore::open`] creates a fresh domain or recovers an existing one, and does not return until the applied cut
//! reaches the certified commit point: it replays the committed-but-unapplied entries of the certified WAL prefix
//! (design section 7.1; row `D7.1-10`), which is also what makes the metadata file a cache of the log rather than its
//! authority (ruling R-20: a damaged or rolled-back metadata file is rebuilt from the log, identically, because apply
//! is deterministic).
//!
//! A domain that has no `CURRENT` was never finished: nothing was ever acknowledged from it, so its half-made members
//! are removed and creation starts again. Once `CURRENT` exists every member must open, or the open refuses.

use std::path::PathBuf;
use std::sync::{Arc, mpsc};

use sp_durablefs::{
    CrashPoints, DomainDisk, DurableDisk, Error as RootError, GenerationRoot,
    MAX_MANIFEST_SEGMENTS, Member, MutableFile, Publication, ReadableMember, Verification,
    read_file,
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
use crate::segment::{self, Segment, SegmentSet};
use crate::view::{RecordSource, View};
use crate::wal::{
    GroupConfig, GroupError, HARD_STATE_LEN, HEADER_LEN, HardState, Locator, Proven, ReadError,
    WalIo, WalReader,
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

/// The file generation of every WAL of this format version (a new WAL generation is a later task's: erasure).
pub const WAL_GENERATION: u64 = 1;

/// The child directories of a group's domain.
pub const WAL_CHILD: &str = "wal";
pub const META_CHILD: &str = "meta";

/// The term of a single voter's log.
const TERM: u64 = 1;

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
    /// The metadata store was damaged and was rebuilt by replaying the whole log (ruling R-20).
    pub meta_rebuilt: bool,
}

fn wal_fault(e: GroupError) -> Fault {
    Fault::from(match e {
        GroupError::Latched(_)
        | GroupError::DomainLatched
        | GroupError::NeedsAcknowledgement
        | GroupError::Revoked => Cause::Latched,
        GroupError::HandlesBusy => Cause::RetryableRefusal(Refusal::Overloaded),
        GroupError::Read(ReadError::Io(DiskError::Latched)) => Cause::Latched,
        GroupError::Open(_) | GroupError::Read(_) => Cause::Corrupt,
        _ => Cause::Untyped,
    })
}

/// The fault of a failed update of the verified-set record: a failed sync latched the domain.
fn record_fault(e: &DiskError) -> Fault {
    Fault::from(if matches!(e, DiskError::SyncFailed | DiskError::Latched) {
        Cause::Latched
    } else {
        Cause::Untyped
    })
}

fn root_fault(e: RootError) -> Fault {
    Fault::from(match e {
        RootError::Latched
        | RootError::NeedsAcknowledgement
        | RootError::Uncertain
        | RootError::PublicationUncertain(_) => Cause::Latched,
        RootError::Corrupt(_) | RootError::FailedClosed(_) => Cause::Corrupt,
        _ => Cause::Untyped,
    })
}

fn meta_fault(e: MetaError) -> Fault {
    Fault::from(match e {
        MetaError::NeedsAcknowledgement | MetaError::Disk(_) | MetaError::Revoked => Cause::Latched,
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

/// Opens the metadata store and reads the applied cut of the group: a pinned snapshot and its cut.
fn probe_meta<X>(
    disk: &DomainDisk<X>,
    crash: &SharedCrash,
    group: &Id,
) -> Result<Probed<X>, MetaFailure>
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    let store = MetaStore::open_with_crash(disk.clone(), META_CHILD, crash.clone())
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

struct SourceInner<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    wal: WalReader<DomainDisk<X>>,
    disk: DomainDisk<X>,
    root: PathBuf,
    /// The handles of the sealed segment files being read: bounded, each held by the lease of one read.
    files: FileLeases,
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
        // a handle is leased for this one read: its first read opens the file under the disk mutex (with the lease
        // table unlocked), every later one reads on the handle that is open
        let lease = self
            .files
            .lease(path, || self.disk.open_reader(&self.root.join(path)))?;
        let mut bytes = vec![0u8; len as usize];
        lease
            .reader()
            .read_exact_at(offset, &mut bytes)
            .map_err(|e| match e {
                DiskError::Latched => Fault::from(Cause::Latched),
                _ => Fault::from(Cause::Corrupt),
            })?;
        Ok(bytes)
    }
}

/// Where a view's records are read from: the WAL frames by locator and the sealed segment files, on handles of their
/// own that never wait for the write domain's disk mutex (ruling R-21), and, in production, on the bounded read pool, so
/// a read never runs on an owner loop.
pub struct StoreSource<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    inner: Arc<SourceInner<X>>,
    pool: Option<Arc<Pool>>,
}

impl<X: DurableDisk + Send + 'static> StoreSource<X>
where
    X::File: Send + Sync + 'static,
{
    /// The handles of sealed segment files open now (never more than [`MAX_OPEN_HANDLES`]).
    pub fn open_handles(&self) -> usize {
        self.inner.files.open_handles()
    }

    /// The handles of WAL segments open now (never more than [`crate::wal::io::MAX_OPEN_READERS`]).
    pub fn open_wal_handles(&self) -> usize {
        self.inner.wal.open_handles()
    }

    /// Closes the idle handles of sealed segment files and of the WAL (fencing new opens meanwhile) and waits, as long as
    /// `ctx` allows, for the leases still out.
    pub fn drain_handles(
        &self,
        ctx: &sp_model::Ctx,
        clock: &dyn sp_sim::Clock,
    ) -> Result<(), Fault> {
        self.inner.files.drain(ctx, clock)?;
        self.inner.wal.drain_handles(ctx, clock)
    }
}

impl<X: DurableDisk + Send + 'static> StoreSource<X>
where
    X::File: Send + Sync + 'static,
{
    /// Runs `read` on the read pool when there is one (a full queue is a retryable refusal at once), else inline.
    fn offloaded<T: Send + 'static>(
        &self,
        read: impl FnOnce(&SourceInner<X>) -> Result<T, Fault> + Send + 'static,
    ) -> Result<T, Fault> {
        let Some(pool) = &self.pool else {
            return read(&self.inner);
        };
        let (tx, rx) = mpsc::sync_channel(1);
        let inner = self.inner.clone();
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
        self.inner.wal.gate().map_err(wal_fault)
    }

    fn frame(&self, at: &Locator) -> Result<Vec<u8>, Fault> {
        let at = *at;
        self.offloaded(move |inner| inner.frame(&at))
    }

    fn segment_bytes(&self, path: &str, offset: u64, len: u32) -> Result<Vec<u8>, Fault> {
        let path = path.to_owned();
        self.offloaded(move |inner| inner.segment_bytes(&path, offset, len))
    }
}

/// The identities of the mutable files a generation root records.
fn mutable_files(group: &Id) -> Vec<MutableFile> {
    let incarnation = u128::from_be_bytes(*group.as_bytes());
    ["wal/frontier", "meta/meta.redb"]
        .into_iter()
        .map(|name| MutableFile {
            name: name.to_owned(),
            incarnation,
            format_version: 1,
            initial_state: b"empty".to_vec(),
        })
        .collect()
}

/// The metadata side of a group: the metadata store, the apply state, the generation root and a reader of the WAL. One
/// ordered logical worker owns it; it is the only thing that writes the metadata store.
pub struct MetaSide<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    store: MetaStore<DomainDisk<X>, SharedCrash>,
    root: GenerationRoot<DomainDisk<X>, SharedCrash>,
    reader: WalReader<DomainDisk<X>>,
    disk: DomainDisk<X>,
    apply: ApplyState,
    group: Id,
    /// The rows applied since the last cut (what the next cut seals).
    unsealed: Vec<Row>,
    generation: u64,
    applied: u64,
    /// The highest admission time of the batches applied: the log's own clock.
    admitted_high: u64,
    /// Where the sweep over the receipts goes on at the next cut.
    receipt_cursor: Option<[u8; meta::RECEIPT_KEY_LEN]>,
}

/// Everything an open hands to the driver.
pub struct Opened<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    pub wal: WalIo<DomainDisk<X>, SharedCrash>,
    pub meta: MetaSide<X>,
    pub proven: Proven,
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
fn clear_child<X>(disk: &mut DomainDisk<X>, child: &str) -> Result<(), Fault>
where
    X: DurableDisk + Send + 'static,
{
    let dir = disk.root().join(child);
    let names = match disk.list(&dir) {
        Ok(names) => names,
        Err(DiskError::NotFound) => return Ok(()),
        Err(_) => return Err(Fault::from(Cause::Untyped)),
    };
    for name in &names {
        disk.remove_if_exists(&dir.join(name))
            .map_err(|_| Fault::from(Cause::Latched))?;
    }
    if !names.is_empty() {
        disk.sync_dir(&dir)
            .map_err(|_| Fault::from(Cause::Latched))?;
    }
    Ok(())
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
        let wal_group = wal_group_of(&config.group);
        let wal_config = GroupConfig {
            group: wal_group,
            generation: WAL_GENERATION,
            incarnation: config.incarnation,
            segment_bytes: config.segment_bytes,
        };
        let mut root = GenerationRoot::open_with_crash(disk.clone(), &config.domain, crash.clone())
            .map_err(root_fault)?;
        let current = root.current().map_err(root_fault)?;

        let mut wal = WalIo::open_with_crash(disk.clone(), WAL_CHILD, wal_config, crash.clone())
            .map_err(wal_fault)?;
        let (proven, created, opened) = match current {
            None => {
                // A domain that never finished its creation holds nothing anyone was told about: start again.
                let mut clearing = disk.clone();
                for child in [WAL_CHILD, META_CHILD] {
                    clear_child(&mut clearing, child)?;
                }
                let proven = wal
                    .create(
                        0,
                        0,
                        HardState {
                            term: TERM,
                            vote: 0,
                            commit: 0,
                        },
                    )
                    .map_err(wal_fault)?;
                (proven, true, None)
            }
            Some(opened) => {
                if opened.generation.mutable != mutable_files(&config.group) {
                    // a root of another format, or of another group: refuse, never serve
                    return Err(Fault::from(Cause::Corrupt));
                }
                let recovered = wal.recover().map_err(wal_fault)?;
                (recovered.proven, false, Some(opened))
            }
        };
        // The metadata store is derived state (rulings R-20 and R-22): an open that finds it damaged rebuilds it only from
        // a complete authoritative source. Today that is the whole WAL from index 0, replayed from its first entry, which
        // apply makes identical; [`check_rebuild_source`] refuses (`corrupt`) before anything is deleted when the WAL does
        // not start there. Once WAL reclamation exists (Task 1.8) the source is the current generation's verified snapshot
        // plus the certified WAL suffix.
        let (store, snapshot, meta_applied, meta_rebuilt) =
            match probe_meta(&disk, &crash, &config.group) {
                Ok((store, snapshot, applied)) => (store, snapshot, applied, false),
                Err(failure) if failure.damaged() && opened.is_some() => {
                    check_rebuild_source(proven.base_index)?;
                    clear_child(&mut disk.clone(), META_CHILD)?;
                    let (store, snapshot, applied) =
                        probe_meta(&disk, &crash, &config.group).map_err(MetaFailure::fault)?;
                    (store, snapshot, applied, true)
                }
                Err(failure) => return Err(failure.fault()),
            };
        let reader = wal.reader().map_err(wal_fault)?;

        // the generation: created now, or the live one
        let (generation, sealed_cut, sealed_files, verification) = match &opened {
            None => {
                root.commit(
                    1,
                    None,
                    &Publication {
                        cut: 0,
                        deny_generation: 0,
                        mutable: mutable_files(&config.group),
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

        let mut apply = ApplyState::new(config.group, WAL_GENERATION);
        apply.set_sealed_cut(sealed_cut);
        // the fences the metadata store holds; the entries above its applied cut that the open replays add theirs
        let (mut denies, mut tombstones, mut epochs) = (Vec::new(), Vec::new(), Vec::new());
        snapshot.each_deny(|key, deny| denies.push((key, deny)))?;
        snapshot.each_tombstone(|key, tombstone| tombstones.push((key, tombstone)))?;
        snapshot.each_org_epoch(|org, epoch| epochs.push((org, epoch)))?;
        apply.load_deny(DenySet::from_stored(&denies, &tombstones, &epochs));
        let mut segments = Vec::new();
        let mut loader = disk.clone();
        let base = loader.root();
        for path in &sealed_files {
            let bytes = read_file(&mut loader, &base.join(path))
                .map_err(|_| Fault::from(Cause::Corrupt))?;
            segments.push(Arc::new(Segment::open(path, &bytes)?));
            let (header, rows) = segment::decode(&bytes)?;
            if header.kind == Signal::Metric {
                for row in rows {
                    if let sp_model::Payload::Sample(value) = row.record.payload {
                        let (key, sample) = ApplyState::sample_key(
                            &header.org,
                            &header.project,
                            &row.record.owner_key,
                            row.record.time_ns,
                            value,
                        );
                        apply.load_sample(key, sample);
                    }
                }
            }
        }

        let certified = proven.last_index;
        if meta_applied > certified || sealed_cut > certified {
            // metadata or a generation that is ahead of the certified log: refuse, never serve
            return Err(Fault::from(Cause::Corrupt));
        }
        let from = meta_applied.min(sealed_cut);
        let frames = reader.entries(from, certified).map_err(wal_fault)?;
        let entries: Vec<EntryRef> = frames
            .into_iter()
            .map(|(locator, frame)| EntryRef {
                index: locator.index,
                term: locator.term,
                locator,
                payload: Arc::new(frame.payload),
            })
            .collect();
        let mut side = MetaSide {
            store,
            root,
            reader: wal.reader().map_err(wal_fault)?,
            disk: disk.clone(),
            apply,
            group: config.group,
            unsealed: Vec::new(),
            generation,
            applied: meta_applied,
            admitted_high: 0,
            receipt_cursor: None,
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
        };

        // entries the store applied before: apply them again, to rebuild the window, and check the store against them
        let split = entries.partition_point(|e| e.index <= meta_applied);
        let (verify, commit) = entries.split_at(split);
        if !verify.is_empty() {
            // served from the outcomes the transaction that applied them stored: nothing is decided again
            let staged = side.apply.restore(&snapshot, verify)?;
            side.apply.install(&staged);
            side.admitted_high = side.admitted_high.max(staged.admitted_ns);
            report.replayed_verified = verify.len() as u64;
            replayed.extend(staged.results.iter().cloned());
            side.unsealed.extend(staged.rows.iter().cloned());
            window = window.push(staged.rows);
        }
        drop(snapshot);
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
            cut: certified,
            window,
            segments: Arc::new(SegmentSet { segments }),
        };
        let source = Arc::new(StoreSource {
            inner: Arc::new(SourceInner {
                wal: reader,
                disk: disk.clone(),
                root: base,
                files: FileLeases::new(MAX_OPEN_HANDLES),
            }),
            pool: reads,
        });
        // the fences the log holds (those of the metadata store and of the entries the open replayed): the owner publishes
        // them before the group serves, so a restart never opens intake without them (row `D12-13`)
        let deny = side.apply.deny_set();
        Ok(Opened {
            wal,
            meta: side,
            proven,
            source,
            view,
            applied: certified,
            report,
            replayed,
            deny,
            serving: {
                let gate = disk.clone();
                Arc::new(move || gate.gate_unlocked() == sp_durablefs::MemberGate::Ready)
            },
        })
    }
}

impl<X: DurableDisk + Send + 'static> MetaSide<X>
where
    X::File: Send + Sync + 'static,
{
    /// Applies `entries` and commits the metadata transaction (the applied cut, the receipts and the terminal outcome of
    /// every entry): one commit per cohort. The outcomes are removed again by the cut that seals their entries.
    pub fn apply(&mut self, entries: &[EntryRef]) -> Result<Staged, Fault> {
        if entries.is_empty() {
            return Err(Fault::from(Cause::Untyped));
        }
        let apply = &self.apply;
        let group = self.group;
        let staged = self.store.commit(|tx| {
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
                    generation: WAL_GENERATION,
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
        self.receipt_cursor = self.store.commit(|tx| {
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
        let prev_sealed = self.apply.sealed_cut();
        if limit <= prev_sealed {
            return Ok(None);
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
        let generation = self.root.next_generation().map_err(root_fault)?;
        let before = Disk::bytes_submitted(&self.disk);
        let (mut frames_read, mut bytes_read) = (0u64, 0u64);
        let reader = &mut self.reader;
        let built = cut::build(generation, &rows, &mut |locator| {
            let frame = reader.read_frame(locator).map_err(wal_fault)?;
            frames_read += 1;
            bytes_read += frame.payload.len() as u64;
            decode_batch(&frame.payload)
        })?;
        for file in &built {
            self.root
                .stage_file(generation, &file.name, &file.bytes)
                .map_err(root_fault)?;
        }
        let publication = Publication {
            cut: limit,
            deny_generation: 0,
            mutable: mutable_files(&self.group),
            remove: Vec::new(),
        };
        let committed = self
            .root
            .commit(generation, Some(self.generation), &publication)
            .map_err(root_fault)?;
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
            Err(e) => (None, Some(root_fault(e))),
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
        };
        Ok(Some(CutDone {
            report,
            segments: built.into_iter().map(|b| b.segment).collect(),
        }))
    }

    /// The stored receipt of an identity, as of the last commit (a read of the metadata store, not a write).
    pub fn lookup(&mut self, key: &ReceiptKey) -> Result<Option<meta::Receipt>, Fault> {
        self.store.snapshot()?.receipt(key)
    }

    /// The stored terminal outcome of entry `index`, as of the last commit: present from the transaction that applied
    /// the entry until the cut that sealed it removes it (a read of the metadata store, not a write).
    pub fn outcome(&mut self, index: u64) -> Result<Option<meta::Outcome>, Fault> {
        self.store.snapshot()?.outcome(&self.group, index)
    }

    /// The last entry whose effects the metadata holds.
    pub fn applied(&self) -> u64 {
        self.applied
    }

    /// Closes the metadata database cleanly (a latched store refuses, and the error says so).
    pub fn close(self) -> Result<(), Fault> {
        self.store.close()
    }
}

/// The lengths a frame adds to its payload (for accounting).
pub const FRAME_OVERHEAD: u64 = HEADER_LEN as u64;

#[allow(dead_code)]
fn _vocabulary(_: Value, _: usize) -> usize {
    HARD_STATE_LEN
}
