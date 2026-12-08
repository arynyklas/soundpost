//! The metadata store: the small typed database of a write domain (applied cursors, receipts, the terminal outcomes of
//! the entries applied since the last cut, tombstone fences and deny fences), on `redb`, opened as a **member of a write
//! domain** like [`crate::wal::GroupWal`].
//!
//! [`MetaStore::open`] takes a handle of the [`sp_durablefs::Domain`] that owns the write domain and **one child
//! name** (validated by [`sp_durablefs::validate_child`]): the database is `<domain root>/<child>/meta.redb`, resolved
//! by the owner itself, so no path comes in and no other directory can be substituted. The object takes the in-process
//! lock on that directory (a second owner of the same child, or a WAL of the same name, fails at once with
//! [`MetaError::Owned`]; the file lock is the domain's), cannot be cloned, and every operation is a method with no disk
//! or path parameter.
//!
//! * **Creation is atomic.** A missing database is built in `meta.redb.new` (a stale one of a crash is removed, never
//!   reused), synced, renamed over `meta.redb` and the directory chain synced, all before first use; a crash anywhere
//!   leaves no database or a complete one.
//! * **Durable on return.** [`MetaStore::commit`] runs the closure in one `redb` write transaction with immediate
//!   durability and `redb`'s **two-phase** publication, for every write transaction including the schema bootstrap:
//!   the pages and the inactive commit slot are synced, then the selector is written and synced, before it returns.
//!   There is no deferred sync. Because every commit is two-phase, a selected slot or tree that fails its checksum is
//!   `Corrupted` on the next open: it is never replaced by the older slot (a one-phase commit would fall back to it).
//! * **A failure latches.** Every call of the `redb` backend goes through the domain's mutex
//!   ([`super::backend`]); an I/O or sync error latches the whole domain (ruling R-14) before it is returned, the
//!   transaction reports an ambiguous, latched [`Fault`] and nothing is retried to certify the old write; after the
//!   latch every call refuses and the adapter refuses every disk mutation, including the ones `redb` makes while it is
//!   dropped. The way on is [`sp_durablefs::Domain::acknowledge_uncertain`] after a host reboot and a new open.
//! * **The restart barrier (ruling R-18).** An open of an existing database syncs the file and its directory chain
//!   before the store serves anything, because a process that was killed can leave the newest commit only in the page
//!   cache. One extra sync per start, none per commit.
//! * **Reports only after the last look at the domain.** A commit or a read reports its result only after it has
//!   re-read the shared latch and the owner epoch under the domain's mutex.
//!
//! `redb` itself verifies the checksum tree on every open (`set_check_integrity_on_open`), so a damaged file is a
//! typed [`MetaError::Corrupt`], not a panic.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use redb::{
    Builder, Database, Durability, ReadTransaction, ReadableDatabase, ReadableTable,
    ReadableTableMetadata, Table, TableHandle, WriteTransaction,
};
use sp_durablefs::{
    ChildNameError, CrashPoints, LatchPolicy, Member, MemberGate, NoCrash, Owner, child_dir,
};
use sp_model::{Cause, Fault, Id, Stage};
use sp_sim::DiskError;

use super::backend::{Backend, Shared, sync_dir_chain};
use super::tables::{
    APPLIED, APPLIED_KEY_LEN, APPLIED_LEN, Applied, CANCEL_FENCE_KEY_LEN, CANCEL_FENCE_VAL_LEN,
    CANCEL_FENCES, CONSUMED_KEY_LEN, CONSUMED_LEN, CONSUMED_RESERVATIONS, Corrupt, DENY,
    DENY_KEY_LEN, DENY_LEN, Deny, DenyKey, EFFECT_CURSOR_KEY_LEN, EFFECT_CURSOR_VAL_LEN,
    EFFECT_CURSORS, ORG_EPOCH_KEY_LEN, ORG_EPOCH_LEN, ORG_EPOCHS, OUTCOME_KEY_LEN, OUTCOME_LEN,
    OUTCOMES, OrgEpoch, Outcome, RECEIPT_KEY_LEN, RECEIPT_LEN, RECEIPTS, Receipt, ReceiptKey,
    SLOT_BARRIER_KEY_LEN, SLOT_BARRIER_VAL_LEN, SLOT_BARRIERS, TOMBSTONE_KEY_LEN, TOMBSTONE_LEN,
    TOMBSTONES, Tombstone, TombstoneKey, applied_key, decode_cancel_fence_val, decode_consumed,
    decode_slot_barrier, encode_cancel_fence_val, encode_consumed, encode_slot_barrier_key,
    encode_slot_barrier_val, org_epoch_org, outcome_key,
};

/// The database file of a store, in its child directory.
const DB_FILE: &str = "meta.redb";

/// The file the database is built in before it is renamed to [`DB_FILE`].
const TEMP_FILE: &str = "meta.redb.new";

/// The in-process lock of the child directory (a virtual lock of the domain: no file is created).
const LOCK_FILE: &str = "LOCK";

/// The name of the domain-wide lock that makes the database a singleton of its write domain: a second child of the same
/// domain cannot open (or create) a second database (row `I-meta-12`). A virtual lock, no file is created.
const DOMAIN_SINGLETON: &str = "META-DATABASE";

/// The page cache of one database. The metadata is small and its working set is a few paths of its trees.
const CACHE_BYTES: usize = 16 << 20;

/// The crash points a store reports, in the order they are hit by a creation and a commit: the database was created,
/// synced and its directory entry synced; a transaction's closure ran and nothing is committed yet; the commit
/// returned from `redb`, durable.
pub const META_POINTS: [&str; 3] = ["meta_created", "meta_staged", "meta_committed"];

/// Why [`MetaStore::open`] failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetaError {
    /// Another owner holds this child directory.
    Owned,
    /// The child name is not one validated level under the domain root.
    ChildName(ChildNameError),
    /// The domain is latched (or carries an `UNCERTAIN` marker): acknowledge it after a host reboot and open again.
    NeedsAcknowledgement,
    /// The domain was acknowledged after this handle was made: open it again.
    Revoked,
    /// A disk operation failed; when it changed the disk, the domain is latched.
    Disk(DiskError),
    /// A refusal for want of a resource (no descriptor or memory left: [`DiskError::Exhausted`]) before anything was
    /// written: the domain is not latched and the open can be repeated (ruling R-34).
    Exhausted,
    /// The database file is damaged, empty or not a database of this format.
    Corrupt(String),
    /// `redb` refused for another reason.
    Engine(String),
}

impl core::fmt::Display for MetaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MetaError::Owned => write!(f, "another owner holds this metadata store"),
            MetaError::ChildName(e) => write!(f, "{e}"),
            MetaError::NeedsAcknowledgement => {
                write!(f, "the domain is latched; acknowledge it after a reboot")
            }
            MetaError::Revoked => write!(f, "the domain was acknowledged: open the store again"),
            MetaError::Disk(e) => write!(f, "{e}"),
            MetaError::Exhausted => write!(f, "a resource limit refused the call"),
            MetaError::Corrupt(why) => write!(f, "the metadata database is damaged: {why}"),
            MetaError::Engine(why) => write!(f, "the metadata database refused: {why}"),
        }
    }
}

impl std::error::Error for MetaError {}

/// Whether a `redb` error says the file is damaged: it says so itself (`Corrupted`), or it says that the storage holds
/// no database (an empty or overwritten file: `redb` reports that as an I/O error of kind `InvalidData`). An I/O error
/// of any other kind is a failure of the engine's own I/O, not damage: the open of a group deletes the (derived)
/// metadata file and rebuilds it from the log only for damage.
fn damaged(e: &redb::Error) -> bool {
    match e {
        redb::Error::Corrupted(_) => true,
        redb::Error::Io(why) => why.kind() == std::io::ErrorKind::InvalidData,
        _ => false,
    }
}

/// The cause a `redb` failure maps to: a latched adapter explains every failure; otherwise damage is `corrupt`, a
/// closed database is `closing` and anything else, an I/O error of the engine included, nothing classified.
fn classify(latched: bool, e: &redb::Error) -> Cause {
    if latched {
        return Cause::Latched;
    }
    match e {
        e if damaged(e) => Cause::Corrupt,
        redb::Error::PreviousIo | redb::Error::TransactionPoisoned => Cause::Latched,
        redb::Error::DatabaseClosed => Cause::Closing,
        _ => Cause::Untyped,
    }
}

fn fault(latch: &AtomicBool, stage: Stage, e: impl Into<redb::Error>) -> Fault {
    Fault::at(stage, classify(latch.load(Ordering::SeqCst), &e.into()))
}
/// A refusal at the gate of the domain, at `stage`.
fn gate_fault(gate: MemberGate, stage: Stage) -> Result<(), Fault> {
    match gate {
        MemberGate::Ready => Ok(()),
        MemberGate::Latched => Err(Fault::at(stage, Cause::Latched)),
        MemberGate::Stale => Err(Fault::at(stage, Cause::FailedClosed)),
    }
}

fn open_error<M>(shared: &Shared<M>, e: impl Into<redb::Error>) -> MetaError
where
    M: Member,
{
    if shared.is_latched() {
        return MetaError::Disk(shared.cause().unwrap_or(DiskError::Latched));
    }
    open_failure(e.into())
}

/// What a failure of the open of an unlatched database is: only a database that is damaged is `Corrupt`, which is what
/// the open of a group answers with a rebuild of the (derived) metadata from the log, deleting the file.
fn open_failure(e: redb::Error) -> MetaError {
    if damaged(&e) {
        return MetaError::Corrupt(match e {
            redb::Error::Corrupted(why) => why,
            other => other.to_string(),
        });
    }
    MetaError::Engine(e.to_string())
}

/// A failed disk operation outside the backend (the creation of the file, the probes of an open): the handle's
/// `AnyError` policy latched the domain inside the failing call; this latches only when the gate never saw the error
/// (a refused path). A refusal for resources latched nothing and is not latched here either: it is its own error.
fn failed<M: Member>(disk: &mut M, op: &str, e: DiskError) -> MetaError {
    if e == DiskError::Exhausted && disk.gate() == MemberGate::Ready {
        return MetaError::Exhausted;
    }
    if !matches!(e, DiskError::Latched) && disk.gate() == MemberGate::Ready {
        disk.latch_domain(&format!(
            "a metadata store {op} failed ({e}); acknowledge after a reboot\n"
        ));
    }
    MetaError::Disk(e)
}

/// A failed owner lock: a refusal for resources (the path check of the lock met it) changed nothing.
fn owner_error(e: DiskError) -> MetaError {
    match e {
        DiskError::Exhausted => MetaError::Exhausted,
        other => MetaError::Disk(other),
    }
}

fn builder() -> Builder {
    let mut builder = Builder::new();
    builder.set_cache_size(CACHE_BYTES);
    // A damaged file is a typed error, not a panic: the check reads the checksum tree on every open (the metadata
    // is small), and it rebuilds the allocator state when the last shutdown was not clean.
    builder.set_check_integrity_on_open(true);
    builder
}

/// The owner of the metadata database of one child directory of a write domain.
pub struct MetaStore<M, C = NoCrash>
where
    M: Member + Send + 'static,
    M::File: Send + 'static,
    C: CrashPoints,
{
    // `db` first: it is dropped (and shuts down through the backend, which a latched adapter refuses) before the
    // handle and the lock go.
    db: Option<Database>,
    shared: Arc<Shared<M>>,
    latch: Arc<AtomicBool>,
    dir: PathBuf,
    crash: C,
    _owner: Owner,
    _domain_owner: Owner,
}

impl<M> MetaStore<M, NoCrash>
where
    M: Member + Send + 'static,
    M::File: Send + 'static,
{
    /// Opens (creating it when it is missing) the database of the child `child` (one validated level) of the write
    /// domain on `disk`, a handle of the [`sp_durablefs::Domain`] that owns it, and takes ownership of the handle. A
    /// domain that is latched, or carries an `UNCERTAIN` marker, refuses with [`MetaError::NeedsAcknowledgement`].
    pub fn open(disk: M, child: &str) -> Result<MetaStore<M, NoCrash>, MetaError> {
        MetaStore::open_with_crash(disk, child, NoCrash)
    }
}

impl<M, C> MetaStore<M, C>
where
    M: Member + Send + 'static,
    M::File: Send + 'static,
    C: CrashPoints,
{
    /// [`MetaStore::open`] with crash points ([`META_POINTS`]).
    pub fn open_with_crash(
        mut disk: M,
        child: &str,
        crash: C,
    ) -> Result<MetaStore<M, C>, MetaError> {
        let dir = child_dir(&disk.root(), child).map_err(MetaError::ChildName)?;
        // The strict policy is chosen before the first call of the open (the owner lock included) and can never be
        // weakened: every failed call of this handle, a path check among them, latches the whole domain inside the
        // failing call's own critical section.
        disk.set_latch_policy(LatchPolicy::AnyError);
        // The domain's file lock is held by the `Domain`; here the owner takes the in-process lock on this
        // directory, so a second owner of the same child fails at once. No file is created for it.
        let owner = disk
            .lock_owner(&dir.join(LOCK_FILE))
            .map_err(owner_error)?
            .ok_or(MetaError::Owned)?;
        // One metadata database per write domain: the domain-wide name is taken as well, so two children cannot each
        // create a database.
        let singleton = disk.root().join(DOMAIN_SINGLETON);
        let domain_owner = disk
            .lock_owner(&singleton)
            .map_err(owner_error)?
            .ok_or(MetaError::Owned)?;
        match disk.gate() {
            MemberGate::Ready => {}
            MemberGate::Latched => return Err(MetaError::NeedsAcknowledgement),
            MemberGate::Stale => return Err(MetaError::Revoked),
        }
        let path = dir.join(DB_FILE);
        // A missing database is the answer of this one probe; every other failure of it latches the domain.
        let file = match disk.open_if_exists(&path) {
            Ok(Some(file)) => file,
            Ok(None) => {
                disk = create_database(disk, &dir, &crash)?;
                disk.open(&path).map_err(|e| failed(&mut disk, "open", e))?
            }
            Err(e) => return Err(failed(&mut disk, "open", e)),
        };
        match disk.len(file) {
            Ok(0) => {
                disk.close(file);
                return Err(MetaError::Corrupt("the database file is empty".to_owned()));
            }
            Ok(_) => {}
            Err(e) => {
                disk.close(file);
                return Err(failed(&mut disk, "length query", e));
            }
        }
        let shared = Shared::new(disk, file);
        let db = builder()
            .create_with_backend(Backend(shared.clone()))
            .map_err(|e| open_error(&shared, e))?;
        // The restart barrier: what a restart reads from the page cache is not certified until it is synced.
        shared.sync_barrier(&dir).map_err(|e| {
            if shared.is_latched() || shared.gate() != MemberGate::Ready {
                MetaError::Disk(e)
            } else {
                owner_error(e)
            }
        })?;
        Ok(MetaStore {
            db: Some(db),
            latch: shared.latch_flag(),
            shared,
            dir,
            crash,
            _owner: owner,
            _domain_owner: domain_owner,
        })
    }

    /// The directory of the database, under the domain root.
    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }

    /// Whether the store refuses (it latched, the domain latched, or the domain was acknowledged since it was
    /// opened).
    pub fn is_latched(&self) -> bool {
        self.shared.gate() != MemberGate::Ready
    }

    fn entry(&self, stage: Stage) -> Result<&Database, Fault> {
        gate_fault(self.shared.gate(), stage)?;
        self.db
            .as_ref()
            .ok_or_else(|| Fault::at(stage, Cause::Closing))
    }

    /// Runs `f` in one write transaction and commits it, durable on return (immediate durability with `redb`'s
    /// two-phase publication: the pages and the inactive commit slot are synced, then the selector is written and
    /// synced, before this returns).
    ///
    /// * `f` fails: the transaction is aborted, nothing was written that a reader can see, and `f`'s fault is
    ///   returned.
    /// * The store, or the domain, is latched when the call starts: nothing runs and nothing touches the disk
    ///   (a never-retryable `latched` fault, [`Stage::NotCommitted`]).
    /// * A disk operation fails during the commit: the whole domain is latched before the error is returned and the
    ///   fault is [`Stage::Ambiguous`] and `latched`; the commit may or may not be on the medium, it is never retried,
    ///   and a fresh open after the acknowledgement sees all of the old state or all of the new.
    /// * The domain was latched, or acknowledged, between the commit and this return: the commit is reported
    ///   ambiguous, never as durable.
    pub fn commit<T>(
        &mut self,
        f: impl FnOnce(&mut Tx<'_>) -> Result<T, Fault>,
    ) -> Result<T, Fault> {
        let latch = self.latch.clone();
        let db = self.entry(Stage::NotCommitted)?;
        let mut txn = db
            .begin_write()
            .map_err(|e| fault(&latch, Stage::NotCommitted, e))?;
        txn.set_durability(Durability::Immediate)
            .map_err(|_| Fault::at(Stage::NotCommitted, Cause::Untyped))?;
        // Two-phase publication (`redb`'s `set_two_phase_commit`): the pages and the inactive commit slot are synced
        // first, then the selector is written and synced. A selector that points at a slot whose checksum or tree
        // does not verify is `Corrupted` on the next open, never a fall back to the older slot.
        txn.set_two_phase_commit(true);
        let staged = {
            let mut tx = Tx::new(&txn, &latch);
            f(&mut tx)
        };
        let value = match staged {
            Ok(value) => value,
            Err(e) => {
                // An abort that fails changes nothing the closure's fault does not already say.
                let _ = txn.abort();
                return Err(e);
            }
        };
        self.crash.hit("meta_staged");
        txn.commit()
            .map_err(|e| fault(&latch, Stage::Ambiguous, e))?;
        self.crash.hit("meta_committed");
        // The last word is the domain's: a latch or an acknowledgement that came in after the commit's last sync
        // means the commit is not reported durable.
        gate_fault(self.shared.gate(), Stage::Ambiguous)?;
        Ok(value)
    }

    /// A pinned, consistent view of the last commit. It holds the pages of that commit, so a long-lived snapshot makes
    /// the file grow (nothing it can reach is reused) but never changes what a commit writes. It also holds the
    /// domain handle: [`sp_durablefs::Domain::into_disk`] needs every snapshot dropped.
    pub fn snapshot(&self) -> Result<Snapshot<M>, Fault> {
        let db = self.entry(Stage::NotCommitted)?;
        let txn = db
            .begin_read()
            .map_err(|e| fault(&self.latch, Stage::NotCommitted, e))?;
        Ok(Snapshot {
            txn,
            shared: self.shared.clone(),
            latch: self.latch.clone(),
        })
    }

    /// Closes the database: `redb` records a clean shutdown (its allocator state), which a latched store refuses,
    /// and the handle and the lock are released. A failure latches the domain; the error says so.
    pub fn close(mut self) -> Result<(), Fault> {
        match self.db.take() {
            Some(db) => db
                .close()
                .map_err(|e| fault(&self.latch, Stage::Ambiguous, redb::Error::from(e))),
            None => Ok(()),
        }
    }

    /// Gives the domain handle back and releases the lock, as [`MetaStore::close`] does (a failure of the shutdown
    /// is not reported here; it latched the domain).
    pub fn into_disk(mut self) -> M {
        drop(self.db.take());
        match self.shared.take_disk() {
            Some(disk) => disk,
            // Only `into_disk` takes the handle, and it consumes the store.
            None => unreachable!("the domain handle was taken twice"),
        }
    }
}

/// Creates the database of `dir`: built in a temporary file, synced, renamed over the final name and the directory
/// chain synced, so that a crash anywhere leaves no database or a complete one. Returns the handle.
fn create_database<M, C>(mut disk: M, dir: &std::path::Path, crash: &C) -> Result<M, MetaError>
where
    M: Member + Send + 'static,
    M::File: Send + 'static,
    C: CrashPoints,
{
    let temp = dir.join(TEMP_FILE);
    // A temporary file that an earlier crash left behind is removed, never reused: its content and its sync state
    // are unknown.
    // A missing file is the answer of this probe; every other failure of it latches the domain.
    disk.remove_if_exists(&temp)
        .map_err(|e| failed(&mut disk, "creation", e))?;
    let file = disk
        .create(&temp)
        .map_err(|e| failed(&mut disk, "creation", e))?;
    let shared = Shared::new(disk, file);
    let latch = shared.latch_flag();
    let db = builder()
        .create_with_backend(Backend(shared.clone()))
        .map_err(|e| open_error(&shared, e))?;
    {
        // Every table exists from the first commit on, so a reader never meets a missing one.
        let mut txn = db.begin_write().map_err(|e| open_error(&shared, e))?;
        // Two-phase publication for every write transaction of the store, the schema bootstrap included.
        txn.set_two_phase_commit(true);
        let mut tx = Tx::new(&txn, &latch);
        tx.create_all()
            .map_err(|e| MetaError::Engine(e.to_string()))?;
        drop(tx);
        txn.commit().map_err(|e| open_error(&shared, e))?;
    }
    db.close().map_err(|e| open_error(&shared, e))?;
    let Some(mut disk) = shared.take_disk() else {
        return Err(MetaError::Engine("the creation lost its disk".to_owned()));
    };
    // `redb` synced what it wrote; the file is synced once more as a whole, then named, and the names made durable.
    let file = disk
        .open(&temp)
        .map_err(|e| failed(&mut disk, "creation", e))?;
    let synced = disk.sync_data(file);
    disk.close(file);
    synced.map_err(|e| failed(&mut disk, "creation", e))?;
    disk.rename(&temp, &dir.join(DB_FILE))
        .map_err(|e| failed(&mut disk, "creation", e))?;
    sync_dir_chain(&mut disk, dir).map_err(|e| failed(&mut disk, "creation", e))?;
    crash.hit("meta_created");
    Ok(disk)
}

type AppliedT<'a> = Table<'a, &'static [u8; APPLIED_KEY_LEN], &'static [u8; APPLIED_LEN]>;
type ReceiptsT<'a> = Table<'a, &'static [u8; RECEIPT_KEY_LEN], &'static [u8; RECEIPT_LEN]>;
type TombstonesT<'a> = Table<'a, &'static [u8; TOMBSTONE_KEY_LEN], &'static [u8; TOMBSTONE_LEN]>;
type DenyT<'a> = Table<'a, &'static [u8; DENY_KEY_LEN], &'static [u8; DENY_LEN]>;
type OrgEpochsT<'a> = Table<'a, &'static [u8; ORG_EPOCH_KEY_LEN], &'static [u8; ORG_EPOCH_LEN]>;
type OutcomesT<'a> = Table<'a, &'static [u8; OUTCOME_KEY_LEN], &'static [u8; OUTCOME_LEN]>;
type ConsumedT<'a> = Table<'a, &'static [u8; CONSUMED_KEY_LEN], &'static [u8; CONSUMED_LEN]>;
type CancelFenceT<'a> =
    Table<'a, &'static [u8; CANCEL_FENCE_KEY_LEN], &'static [u8; CANCEL_FENCE_VAL_LEN]>;
type SlotBarrierT<'a> =
    Table<'a, &'static [u8; SLOT_BARRIER_KEY_LEN], &'static [u8; SLOT_BARRIER_VAL_LEN]>;
type EffectCursorT<'a> =
    Table<'a, &'static [u8; EFFECT_CURSOR_KEY_LEN], &'static [u8; EFFECT_CURSOR_VAL_LEN]>;

/// The key of a receipt, where a sweep over the receipts goes on.
pub type ReceiptCursor = [u8; RECEIPT_KEY_LEN];

/// The tables of one write transaction, opened when first used. All writes of a commit are made through it and
/// become visible together, or not at all.
pub struct Tx<'a> {
    txn: &'a WriteTransaction,
    latch: &'a AtomicBool,
    applied: Option<AppliedT<'a>>,
    receipts: Option<ReceiptsT<'a>>,
    tombstones: Option<TombstonesT<'a>>,
    deny: Option<DenyT<'a>>,
    org_epochs: Option<OrgEpochsT<'a>>,
    outcomes: Option<OutcomesT<'a>>,
    consumed: Option<ConsumedT<'a>>,
    cancel_fences: Option<CancelFenceT<'a>>,
    slot_barriers: Option<SlotBarrierT<'a>>,
    effect_cursors: Option<EffectCursorT<'a>>,
}

/// The table `$field` of `$tx`, opened on first use.
macro_rules! table {
    ($tx:ident, $field:ident, $definition:expr) => {{
        if $tx.$field.is_none() {
            let txn: &'a WriteTransaction = $tx.txn;
            let opened = txn
                .open_table($definition)
                .map_err(|e| fault($tx.latch, Stage::NotCommitted, e))?;
            $tx.$field = Some(opened);
        }
        match $tx.$field.as_mut() {
            Some(table) => table,
            None => return Err(Fault::from(Cause::Untyped)),
        }
    }};
}

impl<'a> Tx<'a> {
    fn new(txn: &'a WriteTransaction, latch: &'a AtomicBool) -> Tx<'a> {
        Tx {
            txn,
            latch,
            applied: None,
            receipts: None,
            tombstones: None,
            deny: None,
            org_epochs: None,
            outcomes: None,
            consumed: None,
            cancel_fences: None,
            slot_barriers: None,
            effect_cursors: None,
        }
    }

    /// Opens (creating them) the six tables.
    fn create_all(&mut self) -> Result<(), Fault> {
        table!(self, applied, APPLIED);
        table!(self, receipts, RECEIPTS);
        table!(self, tombstones, TOMBSTONES);
        table!(self, deny, DENY);
        table!(self, org_epochs, ORG_EPOCHS);
        table!(self, outcomes, OUTCOMES);
        Ok(())
    }

    /// The applied position of `group`.
    pub fn applied(&mut self, group: &Id) -> Result<Option<Applied>, Fault> {
        let key = applied_key(group);
        let latch = self.latch;
        let table = table!(self, applied, APPLIED);
        let found = table
            .get(&key)
            .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
        Ok(found.map(|guard| Applied::decode(guard.value())))
    }

    /// Sets the applied position of `group`.
    pub fn set_applied(&mut self, group: &Id, applied: Applied) -> Result<(), Fault> {
        let key = applied_key(group);
        let value = applied.encode();
        let latch = self.latch;
        let table = table!(self, applied, APPLIED);
        table
            .insert(&key, &value)
            .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
        Ok(())
    }

    /// The receipt of a batch.
    pub fn receipt(&mut self, key: &ReceiptKey) -> Result<Option<Receipt>, Fault> {
        let key = key.encode();
        let latch = self.latch;
        let table = table!(self, receipts, RECEIPTS);
        let found = table
            .get(&key)
            .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
        match found {
            Some(guard) => Ok(Some(Receipt::decode(guard.value())?)),
            None => Ok(None),
        }
    }

    /// Stores the receipt of a batch; the previous receipt of that identity, if any, is returned.
    pub fn put_receipt(
        &mut self,
        key: &ReceiptKey,
        receipt: &Receipt,
    ) -> Result<Option<Receipt>, Fault> {
        let key = key.encode();
        let value = receipt.encode();
        let latch = self.latch;
        let table = table!(self, receipts, RECEIPTS);
        let previous = table
            .insert(&key, &value)
            .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
        match previous {
            Some(guard) => Ok(Some(Receipt::decode(guard.value())?)),
            None => Ok(None),
        }
    }

    /// Removes the receipt of a batch (its `dedup_until` passed); the removed receipt, if any, is returned.
    pub fn remove_receipt(&mut self, key: &ReceiptKey) -> Result<Option<Receipt>, Fault> {
        let key = key.encode();
        let latch = self.latch;
        let table = table!(self, receipts, RECEIPTS);
        let removed = table
            .remove(&key)
            .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
        match removed {
            Some(guard) => Ok(Some(Receipt::decode(guard.value())?)),
            None => Ok(None),
        }
    }

    /// Looks at the receipts that follow `after` (the start, if `None`), at most `limit` of them, and removes those whose
    /// `dedup_until` is before `expired_before_ns`: a bounded step of a sweep that visits the whole table over the cuts.
    /// Returns where the next step goes on (`None`: the end of the table was reached, the sweep starts again).
    pub fn prune_receipts(
        &mut self,
        after: Option<ReceiptCursor>,
        limit: usize,
        expired_before_ns: u64,
        sealed_through: u64,
    ) -> Result<Option<ReceiptCursor>, Fault> {
        let latch = self.latch;
        let table = table!(self, receipts, RECEIPTS);
        let start = after.unwrap_or([0u8; RECEIPT_KEY_LEN]);
        let (mut expired, mut last, mut scanned) = (Vec::new(), None, 0usize);
        {
            let range = table
                .range(&start..)
                .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
            for item in range {
                let (key, value) = item.map_err(|e| fault(latch, Stage::NotCommitted, e))?;
                let key = *key.value();
                if after == Some(key) {
                    continue;
                }
                scanned += 1;
                last = Some(key);
                if Receipt::decode(value.value()).is_ok_and(|r| {
                    r.dedup_until_ns < expired_before_ns && r.cursor.index <= sealed_through
                }) {
                    expired.push(key);
                }
                if scanned >= limit {
                    break;
                }
            }
        }
        for key in &expired {
            table
                .remove(key)
                .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
        }
        Ok(if scanned < limit { None } else { last })
    }

    /// The tombstone fence under `key`.
    pub fn tombstone(&mut self, key: &TombstoneKey) -> Result<Option<Tombstone>, Fault> {
        let key = key.encode();
        let latch = self.latch;
        let table = table!(self, tombstones, TOMBSTONES);
        let found = table
            .get(&key)
            .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
        Ok(found.map(|guard| Tombstone::decode(guard.value())))
    }

    /// Stores a tombstone fence; the previous one under that key, if any, is returned.
    pub fn put_tombstone(
        &mut self,
        key: &TombstoneKey,
        tombstone: &Tombstone,
    ) -> Result<Option<Tombstone>, Fault> {
        let key = key.encode();
        let value = tombstone.encode();
        let latch = self.latch;
        let table = table!(self, tombstones, TOMBSTONES);
        let previous = table
            .insert(&key, &value)
            .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
        Ok(previous.map(|guard| Tombstone::decode(guard.value())))
    }

    /// Removes a tombstone fence (the physical cleanup it fenced is complete).
    pub fn remove_tombstone(&mut self, key: &TombstoneKey) -> Result<Option<Tombstone>, Fault> {
        let key = key.encode();
        let latch = self.latch;
        let table = table!(self, tombstones, TOMBSTONES);
        let removed = table
            .remove(&key)
            .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
        Ok(removed.map(|guard| Tombstone::decode(guard.value())))
    }

    /// The read-deny fence of a project.
    pub fn deny(&mut self, key: &DenyKey) -> Result<Option<Deny>, Fault> {
        let key = key.encode();
        let latch = self.latch;
        let table = table!(self, deny, DENY);
        let found = table
            .get(&key)
            .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
        Ok(found.map(|guard| Deny::decode(guard.value())))
    }

    /// Stores the read-deny fence of a project; the previous one, if any, is returned.
    pub fn put_deny(&mut self, key: &DenyKey, deny: &Deny) -> Result<Option<Deny>, Fault> {
        let key = key.encode();
        let value = deny.encode();
        let latch = self.latch;
        let table = table!(self, deny, DENY);
        let previous = table
            .insert(&key, &value)
            .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
        Ok(previous.map(|guard| Deny::decode(guard.value())))
    }

    /// The newest policy epoch a fence of `org` carried (its own table: never a project's row).
    pub fn org_epoch(&mut self, org: &Id) -> Result<Option<OrgEpoch>, Fault> {
        let key = *org.as_bytes();
        let latch = self.latch;
        let table = table!(self, org_epochs, ORG_EPOCHS);
        let found = table
            .get(&key)
            .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
        Ok(found.map(|guard| OrgEpoch::decode(guard.value())))
    }

    /// Stores the newest policy epoch of `org`; the previous one, if any, is returned.
    pub fn put_org_epoch(&mut self, org: &Id, epoch: &OrgEpoch) -> Result<Option<OrgEpoch>, Fault> {
        let key = *org.as_bytes();
        let value = epoch.encode();
        let latch = self.latch;
        let table = table!(self, org_epochs, ORG_EPOCHS);
        let previous = table
            .insert(&key, &value)
            .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
        Ok(previous.map(|guard| OrgEpoch::decode(guard.value())))
    }

    /// Stores the terminal outcome of entry `index` of `group` (an entry has one: it is decided once, in the
    /// transaction that applies it).
    pub fn put_outcome(&mut self, group: &Id, index: u64, outcome: &Outcome) -> Result<(), Fault> {
        let key = outcome_key(group, index);
        let value = outcome.encode();
        let latch = self.latch;
        let table = table!(self, outcomes, OUTCOMES);
        table
            .insert(&key, &value)
            .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
        Ok(())
    }

    /// Removes the outcomes of the entries of `group` up to and including `index`: the entries a cut sealed, which no
    /// open applies again.
    pub fn remove_outcomes_through(&mut self, group: &Id, index: u64) -> Result<(), Fault> {
        let (low, high) = (outcome_key(group, 0), outcome_key(group, index));
        let latch = self.latch;
        let table = table!(self, outcomes, OUTCOMES);
        table
            .retain_in(&low..=&high, |_, _| false)
            .map_err(|e| fault(latch, Stage::NotCommitted, e))
    }

    /// Persists a consumed quota reservation atomically in the apply transaction (`C03-8`, `C12-2`).
    pub(crate) fn put_consumed_reservation(
        &mut self,
        rec: &crate::reservation::ConsumedRecord,
    ) -> Result<(), Fault> {
        let key = *rec.reservation_id.as_bytes();
        let value = encode_consumed(rec);
        let latch = self.latch;
        let table = table!(self, consumed, CONSUMED_RESERVATIONS);
        table
            .insert(&key, &value)
            .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
        Ok(())
    }

    /// Persists a committed cancellation fence atomically in the apply transaction (`C12-14`).
    pub(crate) fn put_cancel_fence(
        &mut self,
        rec: &crate::reservation::CancelFenceRecord,
    ) -> Result<(), Fault> {
        let key = *rec.reservation_id.as_bytes();
        let value = encode_cancel_fence_val(rec);
        let latch = self.latch;
        let table = table!(self, cancel_fences, CANCEL_FENCES);
        table
            .insert(&key, &value)
            .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
        Ok(())
    }

    /// Persists a committed slot epoch barrier atomically in the apply transaction (`C12-8`, `C12-12`).
    pub(crate) fn put_slot_barrier(
        &mut self,
        rec: &crate::fence_entry::SlotBarrierRecord,
    ) -> Result<(), Fault> {
        let key = encode_slot_barrier_key(&rec.scope);
        let value = encode_slot_barrier_val(rec);
        let latch = self.latch;
        let table = table!(self, slot_barriers, SLOT_BARRIERS);
        table
            .insert(&key, &value)
            .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
        Ok(())
    }

    /// Persists the data-to-control effect pump checkpoint cursor for `group` (`C05-17`).
    pub(crate) fn set_effect_cursor(&mut self, group: &Id, cursor: u64) -> Result<(), Fault> {
        let key = *group.as_bytes();
        let value = cursor.to_le_bytes();
        let latch = self.latch;
        let table = table!(self, effect_cursors, EFFECT_CURSORS);
        table
            .insert(&key, &value)
            .map_err(|e| fault(latch, Stage::NotCommitted, e))?;
        Ok(())
    }
}

/// What one table holds, as `redb` accounts for it: how many entries, the bytes of their keys and values (no indexing
/// overhead), and the shape of the tree (a commit writes one root-to-leaf path per written table, `tree_height`
/// pages).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableShape {
    pub name: &'static str,
    pub entries: u64,
    pub stored_bytes: u64,
    pub tree_height: u32,
    pub branch_pages: u64,
    pub leaf_pages: u64,
}

/// A pinned, consistent view of one commit of the store (see [`MetaStore::snapshot`]). Every read refuses once the
/// domain latched or was acknowledged, and reports only after it looked at the domain again.
pub struct Snapshot<M>
where
    M: Member + Send + 'static,
    M::File: Send + 'static,
{
    txn: ReadTransaction,
    shared: Arc<Shared<M>>,
    latch: Arc<AtomicBool>,
}

impl<M> Snapshot<M>
where
    M: Member + Send + 'static,
    M::File: Send + 'static,
{
    fn read<T>(
        &self,
        f: impl FnOnce(&ReadTransaction) -> Result<T, redb::Error>,
    ) -> Result<T, Fault> {
        gate_fault(self.shared.gate(), Stage::NotCommitted)?;
        let out = f(&self.txn).map_err(|e| fault(&self.latch, Stage::NotCommitted, e))?;
        gate_fault(self.shared.gate(), Stage::NotCommitted)?;
        Ok(out)
    }

    /// The applied position of `group`.
    pub fn applied(&self, group: &Id) -> Result<Option<Applied>, Fault> {
        let key = applied_key(group);
        self.read(|txn| {
            let table = txn.open_table(APPLIED)?;
            Ok(table.get(&key)?.map(|guard| Applied::decode(guard.value())))
        })
    }

    /// The receipt of a batch.
    pub fn receipt(&self, key: &ReceiptKey) -> Result<Option<Receipt>, Fault> {
        let key = key.encode();
        self.read(|txn| {
            let table = txn.open_table(RECEIPTS)?;
            match table.get(&key)? {
                Some(guard) => Receipt::decode(guard.value()).map(Some).map_err(corrupted),
                None => Ok(None),
            }
        })
    }

    /// Calls `each` with every receipt, by identity: what a snapshot of the store carries (a receipt outlives the rows
    /// it answered for, until its `dedup_until`).
    pub fn each_receipt(&self, mut each: impl FnMut(ReceiptKey, Receipt)) -> Result<(), Fault> {
        self.read(|txn| {
            let table = txn.open_table(RECEIPTS)?;
            for entry in table.iter()? {
                let (key, value) = entry?;
                let key = ReceiptKey::decode(key.value()).map_err(corrupted)?;
                each(key, Receipt::decode(value.value()).map_err(corrupted)?);
            }
            Ok(())
        })
    }

    /// The tombstone fence under `key`.
    pub fn tombstone(&self, key: &TombstoneKey) -> Result<Option<Tombstone>, Fault> {
        let key = key.encode();
        self.read(|txn| {
            let table = txn.open_table(TOMBSTONES)?;
            Ok(table
                .get(&key)?
                .map(|guard| Tombstone::decode(guard.value())))
        })
    }

    /// The read-deny fence of a project.
    pub fn deny(&self, key: &DenyKey) -> Result<Option<Deny>, Fault> {
        let key = key.encode();
        self.read(|txn| {
            let table = txn.open_table(DENY)?;
            Ok(table.get(&key)?.map(|guard| Deny::decode(guard.value())))
        })
    }

    /// Calls `each` with every read-deny fence, by project: what an open rebuilds the published deny set from.
    pub fn each_deny(&self, mut each: impl FnMut(DenyKey, Deny)) -> Result<(), Fault> {
        self.read(|txn| {
            let table = txn.open_table(DENY)?;
            for entry in table.iter()? {
                let (key, value) = entry?;
                let key = DenyKey::decode(key.value()).map_err(corrupted)?;
                each(key, Deny::decode(value.value()));
            }
            Ok(())
        })
    }

    /// The newest policy epoch a fence of `org` carried.
    pub fn org_epoch(&self, org: &Id) -> Result<Option<OrgEpoch>, Fault> {
        let key = *org.as_bytes();
        self.read(|txn| {
            let table = txn.open_table(ORG_EPOCHS)?;
            Ok(table
                .get(&key)?
                .map(|guard| OrgEpoch::decode(guard.value())))
        })
    }

    /// Calls `each` with the newest policy epoch of every organization a fence raised: what an open rebuilds the
    /// published deny set from (a table of its own, so a project can never be mistaken for it).
    pub fn each_org_epoch(&self, mut each: impl FnMut(Id, OrgEpoch)) -> Result<(), Fault> {
        self.read(|txn| {
            let table = txn.open_table(ORG_EPOCHS)?;
            for entry in table.iter()? {
                let (key, value) = entry?;
                let org = org_epoch_org(key.value()).map_err(corrupted)?;
                each(org, OrgEpoch::decode(value.value()));
            }
            Ok(())
        })
    }

    /// Calls `each` with every tombstone fence (a denied range): what an open rebuilds the published deny set from.
    pub fn each_tombstone(
        &self,
        mut each: impl FnMut(TombstoneKey, Tombstone),
    ) -> Result<(), Fault> {
        self.read(|txn| {
            let table = txn.open_table(TOMBSTONES)?;
            for entry in table.iter()? {
                let (key, value) = entry?;
                let key = TombstoneKey::decode(key.value()).map_err(corrupted)?;
                each(key, Tombstone::decode(value.value()));
            }
            Ok(())
        })
    }

    /// The terminal outcome of entry `index` of `group`.
    pub fn outcome(&self, group: &Id, index: u64) -> Result<Option<Outcome>, Fault> {
        let key = outcome_key(group, index);
        self.read(|txn| {
            let table = txn.open_table(OUTCOMES)?;
            match table.get(&key)? {
                Some(guard) => Outcome::decode(guard.value()).map(Some).map_err(corrupted),
                None => Ok(None),
            }
        })
    }

    /// Calls `each` with every persisted consumed reservation (empty when table not yet created).
    pub(crate) fn each_consumed_reservation(
        &self,
        mut each: impl FnMut(crate::reservation::ConsumedRecord),
    ) -> Result<(), Fault> {
        self.read(|txn| match txn.open_table(CONSUMED_RESERVATIONS) {
            Ok(table) => {
                for entry in table.iter()? {
                    let (key, value) = entry?;
                    each(decode_consumed(key.value(), value.value()).map_err(corrupted)?);
                }
                Ok(())
            }
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(()),
            Err(e) => Err(e.into()),
        })
    }

    /// Calls `each` with every persisted cancellation fence (empty when table not yet created).
    pub(crate) fn each_cancel_fence(
        &self,
        mut each: impl FnMut(crate::reservation::CancelFenceRecord),
    ) -> Result<(), Fault> {
        self.read(|txn| match txn.open_table(CANCEL_FENCES) {
            Ok(table) => {
                for entry in table.iter()? {
                    let (key, value) = entry?;
                    each(decode_cancel_fence_val(key.value(), value.value()).map_err(corrupted)?);
                }
                Ok(())
            }
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(()),
            Err(e) => Err(e.into()),
        })
    }

    /// Calls `each` with every persisted slot epoch barrier (empty when table not yet created).
    pub(crate) fn each_slot_barrier(
        &self,
        mut each: impl FnMut(crate::fence_entry::SlotBarrierRecord),
    ) -> Result<(), Fault> {
        self.read(|txn| match txn.open_table(SLOT_BARRIERS) {
            Ok(table) => {
                for entry in table.iter()? {
                    let (key, value) = entry?;
                    each(decode_slot_barrier(key.value(), value.value()).map_err(corrupted)?);
                }
                Ok(())
            }
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(()),
            Err(e) => Err(e.into()),
        })
    }

    /// Reads the persisted data-to-control effect pump checkpoint cursor for `group` (`0` if unset).
    pub(crate) fn effect_cursor(&self, group: &Id) -> Result<u64, Fault> {
        let key = *group.as_bytes();
        self.read(|txn| match txn.open_table(EFFECT_CURSORS) {
            Ok(table) => Ok(table
                .get(&key)?
                .map_or(0, |guard| u64::from_le_bytes(*guard.value()))),
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(0),
            Err(e) => Err(e.into()),
        })
    }

    /// The names of the tables of the database: exactly the six typed tables, nothing else.
    pub fn table_names(&self) -> Result<Vec<String>, Fault> {
        self.read(|txn| {
            let mut names: Vec<String> = txn
                .list_tables()?
                .map(|handle| handle.name().to_owned())
                .collect();
            names.sort();
            Ok(names)
        })
    }

    /// The shape of each table, in the order `applied`, `receipts`, `tombstones`, `deny`, `outcomes`, `org_epochs`.
    pub fn shapes(&self) -> Result<[TableShape; 6], Fault> {
        self.read(|txn| {
            let applied = txn.open_table(APPLIED)?;
            let receipts = txn.open_table(RECEIPTS)?;
            let tombstones = txn.open_table(TOMBSTONES)?;
            let deny = txn.open_table(DENY)?;
            let outcomes = txn.open_table(OUTCOMES)?;
            let org_epochs = txn.open_table(ORG_EPOCHS)?;
            Ok([
                shape("applied", &applied)?,
                shape("receipts", &receipts)?,
                shape("tombstones", &tombstones)?,
                shape("deny", &deny)?,
                shape("outcomes", &outcomes)?,
                shape("org_epochs", &org_epochs)?,
            ])
        })
    }
}

fn shape(
    name: &'static str,
    table: &impl ReadableTableMetadata,
) -> Result<TableShape, redb::Error> {
    let stats = table.stats()?;
    Ok(TableShape {
        name,
        entries: table.len()?,
        stored_bytes: stats.stored_bytes(),
        tree_height: stats.tree_height(),
        branch_pages: stats.branch_pages(),
        leaf_pages: stats.leaf_pages(),
    })
}

/// A stored entry that does not decode, as the carrier error of a read.
fn corrupted(c: Corrupt) -> redb::Error {
    redb::Error::Corrupted(c.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn io(kind: std::io::ErrorKind) -> redb::Error {
        redb::Error::Io(std::io::Error::new(kind, "an I/O error of the engine"))
    }

    /// An I/O error of the engine is not damage: the open of a group rebuilds, deleting the file, only from `Corrupt`.
    #[test]
    fn an_io_error_of_the_engine_is_not_damage() {
        for kind in [
            std::io::ErrorKind::Other,
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::UnexpectedEof,
        ] {
            assert!(!matches!(open_failure(io(kind)), MetaError::Corrupt(_)));
            assert_ne!(classify(false, &io(kind)), Cause::Corrupt, "{kind:?}");
        }
        // a database that says it is damaged still is, and so is a file that holds no database (`redb` reports that as
        // an I/O error of kind `InvalidData`)
        let corrupted = || redb::Error::Corrupted("a checksum".to_owned());
        assert!(matches!(open_failure(corrupted()), MetaError::Corrupt(_)));
        assert_eq!(classify(false, &corrupted()), Cause::Corrupt);
        let not_a_database = || io(std::io::ErrorKind::InvalidData);
        assert!(matches!(
            open_failure(not_a_database()),
            MetaError::Corrupt(_)
        ));
        assert_eq!(classify(false, &not_a_database()), Cause::Corrupt);
    }
}
