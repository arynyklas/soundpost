//! Helpers shared by the metadata store tests: a disk wrapper that counts, stops, fails and logs the state-changing
//! operations that pass through it (`Send + Sync`, because the disk of a store sits behind `redb`'s storage backend),
//! a reference model of the four tables, seeded plans of commits, and the comparison of a store with the model.
#![allow(dead_code)] // each test file uses a different part

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use sp_durablefs::{CrashPoints, Domain, DomainDisk, DurableDisk, Owner};
use sp_model::{Cursor, Fault, Id};
use sp_sim::{Disk, DiskConfig, DiskError, DiskResult, Rng, Seed, SimDisk};
use sp_storage::meta::{
    Applied, Deny, DenyKey, MetaStore, Receipt, ReceiptKey, SIGNALS, Signal, Snapshot, Tombstone,
    TombstoneKey, Tx,
};

// ---------------------------------------------------------------------------------------------------------------
// A disk that counts, stops, fails and logs the state-changing operations that pass through it.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Create,
    SetLen,
    Write,
    SyncData,
    SyncDir,
    Rename,
    Remove,
}

/// The calls that change nothing on the medium and can still fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadSide {
    Open = 1,
    Len = 2,
    Read = 3,
    Confined = 4,
}

struct CtlState {
    read_fail: AtomicUsize,
    counter: AtomicUsize,
    limit: AtomicUsize,
    fail: AtomicUsize,
    persist_fail: AtomicUsize,
    log: Mutex<Vec<String>>,
}

/// The control of a [`Gate`], shared with the test that drives it.
///
/// Counts the state-changing operations (`create`, `set_len`, `write_all_at`, `sync_data`, `sync_dir`, `rename`,
/// `remove`). `begin(k)` restarts the count and refuses operation `k` and every later one with `DiskLost`, without
/// effect (the process died at that boundary); `begin_failing(k)` makes operation `k` alone fail without effect;
/// `die()` refuses everything from now on.
#[derive(Clone)]
pub struct Ctl(Arc<CtlState>);

impl Default for Ctl {
    fn default() -> Ctl {
        Ctl(Arc::new(CtlState {
            read_fail: AtomicUsize::new(0),
            counter: AtomicUsize::new(0),
            limit: AtomicUsize::new(usize::MAX),
            fail: AtomicUsize::new(usize::MAX),
            persist_fail: AtomicUsize::new(usize::MAX),
            log: Mutex::new(Vec::new()),
        }))
    }
}

impl Ctl {
    pub fn new() -> Ctl {
        Ctl::default()
    }

    fn log_lines(&self) -> std::sync::MutexGuard<'_, Vec<String>> {
        self.0.log.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn begin(&self, limit: usize) {
        self.0.counter.store(0, Ordering::SeqCst);
        self.0.limit.store(limit, Ordering::SeqCst);
        self.0.fail.store(usize::MAX, Ordering::SeqCst);
        self.0.persist_fail.store(usize::MAX, Ordering::SeqCst);
        self.log_lines().clear();
    }

    pub fn begin_failing(&self, fail: usize) {
        self.0.counter.store(0, Ordering::SeqCst);
        self.0.limit.store(usize::MAX, Ordering::SeqCst);
        self.0.fail.store(fail, Ordering::SeqCst);
        self.0.persist_fail.store(usize::MAX, Ordering::SeqCst);
        self.log_lines().clear();
    }

    /// Operation `k` (a sync) takes effect on the medium and then reports `SyncFailed`.
    pub fn begin_persisting_failure(&self, k: usize) {
        self.begin(usize::MAX);
        self.0.persist_fail.store(k, Ordering::SeqCst);
    }

    /// The process dies here: every later operation is refused, without effect.
    pub fn die(&self) {
        self.0.limit.store(0, Ordering::SeqCst);
        self.0.counter.store(0, Ordering::SeqCst);
    }

    /// The next call of `side` (an open, a length query or a read) fails with `ReadFailed`, without effect.
    pub fn fail_next(&self, side: ReadSide) {
        self.0.read_fail.store(side as usize, Ordering::SeqCst);
    }

    fn read_side(&self, side: ReadSide) -> DiskResult<()> {
        if self
            .0
            .read_fail
            .compare_exchange(side as usize, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return Err(DiskError::ReadFailed);
        }
        Ok(())
    }

    pub fn count(&self) -> usize {
        self.0.counter.load(Ordering::SeqCst)
    }

    /// The operations that ran (or failed) since the last `begin`, one line each.
    pub fn log(&self) -> Vec<String> {
        self.log_lines().clone()
    }

    fn gate(&self, op: Op, what: String) -> DiskResult<()> {
        self.gate_persisting(op, what).map(|_| ())
    }

    /// As `gate`; `true` means this operation is the one whose effect must happen and whose error must be reported.
    fn gate_persisting(&self, op: Op, what: String) -> DiskResult<bool> {
        let index = self.0.counter.fetch_add(1, Ordering::SeqCst);
        if index >= self.0.limit.load(Ordering::SeqCst) {
            return Err(DiskError::DiskLost);
        }
        if self.0.fail.load(Ordering::SeqCst) == index {
            self.log_lines().push(format!("failed {what}"));
            return Err(match op {
                Op::SyncData | Op::SyncDir => DiskError::SyncFailed,
                Op::Write => DiskError::ShortWrite { written: 0 },
                Op::Create | Op::SetLen | Op::Rename | Op::Remove => DiskError::DiskLost,
            });
        }
        let persists = self.0.persist_fail.load(Ordering::SeqCst) == index;
        self.log_lines().push(if persists {
            format!("{what} (then fails)")
        } else {
            what
        });
        Ok(persists)
    }
}

#[derive(Clone, Copy)]
pub struct GateFile<F> {
    inner: F,
    id: usize,
}

pub struct Gate<D: Disk> {
    inner: D,
    ctl: Ctl,
    names: Vec<String>,
}

impl<D: Disk> Gate<D> {
    pub fn new(inner: D, ctl: &Ctl) -> Gate<D> {
        Gate {
            inner,
            ctl: ctl.clone(),
            names: Vec::new(),
        }
    }

    pub fn into_inner(self) -> D {
        self.inner
    }

    pub fn inner(&mut self) -> &mut D {
        &mut self.inner
    }

    fn register(&mut self, file: D::File, path: &Path) -> GateFile<D::File> {
        self.names.push(path.display().to_string());
        GateFile {
            inner: file,
            id: self.names.len() - 1,
        }
    }

    fn name(&self, file: GateFile<D::File>) -> &str {
        &self.names[file.id]
    }
}

impl<D: Disk> Disk for Gate<D> {
    type File = GateFile<D::File>;

    fn create(&mut self, path: &Path) -> DiskResult<Self::File> {
        self.ctl
            .gate(Op::Create, format!("create {}", path.display()))?;
        let file = self.inner.create(path)?;
        Ok(self.register(file, path))
    }
    fn open(&mut self, path: &Path) -> DiskResult<Self::File> {
        self.ctl.read_side(ReadSide::Open)?;
        let file = self.inner.open(path)?;
        Ok(self.register(file, path))
    }
    fn len(&self, file: Self::File) -> DiskResult<u64> {
        self.ctl.read_side(ReadSide::Len)?;
        self.inner.len(file.inner)
    }
    fn set_len(&mut self, file: Self::File, len: u64) -> DiskResult<()> {
        let what = format!("set_len {} {len}", self.name(file));
        self.ctl.gate(Op::SetLen, what)?;
        self.inner.set_len(file.inner, len)
    }
    fn read_exact_at(&mut self, file: Self::File, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.ctl.read_side(ReadSide::Read)?;
        self.inner.read_exact_at(file.inner, offset, buf)
    }
    fn write_all_at(&mut self, file: Self::File, offset: u64, data: &[u8]) -> DiskResult<()> {
        let what = format!("write {} @{offset}+{}", self.name(file), data.len());
        self.ctl.gate(Op::Write, what)?;
        self.inner.write_all_at(file.inner, offset, data)
    }
    fn sync_data(&mut self, file: Self::File) -> DiskResult<()> {
        let what = format!("sync_data {}", self.name(file));
        let persists = self.ctl.gate_persisting(Op::SyncData, what)?;
        self.inner.sync_data(file.inner)?;
        if persists {
            // The sync reached the medium and still reports a failure: the one case a refusal before the effect
            // cannot model.
            return Err(DiskError::SyncFailed);
        }
        Ok(())
    }
    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        let persists = self
            .ctl
            .gate_persisting(Op::SyncDir, format!("sync_dir {}", dir.display()))?;
        self.inner.sync_dir(dir)?;
        if persists {
            return Err(DiskError::SyncFailed);
        }
        Ok(())
    }
    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        self.ctl.gate(
            Op::Rename,
            format!("rename {} {}", from.display(), to.display()),
        )?;
        self.inner.rename(from, to)
    }
    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        self.ctl
            .gate(Op::Remove, format!("remove {}", path.display()))?;
        self.inner.remove(path)
    }
    fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list(dir)
    }
    fn bytes_submitted(&self) -> u64 {
        self.inner.bytes_submitted()
    }
}

impl<D: DurableDisk> DurableDisk for Gate<D> {
    fn close(&mut self, file: Self::File) {
        self.inner.close(file.inner);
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
        self.ctl.read_side(ReadSide::Confined)?;
        self.inner.confined(path)
    }
}

/// A crash-point hook that records the names of the points hit, with the operation count at each, and runs `then`
/// at every hit (a test's way to act at a point).
pub struct Hook<F: FnMut(&'static str)> {
    ctl: Ctl,
    hits: Mutex<Vec<(&'static str, usize)>>,
    then: Mutex<F>,
}

impl<F: FnMut(&'static str)> Hook<F> {
    pub fn new(ctl: &Ctl, then: F) -> Hook<F> {
        Hook {
            ctl: ctl.clone(),
            hits: Mutex::new(Vec::new()),
            then: Mutex::new(then),
        }
    }

    pub fn hits(&self) -> Vec<(&'static str, usize)> {
        self.hits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl<F: FnMut(&'static str)> CrashPoints for Hook<F> {
    fn hit(&self, point: &'static str) {
        self.hits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((point, self.ctl.count()));
        let mut then = self.then.lock().unwrap_or_else(PoisonError::into_inner);
        (*then)(point);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Disks, domains and stores

pub type G = Gate<SimDisk>;
pub type Dom = Domain<G>;
pub type Member = DomainDisk<G>;
pub type Store = MetaStore<Member>;
pub type Snap = Snapshot<Member>;

/// The child directory of the store in every test.
pub const CHILD: &str = "meta";

pub fn sim_disk(sector: usize, seed: u64) -> SimDisk {
    sim_disk_torn(sector, false, seed)
}

/// A disk whose crashes may tear a sector (`tear`): a prefix of one version of it over the rest of another, the case
/// where the device's atomic write unit is smaller than the sector the simulator models.
pub fn sim_disk_torn(sector: usize, tear: bool, seed: u64) -> SimDisk {
    SimDisk::standalone(
        DiskConfig {
            sector_size: sector,
            tear_within_sector: tear,
            ..DiskConfig::default()
        },
        Seed(seed),
    )
}

/// A domain `w` on `disk`, and the control of the gate under it.
pub fn domain_on(disk: SimDisk) -> (Dom, Ctl) {
    let ctl = Ctl::new();
    (domain_with(disk, &ctl), ctl)
}

pub fn domain_with(disk: SimDisk, ctl: &Ctl) -> Dom {
    Domain::open(Gate::new(disk, ctl), "w").unwrap_or_else(|e| panic!("domain: {e}"))
}

pub fn scratch(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("sp-meta-{}-{name}", std::process::id()))
}

// ---------------------------------------------------------------------------------------------------------------
// The reference model and seeded plans

/// What the four tables hold, as the test believes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Model {
    pub applied: BTreeMap<Id, Applied>,
    pub receipts: BTreeMap<ReceiptKey, Receipt>,
    pub tombstones: BTreeMap<TombstoneKey, Tombstone>,
    pub deny: BTreeMap<DenyKey, Deny>,
}

/// One write of a commit.
#[derive(Clone, Debug)]
pub enum Write {
    Applied(Id, Applied),
    Receipt(ReceiptKey, Receipt),
    DropReceipt(ReceiptKey),
    Tombstone(TombstoneKey, Tombstone),
    DropTombstone(TombstoneKey),
    Deny(DenyKey, Deny),
}

impl Write {
    pub fn apply_to_model(&self, model: &mut Model) {
        match self {
            Write::Applied(group, applied) => {
                model.applied.insert(*group, *applied);
            }
            Write::Receipt(key, receipt) => {
                model.receipts.insert(*key, *receipt);
            }
            Write::DropReceipt(key) => {
                model.receipts.remove(key);
            }
            Write::Tombstone(key, tombstone) => {
                model.tombstones.insert(*key, *tombstone);
            }
            Write::DropTombstone(key) => {
                model.tombstones.remove(key);
            }
            Write::Deny(key, deny) => {
                model.deny.insert(*key, *deny);
            }
        }
    }

    pub fn apply_to_tx(&self, tx: &mut Tx<'_>) -> Result<(), Fault> {
        match self {
            Write::Applied(group, applied) => tx.set_applied(group, *applied),
            Write::Receipt(key, receipt) => tx.put_receipt(key, receipt).map(|_| ()),
            Write::DropReceipt(key) => tx.remove_receipt(key).map(|_| ()),
            Write::Tombstone(key, tombstone) => tx.put_tombstone(key, tombstone).map(|_| ()),
            Write::DropTombstone(key) => tx.remove_tombstone(key).map(|_| ()),
            Write::Deny(key, deny) => tx.put_deny(key, deny).map(|_| ()),
        }
    }
}

/// Runs `writes` as one commit of `store`.
pub fn commit_writes<M, C>(store: &mut MetaStore<M, C>, writes: &[Write]) -> Result<(), Fault>
where
    M: sp_durablefs::Member + Send + 'static,
    M::File: Send + 'static,
    C: CrashPoints,
{
    store.commit(|tx| {
        for write in writes {
            write.apply_to_tx(tx)?;
        }
        Ok(())
    })
}

/// The identities a plan draws on.
#[derive(Clone, Copy, Debug)]
pub struct Who {
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub producer: Id,
    pub group: Id,
}

pub fn who(rng: &mut impl Rng) -> Who {
    Who {
        org: Id::random(rng),
        project: Id::random(rng),
        source: Id::random(rng),
        producer: Id::random(rng),
        group: Id::random(rng),
    }
}

/// A receipt key with a random slot and a random batch ID: the realistic shape (a few identities, 64 slots, random
/// 128-bit batch IDs).
pub fn receipt_key(rng: &mut impl Rng, who: &Who) -> ReceiptKey {
    let slot = u8::try_from(rng.below(64)).unwrap_or(0);
    match ReceiptKey::new(
        who.org,
        who.project,
        who.source,
        who.producer,
        slot,
        Id::random(rng),
    ) {
        Ok(key) => key,
        Err(e) => panic!("a valid receipt key: {e}"),
    }
}

pub fn receipt(rng: &mut impl Rng, who: &Who, index: u64) -> Receipt {
    let mut hash = [0u8; 32];
    rng.fill_bytes(&mut hash);
    let mut signal_deadlines = [0u64; SIGNALS];
    for signal in Signal::ALL {
        if rng.below(2) == 0 {
            signal_deadlines[usize::from(signal.code())] = 1 + rng.below(1 << 50);
        }
    }
    Receipt {
        hash,
        cursor: Cursor {
            group: who.group,
            index,
        },
        retain_until_ns: rng.next_u64(),
        signal_deadlines,
        dedup_until_ns: rng.next_u64(),
    }
}

pub fn applied(index: u64) -> Applied {
    Applied {
        index,
        term: 1 + index / 100,
        generation: 3,
    }
}

/// `commits` commits drawn from `seed`: the first has `first` receipts, an applied cursor, a deny fence and two
/// tombstone fences; the others add a few receipts, overwrite one, remove one, bump the cursor and move a tombstone.
pub fn plan(seed: u64, commits: usize, first: usize) -> Vec<Vec<Write>> {
    let mut rng = Seed(seed).fork("plan").rng();
    let who = who(&mut rng);
    let mut live: Vec<ReceiptKey> = Vec::new();
    let mut plan = Vec::new();
    let mut index = 0u64;
    let mut tombstones: Vec<TombstoneKey> = Vec::new();
    for c in 0..commits {
        let mut writes = Vec::new();
        let count = if c == 0 {
            first
        } else {
            2 + rng.below(4) as usize
        };
        for _ in 0..count {
            index += 1;
            let key = receipt_key(&mut rng, &who);
            writes.push(Write::Receipt(key, receipt(&mut rng, &who, index)));
            live.push(key);
        }
        if c > 0 && !live.is_empty() {
            let at = rng.below(live.len() as u64) as usize;
            index += 1;
            writes.push(Write::Receipt(live[at], receipt(&mut rng, &who, index)));
            let drop = rng.below(live.len() as u64) as usize;
            writes.push(Write::DropReceipt(live.swap_remove(drop)));
        }
        index += 1;
        writes.push(Write::Applied(who.group, applied(index)));
        if c == 0 {
            writes.push(Write::Deny(
                DenyKey {
                    org: who.org,
                    project: who.project,
                },
                Deny {
                    generation: 1,
                    fence_index: index,
                },
            ));
        }
        let tombstone_key = TombstoneKey::new(
            who.org,
            who.project,
            Signal::ALL[rng.below(SIGNALS as u64) as usize],
            rng.below(1 << 40),
            Id::random(&mut rng),
        );
        writes.push(Write::Tombstone(
            tombstone_key,
            Tombstone {
                end_ns: rng.next_u64(),
                epoch: c as u64 + 1,
                fence_index: index,
            },
        ));
        tombstones.push(tombstone_key);
        if c >= 2 {
            writes.push(Write::DropTombstone(tombstones.remove(0)));
        }
        plan.push(writes);
    }
    plan
}

/// The model after 0, 1, ... commits of `plan`.
pub fn states(plan: &[Vec<Write>]) -> Vec<Model> {
    let mut model = Model::default();
    let mut out = vec![model.clone()];
    for writes in plan {
        for write in writes {
            write.apply_to_model(&mut model);
        }
        out.push(model.clone());
    }
    out
}

/// Every key a plan ever writes: what a comparison asks the store about.
#[derive(Clone, Debug, Default)]
pub struct Universe {
    pub groups: Vec<Id>,
    pub receipts: Vec<ReceiptKey>,
    pub tombstones: Vec<TombstoneKey>,
    pub deny: Vec<DenyKey>,
}

pub fn universe(plan: &[Vec<Write>]) -> Universe {
    let mut u = Universe::default();
    for write in plan.iter().flatten() {
        match write {
            Write::Applied(group, _) => u.groups.push(*group),
            Write::Receipt(key, _) | Write::DropReceipt(key) => u.receipts.push(*key),
            Write::Tombstone(key, _) | Write::DropTombstone(key) => u.tombstones.push(*key),
            Write::Deny(key, _) => u.deny.push(*key),
        }
    }
    u.groups.sort();
    u.groups.dedup();
    u.receipts.sort();
    u.receipts.dedup();
    u.tombstones.sort();
    u.tombstones.dedup();
    u.deny.sort();
    u.deny.dedup();
    u
}

/// Whether `snapshot` holds exactly `model`: every key of the universe agrees, and no table holds anything else.
pub fn matches<M>(snapshot: &Snapshot<M>, model: &Model, universe: &Universe) -> Result<(), String>
where
    M: sp_durablefs::Member + Send + 'static,
    M::File: Send + 'static,
{
    let fault = |what: &str, e: Fault| format!("{what}: {e}");
    for group in &universe.groups {
        let got = snapshot.applied(group).map_err(|e| fault("applied", e))?;
        if got.as_ref() != model.applied.get(group) {
            return Err(format!(
                "applied of {group}: {got:?} != {:?}",
                model.applied.get(group)
            ));
        }
    }
    for key in &universe.receipts {
        let got = snapshot.receipt(key).map_err(|e| fault("receipt", e))?;
        if got.as_ref() != model.receipts.get(key) {
            return Err(format!(
                "receipt {key:?}: {got:?} != {:?}",
                model.receipts.get(key)
            ));
        }
    }
    for key in &universe.tombstones {
        let got = snapshot.tombstone(key).map_err(|e| fault("tombstone", e))?;
        if got.as_ref() != model.tombstones.get(key) {
            return Err(format!(
                "tombstone {key:?}: {got:?} != {:?}",
                model.tombstones.get(key)
            ));
        }
    }
    for key in &universe.deny {
        let got = snapshot.deny(key).map_err(|e| fault("deny", e))?;
        if got.as_ref() != model.deny.get(key) {
            return Err(format!(
                "deny {key:?}: {got:?} != {:?}",
                model.deny.get(key)
            ));
        }
    }
    let shapes = snapshot.shapes().map_err(|e| fault("shapes", e))?;
    let expected = [
        model.applied.len(),
        model.receipts.len(),
        model.tombstones.len(),
        model.deny.len(),
    ];
    for (shape, want) in shapes.iter().zip(expected) {
        if shape.entries != want as u64 {
            return Err(format!(
                "table {} holds {} entries, the model {want}",
                shape.name, shape.entries
            ));
        }
    }
    Ok(())
}

/// The index of the first of `candidates` (indexes into `states`) that `snapshot` equals, or the reasons it equals
/// none.
pub fn matches_one_of<M>(
    snapshot: &Snapshot<M>,
    states: &[Model],
    candidates: &[usize],
    universe: &Universe,
) -> Result<usize, String>
where
    M: sp_durablefs::Member + Send + 'static,
    M::File: Send + 'static,
{
    let mut reasons = Vec::new();
    for &c in candidates {
        match matches(snapshot, &states[c], universe) {
            Ok(()) => return Ok(c),
            Err(why) => reasons.push(format!("state {c}: {why}")),
        }
    }
    Err(format!(
        "the store holds none of the states {candidates:?}: {}",
        reasons.join("; ")
    ))
}

/// The offsets at which `needle` occurs in the file `path` of `disk`.
pub fn find_in_file<D: Disk>(disk: &mut D, path: &Path, needle: &[u8]) -> Vec<u64> {
    let file = disk.open(path).expect("open the file");
    let len = disk.len(file).expect("len");
    let mut data = vec![0u8; usize::try_from(len).expect("a file that fits")];
    disk.read_exact_at(file, 0, &mut data).expect("read");
    data.windows(needle.len())
        .enumerate()
        .filter(|(_, w)| *w == needle)
        .map(|(at, _)| at as u64)
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------
// Driving a plan through a store

/// What became of a plan driven through a store on a gated disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    /// The store opened (and, on a missing database, created it).
    pub opened: bool,
    /// How many commits returned `Ok`: all of them are durable.
    pub returned: usize,
    /// A commit returned an error: it may or may not be on the medium (all or nothing of it).
    pub failed_commit: bool,
    /// `close` returned `Ok`.
    pub closed: bool,
}

/// Opens the store of `dom`, commits `plan` one transaction at a time and closes it, stopping at the first error.
pub fn drive(dom: &Dom, plan: &[Vec<Write>]) -> Run {
    let mut run = Run {
        opened: false,
        returned: 0,
        failed_commit: false,
        closed: false,
    };
    let Ok(mut store) = Store::open(dom.disk(), CHILD) else {
        return run;
    };
    run.opened = true;
    for writes in plan {
        if commit_writes(&mut store, writes).is_err() {
            run.failed_commit = true;
            return run;
        }
        run.returned += 1;
    }
    run.closed = store.close().is_ok();
    run
}

/// The states of `states` a store may hold after `run`: every commit that returned is durable, the one that failed
/// is all there or not at all, and a store that closed holds the last.
pub fn allowed(run: &Run) -> Vec<usize> {
    if run.failed_commit {
        vec![run.returned, run.returned + 1]
    } else {
        vec![run.returned]
    }
}

/// A disk crashed with `policy` after the scenario `plan` ran to operation `k` of the store (the process died there).
pub fn crash_at(
    sector: usize,
    tear: bool,
    seed: Seed,
    label: &str,
    k: usize,
    policy: sp_sim::CrashPolicy,
    plan: &[Vec<Write>],
) -> Result<(SimDisk, Run), String> {
    let (dom, ctl) = domain_on(sim_disk_torn(sector, tear, seed.fork(label).0));
    ctl.begin(k);
    let run = drive(&dom, plan);
    let gate = dom
        .into_disk()
        .map_err(|_| "a handle of the domain outlived the store".to_owned())?;
    let mut sim = gate.into_inner();
    sim.crash(policy);
    Ok((sim, run))
}

// ---------------------------------------------------------------------------------------------------------------
// Reading the source of the crate under test

/// The signature of every `pub fn` of a source file: (name, text from `pub fn` up to its body or `;`).
pub fn public_signatures(source: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = source;
    while let Some(at) = rest.find("pub fn ") {
        let after = &rest[at + "pub fn ".len()..];
        let end = after.find(['{', ';']).unwrap_or(after.len());
        let signature = &after[..end];
        let name: String = signature
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        out.push((name, signature.to_owned()));
        rest = &after[end..];
    }
    out
}

/// The text between the parentheses of the parameter list.
pub fn parameters(signature: &str) -> &str {
    let open = signature.find('(').expect("a parameter list");
    let mut depth = 0usize;
    for (i, c) in signature[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &signature[open + 1..open + i];
                }
            }
            _ => {}
        }
    }
    panic!("an unclosed parameter list in {signature:?}");
}

pub fn words(text: &str) -> Vec<&str> {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------
// Damage to the image of a database file (redb 5.0.0, file format 3: its `docs/design.md`)

const DB_PAGE: usize = 4096;
/// The commit slots of the super-header: the offset of each, then (within a slot) the last committed transaction ID
/// and the slot checksum.
const SLOT_BASES: [usize; 2] = [64, 192];
const SLOT_TXID: usize = 104;
const SLOT_CHECKSUM: usize = 112;

/// The whole file at `path`.
pub fn read_file<D: Disk>(disk: &mut D, path: &Path) -> Vec<u8> {
    let file = disk.open(path).expect("open the file");
    let len = disk.len(file).expect("len");
    let mut data = vec![0u8; usize::try_from(len).expect("a file that fits")];
    disk.read_exact_at(file, 0, &mut data).expect("read");
    data
}

/// Replaces the content of the file at `path` and syncs it: the damage is on the medium.
pub fn write_file<D: Disk>(disk: &mut D, path: &Path, data: &[u8]) {
    let file = disk.open(path).expect("open the file");
    disk.write_all_at(file, 0, data).expect("write");
    disk.sync_data(file).expect("sync");
}

/// Flips one bit of the checksum of the primary commit slot (the one with the newest transaction ID): the latest
/// commit's selected slot no longer verifies, the other slot is untouched.
pub fn flip_primary_slot_checksum(image: &mut [u8]) {
    let txid = |base: usize| {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&image[base + SLOT_TXID..base + SLOT_TXID + 8]);
        u64::from_le_bytes(raw)
    };
    let primary = if txid(SLOT_BASES[1]) > txid(SLOT_BASES[0]) {
        SLOT_BASES[1]
    } else {
        SLOT_BASES[0]
    };
    image[primary + SLOT_CHECKSUM] ^= 0x01;
}

/// Damages every page that the latest image has and the previous image did not (the pages of the latest commit: its
/// root path among them), one bit inside the page's content each. Returns how many pages.
pub fn damage_pages_only_in_the_latest(latest: &mut [u8], previous: &[u8]) -> usize {
    let mut damaged = 0;
    for page in 1..latest.len() / DB_PAGE {
        let range = page * DB_PAGE..(page + 1) * DB_PAGE;
        let new = &latest[range.clone()];
        let old = previous.get(range.clone());
        let fresh = new.iter().any(|b| *b != 0) && old != Some(new);
        if !fresh {
            continue;
        }
        // The first non-zero byte after the page header.
        if let Some(at) = new
            .iter()
            .enumerate()
            .skip(16)
            .find(|(_, b)| **b != 0)
            .map(|(i, _)| i)
        {
            latest[page * DB_PAGE + at] ^= 0x10;
            damaged += 1;
        }
    }
    damaged
}
