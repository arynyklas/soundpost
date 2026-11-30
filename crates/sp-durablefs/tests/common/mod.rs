//! Helpers shared by the integration tests: disk wrappers that stop, fail or log operations, and content makers.
#![allow(dead_code)] // each test file uses a different part

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use sp_durablefs::{CrashPoints, Domain, DomainDisk, DurableDisk, GenerationRoot};
use sp_sim::{Disk, DiskError, DiskResult, Rng};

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

/// The control of a [`Gate`], shared with the test that drives it (a [`GenerationRoot`](sp_durablefs::GenerationRoot)
/// owns the disk, so the test keeps a handle to it instead of the disk).
///
/// Counts the state-changing operations that pass through the gate (every call of `create`, `set_len`,
/// `write_all_at`, `sync_data`, `sync_dir`, `rename` and `remove`; reads change no state, so no boundary lies between
/// them).
///
/// * `begin(k)` restarts the count: operation number `k` (0-based) and every later one is refused with
///   `DiskLost`, without effect. The process died at that boundary.
/// * `begin_failing(k)` restarts the count and makes operation number `k` return an error without effect; the
///   later ones run normally.
#[derive(Clone, Default)]
pub struct Ctl(Rc<CtlState>);

struct CtlState {
    counter: Cell<usize>,
    limit: Cell<usize>,
    fail: Cell<Option<usize>>,
}

impl Default for CtlState {
    fn default() -> CtlState {
        CtlState {
            counter: Cell::new(0),
            limit: Cell::new(usize::MAX),
            fail: Cell::new(None),
        }
    }
}

impl Ctl {
    pub fn new() -> Ctl {
        Ctl::default()
    }

    pub fn begin(&self, limit: usize) {
        self.0.counter.set(0);
        self.0.limit.set(limit);
        self.0.fail.set(None);
    }

    pub fn begin_failing(&self, fail: usize) {
        self.0.counter.set(0);
        self.0.limit.set(usize::MAX);
        self.0.fail.set(Some(fail));
    }

    /// The operations counted since the last `begin`.
    pub fn count(&self) -> usize {
        self.0.counter.get()
    }

    fn gate(&self, op: Op) -> DiskResult<()> {
        let index = self.0.counter.get();
        self.0.counter.set(index + 1);
        if index >= self.0.limit.get() {
            return Err(DiskError::DiskLost);
        }
        if self.0.fail.get() == Some(index) {
            return Err(match op {
                Op::SyncData | Op::SyncDir => DiskError::SyncFailed,
                Op::Write => DiskError::ShortWrite { written: 0 },
                Op::Create | Op::SetLen | Op::Rename | Op::Remove => DiskError::ReadFailed,
            });
        }
        Ok(())
    }
}

/// A disk that counts, stops or fails operations as its [`Ctl`] says.
#[derive(Clone)]
pub struct Gate<D> {
    inner: D,
    ctl: Ctl,
}

impl<D> Gate<D> {
    pub fn new(inner: D, ctl: &Ctl) -> Gate<D> {
        Gate {
            inner,
            ctl: ctl.clone(),
        }
    }

    pub fn into_inner(self) -> D {
        self.inner
    }

    pub fn inner(&mut self) -> &mut D {
        &mut self.inner
    }

    fn gate(&mut self, op: Op) -> DiskResult<()> {
        self.ctl.gate(op)
    }
}

impl<D: Disk> Disk for Gate<D> {
    type File = D::File;

    fn create(&mut self, path: &Path) -> DiskResult<D::File> {
        self.gate(Op::Create)?;
        self.inner.create(path)
    }
    fn open(&mut self, path: &Path) -> DiskResult<D::File> {
        self.inner.open(path)
    }
    fn len(&self, file: D::File) -> DiskResult<u64> {
        self.inner.len(file)
    }
    fn set_len(&mut self, file: D::File, len: u64) -> DiskResult<()> {
        self.gate(Op::SetLen)?;
        self.inner.set_len(file, len)
    }
    fn read_exact_at(&mut self, file: D::File, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.inner.read_exact_at(file, offset, buf)
    }
    fn write_all_at(&mut self, file: D::File, offset: u64, data: &[u8]) -> DiskResult<()> {
        self.gate(Op::Write)?;
        self.inner.write_all_at(file, offset, data)
    }
    fn sync_data(&mut self, file: D::File) -> DiskResult<()> {
        self.gate(Op::SyncData)?;
        self.inner.sync_data(file)
    }
    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        self.gate(Op::SyncDir)?;
        self.inner.sync_dir(dir)
    }
    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        self.gate(Op::Rename)?;
        self.inner.rename(from, to)
    }
    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        self.gate(Op::Remove)?;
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
    fn close(&mut self, file: D::File) {
        self.inner.close(file);
    }

    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<sp_durablefs::Owner>> {
        self.inner.lock_owner(path)
    }

    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list_other(dir)
    }

    fn domain_key(&self, dir: &Path) -> Option<String> {
        self.inner.domain_key(dir)
    }
}

/// A crash-point hook that records how many operations the [`Gate`] had counted when each point was hit.
pub struct Recorder {
    ctl: Ctl,
    hits: RefCell<Vec<(&'static str, usize)>>,
}

impl Recorder {
    pub fn new(ctl: &Ctl) -> Recorder {
        Recorder {
            ctl: ctl.clone(),
            hits: RefCell::new(Vec::new()),
        }
    }

    /// The operation count at the (single) hit of `point`.
    pub fn ops_at(&self, point: &str) -> usize {
        let hits = self.hits.borrow();
        let mut found = hits.iter().filter(|(p, _)| *p == point);
        let (_, ops) = found
            .next()
            .unwrap_or_else(|| panic!("{point} was not hit"));
        assert!(found.next().is_none(), "{point} was hit twice");
        *ops
    }

    pub fn names(&self) -> Vec<&'static str> {
        self.hits.borrow().iter().map(|(p, _)| *p).collect()
    }
}

impl CrashPoints for Recorder {
    fn hit(&self, point: &'static str) {
        self.hits.borrow_mut().push((point, self.ctl.count()));
    }
}

/// The bytes read per path, shared between a [`ReadLog`] and the test, and the shape of the reads: how many calls and
/// the longest one.
#[derive(Clone, Default)]
pub struct Reads(
    Rc<RefCell<BTreeMap<String, u64>>>,
    Rc<RefCell<BTreeMap<String, (u64, u64)>>>,
);

impl Reads {
    /// The bytes read per path since the last call.
    pub fn take(&self) -> BTreeMap<String, u64> {
        self.1.borrow_mut().clear();
        std::mem::take(&mut *self.0.borrow_mut())
    }

    /// The number of read calls and the length of the longest one, per path, since the last [`Reads::take`].
    pub fn shape(&self) -> BTreeMap<String, (u64, u64)> {
        self.1.borrow().clone()
    }
}

/// Logs the bytes read from each path (a file is attributed to the path it was opened or created with).
pub struct ReadLog<D: Disk> {
    inner: D,
    open: Vec<(D::File, String)>,
    reads: Reads,
}

impl<D: Disk> ReadLog<D>
where
    D::File: PartialEq,
{
    pub fn new(inner: D) -> ReadLog<D> {
        ReadLog {
            inner,
            open: Vec::new(),
            reads: Reads::default(),
        }
    }

    pub fn inner(&mut self) -> &mut D {
        &mut self.inner
    }

    pub fn into_inner(self) -> D {
        self.inner
    }

    /// The handle on the log of what is read.
    pub fn reads(&self) -> Reads {
        self.reads.clone()
    }

    fn remember(&mut self, file: D::File, path: &Path) {
        self.open.retain(|(f, _)| *f != file);
        self.open
            .push((file, path.to_string_lossy().replace('\\', "/")));
    }
}

impl<D: Disk> Disk for ReadLog<D>
where
    D::File: PartialEq,
{
    type File = D::File;

    fn create(&mut self, path: &Path) -> DiskResult<D::File> {
        let file = self.inner.create(path)?;
        self.remember(file, path);
        Ok(file)
    }
    fn open(&mut self, path: &Path) -> DiskResult<D::File> {
        let file = self.inner.open(path)?;
        self.remember(file, path);
        Ok(file)
    }
    fn len(&self, file: D::File) -> DiskResult<u64> {
        self.inner.len(file)
    }
    fn set_len(&mut self, file: D::File, len: u64) -> DiskResult<()> {
        self.inner.set_len(file, len)
    }
    fn read_exact_at(&mut self, file: D::File, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        let result = self.inner.read_exact_at(file, offset, buf);
        if let Some((_, path)) = self.open.iter().find(|(f, _)| *f == file) {
            *self.reads.0.borrow_mut().entry(path.clone()).or_default() += buf.len() as u64;
            let mut shape = self.reads.1.borrow_mut();
            let (calls, longest) = shape.entry(path.clone()).or_default();
            *calls += 1;
            *longest = (*longest).max(buf.len() as u64);
        }
        result
    }
    fn write_all_at(&mut self, file: D::File, offset: u64, data: &[u8]) -> DiskResult<()> {
        self.inner.write_all_at(file, offset, data)
    }
    fn sync_data(&mut self, file: D::File) -> DiskResult<()> {
        self.inner.sync_data(file)
    }
    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        self.inner.sync_dir(dir)
    }
    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        self.inner.rename(from, to)
    }
    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        self.inner.remove(path)
    }
    fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list(dir)
    }
    fn bytes_submitted(&self) -> u64 {
        self.inner.bytes_submitted()
    }
}

impl<D: DurableDisk> DurableDisk for ReadLog<D>
where
    D::File: PartialEq,
{
    fn close(&mut self, file: D::File) {
        self.inner.close(file);
    }

    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<sp_durablefs::Owner>> {
        self.inner.lock_owner(path)
    }

    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list_other(dir)
    }

    fn domain_key(&self, dir: &Path) -> Option<String> {
        self.inner.domain_key(dir)
    }
}

/// `len` bytes from `rng`.
pub fn bytes(rng: &mut impl Rng, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    rng.fill_bytes(&mut out);
    out
}

/// Creates `path` on `disk` with `content`, without syncing anything: what a flush does before it commits. Fails
/// with the disk's error (a [`Gate`] that stopped the process refuses it).
pub fn try_put<D: DurableDisk>(disk: &mut D, path: &Path, content: &[u8]) -> DiskResult<()> {
    let file = disk.create(path)?;
    let written = disk.write_all_at(file, 0, content);
    disk.close(file);
    written
}

/// [`try_put`] for a disk that cannot fail.
pub fn put<D: DurableDisk>(disk: &mut D, path: &Path, content: &[u8]) {
    try_put(disk, path, content).expect("stage a file");
}

/// A fresh scratch directory for a process-kill test, on the file system that holds the Cargo target directory.
pub fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("durablefs-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create the scratch directory");
    dir
}

/// The crash child of the process-kill tests. The test binary re-executes itself (`KillHarness::reexec`) and runs
/// only the `#[ignore]`d entry test of its file, which calls [`child::run_from_env`]; the scenario is in the
/// environment (`sp_durablefs::CHILD_ENV`), `|`-separated:
///
/// ```text
/// replace|<root>|<point>          old content, then a replace that blocks at <point> (the parent kills it there)
/// replace-check|<root>            answers absent | old | new | torn for the replaced file
/// generation|<root>|<point>       generation 1, then a commit of generation 2 that blocks at <point>
/// generation-check|<root>         opens the domain; answers `empty`, `generation=<n> ok` or `error: ..`
/// blocked|<millis>                a hook that nobody kills: the child ends itself, with status 124, after <millis>
/// ```
///
/// `<root>` is the directory of the `LinuxDisk`. A blocking scenario that returns without reaching its point
/// panics, so the child exits non-zero and the parent reports it.
#[cfg(target_os = "linux")]
mod child_linux;

pub mod child {
    #[cfg(target_os = "linux")]
    #[allow(unused_imports)] // a test file that has no child entry does not use it
    pub use super::child_linux::run_from_env;

    #[cfg(not(target_os = "linux"))]
    pub fn run_from_env() {
        assert!(
            sp_durablefs::child_scenario().is_none(),
            "the process-kill children run on Linux only"
        );
    }

    /// The scenario text for a command of the list above.
    pub fn scenario(parts: &[&str]) -> String {
        parts.join("|")
    }
}

/// Logs the directories whose entries were synced, in order.
pub struct SyncLog<D> {
    inner: D,
    dirs: Vec<String>,
}

impl<D> SyncLog<D> {
    pub fn new(inner: D) -> SyncLog<D> {
        SyncLog {
            inner,
            dirs: Vec::new(),
        }
    }

    pub fn inner(&mut self) -> &mut D {
        &mut self.inner
    }

    /// The directories synced since the last call (the root is the empty string).
    pub fn take_dirs(&mut self) -> Vec<String> {
        std::mem::take(&mut self.dirs)
    }
}

impl<D: Disk> Disk for SyncLog<D> {
    type File = D::File;

    fn create(&mut self, path: &Path) -> DiskResult<D::File> {
        self.inner.create(path)
    }
    fn open(&mut self, path: &Path) -> DiskResult<D::File> {
        self.inner.open(path)
    }
    fn len(&self, file: D::File) -> DiskResult<u64> {
        self.inner.len(file)
    }
    fn set_len(&mut self, file: D::File, len: u64) -> DiskResult<()> {
        self.inner.set_len(file, len)
    }
    fn read_exact_at(&mut self, file: D::File, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.inner.read_exact_at(file, offset, buf)
    }
    fn write_all_at(&mut self, file: D::File, offset: u64, data: &[u8]) -> DiskResult<()> {
        self.inner.write_all_at(file, offset, data)
    }
    fn sync_data(&mut self, file: D::File) -> DiskResult<()> {
        self.inner.sync_data(file)
    }
    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        self.dirs.push(dir.to_string_lossy().replace('\\', "/"));
        self.inner.sync_dir(dir)
    }
    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        self.inner.rename(from, to)
    }
    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        self.inner.remove(path)
    }
    fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.list(dir)
    }
    fn bytes_submitted(&self) -> u64 {
        self.inner.bytes_submitted()
    }
}

impl<D: DurableDisk> DurableDisk for SyncLog<D> {
    fn close(&mut self, file: D::File) {
        self.inner.close(file);
    }

    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<sp_durablefs::Owner>> {
        self.inner.lock_owner(path)
    }
}

static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Held by every test that owns a domain or spawns a child. A process that forks keeps a copy of every open file
/// descriptor until it execs, so a spawn racing with another test's owner lock would make that lock look held after
/// its owner was dropped; the tests that do either take turns.
pub fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl<D: Disk> Clone for ReadLog<D>
where
    D: Clone,
{
    fn clone(&self) -> ReadLog<D> {
        ReadLog {
            inner: self.inner.clone(),
            open: Vec::new(),
            reads: self.reads.clone(),
        }
    }
}

/// One disk with several handles: a [`GenerationRoot`](sp_durablefs::GenerationRoot) owns one handle, the test keeps
/// another to inspect and damage the files and to crash the disk. The domain lock of the disk is modelled here, so
/// that the single-owner rule (R-13) holds on the simulator too: a second `open` while a handle's root lives is
/// `Owned`.
pub struct Shared<D> {
    inner: Rc<RefCell<D>>,
    locked: Arc<AtomicBool>,
}

impl<D> Clone for Shared<D> {
    fn clone(&self) -> Shared<D> {
        Shared {
            inner: self.inner.clone(),
            locked: self.locked.clone(),
        }
    }
}

impl<D> Shared<D> {
    pub fn new(inner: D) -> Shared<D> {
        Shared {
            inner: Rc::new(RefCell::new(inner)),
            locked: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Runs `f` on the disk itself: the fault injection and crash calls of the simulator.
    pub fn with<R>(&self, f: impl FnOnce(&mut D) -> R) -> R {
        f(&mut self.inner.borrow_mut())
    }
}

impl<D: Disk> Disk for Shared<D> {
    type File = D::File;

    fn create(&mut self, path: &Path) -> DiskResult<D::File> {
        self.inner.borrow_mut().create(path)
    }
    fn open(&mut self, path: &Path) -> DiskResult<D::File> {
        self.inner.borrow_mut().open(path)
    }
    fn len(&self, file: D::File) -> DiskResult<u64> {
        self.inner.borrow().len(file)
    }
    fn set_len(&mut self, file: D::File, len: u64) -> DiskResult<()> {
        self.inner.borrow_mut().set_len(file, len)
    }
    fn read_exact_at(&mut self, file: D::File, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.inner.borrow_mut().read_exact_at(file, offset, buf)
    }
    fn write_all_at(&mut self, file: D::File, offset: u64, data: &[u8]) -> DiskResult<()> {
        self.inner.borrow_mut().write_all_at(file, offset, data)
    }
    fn sync_data(&mut self, file: D::File) -> DiskResult<()> {
        self.inner.borrow_mut().sync_data(file)
    }
    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        self.inner.borrow_mut().sync_dir(dir)
    }
    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        self.inner.borrow_mut().rename(from, to)
    }
    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        self.inner.borrow_mut().remove(path)
    }
    fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.borrow().list(dir)
    }
    fn bytes_submitted(&self) -> u64 {
        self.inner.borrow().bytes_submitted()
    }
}

struct SharedLock(Arc<AtomicBool>);

impl Drop for SharedLock {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl<D: DurableDisk> DurableDisk for Shared<D> {
    fn close(&mut self, file: D::File) {
        self.inner.borrow_mut().close(file);
    }

    fn lock_owner(&mut self, _path: &Path) -> DiskResult<Option<sp_durablefs::Owner>> {
        if self.locked.swap(true, Ordering::SeqCst) {
            return Ok(None);
        }
        Ok(Some(sp_durablefs::Owner::new(SharedLock(
            self.locked.clone(),
        ))))
    }

    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.inner.borrow().list_other(dir)
    }

    fn domain_key(&self, dir: &Path) -> Option<String> {
        self.inner.borrow().domain_key(dir)
    }
}

/// A generation root together with the [`Domain`] that owns its write domain: the domain's one acknowledgement
/// (`Domain::acknowledge_uncertain`) revokes the root, so the helper opens it again afterwards, and `into_disk`
/// gives the disk back once nothing else holds the domain. Derefs to the root.
pub struct Rooted<D: DurableDisk, C: CrashPoints + Clone = sp_durablefs::NoCrash> {
    domain: Domain<D>,
    name: String,
    crash: C,
    root: Option<GenerationRoot<DomainDisk<D>, C>>,
}

impl<D: DurableDisk, C: CrashPoints + Clone> Rooted<D, C> {
    /// The domain in the directory `dir` of `disk`, and its generation root for the domain name `name`.
    pub fn open(
        disk: D,
        dir: &str,
        name: &str,
        crash: C,
    ) -> Result<Rooted<D, C>, sp_durablefs::Error> {
        let domain = Domain::open(disk, dir)?;
        let root = GenerationRoot::open_with_crash(domain.disk(), name, crash.clone())?;
        Ok(Rooted {
            domain,
            name: name.to_owned(),
            crash,
            root: Some(root),
        })
    }

    /// The domain's acknowledgement, then a new root on a fresh handle.
    pub fn acknowledge_uncertain(&mut self) -> Result<(), sp_durablefs::Error> {
        self.domain.acknowledge_uncertain()?;
        self.root = None;
        self.root = Some(GenerationRoot::open_with_crash(
            self.domain.disk(),
            &self.name,
            self.crash.clone(),
        )?);
        Ok(())
    }

    pub fn domain(&self) -> &Domain<D> {
        &self.domain
    }

    /// Drops the root and gives the disk back.
    pub fn into_disk(mut self) -> D {
        self.root = None;
        match self.domain.into_disk() {
            Ok(disk) => disk,
            Err(_) => panic!("another handle of the domain is alive"),
        }
    }
}

impl<D: DurableDisk, C: CrashPoints + Clone> std::ops::Deref for Rooted<D, C> {
    type Target = GenerationRoot<DomainDisk<D>, C>;
    fn deref(&self) -> &Self::Target {
        self.root.as_ref().expect("the root is open")
    }
}

impl<D: DurableDisk, C: CrashPoints + Clone> std::ops::DerefMut for Rooted<D, C> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.root.as_mut().expect("the root is open")
    }
}
