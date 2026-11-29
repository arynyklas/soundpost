//! Helpers shared by the integration tests: disk wrappers that stop, fail or log operations, and content makers.
#![allow(dead_code)] // each test file uses a different part

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use sp_durablefs::{CrashPoints, DurableDisk};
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

/// Counts the state-changing operations that pass through it (every call of `create`, `set_len`, `write_all_at`,
/// `sync_data`, `sync_dir`, `rename` and `remove`; reads change no state, so no boundary lies between them).
///
/// * `begin(k)` restarts the count: operation number `k` (0-based) and every later one is refused with
///   `DiskLost`, without effect. The process died at that boundary.
/// * `fail_at(k, ..)` makes operation number `k` return an error without effect; the later ones run normally.
pub struct Gate<D> {
    inner: D,
    counter: Rc<Cell<usize>>,
    limit: usize,
    fail: Option<usize>,
}

impl<D> Gate<D> {
    pub fn new(inner: D, counter: Rc<Cell<usize>>) -> Gate<D> {
        Gate {
            inner,
            counter,
            limit: usize::MAX,
            fail: None,
        }
    }

    pub fn begin(&mut self, limit: usize) {
        self.counter.set(0);
        self.limit = limit;
        self.fail = None;
    }

    pub fn begin_failing(&mut self, fail: usize) {
        self.counter.set(0);
        self.limit = usize::MAX;
        self.fail = Some(fail);
    }

    pub fn into_inner(self) -> D {
        self.inner
    }

    pub fn inner(&mut self) -> &mut D {
        &mut self.inner
    }

    fn gate(&mut self, op: Op) -> DiskResult<()> {
        let index = self.counter.get();
        self.counter.set(index + 1);
        if index >= self.limit {
            return Err(DiskError::DiskLost);
        }
        if self.fail == Some(index) {
            return Err(match op {
                Op::SyncData | Op::SyncDir => DiskError::SyncFailed,
                Op::Write => DiskError::ShortWrite { written: 0 },
                Op::Create | Op::SetLen | Op::Rename | Op::Remove => DiskError::ReadFailed,
            });
        }
        Ok(())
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

    fn lock_exclusive(&mut self, path: &Path) -> DiskResult<D::File> {
        self.inner.lock_exclusive(path)
    }

    fn unlock(&mut self, lock: D::File) {
        self.inner.unlock(lock);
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
    counter: Rc<Cell<usize>>,
    hits: RefCell<Vec<(&'static str, usize)>>,
}

impl Recorder {
    pub fn new(counter: Rc<Cell<usize>>) -> Recorder {
        Recorder {
            counter,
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
        self.hits.borrow_mut().push((point, self.counter.get()));
    }
}

/// Logs the bytes read from each path (a file is attributed to the path it was opened or created with).
pub struct ReadLog<D: Disk> {
    inner: D,
    open: Vec<(D::File, String)>,
    reads: BTreeMap<String, u64>,
}

impl<D: Disk> ReadLog<D>
where
    D::File: PartialEq,
{
    pub fn new(inner: D) -> ReadLog<D> {
        ReadLog {
            inner,
            open: Vec::new(),
            reads: BTreeMap::new(),
        }
    }

    pub fn inner(&mut self) -> &mut D {
        &mut self.inner
    }

    /// The bytes read per path since the last call.
    pub fn take_reads(&mut self) -> BTreeMap<String, u64> {
        std::mem::take(&mut self.reads)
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
            *self.reads.entry(path.clone()).or_default() += buf.len() as u64;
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

    fn lock_exclusive(&mut self, path: &Path) -> DiskResult<D::File> {
        self.inner.lock_exclusive(path)
    }

    fn unlock(&mut self, lock: D::File) {
        self.inner.unlock(lock);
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

    fn lock_exclusive(&mut self, path: &Path) -> DiskResult<D::File> {
        self.inner.lock_exclusive(path)
    }
}

/// A crash-point hook that makes two publishers of one process overlap: at `point` it counts the arrival and waits up
/// to `wait` until two have arrived. Publishers that are not serialized meet there; serialized ones do not (the second
/// is still waiting for the lock), so the first gives up after `wait` and goes on.
#[derive(Clone)]
pub struct Rendezvous {
    point: &'static str,
    wait: std::time::Duration,
    arrived: std::sync::Arc<(std::sync::Mutex<usize>, std::sync::Condvar)>,
}

impl Rendezvous {
    pub fn new(point: &'static str, wait: std::time::Duration) -> Rendezvous {
        Rendezvous {
            point,
            wait,
            arrived: std::sync::Arc::new((std::sync::Mutex::new(0), std::sync::Condvar::new())),
        }
    }
}

impl CrashPoints for Rendezvous {
    fn hit(&self, point: &'static str) {
        if point != self.point {
            return;
        }
        let (count, signal) = &*self.arrived;
        let mut arrived = count.lock().expect("the rendezvous lock");
        *arrived += 1;
        signal.notify_all();
        let _ = signal
            .wait_timeout_while(arrived, self.wait, |arrived| *arrived < 2)
            .expect("the rendezvous wait");
    }
}
