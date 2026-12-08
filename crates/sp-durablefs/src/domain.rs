//! One owner per write domain, by construction (controller rulings R-16 and R-18's companion rules).
//!
//! A write domain is a directory. [`Domain::open`] is the only way to obtain a [`DomainDisk`], and the generation
//! root ([`crate::GenerationRoot`]) and the group WALs of `sp-storage` can only be opened on one: their opening
//! functions take a [`DomainDisk`] (the sealed trait [`Member`]) and **no path**. The root lives in the domain
//! directory itself, a WAL lives in a child directory named by one validated name ([`child_dir`]), so every member
//! path is a path under the domain's root by construction, and the disk handle refuses any other path
//! ([`sp_sim::DiskError::InvalidPath`]).
//!
//! * **One lifetime lock (R-13).** `Domain::open` takes the exclusive, non-waiting `flock(2)` on `<root>/LOCK` and holds
//!   it until the last handle is dropped; a second opener, in this process or another, gets [`Error::Owned`]. In
//!   this process a root nested in or around a live domain's root is refused too. The owners opened on it take an
//!   in-process lock on their own name (the root, each WAL directory), keyed by the validated path under the root.
//! * **One latch (R-14), under the disk mutex.** The shared latch lives next to the disk behind the same mutex.
//!   Every call checks it, and every `sync_data` or `sync_dir` error sets it (and writes the `UNCERTAIN` marker, best
//!   effort) before the error is returned, so no other owner can slip an operation in between the failure and the
//!   latch. An owner that latches for its own reasons calls [`Member::latch_domain`], which does the same.
//! * **One UNCERTAIN state (R-15) and one acknowledgement.** The marker is always at the domain root.
//!   [`Domain::acknowledge_uncertain`] is the only acknowledgement: it removes the verified-set record, abandons every
//!   unpublished generation, makes the WAL directories durable, removes the marker, and only after all of that
//!   succeeded clears the latch and bumps the owner epoch, so every member opened before it refuses until it is
//!   opened again.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sp_sim::{Disk, DiskError, DiskResult};

use crate::generation::{LOCK_FILE, check_quarantine, quarantine, recover_domain, unquarantine};
use crate::{
    DurableDisk, Error, Owner, ReplaceError, UNCERTAIN_FILE, replace_atomically, sync_dir_chain,
};

mod sealed {
    pub trait Sealed {}
}

/// What a member sees of the domain it is opened on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberGate {
    /// Open for work.
    Ready,
    /// The domain is latched: a sync failed, or an owner latched it, or it carries an unacknowledged marker.
    Latched,
    /// The domain was acknowledged after this handle was made: the member must be opened again.
    Stale,
}

/// A [`DurableDisk`] that is a handle of a [`Domain`]: the only kind an owner of a write domain can be opened on.
/// Sealed: it is implemented for [`DomainDisk`] alone.
pub trait Member: DurableDisk + sealed::Sealed {
    /// The domain's root, a relative path of normal components.
    fn root(&self) -> PathBuf;

    /// The state of the domain as this handle sees it, read under the disk mutex: what an owner's final certification
    /// gate reads (rulings R-14 and R-16), so it is ordered after every failure that held the mutex.
    fn gate(&self) -> MemberGate;

    /// [`Member::gate`] without the disk mutex (ruling R-21): the latch and the epoch are written only under it and
    /// read here as atomics, so a reader never waits behind an `fsync` that holds the mutex. For reads; an owner's
    /// writes use [`Member::gate`].
    fn gate_unlocked(&self) -> MemberGate;

    /// Tightens which failed calls of this handle latch the domain ([`LatchPolicy`]); the default of a handle is
    /// [`LatchPolicy::SyncOnly`]. The policy is **monotonic**: a weaker policy than the one the handle has is ignored,
    /// so a strict handle (the metadata store's) cannot be downgraded by anyone who holds it. The choice is the
    /// handle's own (a clone made later copies it).
    fn set_latch_policy(&mut self, policy: LatchPolicy);

    /// Opens the file `path` if it exists: `Ok(None)` when it is missing, an answer and not a failure. Any other
    /// failure of the call (or of its path check) latches the domain inside the call's own critical section, whatever
    /// the handle's policy, except a refusal for resources ([`sp_sim::DiskError::Exhausted`]): nothing was written, so
    /// it is returned and latches nothing (ruling R-34).
    fn open_if_exists(&mut self, path: &Path) -> DiskResult<Option<Self::File>>;

    /// Removes the file `path`; a missing file is `Ok`. Any other failure latches, as for [`Member::open_if_exists`].
    fn remove_if_exists(&mut self, path: &Path) -> DiskResult<()>;

    /// An owner latches the domain for a reason of its own (an uncertain publication, a failed write): sets the
    /// shared latch under the disk mutex and appends `note` to the `UNCERTAIN` marker at the domain root, best effort.
    fn latch_domain(&mut self, note: &str);

    /// Fails the domain closed in-process (sets the shared latch under the disk mutex so every member refuses
    /// service immediately) without writing an `UNCERTAIN` marker (used for read-side corruption such as bit-rot
    /// found by a background verification pass or manifest merge).
    fn fail_closed_domain(&mut self);

    /// Replaces the file `name` of the domain root with `content`, on the restricted internal path: it works while
    /// the domain is latched (the owners record what a failure left, e.g. a burned generation number) and only for a
    /// plain file name. `Ok` when it was written; otherwise the [`ReplaceError`] says whether the old content is
    /// certain (a refusal for resources before the rename is `Unchanged`: nothing was replaced).
    fn replace_in_root(&mut self, name: &str, content: &[u8]) -> Result<(), ReplaceError>;
}

mod reader;
pub use reader::{FileReader, ReadableMember};

/// Why a child name is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildNameError(pub &'static str);

impl core::fmt::Display for ChildNameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "a domain-relative name {}", self.0)
    }
}

impl std::error::Error for ChildNameError {}

/// The files of a generation root that a child directory must not shadow.
const RESERVED: [&str; 6] = [
    "CURRENT",
    "VERIFIED",
    "UNCERTAIN",
    "LOCK",
    "DOMAIN",
    "staging",
];

/// Validates a domain-relative child name: one level (no separator, not `.` or `..`, not absolute), letters, digits,
/// `_` and `-` only, and not a name the generation root uses.
pub fn validate_child(name: &str) -> Result<(), ChildNameError> {
    if name.is_empty() {
        return Err(ChildNameError("is empty"));
    }
    if name.len() > 128 {
        return Err(ChildNameError("is too long"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ChildNameError(
            "has a character other than a letter, digit, `_` or `-` (one level only: no separators, no `..`, no absolute path)",
        ));
    }
    if RESERVED.contains(&name)
        || ["root-", "gen-", "BURNED-"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
    {
        return Err(ChildNameError("is a name the generation root uses"));
    }
    Ok(())
}

/// The directory of the child `name` of the domain whose root is `root`.
pub fn child_dir(root: &Path, name: &str) -> Result<PathBuf, ChildNameError> {
    validate_child(name)?;
    Ok(root.join(name))
}

/// Validates the root of a domain: relative, normal components only, not empty.
fn validate_root(dir: &Path) -> DiskResult<PathBuf> {
    let mut root = PathBuf::new();
    for component in dir.components() {
        match component {
            Component::Normal(part) => root.push(part),
            _ => return Err(DiskError::InvalidPath),
        }
    }
    if root.as_os_str().is_empty() {
        return Err(DiskError::InvalidPath);
    }
    Ok(root)
}

/// The latch and the owner epoch of a domain. They are **written only under the disk mutex** (a latch in the same
/// acquisition as the failure that caused it, the epoch by the acknowledgement: rulings R-14 and R-15) and **readable
/// without it**, so a read by locator can check them without waiting behind an `fsync` that holds the mutex (ruling
/// R-21).
struct State {
    latched: AtomicBool,
    epoch: AtomicU64,
}

impl State {
    fn latched(&self) -> bool {
        self.latched.load(Ordering::SeqCst)
    }

    fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }
}

struct Core<D: DurableDisk> {
    disk: D,
    state: Arc<State>,
}

/// The roots of the live domains of this process, by [`DurableDisk::domain_key`]: a domain nested in or around
/// another one is refused, so two domains cannot share a member path.
static LIVE_ROOTS: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct Inner<D: DurableDisk> {
    core: Mutex<Core<D>>,
    state: Arc<State>,
    root: PathBuf,
    key: Option<String>,
    /// The names of the owners opened on the domain (in-process locks).
    locks: Arc<Mutex<BTreeSet<PathBuf>>>,
    /// The lifetime lock of the directory.
    /// Never read: it is held for its drop. A `Mutex` makes the field `Sync` (an [`Owner`] is only `Send`), so the
    /// handle of a domain can sit behind a `Send + Sync` storage backend (`sp-storage`'s metadata store).
    _owner: Mutex<Owner>,
    _live: LiveRoot,
}

/// Removes a root from [`LIVE_ROOTS`] when the domain is dropped.
struct LiveRoot(Option<String>);

impl Drop for LiveRoot {
    fn drop(&mut self) {
        if let Some(key) = &self.0 {
            let mut live = LIVE_ROOTS.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(at) = live.iter().position(|k| k == key) {
                live.remove(at);
            }
        }
    }
}

impl<D: DurableDisk> Inner<D> {
    fn core(&self) -> MutexGuard<'_, Core<D>> {
        self.core.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Which failed calls of one [`DomainDisk`] handle latch the domain. The latch is set **inside** the critical section
/// of the failing call, under the same acquisition of the domain's mutex, before the error is returned: no other
/// member can run between a failure and its latch (rulings R-14 and R-16). The policies are ordered and a handle's
/// policy can only be tightened ([`Member::set_latch_policy`]), never weakened.
///
/// Whatever the policy, a call that **changes nothing on the medium** and was refused for want of a resource
/// ([`DiskError::Exhausted`]: no descriptor or no memory left) latches nothing: an open, an existence probe and a
/// path check that met it know their outcome, and ruling R-34 treats it as transient; so does a create, when the entry
/// it would have made is not there (asked without opening a file, [`DurableDisk::entry_exists`]); an entry that is
/// there, or a check that cannot be made, is an unknown outcome and latches (ruling R-39). R-14 latches on the
/// uncertainty of a sync or a write, not on a refusal before any byte reached a file. A create that fails because the
/// disk is full or lost ([`DiskError::DiskLost`], what `ENOSPC` is) is not such a refusal: it latches whatever the
/// policy, so every create site of every owner answers a full disk alike (ruling R-39; design section 7.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum LatchPolicy {
    /// A failed `sync_data` or `sync_dir` latches (and a refusal of a file that an earlier failed sync latched); every
    /// other failure is the owner's to judge, through [`Member::latch_domain`]. The default: the WAL and the
    /// generation root decide for themselves.
    #[default]
    SyncOnly,
    /// Every failed call latches, and so does a failed path (confinement) check of a call or of an owner lock: an I/O
    /// error of any kind is an unknown outcome for the owner of this handle (the metadata store). A refused path (a
    /// link, a path outside the domain) is validation, not I/O, and does not latch. A missing file is an answer only
    /// for the probes [`Member::open_if_exists`] and [`Member::remove_if_exists`]; a refusal for resources is one for
    /// every open and every probe.
    AnyError,
}

impl LatchPolicy {
    fn latches(self, error: &DiskError, sync: bool) -> bool {
        match self {
            LatchPolicy::SyncOnly => sync && !matches!(error, DiskError::InvalidPath),
            LatchPolicy::AnyError => true,
        }
    }
}

/// What a gated call is, for the latch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    /// An ordinary call: the handle's policy decides.
    Plain,
    /// An open of a file (`open`, `open_reader`): it writes nothing, so a refusal for resources is an answer, not an
    /// unknown outcome; every other failure is the handle's policy's.
    Open,
    /// An existence probe ([`Member::open_if_exists`], [`Member::remove_if_exists`]): a missing file and a refusal for
    /// resources are answers; every other failure latches, whatever the handle's policy.
    Probe,
    /// The creation of a file: a refusal for resources before any entry was made is an answer (the call changed
    /// nothing); with the entry there, or when that cannot be told, it is an unknown outcome and latches. A create that
    /// failed for any other disk reason ([`DiskError::DiskLost`]: `ENOSPC`, an I/O error) latches whatever the handle's
    /// policy: a full disk is not a refusal for resources (ruling R-39, design section 7.1, ruling R-27). Every other
    /// failure is the handle's policy's.
    Create,
}

/// A handle on the disk of a [`Domain`]. Cloning shares the domain: every clone refuses once any owner latched, and
/// every clone made before an acknowledgement refuses after it.
pub struct DomainDisk<D: DurableDisk> {
    inner: Arc<Inner<D>>,
    epoch: u64,
    policy: LatchPolicy,
}

impl<D: DurableDisk> Clone for DomainDisk<D> {
    fn clone(&self) -> DomainDisk<D> {
        DomainDisk {
            inner: self.inner.clone(),
            epoch: self.epoch,
            policy: self.policy,
        }
    }
}

impl<D: DurableDisk> sealed::Sealed for DomainDisk<D> {}
impl<D: DurableDisk> Member for DomainDisk<D> {
    fn root(&self) -> PathBuf {
        self.inner.root.clone()
    }

    fn set_latch_policy(&mut self, policy: LatchPolicy) {
        // Monotonic: a handle's policy can be tightened, never weakened (a clone made earlier keeps its own).
        self.policy = self.policy.max(policy);
    }

    fn open_if_exists(&mut self, path: &Path) -> DiskResult<Option<D::File>> {
        match self.gated_with(Some(path), false, Call::Probe, |disk| disk.open(path)) {
            Ok(file) => Ok(Some(file)),
            Err(DiskError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn remove_if_exists(&mut self, path: &Path) -> DiskResult<()> {
        match self.gated_with(Some(path), false, Call::Probe, |disk| disk.remove(path)) {
            Ok(()) | Err(DiskError::NotFound) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn gate(&self) -> MemberGate {
        let core = self.inner.core();
        if core.state.epoch() != self.epoch {
            MemberGate::Stale
        } else if core.state.latched() {
            MemberGate::Latched
        } else {
            MemberGate::Ready
        }
    }

    fn gate_unlocked(&self) -> MemberGate {
        if self.inner.state.epoch() != self.epoch {
            MemberGate::Stale
        } else if self.inner.state.latched() {
            MemberGate::Latched
        } else {
            MemberGate::Ready
        }
    }

    fn latch_domain(&mut self, note: &str) {
        let mut core = self.inner.core();
        latch_locked(&mut core, &self.inner.root, note);
    }

    fn fail_closed_domain(&mut self) {
        let core = self.inner.core();
        core.state.latched.store(true, Ordering::SeqCst);
    }

    fn replace_in_root(&mut self, name: &str, content: &[u8]) -> Result<(), ReplaceError> {
        if validate_plain(name).is_err() {
            return Err(ReplaceError::Unchanged(DiskError::InvalidPath));
        }
        let mut core = self.inner.core();
        if core.state.epoch() != self.epoch {
            return Err(ReplaceError::Unchanged(DiskError::StaleHandle));
        }
        replace_atomically(&mut core.disk, &self.inner.root, name, content)
    }
}

/// A plain file name for the restricted path: one component, no separator.
fn validate_plain(name: &str) -> Result<(), ChildNameError> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
        return Err(ChildNameError("is not a plain file name"));
    }
    Ok(())
}

/// Sets the latch and records `note` in the marker. Called with the disk mutex held.
fn latch_locked<D: DurableDisk>(core: &mut Core<D>, root: &Path, note: &str) {
    core.state.latched.store(true, Ordering::SeqCst);
    quarantine(&core.disk, root);
    let marker = root.join(UNCERTAIN_FILE);
    let mut content = crate::read_file(&mut core.disk, &marker).unwrap_or_default();
    if !content.is_empty() && !content.ends_with(b"\n") {
        content.push(b'\n');
    }
    content.extend_from_slice(note.as_bytes());
    if !note.ends_with('\n') {
        content.push(b'\n');
    }
    let _ = replace_atomically(&mut core.disk, root, UNCERTAIN_FILE, &content);
}

/// The write domain in a directory, opened once: holds the lifetime lock and the disk.
pub struct Domain<D: DurableDisk> {
    handle: DomainDisk<D>,
}

impl<D: DurableDisk> Domain<D> {
    /// Opens the write domain whose files live in `dir` of `disk` and takes ownership of both. `dir` is relative to
    /// the disk's root and made of normal components only (no `..`, no absolute path, not empty). The exclusive,
    /// non-waiting lock on `<dir>/LOCK` is held until the domain and every [`DomainDisk`] taken from it are dropped
    /// ([`Error::Owned`] for a second opener, and for a root nested in or around another live domain of this process).
    /// A domain that carries an `UNCERTAIN` marker, or was latched earlier in this process, opens latched: only
    /// [`Domain::acknowledge_uncertain`] clears it.
    pub fn open(mut disk: D, dir: impl AsRef<Path>) -> Result<Domain<D>, Error> {
        let root = validate_root(dir.as_ref()).map_err(Error::Disk)?;
        // The root itself is reached without a link, as every member path is.
        disk.confined(&root).map_err(Error::Disk)?;
        let key = disk.domain_key(&root);
        if let Some(key) = &key {
            let mut live = LIVE_ROOTS.lock().unwrap_or_else(PoisonError::into_inner);
            let nested = live.iter().any(|other| {
                Path::new(other).starts_with(key) || Path::new(key).starts_with(other)
            });
            if nested {
                return Err(Error::Owned);
            }
            live.push(key.clone());
        }
        let opened = open_locked(&mut disk, &root).and_then(|opened| {
            claim(&mut disk, &root)?;
            Ok(opened)
        });
        let (owner, latched) = match opened {
            Ok(opened) => opened,
            Err(e) => {
                if let Some(key) = &key {
                    let mut live = LIVE_ROOTS.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(at) = live.iter().position(|k| k == key) {
                        live.remove(at);
                    }
                }
                return Err(e);
            }
        };
        let state = Arc::new(State {
            latched: AtomicBool::new(latched),
            epoch: AtomicU64::new(0),
        });
        Ok(Domain {
            handle: DomainDisk {
                inner: Arc::new(Inner {
                    core: Mutex::new(Core {
                        disk,
                        state: state.clone(),
                    }),
                    state,
                    root,
                    _live: LiveRoot(key.clone()),
                    key,
                    locks: Arc::new(Mutex::new(BTreeSet::new())),
                    _owner: Mutex::new(owner),
                }),
                epoch: 0,
                policy: LatchPolicy::SyncOnly,
            },
        })
    }

    /// A handle for an owner to be opened on: `GenerationRoot::open(domain.disk(), ..)`, the WAL of a group.
    pub fn disk(&self) -> DomainDisk<D> {
        let epoch = self.handle.inner.state.epoch();
        DomainDisk {
            inner: self.handle.inner.clone(),
            epoch,
            policy: LatchPolicy::SyncOnly,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.handle.inner.root
    }

    /// Whether the domain is latched and was not acknowledged.
    pub fn is_latched(&self) -> bool {
        self.handle.inner.state.latched()
    }

    /// The operator's acknowledgement that the host was rebooted (or its page cache dropped) after the domain was
    /// latched (R-15): the one acknowledgement of the domain, for the generation root and every WAL in it. Removes the
    /// verified-set record (the next open verifies every sealed file, R-2), abandons every unpublished generation's
    /// staged files and root, makes every WAL directory durable, removes the `UNCERTAIN` marker, and only when all of
    /// that succeeded lifts the latch and bumps the owner epoch: every member opened before this call refuses until
    /// it is opened again on [`Domain::disk`]. A failure anywhere latches the domain (it was healthy or not) before
    /// the error is returned, and the call can be repeated. Acknowledging without the reboot defeats the point: a
    /// process restart alone may read data the kernel
    /// kept in the page cache after its write-back failed.
    pub fn acknowledge_uncertain(&self) -> Result<(), Error> {
        let root = &self.handle.inner.root;
        let mut core = self.handle.inner.core();
        match acknowledge_locked(&mut core.disk, root) {
            Ok(()) => {
                core.disk.clear_latched();
                core.state.latched.store(false, Ordering::SeqCst);
                core.state.epoch.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            Err(e) => {
                // Whatever the domain was, a cleanup or marker operation that failed leaves it in an unknown state:
                // it is latched before the error is returned, so no member serves while it is (re)examined.
                let note = format!("an acknowledgement failed ({e}); acknowledge after a reboot");
                latch_locked(&mut core, root, &note);
                Err(e)
            }
        }
    }

    /// Gives the disk back once nothing else uses it (every owner opened on this domain was dropped or returned its
    /// handle), releasing the lifetime lock: how a test, or a restart inside one process, reopens a domain. `Err`
    /// hands the domain back while another handle is alive.
    pub fn into_disk(self) -> Result<D, Domain<D>> {
        let Domain { handle } = self;
        let DomainDisk { inner, epoch, .. } = handle;
        match Arc::try_unwrap(inner) {
            Ok(inner) => {
                let Inner {
                    core,
                    _owner,
                    _live,
                    ..
                } = inner;
                Ok(core
                    .into_inner()
                    .unwrap_or_else(PoisonError::into_inner)
                    .disk)
            }
            Err(shared) => Err(Domain {
                handle: DomainDisk {
                    inner: shared,
                    epoch,
                    policy: LatchPolicy::SyncOnly,
                },
            }),
        }
    }
}

fn open_locked<D: DurableDisk>(disk: &mut D, root: &Path) -> Result<(Owner, bool), Error> {
    let owner = disk
        .lock_owner(&root.join(LOCK_FILE))
        .map_err(Error::Disk)?
        .ok_or(Error::Owned)?;
    let mut latched = check_quarantine(disk, root).is_err();
    if !latched {
        // Any entry named `UNCERTAIN` (regular file, read-only file, symlink, or directory) fails closed as latched,
        // checked without `O_RDWR` or allocating a file descriptor.
        latched = disk
            .entry_exists(&root.join(UNCERTAIN_FILE))
            .map_err(Error::Disk)?;
    }
    Ok((owner, latched))
}

/// The identity file of a write domain, written at creation in the domain root (ruling R-19).
const DOMAIN_FILE: &str = "DOMAIN";

/// The content of the identity file: it names the format, so a stray file of that name is not mistaken for one.
const DOMAIN_IDENTITY: &[u8] = b"soundpost write domain v1\n";

/// Whether the entry `path` exists as a file; a link or another refusal of the path is "not a file of the domain".
fn has_file<D: DurableDisk>(disk: &mut D, path: &Path) -> Result<bool, Error> {
    disk.file_exists(path).map_err(Error::Disk)
}

/// Claims the root: writes its `DOMAIN` identity file when it has none (creation), then refuses the root when
/// another domain lies above it (a `DOMAIN` file in any ancestor directory up to `/`) or below it (in any directory
/// under the root other than the generation staging directories). The file is written first and the search second,
/// so two processes creating nested domains at once cannot both miss each other. A root refused here leaves no
/// identity file that it created.
fn claim<D: DurableDisk>(disk: &mut D, root: &Path) -> Result<(), Error> {
    let identity = root.join(DOMAIN_FILE);
    let created = if has_file(disk, &identity)? {
        false
    } else {
        replace_atomically(disk, root, DOMAIN_FILE, DOMAIN_IDENTITY).map_err(|e| match e {
            crate::ReplaceError::Unchanged(e) | crate::ReplaceError::Uncertain(e) => Error::Disk(e),
        })?;
        true
    };
    let verdict = check_nesting(disk, root);
    if verdict.is_err() && created {
        let _ = disk.remove(&identity);
        let _ = sync_dir_chain(disk, root);
    }
    verdict
}

fn check_nesting<D: DurableDisk>(disk: &mut D, root: &Path) -> Result<(), Error> {
    for ancestor in root.ancestors().skip(1) {
        if has_file(disk, &ancestor.join(DOMAIN_FILE))? {
            return Err(Error::Nested);
        }
    }
    if disk.exists_above_root(DOMAIN_FILE).map_err(Error::Disk)? {
        return Err(Error::Nested);
    }
    scan_below(disk, root, 0)
}

/// The deepest directory the search below a root looks into: a WAL directory holds files only, so a domain nested
/// deeper than this is not reachable by any member path anyway.
const SCAN_DEPTH: usize = 8;

fn scan_below<D: DurableDisk>(disk: &mut D, dir: &Path, depth: usize) -> Result<(), Error> {
    if depth >= SCAN_DEPTH {
        return Ok(());
    }
    for name in disk.list_other(dir).map_err(Error::Disk)? {
        if name.starts_with("gen-") {
            continue;
        }
        let sub = dir.join(&name);
        if has_file(disk, &sub.join(DOMAIN_FILE))? {
            return Err(Error::Nested);
        }
        scan_below(disk, &sub, depth + 1)?;
    }
    Ok(())
}

/// The acknowledgement's work on the raw disk: nothing is lifted here, the caller does that on success.
fn acknowledge_locked<D: DurableDisk>(disk: &mut D, root: &Path) -> Result<(), Error> {
    recover_domain(disk, root)?;
    for name in disk.list_other(root).map_err(Error::Disk)? {
        if name.starts_with("gen-") {
            continue;
        }
        match sync_dir_chain(disk, &root.join(name)) {
            // A link is never followed (R-19): it is not a directory of the domain.
            Ok(()) | Err(DiskError::InvalidPath) => {}
            Err(e) => return Err(Error::Disk(e)),
        }
    }
    match disk.remove(&root.join(UNCERTAIN_FILE)) {
        Ok(()) | Err(DiskError::NotFound) => {}
        Err(e) => return Err(Error::Disk(e)),
    }
    sync_dir_chain(disk, root).map_err(Error::Disk)?;
    unquarantine(disk, root);
    Ok(())
}

impl<D: DurableDisk> DomainDisk<D> {
    /// Locks the disk, refusing when the domain is latched or this handle is stale: the check and the operation are
    /// one step under the mutex.
    fn gated<R>(
        &self,
        path: Option<&Path>,
        sync: bool,
        f: impl FnOnce(&mut D) -> DiskResult<R>,
    ) -> DiskResult<R> {
        self.gated_with(path, sync, Call::Plain, f)
    }

    /// [`DomainDisk::gated`] for a call of kind `call`: for a probe a missing file (`NotFound`) is an answer and every
    /// other failure latches, whatever the handle's policy; for a probe and for an open a refusal for resources
    /// ([`DiskError::Exhausted`]) is an answer too, whatever the policy: nothing was written, so no outcome is unknown;
    /// for a create it is one when the entry it would have made is not there, while a create that failed with a lost or
    /// full disk ([`DiskError::DiskLost`]) latches (ruling R-39).
    fn gated_with<R>(
        &self,
        path: Option<&Path>,
        sync: bool,
        call: Call,
        f: impl FnOnce(&mut D) -> DiskResult<R>,
    ) -> DiskResult<R> {
        if let Some(path) = path {
            self.check_path(path, sync)?;
        }
        let mut core = self.inner.core();
        if core.state.epoch() != self.epoch || core.state.latched() {
            return Err(DiskError::Latched);
        }
        // No link in the path (ruling R-19): a member path never reaches another directory through an alias. A
        // refused path is validation, and a path check that no resource was left for changed nothing; a failure of
        // the check itself is I/O and is judged like the call's own.
        if let Some(path) = path
            && let Err(e) = core.disk.confined(path)
        {
            if (call == Call::Probe || self.policy == LatchPolicy::AnyError)
                && !matches!(e, DiskError::InvalidPath | DiskError::Exhausted)
            {
                let note =
                    format!("a path check of a member failed ({e}); acknowledge after a reboot");
                latch_locked(&mut core, &self.inner.root, &note);
            }
            return Err(e);
        }
        let result = f(&mut core.disk);
        if let Err(e) = &result {
            // a create that was refused for resources made no entry when the disk says so (checked without opening a
            // file, so it works when the refusal was for want of a descriptor); an entry that is there, or a check that
            // cannot be made, is an unknown outcome (ruling R-39)
            let entry_unknown = call == Call::Create
                && *e == DiskError::Exhausted
                && !path.is_some_and(|path| matches!(core.disk.entry_exists(path), Ok(false)));
            let disk_full = call == Call::Create && *e == DiskError::DiskLost;
            let latches = match call {
                Call::Probe => !matches!(e, DiskError::NotFound | DiskError::Exhausted),
                Call::Open if *e == DiskError::Exhausted => false,
                Call::Create if *e == DiskError::Exhausted => entry_unknown,
                Call::Create if disk_full => true,
                Call::Open | Call::Create | Call::Plain => self.policy.latches(e, sync),
            };
            if latches {
                let note = if disk_full {
                    format!(
                        "a create of a member failed ({e}): the disk is full or lost; acknowledge after a reboot"
                    )
                } else if entry_unknown {
                    format!(
                        "a create of a member was refused ({e}) and may have made its entry; acknowledge after a reboot"
                    )
                } else if call == Call::Probe || self.policy == LatchPolicy::AnyError {
                    format!("a call of a member failed ({e}); acknowledge after a reboot")
                } else {
                    format!("a sync failed ({e}); acknowledge after a reboot")
                };
                latch_locked(&mut core, &self.inner.root, &note);
            }
        }
        result
    }

    /// A path of a member: under the domain root with normal components only; a directory sync may also name an
    /// ancestor of the root (the entry of the root itself).
    fn check_path(&self, path: &Path, allow_ancestor: bool) -> DiskResult<()> {
        let root = &self.inner.root;
        if allow_ancestor && root.starts_with(path) {
            return Ok(());
        }
        let rest = path
            .strip_prefix(root)
            .map_err(|_| DiskError::InvalidPath)?;
        if rest.components().all(|c| matches!(c, Component::Normal(_))) {
            Ok(())
        } else {
            Err(DiskError::InvalidPath)
        }
    }
}

impl<D: DurableDisk> Disk for DomainDisk<D> {
    type File = D::File;

    fn create(&mut self, path: &Path) -> DiskResult<D::File> {
        self.gated_with(Some(path), false, Call::Create, |disk| disk.create(path))
    }
    fn open(&mut self, path: &Path) -> DiskResult<D::File> {
        self.gated_with(Some(path), false, Call::Open, |disk| disk.open(path))
    }
    fn len(&self, file: D::File) -> DiskResult<u64> {
        self.gated(None, false, |disk| disk.len(file))
    }
    fn set_len(&mut self, file: D::File, len: u64) -> DiskResult<()> {
        self.gated(None, false, |disk| disk.set_len(file, len))
    }
    fn read_exact_at(&mut self, file: D::File, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.gated(None, false, |disk| disk.read_exact_at(file, offset, buf))
    }
    fn write_all_at(&mut self, file: D::File, offset: u64, data: &[u8]) -> DiskResult<()> {
        self.gated(None, false, |disk| disk.write_all_at(file, offset, data))
    }
    fn sync_data(&mut self, file: D::File) -> DiskResult<()> {
        self.gated(None, true, |disk| disk.sync_data(file))
    }
    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        // Directory syncs follow filesystem mutations: any failure (including `Exhausted` when opening the directory)
        // leaves the mutation's durability unknown and latches the domain.
        self.gated(Some(dir), true, |disk| disk.sync_dir(dir))
    }
    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        self.check_path(from, false)?;
        self.gated(Some(to), false, |disk| {
            disk.confined(from)?;
            disk.rename(from, to)
        })
    }
    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        self.gated(Some(path), false, |disk| disk.remove(path))
    }
    fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.gated(Some(dir), false, |disk| disk.list(dir))
    }
    fn bytes_submitted(&self) -> u64 {
        self.inner.core().disk.bytes_submitted()
    }
}

impl<D: DurableDisk> DurableDisk for DomainDisk<D> {
    fn close(&mut self, file: D::File) {
        self.inner.core().disk.close(file);
    }

    /// The domain's file lock is held by the [`Domain`]; here the lock is the in-process one on `path`, so a second
    /// owner of the same name (a second root, a second owner of one WAL) fails at once. The key is the validated path
    /// under the domain root.
    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<Owner>> {
        self.check_path(path, false)?;
        // No link anywhere in the path: two names cannot alias one directory (ruling R-19). The check is I/O: under
        // a strict policy its failure latches the domain inside this same acquisition of the mutex.
        {
            let mut core = self.inner.core();
            if let Err(e) = core.disk.confined(path) {
                if self.policy == LatchPolicy::AnyError
                    && !matches!(e, DiskError::InvalidPath | DiskError::Exhausted)
                    && !core.state.latched()
                {
                    let note = format!(
                        "a path check of a member failed ({e}); acknowledge after a reboot"
                    );
                    latch_locked(&mut core, &self.inner.root, &note);
                }
                return Err(e);
            }
        }
        let mut held = self
            .inner
            .locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !held.insert(path.to_owned()) {
            return Ok(None);
        }
        Ok(Some(Owner::new(VirtualLock {
            locks: self.inner.locks.clone(),
            path: path.to_owned(),
        })))
    }

    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.gated(Some(dir), false, |disk| disk.list_other(dir))
    }

    /// One key for every directory of the domain: the quarantine is the domain's, not a subdirectory's.
    fn domain_key(&self, _dir: &Path) -> Option<String> {
        self.inner.key.clone()
    }

    fn logical_block_size(&self, dir: &Path) -> DiskResult<Option<u32>> {
        self.check_path(dir, true)?;
        self.inner.core().disk.logical_block_size(dir)
    }

    fn sync_dir_barrier(&mut self, dir: &Path) -> DiskResult<()> {
        // Open-time restart barrier (ruling R-18): no mutation was made by this operation, so `EMFILE` when opening
        // the directory does not latch (ruling R-34); a failed `fsync` (`SyncFailed`) still latches.
        self.gated_with(Some(dir), true, Call::Open, |disk| disk.sync_dir(dir))
    }
}

struct VirtualLock {
    locks: Arc<Mutex<BTreeSet<PathBuf>>>,
    path: PathBuf,
}

impl Drop for VirtualLock {
    fn drop(&mut self) {
        self.locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.path);
    }
}
