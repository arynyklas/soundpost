//! The disk a driver or adapter talks to, and the simulated disk that stands in for it.
//!
//! [`Disk`] is a synchronous trait of file primitives. Cores never see it: a core emits an action and a driver
//! executes it. Production drivers implement it over the operating system on their I/O worker threads; [`SimDisk`]
//! implements it in memory, so a call made inside the single-threaded simulation executor never waits on another
//! thread.
//!
//! # The fault model
//!
//! A [`SimDisk`] keeps, per file, what the process sees (the page cache), what a crash is guaranteed to leave (the
//! synced image) and, per sector, every version written since the last `sync_data`. A power loss ([`SimDisk::crash`])
//! picks the surviving state from those versions:
//!
//! * **Data.** Each sector that was written and not synced independently becomes any version it had since the last
//!   sync (up to [`DiskConfig::max_versions`]), or the synced content (data lost, kept, or kept per sector in any
//!   subset). The file length is chosen independently of the data: any length it had since the last sync, so after
//!   an unsynced truncate and re-extension a crash may keep the new length and resurrect old sectors (an adversarial
//!   assumption; a core must not infer from the length which incarnation of the contents survived). Sectors of a
//!   preallocated or extended file that were never written read as zeros; `set_len` is logical zero-fill, not an
//!   allocation (no ENOSPC). A sector is the unit of atomicity: one aligned sector write is atomic, a multi-sector
//!   write is not, and a write inside a sector is atomic as the merged sector. That is atomicity of the model; on
//!   real hardware it holds only for the filesystem and device stack that was qualified for it.
//!   [`DiskConfig::tear_within_sector`] relaxes it for negative tests: a crashed sector may then hold a prefix of
//!   one version and the rest of another.
//! * **Names.** A create, rename or remove is durable once `sync_dir` of every directory it touches has returned
//!   and every earlier operation it depends on (one that names the same path or file) is durable too; until then a
//!   crash may undo it. A crash replays the pending operations in order, each kept or lost independently, except
//!   that one that depends on a lost operation is lost with it (harsher than a journalling file system, which keeps
//!   a prefix, but always a coherent namespace). `sync_dir` does not fail except with the disk.
//! * **`sync_data` errors.** A failed sync covers nothing: the data stays unsynced and a crash may leave any of the
//!   states above. The file is latched: every later `sync_data` on it fails, so a failed write is never certified by
//!   a later success. A restart (a crash) clears the latch.
//! * **Seeded faults** ([`Faults`]): short writes, read errors, bit flips and misdirected writes (acknowledged, but
//!   stored at another sector-aligned offset of the same file; not another file, and not damage that only appears
//!   after a restart). A bit flip is media damage: it is in the synced image and in every kept version of its
//!   sector, and a flip in a never-written extension is kept with the extension.
//! * **The whole disk** can be lost and replaced by an empty one.
//!
//! Directories are implicit: a path's parent is the part before its last `/`, the root is the empty path, and a
//! directory exists when it is named. Inodes of removed files are reclaimed at the next crash.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};

use crate::clock::{DEFAULT_WALL_BASE, SimClock};
use crate::rng::{Rng, SimRng};
use crate::seed::{Seed, fnv1a};
use crate::trace::Trace;

/// Why a disk call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiskError {
    NotFound,
    AlreadyExists,
    /// The path is empty or leaves its root (`..`, a prefix).
    InvalidPath,
    /// The handle belongs to a previous incarnation or to a disk that was replaced.
    StaleHandle,
    DiskLost,
    /// A read past the end of the file.
    UnexpectedEof,
    /// A read failed (injected).
    ReadFailed,
    /// Only the first `written` bytes were stored.
    ShortWrite {
        written: usize,
    },
    /// `sync_data` failed (injected). The covered data is in an unknown state.
    SyncFailed,
    /// An earlier `sync_data` of this file failed; it is never retried.
    Latched,
    /// A resource limit refused the call (no descriptors left, no memory): nothing is known to be damaged and the call
    /// may succeed later (ruling R-34). Never a reason to call a file or a disk corrupt.
    Exhausted,
}

impl fmt::Display for DiskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DiskError::NotFound => write!(f, "no such file"),
            DiskError::AlreadyExists => write!(f, "file exists"),
            DiskError::InvalidPath => write!(f, "invalid path"),
            DiskError::StaleHandle => write!(f, "stale file handle"),
            DiskError::DiskLost => write!(f, "the disk is lost"),
            DiskError::UnexpectedEof => write!(f, "read past the end of the file"),
            DiskError::ReadFailed => write!(f, "read failed"),
            DiskError::ShortWrite { written } => write!(f, "short write: {written} bytes stored"),
            DiskError::SyncFailed => {
                write!(f, "sync failed: the covered data is in an unknown state")
            }
            DiskError::Latched => write!(f, "an earlier sync of this file failed"),
            DiskError::Exhausted => write!(f, "a resource limit refused the call"),
        }
    }
}

impl std::error::Error for DiskError {}

pub type DiskResult<T> = Result<T, DiskError>;

/// The file primitives of a driver or adapter.
pub trait Disk {
    /// A handle on an open file.
    type File: Copy;

    /// Creates a new empty file; fails if the name exists.
    fn create(&mut self, path: &Path) -> DiskResult<Self::File>;
    /// Opens an existing file for reading and writing.
    fn open(&mut self, path: &Path) -> DiskResult<Self::File>;
    fn len(&self, file: Self::File) -> DiskResult<u64>;
    /// Truncates the file, or extends it with zeros (preallocation).
    fn set_len(&mut self, file: Self::File, len: u64) -> DiskResult<()>;
    fn read_exact_at(&mut self, file: Self::File, offset: u64, buf: &mut [u8]) -> DiskResult<()>;
    /// Writes all of `data` at `offset`, extending the file (with zeros in a gap) when it ends beyond the length.
    fn write_all_at(&mut self, file: Self::File, offset: u64, data: &[u8]) -> DiskResult<()>;
    /// Makes the data written so far durable, or fails and latches the file.
    fn sync_data(&mut self, file: Self::File) -> DiskResult<()>;
    /// Makes the creates, renames and removes of the entries of `dir` durable.
    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()>;
    /// Renames a file, replacing the target if it exists.
    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()>;
    fn remove(&mut self, path: &Path) -> DiskResult<()>;
    /// The names of the files directly in `dir`, sorted.
    fn list(&self, dir: &Path) -> DiskResult<Vec<String>>;
    /// Every byte handed to `write_all_at` so far, whether or not it was stored: the account write-cost tests bound.
    fn bytes_submitted(&self) -> u64;
}

/// Per-million probabilities of the seeded faults.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Faults {
    pub short_write_ppm: u32,
    pub read_error_ppm: u32,
    pub bit_flip_ppm: u32,
    pub misdirected_write_ppm: u32,
    pub sync_error_ppm: u32,
}

/// Parameters of a [`SimDisk`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskConfig {
    /// The atomic unit of a write, a power of two: 4096 (default) or 512.
    pub sector_size: usize,
    /// Lets a crash tear inside a sector (negative tests of code that must not rely on sector atomicity).
    pub tear_within_sector: bool,
    /// How many versions of one sector, and how many lengths, are kept since the last sync. A crash can show the
    /// synced content or any kept version; older intermediate versions beyond this are dropped (a bound on memory,
    /// not a claim that they cannot happen). Must be at least 1.
    pub max_versions: usize,
    pub faults: Faults,
}

impl Default for DiskConfig {
    fn default() -> DiskConfig {
        DiskConfig {
            sector_size: 4096,
            tear_within_sector: false,
            max_versions: 64,
            faults: Faults::default(),
        }
    }
}

/// What a crash leaves of the data and names that were not synced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashPolicy {
    /// Everything unsynced is lost.
    Lose,
    /// Everything unsynced survives.
    Keep,
    /// Each unsynced sector, length and directory operation survives or not, from the disk's seeded stream.
    Subset,
}

/// A handle on a file of a [`SimDisk`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimFile {
    inode: u64,
    epoch: u64,
}

#[derive(Debug, Default)]
struct Inode {
    /// How many versions to keep per sector and for the length (`DiskConfig::max_versions`).
    limit: usize,
    /// What the process sees.
    data: Vec<u8>,
    /// What a crash that loses everything unsynced leaves.
    durable: Vec<u8>,
    /// Media bit flips beyond `durable.len()` (in unsynced extensions), applied to the zero-filled base sector so
    /// media damage survives any crash that keeps the extension.
    durable_flips: BTreeMap<usize, u8>,
    /// Sector index to the versions written since the last sync, oldest first, each a whole sector; the last equals
    /// the current content of the sector.
    pending: BTreeMap<u64, Vec<Vec<u8>>>,
    /// Lengths the file had since the last sync, oldest first; the last is the current length.
    lengths: Vec<u64>,
    latched: bool,
    fail_sync: bool,
    fail_read: bool,
    short_write: Option<usize>,
    misdirect: Option<u64>,
}

/// Sector `s` of `buf` as a whole sector, zero-padded past the end of `buf`.
fn sector_of(buf: &[u8], s: u64, ss: usize) -> Vec<u8> {
    let mut sector = vec![0u8; ss];
    let lo = usize::try_from(s).unwrap_or(usize::MAX).saturating_mul(ss);
    if lo < buf.len() {
        let hi = (lo + ss).min(buf.len());
        sector[..hi - lo].copy_from_slice(&buf[lo..hi]);
    }
    sector
}

impl Inode {
    fn base_sector(&self, s: u64, ss: usize) -> Vec<u8> {
        let mut sector = sector_of(&self.durable, s, ss);
        let lo = usize::try_from(s).unwrap_or(usize::MAX).saturating_mul(ss);
        let hi = lo.saturating_add(ss);
        for (&off, &mask) in self.durable_flips.range(lo..hi) {
            sector[off - lo] ^= mask;
        }
        sector
    }

    fn has_durable_flip(&self, s: u64, ss: usize) -> bool {
        let lo = usize::try_from(s).unwrap_or(usize::MAX).saturating_mul(ss);
        let hi = lo.saturating_add(ss);
        self.durable_flips.range(lo..hi).next().is_some()
    }

    fn record(&mut self, s: u64, ss: usize) {
        let version = sector_of(&self.data, s, ss);
        let versions = self.pending.entry(s).or_default();
        versions.push(version);
        if versions.len() > self.limit {
            versions.remove(0);
        }
    }

    fn note_length(&mut self) {
        self.lengths.push(self.data.len() as u64);
        if self.lengths.len() > self.limit {
            self.lengths.remove(0);
        }
    }

    fn set_len(&mut self, len: usize, ss: usize) {
        let old = self.data.len();
        if len == old {
            return;
        }
        self.data.resize(len, 0);
        if len > old {
            // The sectors the file gains read as zeros. A gained sector that no crash can show as anything but
            // zeros (past the synced image, never written and undamaged) needs no version of its own.
            let first = old.div_ceil(ss) as u64;
            let end = len.div_ceil(ss) as u64;
            for s in first..end {
                let past_synced = (s as usize).saturating_mul(ss) >= self.durable.len();
                if !(past_synced && !self.pending.contains_key(&s) && !self.has_durable_flip(s, ss))
                {
                    self.record(s, ss);
                }
            }
        } else if !len.is_multiple_of(ss) {
            // The tail sector loses its bytes past the new end.
            self.record((len / ss) as u64, ss);
        }
        self.note_length();
    }

    fn write(&mut self, offset: usize, bytes: &[u8], ss: usize) {
        if bytes.is_empty() {
            return;
        }
        let end = offset + bytes.len();
        if end > self.data.len() {
            self.set_len(end, ss);
        }
        self.data[offset..end].copy_from_slice(bytes);
        for s in (offset / ss)..=((end - 1) / ss) {
            self.record(s as u64, ss);
        }
    }

    /// Everything written so far is now what a crash leaves.
    fn promote(&mut self, ss: usize) {
        self.durable.resize(self.data.len(), 0);
        for (off, mask) in std::mem::take(&mut self.durable_flips) {
            if off < self.durable.len() {
                self.durable[off] ^= mask;
            }
        }
        for s in self.pending.keys() {
            let lo = usize::try_from(*s).unwrap_or(usize::MAX).saturating_mul(ss);
            if lo < self.data.len() {
                let hi = (lo + ss).min(self.data.len());
                self.durable[lo..hi].copy_from_slice(&self.data[lo..hi]);
            }
        }
        self.pending.clear();
        self.lengths.clear();
    }

    /// The file after a power loss, and its restart: what survived becomes both the content and the synced image.
    fn crash(&mut self, policy: CrashPolicy, tear: bool, ss: usize, rng: &mut SimRng) {
        let final_len = match policy {
            CrashPolicy::Lose => self.durable.len(),
            CrashPolicy::Keep => self.data.len(),
            CrashPolicy::Subset => {
                let mut candidates = vec![self.durable.len() as u64];
                candidates.extend(&self.lengths);
                let pick = rng.below(candidates.len() as u64) as usize;
                candidates[pick] as usize
            }
        };
        let mut image = vec![0u8; final_len];
        for s in 0..final_len.div_ceil(ss) {
            let lo = s * ss;
            let hi = (lo + ss).min(final_len);
            let base = self.base_sector(s as u64, ss);
            let chosen = match self.pending.get(&(s as u64)) {
                None => base,
                Some(versions) => match policy {
                    CrashPolicy::Lose => base,
                    CrashPolicy::Keep => versions[versions.len() - 1].clone(),
                    CrashPolicy::Subset => {
                        let pick = rng.below(versions.len() as u64 + 1) as usize;
                        let next = if pick == 0 {
                            base.clone()
                        } else {
                            versions[pick - 1].clone()
                        };
                        if tear && ss > 1 && rng.chance_ppm(500_000) {
                            // A sector write cut short: a prefix of one state over the rest of another.
                            let other = rng.below(versions.len() as u64 + 1) as usize;
                            let prior = if other == 0 {
                                base
                            } else {
                                versions[other - 1].clone()
                            };
                            let cut = 1 + rng.below(ss as u64 - 1) as usize;
                            let mut torn = prior;
                            torn[..cut].copy_from_slice(&next[..cut]);
                            torn
                        } else {
                            next
                        }
                    }
                },
            };
            image[lo..hi].copy_from_slice(&chosen[..hi - lo]);
        }
        self.data = image.clone();
        self.durable = image;
        self.durable_flips.clear();
        self.pending.clear();
        self.lengths.clear();
        self.latched = false;
        self.fail_sync = false;
        self.fail_read = false;
        self.short_write = None;
        self.misdirect = None;
    }

    /// Damages the medium: flips a bit in the content, the synced image (or its extended base when past
    /// `durable.len()`) and every version of its sector, so it is on the medium wherever the extension survives or
    /// is synced.
    fn flip(&mut self, offset: usize, bit: u8, ss: usize) {
        let mask = 1u8 << (bit % 8);
        self.data[offset] ^= mask;
        if offset < self.durable.len() {
            self.durable[offset] ^= mask;
        } else {
            let entry = self.durable_flips.entry(offset).or_default();
            *entry ^= mask;
            if *entry == 0 {
                self.durable_flips.remove(&offset);
            }
        }
        let sector = (offset / ss) as u64;
        if let Some(versions) = self.pending.get_mut(&sector) {
            for version in versions {
                version[offset % ss] ^= mask;
            }
        }
    }
}

#[derive(Clone, Debug)]
enum NameOp {
    Create {
        path: String,
        inode: u64,
    },
    Rename {
        from: String,
        to: String,
        inode: u64,
    },
    Remove {
        path: String,
        inode: u64,
    },
}

impl NameOp {
    /// What this operation depends on: the paths and the inode it names. Two operations that share one are ordered.
    fn touches(&self) -> Vec<String> {
        match self {
            NameOp::Create { path, inode } | NameOp::Remove { path, inode } => {
                vec![format!("p:{path}"), format!("i:{inode}")]
            }
            NameOp::Rename { from, to, inode } => {
                vec![format!("p:{from}"), format!("p:{to}"), format!("i:{inode}")]
            }
        }
    }

    /// Applies the operation to a namespace; an operation whose precondition no longer holds is skipped.
    fn apply(&self, names: &mut BTreeMap<String, u64>) {
        match self {
            NameOp::Create { path, inode } => {
                names.entry(path.clone()).or_insert(*inode);
            }
            NameOp::Rename { from, to, inode } => {
                if names.get(from) == Some(inode) {
                    names.remove(from);
                    names.insert(to.clone(), *inode);
                }
            }
            NameOp::Remove { path, inode } => {
                if names.get(path) == Some(inode) {
                    names.remove(path);
                }
            }
        }
    }
}

/// A directory operation not yet durable, and the directories whose sync it still waits for.
#[derive(Debug)]
struct PendingName {
    op: NameOp,
    waiting: BTreeSet<String>,
}

/// An in-memory disk with the fault model described in the module documentation.
#[derive(Debug)]
pub struct SimDisk {
    config: DiskConfig,
    rng: SimRng,
    trace: Trace,
    epoch: u64,
    lost: bool,
    next_inode: u64,
    fail_sync_on_create: BTreeSet<String>,
    inodes: BTreeMap<u64, Inode>,
    names: BTreeMap<String, u64>,
    durable_names: BTreeMap<String, u64>,
    pending_names: Vec<PendingName>,
    submitted: u64,
    /// Optional finite disk capacity in bytes: when set, writes/extensions that would push total
    /// stored bytes above this ceiling fail with [`DiskError::DiskLost`] (modeling `ENOSPC`).
    capacity_bytes: Option<u64>,
}

/// The normalized key of a path: its `/`-joined components. The empty key is the root directory.
fn key_of(path: &Path) -> DiskResult<String> {
    let mut parts: Vec<String> = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => return Err(DiskError::InvalidPath),
        }
    }
    Ok(parts.join("/"))
}

fn file_key(path: &Path) -> DiskResult<String> {
    let key = key_of(path)?;
    if key.is_empty() {
        Err(DiskError::InvalidPath)
    } else {
        Ok(key)
    }
}

fn parent_of(key: &str) -> String {
    key.rsplit_once('/')
        .map(|(parent, _)| parent.to_owned())
        .unwrap_or_default()
}

impl SimDisk {
    /// A disk whose randomness is the stream `disk` forked from `seed`, tracing into `trace`.
    pub fn new(config: DiskConfig, seed: Seed, trace: Trace) -> SimDisk {
        assert!(
            config.sector_size.is_power_of_two(),
            "the sector size {} is not a power of two",
            config.sector_size
        );
        assert!(config.max_versions >= 1, "max_versions must be at least 1");
        SimDisk {
            config,
            rng: seed.fork("disk").rng(),
            trace,
            epoch: 0,
            lost: false,
            next_inode: 1,
            fail_sync_on_create: BTreeSet::new(),
            inodes: BTreeMap::new(),
            names: BTreeMap::new(),
            durable_names: BTreeMap::new(),
            pending_names: Vec::new(),
            submitted: 0,
            capacity_bytes: None,
        }
    }

    /// A disk with its own clock and trace, for tests of the disk alone.
    pub fn standalone(config: DiskConfig, seed: Seed) -> SimDisk {
        let trace = Trace::new(SimClock::new(DEFAULT_WALL_BASE));
        SimDisk::new(config, seed, trace)
    }

    pub fn sector_size(&self) -> usize {
        self.config.sector_size
    }

    pub fn trace(&self) -> &Trace {
        &self.trace
    }

    /// The names of the immediate subdirectories of `dir`. The simulator's directories are implicit (one exists while a
    /// file is somewhere below it), so they are the first components below `dir` of the names that lie deeper than one
    /// level below it: what a real file system's directory listing shows besides the regular files of [`Disk::list`].
    pub fn list_dirs(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.live()?;
        let key = key_of(dir)?;
        let prefix = if key.is_empty() {
            String::new()
        } else {
            format!("{key}/")
        };
        let mut dirs = BTreeSet::new();
        for name in self.names.keys() {
            if let Some(rest) = name.strip_prefix(prefix.as_str())
                && let Some((first, _)) = rest.split_once('/')
            {
                dirs.insert(first.to_owned());
            }
        }
        Ok(dirs.into_iter().collect())
    }

    fn live(&self) -> DiskResult<()> {
        if self.lost {
            Err(DiskError::DiskLost)
        } else {
            Ok(())
        }
    }

    fn inode_id(&self, file: SimFile) -> DiskResult<u64> {
        self.live()?;
        if file.epoch == self.epoch && self.inodes.contains_key(&file.inode) {
            Ok(file.inode)
        } else {
            Err(DiskError::StaleHandle)
        }
    }

    fn named(&self, path: &Path) -> DiskResult<u64> {
        self.live()?;
        let key = file_key(path)?;
        self.names.get(&key).copied().ok_or(DiskError::NotFound)
    }

    fn node(&mut self, inode: u64) -> &mut Inode {
        self.inodes
            .get_mut(&inode)
            .expect("the inode was checked by the caller")
    }

    fn queue_name(&mut self, op: NameOp, dirs: &[String]) {
        self.pending_names.push(PendingName {
            op,
            waiting: dirs.iter().cloned().collect(),
        });
    }

    /// Power loss and restart. Unsynced data and unsynced directory operations survive per `policy`; every open
    /// handle becomes stale, latches clear, and the survivors are the new durable state.
    pub fn crash(&mut self, policy: CrashPolicy) {
        if self.lost {
            return;
        }
        let mut names = self.durable_names.clone();
        // Operations are replayed in order; one that depends on a dropped earlier operation is dropped with it, so
        // the survivors are a coherent namespace.
        let mut dropped: BTreeSet<String> = BTreeSet::new();
        for pending in std::mem::take(&mut self.pending_names) {
            let draw = match policy {
                CrashPolicy::Lose => false,
                CrashPolicy::Keep => true,
                CrashPolicy::Subset => self.rng.chance_ppm(500_000),
            };
            let touches = pending.op.touches();
            if draw && !touches.iter().any(|k| dropped.contains(k)) {
                pending.op.apply(&mut names);
            } else {
                dropped.extend(touches);
            }
        }
        let live: BTreeSet<u64> = names.values().copied().collect();
        self.inodes.retain(|id, _| live.contains(id));
        let ss = self.config.sector_size;
        let tear = self.config.tear_within_sector;
        for (id, inode) in &mut self.inodes {
            let before = (inode.data.len(), inode.pending.len());
            inode.crash(policy, tear, ss, &mut self.rng);
            self.trace.event(
                "disk",
                format_args!(
                    "crash-file inode={id} len={} hash={:016x} (was {} with {} dirty sectors)",
                    inode.data.len(),
                    fnv1a(&inode.data),
                    before.0,
                    before.1
                ),
            );
        }
        self.names = names.clone();
        self.durable_names = names;
        self.epoch += 1;
        self.trace.event(
            "disk",
            format_args!(
                "crash policy={policy:?} files={} epoch={}",
                self.names.len(),
                self.epoch
            ),
        );
    }

    /// The whole disk is gone: every call fails until [`SimDisk::replace_disk`].
    pub fn lose_disk(&mut self) {
        self.lost = true;
        self.trace.event("disk", format_args!("lost"));
    }

    /// A new, empty disk takes the place of the lost one. Handles of the old disk are stale.
    pub fn replace_disk(&mut self) {
        self.lost = false;
        self.inodes.clear();
        self.names.clear();
        self.durable_names.clear();
        self.pending_names.clear();
        self.epoch += 1;
        self.trace
            .event("disk", format_args!("replaced epoch={}", self.epoch));
    }

    /// The next `sync_data` of `path` fails (and latches the file).
    pub fn fail_next_sync_data(&mut self, path: &Path) -> DiskResult<()> {
        let id = self.named(path)?;
        self.node(id).fail_sync = true;
        Ok(())
    }

    /// The first `sync_data` of the next file created at `path` fails (and latches the file): the failure of a file
    /// that does not exist yet, such as one a later publication stages.
    pub fn fail_sync_of_next_create(&mut self, path: &Path) -> DiskResult<()> {
        self.fail_sync_on_create.insert(file_key(path)?);
        Ok(())
    }

    /// The next read of `path` fails.
    pub fn fail_next_read(&mut self, path: &Path) -> DiskResult<()> {
        let id = self.named(path)?;
        self.node(id).fail_read = true;
        Ok(())
    }

    /// The next write to `path` stores only its first `written` bytes and reports a short write.
    pub fn short_next_write(&mut self, path: &Path, written: usize) -> DiskResult<()> {
        let id = self.named(path)?;
        self.node(id).short_write = Some(written);
        Ok(())
    }

    /// The next write to `path` is acknowledged but stored at `offset` instead of where it was aimed.
    pub fn misdirect_next_write(&mut self, path: &Path, offset: u64) -> DiskResult<()> {
        let id = self.named(path)?;
        self.node(id).misdirect = Some(offset);
        Ok(())
    }

    /// Flips one bit of the medium at byte `offset` of `path`; it outlives crashes.
    pub fn flip_bit(&mut self, path: &Path, offset: u64, bit: u8) -> DiskResult<()> {
        let id = self.named(path)?;
        let ss = self.config.sector_size;
        let node = self.node(id);
        let offset = usize::try_from(offset).map_err(|_| DiskError::UnexpectedEof)?;
        if offset >= node.data.len() {
            return Err(DiskError::UnexpectedEof);
        }
        node.flip(offset, bit, ss);
        self.trace.event(
            "disk",
            format_args!("flip inode={id} offset={offset} bit={bit}"),
        );
        Ok(())
    }

    /// Configures an optional finite capacity in bytes for full-disk (`ENOSPC`) fault simulation.
    pub fn set_capacity(&mut self, capacity_bytes: Option<u64>) {
        self.capacity_bytes = capacity_bytes;
    }

    /// Configured finite capacity in bytes, if any.
    pub fn capacity(&self) -> Option<u64> {
        self.capacity_bytes
    }

    /// Total bytes currently held across all live or durably-referenced inodes on this simulated
    /// disk. Inodes unlinked or replaced by `rename` release their space once their directory
    /// update is synced (`sync_dir`) or reclaimed on `crash`, while keeping open handles readable.
    pub fn used_bytes(&self) -> u64 {
        let mut live: BTreeSet<u64> = self.names.values().copied().collect();
        live.extend(self.durable_names.values().copied());
        live.into_iter().fold(0u64, |acc, id| {
            let len = self.inodes.get(&id).map_or(0, |n| n.data.len() as u64);
            acc.saturating_add(len)
        })
    }

    /// Current [`crate::DiskSpace`] when a finite capacity is configured.
    pub fn disk_space(&self) -> Option<crate::DiskSpace> {
        let total = self.capacity_bytes?;
        let used = self.used_bytes();
        Some(crate::DiskSpace {
            total_bytes: total,
            available_bytes: total.saturating_sub(used),
        })
    }

    fn check_capacity_growth(&self, growth: u64) -> DiskResult<()> {
        if growth == 0 {
            return Ok(());
        }
        if let Some(cap) = self.capacity_bytes
            && self.used_bytes().saturating_add(growth) > cap
        {
            self.trace.event(
                "disk",
                format_args!(
                    "enospc used={} growth={} cap={cap}",
                    self.used_bytes(),
                    growth
                ),
            );
            return Err(DiskError::DiskLost);
        }
        Ok(())
    }
}

impl Disk for SimDisk {
    type File = SimFile;

    fn create(&mut self, path: &Path) -> DiskResult<SimFile> {
        self.live()?;
        let key = file_key(path)?;
        if self.names.contains_key(&key) {
            return Err(DiskError::AlreadyExists);
        }
        let inode = self.next_inode;
        self.next_inode += 1;
        self.inodes.insert(
            inode,
            Inode {
                limit: self.config.max_versions,
                ..Inode::default()
            },
        );
        self.names.insert(key.clone(), inode);
        if self.fail_sync_on_create.remove(&key)
            && let Some(node) = self.inodes.get_mut(&inode)
        {
            node.fail_sync = true;
        }
        let dir = parent_of(&key);
        self.trace
            .event("disk", format_args!("create {key} inode={inode}"));
        self.queue_name(NameOp::Create { path: key, inode }, &[dir]);
        Ok(SimFile {
            inode,
            epoch: self.epoch,
        })
    }

    fn open(&mut self, path: &Path) -> DiskResult<SimFile> {
        let inode = self.named(path)?;
        Ok(SimFile {
            inode,
            epoch: self.epoch,
        })
    }

    fn len(&self, file: SimFile) -> DiskResult<u64> {
        let id = self.inode_id(file)?;
        Ok(self.inodes[&id].data.len() as u64)
    }

    fn set_len(&mut self, file: SimFile, len: u64) -> DiskResult<()> {
        let id = self.inode_id(file)?;
        let ss = self.config.sector_size;
        let len = usize::try_from(len).map_err(|_| DiskError::InvalidPath)?;
        let cur_len = self.inodes[&id].data.len();
        self.check_capacity_growth(len.saturating_sub(cur_len) as u64)?;
        self.node(id).set_len(len, ss);
        self.trace
            .event("disk", format_args!("set_len inode={id} len={len}"));
        Ok(())
    }

    fn read_exact_at(&mut self, file: SimFile, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        let id = self.inode_id(file)?;
        let ss = self.config.sector_size;
        let faults = self.config.faults;
        let random_failure = self.rng.chance_ppm(faults.read_error_ppm);
        let flip = self.rng.chance_ppm(faults.bit_flip_ppm);
        let flip_at = if flip && !buf.is_empty() {
            Some((
                self.rng.below(buf.len() as u64) as usize,
                self.rng.below(8) as u8,
            ))
        } else {
            None
        };
        let node = self
            .inodes
            .get_mut(&id)
            .expect("the inode was checked above");
        if std::mem::take(&mut node.fail_read) || random_failure {
            self.trace.event(
                "disk",
                format_args!("read-error inode={id} offset={offset}"),
            );
            return Err(DiskError::ReadFailed);
        }
        let start = usize::try_from(offset).map_err(|_| DiskError::UnexpectedEof)?;
        let end = start
            .checked_add(buf.len())
            .ok_or(DiskError::UnexpectedEof)?;
        if end > node.data.len() {
            return Err(DiskError::UnexpectedEof);
        }
        if let Some((at, bit)) = flip_at {
            node.flip(start + at, bit, ss);
            self.trace.event(
                "disk",
                format_args!("flip inode={id} offset={} bit={bit}", start + at),
            );
        }
        buf.copy_from_slice(&node.data[start..end]);
        Ok(())
    }

    fn write_all_at(&mut self, file: SimFile, offset: u64, data: &[u8]) -> DiskResult<()> {
        let id = self.inode_id(file)?;
        let ss = self.config.sector_size;
        let faults = self.config.faults;
        self.submitted += data.len() as u64;
        let random_short = self.rng.chance_ppm(faults.short_write_ppm);
        let random_misdirect = self.rng.chance_ppm(faults.misdirected_write_ppm);
        let random_short_len = if data.is_empty() {
            0
        } else {
            self.rng.below(data.len() as u64) as usize
        };
        let random_slot = self.rng.next_u64();

        let cur_len = self.inodes[&id].data.len();
        let target_usize = usize::try_from(offset).map_err(|_| DiskError::UnexpectedEof)?;
        let end_usize = target_usize
            .checked_add(data.len())
            .ok_or(DiskError::UnexpectedEof)?;
        self.check_capacity_growth(end_usize.saturating_sub(cur_len) as u64)?;

        let node = self
            .inodes
            .get_mut(&id)
            .expect("the inode was checked above");
        let forced_short = node.short_write.take();
        let forced_misdirect = node.misdirect.take();
        let short = forced_short
            .map(|n| n.min(data.len().saturating_sub(1)))
            .or((random_short && !data.is_empty()).then_some(random_short_len));
        let stored = &data[..short.unwrap_or(data.len())];

        let mut target = usize::try_from(offset).map_err(|_| DiskError::UnexpectedEof)?;
        let mut misdirected = false;
        if let Some(wrong) = forced_misdirect {
            target = usize::try_from(wrong).map_err(|_| DiskError::UnexpectedEof)?;
            misdirected = true;
        } else if random_misdirect {
            // Another sector-aligned place in the file where the write fits.
            let room = node.data.len().saturating_sub(stored.len());
            let slots = room / ss + 1;
            if slots > 1 {
                let mut slot = (random_slot % slots as u64) as usize;
                if slot * ss == target {
                    slot = (slot + 1) % slots;
                }
                target = slot * ss;
                misdirected = true;
            }
        }
        node.write(target, stored, ss);
        self.trace.event(
            "disk",
            format_args!(
                "write inode={id} offset={offset} len={} stored={} at={target}{}",
                data.len(),
                stored.len(),
                if misdirected { " MISDIRECTED" } else { "" }
            ),
        );
        match short {
            Some(written) => Err(DiskError::ShortWrite { written }),
            None => Ok(()),
        }
    }

    fn sync_data(&mut self, file: SimFile) -> DiskResult<()> {
        let id = self.inode_id(file)?;
        let ss = self.config.sector_size;
        let random_failure = self.rng.chance_ppm(self.config.faults.sync_error_ppm);
        let node = self
            .inodes
            .get_mut(&id)
            .expect("the inode was checked above");
        if node.latched {
            self.trace
                .event("disk", format_args!("sync-refused inode={id} latched"));
            return Err(DiskError::Latched);
        }
        if std::mem::take(&mut node.fail_sync) || random_failure {
            node.latched = true;
            self.trace
                .event("disk", format_args!("sync-failed inode={id}"));
            return Err(DiskError::SyncFailed);
        }
        node.promote(ss);
        self.trace
            .event("disk", format_args!("sync_data inode={id}"));
        Ok(())
    }

    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        self.live()?;
        let key = key_of(dir)?;
        // An operation becomes durable once every directory it touches is synced and every earlier operation it
        // depends on (one sharing a path or the inode) is durable. The others stay pending, in order.
        let mut blocked: BTreeSet<String> = BTreeSet::new();
        let mut waiting = Vec::new();
        let mut applied = 0;
        for mut pending in std::mem::take(&mut self.pending_names) {
            pending.waiting.remove(&key);
            let touches = pending.op.touches();
            if pending.waiting.is_empty() && !touches.iter().any(|k| blocked.contains(k)) {
                pending.op.apply(&mut self.durable_names);
                applied += 1;
            } else {
                blocked.extend(touches);
                waiting.push(pending);
            }
        }
        self.pending_names = waiting;
        self.trace
            .event("disk", format_args!("sync_dir {key:?} applied={applied}"));
        Ok(())
    }

    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        let inode = self.named(from)?;
        let from = file_key(from)?;
        let to = file_key(to)?;
        if from == to {
            return Ok(());
        }
        self.names.remove(&from);
        self.names.insert(to.clone(), inode);
        let dirs = [parent_of(&from), parent_of(&to)];
        self.trace
            .event("disk", format_args!("rename {from} {to} inode={inode}"));
        self.queue_name(NameOp::Rename { from, to, inode }, &dirs);
        Ok(())
    }

    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        let inode = self.named(path)?;
        let key = file_key(path)?;
        self.names.remove(&key);
        let dir = parent_of(&key);
        self.trace
            .event("disk", format_args!("remove {key} inode={inode}"));
        self.queue_name(NameOp::Remove { path: key, inode }, &[dir]);
        Ok(())
    }

    fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.live()?;
        let key = key_of(dir)?;
        Ok(self
            .names
            .keys()
            .filter(|name| parent_of(name) == key)
            .map(|name| {
                name.rsplit_once('/')
                    .map_or(name.as_str(), |(_, leaf)| leaf)
                    .to_owned()
            })
            .collect())
    }

    fn bytes_submitted(&self) -> u64 {
        self.submitted
    }
}

#[cfg(test)]
mod capacity_tests {
    use super::*;

    #[test]
    fn capacity_accounts_for_overwrite_extend_shrink_remove_rename_and_crash() {
        let mut disk = SimDisk::standalone(DiskConfig::default(), Seed(42));
        disk.set_capacity(Some(1024));

        // Write 800 bytes and sync.
        let a = disk.create(Path::new("a")).expect("create a");
        disk.write_all_at(a, 0, &[1u8; 800]).expect("write 800");
        disk.sync_data(a).expect("sync a");
        disk.sync_dir(Path::new("")).expect("sync root");
        assert_eq!(disk.used_bytes(), 800);

        // Overwrite in-place does not grow used_bytes and succeeds even with < 800 free.
        disk.write_all_at(a, 100, &[2u8; 400])
            .expect("in-place overwrite fits");
        assert_eq!(disk.used_bytes(), 800);

        // Extending past capacity fails with DiskLost (ENOSPC).
        assert_eq!(
            disk.write_all_at(a, 800, &[3u8; 300]),
            Err(DiskError::DiskLost)
        );
        assert_eq!(disk.used_bytes(), 800);

        // Shrinking via set_len frees space immediately so a new write fits.
        disk.set_len(a, 200).expect("shrink a");
        assert_eq!(disk.used_bytes(), 200);
        disk.write_all_at(a, 200, &[4u8; 600])
            .expect("extend after shrink fits");
        disk.sync_data(a).expect("sync a");
        assert_eq!(disk.used_bytes(), 800);

        // Removing a durably-synced file frees its space once sync_dir commits the unlink.
        disk.remove(Path::new("a")).expect("remove a");
        assert_eq!(disk.used_bytes(), 800);
        disk.sync_dir(Path::new("")).expect("sync unlink");
        assert_eq!(disk.used_bytes(), 0);

        // Space freed by remove+sync_dir can be reused by a new 800-byte file.
        let b = disk.create(Path::new("b")).expect("create b");
        disk.write_all_at(b, 0, &[5u8; 800])
            .expect("write b after remove");
        disk.sync_data(b).expect("sync b");
        disk.sync_dir(Path::new("")).expect("sync root");
        assert_eq!(disk.used_bytes(), 800);

        // Atomic rename replacement frees the replaced inode after sync_dir.
        for round in 0..4u8 {
            let tmp = disk.create(Path::new("tmp")).expect("create tmp");
            disk.write_all_at(tmp, 0, &[round; 200]).expect("write tmp");
            disk.sync_data(tmp).expect("sync tmp");
            disk.rename(Path::new("tmp"), Path::new("b"))
                .expect("rename tmp -> b");
            disk.sync_dir(Path::new("")).expect("sync rename");
            assert_eq!(disk.used_bytes(), 200);
        }

        // Unsynced unlink before crash(Lose) keeps the durable file and its used_bytes intact.
        disk.remove(Path::new("b")).expect("unsynced remove b");
        disk.crash(CrashPolicy::Lose);
        assert_eq!(disk.used_bytes(), 200);
    }
}
