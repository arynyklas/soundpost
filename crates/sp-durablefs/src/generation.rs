//! Generation roots: the atomic switch between two complete states of one write domain.
//!
//! A write domain is a directory (`dir`) with this layout; every name below is relative to it:
//!
//! ```text
//! CURRENT                  names the live generation and the digest of its root; replaced atomically
//! root-<n>                 the checksummed generation root of generation n
//! gen-<n>/<file>           the sealed immutable files staged for generation n (flat: files directly in the directory)
//! gen-<n>/MANIFEST         the manifest segment of generation n (a sealed file too), when n adds, removes or merges
//! VERIFIED                 the verified-set record (controller ruling R-2, owner decision D15)
//! LOCK                     the domain's lock file (`flock`): never written, only locked, by the one owner
//! UNCERTAIN                the marker a latched domain leaves (best effort); refuses service until acknowledged
//! BURNED-<n>               the record of a generation number whose stage failed; the number is never used again
//! ```
//!
//! (`<n>` is the generation number in 20 decimal digits.) A generation is live only when `CURRENT` names it.
//! [`GenerationRoot::commit`] publishes generation `n` in one atomic step: every staged file is synced, every
//! directory entry that leads to them is synced, the root is written, synced and its entry synced, and only then is
//! `CURRENT` replaced ([`crate::replace_atomically_with`]). A crash at any point leaves the previous generation live,
//! or the new one with all its files.
//!
//! The root records the generation, its cut, the deny generation, the manifest segments that name its **sealed**
//! immutable files with their digests, and the identities (incarnation, format version, initial state) of its
//! **mutable** files, which their own protocols verify on reopen. Appends never rewrite the root. The sealed files of
//! a generation are the files staged in its own directory plus the files of the previous generation it keeps (all of
//! them, less [`Publication::remove`]).
//!
//! # One handle, single owner, compare-and-swap, latch and recovery (controller rulings R-13, R-14, R-15)
//!
//! **One handle by construction.** A domain is opened once with [`GenerationRoot::open`], which takes the disk by
//! value and the owner lock, and returns the only object that can touch the domain. Every operation (`stage_file`,
//! `commit`, `current`, `discard`, `acknowledge_uncertain` and the background pass) is a method of it with no disk or
//! path parameter for the domain, so a call can never act on another disk or another domain, bypass the owner lock or
//! bypass the latch below; the object cannot be cloned, and `into_disk` gives the disk back and releases the lock.
//! `tests/api.rs` checks the shape of the public functions.
//!
//! **One owner (R-13).** A write domain is owned by exactly one object, hence one process, for its whole lifetime:
//! `open` takes an exclusive, non-waiting `flock(2)` on `LOCK` ([`DurableDisk::lock_owner`]) and keeps it until the
//! object is dropped (or the process dies). A second opener, in this process or another, fails at once with
//! [`Error::Owned`]. So there is no competing writer: `commit(n, expected_current)` reads `CURRENT` and refuses unless
//! it names `expected_current`, and nothing else can move it, trample the root, `CURRENT.tmp` or `VERIFIED.tmp`, or
//! need to be told that a sync failed. In-process calls are serialized by `&mut self`. Staging of one generation
//! number belongs to the owner. (A process that forks keeps a copy of every open descriptor until it execs, so a
//! spawn racing with the drop of an owner can keep the lock for a moment: the next open then fails with `Owned` and
//! is simply retried.)
//!
//! **Store-wide latch (R-14).** A failed sync, on any file of the domain (a staged file, the staged directories, the
//! root, `CURRENT`'s temporary file, the verified-set record, whether in `commit`, `current` or a pass), or an
//! uncertain publication, latches the whole domain: every later call of the object refuses ([`Error::Latched`],
//! [`Error::Uncertain`]), **staging included**, and nothing is certified again by it. A failure before `CURRENT` is
//! touched published nothing; one while it is replaced has an unknown outcome.
//!
//! **Burned generations.** A failed stage (a sync failure while committing generation `n`, or a failed write while
//! staging it) burns `n`: it is recorded in memory and, when the disk allows, durably (`BURNED-<n>`); the number is
//! refused by `stage_file` and `commit` for every later handle. The latch marker also names every generation the
//! object staged, and the acknowledgement abandons them: it removes the staged files and roots of every unpublished
//! generation it can find (the object's own, the marker's, the burned ones and any `root-<n>`/`gen-<n>` newer than
//! the current generation), so that nothing a failed run staged can be hashed from whatever bytes survived and
//! published, even if the burn record itself was lost.
//!
//! **Failed fsync across a restart (R-15).** Linux may keep data whose write-back failed in the page cache, so a
//! restarted process can read content that never reached the medium. A latch therefore writes and syncs, best effort,
//! a small `UNCERTAIN` marker in the domain (and quarantines the domain in this process); an open that finds either
//! refuses with [`Error::NeedsAcknowledgement`] until [`GenerationRoot::acknowledge_uncertain`] is called. **Supported
//! procedure:** after a latch, take the node out of service, reboot the host (or drop its page cache), then
//! acknowledge; the acknowledgement removes the verified-set record and the marker, so the next open verifies every
//! sealed file (R-2). **Limit:** the marker is best effort; if the disk could not take it, only a reboot before the next
//! open protects, and nothing in this crate can tell a rebooted host from one that was not: acknowledging early
//! defeats the procedure, by the operator's choice.
//!
//! Generation directories are flat. A directory entry that is not a regular file (nested directory, link) is neither
//! synced nor digested, so [`GenerationRoot::commit`] refuses it rather than leave it out of a successful commit; the
//! way to stage is [`GenerationRoot::stage_file`].
//!
//! # The manifest (Task 1.6b, controller ruling R-23)
//!
//! The root does not list the sealed files: it references a **bounded number of manifest segments**, each an immutable,
//! checksummed, sealed file `gen-<n>/MANIFEST` (its length and SHA-256 are in the root, and it carries its own
//! checksum) that names the sealed files some generations added, with their digests, and the files they removed
//! again. The sealed files of a generation are the adds of its segments, oldest first, less the removals. A commit
//! writes the files it stages, **at most one new manifest segment** (the files it adds and removes: the cost of the
//! commit, not of the history), the root, `CURRENT` and the verified-set record; a commit that adds and removes
//! nothing writes no segment. [`GenerationRoot::merge_manifest`] keeps the number of segments bounded: it merges
//! [`MANIFEST_FANOUT`] neighbours of one level into one of the next (a binary-counter tiering), reading and writing at
//! most [`MERGE_BUDGET_ENTRIES`] entries, and is a generation of its own that stages no file. A cut is never refused for
//! the capacity of the manifest (ruling R-24): the cost is amortized (a tiered merge rewrites each entry once per level),
//! and a store merges before the cut when the root holds more than half of [`MAX_MANIFEST_SEGMENTS`], by merges of one
//! level that are not held to the budget ([`GenerationRoot::merge_next`] with `forced`). The segments are small, are all
//! read at every open
//! (they are the manifest) and are checked there against the root; the sealed files they name are verified as below.
//!
//! # Verification (ruling R-2)
//!
//! [`GenerationRoot::current`] validates `CURRENT`, the root and the manifest segments (a failure is
//! [`Error::Corrupt`], and the root is never silently replaced by an older generation) and verifies the content of the
//! sealed files written or changed since the last fully verified point: those of the manifest segments the verified-set
//! record does not list. A segment names its files with their digests and cannot change without its digest changing,
//! so the record lists segments, not files (ruling R-23): its size is that of the root, and it stays valid across a
//! commit (the new segment is unlisted, so its files are read at the next open) and across a merge (the merged segment
//! is listed when every segment it replaces was). The record is bound to the node-local generation root digest (the
//! root's own, or that of the generation it replaced, for the window between a commit and the record update that
//! follows it) and checksummed; a record that is absent, cannot be read, fails its checksum or is of a foreign domain,
//! format or root forces full verification before readiness. For every sealed file, verified or not, the length is
//! checked, so a missing or truncated file is found at open. A [`BackgroundPass`] re-verifies every sealed file at
//! every startup and at least daily ([`FULL_PASS_INTERVAL_MS`]); a mismatch fails the object closed
//! ([`Error::FailedClosed`]), so bit rot in an already verified file is found by the pass after readiness, not at open.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use sha2::{Digest, Sha256};
use sp_sim::{Disk, DiskError, DiskResult};

use crate::{
    CrashPoints, DurableDisk, Member, MemberGate, NoCrash, Owner, Points, ReplaceError, read_file,
    replace_atomically, replace_with_points, sync_dir_chain,
};

/// The file that names the live generation.
pub const CURRENT_FILE: &str = "CURRENT";
/// The verified-set record of the domain.
pub const VERIFIED_FILE: &str = "VERIFIED";
/// The marker a latched domain leaves (best effort): while it exists the domain is not served until
/// [`GenerationRoot::acknowledge_uncertain`].
pub const UNCERTAIN_FILE: &str = "UNCERTAIN";
/// A full background pass is due at least this often (24 hours, in milliseconds).
pub const FULL_PASS_INTERVAL_MS: u64 = 24 * 60 * 60 * 1000;

const CURRENT_MAGIC: &[u8; 4] = b"SPGC";
const ROOT_MAGIC: &[u8; 4] = b"SPGR";
const RECORD_MAGIC: &[u8; 4] = b"SPVR";
/// The format version of `CURRENT`, the root and the verified-set record (fresh version 1).
const FORMAT: u32 = 1;
/// Sealed files are read in chunks of this many bytes.
const CHUNK: u64 = 256 * 1024;
/// The longest name or path a root records.
const MAX_NAME: usize = 4096;
/// The lock file of a domain (see [`GenerationRoot`]).
pub(crate) const LOCK_FILE: &str = "LOCK";
/// The prefix of the file that records a burned generation number.
const BURNED_PREFIX: &str = "BURNED-";
/// The name of the manifest segment inside a generation directory (`gen-<n>/MANIFEST`): reserved, it cannot be staged.
pub const MANIFEST_FILE: &str = "MANIFEST";
/// This many neighbouring manifest segments of one level (and one verified status) are merged into one of the next.
pub const MANIFEST_FANOUT: usize = 4;
/// A merge reads and writes at most this many manifest entries (files added and removed), so its cost does not grow
/// with the history: segments that large stay as they are.
pub const MERGE_BUDGET_ENTRIES: u64 = 2048;
/// A root references at most this many manifest segments once merges have caught up; above it a merge ignores the
/// budget and the verified status and combines the cheapest neighbours.
pub const MAX_MANIFEST_SEGMENTS: usize = 64;
const MANIFEST_MAGIC: &[u8; 4] = b"SPGM";

/// The crash points of the `CURRENT` replacement: the generation's names for the rename and the directory sync.
const CURRENT_POINTS: Points = Points {
    temp_written: None,
    temp_synced: None,
    renamed: Some("current_replaced"),
    dir_synced: Some("current_dir_synced"),
};

/// The identity of a mutable file (an active WAL segment, the frontier file, the redb database), recorded in the root
/// and checked by that file's own protocol on reopen. The root does not digest mutable files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MutableFile {
    pub name: String,
    pub incarnation: u128,
    pub format_version: u32,
    pub initial_state: Vec<u8>,
}

/// The path (relative to the domain directory) of sealed file `file` staged for generation `n`: `gen-<n>/<file>`.
pub fn sealed_path(n: u64, file: &str) -> String {
    format!("{}/{file}", gen_dir_name(n))
}

fn gen_dir_name(n: u64) -> String {
    format!("gen-{n:020}")
}

fn root_name(n: u64) -> String {
    format!("root-{n:020}")
}

fn burned_name(n: u64) -> String {
    format!("{BURNED_PREFIX}{n:020}")
}

/// The generation number in a name of the form `<prefix><n>`.
fn numbered(name: &str, prefix: &str) -> Option<u64> {
    name.strip_prefix(prefix)?.parse().ok()
}

/// A sealed immutable file of a generation: its path relative to the domain directory (`gen-<n>/<file>`), its length
/// and the SHA-256 of its content.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SealedFile {
    pub path: String,
    pub len: u64,
    pub digest: [u8; 32],
}

/// What a commit records besides the staged files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Publication {
    /// The durable cut of the generation.
    pub cut: u64,
    /// The deny generation.
    pub deny_generation: u64,
    /// The mutable files of the generation and their identities.
    pub mutable: Vec<MutableFile>,
    /// Sealed files of the current generation that stop being live (paths as in [`SealedFile::path`]): the
    /// generation's manifest segment removes them. Every other sealed file of the current generation stays live, keeps
    /// its recorded digest and is not read again; the files staged in the new generation directory are always sealed.
    pub remove: Vec<String>,
}

/// A manifest segment of a root: an immutable, checksummed file `gen-<generation>/MANIFEST` naming the sealed files
/// some generations added, with their digests, and the files they removed again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestSegment {
    /// The generation whose directory holds the file.
    pub generation: u64,
    /// 0 for the segment of a commit; a merge writes one level above its highest input.
    pub level: u32,
    /// The files and removals the segment lists.
    pub entries: u32,
    /// The length of the file.
    pub len: u64,
    /// The SHA-256 of the file: the root's digest of the segment, and its name in the verified-set record.
    pub digest: [u8; 32],
}

impl ManifestSegment {
    /// The path of the segment's file relative to the domain directory.
    pub fn path(&self) -> String {
        sealed_path(self.generation, MANIFEST_FILE)
    }
}

/// A validated generation root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Generation {
    pub generation: u64,
    pub cut: u64,
    pub deny_generation: u64,
    /// Every sealed file of the generation, sorted by path (the manifest segments' adds less their removals).
    pub sealed: Vec<SealedFile>,
    /// The manifest segments the root references, oldest first.
    pub manifest: Vec<ManifestSegment>,
    pub mutable: Vec<MutableFile>,
    /// The SHA-256 of the root file: the node-local generation root digest the verified-set record is bound to.
    pub root_digest: [u8; 32],
    /// The root digest of the generation this one replaced, if any.
    pub parent_root_digest: Option<[u8; 32]>,
}

/// Why a verified-set record could not be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FullReason {
    /// There is no record.
    Absent,
    /// The record exists and could not be read.
    Unreadable,
    /// The record failed its checksum or is malformed.
    Corrupt,
    /// The record is of a foreign format, domain or generation root.
    Foreign,
}

/// How much of the sealed content [`GenerationRoot::current`] read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verification {
    /// The record was valid: only the files it does not list with the same digest were read.
    Incremental,
    /// Every sealed file was read, because the record was unusable.
    Full(FullReason),
}

/// The result of [`GenerationRoot::current`] for a domain that has a live generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    pub generation: Generation,
    pub verification: Verification,
    /// The sealed files whose content was read and checked at open.
    pub verified: Vec<String>,
}

/// The result of a successful [`GenerationRoot::commit`] or [`GenerationRoot::merge_manifest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Committed {
    pub generation: u64,
    pub root_digest: [u8; 32],
    /// Set when the generation is published but the verified-set record could not be advanced: the next open
    /// verifies more files, nothing is unsafe.
    pub record_error: Option<DiskError>,
    /// How many manifest segments the new root references.
    pub segments: usize,
}

/// The files of the live generation, by path relative to the domain directory (see [`GenerationRoot::live_paths`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LivePaths {
    pub generation: u64,
    /// The root file of the generation (`root-<n>`).
    pub root: String,
    /// The manifest segments the root references (`gen-<n>/MANIFEST`).
    pub manifest: Vec<String>,
    /// The sealed files of the generation (`gen-<n>/<file>`).
    pub sealed: Vec<String>,
}

/// What kind of validation failure a [`Corruption`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorruptKind {
    /// `CURRENT` fails its checksum, is malformed, or belongs to another domain.
    Current,
    /// The root fails its checksum, is malformed, or is not the one `CURRENT` names.
    Root,
    /// `CURRENT` names a root that does not exist.
    RootMissing,
    /// A sealed file named by the root does not exist.
    SealedMissing,
    /// A sealed file has another length than the root records.
    SealedLength,
    /// A sealed file's content does not hash to the digest the root records.
    SealedDigest,
    /// A manifest segment named by the root does not exist.
    ManifestMissing,
    /// A manifest segment has another length or digest than the root records, fails its own checksum, is malformed, or
    /// contradicts the segments before it (a file added twice, a removal of a file nobody added).
    Manifest,
}

/// A validation failure: what failed and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Corruption {
    pub kind: CorruptKind,
    pub detail: String,
}

/// Why a generation-root call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A disk call failed before anything was published; nothing changed.
    Disk(DiskError),
    /// The expected current generation is not the current one; nothing changed.
    Stale { current: Option<u64> },
    /// The requested generation is not newer than the current one.
    NotNewer { current: u64, requested: u64 },
    /// [`GenerationRoot::current`] has not decided the current generation yet.
    NotOpened,
    /// The arguments are invalid.
    Invalid(&'static str),
    /// `CURRENT` was being replaced and the outcome is unknown. This object refuses every call (`Uncertain`) until
    /// the domain is opened again (a new [`GenerationRoot`] and [`GenerationRoot::current`], after a restart), which
    /// reads what `CURRENT` says and decides.
    PublicationUncertain(DiskError),
    /// An earlier publication was uncertain; reopen decides.
    Uncertain,
    /// Validation failed. The root is never replaced by an older one.
    Corrupt(Corruption),
    /// A background pass found a sealed file that no longer matches; this object refuses service.
    FailedClosed(Corruption),
    /// The domain is open in another object or process: a write domain has exactly one owner for its lifetime.
    Owned,
    /// Another write domain exists above this root or below it (a `DOMAIN` identity file in an ancestor directory or
    /// in a directory under the root, ruling R-19): domains cannot nest or overlap, so no two owners can reach the
    /// same file through different roots.
    Nested,
    /// A sync failed on a file of this domain: the whole domain is latched and refuses every call.
    Latched,
    /// The domain carries an `UNCERTAIN` marker (a sync failed, or a publication was uncertain, in an earlier run):
    /// it is not served until [`GenerationRoot::acknowledge_uncertain`] is called after a host reboot or cache drop.
    NeedsAcknowledgement,
    /// The generation number was burned: a stage of it failed (a sync of its files, or a write while staging), here or
    /// in an earlier attempt. Its files are in an unknown state and a later success would not certify them, so the
    /// number can never be staged or committed again; use a higher one.
    StagedSyncFailed { generation: u64 },
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Disk(e) => write!(f, "disk: {e}"),
            Error::Stale { current } => write!(f, "the current generation is {current:?}"),
            Error::NotNewer { current, requested } => {
                write!(f, "generation {requested} is not newer than {current}")
            }
            Error::NotOpened => write!(f, "the current generation was not read yet"),
            Error::Invalid(what) => write!(f, "invalid: {what}"),
            Error::PublicationUncertain(e) => write!(f, "the publication is uncertain: {e}"),
            Error::Uncertain => write!(f, "an earlier publication is uncertain; reopen the domain"),
            Error::Corrupt(c) => write!(f, "corrupt ({:?}): {}", c.kind, c.detail),
            Error::FailedClosed(c) => write!(f, "failed closed ({:?}): {}", c.kind, c.detail),
            Error::Owned => write!(f, "the domain is owned by another object or process"),
            Error::Nested => write!(
                f,
                "another write domain lies above or below this root (a `DOMAIN` identity file): domains cannot nest or overlap"
            ),
            Error::Latched => write!(f, "a sync failed: the domain is latched"),
            Error::NeedsAcknowledgement => write!(
                f,
                "the domain is marked uncertain; acknowledge it after a reboot or cache drop"
            ),
            Error::StagedSyncFailed { generation } => write!(
                f,
                "a stage of generation {generation} failed: the number is burned, use a higher one"
            ),
        }
    }
}

impl std::error::Error for Error {}

fn corrupt(kind: CorruptKind, detail: impl Into<String>) -> Corruption {
    Corruption {
        kind,
        detail: detail.into(),
    }
}

fn sha(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

// ---------------------------------------------------------------------------------------------------------------
// Encoding: magic, format version, fields (little endian; strings and blobs carry a u32 length), then the SHA-256 of
// everything before it.

struct Enc(Vec<u8>);

impl Enc {
    fn new(magic: &[u8; 4]) -> Enc {
        let mut enc = Enc(magic.to_vec());
        enc.u32(FORMAT);
        enc
    }

    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    /// A length-prefixed byte string. The prefix is a `u32`: every caller bounds what it writes far below 4 GiB.
    fn blob(&mut self, bytes: &[u8]) {
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        self.u32(len);
        self.raw(&bytes[..len as usize]);
    }

    fn sealed(&mut self, files: &[SealedFile]) {
        self.u32(u32::try_from(files.len()).unwrap_or(u32::MAX));
        for file in files {
            self.blob(file.path.as_bytes());
            self.u64(file.len);
            self.raw(&file.digest);
        }
    }

    fn segments(&mut self, segments: &[ManifestSegment]) {
        self.u32(u32::try_from(segments.len()).unwrap_or(u32::MAX));
        for segment in segments {
            self.u64(segment.generation);
            self.u32(segment.level);
            self.u32(segment.entries);
            self.u64(segment.len);
            self.raw(&segment.digest);
        }
    }

    fn digests(&mut self, digests: &[[u8; 32]]) {
        self.u32(u32::try_from(digests.len()).unwrap_or(u32::MAX));
        for digest in digests {
            self.raw(digest);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        let digest = sha(&self.0);
        self.0.extend_from_slice(&digest);
        self.0
    }
}

struct Dec<'a> {
    bytes: &'a [u8],
    pos: usize,
}

/// Why a document did not open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bad {
    /// Too short, a failed checksum, another magic or a malformed body.
    Malformed,
    /// Intact, but of another format version.
    Version,
}

impl<'a> Dec<'a> {
    /// Checks the trailer, the magic and the format version and positions the reader at the first field.
    fn open(bytes: &'a [u8], magic: &[u8; 4]) -> Result<Dec<'a>, Bad> {
        let split = bytes.len().checked_sub(32).ok_or(Bad::Malformed)?;
        let (body, trailer) = bytes.split_at(split);
        if body.len() < 8 || sha(body) != trailer || &body[..4] != magic {
            return Err(Bad::Malformed);
        }
        let mut dec = Dec {
            bytes: body,
            pos: 4,
        };
        if dec.u32().ok_or(Bad::Malformed)? != FORMAT {
            return Err(Bad::Version);
        }
        Ok(dec)
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn digest(&mut self) -> Option<[u8; 32]> {
        self.take(32)?.try_into().ok()
    }

    fn blob(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    fn string(&mut self) -> Option<String> {
        String::from_utf8(self.blob()?.to_vec()).ok()
    }

    fn sealed(&mut self) -> Option<Vec<SealedFile>> {
        let count = self.u32()?;
        let mut files = Vec::new();
        for _ in 0..count {
            files.push(SealedFile {
                path: self.string()?,
                len: self.u64()?,
                digest: self.digest()?,
            });
        }
        Some(files)
    }

    fn segments(&mut self) -> Option<Vec<ManifestSegment>> {
        let count = self.u32()?;
        let mut segments = Vec::new();
        for _ in 0..count {
            segments.push(ManifestSegment {
                generation: self.u64()?,
                level: self.u32()?,
                entries: self.u32()?,
                len: self.u64()?,
                digest: self.digest()?,
            });
        }
        Some(segments)
    }

    fn digests(&mut self) -> Option<Vec<[u8; 32]>> {
        let count = self.u32()?;
        let mut digests = Vec::new();
        for _ in 0..count {
            digests.push(self.digest()?);
        }
        Some(digests)
    }

    fn end(&self) -> bool {
        self.pos == self.bytes.len()
    }
}

fn encode_current(generation: u64, root_digest: &[u8; 32], domain: &str) -> Vec<u8> {
    let mut enc = Enc::new(CURRENT_MAGIC);
    enc.u64(generation);
    enc.raw(root_digest);
    enc.blob(domain.as_bytes());
    enc.finish()
}

/// The generation `CURRENT` names, the digest of its root and its domain.
fn decode_current(bytes: &[u8]) -> Result<(u64, [u8; 32], String), &'static str> {
    let mut dec = Dec::open(bytes, CURRENT_MAGIC).map_err(|bad| match bad {
        Bad::Malformed => "fails its checksum or is malformed",
        Bad::Version => "is of a foreign format version",
    })?;
    let parsed = (|| Some((dec.u64()?, dec.digest()?, dec.string()?)))();
    match parsed {
        Some(fields) if dec.end() => Ok(fields),
        _ => Err("is malformed"),
    }
}

/// A root as it is in its file; the root digest is that of the file.
struct RootBody {
    domain: String,
    generation: u64,
    parent: Option<[u8; 32]>,
    cut: u64,
    deny_generation: u64,
    segments: Vec<ManifestSegment>,
    mutable: Vec<MutableFile>,
}

fn encode_root(root: &RootBody) -> Vec<u8> {
    let mut enc = Enc::new(ROOT_MAGIC);
    enc.blob(root.domain.as_bytes());
    enc.u64(root.generation);
    match &root.parent {
        Some(digest) => {
            enc.raw(&[1]);
            enc.raw(digest);
        }
        None => {
            enc.raw(&[0]);
            enc.raw(&[0; 32]);
        }
    }
    enc.u64(root.cut);
    enc.u64(root.deny_generation);
    enc.segments(&root.segments);
    enc.u32(u32::try_from(root.mutable.len()).unwrap_or(u32::MAX));
    for file in &root.mutable {
        enc.blob(file.name.as_bytes());
        enc.raw(&file.incarnation.to_le_bytes());
        enc.u32(file.format_version);
        enc.blob(&file.initial_state);
    }
    enc.finish()
}

fn decode_root(bytes: &[u8]) -> Option<RootBody> {
    let mut dec = Dec::open(bytes, ROOT_MAGIC).ok()?;
    let domain = dec.string()?;
    let generation = dec.u64()?;
    let flag = dec.take(1)?[0];
    let parent_digest = dec.digest()?;
    let parent = match flag {
        0 if parent_digest == [0; 32] => None,
        1 => Some(parent_digest),
        _ => return None,
    };
    let cut = dec.u64()?;
    let deny_generation = dec.u64()?;
    let segments = dec.segments()?;
    let count = dec.u32()?;
    let mut mutable = Vec::new();
    for _ in 0..count {
        mutable.push(MutableFile {
            name: dec.string()?,
            incarnation: u128::from_le_bytes(dec.take(16)?.try_into().ok()?),
            format_version: dec.u32()?,
            initial_state: dec.blob()?.to_vec(),
        });
    }
    dec.end().then_some(RootBody {
        domain,
        generation,
        parent,
        cut,
        deny_generation,
        segments,
        mutable,
    })
}

/// A manifest segment as it is in its file: the sealed files it adds and the paths it removes (files an older segment
/// added), each list sorted and without repeats.
struct ManifestBody {
    adds: Vec<SealedFile>,
    tombs: Vec<String>,
}

/// The checksummed bytes of a manifest segment: `SPGM`, the format version, the added files (path, length, digest), the
/// removed paths, and the SHA-256 of everything before it.
fn encode_manifest(adds: &[SealedFile], tombs: &[String]) -> Vec<u8> {
    let mut enc = Enc::new(MANIFEST_MAGIC);
    enc.sealed(adds);
    enc.u32(u32::try_from(tombs.len()).unwrap_or(u32::MAX));
    for path in tombs {
        enc.blob(path.as_bytes());
    }
    enc.finish()
}

fn decode_manifest(bytes: &[u8]) -> Option<ManifestBody> {
    let mut dec = Dec::open(bytes, MANIFEST_MAGIC).ok()?;
    let adds = dec.sealed()?;
    let count = dec.u32()?;
    let mut tombs = Vec::new();
    for _ in 0..count {
        tombs.push(dec.string()?);
    }
    let ordered =
        adds.windows(2).all(|w| w[0].path < w[1].path) && tombs.windows(2).all(|w| w[0] < w[1]);
    (dec.end() && ordered).then_some(ManifestBody { adds, tombs })
}

/// The verified-set record: the manifest segments whose sealed files are known to match their digests as of a root,
/// bound to that root's digest. A manifest segment is immutable and names its files with their digests, so the digest
/// of a segment stands for every file it adds (ruling R-23): the record is as long as the root's list of segments, not
/// as the files behind it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSet {
    pub domain: String,
    /// The generation root digest the record is bound to.
    pub root_digest: [u8; 32],
    /// The cut of that generation.
    pub cut: u64,
    /// When a background pass last re-verified every file (wall clock, milliseconds); 0 if none did.
    pub full_pass_at_ms: u64,
    /// The digests of the manifest segments whose sealed files were verified.
    pub segments: Vec<[u8; 32]>,
}

impl VerifiedSet {
    /// The checksummed bytes of the record: `SPVR`, the format version (`u32`), the domain, the root digest, the cut,
    /// the time of the last full pass, the segment digests, and the SHA-256 of everything before it.
    pub fn encode(&self) -> Vec<u8> {
        let mut enc = Enc::new(RECORD_MAGIC);
        enc.blob(self.domain.as_bytes());
        enc.raw(&self.root_digest);
        enc.u64(self.cut);
        enc.u64(self.full_pass_at_ms);
        enc.digests(&self.segments);
        enc.finish()
    }

    /// Parses a record. A checksum or structure failure is [`FullReason::Corrupt`]; a foreign format version is
    /// [`FullReason::Foreign`].
    pub fn decode(bytes: &[u8]) -> Result<VerifiedSet, FullReason> {
        let mut dec = Dec::open(bytes, RECORD_MAGIC).map_err(|bad| match bad {
            Bad::Malformed => FullReason::Corrupt,
            Bad::Version => FullReason::Foreign,
        })?;
        let parsed = (|| {
            Some(VerifiedSet {
                domain: dec.string()?,
                root_digest: dec.digest()?,
                cut: dec.u64()?,
                full_pass_at_ms: dec.u64()?,
                segments: dec.digests()?,
            })
        })();
        match parsed {
            Some(set) if dec.end() => Ok(set),
            _ => Err(FullReason::Corrupt),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------

/// The SHA-256 and length of an open file, read in chunks.
fn digest_open<D: Disk>(disk: &mut D, file: D::File) -> DiskResult<(u64, [u8; 32])> {
    let len = disk.len(file)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; usize::try_from(len.min(CHUNK)).map_err(|_| DiskError::UnexpectedEof)?];
    let mut done = 0u64;
    while done < len {
        let step =
            usize::try_from((len - done).min(CHUNK)).map_err(|_| DiskError::UnexpectedEof)?;
        disk.read_exact_at(file, done, &mut buf[..step])?;
        hasher.update(&buf[..step]);
        done += step as u64;
    }
    Ok((len, hasher.finalize().into()))
}

/// One background verification of every sealed file of the current generation.
#[derive(Debug)]
pub struct BackgroundPass {
    root_digest: [u8; 32],
    files: Vec<SealedFile>,
    segments: Vec<ManifestSegment>,
    manifest_done: bool,
    next: usize,
    done: bool,
}

/// What one [`GenerationRoot::pass_step`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PassProgress {
    /// The file was read and matches its digest.
    Verified(String),
    /// Every file matched and the verified-set record was advanced.
    Complete,
}

#[derive(Debug)]
enum State {
    /// [`GenerationRoot::current`] has not decided yet (or failed).
    Unopened,
    Open,
    /// The domain carries an `UNCERTAIN` marker or is quarantined: only [`GenerationRoot::acknowledge_uncertain`] works.
    NeedsAck,
    /// A publication of `CURRENT` has an unknown outcome.
    Uncertain,
    /// A sync failed on a file of the domain: nothing is certified any more.
    Latched,
    /// A background pass found damage.
    Failed(Corruption),
}

/// The live generation as the object holds it: what a commit needs, with no list that grows with the history except the
/// map of live sealed files (updated by the files a commit adds and removes, never rebuilt).
struct Held {
    generation: u64,
    cut: u64,
    deny_generation: u64,
    mutable: Vec<MutableFile>,
    root_digest: [u8; 32],
    /// The manifest segments of the root, oldest first.
    segments: Vec<ManifestSegment>,
    /// Every live sealed file, by path.
    live: BTreeMap<String, SealedFile>,
    /// The record as it is on disk, bound to this generation's root; `None` if it is not known to be.
    record: Option<VerifiedSet>,
}

/// What the record says about a generation.
enum Record {
    Usable(VerifiedSet),
    Unusable(FullReason),
}

/// What a publication does to the manifest.
enum Plan {
    /// A commit: the generation's own manifest segment lists the files it adds and removes.
    Delta,
    /// A merge of the manifest segments at these positions of the root into one.
    Merge(Range<usize>),
}

/// The manifest segment a merge writes.
struct Merged {
    level: u32,
    entries: u32,
    bytes: Vec<u8>,
}

/// The positions of the `segments` (oldest first) the next merge combines, as [`GenerationRoot::merge_manifest`]
/// decides: the lowest level that has [`MANIFEST_FANOUT`] neighbours of that level and of one verified status (`verified`
/// says whether the record vouches for a segment's digest; segments of different status stay apart, so that merging an
/// unverified segment never makes the verified files of its neighbours be read again at open) whose entries fit
/// [`MERGE_BUDGET_ENTRIES`], the leftmost of them. The forced variant ([`pick_merge_forced`], ruling R-24) drops the
/// budget: the tiering goes on whatever the sizes, which is what keeps the cost amortized (every merge combines
/// segments of one level, so each entry is rewritten once per level), and when no window is alike the cheapest pair of
/// one status goes (there always is one). `None`: no merge is due.
pub fn pick_merge(
    segments: &[ManifestSegment],
    verified: &dyn Fn(&[u8; 32]) -> bool,
) -> Option<Range<usize>> {
    pick_run(segments, verified, false)
}

/// [`pick_merge`] with the budget dropped and the cheapest pair of one status as the last resort (the root is above the
/// merge threshold, ruling R-24): what a cut runs before it publishes.
pub fn pick_merge_forced(
    segments: &[ManifestSegment],
    verified: &dyn Fn(&[u8; 32]) -> bool,
) -> Option<Range<usize>> {
    pick_run(segments, verified, true)
}

fn pick_run(
    segments: &[ManifestSegment],
    verified: &dyn Fn(&[u8; 32]) -> bool,
    forced: bool,
) -> Option<Range<usize>> {
    let entries =
        |window: &[ManifestSegment]| -> u64 { window.iter().map(|s| u64::from(s.entries)).sum() };
    let alike = |window: &[ManifestSegment]| -> bool {
        window
            .iter()
            .all(|s| verified(&s.digest) == verified(&window[0].digest))
    };
    let fits = |window: &[ManifestSegment]| forced || entries(window) <= MERGE_BUDGET_ENTRIES;
    let mut best: Option<(u32, usize)> = None;
    for (start, window) in segments.windows(MANIFEST_FANOUT).enumerate() {
        let level = window[0].level;
        if window.iter().all(|s| s.level == level)
            && alike(window)
            && fits(window)
            && best.is_none_or(|(l, _)| level < l)
        {
            best = Some((level, start));
        }
    }
    if let Some((_, start)) = best {
        return Some(start..start + MANIFEST_FANOUT);
    }
    if forced {
        return segments
            .windows(2)
            .enumerate()
            .filter(|(_, window)| alike(window) && fits(window))
            .min_by_key(|(_, window)| entries(window))
            .map(|(start, _)| start..start + 2);
    }
    None
}

/// The generation roots of one write domain: opened once with [`GenerationRoot::open`], which takes the lifetime owner
/// lock (R-13) and **owns the disk**. Every operation is a method of this object with no disk or path parameter for
/// the domain, so it cannot act on another disk or domain, cannot bypass the owner lock and cannot bypass the
/// store-wide latch (R-14): staging, commit, discard, the verified-set record, the background pass and the
/// acknowledgement all go through `self`. [`GenerationRoot::into_disk`] gives the disk back and releases the lock.
pub struct GenerationRoot<D: Member, C: CrashPoints = NoCrash> {
    disk: D,
    dir: PathBuf,
    domain: String,
    crash: C,
    state: State,
    held: Option<Held>,
    /// A full background pass completed since this object was opened.
    pass_done: bool,
    /// The lifetime owner lock on the domain (`LOCK`), taken by [`GenerationRoot::open`] and released when this
    /// object is dropped. No other object or process can open the domain meanwhile (ruling R-13).
    owner: Owner,
    /// Generation numbers whose staging failed in this process (also recorded durably when possible).
    burned: BTreeSet<u64>,
    /// Generation numbers this object staged files for.
    staged: BTreeSet<u64>,
    /// Existing immutable files under the domain root adopted into generation `n` without copying them into `gen-<n>/`
    /// (for example, PR-7 retained WAL segments). Keyed by generation number; cleared on commit or discard.
    adopted: BTreeMap<u64, Vec<SealedFile>>,
}

/// Domains of this process that were latched, by [`DurableDisk::domain_key`]: the fallback when the `UNCERTAIN` marker
/// could not be written (the disk is failing). An entry stays until [`GenerationRoot::acknowledge_uncertain`].
static UNCERTAIN_DOMAINS: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

pub(crate) fn check_quarantine<D: DurableDisk>(disk: &D, dir: &Path) -> Result<(), Error> {
    let quarantined = disk.domain_key(dir).is_some_and(|key| {
        UNCERTAIN_DOMAINS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&key)
    });
    if quarantined {
        Err(Error::NeedsAcknowledgement)
    } else {
        Ok(())
    }
}

pub(crate) fn quarantine<D: DurableDisk>(disk: &D, dir: &Path) {
    if let Some(key) = disk.domain_key(dir) {
        UNCERTAIN_DOMAINS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key);
    }
}

pub(crate) fn unquarantine<D: DurableDisk>(disk: &D, dir: &Path) {
    if let Some(key) = disk.domain_key(dir) {
        UNCERTAIN_DOMAINS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key);
    }
}

/// Whether a disk error is a failed sync (including a latched file): the data it covered is in an unknown state.
fn is_sync_failure(e: &DiskError) -> bool {
    matches!(e, DiskError::SyncFailed | DiskError::Latched)
}

/// Whether a failed write or sync leaves an unknown or lost disk outcome (or the underlying domain already latched).
fn write_or_sync_latches(e: &DiskError, gate: MemberGate) -> bool {
    is_sync_failure(e)
        || *e == DiskError::DiskLost
        || matches!(e, DiskError::ShortWrite { .. })
        || gate != MemberGate::Ready
}

/// Why writing the verified-set record failed, and whether the domain must be latched for it.
struct RecordFailure {
    error: DiskError,
    latch: bool,
}

impl<D: Member> GenerationRoot<D, NoCrash> {
    /// Opens the generation root of the write domain on a handle of the [`crate::Domain`] that owns it (R-16): the
    /// handle moves into the object, which lives in the domain directory itself (the object takes no path) and takes
    /// the in-process lock on that name (a second root of the domain gets [`Error::Owned`]; the file lock is the
    /// domain's). `domain` names the domain inside every record, so a record of another domain is foreign. A domain
    /// that is latched, or carries an `UNCERTAIN` marker, opens in a state where every call refuses with
    /// [`Error::NeedsAcknowledgement`] until [`crate::Domain::acknowledge_uncertain`] and a new open. Nothing else
    /// is read until [`GenerationRoot::current`]. The handle comes back with [`GenerationRoot::into_disk`].
    pub fn open(disk: D, domain: &str) -> Result<Self, Error> {
        GenerationRoot::open_with_crash(disk, domain, NoCrash)
    }
}

impl<D: Member, C: CrashPoints> GenerationRoot<D, C> {
    /// [`GenerationRoot::open`] with crash points ([`crate::GENERATION_POINTS`]).
    pub fn open_with_crash(mut disk: D, domain: &str, crash: C) -> Result<Self, Error> {
        let dir = disk.root();
        // Ownership first; the latch is looked at only under it.
        let owner = disk
            .lock_owner(&dir.join(LOCK_FILE))
            .map_err(Error::Disk)?
            .ok_or(Error::Owned)?;
        let state = match disk.gate() {
            MemberGate::Ready => State::Unopened,
            MemberGate::Latched => State::NeedsAck,
            MemberGate::Stale => {
                return Err(Error::Invalid(
                    "the handle is from before an acknowledgement: take a new one from the domain",
                ));
            }
        };
        Ok(GenerationRoot {
            disk,
            dir,
            domain: domain.to_owned(),
            crash,
            state,
            held: None,
            pass_done: false,
            owner,
            burned: BTreeSet::new(),
            staged: BTreeSet::new(),
            adopted: BTreeMap::new(),
        })
    }

    /// Gives the disk back and releases the owner lock.
    pub fn into_disk(self) -> D {
        let GenerationRoot { disk, owner, .. } = self;
        drop(owner);
        disk
    }

    /// A sync failed (or a publication is uncertain): the whole domain is latched (ruling R-14). The shared latch is
    /// set first, under the disk mutex, by [`Member::latch_domain`], which also records the marker (ruling R-15) at
    /// the domain root: every other owner of the domain refuses from then on, and every later open refuses until the
    /// operator acknowledges the domain. The marker is written best effort: the disk is failing, and when it cannot
    /// be written the in-process quarantine is all that remains, which is why the supported procedure is a host
    /// reboot before anybody opens the domain again.
    fn latch(&mut self, burn: Option<u64>) {
        if !matches!(self.state, State::Uncertain) {
            self.state = State::Latched;
        }
        self.held = None;
        self.adopted.clear();
        if let Some(n) = burn {
            self.burned.insert(n);
        }
        // The marker names every generation this object staged or burned: the acknowledgement abandons them.
        let numbers: BTreeSet<u64> = self.staged.union(&self.burned).copied().collect();
        let listed: String = numbers.iter().map(|n| format!("{n}\n")).collect();
        self.disk.latch_domain(&format!(
            "a sync failed or a publication was uncertain; acknowledge after a reboot\n{listed}"
        ));
        if let Some(n) = burn {
            self.burn(n);
        }
    }

    /// Burns generation number `n`: its staged files are in an unknown state, so it can never be staged or committed
    /// again, by this object or any later one. Recorded durably when the disk allows it (`BURNED-<n>`); the in-memory
    /// set is the fallback, and the acknowledgement abandons the staged files either way.
    fn burn(&mut self, n: u64) {
        self.burned.insert(n);
        // On the restricted path: the domain is already latched when a stage fails.
        let _ = self.disk.replace_in_root(
            &burned_name(n),
            b"the stage of this generation failed; use a higher number\n",
        );
    }

    fn is_burned(&mut self, n: u64) -> Result<bool, Error> {
        if self.burned.contains(&n) {
            return Ok(true);
        }
        match self.disk.open(&self.dir.join(burned_name(n))) {
            Ok(file) => {
                self.disk.close(file);
                Ok(true)
            }
            Err(DiskError::NotFound) => Ok(false),
            Err(e) => Err(Error::Disk(e)),
        }
    }

    fn stage_dir(&self, n: u64) -> PathBuf {
        self.dir.join(gen_dir_name(n))
    }

    /// Creates the sealed file `name` of generation `n` with `content`, without syncing: the way to stage. Staging is
    /// refused unless the domain is open and not latched (R-14), for a generation that is not newer than the current
    /// one, and for a burned number. `name` is a plain file name (not empty, not `.` or `..`, no `/`, not the reserved
    /// [`MANIFEST_FILE`]): generation directories are flat. A failed stage burns `n`: a partial file may be left, and
    /// nothing may certify it later.
    pub fn stage_file(&mut self, n: u64, name: &str, content: &[u8]) -> Result<(), Error> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name == MANIFEST_FILE
            || name.contains(['/', '\0'])
        {
            return Err(Error::Invalid(
                "a staged file is named by a plain file name (not the reserved MANIFEST): generation directories are flat",
            ));
        }
        self.require_open()?;
        self.check_new_number(n)?;
        self.staged.insert(n);
        let path = self.stage_dir(n).join(name);
        let file = match self.disk.create(&path) {
            Ok(file) => file,
            // A file of this name exists already: the caller's mistake, nothing was written.
            Err(DiskError::AlreadyExists) => return Err(Error::Disk(DiskError::AlreadyExists)),
            Err(e) => {
                self.burn(n);
                return Err(Error::Disk(e));
            }
        };
        let written = self.disk.write_all_at(file, 0, content);
        self.disk.close(file);
        if let Err(e) = written {
            self.burn(n);
            // Non-`DiskLost` short writes during staging burn `n` without latching (obligation `I-fs-14`);
            // `ENOSPC`/`EIO` (`DiskLost`), sync failures, or an already-latched domain fail closed.
            if is_sync_failure(&e)
                || e == DiskError::DiskLost
                || self.disk.gate() != MemberGate::Ready
            {
                self.latch(Some(n));
            }
            return Err(Error::Disk(e));
        }
        Ok(())
    }

    /// Adopts an existing immutable file under the domain root (`relative`, e.g. a superseded WAL segment retained
    /// read-only under PR-7) into generation `n`'s manifest without copying or rewriting it. Syncs and hashes the file
    /// once when first adopted; subsequent generations carry it in `held.live` without rehashing until `Publication::remove`
    /// drops it. Refuses paths outside the domain, paths with `.`/`..`/leading `/`/NUL, or files already sealed in the
    /// current generation.
    pub fn adopt_sealed(&mut self, n: u64, relative: &str) -> Result<SealedFile, Error> {
        if relative.is_empty()
            || relative.len() > MAX_NAME
            || relative.starts_with('/')
            || relative.ends_with('/')
            || relative.contains('\0')
            || relative
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
            || relative == MANIFEST_FILE
        {
            return Err(Error::Invalid(
                "an adopted sealed file must be named by a normalized relative path under the domain root",
            ));
        }
        self.require_open()?;
        self.check_new_number(n)?;
        if self
            .held
            .as_ref()
            .is_some_and(|held| held.live.contains_key(relative))
        {
            return Err(Error::Invalid(
                "the file is already sealed in the current generation",
            ));
        }
        if self
            .adopted
            .get(&n)
            .is_some_and(|list| list.iter().any(|f| f.path == relative))
        {
            return Err(Error::Invalid(
                "the file was already adopted for this generation",
            ));
        }
        let full = self.dir.join(relative);
        let file = self.disk.open(&full).map_err(Error::Disk)?;
        let synced = self.disk.sync_data(file);
        let digested = match synced {
            Ok(()) => digest_open(&mut self.disk, file),
            Err(e) => Err(e),
        };
        self.disk.close(file);
        let (len, digest) = match digested {
            Ok(pair) => pair,
            Err(e) => {
                if write_or_sync_latches(&e, self.disk.gate()) {
                    self.latch(Some(n));
                }
                return Err(Error::Disk(e));
            }
        };
        let sealed = SealedFile {
            path: relative.to_owned(),
            len,
            digest,
        };
        self.adopted.entry(n).or_default().push(sealed.clone());
        Ok(sealed)
    }

    /// `n` must be newer than the current generation and not burned.
    fn check_new_number(&mut self, n: u64) -> Result<(), Error> {
        if n == 0 {
            return Err(Error::Invalid("generation numbers start at 1"));
        }
        if let Some(current) = self.held.as_ref().map(|h| h.generation)
            && n <= current
        {
            return Err(Error::NotNewer {
                current,
                requested: n,
            });
        }
        if self.is_burned(n)? {
            return Err(Error::StagedSyncFailed { generation: n });
        }
        Ok(())
    }

    /// The shared state of the domain, as this object's handle sees it.
    fn check_shared(&self) -> Result<(), Error> {
        match self.disk.gate() {
            MemberGate::Ready => Ok(()),
            MemberGate::Latched => Err(if matches!(self.state, State::NeedsAck) {
                Error::NeedsAcknowledgement
            } else {
                Error::Latched
            }),
            MemberGate::Stale => Err(Error::Invalid(
                "the domain was acknowledged after this object was opened: open it again",
            )),
        }
    }

    /// Fails unless the object is open.
    fn require_open(&self) -> Result<(), Error> {
        match &self.state {
            State::Open => self.check_shared(),
            State::Unopened => Err(Error::NotOpened),
            State::NeedsAck => Err(Error::NeedsAcknowledgement),
            State::Uncertain => Err(Error::Uncertain),
            State::Latched => Err(Error::Latched),
            State::Failed(c) => Err(Error::FailedClosed(c.clone())),
        }
    }

    /// Fails if the object may not even try to (re)read the domain.
    fn require_not_refused(&self) -> Result<(), Error> {
        match &self.state {
            State::NeedsAck => Err(Error::NeedsAcknowledgement),
            State::Uncertain => Err(Error::Uncertain),
            State::Latched => Err(Error::Latched),
            State::Failed(c) => Err(Error::FailedClosed(c.clone())),
            State::Open | State::Unopened => self.check_shared(),
        }
    }

    /// The generation and root digest `CURRENT` names; `None` when there is no `CURRENT`.
    fn read_current(&mut self) -> Result<Option<(u64, [u8; 32])>, Error> {
        let bytes = match read_file(&mut self.disk, &self.dir.join(CURRENT_FILE)) {
            Ok(bytes) => bytes,
            Err(DiskError::NotFound) => return Ok(None),
            Err(e) => return Err(Error::Disk(e)),
        };
        let (generation, digest, domain) = decode_current(&bytes).map_err(|why| {
            Error::Corrupt(corrupt(
                CorruptKind::Current,
                format!("{CURRENT_FILE} {why}"),
            ))
        })?;
        if domain != self.domain {
            return Err(Error::Corrupt(corrupt(
                CorruptKind::Current,
                format!(
                    "{CURRENT_FILE} belongs to domain {domain:?}, not {:?}",
                    self.domain
                ),
            )));
        }
        Ok(Some((generation, digest)))
    }

    fn load_root(
        &mut self,
        generation: u64,
        digest: [u8; 32],
    ) -> Result<(RootBody, [u8; 32]), Error> {
        let name = root_name(generation);
        let bytes = match read_file(&mut self.disk, &self.dir.join(&name)) {
            Ok(bytes) => bytes,
            Err(DiskError::NotFound) => {
                return Err(Error::Corrupt(corrupt(
                    CorruptKind::RootMissing,
                    format!("{CURRENT_FILE} names {name}, which does not exist"),
                )));
            }
            Err(e) => return Err(Error::Disk(e)),
        };
        let bad = |why: &str| Error::Corrupt(corrupt(CorruptKind::Root, format!("{name} {why}")));
        let root_digest = sha(&bytes);
        if root_digest != digest {
            return Err(bad("is not the root CURRENT names (digest differs)"));
        }
        let body = decode_root(&bytes).ok_or_else(|| bad("fails its checksum or is malformed"))?;
        if body.generation != generation || body.domain != self.domain {
            return Err(bad("is of another generation or domain"));
        }
        // a manifest segment lives in the directory of a generation that is not later than the root's, once
        let mut directories = BTreeSet::new();
        if body.segments.iter().any(|s| {
            s.generation == 0 || s.generation > generation || !directories.insert(s.generation)
        }) {
            return Err(bad(
                "lists a manifest segment twice, or one of a later generation",
            ));
        }
        Ok((body, root_digest))
    }

    fn load_record(&mut self, root_digest: [u8; 32], parent: Option<[u8; 32]>) -> Record {
        let bytes = match read_file(&mut self.disk, &self.dir.join(VERIFIED_FILE)) {
            Ok(bytes) => bytes,
            Err(DiskError::NotFound) => return Record::Unusable(FullReason::Absent),
            Err(_) => return Record::Unusable(FullReason::Unreadable),
        };
        match VerifiedSet::decode(&bytes) {
            Err(reason) => Record::Unusable(reason),
            Ok(set) => {
                let bound = set.root_digest == root_digest || Some(set.root_digest) == parent;
                if set.domain == self.domain && bound {
                    Record::Usable(set)
                } else {
                    Record::Unusable(FullReason::Foreign)
                }
            }
        }
    }

    /// Writes the record; a failed write leaves the old record or the new one (replace is atomic).
    fn write_record(&mut self, set: &VerifiedSet) -> Result<(), RecordFailure> {
        replace_atomically(&mut self.disk, &self.dir, VERIFIED_FILE, &set.encode()).map_err(|e| {
            match e {
                ReplaceError::Unchanged(error) => RecordFailure {
                    latch: is_sync_failure(&error),
                    error,
                },
                ReplaceError::Uncertain(error) => RecordFailure { error, latch: true },
            }
        })
    }

    /// Checks the length of one sealed file and, if `read`, its content.
    fn check_sealed(&mut self, file: &SealedFile, read: bool) -> Result<(), Error> {
        let handle = match self.disk.open(&self.dir.join(&file.path)) {
            Ok(handle) => handle,
            Err(DiskError::NotFound) => {
                return Err(Error::Corrupt(corrupt(
                    CorruptKind::SealedMissing,
                    format!("{} does not exist", file.path),
                )));
            }
            Err(e) => return Err(Error::Disk(e)),
        };
        let result = if read {
            digest_open(&mut self.disk, handle).map(|(len, digest)| (len, Some(digest)))
        } else {
            self.disk.len(handle).map(|len| (len, None))
        };
        self.disk.close(handle);
        let (len, digest) = result.map_err(Error::Disk)?;
        if len != file.len {
            return Err(Error::Corrupt(corrupt(
                CorruptKind::SealedLength,
                format!(
                    "{} has {len} bytes, the root records {}",
                    file.path, file.len
                ),
            )));
        }
        if digest.is_some_and(|digest| digest != file.digest) {
            return Err(Error::Corrupt(corrupt(
                CorruptKind::SealedDigest,
                format!("{} does not match the digest the root records", file.path),
            )));
        }
        Ok(())
    }

    /// Reads and validates the live generation, verifies what the verified point does not cover and records the new
    /// verified point. `Ok(None)` is a domain with no generation yet. This is the open of the domain and, after an
    /// acknowledgement, the decision after an uncertain publication.
    pub fn current(&mut self) -> Result<Option<Opened>, Error> {
        self.require_not_refused()?;
        // Until this call succeeds nothing is open: a commit on top of an unvalidated root is refused.
        self.state = State::Unopened;
        self.held = None;
        self.pass_done = false;

        let Some((n, digest)) = self.read_current()? else {
            self.state = State::Open;
            return Ok(None);
        };
        let (body, root_digest) = self.load_root(n, digest)?;
        let record = self.load_record(root_digest, body.parent);
        let (trusted, verification): (Option<&VerifiedSet>, Verification) = match &record {
            Record::Usable(set) => (Some(set), Verification::Incremental),
            Record::Unusable(reason) => (None, Verification::Full(*reason)),
        };
        // The manifest segments are always read (they are the manifest) and checked against the root; the record
        // vouches for the sealed files of the segments it lists.
        let known: BTreeSet<[u8; 32]> = trusted
            .map(|set| set.segments.iter().copied().collect())
            .unwrap_or_default();
        let folded = self.fold_manifest(&body.segments)?;

        let mut verified = Vec::new();
        for (path, (file, at)) in &folded {
            let covered = known.contains(&body.segments[*at].digest);
            self.check_sealed(file, !covered)?;
            if !covered {
                verified.push(path.clone());
            }
        }

        // The verified point now covers every sealed file of this generation.
        let all: Vec<[u8; 32]> = body.segments.iter().map(|s| s.digest).collect();
        let unchanged =
            trusted.is_some_and(|set| set.root_digest == root_digest && set.segments == all);
        let record = match (unchanged, trusted) {
            (true, Some(set)) => set.clone(),
            _ => {
                let set = VerifiedSet {
                    domain: self.domain.clone(),
                    root_digest,
                    cut: body.cut,
                    full_pass_at_ms: trusted.map_or(0, |set| set.full_pass_at_ms),
                    segments: all,
                };
                if let Err(failure) = self.write_record(&set) {
                    if failure.latch {
                        self.latch(None);
                    }
                    return Err(Error::Disk(failure.error));
                }
                set
            }
        };
        let live: BTreeMap<String, SealedFile> = folded
            .into_iter()
            .map(|(path, (file, _))| (path, file))
            .collect();
        let generation = Generation {
            generation: n,
            cut: body.cut,
            deny_generation: body.deny_generation,
            sealed: live.values().cloned().collect(),
            manifest: body.segments.clone(),
            mutable: body.mutable.clone(),
            root_digest,
            parent_root_digest: body.parent,
        };
        self.held = Some(Held {
            generation: n,
            cut: body.cut,
            deny_generation: body.deny_generation,
            mutable: body.mutable,
            root_digest,
            segments: body.segments,
            live,
            record: Some(record),
        });
        self.state = State::Open;
        Ok(Some(Opened {
            generation,
            verification,
            verified,
        }))
    }

    /// Publishes generation `n`, a compare-and-swap against `expected_current` (the generation
    /// [`GenerationRoot::current`] or the last commit of this object saw): a stale expectation is refused and changes
    /// nothing. The sealed files of the generation are those of the current generation, less `publication.remove`,
    /// plus the files this object staged for `n` ([`GenerationRoot::stage_file`]). The commit hands the disk the
    /// staged files, at most one manifest segment (`gen-<n>/MANIFEST`, naming the files the generation adds and
    /// removes), the root, `CURRENT` and the verified-set record: nothing in it depends on how many files were sealed
    /// before.
    pub fn commit(
        &mut self,
        n: u64,
        expected_current: Option<u64>,
        publication: &Publication,
    ) -> Result<Committed, Error> {
        self.publish(n, expected_current, publication, Plan::Delta)
    }

    /// Merges the manifest segments of the current generation, if a merge is due ([`MANIFEST_FANOUT`] neighbours of
    /// one level and one verified status, within [`MERGE_BUDGET_ENTRIES`]; above half of [`MAX_MANIFEST_SEGMENTS`] also
    /// two neighbours of one status within the budget, whatever their levels; with `forced`, the root being at capacity,
    /// the same without the budget), as generation `n`: a generation of its own, with the cut, the deny generation, the
    /// mutable files and the sealed files of the current one, whose root references one new manifest segment instead of
    /// the ones it merges. The inputs are read back and checked against the digests the root records, the merged segment
    /// is a sealed file like any other (synced, digested, verified at the next open unless the record vouches for every
    /// input), and the verified-set record carries over for every segment that stays and for the merged one when all its
    /// inputs were verified. At most one merge per call, never mixing verified and unverified segments. The cost bound
    /// is amortized (ruling R-24): a tiered merge rewrites each file's entry once per level, O(log N) times over its life;
    /// an ordinary merge stays within the budget, a forced one may exceed it. A failed merge is a fault of the domain: a
    /// failed sync latches it (R-14), another failed disk call latches it too (a failed write is an unknown outcome),
    /// and damage found in the inputs fails the object closed. A call refused for resources before any byte of a
    /// published file was written ([`DiskError::Exhausted`] of an open, a create or a probe: R-34, R-39) latches nothing:
    /// the staging is abandoned, the previous generation stays current and the merge can be repeated. `Ok(None)`:
    /// nothing is due, and nothing was written.
    pub fn merge_manifest(
        &mut self,
        n: u64,
        expected_current: Option<u64>,
    ) -> Result<Option<Committed>, Error> {
        self.merge_with(n, expected_current, false)
    }

    fn merge_with(
        &mut self,
        n: u64,
        expected_current: Option<u64>,
        forced: bool,
    ) -> Result<Option<Committed>, Error> {
        self.require_open()?;
        let Some(run) = self.merge_run(forced) else {
            return Ok(None);
        };
        let publication = match self.held.as_ref() {
            Some(held) => Publication {
                cut: held.cut,
                deny_generation: held.deny_generation,
                mutable: held.mutable.clone(),
                remove: Vec::new(),
            },
            None => return Ok(None),
        };
        let result = self.publish(n, expected_current, &publication, Plan::Merge(run));
        // a merge is optional work, but a fault in it is a fault of the domain (R-14): a failed disk call that is not a
        // sync latches it, and damage found in the inputs fails the object closed. A refusal for resources (R-34, R-39:
        // an open, a create or a probe that no descriptor or memory was left for) wrote no byte of any published file:
        // the staging is abandoned, the previous generation stays current, and the merge can be repeated.
        match &result {
            Err(Error::Disk(DiskError::Exhausted)) if matches!(self.state, State::Open) => {
                let _ = self.discard(n);
            }
            Err(Error::Disk(_)) if matches!(self.state, State::Open) => self.latch(Some(n)),
            Err(Error::Corrupt(damage)) => {
                self.state = State::Failed(damage.clone());
                self.disk.fail_closed_domain();
            }
            _ => {}
        }
        result.map(Some)
    }

    /// [`GenerationRoot::merge_manifest`] as generation [`GenerationRoot::next_generation`], with the allocation inside
    /// the same fault boundary: a failed disk call while the burned numbers are looked up latches the domain too,
    /// except a refusal for resources ([`DiskError::Exhausted`]): the lookup only opens `BURNED-<n>` files, so nothing
    /// was written and the call can be repeated (ruling R-34).
    pub fn merge_next(
        &mut self,
        expected_current: Option<u64>,
        forced: bool,
    ) -> Result<Option<Committed>, Error> {
        let n = match self.next_generation() {
            Ok(n) => n,
            Err(e @ Error::Disk(DiskError::Exhausted)) => return Err(e),
            Err(e @ Error::Disk(_)) => {
                if matches!(self.state, State::Open) {
                    self.latch(None);
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        self.merge_with(n, expected_current, forced)
    }

    /// How many manifest segments the root of the current generation references.
    pub fn manifest_segments(&self) -> usize {
        self.held.as_ref().map_or(0, |h| h.segments.len())
    }

    /// The files the live generation keeps, by path relative to the domain directory (its root, the manifest segments
    /// the root references and its sealed files): what a reclamation of superseded files must not touch. `None` before
    /// [`GenerationRoot::current`] found a generation.
    pub fn live_paths(&self) -> Option<LivePaths> {
        self.held.as_ref().map(|h| LivePaths {
            generation: h.generation,
            root: root_name(h.generation),
            manifest: h.segments.iter().map(ManifestSegment::path).collect(),
            sealed: h.live.keys().cloned().collect(),
        })
    }

    /// The number the next generation takes: the one after the current generation, or above it when the numbers in
    /// between are burned (a failed stage of a merge or a cut burns its number for good, and the acknowledgement keeps
    /// the record, so the generation after it is never the burned one).
    pub fn next_generation(&mut self) -> Result<u64, Error> {
        self.require_open()?;
        let mut n = self.held.as_ref().map_or(0, |h| h.generation) + 1;
        while self.is_burned(n)? {
            n += 1;
        }
        Ok(n)
    }

    /// The one publication: a commit (`Plan::Delta`) or a manifest merge (`Plan::Merge`).
    fn publish(
        &mut self,
        n: u64,
        expected_current: Option<u64>,
        publication: &Publication,
        plan: Plan,
    ) -> Result<Committed, Error> {
        self.require_open()?;
        // The swap is checked against the disk, under the owner lock.
        let on_disk = self.read_current()?.map(|(generation, _)| generation);
        let held_generation = self.held.as_ref().map(|h| h.generation);
        if on_disk != held_generation || on_disk != expected_current {
            return Err(Error::Stale { current: on_disk });
        }
        if n == 0 {
            return Err(Error::Invalid("generation numbers start at 1"));
        }
        if let Some(current) = on_disk
            && n <= current
        {
            return Err(Error::NotNewer {
                current,
                requested: n,
            });
        }
        self.validate(publication)?;
        // A burned number is never committed: what was staged under it failed to sync, here or in an earlier run.
        if self.is_burned(n)? {
            return Err(Error::StagedSyncFailed { generation: n });
        }
        // The segment of a merge is built from the segments it replaces (read back and checked), before anything is
        // staged.
        let merged = match &plan {
            Plan::Merge(run) => Some(self.merge_body(run)?),
            Plan::Delta => None,
        };

        // Phase 1: nothing is published yet; any failure leaves the previous generation live and is a plain error.
        let staging = self.stage_dir(n);
        // A manifest segment left by an earlier unpublished attempt at this generation is not reused.
        match self.disk.remove(&staging.join(MANIFEST_FILE)) {
            Ok(()) | Err(DiskError::NotFound) => {}
            Err(e) => return Err(Error::Disk(e)),
        }
        let names = self.disk.list(&staging).map_err(Error::Disk)?;
        if merged.is_some() && !names.is_empty() {
            return Err(Error::Invalid(
                "a manifest merge is a generation of its own: it stages no files",
            ));
        }
        // Generation directories are flat. Anything else in one (a subdirectory, a link) would be neither synced nor
        // digested, so a successful commit would silently leave it out: it is refused instead.
        if !self
            .disk
            .list_other(&staging)
            .map_err(Error::Disk)?
            .is_empty()
        {
            return Err(Error::Invalid(
                "a staged generation directory holds something other than regular files: nested entries are not supported",
            ));
        }
        for name in &names {
            let file = self.disk.open(&staging.join(name)).map_err(Error::Disk)?;
            let synced = self.disk.sync_data(file);
            self.disk.close(file);
            if let Err(e) = synced {
                // The data of this file is in an unknown state, and a later success would certify nothing.
                if write_or_sync_latches(&e, self.disk.gate()) {
                    self.latch(Some(n));
                }
                return Err(Error::Disk(e));
            }
        }
        self.crash.hit("staged_files_synced");
        if !names.is_empty() {
            // The files' entries in their directory, that directory's entry, and so on up to the root.
            if let Err(e) = sync_dir_chain(&mut self.disk, &staging) {
                if is_sync_failure(&e) || e == DiskError::DiskLost || e == DiskError::Exhausted {
                    self.latch(Some(n));
                }
                return Err(Error::Disk(e));
            }
        }
        self.crash.hit("staged_dirs_synced");

        let mut adds = Vec::with_capacity(names.len());
        for name in &names {
            let file = self.disk.open(&staging.join(name)).map_err(Error::Disk)?;
            let digested = digest_open(&mut self.disk, file);
            self.disk.close(file);
            let (len, digest) = digested.map_err(Error::Disk)?;
            adds.push(SealedFile {
                path: sealed_path(n, name),
                len,
                digest,
            });
        }
        if let Some(adopted) = self.adopted.remove(&n) {
            if merged.is_some() && !adopted.is_empty() {
                return Err(Error::Invalid(
                    "a manifest merge is a generation of its own: it adopts no files",
                ));
            }
            adds.extend(adopted);
        }
        adds.sort_by(|a, b| a.path.cmp(&b.path));
        if adds.windows(2).any(|w| w[0].path == w[1].path) {
            return Err(Error::Invalid("a sealed file path was listed twice"));
        }
        let mut removes = publication.remove.clone();
        removes.sort();

        // The manifest segment of the generation: what it adds and removes (a commit), or what its inputs add and
        // remove once merged. A generation that adds and removes nothing has none.
        let manifest: Option<(u32, u32, Vec<u8>)> = match &merged {
            Some(m) => (m.entries > 0).then(|| (m.level, m.entries, m.bytes.clone())),
            None => {
                let entries = u32::try_from(adds.len() + removes.len()).unwrap_or(u32::MAX);
                (entries > 0).then(|| (0, entries, encode_manifest(&adds, &removes)))
            }
        };
        let segment = manifest
            .as_ref()
            .map(|(level, entries, bytes)| ManifestSegment {
                generation: n,
                level: *level,
                entries: *entries,
                len: bytes.len() as u64,
                digest: sha(bytes),
            });
        let merging = matches!(plan, Plan::Merge(_));
        if let Some((_, _, bytes)) = &manifest {
            let file = self
                .disk
                .create(&staging.join(MANIFEST_FILE))
                .map_err(Error::Disk)?;
            let written = self
                .disk
                .write_all_at(file, 0, bytes)
                .and_then(|()| self.disk.sync_data(file));
            self.disk.close(file);
            if let Err(e) = written {
                // a refused write or sync reached the file: for a merge, whose refusals of an open or a create latch
                // nothing, it is the unknown outcome (R-39), and the merge's caller must not take it for a refusal
                if write_or_sync_latches(&e, self.disk.gate())
                    || (merging && e == DiskError::Exhausted)
                {
                    self.latch(Some(n));
                }
                return Err(Error::Disk(e));
            }
            // its entry in the generation directory, like the staged files'
            if let Err(e) = sync_dir_chain(&mut self.disk, &staging) {
                if is_sync_failure(&e) || e == DiskError::DiskLost || e == DiskError::Exhausted {
                    self.latch(Some(n));
                }
                return Err(Error::Disk(e));
            }
        }
        self.crash.hit("manifest_written");

        let mut segments: Vec<ManifestSegment> = self
            .held
            .as_ref()
            .map(|h| h.segments.clone())
            .unwrap_or_default();
        // the merged segment is as verified as its inputs all were
        let mut merged_verified = None;
        match &plan {
            Plan::Delta => segments.extend(segment.iter().cloned()),
            Plan::Merge(run) => {
                let known: BTreeSet<[u8; 32]> = self
                    .held
                    .as_ref()
                    .and_then(|h| h.record.as_ref())
                    .map(|r| r.segments.iter().copied().collect())
                    .unwrap_or_default();
                if segments[run.clone()]
                    .iter()
                    .all(|s| known.contains(&s.digest))
                {
                    merged_verified = segment.as_ref().map(|s| s.digest);
                }
                segments.splice(run.clone(), segment.iter().cloned());
            }
        }

        let parent = self.held.as_ref().map(|h| h.root_digest);
        let root_bytes = encode_root(&RootBody {
            domain: self.domain.clone(),
            generation: n,
            parent,
            cut: publication.cut,
            deny_generation: publication.deny_generation,
            segments: segments.clone(),
            mutable: publication.mutable.clone(),
        });
        let root_digest = sha(&root_bytes);
        let root_path = self.dir.join(root_name(n));
        // A root left by an earlier unpublished attempt at this generation is not reused.
        match self.disk.remove(&root_path) {
            Ok(()) | Err(DiskError::NotFound) => {}
            Err(e) => return Err(Error::Disk(e)),
        }
        let file = self.disk.create(&root_path).map_err(Error::Disk)?;
        let written = self
            .disk
            .write_all_at(file, 0, &root_bytes)
            .and_then(|()| self.disk.sync_data(file));
        self.disk.close(file);
        if let Err(e) = written {
            if write_or_sync_latches(&e, self.disk.gate()) || (merging && e == DiskError::Exhausted)
            {
                self.latch(Some(n));
            }
            return Err(Error::Disk(e));
        }
        // The root's entry (and, on the first commit, the domain directory's own) must be durable before CURRENT can
        // name the root: a crash must never keep the rename of CURRENT and lose the create of the root.
        if let Err(e) = sync_dir_chain(&mut self.disk, &self.dir) {
            if is_sync_failure(&e) || e == DiskError::DiskLost || e == DiskError::Exhausted {
                self.latch(Some(n));
            }
            return Err(Error::Disk(e));
        }
        self.crash.hit("root_written");

        // Phase 2: the switch. A failure from here on has an unknown outcome unless CURRENT was not touched.
        let current_bytes = encode_current(n, &root_digest, &self.domain);
        match replace_with_points(
            &mut self.disk,
            &self.crash,
            &self.dir,
            CURRENT_FILE,
            &current_bytes,
            &CURRENT_POINTS,
        ) {
            Ok(()) => {}
            Err(ReplaceError::Unchanged(e)) => {
                if write_or_sync_latches(&e, self.disk.gate()) {
                    self.latch(Some(n));
                }
                return Err(Error::Disk(e));
            }
            Err(ReplaceError::Uncertain(e)) => {
                self.state = State::Uncertain;
                self.latch(Some(n));
                return Err(Error::PublicationUncertain(e));
            }
        }

        let (record, failure) =
            self.advance_record(root_digest, publication.cut, &segments, merged_verified);
        let mut live = self.held.take().map(|h| h.live).unwrap_or_default();
        for path in &removes {
            live.remove(path);
        }
        for file in adds {
            live.insert(file.path.clone(), file);
        }
        let segment_count = segments.len();
        self.held = Some(Held {
            generation: n,
            cut: publication.cut,
            deny_generation: publication.deny_generation,
            mutable: publication.mutable.clone(),
            root_digest,
            segments,
            live,
            record,
        });
        let mut record_error = None;
        if let Some(failure) = failure {
            if failure.latch {
                self.latch(None);
            }
            record_error = Some(failure.error);
        }
        Ok(Committed {
            generation: n,
            root_digest,
            record_error,
            segments: segment_count,
        })
    }

    /// Checks the publication against the current generation.
    fn validate(&self, publication: &Publication) -> Result<(), Error> {
        let mut names = BTreeSet::new();
        for file in &publication.mutable {
            if file.name.is_empty() || file.name.len() > MAX_NAME {
                return Err(Error::Invalid(
                    "a mutable file needs a name of 1 to 4096 bytes",
                ));
            }
            if !names.insert(file.name.as_str()) {
                return Err(Error::Invalid("two mutable files have the same name"));
            }
        }
        let mut seen = BTreeSet::new();
        for path in &publication.remove {
            if !seen.insert(path.as_str()) {
                return Err(Error::Invalid("a removed file is listed twice"));
            }
            if !self
                .held
                .as_ref()
                .is_some_and(|held| held.live.contains_key(path))
            {
                return Err(Error::Invalid(
                    "a removed file is not sealed in the current generation",
                ));
            }
        }
        Ok(())
    }

    /// The manifest segments the next merge would combine, if one is due (`forced`: the root is at capacity).
    fn merge_run(&self, forced: bool) -> Option<Range<usize>> {
        let held = self.held.as_ref()?;
        let known: BTreeSet<[u8; 32]> = held
            .record
            .iter()
            .flat_map(|record| record.segments.iter().copied())
            .collect();
        pick_run(&held.segments, &|digest| known.contains(digest), forced)
    }

    /// Reads manifest segment `segment` and checks its length, its digest (the root's) and its own checksum.
    fn read_manifest(&mut self, segment: &ManifestSegment) -> Result<ManifestBody, Error> {
        let path = segment.path();
        let bytes = match read_file(&mut self.disk, &self.dir.join(&path)) {
            Ok(bytes) => bytes,
            Err(DiskError::NotFound) => {
                return Err(Error::Corrupt(corrupt(
                    CorruptKind::ManifestMissing,
                    format!("{path} does not exist"),
                )));
            }
            Err(e) => return Err(Error::Disk(e)),
        };
        let bad =
            |why: &str| Error::Corrupt(corrupt(CorruptKind::Manifest, format!("{path} {why}")));
        if bytes.len() as u64 != segment.len || sha(&bytes) != segment.digest {
            return Err(bad("does not match the length and digest the root records"));
        }
        let body =
            decode_manifest(&bytes).ok_or_else(|| bad("fails its checksum or is malformed"))?;
        if (body.adds.len() + body.tombs.len()) as u64 != u64::from(segment.entries) {
            return Err(bad("holds another number of entries than the root records"));
        }
        Ok(body)
    }

    /// The sealed files the manifest segments name, each with the position of the segment that adds it: the adds
    /// of every segment, oldest first, less the files a newer segment removes.
    fn fold_manifest(
        &mut self,
        segments: &[ManifestSegment],
    ) -> Result<BTreeMap<String, (SealedFile, usize)>, Error> {
        let mut live: BTreeMap<String, (SealedFile, usize)> = BTreeMap::new();
        for (at, segment) in segments.iter().enumerate() {
            let body = self.read_manifest(segment)?;
            let bad = |detail: String| {
                Error::Corrupt(corrupt(
                    CorruptKind::Manifest,
                    format!("{}: {detail}", segment.path()),
                ))
            };
            // a segment removes files of older segments only
            for path in &body.tombs {
                if live.remove(path).is_none() {
                    return Err(bad(format!("removes {path}, which no older segment adds")));
                }
            }
            for file in body.adds {
                let path = file.path.clone();
                if live.insert(path.clone(), (file, at)).is_some() {
                    return Err(bad(format!("adds {path}, which is sealed already")));
                }
            }
        }
        Ok(live)
    }

    /// The manifest segment that replaces the `run` of the current generation: the adds of its inputs less the
    /// files a later input removes, and the removals that reach an older segment than the run's first. The inputs are
    /// read back and checked against the root.
    fn merge_body(&mut self, run: &Range<usize>) -> Result<Merged, Error> {
        let inputs: Vec<ManifestSegment> = self
            .held
            .as_ref()
            .and_then(|held| held.segments.get(run.clone()))
            .map(<[ManifestSegment]>::to_vec)
            .ok_or(Error::Invalid(
                "the merge run is not in the current generation",
            ))?;
        let mut adds: BTreeMap<String, SealedFile> = BTreeMap::new();
        let mut tombs: BTreeSet<String> = BTreeSet::new();
        for segment in &inputs {
            let body = self.read_manifest(segment)?;
            for path in body.tombs {
                if adds.remove(&path).is_none() {
                    tombs.insert(path);
                }
            }
            for file in body.adds {
                let path = file.path.clone();
                if adds.insert(path.clone(), file).is_some() {
                    return Err(Error::Corrupt(corrupt(
                        CorruptKind::Manifest,
                        format!("{}: adds {path} twice", segment.path()),
                    )));
                }
            }
        }
        if run.start == 0 && !tombs.is_empty() {
            return Err(Error::Corrupt(corrupt(
                CorruptKind::Manifest,
                "the oldest segments remove files that no segment adds",
            )));
        }
        let adds: Vec<SealedFile> = adds.into_values().collect();
        let tombs: Vec<String> = tombs.into_iter().collect();
        Ok(Merged {
            level: inputs.iter().map(|s| s.level).max().unwrap_or(0) + 1,
            entries: u32::try_from(adds.len() + tombs.len()).unwrap_or(u32::MAX),
            bytes: encode_manifest(&adds, &tombs),
        })
    }

    /// After a publication: the record of the previous generation, carried over to the new root for the manifest
    /// segments that stay as they were (and the merged one, when `merged` names it: all its inputs were verified).
    /// Written only if there was a record to carry; a failure is reported, not fatal.
    fn advance_record(
        &mut self,
        root_digest: [u8; 32],
        cut: u64,
        segments: &[ManifestSegment],
        merged: Option<[u8; 32]>,
    ) -> (Option<VerifiedSet>, Option<RecordFailure>) {
        let Some(old) = self.held.as_ref().and_then(|h| h.record.as_ref()) else {
            return (None, None);
        };
        let known: BTreeSet<[u8; 32]> = old.segments.iter().copied().collect();
        let set = VerifiedSet {
            domain: self.domain.clone(),
            root_digest,
            cut,
            full_pass_at_ms: old.full_pass_at_ms,
            segments: segments
                .iter()
                .map(|s| s.digest)
                .filter(|digest| known.contains(digest) || Some(*digest) == merged)
                .collect(),
        };
        match self.write_record(&set) {
            Ok(()) => (Some(set), None),
            Err(failure) => (None, Some(failure)),
        }
    }

    /// Removes what an unpublished attempt left for generation `n` (its staged files and its root). Refuses a
    /// generation that is not newer than the current one. The removals are not synced: a leftover that comes back
    /// after a crash is unpublished too, and is discarded again.
    pub fn discard(&mut self, n: u64) -> Result<(), Error> {
        self.require_open()?;
        let on_disk = self.read_current()?.map(|(generation, _)| generation);
        if n == 0 || on_disk.is_some_and(|current| n <= current) {
            return Err(Error::Invalid(
                "only a generation newer than the current one can be discarded",
            ));
        }
        self.adopted.remove(&n);
        let staging = self.stage_dir(n);
        for name in self.disk.list(&staging).map_err(Error::Disk)? {
            match self.disk.remove(&staging.join(name)) {
                Ok(()) | Err(DiskError::NotFound) => {}
                Err(e) => return Err(Error::Disk(e)),
            }
        }
        match self.disk.remove(&self.dir.join(root_name(n))) {
            Ok(()) | Err(DiskError::NotFound) => Ok(()),
            Err(e) => Err(Error::Disk(e)),
        }
    }

    /// Whether a full background pass is due: at every startup (none completed since this object was opened) and
    /// when the last one is older than [`FULL_PASS_INTERVAL_MS`]. `now_ms` is the wall clock in milliseconds.
    pub fn pass_due(&self, now_ms: u64) -> bool {
        if !self.pass_done {
            return true;
        }
        self.held
            .as_ref()
            .and_then(|h| h.record.as_ref())
            .is_none_or(|record| {
                now_ms.saturating_sub(record.full_pass_at_ms) >= FULL_PASS_INTERVAL_MS
            })
    }

    /// A pass over every sealed file of the current generation; `None` if there is none.
    pub fn background_pass(&self) -> Result<Option<BackgroundPass>, Error> {
        self.require_open()?;
        Ok(self.held.as_ref().map(|held| BackgroundPass {
            root_digest: held.root_digest,
            files: held.live.values().cloned().collect(),
            segments: held.segments.clone(),
            manifest_done: false,
            next: 0,
            done: false,
        }))
    }

    /// Verifies the next file of `pass`; after the last one it advances the verified-set record. A file that does
    /// not match fails the object closed ([`Error::FailedClosed`] from then on).
    pub fn pass_step(
        &mut self,
        pass: &mut BackgroundPass,
        now_ms: u64,
    ) -> Result<PassProgress, Error> {
        self.require_open()?;
        let held = self
            .held
            .as_ref()
            .filter(|held| held.root_digest == pass.root_digest)
            .ok_or(Error::Invalid("the pass belongs to another generation"))?;
        let (cut, segments) = (
            held.cut,
            held.segments.iter().map(|s| s.digest).collect::<Vec<_>>(),
        );
        if pass.done {
            return Ok(PassProgress::Complete);
        }
        // the manifest segments are read again, before the files they name: a rotten segment fails the object closed
        // and no record is renewed over it
        if !pass.manifest_done {
            for segment in pass.segments.clone() {
                match self.read_manifest(&segment) {
                    Ok(_) => {}
                    Err(Error::Corrupt(damage)) => {
                        self.state = State::Failed(damage.clone());
                        self.disk.fail_closed_domain();
                        return Err(Error::FailedClosed(damage));
                    }
                    Err(other) => return Err(other),
                }
            }
            pass.manifest_done = true;
        }
        if let Some(file) = pass.files.get(pass.next) {
            return match self.check_sealed(file, true) {
                Ok(()) => {
                    pass.next += 1;
                    Ok(PassProgress::Verified(file.path.clone()))
                }
                Err(Error::Corrupt(damage)) => {
                    self.state = State::Failed(damage.clone());
                    self.disk.fail_closed_domain();
                    Err(Error::FailedClosed(damage))
                }
                Err(other) => Err(other),
            };
        }
        // every sealed file of every manifest segment was read again: the record vouches for all of them
        let set = VerifiedSet {
            domain: self.domain.clone(),
            root_digest: pass.root_digest,
            cut,
            full_pass_at_ms: now_ms,
            segments,
        };
        if let Err(failure) = self.write_record(&set) {
            if failure.latch {
                self.latch(None);
            }
            return Err(Error::Disk(failure.error));
        }
        if let Some(held) = self.held.as_mut() {
            held.record = Some(set);
        }
        self.pass_done = true;
        pass.done = true;
        Ok(PassProgress::Complete)
    }
}

/// What every acknowledgement of a domain does to the generation root before the marker may go (R-15, called by
/// `Domain::acknowledge_uncertain`): removes the verified-set record (so the next open verifies every sealed file,
/// R-2) and abandons every unpublished generation, each durably.
pub(crate) fn recover_domain<D: DurableDisk>(disk: &mut D, dir: &Path) -> Result<(), Error> {
    // The record first: if this is interrupted after it, the marker still refuses service, and if after the marker,
    // the record is already gone and the next open is a full verification.
    match disk.remove(&dir.join(VERIFIED_FILE)) {
        Ok(()) | Err(DiskError::NotFound) => {}
        Err(e) => return Err(Error::Disk(e)),
    }
    sync_dir_chain(disk, dir).map_err(Error::Disk)?;
    abandon_unpublished(disk, dir)
}

/// Removes every unpublished generation's staged files and root: the numbers the `UNCERTAIN` marker names, the burned
/// numbers and every `root-<n>`/`gen-<n>` newer than the current generation that the disk can list. After an
/// acknowledgement nothing a failed run staged survives to be hashed from whatever bytes remained and published. The
/// `BURNED-<n>` records stay. Every removal is synced (the directory it was made in) before this returns, and the
/// caller removes the marker only afterwards.
fn abandon_unpublished<D: DurableDisk>(disk: &mut D, dir: &Path) -> Result<(), Error> {
    let floor = match read_file(disk, &dir.join(CURRENT_FILE)) {
        Ok(bytes) => match decode_current(&bytes) {
            Ok((generation, _, _)) => generation,
            // An unreadable CURRENT is reported by the next `current`; nothing can be judged unpublished here.
            Err(_) => return Ok(()),
        },
        Err(DiskError::NotFound) => 0,
        Err(e) => return Err(Error::Disk(e)),
    };
    let mut numbers: BTreeSet<u64> = BTreeSet::new();
    if let Ok(marker) = read_file(disk, &dir.join(UNCERTAIN_FILE)) {
        numbers.extend(
            String::from_utf8_lossy(&marker)
                .lines()
                .filter_map(|line| line.trim().parse::<u64>().ok()),
        );
    }
    for name in disk.list(dir).map_err(Error::Disk)? {
        numbers.extend(numbered(&name, "root-").or_else(|| numbered(&name, BURNED_PREFIX)));
    }
    for name in disk.list_other(dir).map_err(Error::Disk)? {
        numbers.extend(numbered(&name, "gen-"));
    }
    let mut removed_a_root = false;
    for n in numbers.into_iter().filter(|n| *n > floor) {
        let staging = dir.join(gen_dir_name(n));
        let mut removed_a_stage = false;
        for name in disk.list(&staging).map_err(Error::Disk)? {
            match disk.remove(&staging.join(name)) {
                Ok(()) => removed_a_stage = true,
                Err(DiskError::NotFound) => {}
                Err(e) => return Err(Error::Disk(e)),
            }
        }
        if removed_a_stage {
            // The removals are durable (the staging directory, and its chain up to the root) before anything else
            // happens: a crash must not bring the failed stage back once the marker is gone.
            sync_dir_chain(disk, &staging).map_err(Error::Disk)?;
        }
        match disk.remove(&dir.join(root_name(n))) {
            Ok(()) => removed_a_root = true,
            Err(DiskError::NotFound) => {}
            Err(e) => return Err(Error::Disk(e)),
        }
    }
    if removed_a_root {
        sync_dir_chain(disk, dir).map_err(Error::Disk)?;
    }
    Ok(())
}

// The raw document codecs, for the fuzz targets and their regression tests only.
#[cfg(feature = "testing")]
pub mod raw;
