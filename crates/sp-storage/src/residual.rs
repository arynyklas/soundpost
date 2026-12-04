//! The residual report: every file the store owns, by generation, with the reasons a superseded one is still there
//! (design section 12; row `O110-4`).
//!
//! The report is made from the store's **own inventory** (the files of each write domain as the domain lists them,
//! classified against the live generation root and the live file generation), never from what an erasure remembers
//! having deleted: a file that a crash left behind, or that a reclamation could not remove, is in it all the same.
//!
//! A file is **live** when the live generation needs it (its root, its manifest segments, its sealed files, the WAL and
//! the metadata database of the live file generation, the pointer and the verified-set record). Every other file is
//! **superseded**: bytes a generation replaced, which a reclamation removes once nothing holds them. A superseded file
//! is *held* while a read still has a handle on it (a lease) and while a guard vetoes its removal; a file this build does
//! not write, in the directory of a superseded generation, is held for good ([`HeldReason::Unknown`]): it is residue of
//! the erased generation, reported as such and never removed by the store.

use sp_model::RouteSlot;

/// What a file is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FileClass {
    /// A WAL segment (`<wal>/seg-<n>`): entry frames, which carry the batches' payloads.
    Wal,
    /// The frontier file of a WAL.
    Frontier,
    /// The metadata database (`meta.redb` of a file generation).
    Metadata,
    /// A sealed segment (`gen-<n>/*.seg`): the rows of a cut or of an erasure.
    Segment,
    /// The snapshot an erasure generation starts from.
    Snapshot,
    /// A manifest segment of the generation root (`gen-<n>/MANIFEST`).
    Manifest,
    /// A generation root (`root-<n>`).
    Root,
    /// The pointer and the records of the domain (`CURRENT`, `VERIFIED`, burned numbers, markers).
    Pointer,
    /// A file this build does not write: never removed, always reported.
    Other,
}

impl FileClass {
    /// Whether the files of this class can hold record payloads (the classes the canary scan decodes).
    pub fn bears_payload(self) -> bool {
        matches!(self, FileClass::Wal | FileClass::Segment)
    }
}

/// Why a superseded file is still there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeldReason {
    /// A read still holds a file handle on it: the reclamation waits for the lease to end.
    Lease,
    /// A guard vetoed its removal (a legal hold, a backup that is being taken), with the reason it gave.
    Guard(String),
    /// A file this build does not write, in the directory of a superseded generation: it is erasure residue, never live
    /// state, and is never removed (what it is, and whether it may go, is for an operator to say).
    Unknown,
}

/// One file of a write domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResidualFile {
    pub slot: RouteSlot,
    /// The path relative to the write domain's directory.
    pub path: String,
    /// The generation the file belongs to: the number of the root generation for `gen-<n>/` files and `root-<n>`, the
    /// file generation for the WAL and the metadata database (`wal-<n>/`, `meta-<n>/`; the first generation is 1), and
    /// the live root generation for the pointer and records.
    pub generation: u64,
    pub class: FileClass,
    /// Whether the live generation needs the file.
    pub live: bool,
    pub len: u64,
    /// Why a superseded file is still there (empty for a live file and for one nothing holds).
    pub held: Vec<HeldReason>,
}

/// The files of every open write domain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResidualReport {
    pub files: Vec<ResidualFile>,
    /// The slots whose domain could not be listed (latched, closing): their files are not in the report.
    pub unavailable: Vec<RouteSlot>,
    /// The paths readers of replaced file generations still hold a handle on, as the handles were leased: the engine
    /// tracks them until they are released, also when the domain cannot be listed.
    pub leased: Vec<String>,
}

impl ResidualReport {
    /// The superseded files: what an erasure's reclamation still owes.
    pub fn superseded(&self) -> impl Iterator<Item = &ResidualFile> {
        self.files.iter().filter(|file| !file.live)
    }

    /// The superseded files that something holds.
    pub fn held(&self) -> impl Iterator<Item = &ResidualFile> {
        self.superseded().filter(|file| !file.held.is_empty())
    }

    /// Whether no superseded file is left and every domain could be listed.
    pub fn is_clean(&self) -> bool {
        self.unavailable.is_empty() && self.superseded().next().is_none()
    }
}
