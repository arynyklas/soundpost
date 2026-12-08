//! The owner object of a group's WAL that runs its core inline: a [`WalIo`] (the disk handle, the lock, the latch and
//! the driver) and a [`WalCore`] (the sans-IO write path), built like `sp_durablefs::GenerationRoot`.
//!
//! A group's WAL is opened **once** with [`GroupWal::open`] on a handle of the [`sp_durablefs::Domain`] that owns the
//! write domain, and a **child name** (one level, validated by [`sp_durablefs::validate_child`]): the WAL's directory
//! is `<domain root>/<child>`, resolved by the owner itself, so no path comes in and no other directory can be
//! substituted. The object takes the in-process lock on that directory (a second owner of the same WAL fails at once
//! with [`GroupError::Owned`]; the file lock is the domain's) and is the only thing that can touch the WAL. Every
//! operation is a method of it with no disk or path parameter; the object cannot be cloned.
//! [`GroupWal::into_disk`] gives the handle back and releases the lock. `tests/group.rs` checks the shape of the public
//! functions. The sans-IO [`WalCore`] stays inside: the owner executes its actions inline through the [`WalIo`]. A
//! production owner keeps the core on its event loop and uses [`WalIo`] directly on its worker pool.
//!
//! # The latch (controller rulings R-14, R-15 and R-16)
//!
//! A failed write, sync, create or directory sync (an unknown persistence outcome) latches the **whole domain**: the
//! owner latches it through [`sp_durablefs::Member::latch_domain`] (under the domain's disk mutex, writing the
//! `UNCERTAIN` marker at the domain root best effort), closes its files, and every later call of every member
//! refuses: appends, reads, certification queries, `status`, `create` and `recover`. Completions that arrive after
//! the latch certify nothing (the core drops them). The way on is [`sp_durablefs::Domain::acknowledge_uncertain`],
//! called after a host reboot or a page-cache drop, and a new open: an acknowledgement bumps the owner epoch, so this
//! object refuses ([`GroupError::Revoked`]) from then on and must be opened again.
//!
//! # The restart barrier (controller ruling R-18)
//!
//! A process that died after a frontier write and before its sync can leave the valid newer slot only in the page
//! cache, with no sync error and no marker. [`GroupWal::recover`] therefore certifies nothing until it has itself
//! synced the WAL segments up to the proven prefix, the frontier file and their directories: fsync makes the cached
//! data durable or fails (and latches); only then does the object report a certified locator. One extra sync per
//! start, none per acknowledgement.

use sp_durablefs::{ChildNameError, CrashPoints, Member, NoCrash};
use sp_sim::DiskError;

use super::core::{AppendError, CoreConfig, Input, Latch, Status as CoreStatus, WalCore, WalEvent};
use super::frame::{Frame, HardState};
use super::index::LogIndex;
use super::io::WalIo;
use super::recover::{OpenError, Proven, Recovered};
use super::segment::{CreateError, Locator, ReadError};

/// What a group's WAL is: its identity and the parameters of its core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupConfig {
    pub group: u64,
    /// The file generation the WAL belongs to.
    pub generation: u64,
    /// The life of the owner (see [`CoreConfig::incarnation`]).
    pub incarnation: u64,
    /// See [`CoreConfig::segment_bytes`].
    pub segment_bytes: u64,
}

/// Why a call of the owner failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupError {
    /// Another owner holds the WAL directory.
    Owned,
    /// The child name is not one validated level under the domain root.
    ChildName(ChildNameError),
    /// `create` or `recover` has not been called (or an earlier `recover` refused): there is nothing to operate on.
    NotOpen,
    /// The domain was latched (or carries an `UNCERTAIN` marker) when this object was opened: acknowledge the domain
    /// after a host reboot and open the WAL again.
    NeedsAcknowledgement,
    /// Another owner of the domain latched it after this object was opened.
    DomainLatched,
    /// The domain was acknowledged after this object was opened: open it again.
    Revoked,
    /// Every segment read handle is leased by a read in flight: come back (retryable).
    HandlesBusy,
    /// The reader belongs to a file generation an erasure replaced: it opens nothing any more (`stale`).
    Retired,
    /// The group is latched: a persistence outcome is unknown. Recovery after an acknowledgement is the only way on.
    Latched(Latch),
    Disk(DiskError),
    Create(CreateError),
    Open(OpenError),
    Append(AppendError),
    Read(ReadError),
}

impl core::fmt::Display for GroupError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            GroupError::Owned => write!(f, "another owner holds this WAL"),
            GroupError::ChildName(e) => write!(f, "{e}"),
            GroupError::NotOpen => write!(f, "the WAL is not open"),
            GroupError::NeedsAcknowledgement => {
                write!(f, "the domain is latched; acknowledge it after a reboot")
            }
            GroupError::DomainLatched => write!(f, "another owner latched the domain"),
            GroupError::Revoked => write!(f, "the domain was acknowledged: open the WAL again"),
            GroupError::HandlesBusy => write!(f, "every segment read handle is in use"),
            GroupError::Retired => write!(f, "the reader belongs to a replaced file generation"),
            GroupError::Latched(l) => write!(f, "the group is latched: {l}"),
            GroupError::Disk(e) => write!(f, "{e}"),
            GroupError::Create(e) => write!(f, "{e}"),
            GroupError::Open(e) => write!(f, "{e}"),
            GroupError::Append(e) => write!(f, "{e}"),
            GroupError::Read(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for GroupError {}

/// The owner of one group's WAL: holds the domain handle and the lock, and serves every operation.
pub struct GroupWal<D: Member, C: CrashPoints = NoCrash> {
    io: WalIo<D, C>,
    /// The sans-IO core, once the WAL was created or recovered.
    core: Option<Box<WalCore>>,
}

impl<D: Member> GroupWal<D, NoCrash> {
    /// Opens the WAL of the child `child` (one validated level) of the write domain on `disk`, a handle of the
    /// [`sp_durablefs::Domain`] that owns it, and takes ownership of the handle. A domain that is latched, or
    /// carries an `UNCERTAIN` marker, opens in a state where every call refuses with
    /// [`GroupError::NeedsAcknowledgement`]. Nothing is read until [`GroupWal::create`] or [`GroupWal::recover`].
    pub fn open(
        disk: D,
        child: &str,
        config: GroupConfig,
    ) -> Result<GroupWal<D, NoCrash>, GroupError> {
        GroupWal::open_with_crash(disk, child, config, NoCrash)
    }
}

impl<D: Member, C: CrashPoints> GroupWal<D, C> {
    /// [`GroupWal::open`] with crash points ([`super::WAL_POINTS`]).
    pub fn open_with_crash(
        disk: D,
        child: &str,
        config: GroupConfig,
        crash: C,
    ) -> Result<GroupWal<D, C>, GroupError> {
        Ok(GroupWal {
            io: WalIo::open_with_crash(disk, child, config, crash)?,
            core: None,
        })
    }

    /// Gives the handle back and releases the in-process owner lock.
    pub fn into_disk(self) -> D {
        self.io.into_disk()
    }

    fn ready(&mut self, proven: &Proven) {
        let config = self.io.config();
        self.core = Some(Box::new(WalCore::new(
            CoreConfig {
                incarnation: config.incarnation,
                segment_bytes: config.segment_bytes,
            },
            proven,
        )));
    }

    fn ready_recovered(&mut self, recovered: &Recovered) {
        let config = self.io.config();
        self.core = Some(Box::new(WalCore::from_recovered(
            CoreConfig {
                incarnation: config.incarnation,
                segment_bytes: config.segment_bytes,
            },
            recovered,
        )));
    }

    /// Creates the WAL: probes and records the logical block size, and seeds the frontier with the snapshot base
    /// (see [`super::create`]). The group is then ready for appends. Only on a freshly opened object.
    pub fn create(
        &mut self,
        base_index: u64,
        base_term: u64,
        hard_state: HardState,
    ) -> Result<Proven, GroupError> {
        let proven = self.io.create(base_index, base_term, hard_state)?;
        self.ready(&proven);
        Ok(proven)
    }

    /// Recovers the WAL (the proven-boundary rule, [`super::open`]): refuses with the typed corruption, changing
    /// nothing, or truncates what lies beyond the proven prefix, **establishes the restart barrier** (R-18: syncs
    /// the segments up to the proven prefix, the frontier file and their directories; a failure latches the domain)
    /// and only then makes the group ready, so nothing is certified that a power loss could still take back. Only on
    /// a freshly opened object.
    pub fn recover(&mut self) -> Result<Recovered, GroupError> {
        let recovered = self.io.recover()?;
        self.ready_recovered(&recovered);
        Ok(recovered)
    }

    fn drive_batch(
        &mut self,
        batch: u64,
        actions: super::core::Actions,
    ) -> Result<(u64, Vec<WalEvent>), GroupError> {
        let Some(core) = self.core.as_mut() else {
            return Err(GroupError::NotOpen);
        };
        let events = self.io.drain(core, actions);
        let latch = events.iter().find_map(|event| match event {
            WalEvent::Latched(latch) => Some(latch.clone()),
            WalEvent::Certified { .. } | WalEvent::Refused => None,
        });
        if let Some(latch) = latch {
            // A failed flush is an error at this boundary, not an event next to a successful return: the batch is not
            // certified and the caller must not treat it as persisted.
            self.io.latch(latch.clone());
            return Err(GroupError::Latched(latch));
        }
        if events
            .iter()
            .any(|event| matches!(event, WalEvent::Refused))
        {
            self.io.final_gate()?;
            return Err(GroupError::Disk(DiskError::Exhausted));
        }
        // The last word is the domain's: a latch or an acknowledgement that came in while this batch was being made
        // durable means the batch is not reported certified (the gate is read under the domain's disk mutex).
        self.io.final_gate()?;
        Ok((batch, events))
    }

    /// Appends a batch and drives it to its certification (and that of everything queued behind it). Returns the batch
    /// number and the events of the core: [`WalEvent::Certified`] for the frontier that was synced. If a write or sync
    /// failed the group is latched and this returns [`GroupError::Latched`]: the batch is not certified. If the create
    /// of a new segment was refused for want of a resource the group is not latched and this returns
    /// [`GroupError::Disk`] with [`DiskError::Exhausted`]: nothing was certified or written to the new segment, and the
    /// batch can be appended again (ruling R-39).
    pub fn append(&mut self, inputs: Vec<Input>) -> Result<(u64, Vec<WalEvent>), GroupError> {
        self.io.entry()?;
        let Some(core) = self.core.as_mut() else {
            return Err(GroupError::NotOpen);
        };
        let (batch, actions) = core.append(inputs).map_err(GroupError::Append)?;
        self.drive_batch(batch, actions)
    }

    /// Durably truncates the uncommitted suffix starting at `from` and appends replacement `inputs` as one atomic
    /// group commit. Refuses with [`GroupError::Append`] (`TruncatesCommitted`) if `from <= commit`.
    pub fn truncate_and_append(
        &mut self,
        from: u64,
        inputs: Vec<Input>,
    ) -> Result<(u64, Vec<WalEvent>), GroupError> {
        self.io.entry()?;
        let Some(core) = self.core.as_mut() else {
            return Err(GroupError::NotOpen);
        };
        let (batch, actions) = core
            .truncate_and_append(from, inputs)
            .map_err(GroupError::Append)?;
        self.drive_batch(batch, actions)
    }

    /// The in-memory canonical [`LogIndex`] of the certified log.
    pub fn log_index(&self) -> Result<&LogIndex, GroupError> {
        self.io.entry()?;
        match &self.core {
            Some(core) => Ok(core.log_index()),
            None => Err(GroupError::NotOpen),
        }
    }

    /// Reads the frame a locator names (see [`super::read_frame`]).
    pub fn read_frame(&mut self, at: &Locator) -> Result<Frame, GroupError> {
        self.io.read_frame(at)
    }

    /// The last certified frame (see [`WalCore::certified_upto`]).
    pub fn certified_upto(&self) -> Result<Locator, GroupError> {
        self.io.entry()?;
        match &self.core {
            Some(core) => Ok(core.certified_upto()),
            None => Err(GroupError::NotOpen),
        }
    }

    /// The certified hard state.
    pub fn certified_hard_state(&self) -> Result<HardState, GroupError> {
        self.io.entry()?;
        match &self.core {
            Some(core) => Ok(core.certified_hard_state()),
            None => Err(GroupError::NotOpen),
        }
    }

    /// Whether the group is latched (`Err` while it is not open, needs the acknowledgement, or is revoked).
    pub fn status(&self) -> Result<CoreStatus, GroupError> {
        match self.io.entry() {
            Ok(()) => match &self.core {
                Some(core) => Ok(core.status()),
                None => Err(GroupError::NotOpen),
            },
            Err(GroupError::Latched(l)) => Ok(CoreStatus::Latched(l)),
            Err(e) => Err(e),
        }
    }

    /// The directory of the WAL, under the domain root.
    pub fn dir(&self) -> &std::path::Path {
        self.io.dir()
    }
}
