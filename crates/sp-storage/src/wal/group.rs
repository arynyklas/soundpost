//! The owner object of a group's WAL: the driver side, built like `sp_durablefs::GenerationRoot`.
//!
//! A group's WAL is opened **once** with [`GroupWal::open`], which takes the disk and the lifetime owner lock of the
//! WAL directory (`LOCK`, controller ruling R-13: a second opener, in this process or another, fails at once with
//! [`GroupError::Owned`]) and returns the only object that can touch the WAL. Every operation is a method of it with no
//! disk or path parameter, so a call cannot act on another disk or group, bypass the lock or bypass the latch; the
//! object cannot be cloned. [`GroupWal::into_disk`] gives the disk back and releases the lock. `tests/group.rs` checks
//! the shape of the public functions. The sans-IO [`WalCore`] stays inside: the owner executes its actions inline
//! through the [`WalDriver`] (a production owner loop would execute them on a worker pool, still through this object).
//!
//! # The latch (controller rulings R-14 and R-15)
//!
//! A failed write, sync, create or directory sync (an unknown persistence outcome) latches the **whole group**: the
//! owner quarantines the directory, writes and syncs the `UNCERTAIN` marker (best effort, through
//! `sp_durablefs::mark_uncertain`), closes its files, and every later call refuses with [`GroupError::Latched`] or
//! [`GroupError::NeedsAcknowledgement`]: appends, reads, certification queries, `create` and `recover`. Completions
//! that arrive after the latch certify nothing (the core drops them). An open that finds the marker (or the in-process
//! quarantine) refuses service until [`GroupWal::acknowledge_uncertain`], called after a host reboot or a page-cache
//! drop (Linux may keep data whose write-back failed in the page cache, so a restarted process can read content that
//! never reached the medium; the marker is best effort and nothing here can tell a rebooted host from one that was
//! not). The acknowledgement returns the object to the state of a fresh open: [`GroupWal::recover`] then proves the
//! prefix again from the files.

use std::path::{Path, PathBuf};

use sp_durablefs::{
    CrashPoints, DurableDisk, Member, NoCrash, Owner, UncertainError, check_uncertain,
    clear_uncertain, mark_uncertain,
};
use sp_sim::DiskError;

use super::core::{AppendError, CoreConfig, Input, Latch, Status as CoreStatus, WalCore, WalEvent};
use super::frame::{Frame, HardState};
use super::recover::{OpenError, Proven, Recovered, open};
use super::segment::{CreateError, CreateParams, Locator, ReadError, WalPaths, create, read_frame};

/// The name of the in-process lock of a WAL directory (a virtual lock of the domain: no file is created).
const LOCK_FILE: &str = "LOCK";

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
    /// `create` or `recover` has not been called (or an earlier `recover` refused): there is nothing to operate on.
    NotOpen,
    /// An earlier run, or this process, latched the directory: acknowledge after a host reboot.
    NeedsAcknowledgement,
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
            GroupError::NotOpen => write!(f, "the WAL is not open"),
            GroupError::NeedsAcknowledgement => {
                write!(f, "a sync failed here earlier; acknowledge after a reboot")
            }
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

enum State {
    /// Opened; neither created nor recovered.
    Unopened,
    /// A marker or quarantine was found: only the acknowledgement works.
    NeedsAck,
    Ready {
        core: Box<WalCore>,
        unit: u32,
    },
    Latched(Latch),
}

/// The owner of one group's WAL: holds the disk and the lock, and serves every operation.
pub struct GroupWal<D: DurableDisk, C: CrashPoints = NoCrash> {
    disk: D,
    paths: WalPaths,
    config: GroupConfig,
    driver: super::driver::WalDriver<D, C>,
    state: State,
    /// The lifetime owner lock, released when this object is dropped.
    _owner: Owner,
}

impl<D: Member> GroupWal<D, NoCrash> {
    /// Opens the WAL directory `dir` of `disk` and takes ownership of both. A directory that carries an `UNCERTAIN`
    /// marker opens in a state where only [`GroupWal::acknowledge_uncertain`] works. Nothing is read until
    /// [`GroupWal::create`] or [`GroupWal::recover`].
    pub fn open(
        disk: D,
        dir: impl Into<PathBuf>,
        config: GroupConfig,
    ) -> Result<GroupWal<D, NoCrash>, GroupError> {
        GroupWal::open_with_crash(disk, dir, config, NoCrash)
    }
}

impl<D: Member, C: CrashPoints> GroupWal<D, C> {
    /// [`GroupWal::open`] with crash points ([`super::WAL_POINTS`]).
    pub fn open_with_crash(
        mut disk: D,
        dir: impl Into<PathBuf>,
        config: GroupConfig,
        crash: C,
    ) -> Result<GroupWal<D, C>, GroupError> {
        let dir = dir.into();
        // The domain's file lock is held by the `Domain`; here the owner takes the in-process lock on this WAL
        // directory, so a second owner of the same WAL fails at once. No file is created for it.
        let owner = disk
            .lock_owner(&dir.join(LOCK_FILE))
            .map_err(GroupError::Disk)?
            .ok_or(GroupError::Owned)?;
        let marker_dir = disk.domain_dir().unwrap_or_else(|| dir.clone());
        let state = match check_uncertain(&mut disk, &marker_dir) {
            Ok(()) => State::Unopened,
            Err(UncertainError::NeedsAcknowledgement) => State::NeedsAck,
            Err(UncertainError::Disk(e)) => return Err(GroupError::Disk(e)),
        };
        let paths = WalPaths::new(dir);
        Ok(GroupWal {
            disk,
            driver: super::driver::WalDriver::new(paths.clone(), crash),
            paths,
            config,
            state,
            _owner: owner,
        })
    }

    /// Gives the disk back and releases the owner lock.
    pub fn into_disk(self) -> D {
        let GroupWal {
            mut disk,
            mut driver,
            _owner,
            ..
        } = self;
        driver.close(&mut disk);
        disk
    }

    fn refusal(&self) -> GroupError {
        match &self.state {
            State::Unopened => GroupError::NotOpen,
            State::NeedsAck => GroupError::NeedsAcknowledgement,
            State::Latched(l) => GroupError::Latched(l.clone()),
            State::Ready { .. } => GroupError::NotOpen,
        }
    }

    /// Where the `UNCERTAIN` marker lives: the domain directory, shared with every other owner of the domain.
    fn marker_dir(&self) -> PathBuf {
        self.disk
            .domain_dir()
            .unwrap_or_else(|| self.paths.dir().to_path_buf())
    }

    /// A sync failed or an outcome is unknown: the whole group is latched (R-14), the directory quarantined and the
    /// `UNCERTAIN` marker written best effort (R-15).
    fn latch(&mut self, latch: Latch) {
        self.driver.close(&mut self.disk);
        let marker_dir = self.marker_dir();
        mark_uncertain(
            &mut self.disk,
            &marker_dir,
            &format!(
                "a write or sync failed or its outcome is unknown ({latch}); acknowledge after a reboot\n"
            ),
        );
        // The latch is the domain's: the generation roots and the other WALs of it refuse from here on.
        self.disk.on_latch();
        self.state = State::Latched(latch);
    }

    fn latch_on_sync(&mut self, op: &'static str, error: &DiskError) {
        if matches!(error, DiskError::SyncFailed | DiskError::Latched) {
            self.latch(Latch {
                op,
                error: error.clone(),
            });
        }
    }

    /// Creates the WAL: probes and records the atomic write unit, and seeds the frontier with the snapshot base (see
    /// [`super::create`]). The group is then ready for appends. Only on a freshly opened object.
    pub fn create(
        &mut self,
        base_index: u64,
        base_term: u64,
        hard_state: HardState,
    ) -> Result<Proven, GroupError> {
        if !matches!(self.state, State::Unopened) {
            return Err(self.refusal());
        }
        let params = CreateParams {
            group: self.config.group,
            generation: self.config.generation,
            base_index,
            base_term,
            hard_state,
        };
        match create(&mut self.disk, &self.paths, &params) {
            Ok(proven) => {
                self.ready(&proven);
                Ok(proven)
            }
            Err(e) => {
                if let CreateError::Io(io) = &e {
                    self.latch_on_sync("create", io);
                }
                Err(GroupError::Create(e))
            }
        }
    }

    /// Recovers the WAL (the proven-boundary rule, [`super::open`]): refuses with the typed corruption, changing
    /// nothing, or truncates what lies beyond the proven prefix and makes the group ready. Only on a freshly opened or
    /// acknowledged object.
    pub fn recover(&mut self) -> Result<Recovered, GroupError> {
        if !matches!(self.state, State::Unopened) {
            return Err(self.refusal());
        }
        match open(
            &mut self.disk,
            &self.paths,
            self.config.group,
            self.config.generation,
        ) {
            Ok(recovered) => {
                self.ready(&recovered.proven);
                Ok(recovered)
            }
            Err(e) => {
                if let OpenError::Io(io) = &e {
                    self.latch_on_sync("recover", io);
                }
                Err(GroupError::Open(e))
            }
        }
    }

    fn ready(&mut self, proven: &Proven) {
        self.state = State::Ready {
            core: Box::new(WalCore::new(
                CoreConfig {
                    incarnation: self.config.incarnation,
                    segment_bytes: self.config.segment_bytes,
                },
                proven,
            )),
            unit: proven.unit,
        };
    }

    /// Appends a batch and drives it to its certification (and that of everything queued behind it). Returns the batch
    /// number and the events of the core: [`WalEvent::Certified`] for the frontier that was synced. If a write or sync
    /// failed the group is latched and this returns [`GroupError::Latched`]: the batch is not certified.
    pub fn append(&mut self, inputs: Vec<Input>) -> Result<(u64, Vec<WalEvent>), GroupError> {
        let State::Ready { core, .. } = &mut self.state else {
            return Err(self.refusal());
        };
        let (batch, actions) = core.append(inputs).map_err(GroupError::Append)?;
        let events = self.driver.drain(&mut self.disk, core, actions);
        let latch = events.iter().find_map(|event| match event {
            WalEvent::Latched(latch) => Some(latch.clone()),
            WalEvent::Certified { .. } => None,
        });
        if let Some(latch) = latch {
            // A failed flush is an error at this boundary, not an event next to a successful return: the batch is not
            // certified and the caller must not treat it as persisted.
            self.latch(latch.clone());
            return Err(GroupError::Latched(latch));
        }
        Ok((batch, events))
    }

    /// Reads the frame a locator names (see [`super::read_frame`]).
    pub fn read_frame(&mut self, at: &Locator) -> Result<Frame, GroupError> {
        let State::Ready { unit, .. } = &self.state else {
            return Err(self.refusal());
        };
        read_frame(&mut self.disk, &self.paths, *unit, at).map_err(GroupError::Read)
    }

    /// The last certified frame (see [`WalCore::certified_upto`]).
    pub fn certified_upto(&self) -> Result<Locator, GroupError> {
        match &self.state {
            State::Ready { core, .. } => Ok(core.certified_upto()),
            _ => Err(self.refusal()),
        }
    }

    /// The certified hard state.
    pub fn certified_hard_state(&self) -> Result<HardState, GroupError> {
        match &self.state {
            State::Ready { core, .. } => Ok(core.certified_hard_state()),
            _ => Err(self.refusal()),
        }
    }

    /// Whether the group is latched (`Err` while it is not open or needs the acknowledgement).
    pub fn status(&self) -> Result<CoreStatus, GroupError> {
        match &self.state {
            State::Ready { core, .. } => Ok(core.status()),
            State::Latched(l) => Ok(CoreStatus::Latched(l.clone())),
            _ => Err(self.refusal()),
        }
    }

    /// The operator's acknowledgement that the host was rebooted (or its page cache dropped) after the group was
    /// latched (R-15): removes the `UNCERTAIN` marker, lifts the quarantine, and returns the object to the state of a
    /// fresh open, ready for [`GroupWal::recover`]. Acknowledging without the reboot defeats the point.
    pub fn acknowledge_uncertain(&mut self) -> Result<(), GroupError> {
        if !matches!(self.state, State::NeedsAck | State::Latched(_)) {
            return Ok(());
        }
        self.driver.close(&mut self.disk);
        self.disk.on_acknowledge();
        let marker_dir = self.marker_dir();
        clear_uncertain(&mut self.disk, &marker_dir).map_err(GroupError::Disk)?;
        self.state = State::Unopened;
        Ok(())
    }

    /// The directory of the WAL.
    pub fn dir(&self) -> &Path {
        self.paths.dir()
    }
}
