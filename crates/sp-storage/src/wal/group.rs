//! The owner object of a group's WAL: the driver side, built like `sp_durablefs::GenerationRoot`.
//!
//! A group's WAL is opened **once** with [`GroupWal::open`] on a handle of the [`sp_durablefs::Domain`] that owns the
//! write domain, and a **child name** (one level, validated by [`sp_durablefs::validate_child`]): the WAL's directory
//! is `<domain root>/<child>`, resolved by the owner itself, so no path comes in and no other directory can be
//! substituted. The object takes the in-process lock on that directory (a second owner of the same WAL fails at once
//! with [`GroupError::Owned`]; the file lock is the domain's) and is the only thing that can touch the WAL. Every
//! operation is a method of it with no disk or path parameter; the object cannot be cloned.
//! [`GroupWal::into_disk`] gives the handle back and releases the lock. `tests/group.rs` checks the shape of the public
//! functions. The sans-IO [`WalCore`] stays inside: the owner executes its actions inline through the [`WalDriver`]
//! (a production owner loop would execute them on a worker pool, still through this object).
//!
//! # The latch (controller rulings R-14, R-15 and R-16)
//!
//! A failed write, sync, create or directory sync (an unknown persistence outcome) latches the **whole domain**: the
//! owner latches it through [`Member::latch_domain`] (under the domain's disk mutex, writing the `UNCERTAIN` marker
//! at the domain root best effort), closes its files, and every later call of every member refuses: appends, reads,
//! certification queries, `status`, `create` and `recover`. Completions that arrive after the latch certify nothing
//! (the core drops them). The way on is [`sp_durablefs::Domain::acknowledge_uncertain`], called after a host reboot or
//! a page-cache drop, and a new open: an acknowledgement bumps the owner epoch, so this object refuses
//! ([`GroupError::Revoked`]) from then on and must be opened again.
//!
//! # The restart barrier (controller ruling R-18)
//!
//! A process that died after a frontier write and before its sync can leave the valid newer slot only in the page
//! cache, with no sync error and no marker. [`GroupWal::recover`] therefore certifies nothing until it has itself
//! synced the WAL segments up to the proven prefix, the frontier file and their directories: fsync makes the cached
//! data durable or fails (and latches); only then does the object report a certified locator. One extra sync per
//! start, none per acknowledgement.

use std::path::PathBuf;

use sp_durablefs::{ChildNameError, CrashPoints, Member, MemberGate, NoCrash, Owner, child_dir};
use sp_sim::DiskError;

use super::core::{AppendError, CoreConfig, Input, Latch, Status as CoreStatus, WalCore, WalEvent};
use super::frame::{Frame, HardState};
use super::recover::{OpenError, Proven, Recovered, open, sync_proven};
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
    /// The domain was latched when this object was opened.
    NeedsAck,
    Ready {
        core: Box<WalCore>,
        unit: u32,
    },
    Latched(Latch),
}

/// The owner of one group's WAL: holds the domain handle and the lock, and serves every operation.
pub struct GroupWal<D: Member, C: CrashPoints = NoCrash> {
    disk: D,
    paths: WalPaths,
    config: GroupConfig,
    driver: super::driver::WalDriver<D, C>,
    state: State,
    /// The in-process owner lock, released when this object is dropped.
    _owner: Owner,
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
        mut disk: D,
        child: &str,
        config: GroupConfig,
        crash: C,
    ) -> Result<GroupWal<D, C>, GroupError> {
        let dir: PathBuf = child_dir(&disk.root(), child).map_err(GroupError::ChildName)?;
        // The domain's file lock is held by the `Domain`; here the owner takes the in-process lock on this WAL
        // directory, so a second owner of the same WAL fails at once. No file is created for it.
        let owner = disk
            .lock_owner(&dir.join(LOCK_FILE))
            .map_err(GroupError::Disk)?
            .ok_or(GroupError::Owned)?;
        let state = match disk.gate() {
            MemberGate::Ready => State::Unopened,
            MemberGate::Latched => State::NeedsAck,
            MemberGate::Stale => return Err(GroupError::Revoked),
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

    /// Gives the handle back and releases the in-process owner lock.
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

    /// Why a call is refused, or `Ok` when the object may serve: the shared state of the domain first (a handle of
    /// an older epoch is revoked, a latched domain refuses every member), then this object's own state.
    fn entry(&self) -> Result<(), GroupError> {
        match self.disk.gate() {
            MemberGate::Stale => return Err(GroupError::Revoked),
            MemberGate::Latched => {
                return Err(match &self.state {
                    State::Latched(l) => GroupError::Latched(l.clone()),
                    State::NeedsAck => GroupError::NeedsAcknowledgement,
                    _ => GroupError::DomainLatched,
                });
            }
            MemberGate::Ready => {}
        }
        match &self.state {
            State::Ready { .. } => Ok(()),
            State::Unopened => Err(GroupError::NotOpen),
            State::NeedsAck => Err(GroupError::NeedsAcknowledgement),
            State::Latched(l) => Err(GroupError::Latched(l.clone())),
        }
    }

    /// A sync failed or an outcome is unknown: the whole domain is latched (R-14) under its disk mutex, with the
    /// `UNCERTAIN` marker written best effort at the domain root (R-15).
    fn latch(&mut self, latch: Latch) {
        self.driver.close(&mut self.disk);
        self.disk.latch_domain(&format!(
            "a write or sync failed or its outcome is unknown ({latch}); acknowledge after a reboot\n"
        ));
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

    /// The gate every operation that reports certified state passes last: the shared latch and the owner epoch,
    /// read under the domain's disk mutex, immediately before the result is returned.
    fn final_gate(&self) -> Result<(), GroupError> {
        match self.disk.gate() {
            MemberGate::Ready => Ok(()),
            MemberGate::Latched => Err(GroupError::DomainLatched),
            MemberGate::Stale => Err(GroupError::Revoked),
        }
    }

    /// Creates the WAL: probes and records the logical block size, and seeds the frontier with the snapshot base
    /// (see [`super::create`]). The group is then ready for appends. Only on a freshly opened object.
    pub fn create(
        &mut self,
        base_index: u64,
        base_term: u64,
        hard_state: HardState,
    ) -> Result<Proven, GroupError> {
        if !matches!(self.state, State::Unopened) || self.disk.gate() != MemberGate::Ready {
            return Err(self.entry().err().unwrap_or(GroupError::NotOpen));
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
                self.final_gate()?;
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
    /// nothing, or truncates what lies beyond the proven prefix, **establishes the restart barrier** (R-18: syncs
    /// the segments up to the proven prefix, the frontier file and their directories; a failure latches the domain)
    /// and only then makes the group ready, so nothing is certified that a power loss could still take back. Only on
    /// a freshly opened object.
    pub fn recover(&mut self) -> Result<Recovered, GroupError> {
        if !matches!(self.state, State::Unopened) || self.disk.gate() != MemberGate::Ready {
            return Err(self.entry().err().unwrap_or(GroupError::NotOpen));
        }
        let recovered = match open(
            &mut self.disk,
            &self.paths,
            self.config.group,
            self.config.generation,
        ) {
            Ok(recovered) => recovered,
            Err(e) => {
                if let OpenError::Io(io) = &e {
                    self.latch_on_sync("recover", io);
                }
                return Err(GroupError::Open(e));
            }
        };
        if let Err(e) = sync_proven(&mut self.disk, &self.paths, &recovered.proven) {
            self.latch(Latch {
                op: "recover_barrier",
                error: e.clone(),
            });
            return Err(GroupError::Disk(e));
        }
        self.driver.crash_point("recover_barrier_synced");
        // The barrier's last sync is behind us; a latch raised meanwhile means nothing is installed or reported.
        self.final_gate()?;
        self.ready(&recovered.proven);
        Ok(recovered)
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
        self.entry()?;
        let State::Ready { core, .. } = &mut self.state else {
            return Err(GroupError::NotOpen);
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
        // The last word is the domain's: a latch or an acknowledgement that came in while this batch was being made
        // durable means the batch is not reported certified (the gate is read under the domain's disk mutex).
        self.final_gate()?;
        Ok((batch, events))
    }

    /// Reads the frame a locator names (see [`super::read_frame`]).
    pub fn read_frame(&mut self, at: &Locator) -> Result<Frame, GroupError> {
        self.entry()?;
        let State::Ready { unit, .. } = &self.state else {
            return Err(GroupError::NotOpen);
        };
        read_frame(&mut self.disk, &self.paths, *unit, at).map_err(GroupError::Read)
    }

    /// The last certified frame (see [`WalCore::certified_upto`]).
    pub fn certified_upto(&self) -> Result<Locator, GroupError> {
        self.entry()?;
        match &self.state {
            State::Ready { core, .. } => Ok(core.certified_upto()),
            _ => Err(GroupError::NotOpen),
        }
    }

    /// The certified hard state.
    pub fn certified_hard_state(&self) -> Result<HardState, GroupError> {
        self.entry()?;
        match &self.state {
            State::Ready { core, .. } => Ok(core.certified_hard_state()),
            _ => Err(GroupError::NotOpen),
        }
    }

    /// Whether the group is latched (`Err` while it is not open, needs the acknowledgement, or is revoked).
    pub fn status(&self) -> Result<CoreStatus, GroupError> {
        match self.entry() {
            Ok(()) => match &self.state {
                State::Ready { core, .. } => Ok(core.status()),
                _ => Err(GroupError::NotOpen),
            },
            Err(GroupError::Latched(l)) => Ok(CoreStatus::Latched(l)),
            Err(e) => Err(e),
        }
    }

    /// The directory of the WAL, under the domain root.
    pub fn dir(&self) -> &std::path::Path {
        self.paths.dir()
    }
}
