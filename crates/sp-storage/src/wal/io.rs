//! The I/O side of a group's WAL: the disk handle, the owner lock, the latch and the driver, without the sans-IO core.
//!
//! [`WalIo`] is what [`super::GroupWal`] was before the core moved out of it: the object that holds a handle of the
//! write domain and the in-process lock of the WAL directory, creates and recovers the WAL (the proven-boundary rule,
//! the restart barrier of ruling R-18), executes one [`Action`] at a time on the files and latches the **whole domain**
//! on a failed write or sync (rulings R-13 to R-16). It takes no path and no disk after it is opened, cannot be cloned
//! and is the only thing that can touch the WAL's files.
//!
//! [`super::GroupWal`] pairs it with a [`WalCore`] and runs them inline. A production owner keeps the core on its event
//! loop and hands each action to a worker pool that calls [`WalIo::execute`], so the loop never waits for a disk;
//! [`WalReader`] reads frames by locator from any thread, off the loop (the read ruled here from Task 1.4).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use sp_durablefs::{
    CrashPoints, FileReader, Member, MemberGate, NoCrash, Owner, ReadableMember, child_dir,
};
use sp_sim::{Completion, DiskError};

use super::core::{Action, Actions, IoResult, Latch, WalCore, WalEvent};
use super::driver::WalDriver;
use super::frame::{Frame, HardState};
use super::group::{GroupConfig, GroupError};
use super::recover::{Corruption, OpenError, Proven, Recovered, open, sync_proven};
use super::segment::{
    CreateError, CreateParams, Locator, ReadError, WalPaths, create, read_frame, read_frame_via,
    scan_entries,
};

/// The name of the in-process lock of a WAL directory (a virtual lock of the domain: no file is created).
const LOCK_FILE: &str = "LOCK";

enum IoState {
    /// Opened; neither created nor recovered.
    Unopened,
    /// The domain was latched when this object was opened.
    NeedsAck,
    Ready {
        unit: u32,
    },
    Latched(Latch),
}

/// The owner of the files of one group's WAL.
pub struct WalIo<D: Member, C: CrashPoints = NoCrash> {
    disk: D,
    paths: WalPaths,
    config: GroupConfig,
    driver: WalDriver<D, C>,
    state: IoState,
    /// The in-process owner lock, released when this object is dropped.
    _owner: Owner,
}

impl<D: Member> WalIo<D, NoCrash> {
    /// Opens the WAL of the child `child` (one validated level) of the write domain on `disk` (see
    /// [`super::GroupWal::open`]).
    pub fn open(
        disk: D,
        child: &str,
        config: GroupConfig,
    ) -> Result<WalIo<D, NoCrash>, GroupError> {
        WalIo::open_with_crash(disk, child, config, NoCrash)
    }
}

impl<D: Member, C: CrashPoints> WalIo<D, C> {
    /// [`WalIo::open`] with crash points ([`super::WAL_POINTS`]).
    pub fn open_with_crash(
        mut disk: D,
        child: &str,
        config: GroupConfig,
        crash: C,
    ) -> Result<WalIo<D, C>, GroupError> {
        let dir: PathBuf = child_dir(&disk.root(), child).map_err(GroupError::ChildName)?;
        // The domain's file lock is held by the `Domain`; here the owner takes the in-process lock on this WAL
        // directory, so a second owner of the same WAL fails at once. No file is created for it.
        let owner = disk
            .lock_owner(&dir.join(LOCK_FILE))
            .map_err(GroupError::Disk)?
            .ok_or(GroupError::Owned)?;
        let state = match disk.gate() {
            MemberGate::Ready => IoState::Unopened,
            MemberGate::Latched => IoState::NeedsAck,
            MemberGate::Stale => return Err(GroupError::Revoked),
        };
        let paths = WalPaths::new(dir);
        Ok(WalIo {
            disk,
            driver: WalDriver::new(paths.clone(), crash),
            paths,
            config,
            state,
            _owner: owner,
        })
    }

    /// Gives the handle back and releases the in-process owner lock.
    pub fn into_disk(self) -> D {
        let WalIo {
            mut disk,
            mut driver,
            _owner,
            ..
        } = self;
        driver.close(&mut disk);
        disk
    }

    /// What this object was opened with.
    pub fn config(&self) -> GroupConfig {
        self.config
    }

    /// Why a call is refused, or `Ok` when the object may serve: the shared state of the domain first (a handle of an
    /// older epoch is revoked, a latched domain refuses every member), then this object's own state.
    pub(crate) fn entry(&self) -> Result<(), GroupError> {
        match self.disk.gate() {
            MemberGate::Stale => return Err(GroupError::Revoked),
            MemberGate::Latched => {
                return Err(match &self.state {
                    IoState::Latched(l) => GroupError::Latched(l.clone()),
                    IoState::NeedsAck => GroupError::NeedsAcknowledgement,
                    _ => GroupError::DomainLatched,
                });
            }
            MemberGate::Ready => {}
        }
        match &self.state {
            IoState::Ready { .. } => Ok(()),
            IoState::Unopened => Err(GroupError::NotOpen),
            IoState::NeedsAck => Err(GroupError::NeedsAcknowledgement),
            IoState::Latched(l) => Err(GroupError::Latched(l.clone())),
        }
    }

    /// A write or sync failed or an outcome is unknown: the whole domain is latched (R-14) under its disk mutex, with
    /// the `UNCERTAIN` marker written best effort at the domain root (R-15).
    pub(crate) fn latch(&mut self, latch: Latch) {
        self.driver.close(&mut self.disk);
        self.disk.latch_domain(&format!(
            "a write or sync failed or its outcome is unknown ({latch}); acknowledge after a reboot\n"
        ));
        self.state = IoState::Latched(latch);
    }

    fn latch_on_sync(&mut self, op: &'static str, error: &DiskError) {
        if matches!(error, DiskError::SyncFailed | DiskError::Latched) {
            self.latch(Latch {
                op,
                error: error.clone(),
            });
        }
    }

    /// The gate every operation that reports certified state passes last: the shared latch and the owner epoch, read
    /// under the domain's disk mutex, immediately before the result is returned.
    pub(crate) fn final_gate(&self) -> Result<(), GroupError> {
        match self.disk.gate() {
            MemberGate::Ready => Ok(()),
            MemberGate::Latched => Err(GroupError::DomainLatched),
            MemberGate::Stale => Err(GroupError::Revoked),
        }
    }

    /// Creates the WAL: probes and records the logical block size, and seeds the frontier with the snapshot base (see
    /// [`super::create`]). Only on a freshly opened object.
    pub fn create(
        &mut self,
        base_index: u64,
        base_term: u64,
        hard_state: HardState,
    ) -> Result<Proven, GroupError> {
        if !matches!(self.state, IoState::Unopened) || self.disk.gate() != MemberGate::Ready {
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
                self.state = IoState::Ready { unit: proven.unit };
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
    /// nothing, or truncates what lies beyond the proven prefix, **establishes the restart barrier** (R-18) and only
    /// then makes the object ready. Only on a freshly opened object.
    pub fn recover(&mut self) -> Result<Recovered, GroupError> {
        if !matches!(self.state, IoState::Unopened) || self.disk.gate() != MemberGate::Ready {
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
        self.state = IoState::Ready {
            unit: recovered.proven.unit,
        };
        Ok(recovered)
    }

    /// Executes one action of the core on the files and returns its completion, for an owner that keeps the core on
    /// an event loop. A failed action latches the domain **here**, before the completion is returned, so no member
    /// can run between the failure and the latch; and an action that succeeded while the domain was latched (or
    /// acknowledged) by someone else in the meantime is reported as failed, so the core certifies nothing.
    pub fn execute(&mut self, action: &Action) -> Result<Completion<IoResult>, GroupError> {
        self.entry()?;
        let completion = self.driver.execute(&mut self.disk, action);
        match &completion.result {
            Err(error) => {
                self.latch(Latch {
                    op: action.name(),
                    error: error.clone(),
                });
                Ok(completion)
            }
            Ok(()) => {
                if self.final_gate().is_err() {
                    return Ok(Completion {
                        id: completion.id,
                        result: Err(DiskError::Latched),
                    });
                }
                Ok(completion)
            }
        }
    }

    /// Executes the actions of `core` inline until it has nothing more to issue (see [`WalDriver::drain`]).
    pub(crate) fn drain(&mut self, core: &mut WalCore, first: Actions) -> Vec<WalEvent> {
        self.driver.drain(&mut self.disk, core, first)
    }

    /// Reads the frame a locator names (see [`super::read_frame`]), inline.
    pub fn read_frame(&mut self, at: &Locator) -> Result<Frame, GroupError> {
        self.entry()?;
        let IoState::Ready { unit } = &self.state else {
            return Err(GroupError::NotOpen);
        };
        read_frame(&mut self.disk, &self.paths, *unit, at).map_err(GroupError::Read)
    }

    /// A reader that reads frames by locator with handles of its own: it can move to another thread, so a read never
    /// runs on the owner loop and never waits for the domain's disk mutex behind an `fsync` (ruling R-21). It refuses
    /// once the domain is latched or acknowledged, like every member.
    pub fn reader(&self) -> Result<WalReader<D>, GroupError>
    where
        D: ReadableMember + Clone,
    {
        self.entry()?;
        let IoState::Ready { unit } = &self.state else {
            return Err(GroupError::NotOpen);
        };
        Ok(WalReader {
            disk: self.disk.clone(),
            paths: self.paths.clone(),
            unit: *unit,
            identity: (self.config.group, self.config.generation),
            files: Mutex::new(BTreeMap::new()),
        })
    }

    /// The group's latch, if it latched.
    pub fn latched(&self) -> Option<Latch> {
        match &self.state {
            IoState::Latched(latch) => Some(latch.clone()),
            _ => None,
        }
    }

    /// Reports a crash point of the owner (the points of the driver are in [`super::WAL_POINTS`]).
    pub fn crash_point(&self, point: &'static str) {
        self.driver.crash_point(point);
    }

    /// The directory of the WAL, under the domain root.
    pub fn dir(&self) -> &std::path::Path {
        self.paths.dir()
    }
}

/// The most segment handles a [`WalReader`] keeps open.
pub const MAX_OPEN_READERS: usize = 16;

/// Reads frames of one WAL by locator, from any thread: a handle of the write domain, the position of the files and a
/// reader of each segment file it has read from, with no state of the writer. A read checks the latch and the epoch of
/// the domain, reads with the segment's own file handle **outside** the disk mutex, and checks them again before it
/// returns the frame (ruling R-21). The first read of a segment opens its reader under the mutex.
pub struct WalReader<D: ReadableMember> {
    disk: D,
    paths: WalPaths,
    unit: u32,
    identity: (u64, u64),
    files: Mutex<BTreeMap<u64, Arc<FileReader>>>,
}

impl<D: ReadableMember + Clone> WalReader<D> {
    /// Whether the domain still serves this reader's handle: the latch and the owner epoch, read without the disk
    /// mutex (ruling R-21).
    pub fn gate(&self) -> Result<(), GroupError> {
        match self.disk.gate_unlocked() {
            MemberGate::Ready => Ok(()),
            MemberGate::Latched => Err(GroupError::DomainLatched),
            MemberGate::Stale => Err(GroupError::Revoked),
        }
    }

    /// The reader of segment `segment`, opened on first use.
    fn segment(&self, segment: u64) -> Result<Arc<FileReader>, GroupError> {
        if let Some(found) = self
            .files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&segment)
        {
            return Ok(found.clone());
        }
        let opened = match self.disk.open_reader(&self.paths.segment(segment)) {
            Ok(reader) => Arc::new(reader),
            Err(DiskError::NotFound) => {
                return Err(GroupError::Read(ReadError::Corrupt(
                    Corruption::SegmentMissing { segment },
                )));
            }
            Err(e) => return Err(GroupError::Read(ReadError::Io(e))),
        };
        let mut files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        // at most `MAX_OPEN_READERS` handles are kept: the oldest segment's is let go to make room (a read in flight holds
        // its own `Arc` and finishes on it)
        while files.len() >= MAX_OPEN_READERS && !files.contains_key(&segment) {
            let Some(oldest) = files.keys().next().copied() else {
                break;
            };
            files.remove(&oldest);
        }
        Ok(files.entry(segment).or_insert(opened).clone())
    }

    /// The segment handles this reader keeps open.
    pub fn open_handles(&self) -> usize {
        self.files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Lets go of every handle this reader keeps (a read in flight finishes on the handle it holds): what reclamation
    /// of WAL segments does before it removes one.
    pub fn close_handles(&self) {
        self.files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Reads and verifies the frame a locator names.
    pub fn read_frame(&self, at: &Locator) -> Result<Frame, GroupError> {
        self.gate()?;
        let reader = self.segment(at.segment)?;
        read_frame_via(&reader, self.unit, at).map_err(|e| match e {
            ReadError::Io(DiskError::Latched) => GroupError::DomainLatched,
            other => GroupError::Read(other),
        })
    }

    /// Every entry frame with an index in `after + 1..=upto`, in log order, with its locator (what an open replays).
    pub fn entries(&self, after: u64, upto: u64) -> Result<Vec<(Locator, Frame)>, GroupError> {
        self.gate()?;
        scan_entries(
            &mut self.disk.clone(),
            &self.paths,
            self.unit,
            self.identity,
            after,
            upto,
        )
        .map_err(GroupError::Read)
    }
}
