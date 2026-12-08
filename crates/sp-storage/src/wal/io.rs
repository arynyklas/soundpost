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

use sp_durablefs::{CrashPoints, Member, MemberGate, NoCrash, Owner, ReadableMember, child_dir};
use sp_sim::{Completion, DiskError};

use crate::lease::{FileLeases, LeaseError};

use super::core::{Action, Actions, IoResult, Latch, WalCore, WalEvent};
use super::driver::WalDriver;
use super::frame::{Frame, HardState};
use super::frontier::{REGION, decode_header, slot_offset};
use super::group::{GroupConfig, GroupError};
use super::index::LogIndex;
use super::recover::{Corruption, OpenError, Proven, Recovered, open_with_retained, sync_proven};
use super::retained::RetainedManifest;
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
                self.open_handles(Some(0))?;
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

    /// Opens the handles the first writes need (the frontier and the tail segment of an existing log), before the object
    /// serves: a refusal for resources (no descriptor left) then is a refused open that can be repeated and latches
    /// nothing, while the same refusal in the middle of a batch would fail an action and latch the group (ruling R-34).
    /// Any other failure latches, as a failed action does.
    fn open_handles(&mut self, tail: Option<u64>) -> Result<(), GroupError> {
        match self.driver.open_handles(&mut self.disk, tail) {
            Ok(()) => Ok(()),
            Err(DiskError::Exhausted) => {
                self.driver.close(&mut self.disk);
                Err(GroupError::Disk(DiskError::Exhausted))
            }
            Err(e) => {
                self.latch(Latch {
                    op: "open_handles",
                    error: e.clone(),
                });
                Err(GroupError::Disk(e))
            }
        }
    }

    /// Peeks the `(base_index, base_term)` recorded in the live WAL's frontier header without modifying anything, so
    /// [`crate::store::GroupStore::open`] can verify retained read-only WAL segments against the live WAL's base before
    /// calling [`WalIo::recover_with_retained`].
    pub(crate) fn peek_base(&mut self) -> Result<(u64, u64), GroupError> {
        if !matches!(self.state, IoState::Unopened) || self.disk.gate() != MemberGate::Ready {
            return Err(self.entry().err().unwrap_or(GroupError::NotOpen));
        }
        let file = match self.disk.open(&self.paths.frontier()) {
            Ok(f) => f,
            Err(DiskError::NotFound) => return Err(GroupError::Open(OpenError::Absent)),
            Err(e) => return Err(GroupError::Open(OpenError::Io(e))),
        };
        let res = (|| {
            let file_len = self.disk.len(file).map_err(OpenError::Io)?;
            if file_len < slot_offset(1) + REGION {
                return Err(OpenError::Corrupt(Corruption::FrontierHeader(
                    "the frontier file is shorter than its header and two slots".to_owned(),
                )));
            }
            let mut buf = vec![0u8; REGION as usize];
            self.disk
                .read_exact_at(file, 0, &mut buf)
                .map_err(OpenError::Io)?;
            let header = decode_header(&buf)
                .map_err(|e| OpenError::Corrupt(Corruption::FrontierHeader(e.to_string())))?;
            if (header.group, header.generation) != (self.config.group, self.config.generation) {
                return Err(OpenError::Corrupt(Corruption::FrontierHeader(format!(
                    "the file belongs to group {} generation {}, not group {} generation {}",
                    header.group, header.generation, self.config.group, self.config.generation
                ))));
            }
            Ok((header.base_index, header.base_term))
        })();
        self.disk.close(file);
        res.map_err(GroupError::Open)
    }

    /// Recovers the WAL (the proven-boundary rule, [`super::open`]): refuses with the typed corruption, changing
    /// nothing, or truncates what lies beyond the proven prefix, **establishes the restart barrier** (R-18) and only
    /// then makes the object ready. Only on a freshly opened object.
    pub fn recover(&mut self) -> Result<Recovered, GroupError> {
        self.recover_with_retained(None)
    }

    /// [`WalIo::recover`] seeded with the canonical [`LogIndex`] replayed from retained read-only WAL segments (PR-7).
    pub fn recover_with_retained(
        &mut self,
        retained: Option<&LogIndex>,
    ) -> Result<Recovered, GroupError> {
        if !matches!(self.state, IoState::Unopened) || self.disk.gate() != MemberGate::Ready {
            return Err(self.entry().err().unwrap_or(GroupError::NotOpen));
        }
        let recovered = match open_with_retained(
            &mut self.disk,
            &self.paths,
            self.config.group,
            self.config.generation,
            retained,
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
            // a refusal for resources (a segment or the frontier could not be opened) means the barrier did not
            // complete, not that a sync failed: nothing was certified, and the open can be repeated (ruling R-34)
            if e == DiskError::Exhausted {
                return Err(GroupError::Disk(e));
            }
            self.latch(Latch {
                op: "recover_barrier",
                error: e.clone(),
            });
            return Err(GroupError::Disk(e));
        }
        self.open_handles(Some(recovered.proven.tail_segment))?;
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
    /// acknowledged) by someone else in the meantime is reported as failed, so the core certifies nothing. The one
    /// failure that does not latch is the create of a new segment refused for want of a resource (the driver reports
    /// `Exhausted` for that step only): the domain checked that no entry was made, so no byte was written and the
    /// outcome is known (ruling R-39); the core gives the group commit back.
    pub fn execute(&mut self, action: &Action) -> Result<Completion<IoResult>, GroupError> {
        self.entry()?;
        let completion = self.driver.execute(&mut self.disk, action);
        match &completion.result {
            Err(DiskError::Exhausted)
                if matches!(action, Action::Rotate { id, .. } if id.op == 0)
                    && self.final_gate().is_ok() =>
            {
                Ok(completion)
            }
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
            retained: BTreeMap::new(),
            leases: FileLeases::new(MAX_OPEN_READERS),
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

/// The most segment handles a [`WalReader`] has open (or is opening) at once.
pub const MAX_OPEN_READERS: usize = 16;

/// Reads frames of one WAL by locator, from any thread: a handle of the write domain, the position of the files and the
/// leases of the segment files it reads from, with no state of the writer. A read checks the latch and the epoch of
/// the domain, reads with the segment's own file handle **outside** the disk mutex, and checks them again before it
/// returns the frame (ruling R-21). A read leases the handle of its segment for the length of the read (the first read
/// of a segment opens it under the mutex): the handles open are counted, not the entries of a cache, and never more
/// than [`MAX_OPEN_READERS`]; a read that finds every handle leased is refused ([`GroupError::HandlesBusy`]), retryable.
pub struct WalReader<D: ReadableMember> {
    disk: D,
    paths: WalPaths,
    unit: u32,
    identity: (u64, u64),
    /// Retained read-only WAL generations (PR-7), keyed by WAL generation -> `(WalPaths, unit)`.
    retained: BTreeMap<u64, (WalPaths, u32)>,
    leases: FileLeases,
}

impl<D: ReadableMember + Clone> WalReader<D> {
    /// Forks an independent reader handle for off-owner snapshot derivation (its own bounded
    /// `FileLeases`, sharing the same domain handle and retained WAL generation table).
    pub(crate) fn fork(&self) -> Self {
        WalReader {
            disk: self.disk.clone(),
            paths: self.paths.clone(),
            unit: self.unit,
            identity: self.identity,
            retained: self.retained.clone(),
            leases: FileLeases::new(MAX_OPEN_READERS),
        }
    }

    /// Registers retained read-only WAL generations from `manifest` so [`WalReader::read_frame`] resolves locators
    /// across both retained segments and the live WAL.
    pub(crate) fn with_retained(mut self, manifest: Option<&RetainedManifest>) -> Self {
        if let Some(manifest) = manifest {
            let root = self.disk.root();
            for seg in &manifest.segments {
                self.retained.entry(seg.wal_generation).or_insert_with(|| {
                    let dir = root.join(crate::store::wal_child(seg.wal_generation));
                    (WalPaths::new(dir), seg.unit)
                });
            }
        }
        self
    }

    /// Whether the domain still serves this reader's handle: the latch and the owner epoch, read without the disk
    /// mutex (ruling R-21).
    pub fn gate(&self) -> Result<(), GroupError> {
        match self.disk.gate_unlocked() {
            MemberGate::Ready => Ok(()),
            MemberGate::Latched => Err(GroupError::DomainLatched),
            MemberGate::Stale => Err(GroupError::Revoked),
        }
    }

    /// The segment handles this reader has open now (alive, not entries of a cache).
    pub fn open_handles(&self) -> usize {
        self.leases.open_handles()
    }

    /// The segment files that have a handle open now (after a drain: the files a read still holds), as paths.
    pub fn open_paths(&self) -> Vec<String> {
        self.leases.open_paths()
    }

    /// Retires this reader for good (it belongs to a replaced file generation): it opens no segment any more.
    pub fn retire(&self) {
        self.leases.retire();
    }

    /// Closes the idle handles of this reader and waits, as long as `ctx` allows, for the reads that hold one: what
    /// reclamation of WAL segments does before it removes one. New opens are refused meanwhile (retryable).
    pub fn drain_handles(
        &self,
        ctx: &sp_model::Ctx,
        clock: &dyn sp_sim::Clock,
    ) -> Result<(), sp_model::Fault> {
        self.leases.drain(ctx, clock)
    }

    /// Reads and verifies the frame a locator names (from the live WAL or any retained WAL generation registered with
    /// [`WalReader::with_retained`]).
    pub fn read_frame(&self, at: &Locator) -> Result<Frame, GroupError> {
        self.gate()?;
        let (paths, unit) = if at.generation == self.identity.1 {
            (&self.paths, self.unit)
        } else if let Some((ret_paths, ret_unit)) = self.retained.get(&at.generation) {
            (ret_paths, *ret_unit)
        } else {
            return Err(GroupError::Read(ReadError::WrongFrame));
        };
        let path = paths.segment(at.segment);
        let key = path.to_string_lossy().into_owned();
        let lease = self
            .leases
            .lease(&key, || self.disk.open_reader(&path))
            .map_err(|e| match e {
                LeaseError::Refused => GroupError::HandlesBusy,
                LeaseError::Retired => GroupError::Retired,
                LeaseError::Open(DiskError::NotFound) => {
                    GroupError::Read(ReadError::Corrupt(Corruption::SegmentMissing {
                        segment: at.segment,
                    }))
                }
                LeaseError::Open(DiskError::Exhausted) => GroupError::HandlesBusy,
                LeaseError::Open(e) => GroupError::Read(ReadError::Io(e)),
            })?;
        read_frame_via(lease.reader(), unit, at).map_err(|e| match e {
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

    /// Reads every canonical entry frame in `after + 1..=upto` using `index` (covering both retained and live WAL
    /// generations), verifying every frame against its locator.
    pub(crate) fn entries_from_index(
        &self,
        index: &LogIndex,
        after: u64,
        upto: u64,
    ) -> Result<Vec<(Locator, Frame)>, GroupError> {
        self.gate()?;
        if upto <= after {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(usize::try_from(upto - after).unwrap_or(0));
        for i in after + 1..=upto {
            let loc = index
                .locator_of(i)
                .ok_or(GroupError::Read(ReadError::Corrupt(
                    Corruption::SegmentMissing { segment: 0 },
                )))?;
            let frame = self.read_frame(&loc)?;
            out.push((loc, frame));
        }
        Ok(out)
    }
}
