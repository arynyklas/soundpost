//! The driver: executes the actions of a [`WalCore`] on a disk and feeds the completions back.
//!
//! The core never touches a file. A driver owns the open file handles of the WAL and executes one [`Action`] at a
//! time through the [`DurableDisk`] it is given: in simulation the executor of `sp-sim` over a `SimDisk`, in
//! production an I/O worker over `LinuxDisk`. The disk is a parameter of every call, not a field: the domain that owns
//! the disk (one object per write domain, controller ruling R-13) lends it.
//!
//! [`WalDriver::drain`] is the inline driver: it executes what the core hands out until the core has nothing more to
//! issue. The crash child of the process-kill tests and the simulator tests use it; a production owner loop executes
//! the same actions on its worker pool and delivers each completion with [`WalCore::on_completion`].
//!
//! # Crash points
//!
//! The driver calls [`CrashPoints::hit`] after each operation completed: `frame_written`, `frames_synced`,
//! `frontier_written`, `frontier_synced`, `rotated` (the segment file created and synced, its directory entry not yet)
//! and `rotation_dir_synced`. A test hook blocks the process there and the parent kills it ([`sp_durablefs::KillHarness`]).

use std::collections::{BTreeMap, VecDeque};

use sp_durablefs::{CrashPoints, DurableDisk};
use sp_sim::{Completion, DiskError, DiskResult};

use super::core::{Action, Actions, IoResult, WalCore, WalEvent};
use super::frontier::slot_offset;
use super::segment::WalPaths;

/// The crash points the driver reports.
pub const WAL_POINTS: [&str; 6] = [
    "frame_written",
    "frames_synced",
    "frontier_written",
    "frontier_synced",
    "rotated",
    "rotation_dir_synced",
];

/// The error of a step that comes after the file of a rotation exists: a refusal for resources there is not the clean
/// refusal of the create (the entry is made), so it is reported as the failed sync it is (an unknown outcome).
fn after_the_entry(e: DiskError) -> DiskError {
    if e == DiskError::Exhausted {
        DiskError::SyncFailed
    } else {
        e
    }
}

/// Executes the actions of one WAL.
pub struct WalDriver<D: DurableDisk, C: CrashPoints> {
    paths: WalPaths,
    crash: C,
    frontier: Option<D::File>,
    segments: BTreeMap<u64, D::File>,
}

impl<D: DurableDisk, C: CrashPoints> WalDriver<D, C> {
    /// A driver for the WAL in `paths`; `crash` is the hook of the named crash points.
    pub fn new(paths: WalPaths, crash: C) -> WalDriver<D, C> {
        WalDriver {
            paths,
            crash,
            frontier: None,
            segments: BTreeMap::new(),
        }
    }

    /// Executes one action and returns its completion. A failure is the completion's `Err`; the driver does not retry.
    pub fn execute(&mut self, disk: &mut D, action: &Action) -> Completion<IoResult> {
        Completion {
            id: action.id(),
            result: self.run(disk, action),
        }
    }

    fn run(&mut self, disk: &mut D, action: &Action) -> IoResult {
        match action {
            Action::Rotate { segment, .. } => {
                // A refusal of the create for want of a resource (`Exhausted`) is returned as it is: the domain checked
                // that no entry was made, so no byte was written and the rotation can be asked again (ruling R-39).
                let file = disk.create(&self.paths.segment(*segment))?;
                self.segments.insert(*segment, file);
                // The frames of the previous segment were synced before the rotation: its handle is not needed.
                if let Some(previous) = segment
                    .checked_sub(1)
                    .and_then(|n| self.segments.remove(&n))
                {
                    disk.close(previous);
                }
                // From here the file exists: whatever the errno, a failure is an unknown outcome and never a refusal
                disk.sync_data(file).map_err(after_the_entry)?;
                self.crash.hit("rotated");
                disk.sync_dir(self.paths.dir()).map_err(after_the_entry)?;
                self.crash.hit("rotation_dir_synced");
            }
            Action::Write {
                segment,
                offset,
                bytes,
                ..
            } => {
                let file = self.segment(disk, *segment)?;
                disk.write_all_at(file, *offset, bytes)?;
                self.crash.hit("frame_written");
            }
            Action::Sync { segment, .. } => {
                let file = self.segment(disk, *segment)?;
                disk.sync_data(file)?;
                self.crash.hit("frames_synced");
            }
            Action::WriteFrontier { slot, bytes, .. } => {
                let file = self.frontier(disk)?;
                disk.write_all_at(file, slot_offset(*slot), bytes)?;
                self.crash.hit("frontier_written");
            }
            Action::SyncFrontier { .. } => {
                let file = self.frontier(disk)?;
                // Task 1.9 Step 5b only: the feature measures the cost of the frontier sync by leaving it out. A build
                // with it never certifies anything durably and is never a product or a drill build.
                if !cfg!(feature = "measure-no-frontier-sync") {
                    disk.sync_data(file)?;
                }
                self.crash.hit("frontier_synced");
            }
        }
        Ok(())
    }

    fn segment(&mut self, disk: &mut D, segment: u64) -> DiskResult<D::File> {
        if let Some(file) = self.segments.get(&segment) {
            return Ok(*file);
        }
        let file = disk.open(&self.paths.segment(segment))?;
        self.segments.insert(segment, file);
        Ok(file)
    }

    fn frontier(&mut self, disk: &mut D) -> DiskResult<D::File> {
        if let Some(file) = self.frontier {
            return Ok(file);
        }
        let file = disk.open(&self.paths.frontier())?;
        self.frontier = Some(file);
        Ok(file)
    }

    /// Opens now the handles the first writes after an open need: the frontier and, when the log is already there, its
    /// tail segment (a new segment is created by its rotation). A writer that opened them lazily would meet a refusal
    /// for resources (no descriptor left) in the middle of a batch, where it is an action that failed and the group
    /// latches; here it is a refused open, which can be repeated (ruling R-34).
    pub fn open_handles(&mut self, disk: &mut D, tail: Option<u64>) -> DiskResult<()> {
        self.frontier(disk)?;
        if let Some(segment) = tail {
            // a log just created has no segment yet: its first write creates it
            match self.segment(disk, segment) {
                Ok(_) | Err(DiskError::NotFound) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Executes `first` and every action the core issues in answer, until the core has nothing more to issue, and
    /// returns the events the core reported on the way. A failed action latches the core ([`WalEvent::Latched`]); the
    /// drain ends there, because a latched core issues nothing.
    pub fn drain(&mut self, disk: &mut D, core: &mut WalCore, first: Actions) -> Vec<WalEvent> {
        let mut events = first.events;
        let mut pending: VecDeque<Action> = first.actions.into();
        while let Some(action) = pending.pop_front() {
            let completion = self.execute(disk, &action);
            let next = core.on_completion(completion);
            events.extend(next.events);
            pending.extend(next.actions);
        }
        events
    }

    /// Reports a crash point of the owner that holds this driver (`recover_barrier_synced`): the points of a
    /// recovery are not in [`WAL_POINTS`], which lists those a batch hits.
    pub fn crash_point(&self, point: &'static str) {
        self.crash.hit(point);
    }

    /// Releases every open file handle.
    pub fn close(&mut self, disk: &mut D) {
        if let Some(file) = self.frontier.take() {
            disk.close(file);
        }
        for (_, file) in std::mem::take(&mut self.segments) {
            disk.close(file);
        }
    }
}
