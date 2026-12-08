//! The per-group write-ahead log (design §7.1) with the proven-boundary recovery rule.
//!
//! One WAL belongs to one group and one file generation. It is a sequence of segment files of sector-aligned,
//! checksummed frames (entries and hard states, [`frame`]) and a frontier file of two alternating slots
//! ([`frontier`]) that names the **proven prefix**: the last certified frame and the hard state.
//!
//! * [`WalCore`] is the sans-IO write path: `append(frames)` yields actions (`Rotate`, `Write`, `Sync`,
//!   `WriteFrontier`, `SyncFrontier`), `on_completion` takes their completions (stale ones are dropped) and reports
//!   [`WalEvent::Certified`] only after a frontier covering the batch was synced; a failed write or sync latches it.
//! * [`WalDriver`] executes the actions on a disk (the simulator's or `LinuxDisk`) and reports the crash points of the
//!   process-kill tests.
//! * [`create`], [`recover`] and [`open`] make a WAL, find its proven prefix and truncate what lies beyond it; a failing
//!   frontier slot or a failing frame inside the prefix is [`Corruption`], never a torn tail.
//! * [`read_frame`] reads a frame by [`Locator`], off the owner loop, with its own file handle.
//!
//! * [`WalIo`] is the I/O side of a group's WAL (the disk handle, the owner lock, the latch and the driver), and
//!   [`WalReader`] reads frames by locator from any thread. [`GroupWal`] pairs a [`WalIo`] with a [`WalCore`] and runs
//!   them inline (the owner object of the tests and of single-threaded drivers); a production owner keeps the core on
//!   its event loop and calls [`WalIo::execute`] on a worker pool (rulings R-13 to R-16).
//!
//! The format, and the assumption the frontier rests on (a device writes one atomic write unit atomically), are in
//! `docs/storage/format-v1.md`.

pub(crate) mod core;
pub(crate) mod driver;
pub(crate) mod frame;
mod frontier;
mod group;
pub(crate) mod index;
mod io;
pub(crate) mod recover;
pub(crate) mod retained;
pub(crate) mod segment;

pub use self::core::{
    Action as WalAction, AppendError, CertifiedFrame, Input, IoResult as WalIoResult, Latch,
    Status, WalEvent,
};
pub use frame::{
    Frame, FrameError, HARD_STATE_LEN, HEADER_LEN, HardState, Kind, MAX_PAYLOAD, TRUNCATE_LEN,
    decode_truncate, encode_truncate,
};
pub use group::{GroupConfig, GroupError, GroupWal};
pub use index::{LogIndex, LogIndexError, TermRun, WorkingSet};
pub use io::{MAX_OPEN_READERS, WalIo, WalReader};
pub use recover::{Corruption, FrameRef, OpenError, Proven, Recovered, Truncated};
pub use retained::{
    DEFAULT_RETAIN_CAP_BYTES, DEFAULT_RETAIN_CAP_SEGMENTS, RETAINED_FILE, RETAINED_VERSION,
    RetainPolicy, RetainedManifest, RetainedSegmentMeta, WalSegmentSummary,
};
pub use segment::{CreateError, Locator, ReadError};

// The raw layer: the sans-IO core, the driver, the codecs and the free functions that take a disk and a path. They
// bypass the owner ([`GroupWal`]) and its lock and latch, so they exist only behind the `testing` feature, which
// `xtask deps check` refuses on any non-dev edge (the pattern of `sp-auth`).
#[cfg(feature = "testing")]
pub use self::core::{Action, Actions, CoreConfig, IoResult, WalCore};
#[cfg(feature = "testing")]
pub use driver::{WAL_POINTS, WalDriver};
#[cfg(feature = "testing")]
pub use frame::{
    FRAME_MAGIC, FrameHeader, Position, crc32c, decode, decode_header, encode, frame_len,
};
#[cfg(feature = "testing")]
pub use frontier::{
    FrontierError, FrontierHeader, MAX_UNIT, MIN_UNIT, RECORD_BLOCK, RECORD_LEN, REGION, Slot,
    SlotFrame, decode_header as decode_frontier_header, decode_slot,
    encode_header as encode_frontier_header, encode_slot, encode_slot_region, frame_align,
    slot_offset, valid_unit,
};
#[cfg(feature = "testing")]
pub use recover::{open, open_with_retained, recover, recover_with_retained, sync_proven};
#[cfg(feature = "testing")]
pub use segment::{CreateParams, WalPaths, create, parse_segment_name, read_frame};
