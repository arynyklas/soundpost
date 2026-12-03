//! Durable storage cores of the single-voter write path.
//!
//! This crate is a core (`cargo xtask lint-seams`): it never reads the clock, draws ambient randomness, touches files
//! or sockets. Its state machines consume events and emit actions; the disk it talks to is the [`sp_sim::Disk`] trait
//! (the simulator in tests, `sp_durablefs::LinuxDisk` in production). The two driver files, `engine.rs` and `pool.rs`,
//! own threads and the clock and are the exempt host-side part (`xtask/src/lint_seams.rs`).
//!
//! * [`wal`]: the per-group write-ahead log, its two-slot frontier file and the proven-boundary recovery rule.
//! * [`meta`]: the small typed metadata database of a write domain (applied cursors, receipts, tombstone and deny
//!   fences) on `redb`, behind a storage backend over the same disk seam.
//! * [`group`]: the five durability milestones of a single-voter group as a sans-IO core ([`group::GroupCore`]) and the
//!   owner step that releases a reply ([`group::GroupRt`]).
//! * [`entry`], [`apply`], [`window`], [`segment`], [`view`], [`cut`], [`receipt`]: what a committed batch becomes:
//!   the WAL entry payload, its deterministic apply, the window of rows that reference WAL frames by locator, the
//!   sealed segments a cut writes into a new generation, the immutable applied views readers hold, and the receipts.
//! * [`store`]: a group's files and how they are opened (created, or recovered with the committed-but-unapplied
//!   entries replayed).
//! * [`engine`] and [`pool`]: the production driver: 64 groups on a bounded set of event loops, bounded worker pools
//!   for the WAL, the metadata and the reads.
//! * `sim_suite` (feature `testing`): the same owner step driven by the simulator, and a disk probe.
//! * [`deny`], [`slots`], [`scan`], [`live`]: the read side on immutable views: the deny fence and its published epoch,
//!   the slot pools, scans on pinned views and live subscriptions (Task 1.7).
//! * [`erase`], [`erase_guard`], [`snapshot`], [`residual`]: erasure by file generations (Task 1.8): a new WAL, metadata
//!   database and sealed segments without the erased rows, published by one compare-and-swap of the generation root,
//!   then the removal of the superseded files, with the report of every file the store owns.

pub(crate) mod access;
pub mod apply;
pub mod codec;
pub mod compact;
pub mod cut;
pub mod deny;
pub mod engine;
pub mod entry;
pub mod erase;
pub mod erase_cut;
pub mod erase_guard;
pub mod erase_voter;
pub mod fence_entry;
pub mod group;
pub(crate) mod handoff;
pub(crate) mod lease;
pub mod live;
pub mod meta;
pub mod pool;
pub mod pressure;
pub mod receipt;
pub mod reservation;
pub mod residual;
pub mod scan;
pub(crate) mod scan_build;
pub mod segment;
#[cfg(feature = "testing")]
pub mod sim_suite;
pub mod slots;
pub mod snapshot;
pub mod snapshot_install;
pub mod snapshot_send;
pub mod store;
pub mod view;
pub mod wal;
pub mod watchdog;
pub mod window;
