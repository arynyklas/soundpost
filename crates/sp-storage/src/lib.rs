//! Durable storage cores of the single-voter write path.
//!
//! This crate is a core (`cargo xtask lint-seams`): it never reads the clock, draws ambient randomness, touches files
//! or sockets. Its state machines consume events and emit actions; the disk it talks to is the [`sp_sim::Disk`] trait
//! (the simulator in tests, `sp_durablefs::LinuxDisk` in production).
//!
//! * [`wal`]: the per-group write-ahead log, its two-slot frontier file and the proven-boundary recovery rule.
//! * [`meta`]: the small typed metadata database of a write domain (applied cursors, receipts, tombstone and deny
//!   fences) on `redb`, behind a storage backend over the same disk seam.

pub mod meta;
pub mod wal;
