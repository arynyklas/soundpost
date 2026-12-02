//! Soundpost control-plane core (`sp-control`).
//!
//! This crate is a sans-IO core scanned by `cargo xtask lint-seams` (no ambient clock, randomness,
//! filesystem, sockets, threads, or processes).
//!
//! * [`layout`]: 64 fixed data slots + 1 control group placement table, rendezvous voter
//!   selection enforcing three distinct declared failure domains and unique physical
//!   `storage_identity` (`D3-1`, `D3-8`, R-42), monotonic never-reused `RaftId` allocation,
//!   separation of placement intent from applied membership, fixed slot identity (`D3-4`), and
//!   PR-9 layout-intent command shapes consumed by Task 2.17.

pub mod layout;
