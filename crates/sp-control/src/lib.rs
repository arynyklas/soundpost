//! Soundpost control-plane core (`sp-control`).
//!
//! This crate is a sans-IO core scanned by `cargo xtask lint-seams` (no ambient clock, randomness,
//! filesystem, sockets, threads, or processes).
//!
//! * [`command`]: closed deterministic control commands, read-record preconditions (`O102-1`),
//!   wire codecs (`C05-6`), PR-9 layout commands (`C05-20`), and replicated entry envelopes.
//! * [`table`]: named per-record ledger tables (`AdmissionLedger`, `SettlementLedger`,
//!   `BookLedger`, `InstanceLedger`, `LoginLedger`, `LayoutLedger`, `AuthorityLedger`,
//!   `OutboxLedger`) behind the narrow [`table::LedgerTable`] cost/bounds trait (`O84-1`,
//!   `I-ctl-1`, D84, D85, D86, D108).
//! * [`retry`]: PR-3 command-ID retry table with replicated monotonically advancing exclusion
//!   floor, leader admission sequence ordering, bounded per-command pruning, and compact metadata
//!   only (`O4-1`, `I-ctl-4`).
//! * [`effects`]: control-generated outbox records written atomically with control apply.
//! * [`state`]: full in-memory projection of all named tables with canonical per-table SHA-256
//!   digests (`C05-16`).
//! * [`apply`]: pure deterministic `apply(&mut Txn, &ControlEntry) -> Outcome<CommandResult>` and
//!   bounded-turn writer fairness scheduler (`O107-1`, `C05-18`).
//! * [`authority`]: PR-5 immutable applied-watermark authority view cell with no wall-clock or
//!   heartbeat contact time (`D4-8`).
//! * [`snapshot`]: compact, chunked control snapshot format (`SPCS`/`SPCK` v1) bounded below the
//!   record limit (`O86-1`, `I-ctl-4`).
//! * [`layout`]: 64 fixed data slots + 1 control group placement table, rendezvous voter
//!   selection, monotonic never-reused `RaftId` allocation, and PR-9 layout-intent commands
//!   (`D3-1`, `D3-4`, `D3-8`, `C05-20`).
//! * [`store`]: control write domain, dedicated WAL, `redb` 2PC state store, PR-4 cut cadence
//!   (`O32-1`), atomic generation snapshot installation (`O86-1`), owner loop, and reserved-capacity
//!   I/O pools (`D7.1-22`, `I-ctl-2`).
//! * [`sim_suite`]: deterministic simulation suites (`ctl-starvation-sim`, `control-sim`).

pub mod apply;
pub mod audit;
pub mod authority;
pub mod command;
pub mod effects;
pub mod erase;
pub mod fence;
pub mod layout;
pub mod policy;
pub mod pump;
pub mod registry;
pub mod reserve;
pub mod retry;
pub mod rules_ledger;
pub mod sim_suite;
pub mod snapshot;
pub mod state;
pub mod store;
pub mod table;
pub mod workflow_ledger;
