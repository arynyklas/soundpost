//! The replicated-group core of Phase 2 (raft-rs behind an audited adapter).
//!
//! * [`seam`]: deterministic election-timeout seam (PR-1 patch P2) and [`seam::SeamedNode`], the
//!   sole constructor of a Raft node in production code (keeps the library node private and
//!   re-checks the audited profile after every call; finding F1 and F12).
//! * [`errors`]: entry size bounds (`MAX_ENTRY`), persist/apply errors, and `ProposalDropped`
//!   classification.
//! * [`fence`]: `(term, index)` proposal tracking, Safe ReadIndex binding, and PR-8 `FenceToken`.
//! * [`storage`]: zero-I/O in-memory `raft::Storage` read seam with bounded payload cache and
//!   async-only `LogTemporarilyUnavailable` miss handling.
//! * [`ready`]: strict PR-2 Ready certification queue holding all outgoing messages until local
//!   durability certification.
//! * [`node`]: sans-IO single-group [`node::ReplicaCore`] (`on_event -> Vec<Action>`) and
//!   bounded-work [`node::OwnerInbox`] turn scheduler.
//! * [`sim_suite`]: multi-voter cluster simulation suites and Version 2 schedule replay over
//!   [`sp_sim::Cluster`].
//! * [`audit_storage`]: in-memory `Storage` used by the Task 2.1 audit suite.
//!
//! Every module in this crate is sans-IO (`cargo xtask lint-seams`).

pub mod audit_storage;
pub mod call;
pub mod engine;
pub mod errors;
pub mod faultmap;
pub mod fence;
pub mod identity;
pub mod membership;
pub mod net;
pub mod node;
pub mod reads;
pub mod ready;
pub mod seam;
pub mod sim_suite;
pub mod snapshot;
pub mod storage;
