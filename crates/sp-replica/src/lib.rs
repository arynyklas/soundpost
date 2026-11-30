//! The replicated-group core of Phase 2 (raft-rs behind an audited adapter).
//!
//! Task 2.1 lands only the audit of the pinned library and what that audit needs: the election-timeout seam and the
//! audited node ([`seam`]: [`seam::SeamedNode`] is the one way this crate builds a raft node, it keeps the library node
//! private and re-checks the audited profile after every call) and a memory `Storage` that models the contract the audit
//! tests ([`audit_storage`]). The audit itself is the test suite of this crate (`tests/audit_*.rs`, `tests/seam.rs`,
//! `tests/seam_node.rs`) and its decision is recorded in `docs/support/raft-audit.md`. Nothing here reads the clock or
//! draws ambient randomness; `cargo xtask lint-seams` will list this crate when Task 2.17 adds the `sp-replica` and
//! `sp-control` cores (row `I-rep-5`).

pub mod audit_storage;
pub mod seam;
