//! The one place a test builds a node: with the pinned crate the election timeout comes from a seeded, recording
//! `TimeoutSource` (patch P2); the baseline run against 0.7.0 (`--cfg raft070`, docs/support/raft-audit.md) has no seam
//! and draws from the library's own generator, so tests there never rely on the drawn value.

#![allow(unexpected_cfgs)]

use raft::{Config, RawNode};
use sp_replica::audit_storage::AuditStorage;

#[cfg(not(raft070))]
use sp_replica::seam::{DrawLog, Recording, RngTimeouts};

#[cfg(not(raft070))]
pub fn new_node(
    config: &Config,
    store: AuditStorage,
    group: u64,
    seed: u64,
) -> (RawNode<AuditStorage>, DrawLog) {
    use sp_sim::Seed;
    let log = DrawLog::new();
    let source = Recording::new(
        RngTimeouts::new(Seed(seed).fork(&format!("node{}", config.id)).rng()),
        log.clone(),
    );
    let logger = slog::Logger::root(slog::Discard, slog::o!());
    let raw = RawNode::with_timeout_source(config, store, &logger, group, Box::new(source))
        .expect("raw node");
    (raw, log)
}

#[cfg(raft070)]
pub fn new_node(
    config: &Config,
    store: AuditStorage,
    _group: u64,
    _seed: u64,
) -> (RawNode<AuditStorage>, super::sp_replica_draws::DrawLog) {
    let logger = slog::Logger::root(slog::Discard, slog::o!());
    let raw = RawNode::new(config, store, &logger).expect("raw node");
    (raw, super::sp_replica_draws::DrawLog)
}
