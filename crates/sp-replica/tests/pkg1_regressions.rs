//! Regression tests for Package 1 (M-8: `sp-replica` seam & `AuditStorage`).

use raft::Storage;
use raft::eraftpb::{ConfState, HardState, Snapshot, SnapshotMetadata};
use sp_replica::audit_storage::AuditStorage;
use sp_replica::seam::{
    CallError, DefaultTimeoutSource, SeamError, SeamedNode, audited_config, validate_profile,
};

#[test]
fn seamed_node_new_refuses_zero_id_instead_of_panicking() {
    let store = AuditStorage::new(&[1, 2, 3]);
    let cfg = audited_config(0);
    let res = SeamedNode::new(&cfg, store, 1, Box::new(DefaultTimeoutSource::new(1)));
    assert!(
        matches!(res, Err(SeamError::Profile(_))),
        "id == 0 must return Err(SeamError::Profile(_)), not panic"
    );
}

#[test]
fn validate_profile_refuses_unbounded_message_and_uncommitted_sizes() {
    for tweak in [
        (|c: &mut raft::Config| c.max_size_per_msg = raft::NO_LIMIT) as fn(&mut raft::Config),
        |c| c.max_size_per_msg = 0,
        |c| c.max_uncommitted_size = raft::NO_LIMIT,
        |c| c.max_uncommitted_size = 0,
        |c| c.id = 0,
    ] {
        let mut c = audited_config(1);
        tweak(&mut c);
        assert!(
            validate_profile(&c).is_err(),
            "config outside audited profile was accepted (id={}, max_size_per_msg={}, max_uncommitted_size={})",
            c.id,
            c.max_size_per_msg,
            c.max_uncommitted_size
        );
    }
}

#[test]
fn ready_outstanding_refuses_persist_apply_and_fetch_callbacks() {
    let store = AuditStorage::new(&[1, 2, 3]);
    let mut node = SeamedNode::new(
        &audited_config(1),
        store,
        1,
        Box::new(DefaultTimeoutSource::new(1)),
    )
    .expect("node");
    node.campaign().expect("campaign");
    let rd = node.ready().expect("ready");
    assert!(matches!(
        node.on_persist_ready(rd.number()),
        Err(CallError::ReadyOutstanding)
    ));
    assert!(matches!(
        node.advance_apply(),
        Err(CallError::ReadyOutstanding)
    ));
    assert!(matches!(
        node.advance_apply_to(1),
        Err(CallError::ReadyOutstanding)
    ));
    assert!(matches!(
        node.on_entries_fetched(raft::GetEntriesContext::empty(false)),
        Err(CallError::ReadyOutstanding)
    ));
    let _ = node.advance(rd);
}

#[test]
fn audit_storage_apply_snapshot_never_rolls_back_commit() {
    let store = AuditStorage::new(&[1, 2, 3]);
    store.set_hard_state(HardState {
        term: 3,
        vote: 1,
        commit: 10,
    });
    let mut snap = Snapshot::default();
    let mut meta = SnapshotMetadata {
        index: 5,
        term: 2,
        ..SnapshotMetadata::default()
    };
    meta.set_conf_state(ConfState::from((vec![1, 2, 3], vec![])));
    snap.set_metadata(meta);
    store.apply_snapshot(&snap).expect("apply snapshot");
    let state = store.initial_state().expect("initial state");
    assert_eq!(
        state.hard_state.commit, 10,
        "apply_snapshot rolled back hard_state.commit from 10 to {}",
        state.hard_state.commit
    );
}
