//! Audit claim 8 of Task 2.1: snapshots. `Snapshot.data` is opaque and rides inside one message (so the adapter puts
//! only a transfer token and the metadata in it), `report_snapshot` and `request_snapshot` drive the progress state,
//! and a `Ready` holding a snapshot keeps later entries from being delivered until it is persisted.
//!
//! Evidence kind: production test.

mod common;

use common::*;
use raft::eraftpb::{ConfState, MessageType, Snapshot};
use raft::protocompat::PbMessageExt;
use raft::{ProgressState, SnapshotStatus};

fn snapshot_of(index: u64, term: u64, data: Vec<u8>) -> Snapshot {
    let mut s = Snapshot {
        data,
        ..Snapshot::default()
    };
    s.mut_metadata().index = index;
    s.mut_metadata().term = term;
    s.mut_metadata().set_conf_state(ConfState {
        voters: vec![1, 2, 3],
        ..ConfState::default()
    });
    s
}

/// A leader (1) whose log is compacted past everything node 3 has: the next send to node 3 needs a snapshot.
fn leader_needing_a_snapshot(seed: u64, data: Vec<u8>) -> (Net, u64) {
    let mut net = Net::with_config(&[1, 2, 3], seed, |_| {});
    net.elect(1);
    net.isolate(3);
    for tag in [b"a", b"b", b"c"] {
        net.propose(1, tag).expect("propose");
    }
    let upto = net.node(1).applied.last().expect("applied").index;
    net.node(1).store.compact(upto + 1);
    let term = net.node(1).term();
    net.node(1)
        .store
        .prepare_snapshot(snapshot_of(upto, term, data));
    net.heal();
    (net, upto)
}

// obligation: I-rep-2
#[test]
fn snapshot_data_is_opaque_and_rides_inside_one_message_whatever_its_size() {
    let token = vec![0xAB; 3 << 20];
    let (mut net, upto) = leader_needing_a_snapshot(41, token.clone());
    net.tick_all(12);

    assert_eq!(
        net.snapshot_msgs.len(),
        1,
        "one message carries the whole snapshot"
    );
    let m = &net.snapshot_msgs[0];
    let snap = m.snapshot.as_ref().expect("snapshot in the message");
    assert_eq!(
        snap.data, token,
        "the data is byte for byte what the store gave"
    );
    assert_eq!(snap.get_metadata().index, upto);
    assert!(
        m.compute_size() as usize > token.len(),
        "the message is larger than the data, above max_size_per_msg of {}: no chunking",
        1 << 20
    );
    assert_eq!(net.node(3).snapshots.len(), 1);
    assert_eq!(net.node(3).snapshots[0].data.len(), token.len());
    assert_eq!(net.node(3).last_index(), net.node(1).last_index());
}

// obligation: I-rep-2
#[test]
fn report_snapshot_returns_the_progress_to_probe_and_request_snapshot_asks_the_leader() {
    let (mut net, upto) = leader_needing_a_snapshot(42, b"token".to_vec());
    // The snapshot message is lost on its way.
    net.drop_types.insert(MessageType::MsgSnapshot);
    net.tick_all(12);
    {
        let pr = net.node(1).raw.raft.prs().get(3).expect("progress");
        assert_eq!(
            pr.state,
            ProgressState::Snapshot,
            "sent: the leader waits for the report"
        );
        assert_eq!(pr.pending_snapshot, upto);
    }
    net.node(1).raw.report_snapshot(3, SnapshotStatus::Failure);
    {
        let pr = net.node(1).raw.raft.prs().get(3).expect("progress");
        assert_eq!(
            pr.state,
            ProgressState::Probe,
            "a failed transfer is probed again"
        );
        assert_eq!(pr.pending_snapshot, 0);
    }
    // Delivered this time, and reported as done.
    net.drop_types.clear();
    net.tick_all(12);
    assert_eq!(net.node(3).snapshots.len(), 1);
    net.node(1).raw.report_snapshot(3, SnapshotStatus::Finish);
    assert_eq!(net.node(3).last_index(), net.node(1).last_index());

    // A follower asks for a snapshot: the leader's store is asked for one at least as new as the follower's last index.
    let last = net.node(3).last_index();
    let term = net.node(1).term();
    net.node(1)
        .store
        .prepare_snapshot(snapshot_of(last, term, b"again".to_vec()));
    net.node(3)
        .raw
        .request_snapshot()
        .expect("a follower with a leader may ask");
    net.settle();
    let requests = net.node(1).store.snapshot_requests();
    assert!(requests.contains(&(last, 3)), "{requests:?}");
    assert_eq!(net.node(3).snapshots.len(), 2);
    assert_eq!(net.node(3).snapshots[1].data, b"again");

    // A leader cannot ask itself.
    assert!(matches!(
        net.node(1).raw.request_snapshot(),
        Err(raft::Error::RequestSnapshotDropped)
    ));
}

// obligation: I-rep-2
#[test]
fn a_ready_holding_a_snapshot_blocks_later_committed_entries_until_it_is_persisted() {
    let (mut raw, store, _) = standalone(2, &[1, 2, 3], &[], hs(2, 0, 0));
    let mut m = msg(MessageType::MsgSnapshot, 1, 2, 2);
    m.snapshot = Some(snapshot_of(10, 2, b"token".to_vec()));
    raw.step(m).expect("step snapshot");
    // Entries after the snapshot, committed, arrive before the owner has taken a Ready.
    raw.step(append(1, 2, 2, (10, 2), vec![ent(11, 2), ent(12, 2)], 12))
        .expect("step append");

    let mut a = raw.ready();
    assert_eq!(a.snapshot().get_metadata().index, 10);
    assert_eq!(
        a.entries().iter().map(|e| e.index).collect::<Vec<_>>(),
        [11, 12],
        "the entries follow the snapshot in the same Ready: persist the snapshot first"
    );
    assert!(
        a.committed_entries().is_empty(),
        "nothing is committed-and-persisted yet"
    );
    let a_number = a.number();
    let snap = a.snapshot().clone();
    store.apply_snapshot(&snap).expect("install");
    let ents = a.take_entries();
    store.append(&ents).expect("append");
    raw.advance_append_async(a);

    // Persistence of the snapshot is not notified: later Readies still deliver nothing.
    if raw.has_ready() {
        let b = raw.ready();
        assert!(
            b.committed_entries().is_empty(),
            "blocked until the snapshot is persisted"
        );
        raw.advance_append_async(b);
    }
    raw.on_persist_ready(a_number);
    let c = raw.ready();
    assert_eq!(
        c.committed_entries()
            .iter()
            .map(|e| e.index)
            .collect::<Vec<_>>(),
        [11, 12],
        "delivered after on_persist_ready"
    );
}
