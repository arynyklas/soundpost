//! Audit claim 9 of Task 2.1: limits and drops. The library has no entry size cap (`limit_size` keeps the first entry
//! whatever its size, `max_size_per_msg` 0 means one entry per message), `max_uncommitted_size` admits a proposal when
//! nothing is uncommitted, and every `ProposalDropped` condition is distinguishable from state so the adapter maps it to
//! a typed outcome; the adapter's own refusals (above the design section 6 limits, before `propose` and before decode)
//! are therefore its job, and the tests show why.
//!
//! Evidence kind: production test.

#![allow(unexpected_cfgs)]

mod common;

use common::*;
use raft::eraftpb::{Entry, Message, MessageType};
use raft::protocompat::PbMessageExt;
use raft::util::limit_size;
use raft::{Error, NO_LIMIT, RawNode, StateRole};
use sp_replica::audit_storage::AuditStorage;

// obligation: I-rep-2
#[test]
fn limit_size_always_keeps_the_first_entry_whatever_its_size() {
    let big = |i: u64| ent_data(i, 1, &vec![7u8; 1 << 20]);
    let mut v = vec![big(1), big(2), big(3)];
    limit_size(&mut v, Some(0));
    assert_eq!(v.len(), 1, "0 means one entry");
    let mut v = vec![big(1), big(2), big(3)];
    limit_size(&mut v, Some(1));
    assert_eq!(v.len(), 1, "a limit below one entry still keeps one");
    let mut v = vec![big(1), big(2), big(3)];
    limit_size(&mut v, Some((2 << 20) + 100));
    assert_eq!(v.len(), 2);
    let mut v = vec![big(1), big(2), big(3)];
    limit_size(&mut v, Some(NO_LIMIT));
    assert_eq!(v.len(), 3);
    let mut v = vec![big(1), big(2), big(3)];
    limit_size(&mut v, None);
    assert_eq!(v.len(), 3);
}

// obligation: I-rep-2
#[test]
fn max_size_per_msg_zero_means_one_entry_per_append_message() {
    let mut net = Net::with_config(&[1, 2, 3], 51, |c| {
        c.max_size_per_msg = 0;
        c.batch_append = false;
    });
    net.elect(1);
    net.isolate(3);
    for tag in [b"a", b"b", b"c", b"d", b"e"] {
        net.propose(1, tag).expect("propose");
    }
    net.heal();
    net.log.clear();
    net.tick_all(20);
    let to_3: Vec<usize> = net
        .log
        .iter()
        .filter(|l| l.0 == 1 && l.1 == 3 && l.2 == MessageType::MsgAppend)
        .map(|l| l.3)
        .collect();
    assert!(
        to_3.iter().sum::<usize>() >= 5,
        "node 3 was sent the entries it lacked: {to_3:?}"
    );
    assert!(
        to_3.iter().all(|&n| n <= 1),
        "one entry per message: {to_3:?}"
    );
    assert_eq!(net.node(3).last_index(), net.node(1).last_index());
}

// obligation: I-rep-2
#[test]
fn there_is_no_entry_size_cap_in_the_library_or_its_codec() {
    // A single voter commits what it is given: no cap on the entry, whatever the design limit of the product.
    let mut net = Net::with_config(&[1], 52, |c| {
        c.max_size_per_msg = 0;
        c.max_uncommitted_size = 1;
    });
    net.elect(1);
    let huge = vec![0x5Au8; 9 << 20];
    net.propose(1, &huge)
        .expect("an entry above 4 MiB is accepted: the adapter must refuse it first");
    assert_eq!(
        net.node(1).applied.last().expect("applied").data.len(),
        huge.len()
    );

    // The codec decodes a message of any length it is given.
    let mut m = Message::default();
    m.set_msg_type(MessageType::MsgAppend);
    m.entries = vec![ent_data(1, 1, &huge)];
    let bytes = m.write_to_bytes().expect("encode");
    assert!(bytes.len() > huge.len());
    let mut back = Message::default();
    back.merge_from_bytes(&bytes).expect("decode");
    assert_eq!(back.entries[0].data.len(), huge.len());
}

// obligation: I-rep-2
#[test]
fn max_uncommitted_size_admits_a_proposal_when_nothing_is_uncommitted_and_drops_beyond() {
    let mut net = Net::with_config(&[1, 2, 3], 53, |c| {
        c.max_size_per_msg = 50;
        c.max_uncommitted_size = 100;
    });
    net.elect(1);
    net.isolate(1);
    // Nothing is uncommitted: a proposal far above the limit is admitted.
    net.propose(1, &[1u8; 1000])
        .expect("the first proposal is always admitted");
    assert_eq!(net.node(1).raw.raft.uncommitted_size(), 1000);
    // Now the limit applies: the next one is dropped.
    let dropped = net.propose(1, &[2u8; 1]);
    assert!(
        matches!(dropped, Err(Error::ProposalDropped)),
        "{dropped:?}"
    );
    // Committing frees the budget.
    net.heal();
    net.tick_all(10);
    assert_eq!(net.node(1).raw.raft.uncommitted_size(), 0);
    net.propose(1, &[3u8; 1]).expect("admitted again");
}

/// What the adapter can tell from state at the moment of a `ProposalDropped`: the typed outcome it maps it to.
#[derive(Debug, PartialEq, Eq)]
enum Why {
    NoLeader,
    NotLeader,
    Transferring,
    UncommittedLimit,
}

fn why(raw: &RawNode<AuditStorage>, limit: usize) -> Why {
    let r = &raw.raft;
    if r.state != StateRole::Leader {
        if r.leader_id == raft::INVALID_ID || r.state != StateRole::Follower {
            return Why::NoLeader;
        }
        return Why::NotLeader;
    }
    if r.lead_transferee.is_some() {
        return Why::Transferring;
    }
    assert!(r.uncommitted_size() > limit);
    Why::UncommittedLimit
}

// obligation: I-rep-2
#[test]
fn every_proposal_dropped_condition_is_distinguishable_from_state() {
    // No leader known (a fresh follower).
    let mut net = Net::new(&[1, 2, 3], 54);
    let e = net.propose(2, b"x");
    assert!(matches!(e, Err(Error::ProposalDropped)));
    assert_eq!(why(&net.node(2).raw, 0), Why::NoLeader);

    // A follower that knows a leader: the profile disables forwarding, so it drops; the caller goes to the leader.
    net.elect(1);
    let e = net.propose(2, b"x");
    #[cfg(not(raft070))]
    {
        assert!(matches!(e, Err(Error::ProposalDropped)));
        assert_eq!(why(&net.node(2).raw, 0), Why::NotLeader);
    }
    #[cfg(raft070)]
    assert!(
        e.is_ok(),
        "0.7.0 has no disable_proposal_forwarding: it forwards"
    );

    // A leader transferring leadership drops proposals until the transfer ends.
    net.cut(1, 2);
    net.cut(2, 1);
    net.node(1).raw.transfer_leader(2);
    net.settle();
    assert!(
        net.node(1).raw.raft.lead_transferee.is_some(),
        "the transfer is pending"
    );
    let e = net.propose(1, b"y");
    assert!(matches!(e, Err(Error::ProposalDropped)));
    assert_eq!(why(&net.node(1).raw, 0), Why::Transferring);

    // The uncommitted limit is tested in its own test; a pending conf change is not a drop at all (membership audit).
    let _ = (Entry::default(), NO_LIMIT);
}

// obligation: I-rep-2
#[test]
fn a_candidate_drops_proposals() {
    let (mut raw, store, _) = standalone(1, &[1, 2, 3], &[(1, 1)], hs(1, 0, 1));
    raw.campaign().expect("campaign");
    flush(&mut raw, &store);
    // Pre-candidate: no leader at this term.
    let e = raw.propose(vec![], b"z".to_vec());
    assert!(matches!(e, Err(Error::ProposalDropped)));
    assert_eq!(why(&raw, 0), Why::NoLeader);
}

// obligation: I-rep-2
#[test]
fn the_unstable_entry_buffer_shrinks_after_a_burst_over_ten_million_entries() {
    // Upstream fix #589: after a burst of proposals is persisted, the `Vec` behind the unstable log gives its capacity
    // back. 0.7.0 keeps the burst's capacity for ever (the baseline run records it); the pinned commit must not.
    const BURST: usize = 100_000;
    const BURSTS: usize = 100; // 10^7 entries in all
    let (mut raw, store, _) = standalone(1, &[1], &[], hs(0, 0, 0));
    raw.campaign().expect("campaign");
    flush(&mut raw, &store);
    assert_eq!(
        raw.raft.state,
        StateRole::Leader,
        "a single voter leads at once"
    );

    let mut peak = 0usize;
    let mut after = 0usize;
    for _ in 0..BURSTS {
        for _ in 0..BURST {
            raw.propose(vec![], vec![0u8; 8]).expect("propose");
        }
        peak = peak.max(raw.raft.raft_log.unstable.entries.capacity());
        flush(&mut raw, &store);
        after = after.max(raw.raft.raft_log.unstable.entries.capacity());
        let applied = raw.raft.raft_log.applied;
        store.compact(applied + 1);
    }
    println!("unstable buffer capacity: peak {peak} entries, after the drain at most {after}");
    assert!(peak >= BURST, "the burst did grow the buffer: {peak}");
    assert!(
        after <= 1024,
        "the buffer kept {after} entries of capacity after the burst was persisted"
    );
}
