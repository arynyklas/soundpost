//! Audit claims 1 to 4 of Task 2.1 against the pinned raft-rs: the shape of `Ready`, `advance_append_async` and
//! `on_persist_ready`, committed versus persisted entries, follower and vote durability, and the conflicting suffix.
//! The truth table at the end records, by role, peer message, term, Ready number and hard-state delta, which bucket a
//! message of a `Ready` lands in and whether the `Ready` must sync.
//!
//! Evidence kind: production test (the real library over `AuditStorage`, no simulator).

#![allow(unexpected_cfgs)]

mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};

use common::*;
use raft::eraftpb::MessageType;
use raft::{LightReady, RawNode, Ready, StateRole};
use sp_replica::audit_storage::{AppendRefusal, AuditStorage};

type Raw = RawNode<AuditStorage>;

fn matched(n: &mut Node, id: u64) -> u64 {
    n.raw.raft.prs().get(id).expect("progress").matched
}

// obligation: I-rep-2
#[test]
fn ready_carries_every_documented_part_and_the_async_advance_returns_unit() {
    // The signatures are part of the claim: `advance_append_async` and `on_persist_ready` return `()`, and
    // `LightReady` belongs to the synchronous `advance`.
    let _async_advance: fn(&mut Raw, Ready) = RawNode::advance_append_async;
    let _persist: fn(&mut Raw, u64) = RawNode::on_persist_ready;
    let _sync_advance: fn(&mut Raw, Ready) -> LightReady = RawNode::advance;

    let mut net = Net::new(&[1, 2, 3], 1);
    net.elect(1);
    net.node(1).manual = true;
    net.node(1).propose(b"x").expect("leader accepts");

    let n = net.node(1);
    let mut rd = n.raw.ready();
    assert!(rd.number() >= 1, "Ready numbers start at 1");
    assert_eq!(rd.entries().len(), 1, "the proposal is in entries");
    assert_eq!(rd.entries()[0].data, b"x");
    assert!(rd.must_sync(), "new entries must sync");
    assert!(
        rd.hs().is_none(),
        "a leader's term, vote and commit did not move"
    );
    assert!(rd.ss().is_none());
    assert!(rd.snapshot().is_empty());
    assert!(rd.read_states().is_empty());
    assert!(
        rd.committed_entries().is_empty(),
        "nothing new is committed yet"
    );
    assert_eq!(
        types(rd.messages()),
        [MessageType::MsgAppend, MessageType::MsgAppend],
        "a leader sends its appends at once"
    );
    assert!(
        rd.persisted_messages().is_empty(),
        "a leader has no persisted bucket"
    );

    let ents = rd.take_entries();
    n.store.append(&ents).expect("append");
    _async_advance(&mut n.raw, rd);
}

// obligation: I-rep-2
#[test]
fn after_advance_append_async_the_owner_ticks_and_steps_while_persistence_runs_elsewhere() {
    let mut net = Net::new(&[1, 2, 3], 7);
    net.elect(1);
    // Only follower 2 can answer: the entry reaches a quorum only if the leader's own copy counts.
    net.cut(1, 3);
    net.cut(3, 1);
    net.node(1).manual = true;
    let before = net.node(1).committed();

    net.node(1).propose(b"a").expect("propose");
    let mut rd = net.node(1).raw.ready();
    let number = rd.number();
    let out = rd.take_messages();
    let ents = rd.take_entries();
    let idx = ents[0].index;
    // The `Storage` view serves the entry before the `advance_append_async` (the contract's proviso).
    net.node(1).store.append(&ents).expect("append");
    net.node(1).raw.advance_append_async(rd);
    net.send(out);
    net.settle();

    // The owner keeps ticking and stepping (the follower's response was stepped by `settle`) while the write runs.
    net.node(1).tick();
    net.node(1).tick();
    assert_eq!(net.node(1).last_index(), idx);
    assert_eq!(
        net.node(1).persisted(),
        idx - 1,
        "persistence not yet notified"
    );
    assert_eq!(
        matched(net.node(1), 1),
        idx - 1,
        "the leader's own match waits for persistence"
    );
    assert_eq!(matched(net.node(1), 2), idx, "the follower acknowledged");
    assert_eq!(
        net.node(1).committed(),
        before,
        "one follower plus an unpersisted leader entry is not a quorum"
    );

    net.node(1).raw.on_persist_ready(number);
    assert_eq!(net.node(1).persisted(), idx);
    assert_eq!(matched(net.node(1), 1), idx);
    assert_eq!(
        net.node(1).committed(),
        idx,
        "now the leader's copy counts and the entry commits"
    );
}

// obligation: I-rep-2
#[test]
fn on_persist_ready_is_cumulative() {
    let mut net = Net::new(&[1, 2, 3], 3);
    net.elect(1);
    net.node(1).manual = true;
    let base = net.node(1).persisted();

    let mut numbers = Vec::new();
    for tag in [b"a", b"b", b"c"] {
        net.node(1).propose(tag).expect("propose");
        let n = net.node(1);
        let mut rd = n.raw.ready();
        numbers.push(rd.number());
        let ents = rd.take_entries();
        n.store.append(&ents).expect("append");
        n.raw.advance_append_async(rd);
    }
    assert_eq!(numbers[1], numbers[0] + 1);
    assert_eq!(numbers[2], numbers[1] + 1);
    assert_eq!(net.node(1).persisted(), base, "nothing notified yet");

    net.node(1).raw.on_persist_ready(numbers[0]);
    assert_eq!(net.node(1).persisted(), base + 1);
    // Skipping the middle number persists it too: the notification is cumulative.
    net.node(1).raw.on_persist_ready(numbers[2]);
    assert_eq!(net.node(1).persisted(), base + 3);
}

// obligation: I-rep-2
#[test]
fn stepping_between_ready_and_advance_breaks_the_library_so_the_adapter_never_does() {
    let mut net = Net::new(&[1, 2, 3], 5);
    net.elect(1);
    net.node(1).manual = true;
    net.node(1).propose(b"y").expect("propose");
    let n = net.node(1);
    let rd = n.raw.ready();
    // A message of a higher term arrives between `ready()` and `advance*`: the node steps down and its hard state moves
    // under the Ready that is being handled.
    let mut hb = msg(MessageType::MsgHeartbeat, 2, 1, n.term() + 3);
    hb.commit = 0;
    n.raw.step(hb).expect("step");
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let _ = n.raw.advance(rd);
    }));
    assert!(
        outcome.is_err(),
        "advance after a step in between trips the library's own assertions"
    );
}

// obligation: I-rep-2
#[test]
fn committed_entries_are_delivered_only_up_to_min_committed_and_persisted() {
    let (mut raw, store, _) = standalone(2, &[1, 2, 3], &[(1, 1), (2, 1)], hs(1, 0, 2));
    // The leader sends entry 3 and says commit 2.
    raw.step(append(1, 2, 1, (2, 1), vec![ent(3, 1)], 2))
        .expect("step");
    let mut a = raw.ready();
    assert_eq!(a.entries().len(), 1);
    assert!(a.committed_entries().is_empty());
    let ents = a.take_entries();
    store.append(&ents).expect("append");
    let a_number = a.number();
    raw.advance_append_async(a);

    // Then it says commit 3 while the write of entry 3 has not been notified.
    raw.step(append(1, 2, 1, (3, 1), vec![], 3)).expect("step");
    let b = raw.ready();
    assert_eq!(raw.raft.raft_log.committed, 3);
    assert_eq!(raw.raft.raft_log.persisted, 2);
    assert!(
        b.committed_entries().is_empty(),
        "entry 3 is committed but not persisted: not delivered"
    );
    assert_eq!(b.hs().expect("commit moved").commit, 3);
    raw.advance_append_async(b);

    raw.on_persist_ready(a_number);
    let c = raw.ready();
    let delivered: Vec<u64> = c.committed_entries().iter().map(|e| e.index).collect();
    assert_eq!(delivered, [3], "delivered once persisted");
}

/// A leader whose two followers have acknowledged an entry that the leader itself has not yet been told is persisted:
/// the entry is committed. Returns the committed entries delivered by the next `Ready` before and after the leader's
/// own `on_persist_ready`.
fn leader_delivery(limit: u64) -> (Vec<u64>, Vec<u64>) {
    let mut net = Net::new(&[1, 2, 3], 61);
    net.elect(1);
    // `become_follower` resets the limit to 0 (even when the config sets it), so the switch is reached only at run time,
    // on a leader, with `set_max_apply_unpersisted_log_limit`.
    #[cfg(not(raft070))]
    net.node(1)
        .raw
        .raft
        .set_max_apply_unpersisted_log_limit(limit);
    #[cfg(raft070)]
    let _ = limit;
    net.node(1).manual = true;
    net.node(1).propose(b"p").expect("propose");
    let mut rd = net.node(1).raw.ready();
    let number = rd.number();
    let out = rd.take_messages();
    let ents = rd.take_entries();
    let idx = ents[0].index;
    net.node(1).store.append(&ents).expect("append");
    net.node(1).raw.advance_append_async(rd);
    net.send(out);
    net.settle();
    assert_eq!(net.node(1).committed(), idx, "two followers are a quorum");
    assert_eq!(
        net.node(1).persisted(),
        idx - 1,
        "the leader's own write is not notified"
    );

    let rd = net.node(1).raw.ready();
    let before: Vec<u64> = rd.committed_entries().iter().map(|e| e.index).collect();
    net.node(1).raw.advance_append_async(rd);
    net.node(1).raw.on_persist_ready(number);
    let after: Vec<u64> = if net.node(1).raw.has_ready() {
        net.node(1)
            .raw
            .ready()
            .committed_entries()
            .iter()
            .map(|e| e.index)
            .collect()
    } else {
        Vec::new()
    };
    (before, after)
}

// obligation: I-rep-2
#[test]
fn committed_entries_of_a_leader_wait_for_its_own_persistence_and_the_profile_keeps_the_limit_at_0()
{
    let (before, after) = leader_delivery(0);
    assert!(
        before.is_empty(),
        "committed but not persisted: not delivered: {before:?}"
    );
    assert_eq!(after.len(), 1, "delivered once persisted: {after:?}");

    // The switch that changes it exists upstream only, and the profile refuses it.
    #[cfg(not(raft070))]
    {
        let (before, after) = leader_delivery(10);
        assert_eq!(
            before.len(),
            1,
            "with a limit above 0 the unpersisted entry is applied"
        );
        assert!(after.is_empty());
        let mut config = cfg(1);
        config.max_apply_unpersisted_log_limit = 10;
        assert_eq!(
            sp_replica::seam::validate_profile(&config),
            Err(sp_replica::seam::ProfileRefusal::ApplyBeforePersist(10))
        );
    }
}

// obligation: I-rep-2
#[test]
fn a_follower_append_response_and_a_vote_response_wait_for_persistence() {
    let (mut raw, store, _) = standalone(2, &[1, 2, 3], &[(1, 1), (2, 1)], hs(1, 0, 2));
    raw.step(append(1, 2, 1, (2, 1), vec![ent(3, 1)], 2))
        .expect("step");
    let mut rd = raw.ready();
    assert!(rd.must_sync());
    assert!(
        rd.messages().is_empty(),
        "no message may leave before the write"
    );
    assert_eq!(
        types(rd.persisted_messages()),
        [MessageType::MsgAppendResponse]
    );
    let ents = rd.take_entries();
    store.append(&ents).expect("append");
    raw.advance(rd);

    // A vote: the vote and the term are in the hard state, and the response is in the persisted bucket.
    let (mut raw, _store, _) = standalone(2, &[1, 2, 3], &[(1, 1), (2, 1)], hs(1, 0, 2));
    let mut vote = msg(MessageType::MsgRequestVote, 3, 2, 2);
    vote.index = 2;
    vote.log_term = 1;
    raw.step(vote).expect("step");
    let rd = raw.ready();
    let h = rd.hs().expect("term and vote changed");
    assert_eq!((h.term, h.vote), (2, 3));
    assert!(rd.must_sync(), "a vote must be durable before it is told");
    assert!(rd.messages().is_empty());
    assert_eq!(
        types(rd.persisted_messages()),
        [MessageType::MsgRequestVoteResponse]
    );
    assert!(!rd.persisted_messages()[0].reject);
}

// obligation: I-rep-2
#[test]
fn a_conflicting_suffix_starts_at_or_below_the_stable_last_index_and_append_truncates() {
    let (mut raw, store, _) = standalone(2, &[1, 2, 3], &[(1, 1), (2, 1), (3, 1)], hs(1, 0, 1));
    // The new leader of term 2 has entry 2 of term 2: the follower's entries 2 and 3 are not on its log.
    raw.step(append(3, 2, 2, (1, 1), vec![ent(2, 2)], 1))
        .expect("step");
    let mut rd = raw.ready();
    let ents = rd.take_entries();
    assert_eq!(ents.len(), 1);
    assert_eq!(ents[0].index, 2);
    assert!(
        ents[0].index <= store.last_index_now(),
        "starts at or below the stable last index"
    );

    let appended = store
        .append(&ents)
        .expect("a conflicting suffix is accepted");
    assert_eq!(appended.truncated_from, Some(2));
    assert_eq!(store.last_index_now(), 2, "the old entry 3 is gone");
    assert_eq!(store.entry(2).expect("entry 2").term, 2);
    assert!(store.entry(3).is_none());
    raw.advance(rd);
}

// obligation: I-rep-2
#[test]
fn the_committed_prefix_is_never_truncated() {
    // The storage refuses.
    let store = AuditStorage::new(&[1, 2, 3]);
    store
        .append(&[ent(1, 1), ent(2, 1), ent(3, 1)])
        .expect("preload");
    store.note_committed(2);
    assert_eq!(
        store.append(&[ent(2, 3)]).expect_err("must refuse"),
        AppendRefusal::CommittedPrefix {
            committed: 2,
            got: 2
        }
    );
    assert_eq!(store.entry(2).expect("kept").term, 1);

    // And the library never asks for it: a leader's append whose previous index is below the follower's commit is
    // answered with the commit and changes nothing (the early return of `handle_append_entries`).
    let (mut raw, store, _) = standalone(2, &[1, 2, 3], &[(1, 1), (2, 1), (3, 1)], hs(1, 0, 2));
    raw.step(append(3, 2, 2, (1, 1), vec![ent(2, 2)], 2))
        .expect("step");
    let mut rd = raw.ready();
    assert!(
        rd.entries().is_empty(),
        "nothing to write: the log is untouched"
    );
    let replies = rd.take_persisted_messages();
    assert_eq!(types(&replies), [MessageType::MsgAppendResponse]);
    assert_eq!(replies[0].index, 2, "it answers with its commit index");
    assert_eq!(store.entry(2).expect("kept").term, 1);
    raw.advance(rd);
}

/// The truth table of the audit: one row per (role, peer message, term), with the Ready number, the hard-state delta,
/// `must_sync`, the entry and committed-entry counts and the bucket of every outgoing message.
#[derive(Debug, PartialEq, Eq)]
struct Row {
    role: &'static str,
    input: &'static str,
    term: u64,
    ready: ReadyShape,
}

fn row(role: &'static str, input: &'static str, term: u64, ready: ReadyShape) -> Row {
    Row {
        role,
        input,
        term,
        ready,
    }
}

/// The shape of the next `Ready`, which is then completed in the documented order (and any follow-up Ready too).
fn shape_of(raw: &mut Raw, store: &AuditStorage) -> ReadyShape {
    let (s, _) = flush_one(raw, store);
    flush(raw, store);
    s
}

/// Runs one fresh follower scenario: `log`, `hard`, one step, the shape of the resulting first Ready.
fn follower_row(
    input: &'static str,
    term: u64,
    log: &[(u64, u64)],
    hard: raft::eraftpb::HardState,
    m: raft::eraftpb::Message,
) -> Row {
    let (mut raw, store, _) = standalone(2, &[1, 2, 3], log, hard);
    raw.step(m).expect("step");
    let s = shape_of(&mut raw, &store);
    row("follower", input, term, s)
}

// obligation: I-rep-2
#[test]
fn the_truth_table_by_role_message_term_ready_number_and_hard_state_delta() {
    use HsDelta::{CommitOnly, None as NoHs, TermOrVote};
    use MessageType::*;

    let sh = |number,
              hs,
              must_sync,
              entries,
              committed,
              messages: &[MessageType],
              persisted: &[MessageType]| {
        ReadyShape {
            number,
            hs,
            must_sync,
            entries,
            committed,
            messages: messages.to_vec(),
            persisted: persisted.to_vec(),
        }
    };
    let mut table = Vec::new();

    // Followers (fresh nodes: the Ready under test is number 1).
    table.push(follower_row(
        "MsgAppend+entry",
        1,
        &[(1, 1), (2, 1)],
        hs(1, 0, 2),
        append(1, 2, 1, (2, 1), vec![ent(3, 1)], 2),
    ));
    table.push(follower_row(
        "MsgAppend probe",
        1,
        &[(1, 1), (2, 1)],
        hs(1, 0, 2),
        append(1, 2, 1, (2, 1), vec![], 2),
    ));
    let mut hb = msg(MsgHeartbeat, 1, 2, 1);
    hb.commit = 3;
    table.push(follower_row(
        "MsgHeartbeat commit+1",
        1,
        &[(1, 1), (2, 1), (3, 1)],
        hs(1, 0, 2),
        hb,
    ));
    let mut pre = msg(MsgRequestPreVote, 3, 2, 2);
    pre.index = 2;
    pre.log_term = 1;
    table.push(follower_row(
        "MsgRequestPreVote granted",
        2,
        &[(1, 1), (2, 1)],
        hs(1, 0, 2),
        pre,
    ));
    let mut vote = msg(MsgRequestVote, 3, 2, 2);
    vote.index = 2;
    vote.log_term = 1;
    table.push(follower_row(
        "MsgRequestVote granted",
        2,
        &[(1, 1), (2, 1)],
        hs(1, 0, 2),
        vote,
    ));
    let stale = msg(MsgRequestVote, 3, 2, 2);
    table.push(follower_row(
        "MsgRequestVote refused",
        2,
        &[(1, 1), (2, 1)],
        hs(1, 0, 2),
        stale,
    ));

    // Pre-candidate, candidate and leader: one node walked through an election; every Ready is flushed before the
    // next input, so each row is the first Ready after its input.
    let (mut raw, store, _) = standalone(1, &[1, 2, 3], &[(1, 1)], hs(1, 0, 1));
    raw.campaign().expect("campaign");
    table.push(row(
        "pre-candidate",
        "MsgHup",
        1,
        shape_of(&mut raw, &store),
    ));
    flush(&mut raw, &store);
    let mut granted = msg(MsgRequestPreVoteResponse, 2, 1, 2);
    granted.reject = false;
    raw.step(granted).expect("step");
    table.push(row(
        "candidate",
        "MsgRequestPreVoteResponse granted",
        2,
        shape_of(&mut raw, &store),
    ));
    flush(&mut raw, &store);
    let voted = msg(MsgRequestVoteResponse, 2, 1, 2);
    raw.step(voted).expect("step");
    table.push(row(
        "leader",
        "MsgRequestVoteResponse granted",
        2,
        shape_of(&mut raw, &store),
    ));
    flush(&mut raw, &store);
    let mut ack = msg(MsgAppendResponse, 2, 1, 2);
    ack.index = 2;
    raw.step(ack).expect("step");
    table.push(row(
        "leader",
        "MsgAppendResponse matched",
        2,
        shape_of(&mut raw, &store),
    ));

    let expected = vec![
        row(
            "follower",
            "MsgAppend+entry",
            1,
            sh(1, NoHs, true, 1, 0, &[], &[MsgAppendResponse]),
        ),
        row(
            "follower",
            "MsgAppend probe",
            1,
            sh(1, NoHs, false, 0, 0, &[], &[MsgAppendResponse]),
        ),
        row(
            "follower",
            "MsgHeartbeat commit+1",
            1,
            sh(1, CommitOnly, false, 0, 1, &[], &[MsgHeartbeatResponse]),
        ),
        row(
            "follower",
            "MsgRequestPreVote granted",
            2,
            sh(1, NoHs, false, 0, 0, &[], &[MsgRequestPreVoteResponse]),
        ),
        row(
            "follower",
            "MsgRequestVote granted",
            2,
            sh(1, TermOrVote, true, 0, 0, &[], &[MsgRequestVoteResponse]),
        ),
        row(
            "follower",
            "MsgRequestVote refused",
            2,
            sh(1, TermOrVote, true, 0, 0, &[], &[MsgRequestVoteResponse]),
        ),
        row(
            "pre-candidate",
            "MsgHup",
            1,
            sh(
                1,
                NoHs,
                false,
                0,
                0,
                &[],
                &[MsgRequestPreVote, MsgRequestPreVote],
            ),
        ),
        row(
            "candidate",
            "MsgRequestPreVoteResponse granted",
            2,
            sh(
                2,
                TermOrVote,
                true,
                0,
                0,
                &[],
                &[MsgRequestVote, MsgRequestVote],
            ),
        ),
        row(
            "leader",
            "MsgRequestVoteResponse granted",
            2,
            sh(3, NoHs, true, 1, 0, &[MsgAppend, MsgAppend], &[]),
        ),
        row(
            "leader",
            "MsgAppendResponse matched",
            2,
            sh(4, CommitOnly, false, 0, 1, &[MsgAppend], &[]),
        ),
    ];
    assert_eq!(table.len(), expected.len());
    for (actual, want) in table.iter().zip(&expected) {
        assert_eq!(actual, want);
    }

    // The three facts the table is for, stated once more as properties of every row:
    for r in &table {
        // All messages of a Ready are chosen by role at extraction: a leader's are in `messages`, everyone else's in
        // `persisted_messages`, never both.
        assert!(
            r.ready.messages.is_empty() || r.ready.persisted.is_empty(),
            "{r:?}"
        );
        if r.role == "leader" {
            assert!(r.ready.persisted.is_empty(), "{r:?}");
        } else {
            assert!(r.ready.messages.is_empty(), "{r:?}");
        }
        // `must_sync` is a may-sync fact, never a must-not: a Ready with entries or a term/vote change must sync, and
        // a pre-vote or no-write Ready need not.
        if r.ready.entries > 0 || r.ready.hs == TermOrVote {
            assert!(r.ready.must_sync, "{r:?}");
        } else {
            assert!(!r.ready.must_sync, "{r:?}");
        }
    }
    let _ = StateRole::Leader;
}

/// A follower completed through the asynchronous lifecycle the adapter uses: take the `Ready`, write what it holds to the
/// store, `advance_append_async`, tell the library the write is durable (`on_persist_ready`), and only then hand back
/// the messages the `Ready` kept for after the write. Nothing a follower says is sent before that.
fn persist_async(n: &mut Node) -> Vec<raft::eraftpb::Message> {
    let mut rd = n.raw.ready();
    let number = rd.number();
    let immediate = rd.take_messages();
    assert!(
        immediate.is_empty(),
        "a follower's replies wait for the write: {:?}",
        types(&immediate)
    );
    n.read_states.extend(rd.take_read_states());
    let entries = rd.take_entries();
    if !entries.is_empty() {
        n.store.append(&entries).expect("append");
    }
    if let Some(h) = rd.hs() {
        n.store.set_hard_state(h.clone());
    }
    let held = rd.take_persisted_messages();
    let committed = rd.take_committed_entries();
    let applied_to = committed.last().map(|e| e.index);
    n.apply(committed);
    n.raw.advance_append_async(rd);
    let last = entries.last().map(|e| e.index);
    if let Some(last) = last {
        assert!(
            n.persisted() < last,
            "the library does not count the write before it is told it is durable"
        );
    }
    n.raw.on_persist_ready(number);
    if let Some(last) = last {
        assert_eq!(n.persisted(), last, "told durable: persisted now");
    }
    if let Some(i) = applied_to {
        n.raw.advance_apply_to(i);
    }
    held
}

/// Delivers messages and runs the asynchronous lifecycle of the `manual` nodes until nothing moves.
fn pump(net: &mut Net, manual: &[u64]) {
    for _ in 0..1000 {
        net.settle();
        let mut moved = false;
        for &id in manual {
            while net.node(id).has_ready() {
                let out = persist_async(net.node(id));
                if !out.is_empty() {
                    net.send(out);
                    moved = true;
                }
            }
        }
        if !moved {
            return;
        }
    }
    panic!("the cluster does not settle");
}

// obligation: I-rep-2
#[test]
fn figure_8_a_previous_term_entry_commits_only_with_a_durable_current_term_entry() {
    // The paper's Figure 8 (c) after the restart of S1: entry 2 of term 2 is on S1, S2 and (after S1's election) S3,
    // while S5 holds a different entry 2 (term 3) and S3 and S4 voted for S5 in term 3. S4 and S5 are down.
    let ids = [1u64, 2, 3, 4, 5];
    let both: &[(u64, u64)] = &[(1, 1), (2, 2)];
    let first: &[(u64, u64)] = &[(1, 1)];
    let s5: &[(u64, u64)] = &[(1, 1), (2, 3)];
    let states: Vec<NodeState<'_>> = vec![
        (1, both, hs(2, 1, 1)),
        (2, both, hs(2, 1, 1)),
        (3, first, hs(3, 5, 1)),
        (4, first, hs(3, 5, 1)),
        (5, s5, hs(3, 5, 1)),
    ];
    let mut net = Net::from_states(&ids, &states, 8);
    net.isolate(4);
    net.isolate(5);
    // The followers answer only through the asynchronous lifecycle, and the leader's term-4 entry reaches nobody: every
    // append is cut to the entries up to index 2, which S1 already had at its election.
    net.node(2).manual = true;
    net.node(3).manual = true;
    net.filter = Some(Box::new(|m| {
        if m.get_msg_type() == MessageType::MsgAppend {
            m.entries.retain(|e| e.index <= 2);
        }
        true
    }));

    // S1 restarts and campaigns: S3 refuses (it voted in term 3), S1 learns term 3 and wins term 4 with S2 and S3.
    let mut attempts = 0;
    while net.node(1).role() != StateRole::Leader && attempts < 4 {
        net.node(1).raw.campaign().expect("campaign");
        pump(&mut net, &[2, 3]);
        attempts += 1;
    }
    assert_eq!(net.node(1).role(), StateRole::Leader, "S1 wins");
    assert_eq!(net.node(1).term(), 4, "in term 4");

    // Entry 2 (term 2) is now durable on S1, S2 and S3 (their responses were released after on_persist_ready) and a
    // majority holds it, but it is an old-term entry: it is not committed by counting replicas.
    assert_eq!(net.node(2).last_index(), 2);
    assert_eq!(net.node(3).last_index(), 2);
    assert_eq!(net.node(3).persisted(), 2);
    assert_eq!(net.node(3).store.entry(2).map(|e| e.term), Some(2));
    assert_eq!(
        net.node(1).last_index(),
        3,
        "the term-4 entry is S1's alone"
    );
    assert_eq!(matched(net.node(1), 1), 3);
    assert_eq!(matched(net.node(1), 2), 2);
    assert_eq!(matched(net.node(1), 3), 2);
    let (majority_index, _) = net.node(1).raw.raft.mut_prs().maximal_committed_index();
    assert_eq!(majority_index, 2, "a majority holds index 2");
    assert_eq!(
        net.node(1).committed(),
        1,
        "an old-term entry on a durable majority is not committed"
    );
    assert!(net.node(1).applied.is_empty());

    // The term-4 entry now reaches S2 and S3, is persisted there and acknowledged: it commits, and index 2 with it.
    net.filter = None;
    for _ in 0..6 {
        net.node(1).tick();
        pump(&mut net, &[2, 3]);
    }
    assert_eq!(net.node(1).committed(), 3);
    let applied: Vec<(u64, u64)> = net
        .node(1)
        .applied
        .iter()
        .map(|e| (e.index, e.term))
        .collect();
    assert_eq!(applied, [(2, 2), (3, 4)], "the prefix commits in order");
    assert_eq!(net.node(3).persisted(), 3);
    assert_eq!(net.node(3).committed(), 3, "followers learn the commit");
    assert_eq!(net.node(2).committed(), 3);
}
