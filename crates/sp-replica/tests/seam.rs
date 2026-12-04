//! The election-timeout seam (PR-1 patch P2) and the audited profile of Task 2.1: the audit facts about the pinned
//! source (a single draw, a single consult, no clock, no ambient randomness, `FxHasher` maps), the draw count and order
//! across a same-term reset, a campaign, a leader transfer, repeated traffic and a quiet tick, "the timeout drawn is the
//! timeout used", and the same seed giving the same message trace over 1,000 seeds.
//!
//! Evidence kind: production test (the in-memory cluster is deterministic; it does not use the simulator's executor).

#![cfg(not(raft070))]
#![allow(unexpected_cfgs)]

mod common;

use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

use common::*;
use raft::eraftpb::{HardState, MessageType};
use raft::{Config, INVALID_ID, RawNode, ReadOnlyOption, StateRole};
use sp_replica::audit_storage::AuditStorage;
use sp_replica::seam::{
    DefaultTimeoutSource, Draw, DrawLog, ProfileRefusal, Recording, RngTimeouts, SeamError,
    SeamedNode, TimeoutSource, audited_config, validate_profile,
};
use sp_sim::Seed;

fn raft_src() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../third_party/raft-rs/raft/src")
}

/// Source of every `.rs` file under `raft/src`, without comments and without the crate-level documentation block.
fn sources() -> Vec<(String, String)> {
    fn walk(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        for entry in fs::read_dir(dir).expect("read dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = fs::read_to_string(&path).expect("read");
                out.push((
                    path.to_string_lossy().replace('\\', "/"),
                    strip_comments(&text),
                ));
            }
        }
    }
    let mut out = Vec::new();
    walk(&raft_src(), &mut out);
    out.sort();
    assert!(!out.is_empty());
    out
}

fn strip_comments(text: &str) -> String {
    let mut out = String::new();
    let mut in_block = false;
    for line in text.lines() {
        let mut rest = line;
        let mut kept = String::new();
        loop {
            if in_block {
                match rest.find("*/") {
                    Some(at) => {
                        in_block = false;
                        rest = &rest[at + 2..];
                    }
                    None => break,
                }
            } else if let Some(at) = rest.find("/*") {
                kept.push_str(&rest[..at]);
                in_block = true;
                rest = &rest[at + 2..];
            } else {
                kept.push_str(rest);
                break;
            }
        }
        let code = kept.split("//").next().unwrap_or("");
        out.push_str(code);
        out.push('\n');
    }
    out
}

/// `(file, enclosing fn, line)` of every line of the stripped sources that contains `needle`.
fn find(needle: &str) -> Vec<(String, String, String)> {
    let mut hits = Vec::new();
    for (file, text) in sources() {
        let mut current = String::from("-");
        for line in text.lines() {
            if let Some(at) = line.find("fn ") {
                let name: String = line[at + 3..]
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() {
                    current = name;
                }
            }
            if line.contains(needle) {
                let short = file.rsplit("raft/src/").next().unwrap_or(&file).to_owned();
                hits.push((short, current.clone(), line.trim().to_owned()));
            }
        }
    }
    hits
}

// obligation: I-rep-2
#[test]
fn the_only_consult_of_the_randomized_timeout_is_pass_election_timeout_in_tick_election() {
    // Every mention of the field, by function: reads are the log line of the reset, the getter and the one consult.
    let hits = find("randomized_election_timeout");
    let by_fn: Vec<(&str, &str)> = hits
        .iter()
        .map(|(f, func, line)| {
            assert!(f == "raft.rs", "only raft.rs mentions it: {f}");
            (func.as_str(), line.as_str())
        })
        .collect();
    let reads: Vec<&str> = by_fn
        .iter()
        .filter(|(_, line)| {
            line.contains("self.randomized_election_timeout")
                && !line.contains("self.randomized_election_timeout =")
        })
        .map(|(func, _)| *func)
        .collect();
    assert_eq!(
        reads,
        [
            "randomized_election_timeout",
            "pass_election_timeout",
            "reset_randomized_election_timeout"
        ],
        "reads of the field: the getter, the consult, the debug log of the reset: {by_fn:?}"
    );

    // The consult has one caller.
    let calls: Vec<_> = find("pass_election_timeout()")
        .into_iter()
        .filter(|(_, _, line)| !line.contains("fn "))
        .collect();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0].1, "tick_election");
}

// obligation: I-rep-2
#[test]
fn the_draw_has_one_call_site_and_no_ambient_randomness_or_clock_remains() {
    let draws = find("timeout_source.next(");
    assert_eq!(draws.len(), 1, "{draws:?}");
    assert_eq!(draws[0].1, "reset_randomized_election_timeout");
    let resets: Vec<_> = find("reset_randomized_election_timeout()")
        .into_iter()
        .filter(|(_, _, line)| !line.contains("fn "))
        .collect();
    assert_eq!(resets.len(), 1, "{resets:?}");
    assert_eq!(resets[0].1, "reset");

    for (file, text) in sources() {
        let tokens: Vec<&str> = text
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .collect();
        for forbidden in ["rand", "thread_rng", "Instant", "SystemTime", "RandomState"] {
            assert!(!tokens.contains(&forbidden), "{file} mentions {forbidden}");
        }
        assert!(!text.contains("std::time"), "{file} uses std::time");
    }
    let manifest = fs::read_to_string(raft_src().join("../Cargo.toml")).expect("manifest");
    assert!(
        !manifest.lines().any(|l| l.trim_start().starts_with("rand")),
        "raft depends on rand"
    );
}

// obligation: I-rep-2
#[test]
fn the_maps_of_the_library_use_fxhasher() {
    let alias = find("type DefaultHashBuilder");
    assert_eq!(alias.len(), 1);
    assert!(
        alias[0].2.contains("BuildHasherDefault<fxhash::FxHasher>"),
        "{alias:?}"
    );
    // A std map with the default (randomly seeded) hasher exists only as the test-only `AckIndexer` of the quorum code.
    let std_maps = find("std::collections::Hash");
    let outside_alias: Vec<_> = std_maps
        .into_iter()
        .filter(|(file, _, line)| !(file == "lib.rs" && line.contains("DefaultHashBuilder")))
        .collect();
    assert_eq!(outside_alias.len(), 1, "{outside_alias:?}");
    assert_eq!(outside_alias[0].0, "quorum.rs");
    let users: Vec<_> = find("AckIndexer").into_iter().map(|(f, _, _)| f).collect();
    assert!(
        users
            .iter()
            .all(|f| f == "quorum.rs" || f.ends_with("datadriven_test.rs")),
        "AckIndexer is used by the quorum code and its tests only: {users:?}"
    );
}

// obligation: I-rep-2
#[test]
fn raw_node_raft_and_the_hidden_override_are_public() {
    let (mut raw, _store, _) = standalone(1, &[1, 2, 3], &[(1, 1)], hs(1, 0, 1));
    // `RawNode.raft` is a public field and `set_randomized_election_timeout` is public (`doc(hidden)`): the adapter does
    // not use the override, the seam replaces the draw.
    raw.raft.set_randomized_election_timeout(11);
    assert_eq!(raw.raft.randomized_election_timeout(), 11);
}

fn seamed(
    group: u64,
    seed: u64,
    log: &[(u64, u64)],
    hard: HardState,
) -> (SeamedNode<AuditStorage>, AuditStorage, DrawLog) {
    let store = AuditStorage::new(&[1, 2, 3]);
    let ents: Vec<_> = log.iter().map(|&(i, t)| ent(i, t)).collect();
    store.append(&ents).expect("preload");
    store.set_hard_state(hard.clone());
    store.note_committed(hard.commit);
    let mut config = cfg(1);
    config.applied = hard.commit;
    let draws = DrawLog::new();
    let source = Recording::new(RngTimeouts::new(Seed(seed).rng()), draws.clone());
    let node = SeamedNode::new(&config, store.clone(), group, Box::new(source)).expect("node");
    (node, store, draws)
}

fn terms(d: &[Draw]) -> Vec<u64> {
    d.iter().map(|d| d.term).collect()
}

// obligation: I-rep-2
#[test]
fn draw_count_and_order_across_construction_same_term_reset_and_campaign() {
    let (mut node, store, draws) = seamed(7, 99, &[(1, 1)], hs(1, 0, 1));
    // Construction: the node becomes a follower at its stored term: one draw.
    let first = draws.all();
    assert_eq!(first.len(), 1);
    assert_eq!((first[0].node, first[0].group, first[0].term), (1, 7, 1));
    assert_eq!((first[0].min, first[0].max), (10, 20));
    assert!((10..20).contains(&first[0].value));
    assert_eq!(
        node.raw().raft.randomized_election_timeout(),
        first[0].value,
        "the drawn value is the field"
    );

    // A same-term reset draws again (and tells the term it reset to). That is a call of the library's `Raft` that the
    // seam does not offer, so it is shown on a bare node built the same way.
    let (mut bare, _bare_store, bare_draws) = standalone(1, &[1, 2, 3], &[(1, 1)], hs(1, 0, 1));
    assert_eq!(terms(&bare_draws.all()), [1]);
    bare.raft.become_follower(1, INVALID_ID);
    assert_eq!(terms(&bare_draws.all()), [1, 1]);

    // A campaign with pre-vote: the pre-candidate does not reset; the candidate (term 2) and the leader (term 2) do.
    node.campaign().expect("campaign");
    assert_eq!(draws.len(), 1, "becoming a pre-candidate draws nothing");
    let mut granted = msg(MessageType::MsgRequestPreVoteResponse, 2, 1, 2);
    granted.reject = false;
    node.step(granted).expect("step");
    assert_eq!(node.raw().raft.state, StateRole::Candidate);
    assert_eq!(terms(&draws.all()), [1, 2]);
    node.step(msg(MessageType::MsgRequestVoteResponse, 2, 1, 2))
        .expect("step");
    assert_eq!(node.raw().raft.state, StateRole::Leader);
    assert_eq!(
        terms(&draws.all()),
        [1, 2, 2],
        "becoming leader resets once more"
    );
    drop(store);
}

// obligation: I-rep-2
#[test]
fn draw_count_and_order_across_leader_transfer_repeated_traffic_and_a_quiet_tick() {
    let mut net = Net::new(&[1, 2, 3], 3);
    net.elect(1);
    let term = net.node(1).term();
    for id in [1u64, 2, 3] {
        net.node(id).draws.take();
    }

    // Repeated traffic from a live leader: heartbeats, appends and their responses draw nothing anywhere.
    for i in 0..5u8 {
        net.propose(1, &[i]).expect("propose");
    }
    net.tick_all(8);
    for id in [1u64, 2, 3] {
        assert!(
            net.node(id).draws.is_empty(),
            "node {id} drew during steady traffic"
        );
    }

    // A leader transfer to 2: node 2 becomes a candidate and then leader at term+1, the others follow that term.
    net.node(1).raw.transfer_leader(2);
    net.settle();
    assert_eq!(net.node(2).role(), StateRole::Leader);
    assert_eq!(
        terms(&net.node(2).draws.all()),
        [term + 1, term + 1],
        "candidate, then leader"
    );
    assert_eq!(
        terms(&net.node(1).draws.all()),
        [term + 1],
        "the old leader becomes a follower"
    );
    assert_eq!(
        terms(&net.node(3).draws.all()),
        [term + 1],
        "a follower learns the higher term"
    );

    // A quiet tick: a follower that hears nothing draws nothing until it acts, and a pre-candidate that hears nothing
    // never draws again: it retries on the value it already has.
    let (mut node, _store, draws) = seamed(7, 5, &[(1, 1)], hs(1, 0, 1));
    let d = draws.all()[0].value;
    for _ in 0..d - 1 {
        node.tick().expect("tick");
    }
    assert!(
        !node.has_ready(),
        "{} quiet ticks and nothing happened",
        d - 1
    );
    node.tick().expect("tick");
    assert_eq!(
        node.raw().raft.state,
        StateRole::PreCandidate,
        "the tick that reaches the drawn timeout campaigns"
    );
    for _ in 0..3 * d {
        node.tick().expect("tick");
    }
    assert_eq!(
        draws.len(),
        1,
        "no new draw while campaigning without answers"
    );
}

// obligation: I-rep-2
#[test]
fn the_timeout_drawn_is_the_timeout_used() {
    for seed in 0..200u64 {
        let (mut node, _store, draws) = seamed(1, seed, &[(1, 1)], hs(1, 0, 1));
        let d = draws.all()[0].value;
        for _ in 0..d - 1 {
            node.tick().expect("tick");
            assert_eq!(
                node.raw().raft.state,
                StateRole::Follower,
                "seed {seed}: campaigned early"
            );
        }
        node.tick().expect("tick");
        assert_eq!(
            node.raw().raft.state,
            StateRole::PreCandidate,
            "seed {seed}: did not campaign at {d}"
        );
    }
}

struct Fixed(usize);

impl TimeoutSource for Fixed {
    fn next(&mut self, _node: u64, _group: u64, _term: u64, _min: usize, _max: usize) -> usize {
        self.0
    }
}

// obligation: I-rep-2
#[test]
fn a_draw_outside_its_range_is_refused_inside_the_library() {
    for bad in [0usize, 9, 20, 1000] {
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let store = AuditStorage::new(&[1, 2, 3]);
            let logger = slog::Logger::root(slog::Discard, slog::o!());
            let _ = RawNode::with_timeout_source(&cfg(1), store, &logger, 1, Box::new(Fixed(bad)));
        }));
        assert!(
            outcome.is_err(),
            "a draw of {bad} outside 10..20 is refused"
        );
    }
    // Inside the range, whatever it is, is used as given.
    for ok in [10usize, 15, 19] {
        let store = AuditStorage::new(&[1, 2, 3]);
        let logger = slog::Logger::root(slog::Discard, slog::o!());
        let raw = RawNode::with_timeout_source(&cfg(1), store, &logger, 1, Box::new(Fixed(ok)))
            .expect("node");
        assert_eq!(raw.raft.randomized_election_timeout(), ok);
    }
    // The default source of `Raft::new` (what the upstream suites use) is deterministic too.
    let mut a = DefaultTimeoutSource::new(4);
    let mut b = DefaultTimeoutSource::new(4);
    for term in 0..50 {
        assert_eq!(a.next(1, 1, term, 10, 20), b.next(1, 1, term, 10, 20));
    }
}

/// What a run returns: every delivered message, every draw of every node and the final `(term, committed, last)` of
/// each node.
type Trace = (Vec<String>, Vec<Vec<Draw>>, Vec<(u64, u64, u64)>);

/// Ticks the cluster one tick at a time until exactly one node leads and `accept` holds for it; panics after 300 ticks:
/// a run that fails to reach its milestone is a failure of the run, not a shorter run.
fn tick_until_leader(net: &mut Net, seed: u64, what: &str, accept: impl Fn(u64) -> bool) -> u64 {
    for _ in 0..300 {
        if let Some(l) = net.leader().filter(|&l| accept(l)) {
            return l;
        }
        net.tick_all(1);
    }
    panic!("seed {seed}: no leader for the milestone `{what}` within 300 ticks");
}

/// The whole run of a three-node cluster under `seed`: elections by timeout, proposals, a partition of the leader, a
/// heal and a second election. Every milestone is asserted: a first leader, three accepted proposals, the isolated
/// leader deposed and another node elected, the heal, a leader again and one more accepted proposal.
fn run(seed: u64) -> Trace {
    let mut net = Net::new(&[1, 2, 3], seed);
    let first = tick_until_leader(&mut net, seed, "first election", |_| true);
    for i in 0..3u8 {
        net.propose(first, &[i])
            .unwrap_or_else(|e| panic!("seed {seed}: proposal {i} refused: {e}"));
    }
    net.isolate(first);
    let second = tick_until_leader(&mut net, seed, "election after the partition", |l| {
        l != first
    });
    assert_ne!(
        net.node(first).role(),
        StateRole::Leader,
        "seed {seed}: the isolated leader must have stepped down"
    );
    net.heal();
    net.tick_all(45);
    let last = tick_until_leader(&mut net, seed, "leader after the heal", |_| true);
    assert!(
        net.node(last).term() >= net.node(second).term(),
        "seed {seed}: terms never go back"
    );
    net.propose(last, b"end")
        .unwrap_or_else(|e| panic!("seed {seed}: the last proposal was refused: {e}"));
    net.tick_all(5);
    let draws = [1u64, 2, 3]
        .iter()
        .map(|&id| net.node(id).draws.all())
        .collect();
    let state = [1u64, 2, 3]
        .iter()
        .map(|&id| {
            (
                net.node(id).term(),
                net.node(id).committed(),
                net.node(id).last_index(),
            )
        })
        .collect();
    (net.trace, draws, state)
}

// obligation: I-rep-2
#[test]
fn the_same_seed_gives_the_same_message_trace_over_1000_seeds() {
    let mut distinct = std::collections::BTreeSet::new();
    for seed in 0..1000u64 {
        let first = run(seed);
        let second = run(seed);
        assert_eq!(first, second, "seed {seed} is not reproducible");
        assert!(
            first.1.iter().all(|d| !d.is_empty()),
            "seed {seed}: every node drew at least once"
        );
        distinct
            .insert(first.0.len() as u64 * 1_000_003 + first.2.iter().map(|s| s.0).sum::<u64>());
    }
    assert!(
        distinct.len() > 20,
        "the seed decides the run: {} distinct shapes",
        distinct.len()
    );
}

// obligation: I-rep-2
#[test]
fn different_seeds_draw_differently() {
    let a = run(1).1;
    let b = run(2).1;
    assert_ne!(a, b);
}

// obligation: I-rep-2
#[test]
fn the_profile_accepts_the_audited_configuration_and_refuses_everything_outside_it() {
    assert_eq!(validate_profile(&cfg(1)), Ok(()));
    assert_eq!(validate_profile(&audited_config(1)), Ok(()));
    let refuse = |tweak: &dyn Fn(&mut Config), want: ProfileRefusal| {
        let mut c = cfg(1);
        tweak(&mut c);
        assert_eq!(validate_profile(&c), Err(want));
    };
    refuse(
        &|c| c.read_only_option = ReadOnlyOption::LeaseBased,
        ProfileRefusal::LeaseBasedRead,
    );
    refuse(
        &|c| c.max_apply_unpersisted_log_limit = 1,
        ProfileRefusal::ApplyBeforePersist(1),
    );
    refuse(&|c| c.pre_vote = false, ProfileRefusal::PreVoteOff);
    refuse(&|c| c.check_quorum = false, ProfileRefusal::CheckQuorumOff);
    refuse(
        &|c| c.skip_bcast_commit = true,
        ProfileRefusal::SkipBcastCommit,
    );
    refuse(&|c| c.batch_append = true, ProfileRefusal::BatchAppend);
    refuse(
        &|c| c.max_inflight_msgs = 0,
        ProfileRefusal::InflightUnbounded(0),
    );
    refuse(
        &|c| c.max_inflight_msgs = 1 << 20,
        ProfileRefusal::InflightUnbounded(1 << 20),
    );
    refuse(
        &|c| c.max_committed_size_per_ready = raft::NO_LIMIT,
        ProfileRefusal::CommittedPerReadyUnbounded(raft::NO_LIMIT),
    );
    refuse(
        &|c| c.disable_proposal_forwarding = false,
        ProfileRefusal::ProposalForwardingOn,
    );

    // The node builder refuses before it builds anything, and never reaches the library's own validation.
    let mut lease = cfg(1);
    lease.read_only_option = ReadOnlyOption::LeaseBased;
    let store = AuditStorage::new(&[1, 2, 3]);
    let log = DrawLog::new();
    let refused = SeamedNode::new(
        &lease,
        store,
        1,
        Box::new(Recording::new(DefaultTimeoutSource::new(1), log.clone())),
    )
    .err()
    .expect("refused");
    assert!(matches!(
        refused,
        SeamError::Profile(ProfileRefusal::LeaseBasedRead)
    ));
    assert!(log.is_empty(), "no draw: no node was built");
}
