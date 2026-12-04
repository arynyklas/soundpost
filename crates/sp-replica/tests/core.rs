//! Production unit and integration tests for `sp-replica` sans-IO core (Task 2.11):
//! proposal bounds and follower refusal, async storage miss paths, stale fetch rejection,
//! persistence-failure latching, F12 no-bare-RawNode check, and single-WAL-owner integration.
//!
//! Evidence kind: production test (`D7.1-18`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use raft::eraftpb::{
    ConfChangeSingle, ConfChangeType, ConfChangeV2, ConfState, Entry, Message, MessageType,
    Snapshot, SnapshotMetadata,
};
use raft::{GetEntriesContext, StateRole, Storage, StorageError};
use sp_model::{Cause, Code, Outcome, Stage};
use sp_replica::errors::{MAX_ENTRY, PersistError};
use sp_replica::node::{Action, Event, ReplicaConfig, ReplicaCore};
use sp_replica::ready::{PendingReady, ReadyQueue};
use sp_replica::seam::RngTimeouts;
use sp_replica::storage::{CacheLimits, ReplicaStorage, StorageAppendError};
use sp_sim::{Disk, DiskConfig, Seed, SimDisk, Trace};

fn make_core(id: u64, voters: &[u64], seed: u64) -> (ReplicaCore, Vec<Action>) {
    let store = ReplicaStorage::new(voters);
    let src = Box::new(RngTimeouts::new(Seed(seed).fork(&format!("n{id}")).rng()));
    ReplicaCore::open(ReplicaConfig::new(id, 1), store, src).expect("open core")
}

/// Drives a 3-node in-memory network of `ReplicaCore`s until quiescent, executing every `Persist`
/// and `Apply` synchronously in strict PR-2 order.
struct MiniCluster {
    cores: BTreeMap<u64, ReplicaCore>,
    /// Durable entries per node (the backing store for async `FetchEntries`).
    wal_entries: BTreeMap<u64, BTreeMap<u64, Entry>>,
    /// Applied entries per node.
    applied_entries: BTreeMap<u64, Vec<Entry>>,
    /// Replies emitted per node.
    replies: BTreeMap<u64, Vec<(u64, Outcome<sp_replica::errors::CommittedPosition>)>>,
    /// Pending network messages.
    net: Vec<Message>,
    /// Pending async fetch requests emitted by `ReplicaCore`.
    pending_fetches: Vec<(u64, Action)>,
    /// Isolated nodes (cannot send or receive).
    isolated: std::collections::BTreeSet<u64>,
    /// When true, `Action::FetchEntries` is recorded in `pending_fetches` instead of auto-answered.
    hold_fetches: bool,
}

impl MiniCluster {
    fn new(seed: u64) -> Self {
        let mut cores = BTreeMap::new();
        let mut wal_entries = BTreeMap::new();
        let mut applied_entries = BTreeMap::new();
        let mut replies = BTreeMap::new();
        for id in [1u64, 2, 3] {
            let (core, init_actions) = make_core(id, &[1, 2, 3], seed);
            assert!(init_actions.is_empty());
            cores.insert(id, core);
            wal_entries.insert(id, BTreeMap::new());
            applied_entries.insert(id, Vec::new());
            replies.insert(id, Vec::new());
        }
        Self {
            cores,
            wal_entries,
            applied_entries,
            replies,
            net: Vec::new(),
            pending_fetches: Vec::new(),
            isolated: std::collections::BTreeSet::new(),
            hold_fetches: false,
        }
    }

    fn process_actions(&mut self, id: u64, actions: Vec<Action>) {
        let mut queue = std::collections::VecDeque::from(actions);
        while let Some(action) = queue.pop_front() {
            match action {
                Action::Persist {
                    generation,
                    number,
                    entries,
                    ..
                } => {
                    let wal = self.wal_entries.get_mut(&id).expect("wal");
                    if let Some(first) = entries.first() {
                        wal.retain(|&idx, _| idx < first.index);
                    }
                    for e in entries {
                        wal.insert(e.index, e);
                    }
                    let next = self
                        .cores
                        .get_mut(&id)
                        .expect("core")
                        .on_event(Event::Persisted {
                            generation,
                            number,
                            result: Ok(()),
                        });
                    queue.extend(next);
                }
                Action::Send { message, .. } => {
                    if !self.isolated.contains(&id) && !self.isolated.contains(&message.to) {
                        self.net.push(message);
                    }
                }
                Action::Apply {
                    generation,
                    entries,
                } => {
                    if let Some(last) = entries.last() {
                        let upto = last.index;
                        self.applied_entries
                            .get_mut(&id)
                            .expect("applied")
                            .extend(entries);
                        let next =
                            self.cores
                                .get_mut(&id)
                                .expect("core")
                                .on_event(Event::Applied {
                                    generation,
                                    upto,
                                    result: Ok(()),
                                });
                        queue.extend(next);
                    }
                }
                Action::Reply { token, outcome } => {
                    self.replies
                        .get_mut(&id)
                        .expect("replies")
                        .push((token, outcome));
                }
                Action::FetchEntries {
                    generation,
                    term,
                    low,
                    high,
                    max_size,
                    ctx,
                } => {
                    if self.hold_fetches {
                        self.pending_fetches.push((
                            id,
                            Action::FetchEntries {
                                generation,
                                term,
                                low,
                                high,
                                max_size,
                                ctx,
                            },
                        ));
                    } else {
                        let wal = &self.wal_entries[&id];
                        let fetched: Vec<Entry> = (low..high)
                            .filter_map(|idx| wal.get(&idx).cloned())
                            .collect();
                        let next = self.cores.get_mut(&id).expect("core").on_event(
                            Event::EntriesFetched {
                                generation,
                                term,
                                ctx,
                                entries: fetched,
                            },
                        );
                        queue.extend(next);
                    }
                }
                Action::ReadReady { .. }
                | Action::ReadFailed { .. }
                | Action::FetchSnapshot { .. }
                | Action::LeaderChanged { .. }
                | Action::Latched { .. } => {}
            }
        }
    }

    fn settle(&mut self) {
        for _ in 0..200 {
            if self.net.is_empty() {
                break;
            }
            let batch = std::mem::take(&mut self.net);
            for msg in batch {
                let to = msg.to;
                if self.isolated.contains(&to) {
                    continue;
                }
                let actions = self
                    .cores
                    .get_mut(&to)
                    .expect("core")
                    .on_event(Event::Message(msg));
                self.process_actions(to, actions);
            }
        }
    }

    fn tick_all(&mut self, n: usize) {
        for _ in 0..n {
            for id in [1u64, 2, 3] {
                let actions = self.cores.get_mut(&id).expect("core").on_event(Event::Tick);
                self.process_actions(id, actions);
            }
            self.settle();
        }
    }

    fn elect(&mut self, id: u64) {
        let actions = self
            .cores
            .get_mut(&id)
            .expect("core")
            .on_event(Event::Campaign);
        self.process_actions(id, actions);
        self.settle();
        self.tick_all(3);
        assert_eq!(self.cores[&id].role(), StateRole::Leader);
    }
}

// obligation: D7.1-18
#[test]
fn a_proposal_above_the_entry_bound_is_refused_before_propose_and_a_proposal_to_a_follower_is_refused_not_forwarded()
 {
    assert_eq!(
        MAX_ENTRY,
        sp_storage::entry::MAX_ENTRY,
        "sp-replica MAX_ENTRY must match sp-storage::entry::MAX_ENTRY"
    );

    let mut cl = MiniCluster::new(42);
    cl.elect(1);
    let leader_last_before = cl.cores[&1].last_index();

    // 1. Oversized proposal on leader is refused BEFORE reaching raft-rs (`TooLarge`, non-retryable).
    let oversized = vec![0xABu8; MAX_ENTRY + 1];
    let actions = cl
        .cores
        .get_mut(&1)
        .expect("leader")
        .on_event(Event::Propose {
            token: 100,
            payload: oversized,
        });
    assert_eq!(actions.len(), 1, "expected only one Reply action");
    match &actions[0] {
        Action::Reply { token, outcome } => {
            assert_eq!(*token, 100);
            assert_eq!(outcome.stage(), Some(Stage::NotCommitted));
            let fault = outcome.fault().expect("fault");
            assert_eq!(fault.code(), Code::TooLarge);
            assert!(!fault.retryable(), "TooLarge must be non-retryable");
        }
        other => panic!("expected Reply(NotCommitted/TooLarge), got {other:?}"),
    }
    assert_eq!(
        cl.cores[&1].last_index(),
        leader_last_before,
        "oversized proposal must never enter the Raft log"
    );

    // 2. Exact MAX_ENTRY payload is accepted by the leader.
    let exact = vec![0x55u8; MAX_ENTRY];
    let actions = cl
        .cores
        .get_mut(&1)
        .expect("leader")
        .on_event(Event::Propose {
            token: 101,
            payload: exact,
        });
    assert!(
        actions.iter().any(|a| matches!(a, Action::Persist { .. })),
        "MAX_ENTRY proposal must be admitted to Persist"
    );
    cl.process_actions(1, actions);
    cl.settle();
    cl.tick_all(2);
    assert!(
        cl.replies[&1]
            .iter()
            .any(|(tok, out)| *tok == 101 && matches!(out, Outcome::Applied(_))),
        "exact MAX_ENTRY proposal must commit and apply"
    );

    // 3. Proposal to a follower (even one that knows leader = 1) is refused locally, NEVER forwarded.
    assert_eq!(cl.cores[&2].role(), StateRole::Follower);
    assert_eq!(cl.cores[&2].leader_id(), 1);
    let actions = cl
        .cores
        .get_mut(&2)
        .expect("follower")
        .on_event(Event::Propose {
            token: 200,
            payload: b"from-follower".to_vec(),
        });
    assert_eq!(actions.len(), 1, "follower must emit only refusal Reply");
    assert!(
        !actions.iter().any(|a| matches!(a, Action::Send { .. })),
        "follower must NEVER forward MsgPropose to leader"
    );
    match &actions[0] {
        Action::Reply { token, outcome } => {
            assert_eq!(*token, 200);
            assert_eq!(outcome.stage(), Some(Stage::NotCommitted));
            let fault = outcome.fault().expect("fault");
            assert_eq!(fault.code(), Code::Unavailable);
            assert_eq!(fault.detail(), "no_leader");
            assert!(fault.retryable(), "NoLeader refusal must be retryable");
        }
        other => panic!("expected Reply(NotCommitted/NoLeader), got {other:?}"),
    }
}

// obligation: D7.1-18
#[test]
fn raft_miss_paths_on_a_real_rawnode_stay_correct() {
    let mut cl = MiniCluster::new(77);
    cl.elect(1);

    // Isolate node 3 after election so it lags behind entries 2..=6.
    cl.isolated.insert(3);
    for tok in 1..=5u64 {
        let actions = cl
            .cores
            .get_mut(&1)
            .expect("leader")
            .on_event(Event::Propose {
                token: tok,
                payload: format!("batch-{tok}").into_bytes(),
            });
        cl.process_actions(1, actions);
        cl.settle();
    }
    cl.tick_all(3);
    let leader_last = cl.cores[&1].last_index();
    assert!(leader_last >= 6);
    assert_eq!(cl.cores[&1].applied_index(), leader_last);
    assert!(cl.cores[&3].last_index() < leader_last);

    // Evict applied entries 1..=4 from the leader's in-memory ReplicaStorage cache.
    cl.cores[&1].storage().evict_applied_below(4);
    assert!(
        cl.cores[&1].storage().entry_cached(2).is_none(),
        "entry 2 should be evicted from payload cache"
    );
    // Term lookups MUST still answer in O(1) from memory without I/O.
    for idx in 1..=leader_last {
        assert!(
            cl.cores[&1].storage().term(idx).is_ok(),
            "term({idx}) must answer from memory even when payload is evicted"
        );
    }
    // Non-async `entries()` call MUST NEVER return `LogTemporarilyUnavailable`.
    let sync_err = cl.cores[&1]
        .storage()
        .entries(2, 4, None, GetEntriesContext::empty(false))
        .expect_err("evicted entry must not succeed synchronously");
    assert!(
        !matches!(
            sync_err,
            raft::Error::Store(StorageError::LogTemporarilyUnavailable)
        ),
        "non-async context must NEVER get LogTemporarilyUnavailable, got {sync_err:?}"
    );

    // Reconnect node 3 and hold async fetch completions to observe `Action::FetchEntries`.
    cl.isolated.remove(&3);
    cl.hold_fetches = true;
    cl.tick_all(3);
    assert!(
        !cl.pending_fetches.is_empty(),
        "leader SendAppend must trigger Action::FetchEntries on cache miss"
    );
    assert!(
        cl.cores[&3].last_index() < leader_last,
        "node 3 has not received the evicted entries while fetch is in flight"
    );

    // While the fetch is in flight, leader continues processing ticks and new proposals cleanly.
    let actions = cl
        .cores
        .get_mut(&1)
        .expect("leader")
        .on_event(Event::Propose {
            token: 99,
            payload: b"while-fetching".to_vec(),
        });
    cl.process_actions(1, actions);
    cl.settle();
    cl.tick_all(2);
    assert!(
        cl.replies[&1]
            .iter()
            .any(|(t, o)| *t == 99 && matches!(o, Outcome::Applied(_))),
        "new proposal commits on majority (1, 2) while node 3 fetch is in flight"
    );

    // Now fulfill the held fetches and verify node 3 catches up completely.
    cl.hold_fetches = false;
    let fetches = std::mem::take(&mut cl.pending_fetches);
    for (node_id, act) in fetches {
        if let Action::FetchEntries {
            generation,
            term,
            low,
            high,
            ctx,
            ..
        } = act
        {
            assert!(ctx.can_async(), "only async-capable contexts may fetch");
            let wal = &cl.wal_entries[&node_id];
            let entries: Vec<Entry> = (low..high)
                .filter_map(|idx| wal.get(&idx).cloned())
                .collect();
            let next = cl
                .cores
                .get_mut(&node_id)
                .expect("core")
                .on_event(Event::EntriesFetched {
                    generation,
                    term,
                    ctx,
                    entries,
                });
            cl.process_actions(node_id, next);
        }
    }
    cl.settle();
    cl.tick_all(4);
    assert_eq!(
        cl.cores[&3].last_index(),
        cl.cores[&1].last_index(),
        "node 3 caught up completely after async fetch completed"
    );
    assert_eq!(cl.cores[&3].applied_index(), cl.cores[&1].applied_index());
}

// obligation: D7.1-18
#[test]
fn a_late_fetch_from_another_term_is_dropped() {
    let mut cl = MiniCluster::new(88);
    cl.elect(1);
    let term1 = cl.cores[&1].term();

    cl.isolated.insert(3);
    for tok in 1..=3u64 {
        let actions = cl
            .cores
            .get_mut(&1)
            .expect("leader")
            .on_event(Event::Propose {
                token: tok,
                payload: format!("e-{tok}").into_bytes(),
            });
        cl.process_actions(1, actions);
        cl.settle();
    }
    cl.tick_all(2);

    cl.cores[&1].storage().evict_applied_below(3);
    cl.isolated.remove(&3);
    cl.hold_fetches = true;
    cl.tick_all(2);
    assert!(!cl.pending_fetches.is_empty(), "expected a fetch request");
    let (_, fetch_action) = cl.pending_fetches.remove(0);
    let Action::FetchEntries {
        generation,
        term,
        low,
        high,
        ctx,
        ..
    } = fetch_action
    else {
        panic!("expected FetchEntries");
    };
    assert_eq!(term, term1);

    // Advance node 1's term by isolating node 1 past check_quorum's election timeout and electing node 2.
    cl.isolated.insert(1);
    cl.tick_all(15);
    cl.elect(2);
    let term2 = cl.cores[&2].term();
    assert!(term2 > term1);
    cl.isolated.remove(&1);
    cl.tick_all(3);
    assert!(cl.cores[&1].term() >= term2);

    let fetched: Vec<Entry> = (low..high)
        .filter_map(|idx| cl.wal_entries[&1].get(&idx).cloned())
        .collect();
    let dropped_before = cl.cores[&1].dropped_fetches();

    // Deliver the late fetch from `term1` -> MUST be dropped!
    let actions = cl
        .cores
        .get_mut(&1)
        .expect("core 1")
        .on_event(Event::EntriesFetched {
            generation,
            term: term1,
            ctx,
            entries: fetched.clone(),
        });
    assert!(
        actions.is_empty(),
        "stale-term EntriesFetched must produce no actions, got {actions:?}"
    );
    assert_eq!(cl.cores[&1].dropped_fetches(), dropped_before + 1);

    // Deliver a fetch with wrong owner_generation -> MUST also be dropped!
    let current_term = cl.cores[&1].term();
    let actions = cl
        .cores
        .get_mut(&1)
        .expect("core 1")
        .on_event(Event::EntriesFetched {
            generation: generation + 99,
            term: current_term,
            ctx,
            entries: fetched,
        });
    assert!(
        actions.is_empty(),
        "stale-generation EntriesFetched must produce no actions"
    );
    assert_eq!(cl.cores[&1].dropped_fetches(), dropped_before + 2);
}

// obligation: D7.1-18
#[test]
fn persisted_error_latches_core_and_releases_no_messages_or_acks() {
    let mut cl = MiniCluster::new(91);
    cl.elect(1);

    let actions = cl
        .cores
        .get_mut(&1)
        .expect("leader")
        .on_event(Event::Propose {
            token: 500,
            payload: b"will-fail-sync".to_vec(),
        });
    // Strict PR-2: no Send before Persisted.
    assert!(
        !actions.iter().any(|a| matches!(a, Action::Send { .. })),
        "no Send may leave before Persisted"
    );
    let (generation, number) = actions
        .iter()
        .find_map(|a| match *a {
            Action::Persist {
                generation, number, ..
            } => Some((generation, number)),
            _ => None,
        })
        .expect("Persist action");
    assert!(cl.cores[&1].held_message_count() > 0);

    // Persistence fails -> core latches, releases ZERO held messages, replies Ambiguous(Latched).
    let latch_actions = cl
        .cores
        .get_mut(&1)
        .expect("leader")
        .on_event(Event::Persisted {
            generation,
            number,
            result: Err(PersistError::Io("injected sync failure".to_owned())),
        });
    assert!(cl.cores[&1].is_latched());
    assert_eq!(cl.cores[&1].held_message_count(), 0);
    assert!(
        !latch_actions
            .iter()
            .any(|a| matches!(a, Action::Send { .. })),
        "latched core must NEVER send held messages"
    );
    assert!(latch_actions.iter().any(|a| matches!(
        a,
        Action::Reply { token: 500, outcome }
            if outcome.stage() == Some(Stage::Ambiguous)
            && outcome.fault().is_some_and(|f| f.latched() && !f.retryable())
    )));

    // Subsequent proposals are refused NotCommitted(Latched), non-retryable, and ticks emit nothing.
    let after_propose = cl
        .cores
        .get_mut(&1)
        .expect("leader")
        .on_event(Event::Propose {
            token: 501,
            payload: b"after-latch".to_vec(),
        });
    assert!(after_propose.iter().any(|a| matches!(
        a,
        Action::Reply { token: 501, outcome }
            if outcome.stage() == Some(Stage::NotCommitted)
            && outcome.fault().is_some_and(|f| f.latched() && !f.retryable())
    )));
    let after_tick = cl.cores.get_mut(&1).expect("leader").on_event(Event::Tick);
    assert!(
        after_tick.is_empty(),
        "latched core must emit no actions on tick"
    );
}

// obligation: D7.1-18
#[test]
fn no_production_code_outside_seam_constructs_bare_raw_node_or_raft() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut checked = 0usize;
    for entry in fs::read_dir(&src_dir).expect("read src") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == "seam.rs" {
            continue;
        }
        let text = fs::read_to_string(&path).expect("read source");
        // Strip line comments so doc comments explaining F12 / LightReady do not trigger false positives.
        let code: String = text
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        for forbidden in [
            "RawNode::new",
            "RawNode::with_timeout_source",
            "Raft::new",
            "Raft::with_timeout_source",
            "LightReady",
        ] {
            assert!(
                !code.contains(forbidden),
                "{name} must not bypass SeamedNode or use {forbidden}"
            );
        }
        checked += 1;
    }
    assert!(
        checked >= 6,
        "expected to scan all sp-replica production modules"
    );
}

// obligation: D7.1-18
#[test]
fn single_wal_owner_integration_with_sp_storage_wal_core_writes_payload_once_and_truncates() {
    use sp_durablefs::NoCrash;
    use sp_storage::wal::{
        CoreConfig, CreateParams, HardState as WalHs, Input, WalCore, WalDriver, WalEvent,
        WalPaths, create, open,
    };

    let clock = sp_sim::SimClock::new(sp_sim::DEFAULT_WALL_BASE);
    let trace = Trace::new(clock);
    let mut disk = SimDisk::new(DiskConfig::default(), Seed(1234), trace);
    let wal_paths = WalPaths::new(Path::new("wal-g1"));
    let proven = create(
        &mut disk,
        &wal_paths,
        &CreateParams {
            group: 1,
            generation: 1,
            base_index: 0,
            base_term: 0,
            hard_state: WalHs::default(),
        },
    )
    .expect("create wal");
    let mut wal_core = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 1 << 20,
        },
        &proven,
    );
    let mut wal_driver = WalDriver::new(wal_paths.clone(), NoCrash);

    // Single-voter ReplicaCore driven with WalCore as the single WAL owner.
    let store = ReplicaStorage::with_cache_limits(&[1], CacheLimits::default());
    let src = Box::new(RngTimeouts::new(Seed(1234).fork("n1").rng()));
    let (mut replica, init) =
        ReplicaCore::open(ReplicaConfig::new(1, 1), store, src).expect("open");
    assert!(init.is_empty());

    let drive_persist = |disk: &mut SimDisk,
                         wal_core: &mut WalCore,
                         wal_driver: &mut WalDriver<SimDisk, NoCrash>,
                         entries: Vec<Entry>,
                         hs: Option<raft::eraftpb::HardState>| {
        let mut inputs = Vec::new();
        let truncate_from = entries
            .first()
            .and_then(|e| (e.index <= wal_core.certified_last_index()).then_some(e.index));
        for e in &entries {
            inputs.push(Input::Entry {
                index: e.index,
                term: e.term,
                payload: e.data.clone(),
            });
        }
        if let Some(h) = hs {
            inputs.push(Input::HardState(WalHs {
                term: h.term,
                vote: h.vote,
                commit: h.commit,
            }));
        }
        if inputs.is_empty() {
            return;
        }
        let (_, actions) = if let Some(from) = truncate_from {
            wal_core
                .truncate_and_append(from, inputs)
                .expect("truncate_and_append")
        } else {
            wal_core.append(inputs).expect("wal append")
        };
        let events = wal_driver.drain(disk, wal_core, actions);
        assert!(
            events
                .iter()
                .any(|ev| matches!(ev, WalEvent::Certified { .. })),
            "WAL must certify the Ready batch"
        );
    };

    // Campaign + propose on single-voter group through the single WAL owner.
    let mut pending = std::collections::VecDeque::from(replica.on_event(Event::Campaign));
    let mut applied = Vec::new();
    let mut replied = Vec::new();
    while let Some(act) = pending.pop_front() {
        match act {
            Action::Persist {
                generation,
                number,
                entries,
                hard_state,
                ..
            } => {
                drive_persist(
                    &mut disk,
                    &mut wal_core,
                    &mut wal_driver,
                    entries,
                    hard_state,
                );
                pending.extend(replica.on_event(Event::Persisted {
                    generation,
                    number,
                    result: Ok(()),
                }));
            }
            Action::Apply {
                generation,
                entries,
            } => {
                if let Some(last) = entries.last() {
                    let upto = last.index;
                    applied.extend(entries);
                    pending.extend(replica.on_event(Event::Applied {
                        generation,
                        upto,
                        result: Ok(()),
                    }));
                }
            }
            Action::Reply { token, outcome } => replied.push((token, outcome)),
            _ => {}
        }
    }
    assert_eq!(replica.role(), StateRole::Leader);

    let payload = b"single-wal-owner-payload".to_vec();
    let bytes_before = disk.bytes_submitted();
    pending.extend(replica.on_event(Event::Propose {
        token: 7,
        payload: payload.clone(),
    }));
    while let Some(act) = pending.pop_front() {
        match act {
            Action::Persist {
                generation,
                number,
                entries,
                hard_state,
                ..
            } => {
                drive_persist(
                    &mut disk,
                    &mut wal_core,
                    &mut wal_driver,
                    entries,
                    hard_state,
                );
                pending.extend(replica.on_event(Event::Persisted {
                    generation,
                    number,
                    result: Ok(()),
                }));
            }
            Action::Apply {
                generation,
                entries,
            } => {
                if let Some(last) = entries.last() {
                    let upto = last.index;
                    applied.extend(entries);
                    pending.extend(replica.on_event(Event::Applied {
                        generation,
                        upto,
                        result: Ok(()),
                    }));
                }
            }
            Action::Reply { token, outcome } => replied.push((token, outcome)),
            _ => {}
        }
    }
    assert!(
        replied
            .iter()
            .any(|(t, o)| *t == 7 && matches!(o, Outcome::Applied(_))),
        "single-WAL-owner proposal must commit and reply Applied"
    );
    let bytes_delta = disk.bytes_submitted() - bytes_before;
    assert!(
        bytes_delta > 0 && bytes_delta < 32 * 1024,
        "written once, bounded bytes: {bytes_delta}"
    );

    // Reopen the WAL from SimDisk and verify the certified frame and hard state match.
    let recovered = open(&mut disk, &wal_paths, 1, 1).expect("reopen wal");
    assert_eq!(recovered.proven.last_index, replica.last_index());
    assert_eq!(recovered.proven.hard_state.term, replica.term());
    let _ = Cause::NoLeader;
}

// obligation: D7.1-18
#[test]
fn unpersisted_leader_does_not_commit_even_when_follower_append_response_arrives_first() {
    let mut cl = MiniCluster::new(105);
    cl.elect(1);
    let term = cl.cores[&1].term();
    let commit_before = cl.cores[&1].committed_index();

    // Leader proposes WITHOUT persisting yet (hold its Persist completion).
    let propose_actions = cl
        .cores
        .get_mut(&1)
        .expect("leader")
        .on_event(Event::Propose {
            token: 1,
            payload: b"unpersisted-leader".to_vec(),
        });
    assert!(
        !propose_actions
            .iter()
            .any(|a| matches!(a, Action::Send { .. })),
        "PR-2: leader must hold MsgAppend until persisted"
    );
    let (owner_gen, ready_num) = propose_actions
        .iter()
        .find_map(|a| match *a {
            Action::Persist {
                generation, number, ..
            } => Some((generation, number)),
            _ => None,
        })
        .expect("leader Persist");
    let proposed_idx = cl.cores[&1].last_index();
    assert!(proposed_idx > commit_before);

    // Even if follower 2 already reports matching `proposed_idx` BEFORE leader persists its own
    // entry, leader MUST NOT commit or emit `Action::Apply` until its own `Event::Persisted`!
    let mut f_resp = Message::default();
    f_resp.set_msg_type(MessageType::MsgAppendResponse);
    f_resp.from = 2;
    f_resp.to = 1;
    f_resp.term = term;
    f_resp.index = proposed_idx;
    let step_actions = cl
        .cores
        .get_mut(&1)
        .expect("leader")
        .on_event(Event::Message(f_resp));
    assert_eq!(
        cl.cores[&1].committed_index(),
        commit_before,
        "unpersisted leader entry must NOT count toward quorum"
    );
    assert!(
        !step_actions
            .iter()
            .any(|a| matches!(a, Action::Apply { .. } | Action::Send { .. })),
        "no Apply or Send may leave before leader's Ready is certified"
    );

    // Once leader's own `Persisted` arrives, leader counts its own durable copy + follower 2 = 2/3
    // and commits!
    let persist_actions = cl
        .cores
        .get_mut(&1)
        .expect("leader")
        .on_event(Event::Persisted {
            generation: owner_gen,
            number: ready_num,
            result: Ok(()),
        });
    assert!(
        cl.cores[&1].committed_index() >= proposed_idx,
        "entry must commit once leader's own copy is certified alongside follower 2"
    );
    assert!(
        persist_actions
            .iter()
            .any(|a| matches!(a, Action::Apply { .. })),
        "committed-and-persisted entry must be emitted for Apply after Persisted"
    );
}

// obligation: D7.1-18
#[test]
fn partial_applied_and_paged_committed_ready_and_intermediate_persist_error_latch_cleanly() {
    // Part 1: Tight `max_committed_size_per_ready` forces committed entries to page across
    // multiple Readys, and partial `Event::Applied { upto }` advances `applied` incrementally
    // without losing or duplicating entries.
    let store = ReplicaStorage::new(&[1]);
    let mut cfg = ReplicaConfig::new(1, 1);
    cfg.max_committed_size_per_ready = 128;
    let (mut core, init) =
        ReplicaCore::open(cfg, store, Box::new(RngTimeouts::new(Seed(202).rng()))).expect("open");
    assert!(init.is_empty());

    let mut q = std::collections::VecDeque::from(core.on_event(Event::Campaign));
    while let Some(act) = q.pop_front() {
        if let Action::Persist {
            generation, number, ..
        } = act
        {
            q.extend(core.on_event(Event::Persisted {
                generation,
                number,
                result: Ok(()),
            }));
        } else if let Action::Apply {
            generation,
            entries,
        } = act
        {
            let upto = entries.last().expect("entry").index;
            q.extend(core.on_event(Event::Applied {
                generation,
                upto,
                result: Ok(()),
            }));
        }
    }
    assert_eq!(core.role(), StateRole::Leader);

    // Propose 4 entries of 80 bytes each (> 128 byte page limit) and certify persistence.
    let mut persist_nums = Vec::new();
    for tok in 1..=4u64 {
        for act in core.on_event(Event::Propose {
            token: tok,
            payload: vec![tok as u8; 80],
        }) {
            if let Action::Persist {
                generation, number, ..
            } = act
            {
                persist_nums.push((generation, number));
            }
        }
    }
    let last_p = *persist_nums.last().expect("persists");
    let after_persist = core.on_event(Event::Persisted {
        generation: last_p.0,
        number: last_p.1,
        result: Ok(()),
    });
    let first_page: Vec<Entry> = after_persist
        .into_iter()
        .filter_map(|a| match a {
            Action::Apply { entries, .. } => Some(entries),
            _ => None,
        })
        .flatten()
        .collect();
    assert!(
        !first_page.is_empty() && first_page.len() < 4,
        "expected committed entries to page under max_committed_size_per_ready=128, got {}",
        first_page.len()
    );

    // Apply partially (one index at a time), verifying every entry applies once in strict order
    // and all 4 tokens resolve as `Outcome::Applied`.
    let mut applied_indices: Vec<u64> = Vec::new();
    let mut acked_tokens: Vec<u64> = Vec::new();
    let mut dispatched: std::collections::VecDeque<Entry> = first_page.into();
    while let Some(entry) = dispatched.pop_front() {
        applied_indices.push(entry.index);
        let acts = core.on_event(Event::Applied {
            generation: 1,
            upto: entry.index,
            result: Ok(()),
        });
        assert_eq!(core.applied_index(), entry.index);
        for act in acts {
            match act {
                Action::Apply { entries, .. } => dispatched.extend(entries),
                Action::Reply {
                    token,
                    outcome: Outcome::Applied(_),
                } => acked_tokens.push(token),
                _ => {}
            }
        }
    }
    assert_eq!(applied_indices.len(), 4);
    assert_eq!(acked_tokens, vec![1, 2, 3, 4]);

    // Part 2: Intermediate `Persisted { Err }` while a LATER Ready is also queued in `ready_queue`
    // must latch immediately and release ZERO messages from EITHER Ready!
    let mut cl = MiniCluster::new(203);
    cl.elect(1);
    let a1 = cl.cores.get_mut(&1).expect("l").on_event(Event::Propose {
        token: 10,
        payload: b"first-queued".to_vec(),
    });
    let a2 = cl.cores.get_mut(&1).expect("l").on_event(Event::Propose {
        token: 11,
        payload: b"second-queued".to_vec(),
    });
    let num1 = a1
        .iter()
        .find_map(|a| match *a {
            Action::Persist { number, .. } => Some(number),
            _ => None,
        })
        .expect("p1");
    let num2 = a2
        .iter()
        .find_map(|a| match *a {
            Action::Persist { number, .. } => Some(number),
            _ => None,
        })
        .expect("p2");
    assert!(num2 > num1);
    assert_eq!(cl.cores[&1].pending_persist_count(), 2);

    // Fail the FIRST Ready while the second is queued behind it.
    let latch_acts = cl.cores.get_mut(&1).expect("l").on_event(Event::Persisted {
        generation: 1,
        number: num1,
        result: Err(PersistError::Io(
            "disk died on intermediate ready".to_owned(),
        )),
    });
    assert!(cl.cores[&1].is_latched());
    assert_eq!(cl.cores[&1].held_message_count(), 0);
    assert!(
        !latch_acts.iter().any(|a| matches!(a, Action::Send { .. })),
        "intermediate persist failure must release ZERO messages from either Ready"
    );
    // Both in-flight proposals resolve Ambiguous(Latched).
    let latched_tokens: Vec<u64> = latch_acts
        .iter()
        .filter_map(|a| match a {
            Action::Reply { token, outcome }
                if outcome.stage() == Some(Stage::Ambiguous)
                    && outcome.fault().is_some_and(|f| f.latched()) =>
            {
                Some(*token)
            }
            _ => None,
        })
        .collect();
    assert!(latched_tokens.contains(&10) && latched_tokens.contains(&11));

    // A late Ok completion for `num2` after latching MUST be dropped cleanly with zero actions.
    let after_late_ok = cl.cores.get_mut(&1).expect("l").on_event(Event::Persisted {
        generation: 1,
        number: num2,
        result: Ok(()),
    });
    assert!(after_late_ok.is_empty());
}

// obligation: D7.1-18
#[test]
fn safe_read_index_invalidates_across_step_down_and_holds_read_state_behind_inflight_persist() {
    let mut cl = MiniCluster::new(304);
    cl.elect(1);
    let term1 = cl.cores[&1].term();

    // 1. Follower 2 starts a forwarded Safe ReadIndex in `term1`.
    let f_read_acts = cl
        .cores
        .get_mut(&2)
        .expect("f2")
        .on_event(Event::ReadIndex { token: 400 });
    assert!(
        f_read_acts.iter().any(|a| matches!(
            a,
            Action::Send { to: 1, message } if message.get_msg_type() == MessageType::MsgReadIndex
        )),
        "follower should forward MsgReadIndex to leader"
    );

    // Before the response arrives, follower 2 sees a higher term -> pending read MUST fail
    // immediately with QuorumLostOnReadFence (never reusing a stale ReadState later!).
    let mut higher_hb = Message::default();
    higher_hb.set_msg_type(MessageType::MsgHeartbeat);
    higher_hb.from = 3;
    higher_hb.to = 2;
    higher_hb.term = term1 + 2;
    let step_acts = cl
        .cores
        .get_mut(&2)
        .expect("f2")
        .on_event(Event::Message(higher_hb));
    assert!(
        step_acts.iter().any(|a| matches!(
            a,
            Action::ReadFailed { token: 400, fault }
                if fault.detail() == "quorum_lost" && fault.retryable()
        )),
        "follower read must fail on term advance, got {step_acts:?}"
    );

    // 2. Leader 1 holds a Persist in flight while starting a Safe ReadIndex; ReadState delivered
    // while Persist is uncertified MUST be held until `Event::Persisted` and released only after!
    let mut cl2 = MiniCluster::new(305);
    cl2.elect(1);
    let t = cl2.cores[&1].term();

    // Queue an uncertified Persist on leader 1.
    let prop_acts = cl2.cores.get_mut(&1).expect("l").on_event(Event::Propose {
        token: 1,
        payload: b"hold-persist".to_vec(),
    });
    let (owner_gen, p_num) = prop_acts
        .iter()
        .find_map(|a| match *a {
            Action::Persist {
                generation, number, ..
            } => Some((generation, number)),
            _ => None,
        })
        .expect("persist");

    // Start ReadIndex on leader 1 while `p_num` is uncertified -> heartbeat is queued behind `p_num`.
    let read_acts = cl2
        .cores
        .get_mut(&1)
        .expect("l")
        .on_event(Event::ReadIndex { token: 401 });
    assert!(
        !read_acts
            .iter()
            .any(|a| matches!(a, Action::ReadReady { .. } | Action::Send { .. })),
        "ReadIndex messages/ReadReady must wait behind uncertified Persist"
    );

    // Certify leader 1's Persist -> held heartbeat leaves; deliver heartbeat response from node 2
    // -> ReadReady now arrives bound to `t`!
    let cert_acts = cl2
        .cores
        .get_mut(&1)
        .expect("l")
        .on_event(Event::Persisted {
            generation: owner_gen,
            number: p_num,
            result: Ok(()),
        });
    let hb_to_2 = cert_acts
        .iter()
        .find_map(|a| match a {
            Action::Send { to: 2, message }
                if message.get_msg_type() == MessageType::MsgHeartbeat
                    && !message.context.is_empty() =>
            {
                Some(message.clone())
            }
            _ => None,
        })
        .expect("ReadIndex heartbeat to follower 2");
    let mut hb_resp = Message::default();
    hb_resp.set_msg_type(MessageType::MsgHeartbeatResponse);
    hb_resp.from = 2;
    hb_resp.to = 1;
    hb_resp.term = t;
    hb_resp.context = hb_to_2.context;
    let resp_acts = cl2
        .cores
        .get_mut(&1)
        .expect("l")
        .on_event(Event::Message(hb_resp));
    assert!(
        resp_acts.iter().any(|a| matches!(
            a,
            Action::ReadReady {
                token: 401,
                term,
                ..
            } if *term == t
        )),
        "expected ReadReady after quorum heartbeat response in term {t}, got {resp_acts:?}"
    );
}

// obligation: D7.1-18
#[test]
fn storage_cache_eviction_contiguity_snapshot_reset_and_conf_change_revision_fence() {
    // 1. Tight CacheLimits evict applied entries while keeping unapplied entries pinned and
    // rejecting non-contiguous / committed-prefix appends cleanly.
    let store = ReplicaStorage::with_cache_limits(
        &[1],
        CacheLimits {
            max_entries: 2,
            max_bytes: 1024,
        },
    );
    let mk = |index: u64, term: u64| Entry {
        index,
        term,
        data: vec![index as u8; 32],
        ..Entry::default()
    };
    assert_eq!(store.append(&[mk(1, 1), mk(2, 1), mk(3, 1)]), Ok(None));
    // Non-contiguous batch must be rejected without corrupting `last_index` or `terms`.
    assert!(matches!(
        store.append(&[mk(4, 1), mk(6, 1)]),
        Err(StorageAppendError::Gap { .. })
    ));
    assert_eq!(store.last_index_now(), 3);

    // Advance applied cut to 3 -> oldest applied entry (1) evicts under max_entries=2, while
    // uncommitted suffix at 4..=5 stays pinned even when over budget!
    store.set_applied_cut(3);
    assert!(store.entry_cached(1).is_none());
    assert_eq!(store.term_now(1), Some(1));
    assert_eq!(store.append(&[mk(4, 1), mk(5, 1), mk(6, 1)]), Ok(None));
    // All 3 unapplied entries (4, 5, 6) MUST stay pinned despite max_entries=2.
    assert!(store.entry_cached(4).is_some());
    assert!(store.entry_cached(5).is_some());
    assert!(store.entry_cached(6).is_some());
    // Truncating conflicting uncommitted suffix at 5 succeeds; truncating committed index 3 fails.
    assert_eq!(store.append(&[mk(5, 2)]), Ok(Some(5)));
    assert_eq!(store.last_index_now(), 5);
    assert_eq!(store.term_now(5), Some(2));
    assert!(matches!(
        store.append(&[mk(3, 2)]),
        Err(StorageAppendError::CommittedPrefix {
            committed: 3,
            got: 3
        })
    ));

    // 2. ReadyQueue resets `certified_last_index` on snapshot install (even when stale uncommitted
    // entries existed above `snapshot_index`), and advances it with trailing entries.
    let mut rq = ReadyQueue::new(60);
    rq.push(PendingReady {
        number: 1,
        needs_wal: true,
        held_messages: Vec::new(),
        held_read_states: Vec::new(),
        written_last_index: None,
        snapshot_index: Some(50),
    });
    let b1 = rq.complete_upto(1).expect("batch 1");
    assert_eq!(b1.certified_last_index, 50);
    assert_eq!(b1.installed_snapshot_index, Some(50));

    rq.push(PendingReady {
        number: 2,
        needs_wal: true,
        held_messages: Vec::new(),
        held_read_states: Vec::new(),
        written_last_index: Some(52),
        snapshot_index: Some(50),
    });
    let b2 = rq.complete_upto(2).expect("batch 2");
    assert_eq!(b2.certified_last_index, 52);

    // 3. Applying a `ConfChangeV2` on `ReplicaCore` updates `conf_state` and increments
    // `FenceToken::revision` (PR-8).
    let s1 = ReplicaStorage::new(&[1]);
    let (mut core, _) = ReplicaCore::open(
        ReplicaConfig::new(1, 7),
        s1,
        Box::new(RngTimeouts::new(Seed(404).rng())),
    )
    .expect("open");
    let drive_all = |core: &mut ReplicaCore, initial: Vec<Action>| {
        let mut q = std::collections::VecDeque::from(initial);
        let mut replies = Vec::new();
        while let Some(act) = q.pop_front() {
            match act {
                Action::Persist {
                    generation, number, ..
                } => {
                    q.extend(core.on_event(Event::Persisted {
                        generation,
                        number,
                        result: Ok(()),
                    }));
                }
                Action::Apply {
                    generation,
                    entries,
                } => {
                    let upto = entries.last().expect("entry").index;
                    q.extend(core.on_event(Event::Applied {
                        generation,
                        upto,
                        result: Ok(()),
                    }));
                }
                Action::Reply { token, outcome } => replies.push((token, outcome)),
                _ => {}
            }
        }
        replies
    };
    let camp = core.on_event(Event::Campaign);
    drive_all(&mut core, camp);
    let fence_before = core.fence_token().expect("leader fence");
    assert_eq!(fence_before.group, 7);
    assert_eq!(fence_before.revision, 1);

    let mut cc = ConfChangeV2::default();
    cc.mut_changes().push(ConfChangeSingle {
        change_type: ConfChangeType::AddLearnerNode.into(),
        node_id: 2,
    });
    let cc_acts = core.on_event(Event::ProposeConfChange {
        token: 88,
        change: cc,
    });
    let replies = drive_all(&mut core, cc_acts);
    assert!(
        replies
            .iter()
            .any(|(t, o)| *t == 88 && matches!(o, Outcome::Applied(_)))
    );
    let fence_after = core.fence_token().expect("leader fence after conf change");
    assert_eq!(
        fence_after.revision,
        fence_before.revision + 1,
        "PR-8: applied ConfChangeV2 must advance FenceToken::revision"
    );
    assert!(core.conf_state().learners.contains(&2));
    // Verify SnapshotMetadata import is exercised via `apply_snapshot` at equal index (F6).
    let mut snap = Snapshot::default();
    snap.set_metadata(SnapshotMetadata {
        index: 5,
        term: 2,
        conf_state: Some(ConfState {
            voters: vec![1],
            ..ConfState::default()
        }),
    });
    assert!(store.apply_snapshot(&snap).is_ok());
    assert!(
        store.apply_snapshot(&snap).is_ok(),
        "F6: equal-index snapshot must be accepted"
    );
}
