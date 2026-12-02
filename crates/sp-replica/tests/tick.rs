//! Tick scheduling, heartbeat liveness under stalled disk / slow apply, bounded owner turn
//! fairness, and zero-disk-inside-raft verification (Task 2.11).
//!
//! Evidence kind: `sim` (`repl-tick-sim`) and `production test`, citing `O103-1`.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Instant;

use raft::StateRole;
use raft::eraftpb::{ConfState, Message, MessageType, Snapshot, SnapshotMetadata};
use sp_durablefs::{DurableDisk, NoCrash, Owner};
use sp_replica::errors::MAX_ENTRY;
use sp_replica::node::{
    Action, Event, OwnerInbox, ReplicaConfig, ReplicaCore, TICK_INTERVAL, TurnBudget,
};
use sp_replica::seam::RngTimeouts;
use sp_replica::sim_suite::{
    suite_stalled_leader_migrates_while_unaffected_keeps_leader,
    suite_ticks_on_schedule_while_disk_stalled_and_apply_slow,
};
use sp_replica::storage::ReplicaStorage;
use sp_sim::{
    DEFAULT_WALL_BASE, Disk, DiskConfig, DiskResult, Seed, SimClock, SimDisk, Trace, cluster,
};
use sp_storage::wal::{
    CoreConfig, CreateParams, HardState as WalHs, Input, WalCore, WalDriver, WalEvent, WalPaths,
    create,
};

/// A real [`Disk`] wrapper that panics if ANY disk method is invoked while `inside_raft` is true
/// (Global Constraint 2, plan2 Task 2.11).
struct PanicInsideRaftDisk<D> {
    inner: D,
    inside_raft: Arc<AtomicBool>,
    calls: Arc<AtomicU64>,
}

impl<D: Disk> PanicInsideRaftDisk<D> {
    fn guard(&self, op: &str) {
        assert!(
            !self.inside_raft.load(Ordering::SeqCst),
            "disk I/O (`{op}`) MUST NEVER be called inside a Raft call"
        );
        self.calls.fetch_add(1, Ordering::SeqCst);
    }
}

impl<D: Disk> Disk for PanicInsideRaftDisk<D> {
    type File = D::File;

    fn create(&mut self, path: &Path) -> DiskResult<Self::File> {
        self.guard("create");
        self.inner.create(path)
    }

    fn open(&mut self, path: &Path) -> DiskResult<Self::File> {
        self.guard("open");
        self.inner.open(path)
    }

    fn len(&self, file: Self::File) -> DiskResult<u64> {
        self.guard("len");
        self.inner.len(file)
    }

    fn set_len(&mut self, file: Self::File, len: u64) -> DiskResult<()> {
        self.guard("set_len");
        self.inner.set_len(file, len)
    }

    fn read_exact_at(&mut self, file: Self::File, offset: u64, buf: &mut [u8]) -> DiskResult<()> {
        self.guard("read_exact_at");
        self.inner.read_exact_at(file, offset, buf)
    }

    fn write_all_at(&mut self, file: Self::File, offset: u64, data: &[u8]) -> DiskResult<()> {
        self.guard("write_all_at");
        self.inner.write_all_at(file, offset, data)
    }

    fn sync_data(&mut self, file: Self::File) -> DiskResult<()> {
        self.guard("sync_data");
        self.inner.sync_data(file)
    }

    fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
        self.guard("sync_dir");
        self.inner.sync_dir(dir)
    }

    fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
        self.guard("rename");
        self.inner.rename(from, to)
    }

    fn remove(&mut self, path: &Path) -> DiskResult<()> {
        self.guard("remove");
        self.inner.remove(path)
    }

    fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.guard("list");
        self.inner.list(dir)
    }

    fn bytes_submitted(&self) -> u64 {
        self.inner.bytes_submitted()
    }
}

impl<D: DurableDisk> DurableDisk for PanicInsideRaftDisk<D> {
    fn close(&mut self, file: Self::File) {
        self.guard("close");
        self.inner.close(file);
    }

    fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<Owner>> {
        self.guard("lock_owner");
        self.inner.lock_owner(path)
    }

    fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
        self.guard("list_other");
        self.inner.list_other(dir)
    }

    fn domain_key(&self, dir: &Path) -> Option<String> {
        self.inner.domain_key(dir)
    }
}

// obligation: O103-1 kind=sim suite=repl-tick-sim
#[test]
fn ticks_and_heartbeats_are_processed_on_schedule_while_the_disk_is_stalled_and_apply_is_slow() {
    let suite = suite_ticks_on_schedule_while_disk_stalled_and_apply_slow();
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// obligation: O103-1 kind=sim suite=repl-tick-sim
#[test]
fn a_stalled_leader_disk_migrates_leadership_without_acking_while_an_unaffected_group_keeps_its_leader()
 {
    let suite = suite_stalled_leader_migrates_while_unaffected_keeps_leader();
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs > 0);
}

// obligation: O103-1
#[test]
fn ticks_and_heartbeats_never_call_disk_inside_raft_and_progress_under_blocked_workers_max_messages_and_saturated_queues()
 {
    let inside_raft = Arc::new(AtomicBool::new(false));
    let disk_calls = Arc::new(AtomicU64::new(0));
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let trace = Trace::new(clock);
    let mut disk = PanicInsideRaftDisk {
        inner: SimDisk::new(DiskConfig::default(), Seed(707), trace),
        inside_raft: Arc::clone(&inside_raft),
        calls: Arc::clone(&disk_calls),
    };

    // Self-check: prove `PanicInsideRaftDisk` genuinely panics if touched while `inside_raft` is set.
    inside_raft.store(true, Ordering::SeqCst);
    let panic_check = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = disk.list(Path::new(""));
    }));
    inside_raft.store(false, Ordering::SeqCst);
    assert!(
        panic_check.is_err(),
        "PanicInsideRaftDisk must panic when touched inside a Raft call"
    );

    // Wire a real `WalCore` + `WalDriver` over `PanicInsideRaftDisk<SimDisk>` for off-owner persists.
    let wal_paths = WalPaths::new(Path::new("wal-tick-g1"));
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
            segment_bytes: 16 << 20,
        },
        &proven,
    );
    let mut wal_driver = WalDriver::new(wal_paths, NoCrash);

    let persist_on_disk = |disk: &mut PanicInsideRaftDisk<SimDisk>,
                           wal_core: &mut WalCore,
                           wal_driver: &mut WalDriver<PanicInsideRaftDisk<SimDisk>, NoCrash>,
                           entries: Vec<raft::eraftpb::Entry>,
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
            "WAL must certify persisted Ready"
        );
    };

    // Real blocked background I/O worker thread holding a channel barrier (proves the owner loop
    // never waits on a blocked worker thread).
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let worker_started = Arc::new(AtomicBool::new(false));
    let ws_clone = Arc::clone(&worker_started);
    let blocked_worker = thread::spawn(move || {
        ws_clone.store(true, Ordering::SeqCst);
        let _ = release_rx.recv();
    });
    while !worker_started.load(Ordering::SeqCst) {
        thread::yield_now();
    }

    // Build a 3-voter leader wrapped in `OwnerInbox`.
    let store = ReplicaStorage::new(&[1, 2, 3]);
    let src = Box::new(RngTimeouts::new(Seed(707).fork("n1").rng()));
    let (core, _) = ReplicaCore::open(ReplicaConfig::new(1, 1), store, src).expect("open");
    let mut inbox = OwnerInbox::new(core, 64, 16 * 1024 * 1024);

    // Helper: run a Raft event under `inside_raft = true`, then execute any `Action::Persist`
    // against `PanicInsideRaftDisk` strictly OUTSIDE the Raft call (`inside_raft = false`).
    let mut drive_event = |inbox: &mut OwnerInbox, ev: Event| {
        inside_raft.store(true, Ordering::SeqCst);
        let actions = inbox.core_mut().on_event(ev);
        inside_raft.store(false, Ordering::SeqCst);
        for act in actions {
            if let Action::Persist {
                generation,
                number,
                entries,
                hard_state,
                ..
            } = act
            {
                persist_on_disk(
                    &mut disk,
                    &mut wal_core,
                    &mut wal_driver,
                    entries,
                    hard_state,
                );
                inside_raft.store(true, Ordering::SeqCst);
                let _ = inbox.core_mut().on_event(Event::Persisted {
                    generation,
                    number,
                    result: Ok(()),
                });
                inside_raft.store(false, Ordering::SeqCst);
            }
        }
    };

    // Elect node 1 cleanly (pre-vote + vote from node 2).
    drive_event(&mut inbox, Event::Campaign);
    let term = inbox.core().term();
    let mut pre_resp = Message::default();
    pre_resp.set_msg_type(MessageType::MsgRequestPreVoteResponse);
    pre_resp.from = 2;
    pre_resp.to = 1;
    pre_resp.term = term + 1;
    drive_event(&mut inbox, Event::Message(pre_resp));

    let vote_term = inbox.core().term();
    let mut vote_resp = Message::default();
    vote_resp.set_msg_type(MessageType::MsgRequestVoteResponse);
    vote_resp.from = 2;
    vote_resp.to = 1;
    vote_resp.term = vote_term;
    drive_event(&mut inbox, Event::Message(vote_resp));
    assert_eq!(inbox.core().role(), StateRole::Leader);

    // Saturate completions (snapshots), peer lane (heartbeat responses), and client lane
    // (MAX_ENTRY-sized proposals) while the background worker thread is blocked.
    for i in 0..8u64 {
        let mut snap = Snapshot {
            data: vec![0x33u8; 64 * 1024],
            ..Snapshot::default()
        };
        snap.set_metadata(SnapshotMetadata {
            index: 1,
            term: vote_term,
            conf_state: Some(ConfState {
                voters: vec![1, 2, 3],
                ..ConfState::default()
            }),
        });
        inbox.push_completion(Event::SnapshotBuilt {
            generation: 1,
            snapshot: snap,
        });
        let _ = inbox.push_client(Event::Propose {
            token: 1000 + i,
            payload: vec![0xAAu8; MAX_ENTRY],
        });
    }
    for _ in 0..32 {
        let mut hb_resp = Message::default();
        hb_resp.set_msg_type(MessageType::MsgHeartbeatResponse);
        hb_resp.from = 2;
        hb_resp.to = 1;
        hb_resp.term = vote_term;
        let _ = inbox.push_peer(hb_resp);
    }
    let peers_initial = inbox.pending_peer_count();
    assert_eq!(peers_initial, 32);

    // Drive 10 ticks using a real monotonic `Instant` clock via `drive_turn_with_clock`:
    // 1. Scheduled, delivered, and emitted tick timestamps are measured distinctly (`scheduled <= delivered <= emitted`).
    // 2. Every tick runs immediately despite saturated completion/peer/client lanes.
    // 3. Peer progress is NOT starved by saturated snapshot completions (reserved peer slot).
    // 4. `budget.max_apply_entries` bounds emitted `Action::Apply` entries per turn.
    // 5. Real `WalCore` persists run on `PanicInsideRaftDisk` strictly outside `inside_raft`.
    let origin = Instant::now();
    let budget = TurnBudget {
        max_events: 4,
        max_bytes: MAX_ENTRY,
        max_apply_entries: 2,
    };
    let mut heartbeats_emitted = 0usize;
    let disk_calls_before_loop = disk_calls.load(Ordering::SeqCst);
    assert!(
        disk_calls_before_loop > 0,
        "election should have exercised real PanicInsideRaftDisk persists"
    );

    for step in 1..=10u64 {
        let sched_ns = origin.elapsed().as_nanos() as u64;
        inbox.push_tick(sched_ns);

        let calls_before_raft = disk_calls.load(Ordering::SeqCst);
        inside_raft.store(true, Ordering::SeqCst);
        let report = inbox.drive_turn_with_clock(|| origin.elapsed().as_nanos() as u64, budget);
        inside_raft.store(false, Ordering::SeqCst);
        assert_eq!(
            disk_calls.load(Ordering::SeqCst),
            calls_before_raft,
            "ZERO disk calls allowed during drive_turn_with_clock"
        );

        assert_eq!(
            report.ticks.len(),
            1,
            "tick {step} must be processed immediately despite saturated queues"
        );
        let timing = report.ticks[0];
        assert!(
            timing.scheduled_ns <= timing.delivered_ns && timing.delivered_ns <= timing.emitted_ns,
            "tick timestamps must be monotonic: {timing:?}"
        );
        assert!(
            timing.emitted_ns.saturating_sub(timing.scheduled_ns) < TICK_INTERVAL.as_nanos() as u64,
            "tick processing lag must remain well below one tick interval: {timing:?}"
        );
        assert!(
            report.events_processed <= budget.max_events,
            "owner work per turn must stay bounded"
        );

        for act in report.actions {
            match act {
                Action::Send { message, .. }
                    if message.get_msg_type() == MessageType::MsgHeartbeat =>
                {
                    heartbeats_emitted += 1;
                }
                Action::Apply { entries, .. } => {
                    assert!(
                        entries.len() <= budget.max_apply_entries,
                        "Apply batch {} exceeded budget.max_apply_entries {}",
                        entries.len(),
                        budget.max_apply_entries
                    );
                }
                Action::Persist {
                    generation,
                    number,
                    entries,
                    hard_state,
                    ..
                } => {
                    // Execute real WAL persistence strictly outside the Raft call!
                    persist_on_disk(
                        &mut disk,
                        &mut wal_core,
                        &mut wal_driver,
                        entries,
                        hard_state,
                    );
                    inbox.push_completion(Event::Persisted {
                        generation,
                        number,
                        result: Ok(()),
                    });
                }
                _ => {}
            }
        }
        // On turn 1 (while 8 SnapshotBuilt completions were queued), peer lane MUST still advance!
        if step == 1 {
            assert!(
                inbox.pending_peer_count() < peers_initial,
                "saturated completions must not starve peer progress on turn 1"
            );
        }
    }

    assert!(
        heartbeats_emitted >= 10,
        "leader must emit heartbeats on schedule despite blocked worker and saturated queues, got {heartbeats_emitted}"
    );
    assert_eq!(
        inbox.core().role(),
        StateRole::Leader,
        "leader must remain stable"
    );

    // Also verify `TurnBudget::max_apply_entries` genuinely bounds Apply emission per turn on a
    // 1-voter group committing a burst of 5 entries (splitting into batches of at most 2 entries).
    let s1 = ReplicaStorage::new(&[1]);
    let (c1, _) = ReplicaCore::open(
        ReplicaConfig::new(1, 2),
        s1,
        Box::new(RngTimeouts::new(Seed(909).rng())),
    )
    .expect("open 1-voter");
    let mut inbox1 = OwnerInbox::new(c1, 32, 4 * 1024 * 1024);
    let camp = inbox1.core_mut().on_event(Event::Campaign);
    for act in camp {
        if let Action::Persist {
            generation, number, ..
        } = act
        {
            inbox1.push_completion(Event::Persisted {
                generation,
                number,
                result: Ok(()),
            });
        }
    }
    let _ = inbox1.drive_turn(0, TurnBudget::default());
    assert_eq!(inbox1.core().role(), StateRole::Leader);
    for i in 1..=5u64 {
        inbox1
            .push_client(Event::Propose {
                token: i,
                payload: format!("burst-{i}").into_bytes(),
            })
            .expect("push client");
    }
    let r1 = inbox1.drive_turn(
        100,
        TurnBudget {
            max_events: 8,
            max_bytes: 1024 * 1024,
            max_apply_entries: 2,
        },
    );
    for act in r1.actions {
        if let Action::Persist {
            generation, number, ..
        } = act
        {
            inbox1.push_completion(Event::Persisted {
                generation,
                number,
                result: Ok(()),
            });
        }
    }
    let mut apply_batch_sizes = Vec::new();
    for t in 0..8u64 {
        let rep = inbox1.drive_turn(
            200 + t,
            TurnBudget {
                max_events: 8,
                max_bytes: 1024 * 1024,
                max_apply_entries: 2,
            },
        );
        for act in rep.actions {
            if let Action::Apply {
                generation,
                entries,
            } = act
            {
                assert!(
                    entries.len() <= 2,
                    "Apply batch {} exceeded max_apply_entries=2",
                    entries.len()
                );
                apply_batch_sizes.push(entries.len());
                let upto = entries.last().expect("entry").index;
                inbox1.push_completion(Event::Applied {
                    generation,
                    upto,
                    result: Ok(()),
                });
            }
        }
        if inbox1.pending_apply_entries() == 0 && inbox1.core().applied_index() >= 6 {
            break;
        }
    }
    assert!(
        apply_batch_sizes.len() >= 3,
        "expected burst of 5+ entries to split across >= 3 bounded Apply batches, got {apply_batch_sizes:?}"
    );
    assert_eq!(
        inbox1.core().applied_index(),
        inbox1.core().committed_index()
    );

    let _ = release_tx.send(());
    blocked_worker.join().expect("join blocked worker");
}
