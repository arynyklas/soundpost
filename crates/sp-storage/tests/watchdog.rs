//! Hung-disk watchdog and node readiness tests (`plan2` Task 2.22; `D7.1-16`, R-27, R-31).
//!
//! Verifies:
//! * A write or sync that does not return within its bound marks the node `Unready(Hung)` naming
//!   every affected domain by [`DomainName`] (covering both data slots and `"control"`), and
//!   latches nothing.
//! * An overdue operation clears ONLY on the matching operation's return (`WatchdogOpId`); newer
//!   or unrelated fast operations on the same domain never clear an older hung operation.
//! * Once the disk answers, readiness returns to `Ready` cleanly.
//! * Under a single stalled group (`O110-16` / R-31 per-group bound), other groups on healthy
//!   disks keep serving appends, receipt lookups, cuts, and scans.
//! * Under a healthy-device workload, normal writes and syncs within bound never false-trigger
//!   `Unready(Hung)`.
//! * Under R-31 pool exhaustion (more stalled groups than pool workers), the watchdog's deadline
//!   polling runs completely independently of the exhausted worker pool, marks the node unready
//!   naming every stalled domain, latches nothing, and clears when the disk answers.

mod group_support;
mod read_support;

use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use group_support::*;
use read_support::*;
use sp_model::{Outcome, RouteSlot};
use sp_sim::Clock;
use sp_storage::engine::{
    DiskOpKind, DomainName, Engine, EngineConfig, Limits, Readiness, SystemClock, UnreadyReason,
    WatchdogRuntimeConfig,
};
use sp_storage::erase_guard::NoGuard;
use sp_storage::scan::ReadLimits;
use sp_storage::sim_suite::ProbeState;
use sp_storage::store::SharedCrash;

const BOUND: Duration = Duration::from_secs(10);

fn within<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(BOUND)
        .unwrap_or_else(|_| panic!("{what} did not finish within {BOUND:?}"))
}

fn open_per_slot_engine(
    seed: u64,
    slots: &[u16],
    limits: Limits,
    watchdog: WatchdogRuntimeConfig,
) -> (Arc<E>, Arc<sp_sim::SimClock>, Vec<Arc<ProbeState>>) {
    let (disk, _) = sim_disk(seed);
    let clk = clock();
    let states: Vec<Arc<ProbeState>> = (0..64).map(|_| ProbeState::new()).collect();
    let cfg = EngineConfig {
        dir: "data".to_owned(),
        disks: {
            let (disk, states) = (disk.clone(), states.clone());
            Box::new(move |s: RouteSlot| probe(&disk, &states[usize::from(s.get())]))
        },
        clock: clk.clone(),
        slots: slots.iter().map(|s| slot(*s)).collect(),
        limits,
        incarnation: 1,
        crash: SharedCrash::none(),
        reads: ReadLimits::default(),
        erase_guard: Arc::new(NoGuard),
        on_reply: None,
    };
    let engine = Engine::open_with_watchdog(cfg, watchdog).expect("open engine with watchdog");
    (engine, clk, states)
}

// obligation: D7.1-16 kind=production
#[test]
fn a_sync_that_does_not_return_marks_the_node_unready_naming_the_domain_and_latches_nothing() {
    let t = Tenant::new();
    let s0 = slot(30);
    let s1 = slot(31);
    let timeout = Duration::from_millis(500);
    let (engine, clk, states) = open_per_slot_engine(
        22201,
        &[30, 31],
        limits(),
        WatchdogRuntimeConfig::new(timeout, Duration::from_millis(5)),
    );

    assert_eq!(engine.readiness(), Readiness::Ready);
    // Warm up both slots so initial files exist.
    put(&engine, &t, s0, 1, 0, 10, 1);
    put(&engine, &t, s1, 2, 0, 20, 2);
    assert_eq!(engine.readiness(), Readiness::Ready);

    // Hold syncs on slot 30 and launch a write whose WAL sync will not return.
    let stalled = states[usize::from(s0.get())].clone();
    stalled.hold_syncs(true);
    let eng_writer = engine.clone();
    let writer =
        thread::spawn(move || eng_writer.append(&ctx(), &t.scope(), &one(&t, s0, 3, 0, 30, 3)));
    assert!(
        stalled.wait_blocked_syncs(1, WAIT),
        "slot-30 write never reached blocked sync"
    );

    // Also start a tracked control-domain sync to prove Readiness names BOTH data and control domains.
    let ctl_op = engine.begin_external_disk_op(DomainName::control(), DiskOpKind::Sync);

    // Below the bound: still Ready.
    clk.advance_to(clk.now_mono().plus(Duration::from_millis(499)));
    assert_eq!(engine.readiness(), Readiness::Ready);

    // Cross the bound: watchdog marks the node Unready(Hung) naming both "control" and "slot-30".
    let polls_before = engine.watchdog_polls();
    clk.advance_to(clk.now_mono().plus(Duration::from_millis(10)));
    wait_until("independent sp-watchdog thread polls", || {
        engine.watchdog_polls() > polls_before
    });
    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: vec![DomainName::control(), DomainName::slot(s0)],
            reason: UnreadyReason::Hung,
        }
    );

    // Matching-op-only clearing: starting and completing a SECOND unrelated op on "control" AND
    // on "slot-30" MUST NOT clear the still-in-flight overdue operations!
    let decoy_ctl = engine.begin_external_disk_op(DomainName::control(), DiskOpKind::Write);
    let decoy_s0 = engine.begin_external_disk_op(DomainName::slot(s0), DiskOpKind::Write);
    assert!(engine.complete_external_disk_op(decoy_ctl));
    assert!(engine.complete_external_disk_op(decoy_s0));
    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: vec![DomainName::control(), DomainName::slot(s0)],
            reason: UnreadyReason::Hung,
        },
        "completing a newer op must never clear an older still-hung op"
    );

    // Completing the matching control op clears ONLY "control"; "slot-30" stays hung.
    assert!(engine.complete_external_disk_op(ctl_op));
    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: vec![DomainName::slot(s0)],
            reason: UnreadyReason::Hung,
        }
    );

    // Nothing is latched: `node_readiness().latched_domains` is empty!
    let detailed = engine.node_readiness();
    assert!(
        detailed.latched_domains.is_empty(),
        "hung disk must latch nothing, got {detailed:?}"
    );
    assert_eq!(detailed.hung_domains, vec![DomainName::slot(s0)]);
    assert!(!detailed.overdue_ops.is_empty());

    // Release the disk so the test cleans up cleanly.
    stalled.hold_syncs(false);
    let outcome = writer.join().expect("writer thread");
    assert!(
        matches!(outcome, Outcome::Applied(_)),
        "unblocked write should complete without latching, got {outcome:?}"
    );
    assert_eq!(engine.readiness(), Readiness::Ready);
    engine.close().expect("close");
}

// obligation: D7.1-16 kind=production
#[test]
fn the_node_is_ready_again_when_the_disk_answers() {
    let t = Tenant::new();
    let s0 = slot(12);
    let timeout = Duration::from_millis(250);
    let (engine, clk, states) = open_per_slot_engine(
        22202,
        &[12],
        limits(),
        WatchdogRuntimeConfig::new(timeout, Duration::from_millis(5)),
    );
    let c1 = put(&engine, &t, s0, 1, 0, 10, 1);
    assert_eq!(engine.readiness(), Readiness::Ready);

    let stalled = states[usize::from(s0.get())].clone();
    stalled.hold_syncs(true);
    let eng_writer = engine.clone();
    let writer =
        thread::spawn(move || eng_writer.append(&ctx(), &t.scope(), &one(&t, s0, 2, 0, 20, 2)));
    assert!(stalled.wait_blocked_syncs(1, WAIT));

    clk.advance_to(clk.now_mono().plus(Duration::from_secs(1)));
    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: vec![DomainName::slot(s0)],
            reason: UnreadyReason::Hung,
        }
    );

    // Disk answers: original write completes, watchdog clears, nothing latched, subsequent writes work.
    stalled.hold_syncs(false);
    let r2 = applied(writer.join().expect("writer thread"));
    assert!(r2.cursor.index > c1.index);
    assert_eq!(engine.readiness(), Readiness::Ready);
    assert!(engine.node_readiness().latched_domains.is_empty());
    assert!(engine.watchdog_status().overdue_ops.is_empty());

    let c3 = put(&engine, &t, s0, 3, 0, 30, 3);
    assert!(c3.index > r2.cursor.index);
    let got = engine
        .lookup_receipt(&ctx(), &t.scope(), &request(&t, &one(&t, s0, 3, 0, 30, 3)))
        .expect("receipt after recovery");
    assert_eq!(got.cursor, c3);
    assert_eq!(engine.readiness(), Readiness::Ready);
    engine.close().expect("close");
}

// obligation: D7.1-16 kind=production
#[test]
fn other_groups_on_a_healthy_disk_keep_serving() {
    let t = Tenant::new();
    let (s_hung, s_ok1, s_ok2) = (slot(20), slot(21), slot(22));
    // Per-group bound as in R-31: more workers than stalled groups (4 workers > 1 stalled group).
    let mut lim = limits();
    lim.wal_workers = 4;
    lim.meta_workers = 4;
    let timeout = Duration::from_millis(300);
    let (engine, clk, states) = open_per_slot_engine(
        22203,
        &[20, 21, 22],
        lim,
        WatchdogRuntimeConfig::new(timeout, Duration::from_millis(5)),
    );
    put(&engine, &t, s_hung, 1, 0, 10, 1);
    put(&engine, &t, s_ok1, 2, 0, 20, 2);
    put(&engine, &t, s_ok2, 3, 0, 30, 3);

    // Warm up read handles so scans of s_hung don't wait on first-open under its disk mutex (R-21).
    {
        let mut s = engine
            .scan(&ctx(), &t.scope(), everything(&t))
            .expect("warm scan");
        assert_eq!(drain(&mut s).expect("drain").len(), 3);
    }

    // Stall s_hung past the watchdog bound.
    let stalled = states[usize::from(s_hung.get())].clone();
    stalled.hold_syncs(true);
    let eng_stalled = engine.clone();
    let handle = thread::spawn(move || {
        eng_stalled.append(&ctx(), &t.scope(), &one(&t, s_hung, 4, 0, 40, 4))
    });
    assert!(stalled.wait_blocked_syncs(1, WAIT));

    clk.advance_to(clk.now_mono().plus(Duration::from_secs(1)));
    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: vec![DomainName::slot(s_hung)],
            reason: UnreadyReason::Hung,
        }
    );

    // Healthy groups on independent disks keep acknowledging appends, receipt lookups, and cuts!
    for (idx, s) in [(5u64, s_ok1), (6, s_ok2), (7, s_ok1), (8, s_ok2)] {
        let eng = engine.clone();
        let outcome = within("healthy group append", move || {
            eng.append(
                &ctx(),
                &t.scope(),
                &one(&t, s, idx, 0, 100 + idx as i64, idx),
            )
        });
        let receipt = applied(outcome);
        let eng = engine.clone();
        let looked = within("healthy group lookup", move || {
            eng.lookup_receipt(
                &ctx(),
                &t.scope(),
                &request(&t, &one(&t, s, idx, 0, 100 + idx as i64, idx)),
            )
            .expect("receipt lookup")
        });
        assert_eq!(looked.cursor, receipt.cursor);
    }
    let eng_cut = engine.clone();
    let cut = within("healthy group cut", move || {
        eng_cut.cut_now(&ctx(), s_ok1).expect("cut_now")
    });
    assert!(cut.is_some());

    // Meanwhile s_hung is STILL named hung (the healthy ops never cleared it!).
    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: vec![DomainName::slot(s_hung)],
            reason: UnreadyReason::Hung,
        }
    );

    // Release s_hung: completes cleanly and readiness returns to Ready.
    stalled.hold_syncs(false);
    let _ = applied(handle.join().expect("stalled writer"));
    assert_eq!(engine.readiness(), Readiness::Ready);
    engine.close().expect("close");
}

// obligation: D7.1-16 kind=production
#[test]
fn healthy_device_workload_never_false_triggers_hung_readiness() {
    // Part 1: Deterministic SimClock workload with repeated appends, cuts, and lookups well within timeout.
    {
        let t = Tenant::new();
        let (s0, s1) = (slot(5), slot(6));
        let (engine, clk, _states) = open_per_slot_engine(
            22204,
            &[5, 6],
            limits(),
            WatchdogRuntimeConfig::new(Duration::from_secs(5), Duration::from_millis(5)),
        );
        for i in 1..=20u64 {
            let s = if i % 2 == 0 { s0 } else { s1 };
            let _ = put(&engine, &t, s, i, 0, 10 * i as i64, i);
            // Advance clock by 20ms per completed op (far below 5s bound).
            clk.advance_to(clk.now_mono().plus(Duration::from_millis(20)));
            assert_eq!(
                engine.readiness(),
                Readiness::Ready,
                "healthy workload false-triggered Hung on batch {i}"
            );
            assert!(engine.watchdog_status().overdue_ops.is_empty());
        }
        assert!(engine.cut_now(&ctx(), s0).expect("cut s0").is_some());
        assert!(engine.cut_now(&ctx(), s1).expect("cut s1").is_some());
        assert_eq!(engine.readiness(), Readiness::Ready);
        assert_eq!(engine.watchdog_status().in_flight, 0);
        engine.close().expect("close sim engine");
    }

    // Part 2: Real SystemClock workload against SimDisk verifying background `sp-watchdog` never
    // false-triggers under healthy continuous I/O.
    {
        let t = Tenant::new();
        let (s0, s1) = (slot(7), slot(8));
        let (disk, state) = sim_disk(22205);
        let cfg = EngineConfig {
            dir: "data".to_owned(),
            disks: Box::new(move |_| probe(&disk, &state)),
            clock: Arc::new(SystemClock),
            slots: vec![s0, s1],
            limits: limits(),
            incarnation: 1,
            crash: SharedCrash::none(),
            reads: ReadLimits::default(),
            erase_guard: Arc::new(NoGuard),
            on_reply: None,
        };
        let engine = Engine::open_with_watchdog(
            cfg,
            WatchdogRuntimeConfig::new(Duration::from_secs(10), Duration::from_millis(5)),
        )
        .expect("open SystemClock engine");
        for i in 1..=16u64 {
            let s = if i % 2 == 0 { s0 } else { s1 };
            let _ = put(&engine, &t, s, i, 0, 10 * i as i64, i);
            assert_eq!(engine.readiness(), Readiness::Ready);
        }
        wait_until("background watchdog polls on SystemClock", || {
            engine.watchdog_polls() >= 2
        });
        assert_eq!(engine.readiness(), Readiness::Ready);
        assert!(engine.watchdog_status().overdue_ops.is_empty());
        engine.close().expect("close SystemClock engine");
    }
}

// obligation: D7.1-16 kind=production
#[test]
fn r31_pool_exhaustion_marks_node_unready_independently_of_blocked_workers_and_clears_on_return() {
    // R-31 pool exhaustion: 4 stalled groups on a node whose WAL pool has only 2 workers.
    // 2 groups block inside `wal_pool` workers, while the other 2 starve behind them in the pool
    // queue. The watchdog's deadline polling MUST still fire independently of the exhausted pool,
    // name every stalled domain, latch nothing, and clear once the disk answers.
    let t = Tenant::new();
    let slots_raw = [40u16, 41, 42, 43];
    let slots: Vec<RouteSlot> = slots_raw.iter().map(|&n| slot(n)).collect();
    let mut lim = limits();
    lim.wal_workers = 2;
    lim.meta_workers = 2;
    let timeout = Duration::from_millis(200);
    let (engine, clk, states) = open_per_slot_engine(
        22206,
        &slots_raw,
        lim,
        WatchdogRuntimeConfig::new(timeout, Duration::from_millis(5)),
    );

    // Warm up every slot.
    for (idx, &s) in slots.iter().enumerate() {
        put(
            &engine,
            &t,
            s,
            (idx + 1) as u64,
            0,
            10 * (idx + 1) as i64,
            1,
        );
    }
    assert_eq!(engine.readiness(), Readiness::Ready);

    // Hold syncs on ALL 4 slots (> wal_workers = 2).
    for &s in &slots {
        states[usize::from(s.get())].hold_syncs(true);
    }

    // Launch one append per slot simultaneously; 2 occupy both WAL workers, 2 starve in the queue.
    let mut writers = Vec::new();
    for (idx, &s) in slots.iter().enumerate() {
        let eng = engine.clone();
        let no = 100 + idx as u64;
        writers.push(thread::spawn(move || {
            eng.append(
                &ctx(),
                &t.scope(),
                &one(&t, s, no, 0, 1_000 + no as i64, no),
            )
        }));
    }

    // Wait until all 4 ops are registered in the watchdog (2 running/blocked + 2 queued/starved)
    // and both WAL workers are genuinely blocked in `sync_data`.
    wait_until("all 4 ops tracked in watchdog", || {
        engine.watchdog_status().in_flight >= 4
    });
    wait_until("both WAL pool workers blocked in sync_data", || {
        slots
            .iter()
            .filter(|s| {
                states[usize::from(s.get())].wait_blocked_syncs(1, Duration::from_millis(1))
            })
            .count()
            >= 2
    });

    // Advance the clock past `op_timeout` and prove the independent `sp-watchdog` thread polls
    // WITHOUT touching the exhausted worker pools or calling `readiness()` first!
    let polls_before = engine.watchdog_polls();
    clk.advance_to(clk.now_mono().plus(Duration::from_millis(500)));
    wait_until(
        "independent sp-watchdog thread notices pool exhaustion",
        || engine.watchdog_polls() > polls_before,
    );

    let expected_domains: Vec<DomainName> = slots.iter().copied().map(DomainName::slot).collect();
    let cached = engine.watchdog_status();
    assert_eq!(
        cached.hung_domains, expected_domains,
        "independent watchdog thread must observe all 4 stalled domains even with all 2 WAL workers blocked"
    );
    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: expected_domains,
            reason: UnreadyReason::Hung,
        }
    );
    assert!(
        engine.node_readiness().latched_domains.is_empty(),
        "R-31 pool exhaustion must never fabricate a disk latch"
    );

    // Release all 4 disks: all 4 appends complete cleanly and node readiness returns to Ready!
    for &s in &slots {
        states[usize::from(s.get())].hold_syncs(false);
    }
    for handle in writers {
        let outcome = handle.join().expect("writer thread");
        assert!(
            matches!(outcome, Outcome::Applied(_)),
            "unblocked write after R-31 stall should apply cleanly, got {outcome:?}"
        );
    }
    assert_eq!(engine.readiness(), Readiness::Ready);
    assert_eq!(engine.watchdog_status().in_flight, 0);
    assert!(engine.watchdog_status().overdue_ops.is_empty());
    engine.close().expect("close");
}

// obligation: D7.1-16 kind=production
#[test]
fn completing_an_older_overdue_op_never_flickers_cached_status_healthy_when_a_second_op_is_now_overdue()
 {
    let s0 = slot(50);
    let timeout = Duration::from_millis(500);
    // Manual watchdog mode (poll_interval == 0) isolates completion-path updates from background polling.
    let (engine, clk, _states) = open_per_slot_engine(
        22207,
        &[50],
        limits(),
        WatchdogRuntimeConfig::manual(timeout),
    );

    // op1 starts at t=0, op2 starts at t=100ms on the same domain.
    let op1 = engine.begin_external_disk_op(DomainName::slot(s0), DiskOpKind::Sync);
    clk.advance_to(clk.now_mono().plus(Duration::from_millis(100)));
    let op2 = engine.begin_external_disk_op(DomainName::slot(s0), DiskOpKind::Write);

    // Poll at t=500ms: only op1 is overdue (500ms >= 500ms); op2 is at 400ms (< 500ms).
    clk.advance_to(clk.now_mono().plus(Duration::from_millis(400)));
    let st = engine.poll_watchdog();
    assert_eq!(st.hung_domains, vec![DomainName::slot(s0)]);
    assert_eq!(st.overdue_ops.len(), 1);
    assert_eq!(st.overdue_ops[0].id, op1);

    // Advance to t=650ms (WITHOUT calling poll_watchdog yet): op2 is now 550ms >= 500ms overdue!
    clk.advance_to(clk.now_mono().plus(Duration::from_millis(150)));
    // Completing op1 MUST NOT falsely clear cached `watchdog_status()` to healthy while op2 is overdue.
    assert!(engine.complete_external_disk_op(op1));
    let cached = engine.watchdog_status();
    assert_eq!(
        cached.hung_domains,
        vec![DomainName::slot(s0)],
        "completing op1 while op2 is already overdue must not flicker cached watchdog_status to healthy"
    );
    assert_eq!(cached.overdue_ops.len(), 1);
    assert_eq!(cached.overdue_ops[0].id, op2);

    assert!(engine.complete_external_disk_op(op2));
    assert!(!engine.watchdog_status().is_hung());
    assert_eq!(engine.readiness(), Readiness::Ready);
    engine.close().expect("close");
}

// obligation: D7.1-16 kind=production
#[test]
fn simultaneous_latched_and_hung_domains_report_both_in_node_readiness_and_hung_clears_cleanly() {
    use std::path::Path;

    let t = Tenant::new();
    let (s_latch, s_hung) = (slot(51), slot(52));
    let timeout = Duration::from_millis(250);
    let (disk_l, state_l) = sim_disk(22208);
    let (disk_h, state_h) = sim_disk(22209);
    let clk = clock();
    let cfg = EngineConfig {
        dir: "data".to_owned(),
        disks: Box::new({
            let (dl, sl, dh, sh) = (
                disk_l.clone(),
                state_l.clone(),
                disk_h.clone(),
                state_h.clone(),
            );
            move |s: RouteSlot| {
                if s == s_latch {
                    probe(&dl, &sl)
                } else {
                    probe(&dh, &sh)
                }
            }
        }),
        clock: clk.clone(),
        slots: vec![s_latch, s_hung],
        limits: limits(),
        incarnation: 1,
        crash: SharedCrash::none(),
        reads: ReadLimits::default(),
        erase_guard: Arc::new(NoGuard),
        on_reply: None,
    };
    let engine = Engine::open_with_watchdog(cfg, WatchdogRuntimeConfig::manual(timeout))
        .expect("open engine");
    put(&engine, &t, s_latch, 1, 0, 10, 1);
    put(&engine, &t, s_hung, 2, 0, 20, 2);
    assert_eq!(engine.readiness(), Readiness::Ready);

    // 1. Permanently latch `s_latch` via WAL sync error.
    let seg = format!("data/g{:02}/wal/seg-00000000000000000000", s_latch.get());
    disk_l
        .with(|d| d.fail_next_sync_data(Path::new(&seg)))
        .expect("arm sync failure");
    let failed = engine.append(&ctx(), &t.scope(), &one(&t, s_latch, 3, 0, 30, 3));
    assert!(
        !matches!(failed, Outcome::Applied(_)),
        "failed sync must not ACK, got {failed:?}"
    );
    assert_eq!(
        engine.readiness(),
        Readiness::Unready {
            domains: vec![DomainName::slot(s_latch)],
            reason: UnreadyReason::Latched,
        }
    );

    // 2. Simultaneously stall `s_hung` past watchdog bound.
    state_h.hold_syncs(true);
    let eng_h = engine.clone();
    let writer =
        thread::spawn(move || eng_h.append(&ctx(), &t.scope(), &one(&t, s_hung, 4, 0, 40, 4)));
    assert!(state_h.wait_blocked_syncs(1, WAIT));
    clk.advance_to(clk.now_mono().plus(Duration::from_secs(1)));

    // Primary summary prioritizes Latched, while NodeReadiness exposes BOTH latched and hung domains!
    let nr = engine.node_readiness();
    assert_eq!(
        nr.summary,
        Readiness::Unready {
            domains: vec![DomainName::slot(s_latch)],
            reason: UnreadyReason::Latched,
        }
    );
    assert_eq!(nr.latched_domains, vec![DomainName::slot(s_latch)]);
    assert_eq!(nr.hung_domains, vec![DomainName::slot(s_hung)]);

    // 3. Unhang `s_hung`: its op finishes without latching, hung_domains clears, s_latch stays latched.
    state_h.hold_syncs(false);
    let r4 = applied(writer.join().expect("hung writer"));
    assert!(r4.cursor.index > 0);
    let nr_after = engine.node_readiness();
    assert!(nr_after.hung_domains.is_empty());
    assert_eq!(nr_after.latched_domains, vec![DomainName::slot(s_latch)]);
    // Healthy `s_hung` still serves new appends under R-27.
    let _ = put(&engine, &t, s_hung, 5, 0, 50, 5);
    // Closing an engine with a latched slot returns Err(Latched) per R-14 / D7.1-8.
    let close_res = engine.close();
    assert!(
        close_res.is_err_and(|f| f.latched()),
        "closing an engine with a latched slot should surface Latched"
    );
}
