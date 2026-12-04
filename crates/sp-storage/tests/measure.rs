//! The early real-disk measurement of the ACK path (Task 1.6): syncs per ACK and append-to-ACK latency at an open-loop
//! load of 2,000 mixed records per second (batches of 40 records: 30 metric samples and 10 log lines) over the 64
//! groups of a single host. Ignored by default; run on a real file system with
//! `SP_MEASURE_DIR=<dir on the disk> cargo test -p sp-storage --release --test measure -- --ignored --nocapture`.
//! It prints a table and asserts nothing about the numbers: the budget is judged by whoever reads them.

#![cfg(target_os = "linux")]

mod group_support;

use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use group_support::*;
use sp_durablefs::LinuxDisk;
use sp_model::{Ctx, Outcome};
use sp_storage::engine::{Engine, EngineConfig, Limits, SystemClock};
use sp_storage::sim_suite::{Probe, ProbeState};
use sp_storage::store::SharedCrash;

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    let at = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[at]
}

fn run(slots: u16, seconds: u64, batches_per_second: u64) {
    let root = std::env::var("SP_MEASURE_DIR")
        .expect("SP_MEASURE_DIR names a directory on the disk to measure");
    let root = format!("{root}/m{slots}-{}", std::process::id());
    let state = ProbeState::new();
    let disk_root = root.clone();
    let disk_state = state.clone();
    let engine = Engine::open(EngineConfig {
        dir: "data".to_owned(),
        disks: Box::new(move |_| {
            Probe::new(
                LinuxDisk::new(&disk_root).expect("a disk"),
                disk_state.clone(),
            )
        }),
        clock: Arc::new(SystemClock),
        slots: (0..slots).map(slot).collect(),
        limits: Limits::default(),
        incarnation: 1,
        crash: SharedCrash::none(),
        reads: sp_storage::scan::ReadLimits::default(),
        erase_guard: Arc::new(sp_storage::erase_guard::NoGuard),
        on_reply: None,
    })
    .expect("open");
    let t = Tenant::new();
    let latencies = Arc::new(Mutex::new(Vec::new()));
    // warm: one batch per group
    for s in 0..slots {
        let b = one(&t, slot(s), 1_000_000, 0, 1, 1);
        assert!(matches!(
            engine.append(&Ctx::background(), &t.scope(), &b),
            Outcome::Applied(_)
        ));
    }
    state.reset();
    let total = seconds * batches_per_second;
    let tick = Duration::from_nanos(1_000_000_000 / batches_per_second);
    let start = Instant::now();
    let mut handles = Vec::new();
    for n in 0..total {
        let due = start + tick * n as u32;
        if let Some(wait) = due.checked_duration_since(Instant::now()) {
            thread::sleep(wait);
        }
        let engine = engine.clone();
        let latencies = latencies.clone();
        let s = slot((n % u64::from(slots)) as u16);
        handles.push(thread::spawn(move || {
            let t = Tenant::new();
            let mut records = Vec::new();
            for i in 0..30usize {
                records.push(metric(
                    &t,
                    s,
                    i % 10,
                    (n * 40 + i as u64) as i64,
                    sp_model::Value::Count(n),
                    RETAIN,
                ));
            }
            for i in 0..10usize {
                records.push(log_record(
                    &t,
                    s,
                    i % 4,
                    (n * 40 + 30 + i as u64) as i64,
                    &[b'x'; 200],
                ));
            }
            let b = batch(&t, s, n, n, records);
            let at = Instant::now();
            let outcome = engine.append(&Ctx::background(), &t.scope(), &b);
            let took = at.elapsed();
            assert!(matches!(outcome, Outcome::Applied(_)), "{outcome:?}");
            latencies.lock().expect("latencies").push(took);
        }));
    }
    for handle in handles {
        handle.join().expect("an append");
    }
    let elapsed = start.elapsed();
    let mut all = latencies.lock().expect("latencies").clone();
    all.sort_unstable();
    let meta = state.syncs_of("meta.redb");
    let all_syncs = state.syncs();
    let acks = all.len() as f64;
    eprintln!(
        "| groups | batches | records/s | syncs/ACK (WAL) | syncs/ACK (metadata) | p50 | p95 | p99 | max |"
    );
    eprintln!(
        "| {slots} | {} | {:.0} | {:.2} | {:.2} | {:?} | {:?} | {:?} | {:?} |",
        all.len(),
        all.len() as f64 * 40.0 / elapsed.as_secs_f64(),
        (all_syncs - meta) as f64 / acks,
        meta as f64 / acks,
        percentile(&all, 0.50),
        percentile(&all, 0.95),
        percentile(&all, 0.99),
        all[all.len() - 1],
    );
    engine.close().expect("close");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
#[ignore = "a measurement on a real disk: set SP_MEASURE_DIR and pass --ignored"]
fn the_ack_path_at_two_thousand_mixed_records_per_second() {
    // 50 batches of 40 records per second over the 64 groups, then over 4 groups (more cohorts shared)
    run(64, 30, 50);
    run(4, 30, 50);
}
