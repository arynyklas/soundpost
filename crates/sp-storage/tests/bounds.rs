//! The production engine's queues are bounded, one metadata commit serves a whole apply cohort, and the metadata worker
//! of each write domain runs in its own order beside the others on a bounded pool (Task 1.6).

mod group_support;

use std::thread;
use std::time::{Duration, Instant};

use group_support::*;
use sp_model::{Code, Ctx, Outcome};

const WAIT: Duration = Duration::from_secs(20);

/// Waits until `n` operations are in flight in the engine.
fn wait_in_flight(engine: &E, n: usize) {
    let deadline = Instant::now() + WAIT;
    while engine.in_flight() < n {
        assert!(
            Instant::now() < deadline,
            "only {} operations are in flight",
            engine.in_flight()
        );
        thread::sleep(Duration::from_millis(2));
    }
}

// obligation: O109-5
#[test]
fn an_append_beyond_the_operations_in_flight_bound_is_refused_with_a_retryable_refusal_and_nothing_is_appended()
 {
    let rig = Rig::new(31);
    let t = Tenant::new();
    let s = slot(40);
    let mut bounded = limits();
    bounded.max_ops = 2;
    let engine = rig.open(&[40], bounded, 1);
    // two operations are in flight: their syncs are held
    rig.state.hold_syncs(true);
    let mut writers = Vec::new();
    for no in 1..=2u64 {
        let engine = engine.clone();
        writers.push(thread::spawn(move || {
            let t = Tenant::new();
            engine.append(
                &Ctx::background(),
                &t.scope(),
                &one(&t, slot(40), no, 0, 10 + no as i64, no),
            )
        }));
    }
    wait_in_flight(&engine, 2);
    // the third is refused at once, without waiting, and nothing of it reaches the log
    let third = one(&t, s, 3, 1, 13, 3);
    match engine.append(&ctx(), &t.scope(), &third) {
        Outcome::NotCommitted(fault) => {
            assert!(fault.retryable());
            assert_eq!(fault.code(), Code::Unavailable);
        }
        other => panic!("an append beyond the bound was queued: {other:?}"),
    }
    rig.state.hold_syncs(false);
    for writer in writers {
        applied(writer.join().expect("a writer"));
    }
    assert_eq!(
        engine
            .lookup_receipt(&ctx(), &t.scope(), &request(&t, &third))
            .expect_err("nothing was appended")
            .code(),
        Code::NotFound
    );
    // room again: the retry is admitted
    assert_eq!(
        applied(engine.append(&ctx(), &t.scope(), &third))
            .cursor
            .index,
        3
    );
    engine.close().expect("close");
}

// obligation: O81-1
#[test]
fn an_ack_costs_one_group_commit_and_one_metadata_commit_and_a_burst_shares_them() {
    let rig = Rig::new(32);
    let t = Tenant::new();
    let s = slot(41);
    let engine = rig.open(&[41], limits(), 1);
    // a lone append, once the engine is warm: the WAL's frames and its frontier, the metadata's pages and its selector
    applied(engine.append(&ctx(), &t.scope(), &one(&t, s, 1, 0, 10, 1)));
    rig.state.reset();
    applied(engine.append(&ctx(), &t.scope(), &one(&t, s, 2, 1, 11, 2)));
    let meta = rig.state.syncs_of("meta.redb");
    let wal = rig.state.syncs() - meta;
    eprintln!("syncs of a lone ACK: {wal} of the WAL, {meta} of the metadata");
    assert_eq!(
        wal, 2,
        "one group commit of the WAL: the frames, then the frontier"
    );
    assert_eq!(
        meta, 2,
        "one metadata commit: the pages and the slot, then the selector"
    );

    // a burst of eight, queued behind a held sync: they share group commits and apply cohorts
    rig.state.reset();
    rig.state.hold_syncs(true);
    let mut writers = Vec::new();
    for no in 10..18u64 {
        let engine = engine.clone();
        writers.push(thread::spawn(move || {
            let t = Tenant::new();
            engine.append(
                &Ctx::background(),
                &t.scope(),
                &one(&t, slot(41), no, (no % 8) as usize, 100 + no as i64, no),
            )
        }));
    }
    wait_in_flight(&engine, 8);
    thread::sleep(Duration::from_millis(100));
    rig.state.hold_syncs(false);
    for writer in writers {
        applied(writer.join().expect("a writer"));
    }
    let meta = rig.state.syncs_of("meta.redb");
    let wal = rig.state.syncs() - meta;
    eprintln!("syncs of a burst of 8 ACKs: {wal} of the WAL, {meta} of the metadata");
    assert!(
        wal <= 4,
        "eight entries took {wal} WAL syncs: more than two group commits"
    );
    assert_eq!(meta % 2, 0, "a metadata commit is two syncs");
    assert!(
        meta / 2 <= 3,
        "eight entries took {} metadata commits: not one per apply cohort",
        meta / 2
    );
    engine.close().expect("close");
}

// obligation: I-meta-12
#[test]
fn each_write_domain_has_its_own_ordered_metadata_worker_on_a_bounded_pool_beside_one_wal_worker() {
    let rig = Rig::new(33);
    let slots: Vec<u16> = (0..8).map(|n| n * 8).collect();
    let mut small = limits();
    // one WAL thread, one metadata thread and one loop for eight write domains
    small.wal_workers = 1;
    small.meta_workers = 1;
    small.loops = 1;
    let engine = rig.open(&slots, small, 1);
    let mut workers = Vec::new();
    for s in slots {
        let engine = engine.clone();
        workers.push(thread::spawn(move || {
            let t = Tenant::new();
            let mut cursors = Vec::new();
            for no in 1..=10u64 {
                let receipt = applied(engine.append(
                    &Ctx::background(),
                    &t.scope(),
                    &one(&t, slot(s), no, (no % 4) as usize, 1000 + no as i64, no),
                ));
                cursors.push(receipt.cursor.index);
            }
            cursors
        }));
    }
    for worker in workers {
        // the metadata worker of a domain applies in the order the WAL certified: cursor n for the n-th append
        assert_eq!(
            worker.join().expect("a domain"),
            (1..=10).collect::<Vec<u64>>()
        );
    }
    engine.close().expect("close");
}

// obligation: I-mut-10
#[test]
fn an_append_behind_a_sync_that_never_returns_ends_ambiguous_when_its_own_context_ends() {
    // the wait of an append is bounded by its caller's context, so a WAL that never answers (a hung disk, ruling R-31)
    // does not hold the caller beyond its deadline or its cancellation: the mutants of the WAL core that make it drop
    // every completion, or never start a group commit, make the tests of the engine wait for good, and this is the
    // production bound of that wait
    let rig = Rig::new(34);
    let engine = rig.open(&[43], limits(), 1);
    rig.state.hold_syncs(true);
    let ctx = Ctx::background();
    let writer = {
        let (engine, ctx) = (engine.clone(), ctx.clone());
        thread::spawn(move || {
            let t = Tenant::new();
            engine.append(&ctx, &t.scope(), &one(&t, slot(43), 1, 0, 10, 1))
        })
    };
    wait_in_flight(&engine, 1);
    thread::sleep(Duration::from_millis(100));
    ctx.cancel();
    let outcome = writer.join().expect("a writer");
    assert!(matches!(outcome, Outcome::Ambiguous(_)), "{outcome:?}");
    assert_eq!(outcome.fault().expect("a fault").code(), Code::Cancelled);
    rig.state.hold_syncs(false);
    engine.close().expect("close");
}
