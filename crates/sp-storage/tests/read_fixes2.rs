//! Fix round 2 of Task 1.7 (re-review of 1edce15): the organization's epoch lives in a key space of its own, no read hands
//! out progress or data that did not pass the one delivery path, a feed's progress is made of what its scope may read
//! only, idle pins and staging are reaped without a new request, restaged rows are not repeated and the file handles of
//! the WAL are counted as open handles.

mod group_support;
mod read_support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use group_support::*;
use read_support::*;
use sp_model::{Code, Cursor, Outcome, Signal, Value};
use sp_sim::Clock;
use sp_storage::deny::{DeletePredicate, DenyCursor};
use sp_storage::engine::Limits;
use sp_storage::live::SubscribeRequest;
use sp_storage::scan::{ReadLimits, ReadSite};
use sp_storage::store::MAX_OPEN_HANDLES;

fn reads(f: impl FnOnce(&mut ReadLimits)) -> ReadLimits {
    let mut r = ReadLimits::default();
    f(&mut r);
    r
}

fn later(rig: &Rig, by: Duration) {
    rig.clock.advance_to(rig.clock.now_mono().plus(by));
}

fn committed(outcome: Outcome<DenyCursor>) -> DenyCursor {
    match outcome {
        Outcome::Applied(cursor) => cursor,
        other => panic!("the deny was answered {other:?}"),
    }
}

fn retire(t: &Tenant) -> DeletePredicate {
    DeletePredicate::Project { project: t.project }
}

fn middle(t: &Tenant) -> DeletePredicate {
    DeletePredicate::Range {
        project: t.project,
        signal: Signal::Metric,
        start_ns: 20,
        end_ns: 50,
    }
}

/// The tenant of another project of the same organization.
fn neighbour(t: &Tenant) -> Tenant {
    Tenant {
        project: id(9),
        ..*t
    }
}

fn from_start(t: &Tenant, s: sp_model::RouteSlot) -> SubscribeRequest {
    SubscribeRequest {
        projects: vec![t.project],
        signal: Signal::Metric,
        selectors: Vec::new(),
        after: vec![Cursor {
            group: E::group_of(s),
            index: 0,
        }],
    }
}

fn at_tail(t: &Tenant) -> SubscribeRequest {
    SubscribeRequest {
        projects: vec![t.project],
        signal: Signal::Metric,
        selectors: Vec::new(),
        after: Vec::new(),
    }
}

/// One commit of `n` records (series 0 to n-1 of the slot at `time_ns`), values `base + i`.
fn commit_of(
    engine: &E,
    t: &Tenant,
    s: sp_model::RouteSlot,
    no: u64,
    n: usize,
    time_ns: i64,
    base: u64,
) {
    let records = (0..n)
        .map(|i| metric(t, s, i, time_ns, Value::Count(base + i as u64), RETAIN))
        .collect();
    applied(engine.append(&ctx(), &t.scope(), &batch(t, s, no, base, records)));
}

// obligation: D12-3, D4-6
#[test]
fn a_project_with_the_id_of_its_organization_stays_retired_across_a_reopen() {
    let rig = Rig::new(101);
    let t = Tenant::new();
    // a project whose identifier equals the identifier of its organization
    let p = Tenant {
        project: t.org,
        ..t
    };
    let s = slot(30);
    let engine = rig.open(&[30], limits(), 1);
    put(&engine, &p, s, 1, 0, 10, 1);
    committed(engine.deny(&ctx(), &admin(&p, 5), &[retire(&p)]));
    let refused = |engine: &E, scope: &sp_auth::Scope, request| {
        engine.scan(&ctx(), scope, request).err().map(|f| f.code())
    };
    assert_eq!(
        refused(&engine, &p.scope_at(5), everything(&p)),
        Some(Code::Forbidden),
        "the retirement was not in effect before the reopen"
    );
    engine.close().expect("close");
    let engine = rig.open(&[30], limits(), 2);
    assert_eq!(
        refused(&engine, &p.scope_at(5), everything(&p)),
        Some(Code::Forbidden),
        "a retired project whose id is its organization's was readable after a reopen"
    );
    // and the organization's epoch survived on its own: an older scope of the organization is refused on any project
    let other = neighbour(&t);
    let older = scope_over(&other, &[other.project], 4);
    assert_eq!(
        refused(&engine, &older, everything(&other)),
        Some(Code::Forbidden),
        "the epoch of the organization went back after a reopen"
    );
    engine.close().ok();
}

// obligation: I-meta-17, D4-6, C05-1
#[test]
fn the_watermark_accessor_is_judged_at_every_call() {
    let rig = Rig::new(102);
    let t = Tenant::new();
    let engine = open_reads(&rig, &[30, 31], reads(|r| r.page_rows = 2), 1);
    for (no, (s, time)) in [(30, 10), (31, 20), (30, 30)].into_iter().enumerate() {
        put(&engine, &t, slot(s), no as u64 + 1, 0, time, no as u64 + 1);
    }
    let mut scan = engine
        .scan(&ctx(), &t.scope_at(2), everything(&t))
        .expect("scan");
    assert_eq!(
        scan.watermarks().expect("before the deny").len(),
        2,
        "one watermark for each group"
    );
    committed(engine.deny(&ctx(), &admin(&t, 2), &[retire(&t)]));
    assert_eq!(
        scan.watermarks()
            .expect_err("the progress of a retired project was handed out")
            .code(),
        Code::Forbidden
    );
    assert_eq!(
        scan.next_page(&ctx())
            .expect_err("a retired project")
            .code(),
        Code::Forbidden
    );
    assert_eq!(
        scan.watermarks()
            .expect_err("the progress of a failed scan was handed out")
            .code(),
        Code::Forbidden
    );
    engine.close().ok();
}

// obligation: C05-3, O99-1
#[test]
fn a_feed_exports_no_progress_of_traffic_its_scope_may_not_read() {
    // the progress after a visible commit is that commit, not the tail of the group the other traffic moved
    let rig = Rig::new(103);
    let (t, s) = (Tenant::new(), slot(30));
    let q = neighbour(&t);
    let engine = open_reads(&rig, &[30], ReadLimits::default(), 1);
    put(&engine, &t, s, 1, 0, 10, 1);
    for no in 2..=3u64 {
        put(&engine, &q, s, no, 0, 10 * no as i64, no);
    }
    let mut feed = engine
        .subscribe(&ctx(), &t.scope(), from_start(&t, s))
        .expect("feed");
    match poll(&mut feed, &rig) {
        Polled::Rows(d) => {
            assert_eq!(values_of(&d.rows), [1]);
            assert_eq!(
                d.through,
                Cursor {
                    group: E::group_of(s),
                    index: 1
                },
                "the cut of the group leaked through `through`"
            );
            assert_eq!(d.progress.tail, 1, "the tail of the group leaked");
            assert_eq!(d.progress.lag_commits, 0);
        }
        other => panic!("expected the row, got {other:?}"),
    }
    assert!(matches!(poll(&mut feed, &rig), Polled::Idle));
    engine.close().ok();
}

// obligation: C05-3, O99-1
#[test]
fn unrelated_commits_are_no_lag_and_make_no_gap() {
    let (t, s) = (Tenant::new(), slot(30));
    let q = neighbour(&t);
    // unrelated commits are not a lag: they cannot make rows the scope may read skipped
    let rig = Rig::new(104);
    let engine = open_reads(&rig, &[30], reads(|r| r.lag_commits = 2), 1);
    put(&engine, &t, s, 1, 0, 10, 1);
    for no in 2..=6u64 {
        put(&engine, &q, s, no, 0, 10 * no as i64, no);
    }
    let mut feed = engine
        .subscribe(&ctx(), &t.scope(), from_start(&t, s))
        .expect("feed");
    match poll(&mut feed, &rig) {
        Polled::Rows(d) => assert_eq!(values_of(&d.rows), [1]),
        other => panic!("five commits of another project made a gap: {other:?}"),
    }
    engine.close().ok();
}

// obligation: C05-3, O99-1
#[test]
fn the_age_of_unrelated_traffic_is_no_lag_age() {
    let (t, s) = (Tenant::new(), slot(30));
    let q = neighbour(&t);
    let rig = Rig::new(105);
    let engine = open_reads(
        &rig,
        &[30],
        reads(|r| r.lag_age = Duration::from_secs(10)),
        1,
    );
    put(&engine, &t, s, 1, 0, 10, 1);
    let mut feed = engine
        .subscribe(&ctx(), &t.scope(), at_tail(&t))
        .expect("feed");
    put(&engine, &q, s, 2, 0, 20, 2);
    later(&rig, Duration::from_secs(19));
    put(&engine, &t, s, 3, 0, 30, 7);
    later(&rig, Duration::from_secs(1));
    match poll(&mut feed, &rig) {
        Polled::Rows(d) => assert_eq!(values_of(&d.rows), [7]),
        other => panic!("the age of unrelated traffic skipped a fresh row: {other:?}"),
    }
    engine.close().ok();
}

// obligation: C05-3, D12-3
#[test]
fn a_commit_a_deny_hides_is_no_progress() {
    let (t, s) = (Tenant::new(), slot(30));
    // a commit whose rows a range deny hides is no progress either
    let rig = Rig::new(106);
    let engine = open_reads(&rig, &[30], ReadLimits::default(), 1);
    put(&engine, &t, s, 1, 0, 10, 1);
    put(&engine, &t, s, 2, 0, 30, 2);
    committed(engine.deny(&ctx(), &admin(&t, 2), &[middle(&t)]));
    let mut feed = engine
        .subscribe(&ctx(), &t.scope_at(2), from_start(&t, s))
        .expect("feed");
    match poll(&mut feed, &rig) {
        Polled::Rows(d) => {
            assert_eq!(values_of(&d.rows), [1]);
            assert_eq!(
                d.through.index, 1,
                "a commit a deny hides was passed in the progress"
            );
            assert_eq!(d.progress.tail, 1, "a denied commit is the tail");
        }
        other => panic!("expected the row, got {other:?}"),
    }
    engine.close().ok();
}

// obligation: C05-3, O99-1
#[test]
fn a_gap_is_not_lost_when_its_delivery_fails_and_is_retried() {
    let rig = Rig::new(107);
    let (t, s) = (Tenant::new(), slot(30));
    let engine = open_reads(&rig, &[30], reads(|r| r.lag_commits = 2), 1);
    for no in 1..=5u64 {
        put(&engine, &t, s, no, 0, 10 * no as i64, no);
    }
    let mut feed = engine
        .subscribe(&ctx(), &t.scope(), from_start(&t, s))
        .expect("feed");
    // a deny is published every time the handoff has checked, until it gives up (a retryable refusal)
    let fired = Arc::new(AtomicUsize::new(0));
    engine.set_read_hook(Some(Arc::new({
        let (engine, fired) = (engine.clone(), fired.clone());
        move |at| {
            if matches!(at, ReadSite::FeedAfterCheck { .. }) {
                let k = fired.fetch_add(1, Ordering::SeqCst);
                if k < 8 {
                    committed(engine.deny(
                        &ctx(),
                        &admin(&t, 1),
                        &[DeletePredicate::Range {
                            project: t.project,
                            signal: Signal::Metric,
                            start_ns: 1000 + k as i64,
                            end_ns: 1001 + k as i64,
                        }],
                    ));
                }
            }
        }
    })));
    match poll(&mut feed, &rig) {
        Polled::Stale(fault) => assert!(fault.retryable(), "{fault:?}"),
        other => panic!("expected the retryable freshness fault, got {other:?}"),
    }
    engine.set_read_hook(None);
    match poll(&mut feed, &rig) {
        Polled::Gap(gap) => assert_eq!((gap.from, gap.to), (1, 5)),
        other => panic!("the gap was lost with the failed delivery: {other:?}"),
    }
    engine.close().ok();
}

// obligation: O109-9
#[test]
fn idle_pins_and_idle_feed_staging_are_reaped_without_a_new_request() {
    let rig = Rig::new(108);
    let (t, s) = (Tenant::new(), slot(30));
    let engine = open_reads(
        &rig,
        &[30],
        reads(|r| {
            r.page_rows = 2;
            r.pin_max_age = Duration::from_secs(10);
        }),
        1,
    );
    put(&engine, &t, s, 1, 0, 10, 1);
    let mut scan = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("scan");
    assert!(scan.is_pinned());
    assert_eq!(engine.open_pins(), 1);
    later(&rig, Duration::from_secs(11));
    // nothing else asks for a slot: the pin goes back when its age is past the budget, whoever holds it
    wait_until("the idle pin to be reaped", || !scan.is_pinned());
    assert_eq!(engine.open_pins(), 0);
    assert_eq!(
        scan.next_page(&ctx()).expect_err("expired").code(),
        Code::Stale
    );
    drop(scan);

    // the rows a feed staged and sits on hold a pin of the view too
    commit_of(&engine, &t, s, 2, 5, 100, 10);
    let mut feed = engine
        .subscribe(&ctx(), &t.scope(), from_start(&t, s))
        .expect("feed");
    match poll(&mut feed, &rig) {
        Polled::Rows(d) => assert_eq!(d.rows.len(), 2),
        other => panic!("expected rows, got {other:?}"),
    }
    assert_eq!(engine.open_pins(), 1, "a feed's staged rows hold no pin");
    later(&rig, Duration::from_secs(11));
    wait_until("the idle staging to be reaped", || engine.open_pins() == 0);
    engine.close().ok();
}

// obligation: C05-3, O99-1
#[test]
fn rows_staged_again_after_the_staging_expired_are_not_repeated() {
    let rig = Rig::new(109);
    let (t, s) = (Tenant::new(), slot(30));
    let engine = open_reads(
        &rig,
        &[30],
        reads(|r| {
            r.page_rows = 3;
            r.pin_max_age = Duration::from_secs(10);
        }),
        1,
    );
    commit_of(&engine, &t, s, 1, 5, 100, 10);
    let mut feed = engine
        .subscribe(&ctx(), &t.scope(), from_start(&t, s))
        .expect("feed");
    match poll(&mut feed, &rig) {
        Polled::Rows(d) => assert_eq!(values_of(&d.rows), [10, 11, 12]),
        other => panic!("expected rows, got {other:?}"),
    }
    // the staging is past the pin's age while the commit is split across pages
    later(&rig, Duration::from_secs(11));
    match poll(&mut feed, &rig) {
        Polled::Rows(d) => assert_eq!(
            values_of(&d.rows),
            [13, 14],
            "rows already delivered came again"
        ),
        other => panic!("expected the rest of the commit, got {other:?}"),
    }
    assert!(matches!(poll(&mut feed, &rig), Polled::Idle));
    engine.close().ok();
}

// obligation: O109-9
#[test]
fn the_open_file_handles_of_the_wal_are_counted_not_the_entries_of_a_cache() {
    let rig = Rig::new(110);
    let (t, s) = (Tenant::new(), slot(30));
    let small = Limits {
        segment_bytes: 16 * 512,
        read_workers: 24,
        max_reads: 64,
        ..limits()
    };
    let engine = rig.open(&[30], small, 1);
    let body = vec![7u8; 3000];
    for no in 1..=60u64 {
        let rec = log_record(&t, s, 0, no as i64, &body);
        applied(engine.append(&ctx(), &t.scope(), &batch(&t, s, no, no, vec![rec])));
    }
    // twenty readers at once, each of a frame of a segment of its own, all held inside their positional read
    rig.state.hold_reads(true);
    let readers: Vec<_> = (0..20i64)
        .map(|k| {
            let (engine, scope) = (engine.clone(), t.scope());
            let time = 3 * k + 2;
            let request = request_of(vec![t.project], Signal::Log, time, time + 1);
            thread::spawn(move || {
                let mut scan = engine.scan(&ctx(), &scope, request)?;
                scan.next_page(&ctx())
                    .map(|page| page.map_or(0, |p| p.len()))
            })
        })
        .collect();
    assert!(
        rig.state.wait_blocked_reads(MAX_OPEN_HANDLES, WAIT),
        "no reader got to its read"
    );
    thread::sleep(Duration::from_millis(300));
    let (open, peak) = (rig.state.open_readers(), rig.state.peak_readers());
    rig.state.hold_reads(false);
    for reader in readers {
        match reader.join().expect("a reader") {
            Ok(_) => {}
            Err(fault) => assert!(
                fault.retryable(),
                "a refused reader is told to come back: {fault:?}"
            ),
        }
    }
    assert!(
        open <= MAX_OPEN_HANDLES && peak <= MAX_OPEN_HANDLES,
        "{open} handles open, {peak} at the most, with {MAX_OPEN_HANDLES} allowed"
    );
    engine.drain_file_handles(&ctx(), s).expect("drained");
    assert_eq!(rig.state.open_readers(), 0, "a handle outlived the drain");
    engine.close().ok();
}
