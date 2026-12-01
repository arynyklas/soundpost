//! Fix round 1 of Task 1.7 (review of 175794a): every read path goes through the deny and scope handoff, the check and the
//! handoff are one step under one publication snapshot, the policy epoch never moves backwards, a scope sees the progress
//! of what it may read only, pins and leases are bounded, slot waits honour their deadline, and a revoked feed ends.

mod group_support;
mod read_support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use group_support::*;
use read_support::*;
use sp_model::{Code, Ctx, Cursor, Outcome, RouteSlot, Signal, Value};
use sp_sim::Clock;
use sp_storage::deny::{DeletePredicate, DenyCursor};
use sp_storage::live::SubscribeRequest;
use sp_storage::scan::{ReadLimits, ReadSite};
use sp_storage::slots::SlotPool;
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

fn middle(t: &Tenant) -> DeletePredicate {
    DeletePredicate::Range {
        project: t.project,
        signal: Signal::Metric,
        start_ns: 20,
        end_ns: 50,
    }
}

fn retire(t: &Tenant) -> DeletePredicate {
    DeletePredicate::Project { project: t.project }
}

/// Six rows (times 10 to 60, values 1 to 6) alternating between groups 30 and 31.
fn six(seed: u64, page_rows: usize) -> (Rig, Tenant, Arc<E>) {
    let rig = Rig::new(seed);
    let t = Tenant::new();
    let engine = open_reads(&rig, &[30, 31], reads(|r| r.page_rows = page_rows), 1);
    for (no, (s, time)) in [(30, 10), (31, 20), (30, 30), (31, 40), (30, 50), (31, 60)]
        .into_iter()
        .enumerate()
    {
        put(&engine, &t, slot(s), no as u64 + 1, 0, time, no as u64 + 1);
    }
    (rig, t, engine)
}

fn from_start(t: &Tenant, slots: &[RouteSlot]) -> SubscribeRequest {
    SubscribeRequest {
        projects: vec![t.project],
        signal: Signal::Metric,
        selectors: Vec::new(),
        after: slots
            .iter()
            .map(|s| Cursor {
                group: E::group_of(*s),
                index: 0,
            })
            .collect(),
    }
}

// obligation: D12-3, C05-1
#[test]
fn the_legacy_read_handle_is_fenced_like_a_scan() {
    let rig = Rig::new(80);
    let t = Tenant::new();
    let s = slot(30);
    let engine = rig.open(&[30], limits(), 1);
    put(&engine, &t, s, 1, 0, 30, 1);
    let cursor = put(&engine, &t, s, 2, 0, 60, 2);
    let key = series_key(&t, s, 0);
    let held = engine
        .read_at_least(&ctx(), &t.scope_at(2), cursor)
        .expect("a handle");
    assert_eq!(
        held.records(t.project, Signal::Metric, &key)
            .expect("rows")
            .len(),
        2
    );
    // a range deny hides its rows from a handle that was opened before it
    committed(engine.deny(&ctx(), &admin(&t, 2), &[middle(&t)]));
    let rows = held.records(t.project, Signal::Metric, &key).expect("rows");
    assert_eq!(
        rows.iter().map(|r| r.record.time_ns).collect::<Vec<_>>(),
        [60]
    );
    // a scope of an older policy epoch is refused once the organization's epoch moved (the project is still readable)
    let old = engine
        .read_at_least(&ctx(), &t.scope_at(1), cursor)
        .and_then(|h| h.records(t.project, Signal::Metric, &key).map(|_| ()));
    assert_eq!(old.expect_err("refused").code(), Code::Forbidden);
    // a retired project is a typed fault, for the held handle and for a new one
    committed(engine.deny(&ctx(), &admin(&t, 2), &[retire(&t)]));
    let fault = held
        .records(t.project, Signal::Metric, &key)
        .expect_err("a retired project was read");
    assert_eq!(fault.code(), Code::Forbidden);
    let fresh = engine
        .read_at_least(&ctx(), &t.scope_at(2), cursor)
        .and_then(|h| h.records(t.project, Signal::Metric, &key).map(|_| ()));
    assert_eq!(fresh.expect_err("refused").code(), Code::Forbidden);
    engine.close().ok();
}

/// Runs `reader` on a thread that stops at `site` until the test releases it, runs `during` meanwhile.
fn stopped_at<R: Send + 'static>(
    engine: &Arc<E>,
    site: ReadSite,
    reader: impl FnOnce() -> R + Send + 'static,
    during: impl FnOnce(),
) -> R {
    let (reached, release) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    engine.set_read_hook(Some(Arc::new({
        let (reached, release) = (reached.clone(), release.clone());
        move |at| {
            if at == site {
                reached.store(true, Ordering::SeqCst);
                wait_until("the release", || release.load(Ordering::SeqCst));
            }
        }
    })));
    let thread = thread::spawn(reader);
    wait_until("the reader to reach its check", || {
        reached.load(Ordering::SeqCst)
    });
    during();
    release.store(true, Ordering::SeqCst);
    let out = thread.join().expect("the reader");
    engine.set_read_hook(None);
    out
}

// obligation: D12-3, I-meta-17
#[test]
fn a_deny_published_after_the_check_and_before_the_handoff_is_not_missed() {
    // a scan: the page is filtered against the epoch it saw, then the epoch moves, then the page is handed over
    let (_rig, t, engine) = six(81, 2);
    let mut scan = engine
        .scan(&ctx(), &t.scope_at(2), everything(&t))
        .expect("scan");
    let id = scan.id();
    let values = stopped_at(
        &engine,
        ReadSite::ScanAfterCheck { scan: id },
        move || {
            let page = scan.next_page(&ctx()).expect("a page").expect("rows");
            rows_of(&page).iter().map(|r| r.value).collect::<Vec<_>>()
        },
        || {
            committed(engine.deny(&ctx(), &admin(&t, 2), &[middle(&t)]));
        },
    );
    assert_eq!(
        values,
        [1],
        "a denied row was handed over after the deny was published"
    );
    engine.close().ok();

    // a feed
    let (rig, t, engine) = six(82, 2);
    let mut feed = engine
        .subscribe(
            &ctx(),
            &t.scope_at(2),
            from_start(&t, &[slot(30), slot(31)]),
        )
        .expect("feed");
    let feed_id = feed.id();
    let rig = Arc::new(rig);
    let values = stopped_at(
        &engine,
        ReadSite::FeedAfterCheck { feed: feed_id },
        {
            let rig = rig.clone();
            move || match poll(&mut feed, &rig) {
                Polled::Rows(d) => d.rows.iter().map(|r| r.value).collect::<Vec<_>>(),
                other => panic!("expected rows, got {other:?}"),
            }
        },
        || {
            committed(engine.deny(&ctx(), &admin(&t, 2), &[middle(&t)]));
        },
    );
    assert!(
        values.iter().all(|v| ![2, 3, 4].contains(v)),
        "a denied row was delivered: {values:?}"
    );
    engine.close().ok();

    // a receipt lookup
    let (_rig, t, engine) = six(83, 2);
    let b = one(&t, slot(30), 1, 0, 10, 1);
    let asker = {
        let (engine, scope, req) = (engine.clone(), t.scope_at(2), request(&t, &b));
        move || engine.lookup_receipt(&ctx(), &scope, &req)
    };
    let result = stopped_at(
        &engine,
        ReadSite::ReceiptAfterCheck { slot: 30 },
        asker,
        || {
            committed(engine.deny(&ctx(), &admin(&t, 2), &[retire(&t)]));
        },
    );
    assert_eq!(
        result.expect_err("a receipt after the deny").code(),
        Code::Forbidden
    );
    engine.close().ok();
}

// obligation: D4-6
#[test]
fn the_policy_epoch_of_an_organization_never_moves_backwards_across_a_reopen() {
    let rig = Rig::new(84);
    let t = Tenant::new();
    let engine = rig.open(&[30], limits(), 1);
    put(&engine, &t, slot(30), 1, 0, 10, 1);
    let other = [DeletePredicate::Project { project: id(9) }];
    committed(engine.deny(&ctx(), &admin(&t, 5), &other));
    // an older capability's fence of the same project, ordered after
    committed(engine.deny(&ctx(), &admin(&t, 3), &other));
    let refused = |engine: &E| {
        engine
            .scan(&ctx(), &t.scope_at(4), everything(&t))
            .err()
            .map(|f| f.code())
    };
    assert_eq!(refused(&engine), Some(Code::Forbidden));
    engine.close().expect("close");
    let engine = rig.open(&[30], limits(), 2);
    assert_eq!(
        refused(&engine),
        Some(Code::Forbidden),
        "the epoch went back after a reopen"
    );
    engine.close().ok();
}

// obligation: C05-1, C05-3
#[test]
fn a_mixed_scope_sees_the_progress_of_what_it_may_read_only() {
    let rig = Rig::new(85);
    let t = Tenant::new();
    let (s1, s2) = (slot(30), slot(31));
    let engine = open_reads(&rig, &[30, 31], reads(|r| r.lag_commits = 2), 1);
    let mut last = None;
    for no in 1..=3u64 {
        last = Some(put(&engine, &t, s1, no, 0, 10 * no as i64, no));
    }
    // unrelated traffic of another project fills group 31
    let q = Tenant {
        project: id(9),
        ..t
    };
    for no in 10..=15u64 {
        applied(engine.append(&ctx(), &q.scope(), &one(&q, s2, no, 0, no as i64, no)));
    }
    let scan = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("scan");
    assert_eq!(
        scan.watermarks().expect("watermarks"),
        [last.expect("a cursor")],
        "a watermark of a group with nothing the scope may read, or past what it may read"
    );
    let mut feed = engine
        .subscribe(&ctx(), &t.scope(), from_start(&t, &[s1, s2]))
        .expect("feed");
    match poll(&mut feed, &rig) {
        Polled::Gap(gap) => {
            assert_eq!(gap.group, E::group_of(s1));
            assert_eq!((gap.from, gap.to), (1, 3));
        }
        other => panic!("expected the gap of group 30, got {other:?}"),
    }
    // the six commits of the other project are neither a gap nor a progress record
    assert!(matches!(poll(&mut feed, &rig), Polled::Idle));
    engine.close().ok();
}

// obligation: O109-9
#[test]
fn idle_and_slow_pins_are_retired_and_a_cancelled_poll_lets_go() {
    // an idle pin is retired by the next scan that needs its slot
    let rig = Rig::new(86);
    let t = Tenant::new();
    let engine = open_reads(
        &rig,
        &[30],
        reads(|r| {
            r.scan_slots = 1;
            r.pin_max_age = Duration::from_secs(10);
        }),
        1,
    );
    put(&engine, &t, slot(30), 1, 0, 10, 1);
    let mut idle = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("scan");
    later(&rig, Duration::from_secs(11));
    let (tx, rx) = std::sync::mpsc::channel();
    {
        let (engine, scope, req) = (engine.clone(), t.scope(), everything(&t));
        thread::spawn(move || {
            let _ = tx.send(engine.scan(&ctx(), &scope, req).map(|_| ()));
        });
    }
    rx.recv_timeout(WAIT)
        .expect("the scan waits for a slot an idle expired pin holds")
        .expect("admitted");
    assert_eq!(
        idle.next_page(&ctx()).expect_err("expired").code(),
        Code::Stale
    );
    engine.close().ok();

    // a page built too slowly is not handed over
    let (rig, t, engine) = six(87, 2);
    let mut scan = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("scan");
    let id = scan.id();
    let clock = rig.clock.clone();
    engine.set_read_hook(Some(Arc::new(move |at| {
        if at == (ReadSite::ScanAfterCheck { scan: id }) {
            clock.advance_to(clock.now_mono().plus(Duration::from_secs(61)));
        }
    })));
    assert_eq!(
        scan.next_page(&ctx())
            .expect_err("a page past the pin's age")
            .code(),
        Code::Stale
    );
    engine.set_read_hook(None);

    // a cancelled poll gives the pin and the slot back
    let mut scan = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("scan");
    let cancelled = Ctx::background();
    cancelled.cancel();
    assert_eq!(
        scan.next_page(&cancelled).expect_err("cancelled").code(),
        Code::Cancelled
    );
    assert!(!scan.is_pinned());
    drop(scan);
    assert_eq!(engine.open_pins(), 0);
    engine.close().ok();
}

// obligation: O109-9, D12-3
#[test]
fn a_denied_row_is_not_counted_as_expired_and_retention_is_judged_at_the_handoff() {
    let rig = Rig::new(88);
    let t = Tenant::new();
    let s = slot(30);
    let engine = rig.open(&[30], limits(), 1);
    let short = ADMITTED + 5_000_000_000;
    let records: Vec<_> = (0..3)
        .map(|i| {
            metric(
                &t,
                s,
                i,
                10 + 10 * i as i64,
                Value::Count(i as u64 + 1),
                short,
            )
        })
        .collect();
    applied(engine.append(&ctx(), &t.scope(), &batch(&t, s, 1, 1, records)));
    put(&engine, &t, s, 2, 3, 40, 4);
    committed(engine.deny(
        &ctx(),
        &admin(&t, 2),
        &[DeletePredicate::Range {
            project: t.project,
            signal: Signal::Metric,
            start_ns: 10,
            end_ns: 35,
        }],
    ));
    later(&rig, Duration::from_secs(10));
    let mut scan = engine
        .scan(&ctx(), &t.scope_at(2), everything(&t))
        .expect("scan");
    let mut lost = 0;
    let mut values = Vec::new();
    while let Some(page) = scan.next_page(&ctx()).expect("page") {
        lost += page.loss().expired_rows;
        values.extend(rows_of(&page).iter().map(|r| r.value));
    }
    assert_eq!(values, [4]);
    assert_eq!(lost, 0, "rows the deny hides were counted as lost");
    engine.close().ok();
}

// obligation: O109-9
#[test]
fn the_file_handles_of_wal_segments_are_bounded_too() {
    let rig = Rig::new(89);
    let t = Tenant::new();
    let s = slot(30);
    let small = sp_storage::engine::Limits {
        segment_bytes: 16 * 512,
        ..limits()
    };
    let engine = rig.open(&[30], small, 1);
    let body = vec![7u8; 3000];
    for no in 1..=60u64 {
        let rec = log_record(&t, s, 0, no as i64, &body);
        applied(engine.append(&ctx(), &t.scope(), &batch(&t, s, no, no, vec![rec])));
    }
    let request = request_of(vec![t.project], Signal::Log, i64::MIN, i64::MAX);
    let mut scan = engine.scan(&ctx(), &t.scope(), request).expect("scan");
    let mut n = 0;
    while let Some(page) = scan.next_page(&ctx()).expect("page") {
        n += page.len();
    }
    assert_eq!(n, 60);
    let open = engine.open_wal_handles(s).expect("a slot");
    assert!(open <= MAX_OPEN_HANDLES, "{open} WAL handles");
    engine.drain_file_handles(&ctx(), s).expect("drained");
    assert_eq!(engine.open_wal_handles(s), Some(0));
    engine.close().ok();
}

// obligation: O105-2
#[test]
fn a_slot_is_never_granted_to_a_context_that_is_over() {
    let rig = Rig::new(90);
    let pool = SlotPool::new(2);
    let cancelled = Ctx::background();
    cancelled.cancel();
    let err = pool
        .acquire(&cancelled, &*rig.clock, 1)
        .err()
        .expect("refused");
    assert_eq!(err.code(), Code::Cancelled);
    let over = Ctx::background().child(&*rig.clock, Duration::from_secs(1));
    later(&rig, Duration::from_secs(2));
    let err = pool.acquire(&over, &*rig.clock, 1).err().expect("refused");
    assert_eq!(err.code(), Code::Timeout);
    assert_eq!(pool.available(), 2, "a refused request took a slot");
}

// obligation: C05-3, D12-3
#[test]
fn a_revoked_feed_says_so_once_then_ends_and_gives_its_slot_back() {
    let (rig, t, engine) = six(91, 2);
    let mut feed = engine
        .subscribe(
            &ctx(),
            &t.scope_at(2),
            from_start(&t, &[slot(30), slot(31)]),
        )
        .expect("feed");
    assert_eq!(
        engine.live_slots().available(),
        engine.live_slots().capacity() - 1
    );
    committed(engine.deny(&ctx(), &admin(&t, 2), &[retire(&t)]));
    assert!(matches!(poll(&mut feed, &rig), Polled::Revoked));
    assert!(matches!(poll(&mut feed, &rig), Polled::End));
    assert_eq!(
        engine.live_slots().available(),
        engine.live_slots().capacity()
    );
    engine.close().ok();
}

// obligation: O99-1
#[test]
fn the_lag_limit_is_applied_before_staged_rows_are_delivered() {
    let rig = Rig::new(92);
    let t = Tenant::new();
    let s = slot(30);
    let engine = open_reads(
        &rig,
        &[30],
        reads(|r| {
            r.page_rows = 2;
            r.lag_age = Duration::from_secs(10);
        }),
        1,
    );
    for no in 1..=6u64 {
        put(&engine, &t, s, no, 0, 10 * no as i64, no);
    }
    let mut feed = engine
        .subscribe(&ctx(), &t.scope(), from_start(&t, &[s]))
        .expect("feed");
    match poll(&mut feed, &rig) {
        Polled::Rows(d) => assert_eq!(values_of(&d.rows), [1, 2]),
        other => panic!("expected rows, got {other:?}"),
    }
    // the subscriber sits on the rest for longer than the limit: it skips them with an announced gap, it does not read on
    later(&rig, Duration::from_secs(100));
    match poll(&mut feed, &rig) {
        Polled::Gap(gap) => assert_eq!((gap.from, gap.to), (3, 6)),
        other => panic!("expected the gap, got {other:?}"),
    }
    engine.close().ok();
}

// obligation: D12-4
#[test]
fn after_a_fence_a_write_admitted_under_an_older_policy_epoch_is_rejected() {
    let rig = Rig::new(93);
    let t = Tenant::new();
    let s = slot(30);
    let engine = rig.open(&[30], limits(), 1);
    committed(engine.deny(
        &ctx(),
        &admin(&t, 7),
        &[DeletePredicate::Project { project: id(9) }],
    ));
    // `old` admits under policy epoch 5: older than the fence's 7
    let old = sp_model::NormalizedBatch {
        policy_epoch: 5,
        ..one(&t, s, 1, 0, 10, 1)
    };
    assert_eq!(old.policy_epoch, 5);
    match engine.append(&ctx(), &t.scope_at(5), &old) {
        Outcome::AppliedRejected(fault) => assert_eq!(fault.code(), Code::Forbidden),
        other => panic!("a write of an older epoch was answered {other:?}"),
    }
    let new = sp_model::NormalizedBatch {
        policy_epoch: 7,
        ..one(&t, s, 2, 0, 20, 2)
    };
    applied(engine.append(&ctx(), &t.scope_at(7), &new));
    engine.close().ok();
}

// obligation: C05-3, O99-1
#[test]
fn progress_across_a_split_commit_and_filtered_trailing_commits_is_exact_and_resumable() {
    let rig = Rig::new(94);
    let t = Tenant::new();
    let s = slot(30);
    let group = E::group_of(s);
    let engine = open_reads(&rig, &[30], reads(|r| r.page_rows = 3), 1);
    let records = (0..5)
        .map(|i| {
            metric(
                &t,
                s,
                i,
                100 + i as i64,
                Value::Count(10 + i as u64),
                RETAIN,
            )
        })
        .collect();
    applied(engine.append(&ctx(), &t.scope(), &batch(&t, s, 1, 1, records)));
    let q = Tenant {
        project: id(9),
        ..t
    };
    let mut feed = engine
        .subscribe(&ctx(), &t.scope(), from_start(&t, &[s]))
        .expect("feed");
    let first = match poll(&mut feed, &rig) {
        Polled::Rows(d) => d,
        other => panic!("{other:?}"),
    };
    // the commit is split: nothing of the group is complete yet
    assert_eq!((first.rows.len(), first.through.index), (3, 0));
    // two commits of another project follow while the rest of the first is not delivered
    for no in 2..=3u64 {
        applied(engine.append(&ctx(), &q.scope(), &one(&q, s, no, 0, no as i64, no)));
    }
    let second = match poll(&mut feed, &rig) {
        Polled::Rows(d) => d,
        other => panic!("{other:?}"),
    };
    assert_eq!(values_of(&second.rows), [13, 14]);
    // the commits the scope may not read are passed silently: the progress it is shown is its last commit (1), never the
    // tail of the group (3) that the other project's traffic moved (re-review of 1edce15, Important 1)
    assert_eq!(second.through, Cursor { group, index: 1 });
    assert!(matches!(poll(&mut feed, &rig), Polled::Idle));
    // a feed resumed from that cursor delivers the next commit once, and nothing before it
    let mut resumed = engine
        .subscribe(
            &ctx(),
            &t.scope(),
            SubscribeRequest {
                after: vec![second.through],
                ..from_start(&t, &[s])
            },
        )
        .expect("feed");
    assert!(matches!(poll(&mut resumed, &rig), Polled::Idle));
    put(&engine, &t, s, 4, 5, 500, 99);
    assert_eq!(values_of(&ready_rows(&mut resumed, &rig)), [99]);
    engine.close().ok();
}
