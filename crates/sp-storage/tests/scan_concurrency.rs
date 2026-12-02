//! Scans on pinned immutable views: no reader blocks an append or another reader, the slot pools admit what query
//! admission admits and queue the rest in turn, a scope sees only what it may, a pin expires with a typed fault, and a
//! page is immutable (Task 1.7; contract C05, decisions D105, D106 and D109, controller rulings R-8 and R-9).

mod group_support;
mod read_support;

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use group_support::*;
use read_support::*;
use sp_model::{Code, Ctx, Cursor, Fault, Id, Signal, Value};
use sp_sim::{Clock, Disk};
use sp_storage::live::SubscribeRequest;
use sp_storage::scan::{ColumnValues, ReadLimits, ReadSite, Scan};
use sp_storage::slots::{LIVE_SLOTS, MAX_CONCURRENT, MAX_PROJECTS, SCAN_SLOTS};

/// How long the decode hook holds the blocked scan.
const BLOCK: Duration = Duration::from_secs(2);
/// What an append or another scan may take while one scan is blocked in its decode.
const FAST: Duration = Duration::from_millis(200);

fn limits_with(f: impl FnOnce(&mut ReadLimits)) -> ReadLimits {
    let mut reads = ReadLimits::default();
    f(&mut reads);
    reads
}

fn later(rig: &Rig, by: Duration) {
    rig.clock.advance_to(rig.clock.now_mono().plus(by));
}

fn timeout_or_cancelled(result: Result<Scan, Fault>) -> Code {
    match result {
        Ok(_) => panic!("the scan was admitted"),
        Err(fault) => fault.code(),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// C05-2: a reader holds an immutable view, never a lock

fn blocked_scan_case(sealed: bool, seed: u64) {
    let rig = Rig::new(seed);
    let t = Tenant::new();
    let s = slot(30);
    let engine = rig.open(&[30], limits(), 1);
    for no in 1..=4u64 {
        put(&engine, &t, s, no, 0, 10 * no as i64, no);
    }
    if sealed {
        engine
            .cut_now(&ctx(), s)
            .expect("a cut")
            .expect("rows were sealed");
    }
    let scan = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("scan A");
    let blocked = Arc::new(AtomicU64::new(scan.id()));
    let entered = Arc::new(AtomicBool::new(false));
    engine.set_read_hook(Some(Arc::new({
        let (blocked, entered) = (blocked.clone(), entered.clone());
        move |site| {
            // the first decode of scan A stops for two seconds; nothing else does
            if let ReadSite::Decode { scan } = site
                && scan == blocked.load(Ordering::SeqCst)
                && !entered.swap(true, Ordering::SeqCst)
            {
                thread::sleep(BLOCK);
            }
        }
    })));
    let reader = thread::spawn(move || {
        let mut scan = scan;
        let started = Instant::now();
        let rows = drain(&mut scan);
        (rows, started.elapsed())
    });
    wait_until("scan A to reach its decode", || {
        entered.load(Ordering::SeqCst)
    });

    let started = Instant::now();
    put(&engine, &t, s, 5, 0, 50, 5);
    let append_took = started.elapsed();

    let started = Instant::now();
    let mut other = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("scan B");
    let other_rows = drain(&mut other).expect("scan B reads");
    let other_took = started.elapsed();
    eprintln!(
        "sealed={sealed}: scan A blocked in decode for {BLOCK:?}; append took {append_took:?}, second scan took {other_took:?}"
    );
    assert!(
        append_took < FAST,
        "an append waited behind a scan blocked in decode: {append_took:?}"
    );
    assert!(
        other_took < FAST,
        "a scan waited behind a scan blocked in decode: {other_took:?}"
    );
    assert_eq!(values_of(&other_rows), [1, 2, 3, 4, 5]);

    let (rows, took) = reader.join().expect("the reader thread");
    assert!(took >= BLOCK - Duration::from_millis(100), "{took:?}");
    // scan A pinned the view before the append: it never sees the fifth row
    assert_eq!(values_of(&rows.expect("scan A reads")), [1, 2, 3, 4]);
    engine.set_read_hook(None);
    engine.close().expect("close");
}

// obligation: C05-2, C05-8
#[test]
fn a_scan_blocked_in_decode_does_not_block_an_append_or_another_scan() {
    // the rows are in the window (decoded from WAL frames), then in a sealed segment (decoded from segment rows)
    blocked_scan_case(false, 40);
    blocked_scan_case(true, 41);
}

// ---------------------------------------------------------------------------------------------------------------
// O105-1, O105-2, O105-3: the slot pools

// obligation: O105-1
#[test]
fn an_admitted_query_mix_is_never_answered_too_large() {
    // docs/queries/admission.md, "Bound": MaxConcurrent x MaxProjects iterators (ruling R-9)
    assert_eq!(SCAN_SLOTS, MAX_CONCURRENT * MAX_PROJECTS);
    assert_eq!((MAX_CONCURRENT, MAX_PROJECTS, SCAN_SLOTS), (16, 128, 2048));
    let rig = Rig::new(42);
    let t = Tenant::new();
    let s = slot(30);
    let engine = rig.open(&[30], limits(), 1);
    put(&engine, &t, s, 1, 0, 10, 1);
    assert_eq!(engine.scan_slots().capacity(), SCAN_SLOTS);

    // sixteen admitted queries of 128 projects each are all open at once: none is refused
    let mut projects: Vec<Id> = (0..MAX_PROJECTS as u16).map(project_id).collect();
    projects[0] = t.project;
    let scope = scope_over(&t, &projects, 1);
    let mut open = Vec::new();
    for _ in 0..MAX_CONCURRENT {
        let request = request_of(projects.clone(), Signal::Metric, i64::MIN, i64::MAX);
        open.push(
            engine
                .scan(&ctx(), &scope, request)
                .unwrap_or_else(|fault| panic!("an admitted query was refused: {fault:?}")),
        );
    }
    assert_eq!(engine.scan_slots().available(), 0);

    // only a request that is too large by itself is `too_large`
    let too_many: Vec<Id> = (0..=MAX_PROJECTS as u16).map(project_id).collect();
    let fault = engine
        .scan(
            &ctx(),
            &scope,
            request_of(too_many, Signal::Metric, i64::MIN, i64::MAX),
        )
        .err()
        .expect("a query of 129 projects is refused");
    assert_eq!(fault.code(), Code::TooLarge);
    assert_eq!(engine.scan_slots().available(), 0, "it took no slot");

    // every scan reads, and giving them all back restores the pool exactly
    for scan in &mut open {
        assert_eq!(values_of(&drain(scan).expect("a scan")), [1]);
    }
    drop(open);
    assert_eq!(engine.scan_slots().available(), SCAN_SLOTS);

    // the same pool holds 2,048 iterators of one project each
    let mut singles = Vec::new();
    for _ in 0..SCAN_SLOTS {
        singles.push(
            engine
                .scan(&ctx(), &t.scope(), everything(&t))
                .expect("an admitted iterator"),
        );
    }
    assert_eq!(engine.scan_slots().available(), 0);
    drop(singles);
    assert_eq!(engine.scan_slots().available(), SCAN_SLOTS);
    engine.close().expect("close");
}

fn waiter(
    engine: &Arc<E>,
    t: &Tenant,
    ctx: Ctx,
    name: &'static str,
    tx: &mpsc::Sender<(&'static str, Result<Scan, Fault>)>,
) -> thread::JoinHandle<()> {
    let (engine, tx, scope, request) = (engine.clone(), tx.clone(), t.scope(), everything(t));
    thread::spawn(move || {
        let _ = tx.send((name, engine.scan(&ctx, &scope, request)));
    })
}

// obligation: O105-2
#[test]
fn a_scan_waiting_for_a_slot_honours_its_deadline() {
    let rig = Rig::new(43);
    let t = Tenant::new();
    let s = slot(30);
    let engine = open_reads(&rig, &[30], limits_with(|r| r.scan_slots = 1), 1);
    put(&engine, &t, s, 1, 0, 10, 1);
    let holder = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("the only slot");
    assert_eq!(engine.scan_slots().available(), 0);
    assert_eq!(engine.open_pins(), 1);

    // A has a deadline, B has none, C is cancelled; they queue in this order
    let (tx, rx) = mpsc::channel();
    let a_ctx = Ctx::background().child(&*rig.clock, Duration::from_secs(5));
    let c_ctx = Ctx::background();
    let mut threads = vec![waiter(&engine, &t, a_ctx, "A", &tx)];
    wait_until("A to queue", || engine.scan_slots().waiting() == 1);
    threads.push(waiter(&engine, &t, Ctx::background(), "B", &tx));
    wait_until("B to queue", || engine.scan_slots().waiting() == 2);
    threads.push(waiter(&engine, &t, c_ctx.clone(), "C", &tx));
    wait_until("C to queue", || engine.scan_slots().waiting() == 3);
    // a scan that waits has touched no engine state: no pin but the holder's
    assert_eq!(engine.open_pins(), 1);

    // time passes: A's deadline ends its wait; B and C keep waiting
    later(&rig, Duration::from_secs(10));
    let (name, result) = rx.recv_timeout(WAIT).expect("A answered");
    assert_eq!(name, "A");
    assert_eq!(timeout_or_cancelled(result), Code::Timeout);
    assert_eq!(engine.scan_slots().waiting(), 2);

    // C is cancelled
    c_ctx.cancel();
    let (name, result) = rx.recv_timeout(WAIT).expect("C answered");
    assert_eq!(name, "C");
    assert_eq!(timeout_or_cancelled(result), Code::Cancelled);
    assert_eq!(engine.scan_slots().waiting(), 1);
    assert!(rx.try_recv().is_err(), "B was answered before its turn");

    // the holder gives its slot back once: B, first in line, takes it
    drop(holder);
    let (name, result) = rx.recv_timeout(WAIT).expect("B answered");
    assert_eq!(name, "B");
    let mut scan = result.expect("B got the slot");
    assert_eq!(engine.scan_slots().available(), 0);
    assert_eq!(values_of(&drain(&mut scan).expect("B reads")), [1]);
    drop(scan);
    // released exactly once each: the pool is full, never more
    assert_eq!(engine.scan_slots().available(), 1);
    assert_eq!(engine.scan_slots().waiting(), 0);
    assert_eq!(engine.open_pins(), 0);
    for thread in threads {
        thread.join().expect("a waiter thread");
    }
    engine.close().expect("close");
}

// obligation: O105-3
#[test]
fn thirty_two_live_subscriptions_do_not_starve_scans() {
    let rig = Rig::new(44);
    let t = Tenant::new();
    let s = slot(30);
    let engine = rig.open(&[30], limits(), 1);
    put(&engine, &t, s, 1, 0, 10, 1);
    let follow = || SubscribeRequest {
        projects: vec![t.project],
        signal: Signal::Metric,
        selectors: Vec::new(),
        after: Vec::new(),
    };
    let mut feeds = Vec::new();
    for _ in 0..LIVE_SLOTS {
        feeds.push(
            engine
                .subscribe(&ctx(), &t.scope(), follow())
                .expect("a live slot"),
        );
    }
    assert_eq!(engine.live_slots().capacity(), LIVE_SLOTS);
    assert_eq!(engine.live_slots().available(), 0);
    // the scan pool is a pool of its own: scans go on
    assert_eq!(engine.scan_slots().available(), SCAN_SLOTS);
    let mut scan = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("a scan beside 32 live tails");
    assert_eq!(values_of(&drain(&mut scan).expect("the scan")), [1]);
    drop(scan);

    // the 33rd subscription waits for its turn and ends by its deadline
    let late = Ctx::background().child(&*rig.clock, Duration::from_secs(1));
    let asker = {
        let (engine, scope, request) = (engine.clone(), t.scope(), follow());
        thread::spawn(move || engine.subscribe(&late, &scope, request).map(|_| ()))
    };
    wait_until("the 33rd subscription to queue", || {
        engine.live_slots().waiting() == 1
    });
    later(&rig, Duration::from_secs(5));
    let fault = asker
        .join()
        .expect("the asker")
        .expect_err("the 33rd subscription was admitted");
    assert_eq!(fault.code(), Code::Timeout);

    // and a burst of scans that takes every scan slot does not starve a tail
    let mut burst = Vec::new();
    for _ in 0..SCAN_SLOTS {
        burst.push(
            engine
                .scan(&ctx(), &t.scope(), everything(&t))
                .expect("a scan"),
        );
    }
    assert_eq!(engine.scan_slots().available(), 0);
    drop(feeds.pop());
    engine
        .subscribe(&ctx(), &t.scope(), follow())
        .expect("a live slot beside a full scan pool");
    drop(burst);
    engine.close().expect("close");
}

// ---------------------------------------------------------------------------------------------------------------
// C05-1: a scope sees nothing it has no grant for

// obligation: C05-1
#[test]
fn a_scope_without_the_project_grant_sees_no_row_count_or_watermark() {
    let rig = Rig::new(45);
    let t = Tenant::new();
    let s = slot(30);
    let engine = rig.open(&[30], limits(), 1);
    for no in 1..=3u64 {
        put(&engine, &t, s, no, 0, 10 * no as i64, no);
    }
    // the control: a scope with the grant sees the rows and a watermark that covers them
    let mut granted = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("granted");
    let marks = granted.watermarks().expect("watermarks");
    assert_eq!(marks.len(), 1);
    assert!(marks[0].index >= 3);
    assert_eq!(values_of(&drain(&mut granted).expect("rows")), [1, 2, 3]);

    // a scope without it sees no row, no watermark and no page, exactly as for a project that does not exist
    let ungranted = t.scope_without_grant();
    let unknown = Id::from_bytes([0x99; 16]).expect("an id");
    for project in [t.project, unknown] {
        let request = request_of(vec![project], Signal::Metric, i64::MIN, i64::MAX);
        let mut scan = engine
            .scan(&ctx(), &ungranted, request)
            .expect("a scan of an ungranted project is not refused: it is indistinguishable from an unknown one");
        assert!(
            scan.watermarks().expect("watermarks").is_empty(),
            "a watermark leaked"
        );
        assert!(
            scan.next_page(&ctx()).expect("a page").is_none(),
            "a row or a page leaked"
        );
    }
    // a scope granted another project still sees nothing of this one, though it names both
    let other = project_id(7);
    let scope = scope_over(&t, &[other], 1);
    let request = request_of(vec![other, t.project], Signal::Metric, i64::MIN, i64::MAX);
    let mut mixed = engine.scan(&ctx(), &scope, request).expect("mixed");
    assert!(drain(&mut mixed).expect("rows").is_empty());
    engine.close().expect("close");
}

// ---------------------------------------------------------------------------------------------------------------
// O109-9: a pinned read has an age and a byte budget

// obligation: O109-9
#[test]
fn an_expired_pin_ends_the_read_with_a_typed_fault() {
    // the age budget
    let rig = Rig::new(46);
    let t = Tenant::new();
    let s = slot(30);
    let reads = limits_with(|r| {
        r.page_rows = 2;
        r.pin_max_age = Duration::from_secs(10);
    });
    let engine = open_reads(&rig, &[30], reads, 1);
    for no in 1..=6u64 {
        put(&engine, &t, s, no, 0, 10 * no as i64, no);
    }
    let mut scan = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("scan");
    assert!(scan.is_pinned());
    assert_eq!(engine.open_pins(), 1);
    {
        let page = scan.next_page(&ctx()).expect("a page").expect("rows");
        assert_eq!(page.len(), 2);
    }
    later(&rig, Duration::from_secs(11));
    let fault = scan
        .next_page(&ctx())
        .expect_err("a page was handed over after the pin expired");
    // stale: retry on a fresh pin
    assert_eq!(fault.code(), Code::Stale);
    assert!(fault.retryable());
    // the pin is dropped and its slot given back; the fault is final for this scan
    assert!(!scan.is_pinned());
    assert_eq!(engine.open_pins(), 0);
    assert_eq!(engine.scan_slots().available(), SCAN_SLOTS);
    assert_eq!(
        scan.next_page(&ctx()).expect_err("still expired").code(),
        Code::Stale
    );
    drop(scan);
    assert_eq!(engine.scan_slots().available(), SCAN_SLOTS);
    // a fresh pin reads everything
    let mut fresh = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("fresh");
    assert_eq!(drain(&mut fresh).expect("rows").len(), 6);
    engine.close().expect("close");

    // the byte budget: a read that has been through more bytes than its budget ends with the fault, never as the end of
    // the rows
    let rig = Rig::new(47);
    let reads = limits_with(|r| {
        r.page_rows = 4;
        // One page of 4 single-record SPBE v1 entries (232-byte header with D6-18 probe +
        // consumption fields) is ~1,116 bytes; 1,536 admits page 1 and trips the budget on page 2.
        r.pin_max_bytes = 1536;
    });
    let engine = open_reads(&rig, &[30], reads, 1);
    for no in 1..=40u64 {
        put(&engine, &t, s, no, 0, 10 * no as i64, no);
    }
    let mut scan = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("scan");
    let mut pages = 0usize;
    let fault = loop {
        match scan.next_page(&ctx()) {
            Ok(Some(page)) => {
                assert_eq!(page.len(), 4);
                pages += 1;
            }
            Ok(None) => panic!("the scan ended as if complete after {pages} pages"),
            Err(fault) => break fault,
        }
    };
    assert!((1..10).contains(&pages), "{pages} pages before the fault");
    assert_eq!(fault.code(), Code::Stale);
    assert!(!scan.is_pinned());
    assert_eq!(engine.open_pins(), 0);
    engine.close().expect("close");
}

// ---------------------------------------------------------------------------------------------------------------
// C05-4, C05-8, D7.3-3: what a scan covers, and that a page never changes

// obligation: C05-4, C05-8, D7.3-3
#[test]
fn a_scan_covers_its_half_open_range_in_time_order_over_window_and_segments_and_a_page_never_changes()
 {
    let rig = Rig::new(48);
    let t = Tenant::new();
    let (s1, s2) = (slot(30), slot(31));
    let reads = limits_with(|r| r.page_rows = 2);
    let engine = open_reads(&rig, &[30, 31], reads, 1);
    // times 10..=60 over two groups; the first rows of group 30 are sealed in a segment, the rest are in windows
    put(&engine, &t, s1, 1, 0, 10, 1);
    put(&engine, &t, s2, 2, 0, 20, 2);
    put(&engine, &t, s1, 3, 0, 30, 3);
    engine
        .cut_now(&ctx(), s1)
        .expect("a cut")
        .expect("rows were sealed");
    put(&engine, &t, s2, 4, 0, 40, 4);
    put(&engine, &t, s1, 5, 0, 50, 5);
    put(&engine, &t, s2, 6, 0, 60, 6);

    // [20, 50) holds 20, 30 and 40 and not 50 (the end is exclusive) nor 10 (before the start)
    let request = request_of(vec![t.project], Signal::Metric, 20, 50);
    let mut scan = engine.scan(&ctx(), &t.scope(), request).expect("scan");
    assert_eq!(
        scan.watermarks().expect("watermarks").len(),
        2,
        "one watermark for each group"
    );
    let (first, copy) = {
        let page = scan.next_page(&ctx()).expect("a page").expect("rows");
        let ColumnValues::Samples(values) = page.values() else {
            panic!("samples");
        };
        let copy = (
            page.row_ids().to_vec(),
            page.times().to_vec(),
            values.to_vec(),
        );
        // a later append and a seal change nothing of a page already handed out
        put(&engine, &t, s2, 7, 0, 25, 7);
        engine
            .cut_now(&ctx(), s2)
            .expect("a cut")
            .expect("rows were sealed");
        assert_eq!(page.row_ids(), &copy.0[..]);
        assert_eq!(page.times(), &copy.1[..]);
        let ColumnValues::Samples(after) = page.values() else {
            panic!("samples");
        };
        assert_eq!(after, &copy.2[..]);
        (page.times().to_vec(), copy)
    };
    assert_eq!(first, [20, 30]);
    assert_eq!(copy.2, [Value::Count(2), Value::Count(3)]);
    // the pinned view is a snapshot: the row appended after the pin (time 25) is not in it
    let rest = drain(&mut scan).expect("the rest");
    assert_eq!(rest.iter().map(|r| r.time).collect::<Vec<_>>(), [40]);
    drop(scan);
    // a new scan sees it, in time order
    let request = request_of(vec![t.project], Signal::Metric, 20, 50);
    let mut scan = engine.scan(&ctx(), &t.scope(), request).expect("scan");
    let rows = drain(&mut scan).expect("rows");
    assert_eq!(
        rows.iter().map(|r| r.time).collect::<Vec<_>>(),
        [20, 25, 30, 40]
    );
    assert_eq!(values_of(&rows), [2, 7, 3, 4]);
    // each row is named by the cursor of its entry
    assert!(
        rows.iter()
            .all(|r| r.id.cursor.index >= 1 && r.id.ordinal == 0)
    );
    engine.close().expect("close");
}

// obligation: C05-8
#[test]
fn a_scan_of_a_signal_with_bodies_carries_the_bodies_and_the_selectors_narrow_it() {
    let rig = Rig::new(49);
    let t = Tenant::new();
    let s = slot(30);
    let engine = rig.open(&[30], limits(), 1);
    let lines = [
        log_record(&t, s, 0, 10, b"first"),
        log_record(&t, s, 0, 20, b"second"),
        log_record(&t, s, 1, 30, b"other stream"),
    ];
    let key_of_first = lines[0].owner_key.clone();
    applied(engine.append(&ctx(), &t.scope(), &batch(&t, s, 1, 1, lines.to_vec())));
    let mut request = request_of(vec![t.project], Signal::Log, i64::MIN, i64::MAX);
    let mut scan = engine
        .scan(&ctx(), &t.scope(), request.clone())
        .expect("scan");
    let mut bodies = Vec::new();
    while let Some(page) = scan.next_page(&ctx()).expect("page") {
        let ColumnValues::Bodies(b) = page.values() else {
            panic!("a log page holds bodies");
        };
        for i in 0..b.len() {
            bodies.push(b.get(i).expect("a body").to_vec());
        }
    }
    assert_eq!(
        bodies,
        [
            b"first".to_vec(),
            b"second".to_vec(),
            b"other stream".to_vec()
        ]
    );
    // a selector keeps the rows of one stream
    request.selectors = vec![sp_storage::scan::Selector::OwnerKey(key_of_first)];
    let mut scan = engine.scan(&ctx(), &t.scope(), request).expect("scan");
    let mut kept = 0usize;
    while let Some(page) = scan.next_page(&ctx()).expect("page") {
        kept += page.len();
    }
    assert_eq!(kept, 2);
    engine.close().expect("close");
}

fn flip_in_a_segment(rig: &Rig, dir: &str) {
    rig.disk.with(|d| {
        for n in 1..16u64 {
            let generation = Path::new(dir).join(format!("gen-{n:020}"));
            for name in d.list(&generation).unwrap_or_default() {
                if name.ends_with(".seg") {
                    d.flip_bit(&generation.join(&name), 140, 3)
                        .expect("a flipped bit");
                    return;
                }
            }
        }
        panic!("no segment file");
    });
}

fn remove_a_segment(rig: &Rig, dir: &str) {
    rig.disk.with(|d| {
        for n in 1..16u64 {
            let generation = Path::new(dir).join(format!("gen-{n:020}"));
            for name in d.list(&generation).unwrap_or_default() {
                if name.ends_with(".seg") {
                    d.remove(&generation.join(&name)).expect("a removed file");
                    return;
                }
            }
        }
        panic!("no segment file");
    });
}

// obligation: D7.3-3
#[test]
fn a_corrupt_or_missing_segment_is_a_typed_fault_never_an_empty_result() {
    for missing in [false, true] {
        let rig = Rig::new(if missing { 51 } else { 50 });
        let t = Tenant::new();
        let s = slot(30);
        let engine = rig.open(&[30], limits(), 1);
        for no in 1..=3u64 {
            put(&engine, &t, s, no, 0, 10 * no as i64, no);
        }
        engine
            .cut_now(&ctx(), s)
            .expect("a cut")
            .expect("rows were sealed");
        // the control: the sealed rows read back
        let mut scan = engine
            .scan(&ctx(), &t.scope(), everything(&t))
            .expect("scan");
        assert_eq!(values_of(&drain(&mut scan).expect("rows")), [1, 2, 3]);
        drop(scan);
        // close the handles the control read opened, so the damage below is what the next read meets
        engine.drain_file_handles(&ctx(), s).expect("drained");
        if missing {
            remove_a_segment(&rig, "data/g30");
        } else {
            flip_in_a_segment(&rig, "data/g30");
        }
        let mut scan = engine
            .scan(&ctx(), &t.scope(), everything(&t))
            .expect("the pin does not read");
        let fault = drain(&mut scan).expect_err("a damaged segment was read as no rows");
        assert_eq!(fault.code(), Code::Corrupt, "missing={missing}: {fault:?}");
        engine.close().ok();
    }
}

// ---------------------------------------------------------------------------------------------------------------
// O109-9: file handles are held only by bounded leases that reclamation can wait for

// obligation: O109-9
#[test]
fn file_handles_of_sealed_segments_are_bounded_and_reclamation_waits_for_them() {
    let rig = Rig::new(52);
    let t = Tenant::new();
    let s = slot(30);
    let engine = rig.open(&[30], limits(), 1);
    // many sealed segments: one cut per day of data
    let day = 86_400_000_000_000i64;
    for no in 1..=40u64 {
        put(&engine, &t, s, no, 0, no as i64 * day, no);
        engine
            .cut_now(&ctx(), s)
            .expect("a cut")
            .expect("rows were sealed");
    }
    let mut scan = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("scan");
    assert_eq!(drain(&mut scan).expect("rows").len(), 40);
    // 40 files were read; the handles open now are bounded and held by no one between reads
    let open = engine.open_file_handles(s).expect("a slot");
    assert!(
        open <= sp_storage::store::MAX_OPEN_HANDLES,
        "{open} handles"
    );
    // reclamation (Task 1.8) closes the idle handles and so waits for leases only
    engine.drain_file_handles(&ctx(), s).expect("drained");
    assert_eq!(engine.open_file_handles(s), Some(0));
    // and the scan after it reopens what it needs
    let mut scan = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("scan");
    assert_eq!(drain(&mut scan).expect("rows").len(), 40);
    engine.close().expect("close");
}

// obligation: C05-4
#[test]
fn a_read_fence_waits_for_its_cursor_and_serves_partially_only_when_allowed() {
    let rig = Rig::new(53);
    let t = Tenant::new();
    let s = slot(30);
    let engine = rig.open(&[30], limits(), 1);
    let cursor = put(&engine, &t, s, 1, 0, 10, 1);
    // a cursor the group has not reached, awaited until the deadline, is `stale`
    let ahead = Cursor {
        group: cursor.group,
        index: cursor.index + 5,
    };
    let mut request = everything(&t);
    request.fence.min = vec![ahead];
    let late = Ctx::background().child(&*rig.clock, Duration::from_secs(1));
    let asker = {
        let (engine, scope, request) = (engine.clone(), t.scope(), request.clone());
        thread::spawn(move || engine.scan(&late, &scope, request).map(|_| ()))
    };
    thread::sleep(Duration::from_millis(50));
    later(&rig, Duration::from_secs(5));
    let fault = asker
        .join()
        .expect("the asker")
        .expect_err("a fence ahead of the group was served");
    assert_eq!(fault.code(), Code::Stale);
    // allowed to be partial, it serves what the view holds, and the watermark says where the view stands
    request.fence.allow_partial = true;
    let late = Ctx::background().child(&*rig.clock, Duration::from_secs(1));
    let asker = {
        let (engine, scope, request) = (engine.clone(), t.scope(), request.clone());
        thread::spawn(move || engine.scan(&late, &scope, request))
    };
    thread::sleep(Duration::from_millis(50));
    later(&rig, Duration::from_secs(5));
    let mut scan = asker.join().expect("the asker").expect("a partial scan");
    assert_eq!(
        scan.watermarks().expect("watermarks")[0].index,
        cursor.index
    );
    assert_eq!(values_of(&drain(&mut scan).expect("rows")), [1]);
    // a cursor the group reached is served at once
    let mut request = everything(&t);
    request.fence.min = vec![cursor];
    let mut scan = engine.scan(&ctx(), &t.scope(), request).expect("scan");
    assert_eq!(values_of(&drain(&mut scan).expect("rows")), [1]);
    engine.close().expect("close");
}
