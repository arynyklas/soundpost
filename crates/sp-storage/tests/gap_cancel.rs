//! Cancel, close and shutdown during page build, a verification pass and an erasure (Task 1.8b, Go scenario inventory
//! G4; rows `O105-4`, `O15-4` and `O109-13`).

mod erase_support;
mod gap_support;
mod group_support;
mod read_support;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use erase_support::*;
use gap_support::*;
use group_support::*;
use read_support::*;
use sp_model::{Code, Ctx, Outcome, Signal};
use sp_sim::Clock;
use sp_storage::deny::DeletePredicate;
use sp_storage::erase_guard::NoGuard;
use sp_storage::residual::FileClass;
use sp_storage::scan::ReadSite;

const S: u16 = 30;

/// Rows of the tenant's project in the slot, three of them.
fn fill(engine: &E, t: &Tenant) {
    for no in 1..=3 {
        put(engine, t, slot(S), no, 0, 10 * no as i64, no);
    }
}

// obligation: O105-4 kind=production
#[test]
fn a_scan_cancelled_while_a_page_is_built_hands_over_nothing_and_gives_back_its_pin_and_slot() {
    let rig = Rig::new(1601);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    fill(&engine, &t);
    let slots = engine.scan_slots().clone();
    let capacity = slots.capacity();
    let over = Ctx::background();
    let hook_ctx = over.clone();
    engine.set_read_hook(Some(Arc::new(move |site| {
        if matches!(site, ReadSite::BeforeHandoff { .. }) {
            hook_ctx.cancel();
        }
    })));
    let mut scan = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("a scan");
    assert_eq!(capacity - slots.available(), 1, "the scan holds its slot");
    assert_eq!(engine.open_pins(), 1);

    // the context is cancelled while the page is built: no row of it is handed over
    match scan.next_page(&over) {
        Ok(Some(page)) => panic!("{} rows of an unfinished page were handed over", page.len()),
        Ok(None) => panic!("the end of the rows was reported"),
        Err(fault) => assert_eq!(fault.code(), Code::Cancelled),
    }
    // the pin and the slot are back, once
    assert!(!scan.is_pinned());
    assert_eq!(engine.open_pins(), 0);
    assert_eq!(slots.available(), capacity);
    // and the scan is over: a later call is a fault, never rows
    engine.set_read_hook(None);
    assert!(scan.next_page(&ctx()).is_err());
    drop(scan);
    assert_eq!(slots.available(), capacity, "released exactly once");
    assert_eq!(engine.open_pins(), 0);
    engine.close().ok();
}

// obligation: O105-4 kind=production
#[test]
fn a_feed_cancelled_while_a_page_is_built_hands_over_nothing_and_gives_back_its_pin_and_slot() {
    let rig = Rig::new(1602);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    fill(&engine, &t);
    let slots = engine.live_slots().clone();
    let capacity = slots.capacity();
    let over = Ctx::background();
    let hook_ctx = over.clone();
    engine.set_read_hook(Some(Arc::new(move |site| {
        if matches!(site, ReadSite::FeedBeforeHandoff { .. }) {
            hook_ctx.cancel();
        }
    })));
    let mut feed = feed_from_start(&engine, &t.scope(), &t, slot(S), Signal::Metric);
    assert_eq!(capacity - slots.available(), 1, "the feed holds its slot");

    match feed.next_item(&over) {
        Ok(Some(item)) => panic!("an item of an unfinished page was handed over: {item:?}"),
        Ok(None) => panic!("the stream ended without a fault"),
        Err(fault) => assert_eq!(fault.code(), Code::Cancelled),
    }
    assert_eq!(engine.open_pins(), 0, "the staged rows are let go");
    assert_eq!(slots.available(), capacity, "the slot is back, once");
    engine.set_read_hook(None);
    assert!(
        matches!(feed.next_item(&ctx()), Ok(None)),
        "the stream is over"
    );
    drop(feed);
    assert_eq!(slots.available(), capacity, "released exactly once");
    engine.close().ok();
}

// obligation: O105-4 kind=production
#[test]
fn a_scan_whose_engine_closes_while_a_page_is_built_hands_over_nothing() {
    let rig = Rig::new(1603);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    fill(&engine, &t);
    let slots = engine.scan_slots().clone();
    let capacity = slots.capacity();
    let closer = Arc::new(Mutex::new(None));
    let once = Arc::new(AtomicBool::new(false));
    {
        let (engine, closer, once) = (engine.clone(), closer.clone(), once.clone());
        let writer = t;
        let hook_engine = engine.clone();
        hook_engine.set_read_hook(Some(Arc::new(move |site| {
            if !matches!(site, ReadSite::BeforeHandoff { .. }) || once.swap(true, Ordering::SeqCst)
            {
                return;
            }
            // the engine is closed by another thread while this page waits to be handed over; the hook returns once the
            // engine says it is closing
            let closing = engine.clone();
            *closer.lock().expect("the closer") = Some(thread::spawn(move || {
                closing.close().ok();
            }));
            for no in 100.. {
                match engine.append(
                    &ctx(),
                    &writer.scope(),
                    &one(&writer, slot(S), no, 0, 1_000, no),
                ) {
                    Outcome::NotCommitted(fault) if fault.detail() == "closing" => break,
                    _ => thread::sleep(Duration::from_millis(1)),
                }
            }
        })));
    }
    let mut scan = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("a scan");
    match scan.next_page(&ctx()) {
        Ok(Some(page)) => panic!("{} rows were handed over by a closing engine", page.len()),
        Ok(None) => panic!("the end of the rows was reported"),
        Err(fault) => assert!(!fault.retryable(), "{fault:?}"),
    }
    let handle = closer
        .lock()
        .expect("the closer")
        .take()
        .expect("the engine was closed");
    handle.join().expect("close");
    assert!(!scan.is_pinned());
    assert_eq!(engine.open_pins(), 0);
    assert_eq!(slots.available(), capacity);
}

// obligation: O15-4 kind=production
#[test]
fn a_verification_pass_cut_short_by_shutdown_is_not_a_mismatch() {
    let rig = Rig::new(1604);
    let t = Tenant::new();
    let s = slot(S);
    let engine = rig.open(&[S], limits(), 1);
    // several sealed files, so that a pass has several steps
    for no in 1..=6 {
        put_kind(&engine, &t, s, no, Signal::Log, 10 * no as i64);
        engine
            .cut_now(&ctx(), s)
            .expect("a cut")
            .expect("something to seal");
    }
    rig.clock
        .advance_to(rig.clock.now_mono().plus(Duration::from_secs(31)));
    // shutdown while the startup pass may be running
    engine.close().expect("close");
    let (_, fault) = engine.background_passes(s).expect("a slot");
    assert!(
        fault.is_none(),
        "a pass that shutdown cut short is not a mismatch: {fault:?}"
    );

    // the next open serves, with no failed-closed state to carry over
    let engine = rig.open(&[S], limits(), 2);
    let (_, fault) = engine.background_passes(s).expect("a slot");
    assert!(fault.is_none(), "{fault:?}");
    assert!(matches!(
        engine.readiness(),
        sp_storage::engine::Readiness::Ready
    ));
    engine.close().ok();
}

/// A batch of one marked log record as batch `no` of `t`.
fn put_marked(engine: &E, t: &Tenant, no: u64, marker: &[u8], time_ns: i64) {
    let s = slot(S);
    let record = marked(t, s, marker, no as usize, time_ns);
    applied(engine.append(&ctx(), &t.scope(), &batch(t, s, no, no, vec![record])));
}

// obligation: O109-13 kind=production
#[test]
fn close_during_an_erasure_returns_promptly_and_leaves_a_whole_generation() {
    let rig = Rig::new(1605);
    let t = Tenant::new();
    let dead = project_tenant(&t, project_id(7));
    let engine = rig.open(&[S], limits(), 1);
    put_marked(&engine, &dead, 1, DEAD, 10);
    put_marked(&engine, &t, 2, KEEP, 20);
    engine
        .cut_now(&ctx(), slot(S))
        .expect("a cut")
        .expect("something to seal");
    put_marked(&engine, &dead, 3, DEAD, 30);
    put_marked(&engine, &t, 4, KEEP, 40);
    let predicate = [DeletePredicate::Project {
        project: dead.project,
    }];
    match engine.deny(&ctx(), &admin(&t, 1), &predicate) {
        Outcome::Applied(_) => {}
        other => panic!("the deny was answered {other:?}"),
    }

    // the erasure stalls at its first sync, and the engine is closed meanwhile
    rig.state.hold_syncs(true);
    let (erased_tx, erased_rx) = mpsc::channel();
    {
        let (engine, cap) = (engine.clone(), admin(&t, 1));
        thread::spawn(move || {
            let answer = engine.erase(&ctx(), &cap, &NoGuard).map(|r| r.complete);
            erased_tx.send(answer).ok();
        });
    }
    assert!(
        rig.state.wait_blocked_syncs(1, WAIT),
        "the erasure reached its first sync"
    );
    let (closed_tx, closed_rx) = mpsc::channel();
    {
        let engine = engine.clone();
        thread::spawn(move || {
            engine.close().ok();
            closed_tx.send(()).ok();
        });
    }
    thread::sleep(Duration::from_millis(100));
    rig.state.hold_syncs(false);

    // close returns within a bound, and so does the caller of the erasure, with an answer
    closed_rx
        .recv_timeout(Duration::from_secs(20))
        .expect("close returned within a bound");
    match erased_rx
        .recv_timeout(Duration::from_secs(20))
        .expect("the caller of the erasure was answered")
    {
        Ok(_) => {}
        Err(fault) => assert_eq!(fault.detail(), "closing", "{fault:?}"),
    }

    // what is on the disk is a whole generation: the next open serves it, and the erasure run again converges
    let engine = rig.open(&[S], limits(), 2);
    let roots = engine
        .residual()
        .files
        .iter()
        .filter(|f| f.live && f.class == FileClass::Root)
        .count();
    assert_eq!(roots, 1, "one live generation root");
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    assert!(report.complete, "{report:?}");
    let files = sim_files(&rig.disk, "data");
    assert!(scan(&files, DEAD).nowhere(), "the erased bytes are gone");
    let kept = read_bodies(&engine, &t, i64::MIN, i64::MAX).expect("the retained rows");
    assert_eq!(kept.len(), 2, "the rows that stay are served");
    assert!(engine.residual().is_clean());
    engine.close().ok();
}
