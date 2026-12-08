//! Reads by locator never wait behind an `fsync` of their domain, and never return data a latch overtook (ruling R-21),
//! on the production engine over a simulated disk whose probe can hold syncs and reads (Task 1.6).

mod group_support;

use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use group_support::*;
use sp_model::{Code, Ctx, Cursor, Outcome, RouteSlot, Signal};
use sp_storage::view::StoredRecord;

const WAIT: Duration = Duration::from_secs(20);

fn rows(
    engine: &E,
    t: &Tenant,
    s: RouteSlot,
    series: usize,
    cursor: Cursor,
) -> Result<Vec<StoredRecord>, sp_model::Fault> {
    engine
        .read_at_least(&Ctx::background(), &t.scope(), cursor)?
        .records(t.project, Signal::Metric, &series_key(t, s, series))
}

// obligation: I-fs-19
#[test]
fn a_read_completes_while_a_sync_of_the_same_domain_is_blocked() {
    let rig = Rig::new(21);
    let t = Tenant::new();
    let s = slot(30);
    let engine = rig.open(&[30], limits(), 1);
    let first = applied(engine.append(&ctx(), &t.scope(), &one(&t, s, 1, 0, 10, 1)));
    // the first read of the WAL segment opens its reader (under the domain's mutex, once)
    assert_eq!(
        rows(&engine, &t, s, 0, first.cursor).expect("a read").len(),
        1
    );

    // the next append blocks inside its sync, which holds the domain's disk mutex
    rig.state.hold_syncs(true);
    let writer = {
        let engine = engine.clone();
        thread::spawn(move || {
            let t = Tenant::new();
            engine.append(
                &Ctx::background(),
                &t.scope(),
                &one(&t, slot(30), 2, 1, 11, 2),
            )
        })
    };
    assert!(
        rig.state.wait_blocked_syncs(1, WAIT),
        "the second append never reached its sync"
    );

    // a read by locator completes meanwhile: it checks the latch and the epoch without the mutex, reads on its own
    // handle and checks them again
    let (tx, rx) = mpsc::channel();
    let reader = {
        let engine = engine.clone();
        thread::spawn(move || {
            let t = Tenant::new();
            let found = rows(&engine, &t, slot(30), 0, first.cursor).map(|rows| rows.len());
            let _ = tx.send(found);
        })
    };
    let found = rx
        .recv_timeout(WAIT)
        .expect("the read waited behind the blocked sync");
    assert_eq!(found.expect("the read"), 1);
    reader.join().expect("the reader thread");
    assert!(!writer.is_finished(), "the blocked append was acknowledged");

    rig.state.hold_syncs(false);
    let second = applied(writer.join().expect("the writer thread"));
    assert_eq!(second.cursor.index, 2);
    engine.close().expect("close");
}

// obligation: I-fs-19
#[test]
fn a_read_whose_domain_latches_during_the_read_returns_nothing() {
    let rig = Rig::new(22);
    let t = Tenant::new();
    let s = slot(31);
    let engine = rig.open(&[31], limits(), 1);
    let first = applied(engine.append(&ctx(), &t.scope(), &one(&t, s, 1, 0, 10, 1)));
    assert_eq!(
        rows(&engine, &t, s, 0, first.cursor).expect("a read").len(),
        1
    );

    // the next read stops inside its positional read, after its first check of the latch
    rig.state.hold_reads(true);
    let reader = {
        let engine = engine.clone();
        thread::spawn(move || {
            let t = Tenant::new();
            rows(&engine, &t, slot(31), 0, first.cursor)
        })
    };
    assert!(
        rig.state.wait_blocked_reads(1, WAIT),
        "the read never reached its positional read"
    );

    // the domain latches meanwhile: a sync of the WAL fails
    rig.disk
        .with(|d| d.fail_next_sync_data(Path::new("data/g31/wal/seg-00000000000000000000")))
        .expect("arming the failure");
    match engine.append(&ctx(), &t.scope(), &one(&t, s, 2, 1, 11, 2)) {
        Outcome::Ambiguous(fault) => assert!(fault.latched(), "{fault:?}"),
        other => panic!("the failed sync was answered {other:?}"),
    }
    rig.state.hold_reads(false);

    // the read had the bytes in hand and returns nothing: its second check found the latch
    let result = reader.join().expect("the reader thread");
    let fault = result.expect_err("a read whose domain latched during the read returned data");
    assert!(fault.latched(), "{fault:?}");
    assert_eq!(fault.code(), Code::Unavailable);
    // and so does every read after it
    assert!(rows(&engine, &t, s, 0, first.cursor).is_err());
    engine.close().ok();
}
