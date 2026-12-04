//! Fix round 4 of Task 1.7: a watermark is recomputed against the current deny snapshot at every call, and a read fence is
//! judged on the snapshot that admits the final pin.

mod group_support;
mod read_support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use group_support::*;
use read_support::*;
use sp_model::{Code, Ctx, Cursor, Fault, Outcome, Signal};
use sp_sim::Clock;
use sp_storage::deny::{DeletePredicate, DenyCursor};
use sp_storage::scan::{ReadSite, Scan, ScanRequest};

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

/// A scan of the tenant's scope whose context ends a second after it starts, on the simulated clock that is moved on
/// meanwhile: a fence that is not reached ends with its deadline.
fn scan_until_deadline(engine: &Arc<E>, rig: &Rig, request: ScanRequest) -> Result<Scan, Fault> {
    let late = Ctx::background().child(&*rig.clock, Duration::from_secs(1));
    let asker = {
        let (engine, scope) = (engine.clone(), Tenant::new().scope());
        thread::spawn(move || engine.scan(&late, &scope, request))
    };
    thread::sleep(Duration::from_millis(50));
    rig.clock
        .advance_to(rig.clock.now_mono().plus(Duration::from_secs(5)));
    asker.join().expect("the asker")
}

// obligation: C05-4, D12-3, I-meta-17
#[test]
fn a_watermark_is_recomputed_against_the_current_deny_snapshot_at_every_call() {
    // a scan that is pinned: a deny of the same policy epoch that hides the commit the watermark stood on moves it
    let rig = Rig::new(121);
    let (t, s) = (Tenant::new(), slot(30));
    let engine = rig.open(&[30], limits(), 1);
    let c1 = put(&engine, &t, s, 1, 0, 10, 1);
    let c2 = put(&engine, &t, s, 2, 0, 30, 2);
    let scan = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("scan");
    assert_eq!(scan.watermarks().expect("watermarks"), [c2]);
    committed(engine.deny(&ctx(), &admin(&t, 1), &[middle(&t)]));
    assert_eq!(
        scan.watermarks().expect("watermarks"),
        [c1],
        "a cached watermark stood on a commit a deny of the same epoch hides"
    );
    drop(scan);
    engine.close().ok();

    // a scan that has let go of its pin: a deny that touches what the scope reads makes the answer `stale` (retryable),
    // a deny of another project does not
    let rig = Rig::new(122);
    let engine = rig.open(&[30], limits(), 1);
    put(&engine, &t, s, 1, 0, 10, 1);
    let c2 = put(&engine, &t, s, 2, 0, 30, 2);
    let mut scan = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("scan");
    assert_eq!(values_of(&drain(&mut scan).expect("rows")), [1, 2]);
    assert!(!scan.is_pinned());
    let other = DeletePredicate::Project { project: id(9) };
    committed(engine.deny(&ctx(), &admin(&t, 1), &[other]));
    assert_eq!(scan.watermarks().expect("unrelated deny"), [c2]);
    committed(engine.deny(&ctx(), &admin(&t, 1), &[middle(&t)]));
    let fault = scan
        .watermarks()
        .expect_err("a watermark a deny of the scope's rows overtook was handed out");
    assert_eq!(fault.code(), Code::Stale);
    assert!(fault.retryable());
    engine.close().ok();
}

// obligation: C05-4, D12-3, I-meta-17
#[test]
fn a_fence_is_judged_on_the_snapshot_that_admits_the_final_pin() {
    let rig = Rig::new(123);
    let (t, s) = (Tenant::new(), slot(30));
    let engine = rig.open(&[30], limits(), 1);
    let c1 = put(&engine, &t, s, 1, 0, 10, 1);
    let c2 = put(&engine, &t, s, 2, 0, 30, 2);
    // between the moment the fence is judged ready and the pin, a deny of the same epoch hides the row that made it so
    let fired = Arc::new(AtomicBool::new(false));
    engine.set_read_hook(Some(Arc::new({
        let (engine, fired) = (engine.clone(), fired.clone());
        move |at| {
            if matches!(at, ReadSite::ScanFenceReady { .. }) && !fired.swap(true, Ordering::SeqCst)
            {
                committed(engine.deny(&ctx(), &admin(&t, 1), &[middle(&t)]));
            }
        }
    })));
    let mut request = everything(&t);
    request.fence.min = vec![Cursor {
        group: c2.group,
        index: c2.index,
    }];
    let fault = scan_until_deadline(&engine, &rig, request.clone())
        .err()
        .expect("a fence was reported ready for a row the scan will not deliver");
    assert_eq!(fault.code(), Code::Stale);
    assert!(
        fired.load(Ordering::SeqCst),
        "the interleaving did not happen"
    );
    engine.set_read_hook(None);
    // allowed to be partial, the scan serves what the scope may read and its watermark is that
    request.fence.allow_partial = true;
    let mut scan = scan_until_deadline(&engine, &rig, request).expect("a partial scan");
    assert_eq!(scan.watermarks().expect("watermarks"), [c1]);
    assert_eq!(values_of(&drain(&mut scan).expect("rows")), [1]);
    engine.close().ok();
}
