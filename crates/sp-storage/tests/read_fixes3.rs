//! Fix round 3 of Task 1.7: a read fence is answered in the terms of the scope, not of the group, and a deny published in
//! one group and not yet in another leaves no mixed snapshot.

mod group_support;
mod read_support;

use std::sync::Arc;
use std::thread;
use std::time::Duration;

use group_support::*;
use read_support::*;
use sp_model::{Code, Ctx, Cursor, Fault, Outcome, Signal};
use sp_sim::Clock;
use sp_storage::deny::{DeletePredicate, DenyCursor};
use sp_storage::engine::Engine;
use sp_storage::live::SubscribeRequest;
use sp_storage::scan::{Scan, ScanRequest};
use sp_storage::sim_suite::ProbeState;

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

fn neighbour(t: &Tenant) -> Tenant {
    Tenant {
        project: id(9),
        ..*t
    }
}

// obligation: C05-1, C05-4
#[test]
fn a_read_fence_is_answered_in_the_terms_of_the_scope_not_of_the_group() {
    let rig = Rig::new(111);
    let (t, s) = (Tenant::new(), slot(30));
    let q = neighbour(&t);
    let engine = rig.open(&[30], limits(), 1);
    let mine = put(&engine, &t, s, 1, 0, 10, 1);
    let mut theirs = mine;
    for no in 2..=5u64 {
        theirs = put(&engine, &q, s, no, 0, 10 * no as i64, no);
    }
    let fenced = |index: u64, partial: bool| {
        let mut request = everything(&t);
        request.fence.min = vec![Cursor {
            group: mine.group,
            index,
        }];
        request.fence.allow_partial = partial;
        request
    };
    // a cursor of the scope's own is served at once
    let mut scan = engine
        .scan(&ctx(), &t.scope(), fenced(mine.index, false))
        .expect("the scope's own cursor");
    assert_eq!(values_of(&drain(&mut scan).expect("rows")), [1]);
    // a cursor of another project's commit in the same group, and one beyond everything the group has, are answered
    // alike: the group's commit count is not something a scope can probe
    for index in [theirs.index - 1, theirs.index, theirs.index + 95] {
        let fault = scan_until_deadline(&engine, &rig, fenced(index, false))
            .err()
            .unwrap_or_else(|| panic!("a fence at {index} was answered from the group's progress"));
        assert_eq!(fault.code(), Code::Stale, "fence at {index}");
    }
    // allowed to be partial, they all serve what the scope may read, and the watermark is the scope's own
    for index in [theirs.index - 1, theirs.index + 95] {
        let mut scan =
            scan_until_deadline(&engine, &rig, fenced(index, true)).expect("a partial scan");
        assert_eq!(scan.watermarks().expect("watermarks"), [mine]);
        assert_eq!(values_of(&drain(&mut scan).expect("rows")), [1]);
    }
    engine.close().ok();
}

// obligation: D12-3, D4-6, C05-1
#[test]
fn a_deny_published_in_one_group_and_not_yet_in_another_leaves_no_mixed_snapshot() {
    let rig = Rig::new(112);
    let t = Tenant::new();
    let (s1, s2) = (slot(30), slot(31));
    // group 31 sits on its syncs: a deny reaches its log but never gets durable, so it is never published there
    let held = ProbeState::new();
    let mut config = rig.config(&[30, 31], limits(), 1);
    {
        let (disk, state, held) = (rig.disk.clone(), rig.state.clone(), held.clone());
        config.disks = Box::new(move |s| {
            if s.get() == 31 {
                probe(&disk, &held)
            } else {
                probe(&disk, &state)
            }
        });
    }
    let engine = Engine::open(config).expect("open");
    let c1 = put(&engine, &t, s1, 1, 0, 10, 1);
    let c2 = put(&engine, &t, s2, 2, 0, 30, 2);
    let middle = DeletePredicate::Range {
        project: t.project,
        signal: Signal::Metric,
        start_ns: 20,
        end_ns: 50,
    };
    // the first read of a segment opens its handle under the domain's disk mutex, which a held sync keeps: open them first
    let mut warm = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("scan");
    assert_eq!(values_of(&drain(&mut warm).expect("rows")), [1, 2]);
    drop(warm);
    held.hold_syncs(true);
    let denier = {
        let (engine, cap) = (engine.clone(), admin(&t, 1));
        thread::spawn(move || engine.deny(&ctx(), &cap, &[middle]))
    };
    wait_until("group 30 to publish the deny", || {
        engine
            .deny_set(s1)
            .is_some_and(|set| set.hides(t.org, t.project, Signal::Metric, 30))
    });
    assert!(
        !engine
            .deny_set(s2)
            .expect("slot")
            .hides(t.org, t.project, Signal::Metric, 30),
        "group 31 published the deny while its sync was held"
    );
    // a scan over both groups: the deny published anywhere hides its rows everywhere, never a mix of the two groups
    let mut scan = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("scan");
    assert_eq!(scan.watermarks().expect("watermarks"), [c1]);
    assert_eq!(values_of(&drain(&mut scan).expect("rows")), [1]);
    // the per-series handle (the receipt lookup and the legacy read judge the same epochs)
    let handle = engine
        .read_at_least(&ctx(), &t.scope(), c2)
        .expect("a handle");
    let rows = handle
        .records(t.project, Signal::Metric, &series_key(&t, s2, 0))
        .expect("rows");
    assert!(
        rows.is_empty(),
        "a row the deny hides in group 30 was read in group 31"
    );
    // a fence on a commit group 31 has not published is not answered from the group's progress, and the partial scan
    // stays the scope's own view
    let mut request = everything(&t);
    request.fence.min = vec![Cursor {
        group: c2.group,
        index: c2.index + 1,
    }];
    let fault = scan_until_deadline(&engine, &rig, request.clone())
        .err()
        .expect("a fence ahead of the group was served");
    assert_eq!(fault.code(), Code::Stale);
    request.fence.allow_partial = true;
    let mut scan = scan_until_deadline(&engine, &rig, request).expect("a partial scan");
    assert_eq!(scan.watermarks().expect("watermarks"), [c1]);
    assert_eq!(values_of(&drain(&mut scan).expect("rows")), [1]);
    // a feed over both: the hidden commit of group 31 is neither a row nor progress
    let mut feed = engine
        .subscribe(
            &ctx(),
            &t.scope(),
            SubscribeRequest {
                projects: vec![t.project],
                signal: Signal::Metric,
                selectors: Vec::new(),
                after: vec![
                    Cursor {
                        group: c1.group,
                        index: 0,
                    },
                    Cursor {
                        group: c2.group,
                        index: 0,
                    },
                ],
            },
        )
        .expect("feed");
    let mut seen = Vec::new();
    loop {
        match poll(&mut feed, &rig) {
            Polled::Rows(d) => {
                assert_eq!(
                    d.through.index, c1.index,
                    "progress past what the scope may read"
                );
                assert_eq!(d.progress.tail, c1.index);
                seen.extend(values_of(&d.rows));
            }
            Polled::Idle => break,
            other => panic!("expected rows or idle, got {other:?}"),
        }
    }
    assert_eq!(seen, [1]);
    // the sync goes through: the deny completes, and the answer is the same
    held.hold_syncs(false);
    let done: Outcome<DenyCursor> = denier.join().expect("the denier");
    assert!(matches!(done, Outcome::Applied(_)), "{done:?}");
    let mut scan = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("scan");
    assert_eq!(values_of(&drain(&mut scan).expect("rows")), [1]);
    drop(feed);
    engine.close().ok();
}
