//! A feed applies its selectors to catch-up and live rows exactly as a scan does, and a subscription opened while commits
//! land loses and repeats nothing (Task 1.8b, Go scenario inventory G7 and G10; rows `C05-13` and `O99-2`).

mod group_support;
mod read_support;

use std::time::Instant;

use group_support::*;
use read_support::*;
use sp_model::{Cursor, Signal};
use sp_storage::live::SubscribeRequest;
use sp_storage::scan::{ReadLimits, Selector};

const S: u16 = 12;

// obligation: C05-13 kind=production
#[test]
fn a_feed_applies_its_selectors_to_catch_up_and_live_rows_and_to_lag() {
    let rig = Rig::new(1401);
    let t = Tenant::new();
    let s = slot(S);
    // a small lag limit: a subscriber more than two commits behind skips with an announced gap
    let reads = ReadLimits {
        lag_commits: 2,
        ..ReadLimits::default()
    };
    let engine = open_reads(&rig, &[S], reads, 1);
    let wanted = Selector::OwnerKey(series_key(&t, s, 0));
    // series 0 is what the feed follows; the commits of series 1 are the group's other traffic
    let plan = [(0, 1), (1, 2), (1, 3), (1, 4), (1, 5), (0, 6), (1, 7)];
    let mut commits = Vec::new();
    for (no, (series, value)) in plan.iter().enumerate() {
        commits.push(put(
            &engine,
            &t,
            s,
            no as u64 + 1,
            *series,
            10 + no as i64,
            *value,
        ));
    }

    // a scan with the selector: the rows of series 0
    let mut selected = request_of(vec![t.project], Signal::Metric, i64::MIN, i64::MAX);
    selected.selectors = vec![wanted.clone()];
    let scanned =
        drain(&mut engine.scan(&ctx(), &t.scope(), selected).expect("a scan")).expect("rows");
    assert_eq!(values_of(&scanned), vec![1, 6]);

    // a feed with the same selector, resumed at the start: the catch-up rows are exactly those, and the commits it does not
    // select are not lag: there is no gap although five of the seven commits lie beyond the limit of two
    let request = SubscribeRequest {
        projects: vec![t.project],
        signal: Signal::Metric,
        selectors: vec![wanted.clone()],
        after: vec![Cursor {
            group: E::group_of(s),
            index: 0,
        }],
    };
    let mut feed = engine
        .subscribe(&ctx(), &t.scope(), request)
        .expect("a feed");
    let Polled::Rows(caught_up) = poll(&mut feed, &rig) else {
        panic!("the catch-up rows were expected first");
    };
    assert_eq!(
        values_of(&caught_up.rows),
        vec![1, 6],
        "the selector is applied to the catch-up rows"
    );
    // progress is that of the commits the feed selects: unrelated traffic after them moves neither it nor the lag
    assert_eq!(caught_up.through, commits[5]);
    assert_eq!(caught_up.progress.tail, commits[5].index);
    assert_eq!(caught_up.progress.lag_commits, 0);
    assert!(matches!(poll(&mut feed, &rig), Polled::Idle));

    // live: a flood of commits the selector rules out is neither delivered nor lag nor a gap
    for no in 0..6u64 {
        put(&engine, &t, s, 100 + no, 1, 100 + no as i64, 1_000 + no);
    }
    assert!(
        matches!(poll(&mut feed, &rig), Polled::Idle),
        "not delivered, not lag"
    );
    // a commit it selects is delivered, alone, with no lag
    let wanted_commit = put(&engine, &t, s, 200, 0, 200, 2_000);
    let Polled::Rows(live) = poll(&mut feed, &rig) else {
        panic!("the live row was expected");
    };
    assert_eq!(values_of(&live.rows), vec![2_000]);
    assert_eq!(live.through, wanted_commit);
    assert_eq!(live.progress.lag_commits, 0);
    assert!(matches!(poll(&mut feed, &rig), Polled::Idle));
    engine.close().ok();
}

/// One round of the race: a feed resumed after `fence` is opened while another thread commits, and every commit after the
/// fence is delivered exactly once, in order.
fn round(seed: u64, commits: u64) {
    let rig = Rig::new(seed);
    let t = Tenant::new();
    let s = slot(S);
    let engine = rig.open(&[S], limits(), 1);
    let fence = put(&engine, &t, s, 1, 0, 1, 1);
    let writer = {
        let (engine, t) = (engine.clone(), t);
        std::thread::spawn(move || {
            for no in 2..=commits {
                put(&engine, &t, s, no, 0, no as i64, no);
            }
        })
    };
    // the opening fence is the cursor of the commit the subscriber has seen; commits land while the feed is registered
    let mut feed = engine
        .subscribe(
            &ctx(),
            &t.scope(),
            SubscribeRequest {
                projects: vec![t.project],
                signal: Signal::Metric,
                selectors: Vec::new(),
                after: vec![fence],
            },
        )
        .expect("a feed");
    let mut got = Vec::new();
    let started = Instant::now();
    while (got.len() as u64) < commits - 1 {
        assert!(started.elapsed() < WAIT, "timed out: delivered {got:?}");
        got.extend(values_of(&ready_rows(&mut feed, &rig)));
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    writer.join().expect("the writer");
    got.extend(values_of(&ready_rows(&mut feed, &rig)));
    let expected: Vec<u64> = (2..=commits).collect();
    assert_eq!(
        got, expected,
        "every commit after the fence, once, in order"
    );
    engine.close().ok();
}

// obligation: O99-2 kind=production
#[test]
fn a_commit_landing_while_a_feed_opens_is_delivered_exactly_once() {
    for round_no in 0..6 {
        round(1500 + round_no, 80);
    }
}
