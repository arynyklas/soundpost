//! Live subscriptions: a real apply subscription of committed rows, with explicit gaps, freshness faults, revocation
//! and end of stream told apart (Task 1.7; contract C05, decisions D97 and D99).

mod group_support;
mod read_support;

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use group_support::*;
use read_support::*;
use sp_model::{Code, Cursor, Outcome, RouteSlot, Signal, Value};
use sp_sim::Clock;
use sp_storage::live::SubscribeRequest;
use sp_storage::scan::{ReadLimits, RowId};

fn reads(f: impl FnOnce(&mut ReadLimits)) -> ReadLimits {
    let mut reads = ReadLimits::default();
    f(&mut reads);
    reads
}

fn later(rig: &Rig, by: Duration) {
    rig.clock.advance_to(rig.clock.now_mono().plus(by));
}

fn from_start(t: &Tenant, s: RouteSlot) -> SubscribeRequest {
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

/// A commit of `n` records: series 0 to n-1 of the slot at `time_ns`, each with the value `base + i`.
fn commit_of(engine: &E, t: &Tenant, s: RouteSlot, no: u64, n: usize, time_ns: i64, base: u64) {
    let records = (0..n)
        .map(|i| {
            metric(
                t,
                s,
                i,
                time_ns + i as i64,
                Value::Count(base + i as u64),
                RETAIN,
            )
        })
        .collect();
    applied(engine.append(&ctx(), &t.scope(), &batch(t, s, no, base, records)));
}

// obligation: C05-3, O97-1, O99-1
#[test]
fn a_live_walk_delivers_every_kept_row_once_after_rechunking_and_reports_gaps() {
    // 1. a catch-up inside the lag limit: rows come from the window and from a sealed segment, in pages that are not
    // the commits (a commit of five records is split across pages), and a commit made during the walk comes once
    let rig = Rig::new(70);
    let t = Tenant::new();
    let s = slot(30);
    let engine = open_reads(
        &rig,
        &[30],
        reads(|r| {
            r.page_rows = 3;
            r.lag_commits = 8;
        }),
        1,
    );
    commit_of(&engine, &t, s, 1, 5, 100, 10); // entry 1: values 10..14
    commit_of(&engine, &t, s, 2, 1, 200, 20); // entry 2: value 20
    engine
        .cut_now(&ctx(), s)
        .expect("a cut")
        .expect("rows were sealed");
    commit_of(&engine, &t, s, 3, 4, 300, 30); // entry 3: values 30..33
    let mut feed = engine
        .subscribe(&ctx(), &t.scope(), from_start(&t, s))
        .expect("feed");
    let mut got: Vec<(RowId, u64)> = Vec::new();
    let mut pages = Vec::new();
    for _ in 0..2 {
        match poll(&mut feed, &rig) {
            Polled::Rows(d) => {
                assert!(d.rows.len() <= 3, "a page of {} rows", d.rows.len());
                assert_eq!(d.first, d.rows.first().expect("a row").id.cursor);
                assert_eq!(d.last, d.rows.last().expect("a row").id.cursor);
                assert!(d.through.index <= d.last.index);
                pages.push(d.rows.len());
                got.extend(d.rows.iter().map(|r| (r.id, r.value)));
            }
            other => panic!("expected rows, got {other:?}"),
        }
    }
    // a commit made while the walk is on
    commit_of(&engine, &t, s, 4, 2, 400, 40);
    loop {
        match poll(&mut feed, &rig) {
            Polled::Rows(d) => {
                pages.push(d.rows.len());
                got.extend(d.rows.iter().map(|r| (r.id, r.value)));
            }
            Polled::Idle => break,
            other => panic!("expected rows or idle, got {other:?}"),
        }
    }
    let values: Vec<u64> = got.iter().map(|(_, v)| *v).collect();
    assert_eq!(
        values,
        [10, 11, 12, 13, 14, 20, 30, 31, 32, 33, 40, 41],
        "pages {pages:?}"
    );
    let ids: BTreeSet<RowId> = got.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids.len(), got.len(), "a row came twice");
    assert!(pages.iter().all(|n| *n <= 3));

    // 2. past the lag limit in commits: the stream names the exact range it skips and resumes at the live tail
    let rig = Rig::new(71);
    let engine = open_reads(
        &rig,
        &[30],
        reads(|r| {
            r.page_rows = 3;
            r.lag_commits = 4;
        }),
        1,
    );
    for no in 1..=10u64 {
        commit_of(&engine, &t, s, no, 1, 10 * no as i64, no);
    }
    let mut feed = engine
        .subscribe(&ctx(), &t.scope(), from_start(&t, s))
        .expect("feed");
    match poll(&mut feed, &rig) {
        Polled::Gap(gap) => {
            assert_eq!(gap.group, E::group_of(s));
            assert_eq!((gap.from, gap.to), (1, 10));
            // the progress record reports the lag the subscriber had
            assert_eq!(gap.progress.tail, 10);
            assert_eq!(gap.progress.lag_commits, 10);
        }
        other => panic!("expected the gap, got {other:?}"),
    }
    assert!(matches!(poll(&mut feed, &rig), Polled::Idle));
    // the next commit is delivered once, at the tail, with a progress record that says the subscriber is level
    commit_of(&engine, &t, s, 11, 1, 110, 11);
    match poll(&mut feed, &rig) {
        Polled::Rows(d) => {
            assert_eq!(values_of(&d.rows), [11]);
            assert_eq!(d.rows[0].id.cursor.index, 11);
            assert_eq!(d.progress.lag_commits, 0);
            assert_eq!(d.progress.delivered, 11);
        }
        other => panic!("expected the row, got {other:?}"),
    }
    assert!(matches!(poll(&mut feed, &rig), Polled::Idle));

    // 3. past the lag limit in age: a subscriber that was not served for longer than the limit skips what it missed
    let rig = Rig::new(72);
    let engine = open_reads(
        &rig,
        &[30],
        reads(|r| r.lag_age = Duration::from_secs(10)),
        1,
    );
    commit_of(&engine, &t, s, 1, 1, 10, 1);
    let mut feed = engine
        .subscribe(&ctx(), &t.scope(), at_tail(&t))
        .expect("feed");
    commit_of(&engine, &t, s, 2, 1, 20, 2);
    commit_of(&engine, &t, s, 3, 1, 30, 3);
    later(&rig, Duration::from_secs(20));
    match poll(&mut feed, &rig) {
        Polled::Gap(gap) => {
            assert_eq!((gap.from, gap.to), (2, 3));
            assert!(gap.progress.lag_age >= Duration::from_secs(20));
        }
        other => panic!("expected the gap, got {other:?}"),
    }
    // inside the limit nothing is skipped: the same two commits, served at once, come as rows
    let rig = Rig::new(73);
    let engine = open_reads(
        &rig,
        &[30],
        reads(|r| r.lag_age = Duration::from_secs(10)),
        1,
    );
    commit_of(&engine, &t, s, 1, 1, 10, 1);
    let mut feed = engine
        .subscribe(&ctx(), &t.scope(), at_tail(&t))
        .expect("feed");
    commit_of(&engine, &t, s, 2, 1, 20, 2);
    commit_of(&engine, &t, s, 3, 1, 30, 3);
    later(&rig, Duration::from_secs(5));
    assert_eq!(values_of(&ready_rows(&mut feed, &rig)), [2, 3]);
    engine.close().expect("close");
}

// obligation: C05-3
#[test]
fn a_feed_tells_rows_gaps_a_stale_group_and_the_end_of_the_stream_apart() {
    let rig = Rig::new(74);
    let t = Tenant::new();
    let s = slot(30);
    let engine = rig.open(&[30], limits(), 1);
    put(&engine, &t, s, 1, 0, 10, 1);
    let mut feed = engine
        .subscribe(&ctx(), &t.scope(), from_start(&t, s))
        .expect("feed");
    // rows, then quiet: nothing is ready is not the end
    assert_eq!(values_of(&ready_rows(&mut feed, &rig)), [1]);
    assert!(matches!(poll(&mut feed, &rig), Polled::Idle));

    // a group that latches cannot be read fresh: the feed says so, it does not go quiet or end
    rig.disk
        .with(|d| d.fail_next_sync_data(Path::new("data/g30/wal/seg-00000000000000000000")))
        .expect("arming the failure");
    match engine.append(&ctx(), &t.scope(), &one(&t, s, 2, 0, 20, 2)) {
        Outcome::Ambiguous(fault) => assert!(fault.latched(), "{fault:?}"),
        other => panic!("the failed sync was answered {other:?}"),
    }
    match poll(&mut feed, &rig) {
        Polled::Stale(fault) => {
            assert_eq!(fault.code(), Code::Unavailable);
            assert!(fault.latched() || !fault.retryable());
        }
        other => panic!("expected the freshness fault, got {other:?}"),
    }
    // still, not ended
    assert!(matches!(poll(&mut feed, &rig), Polled::Stale(_)));

    // the end of the stream is the engine closing
    engine.close().ok();
    assert!(matches!(poll(&mut feed, &rig), Polled::End));
    assert!(matches!(poll(&mut feed, &rig), Polled::End));
}

// obligation: C05-9
#[test]
fn a_live_page_is_immutable_and_carries_the_origin_cursors_of_its_rows() {
    let rig = Rig::new(75);
    let t = Tenant::new();
    let s = slot(30);
    let engine = open_reads(&rig, &[30], reads(|r| r.page_rows = 2), 1);
    commit_of(&engine, &t, s, 1, 3, 100, 10);
    let mut feed = engine
        .subscribe(&ctx(), &t.scope(), from_start(&t, s))
        .expect("feed");
    let item = feed
        .next_item(&expired(&rig))
        .expect("an item")
        .expect("rows");
    let sp_storage::live::FeedItem::Rows(change) = item else {
        panic!("rows");
    };
    let copy = rows_of(&change.page);
    assert_eq!(values_of(&copy), [10, 11]);
    assert_eq!(change.first, copy[0].id.cursor);
    assert_eq!(change.last, copy[1].id.cursor);
    assert_eq!(change.first.group, E::group_of(s));
    // the page covers part of commit 1 only, so the commit is not complete: `through` stays below it
    assert_eq!(
        change.through,
        Cursor {
            group: E::group_of(s),
            index: 0
        }
    );
    assert_eq!(change.progress.tail, 1);
    // a later commit and a seal change nothing of a page handed out
    commit_of(&engine, &t, s, 2, 2, 200, 20);
    engine
        .cut_now(&ctx(), s)
        .expect("a cut")
        .expect("rows were sealed");
    assert_eq!(rows_of(&change.page), copy);
    // and the rest comes in order, once
    assert_eq!(values_of(&ready_rows(&mut feed, &rig)), [12, 20, 21]);
    engine.close().expect("close");
}
