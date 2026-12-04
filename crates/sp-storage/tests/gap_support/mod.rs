//! Helpers of the Task 1.8b gap tests: records of every kind, readers that hold exactly some permissions, and the
//! counting reads of scans and feeds whose pages hold bodies. Not every test file uses everything.
#![allow(dead_code)]

use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch, Scope, SourceName};
use sp_model::{Cursor, Fault, Id, NormalizedBatch, Payload, Record, RouteSlot, Signal, Value};
use sp_storage::live::{Feed, FeedItem, SubscribeRequest};
use sp_storage::scan::Scan;

use crate::group_support::{ADMITTED, E, RETAIN, Rig, Tenant, applied, batch, ctx, id};
use crate::read_support::{expired, request_of};

/// A record of `kind` routed to `slot`: the `n`-th owner key of the kind that the routing hashes there, a counter for a
/// metric and `body` for every other kind, at `time_ns`.
pub fn record_of(
    t: &Tenant,
    slot: RouteSlot,
    kind: Signal,
    n: usize,
    time_ns: i64,
    body: &[u8],
) -> Record {
    let mut seen = 0usize;
    for i in 0u64.. {
        let key = format!("{}-{i}", kind.as_str()).into_bytes();
        if RouteSlot::owner(&t.org, &t.project, kind, &key) != slot {
            continue;
        }
        if seen == n {
            return Record {
                kind,
                owner_key: key,
                time_ns,
                admitted_ns: ADMITTED,
                retain_until_ns: RETAIN,
                payload: if kind == Signal::Metric {
                    Payload::Sample(Value::Count(n as u64 + 1))
                } else {
                    Payload::Body(body.to_vec())
                },
            };
        }
        seen += 1;
    }
    unreachable!("the routing hash reaches every slot")
}

/// The batch `no` of the tenant holding `records`, of the source class `class`.
pub fn classed(
    t: &Tenant,
    slot: RouteSlot,
    no: u64,
    class: u8,
    records: Vec<Record>,
) -> NormalizedBatch {
    let mut b = batch(t, slot, no, no, records);
    b.source_class = class;
    b
}

/// Appends one record of `kind` (series 0) as batch `no` and returns the cursor of its commit.
pub fn put_kind(
    engine: &E,
    t: &Tenant,
    slot: RouteSlot,
    no: u64,
    kind: Signal,
    time_ns: i64,
) -> Cursor {
    let record = record_of(
        t,
        slot,
        kind,
        0,
        time_ns,
        format!("{kind:?}-{no}").as_bytes(),
    );
    applied(engine.append(&ctx(), &t.scope(), &batch(t, slot, no, no, vec![record]))).cursor
}

/// A scope of a reader (not the writer) of the tenant's organization holding exactly `permissions` on the tenant's
/// project and the reader grants of the sources named `sources`.
pub fn reader(t: &Tenant, permissions: &[Permission], sources: &[&str]) -> Scope {
    let grants: Vec<(Id, Permission)> = permissions.iter().map(|p| (t.project, *p)).collect();
    let names: Vec<(Id, SourceName)> = sources
        .iter()
        .map(|s| (t.project, SourceName::new(s).expect("a source name")))
        .collect();
    issue_scope(t.org, id(77), PolicyEpoch::new(1), &grants, &names)
}

/// The name the storage seam gives the restricted source of the source ID `source` (ruling R-28).
pub fn source_name(source: Id) -> String {
    source.to_string()
}

/// The rows of every page of a scan, counted (a page of any signal), and the first fault of the scan if it had one.
pub fn count_rows(scan: &mut Scan) -> Result<usize, Fault> {
    let mut rows = 0;
    while let Some(page) = scan.next_page(&ctx())? {
        assert!(!page.is_empty(), "a page is never empty");
        rows += page.len();
    }
    Ok(rows)
}

/// A scan of `signal` over the tenant's project, every time.
pub fn scan_of(engine: &E, scope: &Scope, t: &Tenant, signal: Signal) -> Result<Scan, Fault> {
    engine.scan(
        &ctx(),
        scope,
        request_of(vec![t.project], signal, i64::MIN, i64::MAX),
    )
}

/// The rows a scan of `signal` returns to `scope`, and the watermarks it reports.
pub fn read_signal(engine: &E, scope: &Scope, t: &Tenant, signal: Signal) -> (usize, Vec<Cursor>) {
    let mut scan = scan_of(engine, scope, t, signal).expect("a scan");
    let rows = count_rows(&mut scan).expect("the rows");
    (rows, scan.watermarks().expect("the watermarks"))
}

/// A feed of `signal` that resumes at the start of `slot`'s group (every commit is catch-up).
pub fn feed_from_start(
    engine: &E,
    scope: &Scope,
    t: &Tenant,
    slot: RouteSlot,
    signal: Signal,
) -> Feed {
    engine
        .subscribe(
            &ctx(),
            scope,
            SubscribeRequest {
                projects: vec![t.project],
                signal,
                selectors: Vec::new(),
                after: vec![Cursor {
                    group: E::group_of(slot),
                    index: 0,
                }],
            },
        )
        .expect("a feed")
}

/// What one poll of a feed over any signal found.
#[derive(Debug, PartialEq, Eq)]
pub enum Seen {
    Rows(usize),
    Gap,
    Stale,
    Revoked,
    End,
    Idle,
}

/// Takes what the feed has ready now (a context that is over: see `read_support::expired`), counting the rows of a
/// page of any signal.
pub fn seen(feed: &mut Feed, rig: &Rig) -> Seen {
    match feed.next_item(&expired(rig)) {
        Ok(Some(FeedItem::Rows(change))) => Seen::Rows(change.page.len()),
        Ok(Some(FeedItem::Gap(_))) => Seen::Gap,
        Ok(Some(FeedItem::Stale(_))) => Seen::Stale,
        Ok(Some(FeedItem::Revoked)) => Seen::Revoked,
        Ok(None) => Seen::End,
        Err(fault) if fault.code() == sp_model::Code::Timeout => Seen::Idle,
        Err(fault) => panic!("a feed answered {fault:?}"),
    }
}

/// Every row the feed has ready now, until it has nothing ready (anything but rows panics).
pub fn ready_count(feed: &mut Feed, rig: &Rig) -> usize {
    let mut total = 0;
    loop {
        match seen(feed, rig) {
            Seen::Rows(n) => total += n,
            Seen::Idle => return total,
            other => panic!("expected rows or idle, the feed gave {other:?}"),
        }
    }
}
