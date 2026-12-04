//! Helpers of the read-side tests of Task 1.7: scopes over several projects, scan requests, draining a scan and the
//! writes the tests read back. Not every test file uses everything.
#![allow(dead_code)]

use std::sync::Arc;

use sp_auth::testing::{issue_erase, issue_scope};
use sp_auth::{EraseCapability, Permission, PolicyEpoch, Scope};
use sp_model::{Cursor, Fault, Id, RouteSlot, Signal, Value};
use sp_storage::engine::Engine;
use sp_storage::scan::{ColumnValues, ReadFence, ReadLimits, RowId, Scan, ScanRequest};

use crate::group_support::{E, Rig, Tenant, applied, ctx, limits, one};

/// The `n`-th of many distinct project IDs.
pub fn project_id(n: u16) -> Id {
    let mut bytes = [0u8; 16];
    bytes[0] = 0xC0;
    bytes[1..3].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(bytes).expect("a nonzero id")
}

/// A scope of the tenant's organization that may read `projects` (and ingest into the tenant's project).
pub fn scope_over(t: &Tenant, projects: &[Id], epoch: u64) -> Scope {
    let mut grants: Vec<(Id, Permission)> = projects
        .iter()
        .map(|p| (*p, Permission::TelemetryRead))
        .collect();
    grants.push((t.project, Permission::TelemetryIngest));
    issue_scope(t.org, t.source, PolicyEpoch::new(epoch), &grants, &[])
}

/// The capability to deny data of the tenant's organization, issued at `epoch`.
pub fn admin(t: &Tenant, epoch: u64) -> EraseCapability {
    issue_erase(t.org, t.source, PolicyEpoch::new(epoch))
}

/// A raw scan of `signal` in `projects` over `[start_ns, end_ns)`.
pub fn request_of(projects: Vec<Id>, signal: Signal, start_ns: i64, end_ns: i64) -> ScanRequest {
    ScanRequest {
        projects,
        signal,
        start_ns,
        end_ns,
        selectors: Vec::new(),
        fence: ReadFence::default(),
    }
}

/// Every metric row of the tenant's project, whatever its time.
pub fn everything(t: &Tenant) -> ScanRequest {
    request_of(vec![t.project], Signal::Metric, i64::MIN, i64::MAX)
}

/// One row of a page, as the tests compare it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Got {
    pub id: RowId,
    pub time: i64,
    pub value: u64,
}

fn number(value: &Value) -> u64 {
    match value {
        Value::Count(n) => *n,
        Value::Float { bits } => *bits,
        Value::Histogram(h) => h.sum_bits,
    }
}

/// Every row of every page of `scan`, in the order delivered, until its end or its first fault.
pub fn drain(scan: &mut Scan) -> Result<Vec<Got>, Fault> {
    let mut out = Vec::new();
    while let Some(page) = scan.next_page(&ctx())? {
        let ColumnValues::Samples(values) = page.values() else {
            panic!("a metric page holds samples");
        };
        assert_eq!(page.row_ids().len(), page.times().len());
        assert_eq!(page.row_ids().len(), values.len());
        assert!(!page.is_empty(), "a page is never empty");
        for ((id, time), value) in page.row_ids().iter().zip(page.times()).zip(values) {
            out.push(Got {
                id: *id,
                time: *time,
                value: number(value),
            });
        }
    }
    Ok(out)
}

/// The values of `rows`, in order.
pub fn values_of(rows: &[Got]) -> Vec<u64> {
    rows.iter().map(|r| r.value).collect()
}

/// Appends one counter sample (series 0 of the slot) as batch `no` and returns its cursor.
pub fn put(
    engine: &E,
    t: &Tenant,
    s: RouteSlot,
    no: u64,
    series: usize,
    time_ns: i64,
    value: u64,
) -> Cursor {
    applied(engine.append(&ctx(), &t.scope(), &one(t, s, no, series, time_ns, value))).cursor
}

/// An engine over `slots` whose read side has the bounds `reads`.
pub fn open_reads(rig: &Rig, slots: &[u16], reads: ReadLimits, incarnation: u64) -> Arc<E> {
    let mut config = rig.config(slots, limits(), incarnation);
    config.reads = reads;
    Engine::open(config).unwrap_or_else(|e| panic!("open: {e}"))
}

/// Waits until `condition` holds (a test that waits for a thread to get somewhere), or panics after `WAIT`.
pub fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let started = std::time::Instant::now();
    while !condition() {
        assert!(started.elapsed() < WAIT, "timed out waiting for {what}");
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

/// How long a test waits for something that must happen.
pub const WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// A context that is over already: a call with it takes what is ready and otherwise answers `timeout`, so a test
/// polls a feed or a scan without waiting.
pub fn expired(rig: &Rig) -> sp_model::Ctx {
    sp_model::Ctx::background().child(&*rig.clock, std::time::Duration::ZERO)
}

/// The rows of a page of any metric scan or feed, in order.
pub fn rows_of(page: &sp_storage::scan::Page<'_>) -> Vec<Got> {
    let ColumnValues::Samples(values) = page.values() else {
        panic!("a metric page holds samples");
    };
    page.row_ids()
        .iter()
        .zip(page.times())
        .zip(values)
        .map(|((id, time), value)| Got {
            id: *id,
            time: *time,
            value: number(value),
        })
        .collect()
}

/// What a feed handed over, owned.
#[derive(Debug)]
pub struct Delivered {
    pub rows: Vec<Got>,
    pub first: Cursor,
    pub last: Cursor,
    pub through: Cursor,
    pub progress: sp_storage::live::Progress,
}

/// One poll of a feed.
#[derive(Debug)]
pub enum Polled {
    Rows(Delivered),
    Gap(sp_storage::live::Gap),
    Stale(Fault),
    Revoked,
    End,
    Idle,
}

/// Takes what the feed has ready now (see [`expired`]).
pub fn poll(feed: &mut sp_storage::live::Feed, rig: &Rig) -> Polled {
    use sp_storage::live::FeedItem;
    match feed.next_item(&expired(rig)) {
        Ok(Some(FeedItem::Rows(change))) => Polled::Rows(Delivered {
            rows: rows_of(&change.page),
            first: change.first,
            last: change.last,
            through: change.through,
            progress: change.progress,
        }),
        Ok(Some(FeedItem::Gap(gap))) => Polled::Gap(gap),
        Ok(Some(FeedItem::Stale(fault))) => Polled::Stale(fault),
        Ok(Some(FeedItem::Revoked)) => Polled::Revoked,
        Ok(None) => Polled::End,
        Err(fault) if fault.code() == sp_model::Code::Timeout => Polled::Idle,
        Err(fault) => panic!("a feed answered {fault:?}"),
    }
}

/// Every row the feed has ready now, until it has nothing ready (gaps, faults and revocation panic: the caller
/// expected none).
pub fn ready_rows(feed: &mut sp_storage::live::Feed, rig: &Rig) -> Vec<Got> {
    let mut out = Vec::new();
    loop {
        match poll(feed, rig) {
            Polled::Rows(d) => out.extend(d.rows),
            Polled::Idle => return out,
            other => panic!("expected rows or idle, the feed gave {other:?}"),
        }
    }
}
