//! A signal is read under the permission that names it, and every kind of the closed set reads back (Task 1.8b, Go
//! scenario inventory G1; controller ruling R-28; design section 4).

#![allow(clippy::type_complexity)]

mod gap_support;
mod group_support;
mod read_support;

use gap_support::*;
use group_support::*;
use sp_auth::Permission;
use sp_model::{Cursor, Signal};

const S: u16 = 5;

/// The permission that names each signal of the table of ruling R-28 (no restricted raw rows here).
fn naming(signal: Signal) -> Permission {
    match signal {
        Signal::ProfileChunk => Permission::ProfilesRead,
        Signal::ReplayChunk => Permission::ReplayRead,
        _ => Permission::TelemetryRead,
    }
}

// obligation: C05-12 kind=production
#[test]
fn a_scan_needs_the_permission_that_names_its_signal() {
    let rig = Rig::new(1101);
    let t = Tenant::new();
    let s = slot(S);
    let engine = rig.open(&[S], limits(), 1);
    let signals = [Signal::Log, Signal::ProfileChunk, Signal::ReplayChunk];
    // one commit of each, so that the watermark a scope sees says which of them it may read
    let commits: Vec<Cursor> = signals
        .iter()
        .enumerate()
        .map(|(n, kind)| put_kind(&engine, &t, s, n as u64 + 1, *kind, 10))
        .collect();
    for held in [
        Permission::TelemetryRead,
        Permission::ProfilesRead,
        Permission::ReplayRead,
        Permission::RawRead,
        Permission::ArtifactsRead,
        Permission::OrgAdmin,
    ] {
        let scope = reader(&t, &[held], &[]);
        for (n, signal) in signals.iter().enumerate() {
            let allowed = held == naming(*signal);
            let (rows, marks) = read_signal(&engine, &scope, &t, *signal);
            assert_eq!(
                rows,
                usize::from(allowed),
                "{held:?} reading {signal:?}: rows"
            );
            // no count and no watermark of what the scope may not read: the progress is that of its own commit only
            let expected = if allowed {
                vec![commits[n]]
            } else {
                Vec::new()
            };
            assert_eq!(marks, expected, "{held:?} reading {signal:?}: watermarks");
        }
    }
    // no permission implies another: the one that names a signal opens that signal only, and all of them together open all
    let everything = reader(
        &t,
        &[
            Permission::TelemetryRead,
            Permission::ProfilesRead,
            Permission::ReplayRead,
        ],
        &[],
    );
    for signal in signals {
        assert_eq!(read_signal(&engine, &everything, &t, signal).0, 1);
    }
    engine.close().ok();
}

// obligation: C05-12 kind=production
#[test]
fn a_restricted_raw_row_needs_telemetry_read_and_raw_read_and_the_reader_grant_of_its_named_source()
{
    use sp_model::SourceClass;
    let (structured, raw) = (
        SourceClass::Structured.code(),
        SourceClass::RestrictedRaw.code(),
    );
    let rig = Rig::new(1102);
    let a = Tenant::new();
    let b = Tenant { source: id(9), ..a };
    let s = slot(S);
    let engine = rig.open(&[S], limits(), 1);
    let log = |t: &Tenant, no: u64, class: u8| {
        let record = record_of(t, s, Signal::Log, no as usize, 10 + no as i64, b"line");
        applied(engine.append(&ctx(), &t.scope(), &classed(t, s, no, class, vec![record]))).cursor
    };
    // commit 1: a structured log line; 2: a restricted-raw line of source A; 3: a restricted-raw line of source B
    let (open, raw_a, raw_b) = (log(&a, 1, structured), log(&a, 2, raw), log(&b, 3, raw));
    let (name_a, name_b) = (source_name(a.source), source_name(b.source));
    let rows_marks = |scope| read_signal(&engine, &scope, &a, Signal::Log);
    let (tel, rawp) = (Permission::TelemetryRead, Permission::RawRead);

    // telemetry.read opens the structured lines and none of the restricted ones
    assert_eq!(rows_marks(reader(&a, &[tel], &[])), (1, vec![open]));
    // raw.read alone, or a reader grant alone, opens nothing: no row, no count, no watermark
    assert_eq!(rows_marks(reader(&a, &[rawp], &[])), (0, Vec::new()));
    assert_eq!(rows_marks(reader(&a, &[], &[&name_a])), (0, Vec::new()));
    // each of the three missing hides the restricted rows: without telemetry.read nothing at all is visible (restricted
    // raw read is additional to telemetry read), without raw.read, or without the grant of the source, the structured
    // line only
    assert_eq!(
        rows_marks(reader(&a, &[rawp], &[&name_a, &name_b])),
        (0, Vec::new())
    );
    assert_eq!(
        rows_marks(reader(&a, &[tel], &[&name_a, &name_b])),
        (1, vec![open])
    );
    assert_eq!(rows_marks(reader(&a, &[tel, rawp], &[])), (1, vec![open]));
    // the grant of another source opens nothing of source A's
    assert_eq!(
        rows_marks(reader(&a, &[tel, rawp], &["some-other-source"])),
        (1, vec![open])
    );
    // all three open source A's lines, and neither source B's nor anyone else's
    assert_eq!(
        rows_marks(reader(&a, &[tel, rawp], &[&name_a])),
        (2, vec![raw_a])
    );
    assert_eq!(
        rows_marks(reader(&a, &[tel, rawp], &[&name_a, &name_b])),
        (3, vec![raw_b])
    );
    engine.close().ok();
}

// obligation: C05-12 kind=production
#[test]
fn a_feed_needs_the_permission_that_names_its_signal() {
    let rig = Rig::new(1103);
    let t = Tenant::new();
    let s = slot(S);
    let engine = rig.open(&[S], limits(), 1);
    put_kind(&engine, &t, s, 1, Signal::ProfileChunk, 10);
    put_kind(&engine, &t, s, 2, Signal::Log, 20);

    // a feed of profile chunks resumed at the start of the group: catch-up and live rows, for the scope that holds
    // profiles.read only
    let mut feed = feed_from_start(
        &engine,
        &reader(&t, &[Permission::ProfilesRead], &[]),
        &t,
        s,
        Signal::ProfileChunk,
    );
    assert_eq!(ready_count(&mut feed, &rig), 1, "the catch-up row");
    put_kind(&engine, &t, s, 3, Signal::ProfileChunk, 30);
    wait_until("the live row", || {
        matches!(seen(&mut feed, &rig), Seen::Rows(1))
    });

    // telemetry.read opens no profile chunk, caught up or live, and no gap, lag or progress either
    let mut feed = feed_from_start(
        &engine,
        &reader(&t, &[Permission::TelemetryRead], &[]),
        &t,
        s,
        Signal::ProfileChunk,
    );
    put_kind(&engine, &t, s, 4, Signal::ProfileChunk, 40);
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(seen(&mut feed, &rig), Seen::Idle);

    // the permission of a signal does not open the feed of another: profiles.read does not open the log
    let mut feed = feed_from_start(
        &engine,
        &reader(&t, &[Permission::ProfilesRead], &[]),
        &t,
        s,
        Signal::Log,
    );
    assert_eq!(seen(&mut feed, &rig), Seen::Idle);
    engine.close().ok();
}

fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let started = std::time::Instant::now();
    while !condition() {
        assert!(
            started.elapsed() < read_support::WAIT,
            "timed out waiting for {what}"
        );
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

/// One record of every kind of the closed set, as batch `no` of the tenant: the `n`-th owner key of each kind.
fn every_kind(t: &Tenant, no: u64, n: usize) -> sp_model::NormalizedBatch {
    let s = slot(S);
    let records = Signal::ALL
        .iter()
        .map(|kind| {
            let body = format!("{kind:?} of batch {no}").into_bytes();
            record_of(
                t,
                s,
                *kind,
                n,
                1_000 + i64::from(kind.code()) + no as i64,
                &body,
            )
        })
        .collect();
    batch(t, s, no, no, records)
}

/// Every record of `batch` reads back from `engine` exactly as it was appended, under the cursor of its commit.
fn assert_reads_back(
    engine: &E,
    t: &Tenant,
    appended: &sp_model::NormalizedBatch,
    cursor: Cursor,
    when: &str,
) {
    let scope = reader(
        t,
        &[
            Permission::TelemetryRead,
            Permission::ProfilesRead,
            Permission::ReplayRead,
        ],
        &[],
    );
    let handle = engine
        .read_at_least(&ctx(), &scope, cursor)
        .unwrap_or_else(|e| panic!("{when}: {e}"));
    for record in &appended.records {
        let found = handle
            .records(t.project, record.kind, &record.owner_key)
            .unwrap_or_else(|e| panic!("{when}: {e}"));
        let mine: Vec<_> = found.iter().filter(|r| r.batch == appended.batch).collect();
        assert_eq!(
            mine.len(),
            1,
            "{when}: the {:?} record of the batch is read back once",
            record.kind
        );
        assert_eq!(mine[0].record, *record, "{when}: {:?}", record.kind);
        assert_eq!(mine[0].cursor, cursor, "{when}: {:?}", record.kind);
    }
}

// obligation: D7.3-8 kind=production
#[test]
fn every_kind_of_a_batch_reads_back_identically_from_the_window_a_sealed_segment_and_after_a_restart()
 {
    assert_eq!(Signal::ALL.len(), 10, "the closed set of ten kinds");
    let rig = Rig::new(1104);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    let first = every_kind(&t, 1, 0);
    let c1 = applied(engine.append(&ctx(), &t.scope(), &first)).cursor;
    // the open window
    assert_reads_back(&engine, &t, &first, c1, "from the window");
    // a sealed segment
    engine
        .cut_now(&ctx(), slot(S))
        .expect("a cut")
        .expect("something to seal");
    assert_reads_back(&engine, &t, &first, c1, "from a sealed segment");
    // a second batch stays in the window while the first is sealed
    let second = every_kind(&t, 2, 1);
    let c2 = applied(engine.append(&ctx(), &t.scope(), &second)).cursor;
    assert_reads_back(
        &engine,
        &t,
        &second,
        c2,
        "the second batch, from the window",
    );
    engine.close().expect("close");

    // after a restart: the sealed batch from its segment, the other replayed into the window from the log
    let engine = rig.open(&[S], limits(), 2);
    assert_reads_back(&engine, &t, &first, c1, "after a restart, sealed");
    assert_reads_back(&engine, &t, &second, c2, "after a restart, replayed");
    engine.close().ok();
}
