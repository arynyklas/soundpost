//! Erasure by file generations through the engine (Task 1.8): the canary scan of every file after cleanup (raw and
//! through the format-aware decoders), receipts that outlive their rows, the guard and the leases that hold superseded
//! files, admission that resumes, rows that expire, the background verification of the production driver, and the
//! process-kill tests at the named steps of an erasure.

mod common;
mod erase_support;
mod group_support;
mod read_support;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use erase_support::*;
use group_support::*;
use read_support::*;
use sp_durablefs::DurableDisk;
use sp_model::{Code, Ctx, NormalizedBatch, Outcome, Receipt, Signal, Value};
use sp_sim::{Clock, Wall};
use sp_storage::deny::{DeletePredicate, DenyCursor};
use sp_storage::engine::Engine;
use sp_storage::erase::{CLEANUP_TARGET_NS, NOT_GUARANTEED};
use sp_storage::erase_guard::{EraseGuard, NoGuard};
use sp_storage::live::SubscribeRequest;
use sp_storage::residual::{FileClass, HeldReason};
use sp_storage::scan::{ReadLimits, ReadSite};

const S: u16 = 30;

fn committed(outcome: Outcome<DenyCursor>) -> DenyCursor {
    match outcome {
        Outcome::Applied(cursor) => cursor,
        other => panic!("the deny was answered {other:?}"),
    }
}

/// A batch of one marked log record: batch `no`, with `marker` in its body and its owner key, at `time_ns`.
fn log_batch(t: &Tenant, no: u64, marker: &[u8], time_ns: i64) -> NormalizedBatch {
    batch(
        t,
        slot(S),
        no,
        no,
        vec![marked(t, slot(S), marker, no as usize, time_ns)],
    )
}

fn put_log<X>(engine: &Engine<X>, t: &Tenant, no: u64, marker: &[u8], time_ns: i64) -> Receipt
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    applied(engine.append(&ctx(), &t.scope(), &log_batch(t, no, marker, time_ns)))
}

fn deny<X>(engine: &Engine<X>, t: &Tenant, predicates: &[DeletePredicate])
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    committed(engine.deny(&ctx(), &admin(t, 1), predicates));
}

fn retire(t: &Tenant) -> DeletePredicate {
    DeletePredicate::Project { project: t.project }
}

fn data(rig: &Rig) -> Vec<(String, Vec<u8>)> {
    sim_files(&rig.disk, "data")
}

// obligation: O110-1, D12-6, D7.1-11 kind=production
#[test]
fn erased_bytes_are_absent_after_cleanup() {
    let rig = Rig::new(901);
    let t = Tenant::new();
    let dead = project_tenant(&t, project_id(7));
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &dead, 1, DEAD, 10);
    put_log(&engine, &dead, 2, DEAD, 20);
    // a cut: the canary is in a sealed segment page, and (batch 3) in a WAL frame the window still references
    engine
        .cut_now(&ctx(), slot(S))
        .expect("a cut")
        .expect("something to seal");
    put_log(&engine, &dead, 3, DEAD, 30);
    put_log(&engine, &t, 4, KEEP, 40);
    // a payload that is only ever rejected: batch 2 again, with other content
    let changed = batch(
        &dead,
        slot(S),
        2,
        99,
        vec![marked(&dead, slot(S), REJ, 0, 5)],
    );
    match engine.append(&ctx(), &dead.scope(), &changed) {
        Outcome::AppliedRejected(fault) if fault.code() == Code::Conflict => {}
        other => panic!("the changed batch was answered {other:?}"),
    }

    // the canary is present in every payload-bearing encoding this run exercised
    let before = data(&rig);
    let found = scan(&before, DEAD);
    assert!(
        found.wal_records > 0
            && found.segment_rows > 0
            && found.index_keys > 0
            && found.raw.iter().any(|p| p.contains("/wal/seg-"))
            && found.raw.iter().any(|p| p.ends_with(".seg")),
        "the canary is not in a WAL frame, a segment page and its index: {found:?}"
    );
    assert!(
        scan(&before, REJ).wal_records > 0,
        "the rejected payload is in the WAL"
    );
    assert!(
        found.other_raw.is_empty(),
        "the metadata holds no payload by construction: {found:?}"
    );
    // (the roots of earlier generations are superseded files too, and hold no payload)
    assert!(
        engine
            .residual()
            .superseded()
            .all(|f| f.class == FileClass::Root),
        "no payload-bearing file is superseded yet"
    );

    committed(engine.deny(&ctx(), &admin(&t, 1), &[retire(&dead)]));
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    assert!(report.complete && report.held.is_empty(), "{report:?}");
    assert_eq!(report.slots.len(), 1);
    assert!(report.slots[0].rows_erased >= 3, "{report:?}");
    assert_eq!(report.slots[0].to_file_generation, 2);

    // after cleanup, with no held file: absent everywhere, raw and decoded (WAL frames, pages, index structures)
    let after = data(&rig);
    for (what, needle) in [("erased", DEAD), ("rejected", REJ)] {
        let found = scan(&after, needle);
        assert!(
            found.nowhere(),
            "{what} bytes survived the cleanup: {found:?}"
        );
    }
    assert!(
        after.iter().any(|(path, _)| path.contains("/wal-2/")),
        "the new generation's WAL is in its own directory"
    );
    // the retained row moved into the new generation's segment, and the new WAL holds no frame
    let kept = scan(&after, KEEP);
    assert!(
        kept.segment_rows > 0 && kept.index_keys > 0,
        "the retained row is in a segment page of the new generation: {kept:?}"
    );
    assert_eq!(kept.wal_records, 0, "the new WAL is empty: {kept:?}");
    assert_eq!(kept.snapshots, 1, "one snapshot, the live generation's");
    assert!(engine.residual().is_clean(), "{:?}", engine.residual());
    let bodies = read_bodies(&engine, &t, i64::MIN, i64::MAX).expect("the retained rows");
    assert_eq!(bodies.len(), 1);
    assert!(bodies[0].windows(KEEP.len()).any(|w| w == KEEP));
    assert!(report.within_cleanup_target(), "{} ns", report.cleanup_ns);
    assert!(report.cleanup_ns <= CLEANUP_TARGET_NS);
    engine.close().ok();
}

/// A file with the canary in it, below a subdirectory of a member directory of the domain: domain, member directory,
/// subdirectory, file.
const DEEP: &str = "data/g30/wal/nested/deep.bin";

fn plant_deep_file(rig: &Rig) {
    use sp_sim::Disk;
    rig.disk.with(|d| {
        let file = d.create(std::path::Path::new(DEEP)).expect("create");
        d.write_all_at(file, 0, b"xx CANARY-DEAD-5d1c9a7e xx")
            .expect("write");
        d.sync_data(file).expect("sync");
    });
}

// The mutation proof of the gate's recursion (review of Task 1.8): a canary placed two levels below a member directory,
// after cleanup, is found by the raw scan of both walks. A gate that stopped at the member directories would pass
// here and fail this test.
/// The paths of every file under the domain, as the walk lists them (the gate's scan is not run).
fn data_paths(rig: &Rig) -> Vec<String> {
    sim_files(&rig.disk, "data")
        .into_iter()
        .map(|(path, _)| path)
        .collect()
}

/// The message of a gate that failed (panicked); a gate that passed is a failure of the test.
fn gate_failure(result: std::thread::Result<Found>) -> String {
    match result {
        Ok(found) => panic!("the gate passed over a canary two levels deep: {found:?}"),
        Err(payload) => payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .unwrap_or_default(),
    }
}

// obligation: O110-1 kind=production
#[test]
fn the_canary_gate_fails_on_a_file_two_levels_deep() {
    let rig = Rig::new(903);
    let t = Tenant::new();
    let dead = project_tenant(&t, project_id(7));
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &dead, 1, DEAD, 10);
    put_log(&engine, &t, 2, KEEP, 20);
    committed(engine.deny(&ctx(), &admin(&t, 1), &[retire(&dead)]));
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    assert!(report.complete && report.held.is_empty(), "{report:?}");
    assert!(scan(&data(&rig), DEAD).nowhere(), "clean after cleanup");

    // the simulated disk's walk reaches the file, and the gate fails on it: no known format (it fails closed)
    plant_deep_file(&rig);
    assert!(
        data_paths(&rig)
            .iter()
            .any(|path| path.matches('/').count() >= DEEP.matches('/').count()),
        "the walk did not go two levels below a member directory"
    );
    let gate = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        scan(&sim_files(&rig.disk, "data"), DEAD)
    }));
    assert!(
        gate_failure(gate).contains("nested/deep.bin"),
        "the gate did not fail on the deep file"
    );

    // the real file system's walk reaches it too
    let dir = std::env::temp_dir().join(format!("sp-canary-gate-{}", std::process::id()));
    let nested = dir.join("g30").join("wal").join("nested");
    std::fs::create_dir_all(&nested).expect("directories");
    std::fs::write(dir.join("g30").join("CURRENT"), b"pointer").expect("a top file");
    std::fs::write(nested.join("deep.bin"), b"xx CANARY-DEAD-5d1c9a7e xx").expect("the canary");
    let found = std::panic::catch_unwind(|| scan(&fs_files(&dir), DEAD));
    std::fs::remove_dir_all(&dir).expect("cleanup");
    assert!(
        gate_failure(found).contains("nested/deep.bin"),
        "the walk of a real directory did not fail on it"
    );
    engine.close().ok();
}

// A file the store did not write, below a subdirectory of a member directory, is listed by the residual inventory (as
// an unknown file, never as superseded: nothing the store does not own is removed).
// obligation: O110-4 kind=production
#[test]
fn the_residual_inventory_lists_a_file_below_a_subdirectory() {
    let rig = Rig::new(904);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &t, 1, KEEP, 10);
    plant_deep_file(&rig);
    let report = engine.residual();
    let listed: Vec<_> = report
        .files
        .iter()
        .filter(|f| f.path.ends_with("nested/deep.bin"))
        .collect();
    assert_eq!(listed.len(), 1, "{:?}", report.files);
    assert_eq!(listed[0].class, FileClass::Other);
    assert!(listed[0].live, "an unknown file is not reclaimed");
    // a reclamation leaves it where it is
    engine.reclaim(&ctx(), &NoGuard).expect("a reclamation");
    assert!(
        data_paths(&rig).iter().any(|p| p.ends_with("deep.bin")),
        "the unknown file was removed"
    );
    engine.close().ok();
}

// obligation: D6-8, D12-6, O110-3 kind=production
#[test]
fn a_historical_receipt_survives_erasure_without_its_rows() {
    let rig = Rig::new(902);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    let r1 = put_log(&engine, &t, 1, KEEP, 10);
    let r2 = put_log(&engine, &t, 2, DEAD, 20);
    let r3 = put_log(&engine, &t, 3, DEAD, 30);
    deny(
        &engine,
        &t,
        &[DeletePredicate::Range {
            project: t.project,
            signal: Signal::Log,
            start_ns: 15,
            end_ns: 35,
        }],
    );
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    assert!(report.complete, "{report:?}");
    assert_eq!(report.rows_erased, 2);
    assert!(scan(&data(&rig), DEAD).nowhere());
    let bodies = read_bodies(&engine, &t, i64::MIN, i64::MAX).expect("the rows");
    assert_eq!(
        bodies.len(),
        1,
        "only the row outside the denied range is left"
    );
    // the original receipts, deadlines included, are still returned: their rows are gone, the receipts are not
    for (no, receipt, marker, time) in [(1, r1, KEEP, 10), (2, r2, DEAD, 20), (3, r3, DEAD, 30)] {
        let b = log_batch(&t, no, marker, time);
        let found = engine
            .lookup_receipt(&ctx(), &t.scope(), &request(&t, &b))
            .unwrap_or_else(|e| panic!("the receipt of batch {no}: {e}"));
        assert_eq!(found, receipt, "batch {no}");
    }
    // and the lookup did not bring a row back
    assert_eq!(
        read_bodies(&engine, &t, i64::MIN, i64::MAX)
            .expect("the rows")
            .len(),
        1
    );
    engine.close().ok();
}

// obligation: O110-3 kind=production
#[test]
fn a_rejected_payload_before_the_cut_is_erased_too() {
    let rig = Rig::new(903);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &t, 1, KEEP, 10);
    // the same identity with changed content: an ordered, durable rejection whose payload is only in the WAL
    let changed = batch(&t, slot(S), 1, 99, vec![marked(&t, slot(S), REJ, 0, 5)]);
    match engine.append(&ctx(), &t.scope(), &changed) {
        Outcome::AppliedRejected(fault) if fault.code() == Code::Conflict => {}
        other => panic!("the changed batch was answered {other:?}"),
    }
    let before = scan(&data(&rig), REJ);
    assert!(
        before.wal_records > 0,
        "the rejected payload is in the WAL: {before:?}"
    );
    // nothing is denied: the erasure replaces the files all the same, and the WAL that held the rejection goes
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    assert!(report.complete, "{report:?}");
    assert_eq!(report.rows_erased, 0);
    let after = data(&rig);
    assert!(scan(&after, REJ).nowhere(), "{:?}", scan(&after, REJ));
    assert!(scan(&after, KEEP).segment_rows > 0);
    assert_eq!(
        read_bodies(&engine, &t, i64::MIN, i64::MAX)
            .expect("rows")
            .len(),
        1
    );
    engine.close().ok();
}

// obligation: D12-6 kind=production
#[test]
fn a_mixed_batch_keeps_its_unerased_rows_after_erasure() {
    let rig = Rig::new(904);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    // two batches of four records each: the records at 20 and 30 are erased; batch 1 is sealed, batch 2 is in the window
    let mixed = |no: u64| {
        let mut records = Vec::new();
        for (i, (marker, time)) in [(KEEP, 10), (DEAD, 20), (DEAD, 30), (KEEP, 40)]
            .into_iter()
            .enumerate()
        {
            records.push(marked(&t, slot(S), marker, 4 * (no as usize - 1) + i, time));
        }
        batch(&t, slot(S), no, no, records)
    };
    applied(engine.append(&ctx(), &t.scope(), &mixed(1)));
    engine
        .cut_now(&ctx(), slot(S))
        .expect("a cut")
        .expect("something to seal");
    applied(engine.append(&ctx(), &t.scope(), &mixed(2)));
    deny(
        &engine,
        &t,
        &[DeletePredicate::Range {
            project: t.project,
            signal: Signal::Log,
            start_ns: 15,
            end_ns: 35,
        }],
    );
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    assert!(report.complete, "{report:?}");
    assert_eq!(report.rows_erased, 4);
    let slot_report = &report.slots[0];
    assert_eq!(
        slot_report.segments_rewritten, 1,
        "the sealed segment loses two rows"
    );
    assert_eq!(
        slot_report.segments_written, 1,
        "the window's rows are sealed by the erasure"
    );
    let after = data(&rig);
    assert!(scan(&after, DEAD).nowhere());
    let bodies = read_bodies(&engine, &t, i64::MIN, i64::MAX).expect("the rows");
    assert_eq!(
        bodies.len(),
        4,
        "each batch keeps the rows at 10 and 40: {bodies:?}"
    );
    assert!(
        bodies
            .iter()
            .all(|b| b.windows(KEEP.len()).any(|w| w == KEEP))
    );
    engine.close().ok();
}

// obligation: D12-5 kind=production
#[test]
fn admission_resumes_after_erasure_and_new_writes_outside_the_predicate_succeed() {
    let rig = Rig::new(905);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &t, 1, KEEP, 10);
    put_log(&engine, &t, 2, DEAD, 30);
    deny(
        &engine,
        &t,
        &[DeletePredicate::Range {
            project: t.project,
            signal: Signal::Log,
            start_ns: 20,
            end_ns: 50,
        }],
    );
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    assert!(report.complete, "{report:?}");
    let cut = report.slots[0].cut;
    // a write outside the erased predicate succeeds, and is the first entry of the new log
    let fresh = put_log(&engine, &t, 3, KEEP, 60);
    assert_eq!(
        fresh.cursor.index,
        cut + 1,
        "the new WAL starts after the cut"
    );
    // a write inside it is still refused, durably
    match engine.append(&ctx(), &t.scope(), &log_batch(&t, 4, DEAD, 30)) {
        Outcome::AppliedRejected(fault) if fault.code() == Code::Forbidden => {}
        other => panic!("a write inside the denied range was answered {other:?}"),
    }
    // after a restart everything is where the erasure left it
    engine.close().expect("close");
    let engine = rig.open(&[S], limits(), 2);
    let bodies = read_bodies(&engine, &t, i64::MIN, i64::MAX).expect("the rows");
    assert_eq!(
        bodies.len(),
        2,
        "the row at 10 and the new row at 60: {bodies:?}"
    );
    let found = engine
        .lookup_receipt(
            &ctx(),
            &t.scope(),
            &request(&t, &log_batch(&t, 3, KEEP, 60)),
        )
        .expect("the receipt of the new write");
    assert_eq!(found, fresh);
    engine.close().ok();
}

// obligation: D12-12 kind=production
#[test]
fn erase_expired_erases_the_rows_past_their_deadline_and_keeps_every_receipt() {
    let rig = Rig::new(906);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    // two log rows with a 7 day deadline and one metric row with a 30 day deadline
    let r1 = put_log(&engine, &t, 1, DEAD, 10);
    let r2 = put_log(&engine, &t, 2, DEAD, 20);
    let metric_batch = one(&t, slot(S), 3, 0, 30, 7);
    let r3 = applied(engine.append(&ctx(), &t.scope(), &metric_batch));
    assert!(!scan(&data(&rig), DEAD).nowhere());
    let eight_days = Wall::from_nanos(ADMITTED + 8 * 24 * 3600 * 1_000_000_000);
    let report = engine
        .erase_expired(&ctx(), eight_days, &admin(&t, 1), &NoGuard)
        .expect("erased");
    assert!(report.complete, "{report:?}");
    assert_eq!(
        report.rows_erased, 2,
        "the two log rows are past their deadline: {report:?}"
    );
    assert!(scan(&data(&rig), DEAD).nowhere());
    // the metric row, whose deadline has not passed, stays
    let mut scan_all = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("a scan");
    let rows = drain(&mut scan_all).expect("rows");
    assert_eq!(values_of(&rows), [7]);
    // and every receipt is returned until its own dedup_until, rows or no rows
    let b1 = log_batch(&t, 1, DEAD, 10);
    let b2 = log_batch(&t, 2, DEAD, 20);
    for (b, expected) in [(&b1, r1), (&b2, r2), (&metric_batch, r3)] {
        let found = engine
            .lookup_receipt(&ctx(), &t.scope(), &request(&t, b))
            .expect("the receipt");
        assert_eq!(found, expected);
    }
    engine.close().ok();
}

// obligation: D12-12 kind=production
#[test]
fn a_sample_erased_for_its_deadline_no_longer_decides_the_equal_time_rule() {
    let rig = Rig::new(920);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    let day = 24 * 3600 * 1_000_000_000u64;
    let sample = |no: u64, value: u64, retain_until_ns: u64| {
        batch(
            &t,
            slot(S),
            no,
            no,
            vec![metric(
                &t,
                slot(S),
                0,
                30,
                Value::Count(value),
                retain_until_ns,
            )],
        )
    };
    // a sample with a short deadline: while its row exists, another value of the same series and time conflicts
    applied(engine.append(&ctx(), &t.scope(), &sample(1, 7, ADMITTED + 2 * day)));
    match engine.append(&ctx(), &t.scope(), &sample(2, 8, RETAIN)) {
        Outcome::AppliedRejected(fault) => assert_eq!(fault.code(), Code::Conflict),
        other => panic!("a conflicting sample was answered {other:?}"),
    }
    let report = engine
        .erase_expired(
            &ctx(),
            Wall::from_nanos(ADMITTED + 3 * day),
            &admin(&t, 1),
            &NoGuard,
        )
        .expect("erased");
    assert!(report.complete, "{report:?}");
    assert_eq!(report.rows_erased, 1, "{report:?}");
    // the row is gone from the series state too: the other value is admitted and is the one that is read
    applied(engine.append(&ctx(), &t.scope(), &sample(3, 8, RETAIN)));
    let mut scan_all = engine
        .scan(&ctx(), &t.scope(), everything(&t))
        .expect("a scan");
    let rows = drain(&mut scan_all).expect("rows");
    assert_eq!(values_of(&rows), [8]);
    engine.close().ok();
}

// obligation: O42-1 kind=production
#[test]
fn the_erase_report_names_what_it_cannot_guarantee() {
    let rig = Rig::new(907);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &t, 1, DEAD, 10);
    deny(&engine, &t, &[retire(&t)]);
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    assert!(report.complete);
    assert_eq!(report.not_guaranteed, NOT_GUARANTEED);
    let text = report.not_guaranteed.join(" | ");
    assert!(text.contains("freed blocks"), "{text}");
    assert!(text.contains("backups"), "{text}");
    // the report says files were removed; it never says the bytes of the freed blocks are gone
    assert!(!text.contains("physically erased"), "{text}");
    engine.close().ok();
}

/// A guard that holds the WAL files (a legal hold, a backup being taken).
struct HoldWal;

impl EraseGuard for HoldWal {
    fn veto(&self, _path: &str, class: FileClass) -> Option<String> {
        (class == FileClass::Wal).then(|| "legal hold".to_owned())
    }
}

// obligation: O110-4 kind=production
#[test]
fn the_guard_veto_keeps_bytes_and_reports_held() {
    let rig = Rig::new(908);
    let t = Tenant::new();
    let dead = project_tenant(&t, project_id(7));
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &dead, 1, DEAD, 10);
    put_log(&engine, &t, 2, KEEP, 20);
    deny(&engine, &t, &[retire(&dead)]);
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &HoldWal)
        .expect("the erasure stands");
    assert!(!report.complete, "{report:?}");
    assert!(!report.held.is_empty());
    assert!(
        report.held.iter().all(|f| {
            f.class == FileClass::Wal
                && f.held == [HeldReason::Guard("legal hold".to_owned())]
                && !f.live
        }),
        "{report:?}"
    );
    // the bytes are kept: the old WAL still holds the canary, and the residual report names the files and why
    let found = scan(&data(&rig), DEAD);
    assert!(found.wal_records > 0, "{found:?}");
    assert!(
        found.raw.iter().all(|p| p.contains("/wal/seg-")),
        "{found:?}"
    );
    let residual = engine.residual();
    assert_eq!(residual.held().count(), report.held.len());
    assert!(
        residual
            .held()
            .all(|f| f.held == [HeldReason::Guard("legal hold".to_owned())])
    );
    // the logical state is the new generation's whatever is held: the project is denied, the staying row reads
    match engine.scan(
        &ctx(),
        &dead.scope(),
        request_of(vec![dead.project], Signal::Log, 0, 100),
    ) {
        Err(fault) => assert_eq!(fault.code(), Code::Forbidden),
        Ok(_) => panic!("a retired project was scanned"),
    }
    assert_eq!(
        read_bodies(&engine, &t, i64::MIN, i64::MAX)
            .expect("rows")
            .len(),
        1
    );
    // when the hold ends, the next reclamation removes what was kept
    let after = engine.reclaim(&ctx(), &NoGuard).expect("reclaimed");
    assert!(after.complete && after.files_removed > 0, "{after:?}");
    assert!(scan(&data(&rig), DEAD).nowhere());
    assert!(engine.residual().is_clean());
    engine.close().ok();
}

// obligation: O110-4, D7.1-11 kind=production
#[test]
fn a_pinned_reader_delays_reclamation_and_is_reported_held() {
    let rig = Rig::new(909);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &t, 1, KEEP, 10);
    put_log(&engine, &t, 2, DEAD, 20);
    put_log(&engine, &t, 3, KEEP, 30);
    // every row is sealed: the erasure reads no WAL frame, and a reader's handle is on the sealed segment
    engine
        .cut_now(&ctx(), slot(S))
        .expect("a cut")
        .expect("something to seal");
    deny(
        &engine,
        &t,
        &[DeletePredicate::Range {
            project: t.project,
            signal: Signal::Log,
            start_ns: 15,
            end_ns: 25,
        }],
    );
    // a reader holds the handle inside its positional read
    rig.state.hold_reads(true);
    let reader = {
        let (engine, scope, project) = (engine.clone(), t.scope(), t.project);
        thread::spawn(move || {
            let mut scan = engine.scan(
                &ctx(),
                &scope,
                request_of(vec![project], Signal::Log, i64::MIN, i64::MAX),
            )?;
            scan.next_page(&ctx())
                .map(|page| page.map_or(0, |p| p.len()))
        })
    };
    assert!(
        rig.state.wait_blocked_reads(1, WAIT),
        "the reader never got to its read"
    );
    // the erasure, with a context that the test lets expire while the reader holds its handle
    let eraser = {
        let engine = engine.clone();
        let cap = admin(&t, 1);
        let ctx = Ctx::background().child(&*rig.clock, Duration::from_secs(60));
        thread::spawn(move || engine.erase(&ctx, &cap, &NoGuard))
    };
    wait_until("the new generation to be live", || {
        engine
            .residual()
            .files
            .iter()
            .any(|f| f.live && f.class == FileClass::Wal && f.path.starts_with("wal-2/"))
    });
    rig.clock
        .advance_to(rig.clock.now_mono().plus(Duration::from_secs(120)));
    let report = eraser
        .join()
        .expect("the eraser")
        .expect("the erasure stands");
    assert!(!report.complete, "{report:?}");
    let held: Vec<_> = report
        .held
        .iter()
        .filter(|f| f.held.contains(&HeldReason::Lease))
        .collect();
    assert!(
        !held.is_empty(),
        "the leased file is reported held: {report:?}"
    );
    // the held file is still on the disk, with the bytes the erasure removed from the live generation
    let files = data(&rig);
    for file in &held {
        assert!(
            files
                .iter()
                .any(|(path, _)| path.ends_with(file.path.as_str())),
            "{} was removed while a reader held it",
            file.path
        );
    }
    let found = scan(&files, DEAD);
    assert!(
        found
            .raw
            .iter()
            .all(|path| held.iter().any(|f| path.ends_with(f.path.as_str()))),
        "erased bytes outside the held files: {found:?}"
    );
    assert!(engine.residual().held().count() >= held.len());
    // the reader lets go (a view of the replaced generation is `stale`, never an old file's rows past the erasure)
    rig.state.hold_reads(false);
    match reader.join().expect("the reader") {
        Ok(_) => {}
        Err(fault) => assert!(fault.retryable(), "{fault:?}"),
    }
    let after = engine.reclaim(&ctx(), &NoGuard).expect("reclaimed");
    assert!(after.complete, "{after:?}");
    assert!(scan(&data(&rig), DEAD).nowhere());
    assert!(engine.residual().is_clean());
    engine.close().ok();
}

// obligation: D7.1-11, O110-4 kind=production
#[test]
fn a_pinned_scan_is_stale_after_an_erasure_and_never_reads_the_replaced_files() {
    let rig = Rig::new(912);
    let t = Tenant::new();
    let dead = project_tenant(&t, project_id(7));
    let limits_of_reads = ReadLimits {
        page_rows: 1,
        ..ReadLimits::default()
    };
    let engine = open_reads(&rig, &[S], limits_of_reads, 1);
    put_log(&engine, &t, 1, KEEP, 10);
    put_log(&engine, &t, 2, KEEP, 20);
    put_log(&engine, &t, 3, KEEP, 30);
    put_log(&engine, &dead, 4, DEAD, 40);
    engine
        .cut_now(&ctx(), slot(S))
        .expect("a cut")
        .expect("something to seal");
    // a scan pins the view of file generation 1 and takes its first page; two more pages are behind it
    let mut scan = engine
        .scan(
            &ctx(),
            &t.scope(),
            request_of(vec![t.project], Signal::Log, i64::MIN, i64::MAX),
        )
        .expect("a scan");
    let first = scan
        .next_page(&ctx())
        .expect("the first page")
        .expect("a page");
    assert_eq!(first.len(), 1);
    deny(&engine, &t, &[retire(&dead)]);
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    assert!(report.complete, "{report:?}");
    // the pinned scan reads through a view of replaced files: the era check answers the retryable `stale`, on every
    // page after, and never serves rows from a file the erasure replaced or removed
    for _ in 0..2 {
        match scan.next_page(&ctx()) {
            Err(fault) => {
                assert_eq!(fault.code(), Code::Stale, "{fault:?}");
                assert!(fault.retryable(), "{fault:?}");
            }
            Ok(page) => panic!(
                "a pinned scan read through the replaced generation: {:?}",
                page.map(|p| p.len())
            ),
        }
    }
    // a new scan reads the new generation
    let bodies = read_bodies(&engine, &t, i64::MIN, i64::MAX).expect("the retained rows");
    assert_eq!(bodies.len(), 3, "{bodies:?}");
    engine.close().ok();
}

/// A guard that records what it is asked about, and vetoes all of it.
struct HoldAll(Mutex<Vec<(String, FileClass)>>);

impl EraseGuard for HoldAll {
    fn veto(&self, path: &str, class: FileClass) -> Option<String> {
        self.0
            .lock()
            .expect("the record")
            .push((path.to_owned(), class));
        Some("hold".to_owned())
    }
}

// The guard governs the physical removal of superseded files (decision D110, row O110-4: "a guard veto keeps the bytes
// and reports held"): staging a generation only creates files and removes nothing, so there is nothing to ask about
// before it, and a veto never stops the logical erasure (the new generation is live whatever is held).
// obligation: O110-4 kind=production
#[test]
fn the_guard_is_asked_about_every_superseded_file_and_only_those_and_a_veto_of_all_still_erases_logically()
 {
    let rig = Rig::new(913);
    let t = Tenant::new();
    let dead = project_tenant(&t, project_id(7));
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &dead, 1, DEAD, 10);
    put_log(&engine, &t, 2, KEEP, 20);
    engine
        .cut_now(&ctx(), slot(S))
        .expect("a cut")
        .expect("something to seal");
    put_log(&engine, &dead, 3, DEAD, 30);
    deny(&engine, &t, &[retire(&dead)]);
    let guard = HoldAll(Mutex::new(Vec::new()));
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &guard)
        .expect("the erasure stands whatever the guard says");
    assert!(!report.complete && report.files_removed == 0, "{report:?}");
    let asked = guard.0.lock().expect("the record").clone();
    let residual = engine.residual();
    let superseded: BTreeSet<String> = residual.superseded().map(|f| f.path.clone()).collect();
    let live: BTreeSet<String> = residual
        .files
        .iter()
        .filter(|f| f.live)
        .map(|f| f.path.clone())
        .collect();
    assert!(!asked.is_empty());
    for (path, _) in &asked {
        assert!(
            superseded.contains(path) && !live.contains(path),
            "the guard was asked about {path}, which is not a superseded file"
        );
    }
    let asked_paths: BTreeSet<&String> = asked.iter().map(|(p, _)| p).collect();
    for file in residual.superseded() {
        assert!(
            asked_paths.contains(&file.path),
            "{} was never put to the guard",
            file.path
        );
    }
    assert!(
        asked.iter().any(|(_, c)| *c == FileClass::Wal)
            && asked.iter().any(|(_, c)| *c == FileClass::Segment),
        "the payload-bearing classes are asked about: {asked:?}"
    );
    // every vetoed file is still on the disk with its bytes; the live generation serves
    let files = data(&rig);
    for path in &superseded {
        assert!(
            files.iter().any(|(p, _)| p.ends_with(path.as_str())),
            "{path} was removed against a veto"
        );
    }
    assert!(scan(&files, DEAD).wal_records > 0);
    assert_eq!(
        read_bodies(&engine, &t, i64::MIN, i64::MAX)
            .expect("rows")
            .len(),
        1
    );
    // the hold ends: the next reclamation removes everything
    let after = engine.reclaim(&ctx(), &NoGuard).expect("reclaimed");
    assert!(after.complete && after.files_removed > 0, "{after:?}");
    assert!(scan(&data(&rig), DEAD).nowhere());
    engine.close().ok();
}

// obligation: O110-4, D7.1-11 kind=production
#[test]
fn a_reclamation_that_fails_keeps_tracking_the_readers_it_waits_for() {
    let rig = Rig::new(914);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &t, 1, KEEP, 10);
    put_log(&engine, &t, 2, DEAD, 20);
    put_log(&engine, &t, 3, KEEP, 30);
    engine
        .cut_now(&ctx(), slot(S))
        .expect("a cut")
        .expect("something to seal");
    deny(
        &engine,
        &t,
        &[DeletePredicate::Range {
            project: t.project,
            signal: Signal::Log,
            start_ns: 15,
            end_ns: 25,
        }],
    );
    // a reader holds the handle of the sealed segment inside its positional read
    rig.state.hold_reads(true);
    let reader = {
        let (engine, scope, project) = (engine.clone(), t.scope(), t.project);
        thread::spawn(move || {
            let mut scan = engine.scan(
                &ctx(),
                &scope,
                request_of(vec![project], Signal::Log, i64::MIN, i64::MAX),
            )?;
            scan.next_page(&ctx())
                .map(|page| page.map_or(0, |p| p.len()))
        })
    };
    assert!(
        rig.state.wait_blocked_reads(1, WAIT),
        "the reader never got to its read"
    );
    let eraser = {
        let engine = engine.clone();
        let cap = admin(&t, 1);
        let ctx = Ctx::background().child(&*rig.clock, Duration::from_secs(60));
        thread::spawn(move || engine.erase(&ctx, &cap, &NoGuard))
    };
    wait_until("the new generation to be live", || {
        engine
            .residual()
            .files
            .iter()
            .any(|f| f.live && f.class == FileClass::Wal && f.path.starts_with("wal-2/"))
    });
    // the reclamation waits for the reader (its context is the test's); its first removal then fails: the domain
    // latches (ruling R-14) and the erasure answers the fault
    rig.state.fail_next_remove();
    rig.clock
        .advance_to(rig.clock.now_mono().plus(Duration::from_secs(120)));
    let result = eraser.join().expect("the eraser");
    assert!(result.is_err(), "the unlink failed: {result:?}");
    // the reader still holds its file: the engine still tracks it, although the reclamation failed
    let leased = engine.residual().leased;
    assert!(
        leased.iter().any(|path| path.ends_with(".seg")),
        "the readers a failed reclamation waited for are forgotten: {leased:?}"
    );
    // a retry sees the same set
    let retry = {
        let engine = engine.clone();
        let ctx = Ctx::background().child(&*rig.clock, Duration::from_secs(60));
        thread::spawn(move || engine.reclaim(&ctx, &NoGuard))
    };
    rig.clock
        .advance_to(rig.clock.now_mono().plus(Duration::from_secs(120)));
    let _ = retry.join().expect("the retry");
    assert_eq!(
        engine.residual().leased,
        leased,
        "the retry saw another set"
    );
    rig.state.hold_reads(false);
    let _ = reader.join().expect("the reader");
    engine.close().ok();
}

// obligation: D7.1-11, O110-4, O110-14 kind=production
#[test]
fn a_page_built_before_an_erasure_is_not_handed_over_after_it() {
    let rig = Rig::new(915);
    let t = Tenant::new();
    let dead = project_tenant(&t, project_id(7));
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &t, 1, KEEP, 10);
    put_log(&engine, &dead, 2, DEAD, 20);
    put_log(&engine, &t, 3, KEEP, 30);
    engine
        .cut_now(&ctx(), slot(S))
        .expect("a cut")
        .expect("something to seal");
    deny(&engine, &t, &[retire(&dead)]);
    let (at_handoff, go) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    engine.set_read_hook(Some(Arc::new({
        let (at_handoff, go) = (at_handoff.clone(), go.clone());
        move |site| {
            if matches!(site, ReadSite::BeforeHandoff { .. }) {
                at_handoff.store(true, Ordering::SeqCst);
                wait_until("the erasure to be over", || go.load(Ordering::SeqCst));
            }
        }
    })));
    let reader = {
        let (engine, scope, project) = (engine.clone(), t.scope(), t.project);
        thread::spawn(move || {
            let mut scan = engine.scan(
                &ctx(),
                &scope,
                request_of(vec![project], Signal::Log, i64::MIN, i64::MAX),
            )?;
            scan.next_page(&ctx())
                .map(|page| page.map_or(0, |p| p.len()))
        })
    };
    wait_until("the page to be built", || at_handoff.load(Ordering::SeqCst));
    // the page is built from the files of file generation 1; the erasure replaces them before it is handed over
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    assert!(report.complete, "{report:?}");
    go.store(true, Ordering::SeqCst);
    let handed = reader.join().expect("the reader");
    engine.set_read_hook(None);
    match handed {
        Err(fault) => {
            assert_eq!(fault.code(), Code::Stale, "{fault:?}");
            assert!(fault.retryable(), "{fault:?}");
        }
        Ok(rows) => panic!("a page built from a replaced generation was handed over ({rows} rows)"),
    }
    engine.close().ok();
}

// obligation: D7.1-11, O110-13 kind=production
#[test]
fn a_manual_cut_is_refused_while_an_erasure_runs() {
    let rig = Rig::new(916);
    let t = Tenant::new();
    let dead = project_tenant(&t, project_id(7));
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &t, 1, KEEP, 10);
    put_log(&engine, &dead, 2, DEAD, 20);
    deny(&engine, &t, &[retire(&dead)]);
    // the erasure is held inside its staging
    rig.state.hold_syncs(true);
    let eraser = {
        let engine = engine.clone();
        let cap = admin(&t, 1);
        thread::spawn(move || engine.erase(&ctx(), &cap, &NoGuard))
    };
    assert!(
        rig.state.wait_blocked_syncs(1, WAIT),
        "the erasure never reached a sync"
    );
    let cutter = {
        let engine = engine.clone();
        thread::spawn(move || engine.cut_now(&ctx(), slot(S)))
    };
    let started = Instant::now();
    while !cutter.is_finished() && started.elapsed() < Duration::from_secs(2) {
        thread::sleep(Duration::from_millis(10));
    }
    let answered = cutter.is_finished();
    rig.state.hold_syncs(false);
    eraser.join().expect("the eraser").expect("erased");
    let cut = cutter.join().expect("the cutter");
    assert!(
        answered,
        "the cut waited for the erasure instead of being refused at the owner: {cut:?}"
    );
    match cut {
        Err(fault) => assert!(fault.retryable(), "{fault:?}"),
        Ok(done) => panic!("a cut ran during an erasure: {done:?}"),
    }
    engine.close().ok();
}

// A gate that skips what it cannot read or decode proves nothing: the canary scan fails on every file it cannot walk,
// read or decode, for each payload-bearing format (row `O110-1`).
// obligation: O110-1 kind=production
#[test]
#[should_panic(expected = "canary gate")]
fn the_canary_gate_fails_closed_on_an_undecodable_segment() {
    let files = vec![("data/g30/gen-1/x.seg".to_owned(), b"not a segment".to_vec())];
    let _ = scan(&files, DEAD);
}

// obligation: O110-1 kind=production
#[test]
#[should_panic(expected = "canary gate")]
fn the_canary_gate_fails_closed_on_an_undecodable_wal_block() {
    let mut bytes = vec![0u8; 1024];
    bytes[600..620].copy_from_slice(b"neither header nor 0");
    let files = vec![("data/g30/wal/seg-00000000000000000000".to_owned(), bytes)];
    let _ = scan(&files, DEAD);
}

// obligation: O110-1 kind=production
#[test]
#[should_panic(expected = "canary gate")]
fn the_canary_gate_fails_closed_on_an_undecodable_snapshot() {
    let files = vec![(
        "data/g30/gen-3/snapshot.spsn".to_owned(),
        b"not a snapshot".to_vec(),
    )];
    let _ = scan(&files, DEAD);
}

// obligation: O110-1 kind=production
#[test]
#[should_panic(expected = "canary gate")]
fn the_canary_gate_fails_closed_on_a_directory_it_cannot_list() {
    let rig = Rig::new(917);
    let _ = sim_files(&rig.disk, "data/no-such-directory");
}

// obligation: O110-1 kind=production
#[test]
#[should_panic(expected = "canary gate")]
fn the_canary_gate_fails_closed_on_a_real_directory_it_cannot_read() {
    let _ = fs_files(std::path::Path::new("/definitely/not/a/directory"));
}

// G9: before the root names them, every new sealed file is read back and checked against what was meant to be written.
// obligation: O110-15 kind=production
#[test]
fn a_new_sealed_file_that_does_not_read_back_is_never_named_by_a_cut() {
    let rig = Rig::new(918);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &t, 1, KEEP, 10);
    put_log(&engine, &t, 2, KEEP, 20);
    // the write of the segment does not take (one byte is altered, success is reported)
    rig.state.corrupt_next_write_of(".seg");
    let cut = engine.cut_now(&ctx(), slot(S));
    assert!(
        cut.is_err(),
        "a cut named a sealed file that does not read back: {cut:?}"
    );
    // the previous generation stays current: the rows are served and nothing of the staged generation is left
    assert_eq!(
        read_bodies(&engine, &t, i64::MIN, i64::MAX)
            .expect("rows")
            .len(),
        2
    );
    assert!(engine.residual().is_clean(), "{:?}", engine.residual());
    engine.close().ok();
    // and a restart serves them from the log
    let engine = rig.open(&[S], limits(), 2);
    assert_eq!(
        read_bodies(&engine, &t, i64::MIN, i64::MAX)
            .expect("rows")
            .len(),
        2
    );
    // the next cut seals them
    engine
        .cut_now(&ctx(), slot(S))
        .expect("a cut")
        .expect("something to seal");
    engine.close().ok();
}

// obligation: O110-15 kind=production
#[test]
fn a_new_file_of_an_erasure_that_does_not_read_back_leaves_the_previous_generation_current() {
    for (seed, suffix) in [(919u64, ".seg"), (920, ".spsn")] {
        let rig = Rig::new(seed);
        let t = Tenant::new();
        let dead = project_tenant(&t, project_id(7));
        let engine = rig.open(&[S], limits(), 1);
        put_log(&engine, &dead, 1, DEAD, 10);
        put_log(&engine, &t, 2, KEEP, 20);
        engine
            .cut_now(&ctx(), slot(S))
            .expect("a cut")
            .expect("something to seal");
        put_log(&engine, &t, 3, KEEP, 30);
        deny(&engine, &t, &[retire(&dead)]);
        let before: Vec<String> = engine
            .residual()
            .superseded()
            .map(|f| f.path.clone())
            .collect();
        rig.state.corrupt_next_write_of(suffix);
        let erased = engine.erase(&ctx(), &admin(&t, 1), &NoGuard);
        assert!(
            erased.is_err(),
            "{suffix}: an erasure named a file that does not read back: {erased:?}"
        );
        // the old generation still serves, the staged files are gone, and an erasure without the fault succeeds
        assert_eq!(
            read_bodies(&engine, &t, i64::MIN, i64::MAX)
                .expect("rows")
                .len(),
            2,
            "{suffix}"
        );
        let after: Vec<String> = engine
            .residual()
            .superseded()
            .map(|f| f.path.clone())
            .collect();
        assert_eq!(
            after, before,
            "{suffix}: the failed erasure left its staged files"
        );
        let report = engine
            .erase(&ctx(), &admin(&t, 1), &NoGuard)
            .expect("erased");
        assert!(report.complete, "{suffix}: {report:?}");
        assert!(scan(&data(&rig), DEAD).nowhere(), "{suffix}");
        engine.close().ok();
    }
}

// G6 (a): an erasure and a cut of one group are serialized by the owner; a cut running when the erasure is asked
// completes before the swap and nothing is published against the replaced generation.
// obligation: O110-13 kind=production
#[test]
fn an_erasure_asked_while_a_cut_runs_waits_for_it_and_publishes_over_its_generation() {
    let rig = Rig::new(921);
    let t = Tenant::new();
    let dead = project_tenant(&t, project_id(7));
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &dead, 1, DEAD, 10);
    put_log(&engine, &t, 2, KEEP, 20);
    deny(&engine, &t, &[retire(&dead)]);
    rig.state.hold_syncs(true);
    let cutter = {
        let engine = engine.clone();
        thread::spawn(move || engine.cut_now(&ctx(), slot(S)))
    };
    assert!(
        rig.state.wait_blocked_syncs(1, WAIT),
        "the cut never reached a sync"
    );
    let eraser = {
        let engine = engine.clone();
        let cap = admin(&t, 1);
        thread::spawn(move || engine.erase(&ctx(), &cap, &NoGuard))
    };
    thread::sleep(Duration::from_millis(200));
    rig.state.hold_syncs(false);
    let cut = cutter.join().expect("the cutter");
    let report = eraser
        .join()
        .expect("the eraser")
        .expect("the erasure stands");
    assert!(
        matches!(cut, Ok(Some(_))),
        "the cut that was running finished: {cut:?}"
    );
    assert!(report.complete, "{report:?}");
    // no erased byte in any file, the retained row is served once, and a restart serves the same
    assert!(scan(&data(&rig), DEAD).nowhere());
    assert_eq!(
        read_bodies(&engine, &t, i64::MIN, i64::MAX)
            .expect("rows")
            .len(),
        1
    );
    engine.close().ok();
    let engine = rig.open(&[S], limits(), 2);
    assert_eq!(
        read_bodies(&engine, &t, i64::MIN, i64::MAX)
            .expect("rows")
            .len(),
        1
    );
    assert!(scan(&data(&rig), DEAD).nowhere());
    engine.close().ok();
}

// G6 (b): a feed spanning an erasure delivers every kept row once and no erased row, and says so with a typed stale (or
// a gap) when it cannot go on; a new feed from where the old one stopped completes the walk.
// obligation: O110-14 kind=production
#[test]
fn a_feed_spanning_an_erasure_delivers_each_kept_row_once_and_no_erased_row() {
    let rig = Rig::new(922);
    let t = Tenant::new();
    let s = slot(S);
    let engine = open_reads(
        &rig,
        &[S],
        ReadLimits {
            page_rows: 2,
            ..ReadLimits::default()
        },
        1,
    );
    for no in 1..=3u64 {
        put(&engine, &t, s, no, 0, 100 * no as i64, no);
    }
    engine
        .cut_now(&ctx(), s)
        .expect("a cut")
        .expect("something to seal");
    for no in 4..=6u64 {
        put(&engine, &t, s, no, 0, 100 * no as i64, no);
    }
    let request = |after: Vec<sp_model::Cursor>| SubscribeRequest {
        projects: vec![t.project],
        signal: Signal::Metric,
        selectors: Vec::new(),
        after,
    };
    let mut feed = engine
        .subscribe(
            &ctx(),
            &t.scope(),
            request(vec![sp_model::Cursor {
                group: E::group_of(s),
                index: 0,
            }]),
        )
        .expect("a feed");
    let mut values: Vec<u64> = Vec::new();
    let mut through;
    match poll(&mut feed, &rig) {
        Polled::Rows(d) => {
            values.extend(d.rows.iter().map(|r| r.value));
            through = Some(d.through);
        }
        other => panic!("expected rows, got {other:?}"),
    }
    // the rows of 250..450 (values 3 and 4) are erased while the feed is mid-walk
    deny(
        &engine,
        &t,
        &[DeletePredicate::Range {
            project: t.project,
            signal: Signal::Metric,
            start_ns: 250,
            end_ns: 450,
        }],
    );
    let report = engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    assert!(report.complete, "{report:?}");
    let mut stale = false;
    loop {
        match poll(&mut feed, &rig) {
            Polled::Rows(d) => {
                values.extend(d.rows.iter().map(|r| r.value));
                through = Some(d.through);
            }
            Polled::Gap(_) => {}
            Polled::Stale(fault) => {
                assert_eq!(fault.code(), Code::Stale, "{fault:?}");
                assert!(fault.retryable(), "{fault:?}");
                stale = true;
                break;
            }
            Polled::Idle | Polled::End => break,
            Polled::Revoked => panic!("a feed of a kept project was revoked"),
        }
    }
    if stale {
        // the walk goes on from where the old feed stopped
        let mut again = engine
            .subscribe(
                &ctx(),
                &t.scope(),
                request(vec![through.expect("the first page was delivered")]),
            )
            .expect("a new feed");
        values.extend(ready_rows(&mut again, &rig).iter().map(|r| r.value));
    }
    values.sort_unstable();
    assert_eq!(
        values,
        vec![1, 2, 5, 6],
        "every kept row once, no erased row"
    );
    engine.close().ok();
}

// R-22 after an erasure: missing metadata is rebuilt from the generation's verified snapshot plus the certified suffix
// (exact receipts, hashes, cursors and rows); with that source incomplete the open refuses and creates nothing.
// obligation: O110-12 kind=production
#[test]
fn a_lost_metadata_database_after_an_erasure_is_rebuilt_from_the_snapshot_and_the_suffix() {
    let rig = Rig::new(923);
    let t = Tenant::new();
    let dead = project_tenant(&t, project_id(7));
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &dead, 1, DEAD, 10);
    let mut kept = vec![(
        log_batch(&t, 2, KEEP, 20),
        put_log(&engine, &t, 2, KEEP, 20),
    )];
    deny(&engine, &t, &[retire(&dead)]);
    engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    // a certified suffix above the snapshot's cut
    for no in 3..=4u64 {
        kept.push((
            log_batch(&t, no, KEEP, 10 * no as i64),
            put_log(&engine, &t, no, KEEP, 10 * no as i64),
        ));
    }
    engine.close().ok();
    let meta = "data/g30/meta-2/meta.redb";
    rig.disk.with(|d| {
        sp_sim::Disk::remove(d, std::path::Path::new(meta)).expect("remove the metadata")
    });
    let engine = rig.open(&[S], limits(), 2);
    for (batch, receipt) in &kept {
        let again = engine
            .lookup_receipt(&ctx(), &t.scope(), &request(&t, batch))
            .expect("a receipt");
        assert_eq!(again.cursor, receipt.cursor);
        assert_eq!(again.hash, receipt.hash);
    }
    assert_eq!(
        read_bodies(&engine, &t, i64::MIN, i64::MAX)
            .expect("rows")
            .len(),
        3
    );
    engine.close().ok();
}

// obligation: O110-12 kind=production
#[test]
fn a_lost_metadata_database_without_a_complete_source_is_refused_and_nothing_is_created() {
    let rig = Rig::new(924);
    let t = Tenant::new();
    let dead = project_tenant(&t, project_id(7));
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &dead, 1, DEAD, 10);
    put_log(&engine, &t, 2, KEEP, 20);
    deny(&engine, &t, &[retire(&dead)]);
    engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    let snapshot = engine
        .residual()
        .files
        .iter()
        .find(|f| f.live && f.class == FileClass::Snapshot)
        .map(|f| f.path.clone())
        .expect("the snapshot");
    engine.close().ok();
    let meta = "data/g30/meta-2/meta.redb";
    rig.disk.with(|d| {
        sp_sim::Disk::remove(d, std::path::Path::new(meta)).expect("remove the metadata");
        sp_sim::Disk::remove(d, &std::path::Path::new("data/g30").join(&snapshot))
            .expect("remove the snapshot");
    });
    match Engine::open(rig.config(&[S], limits(), 2)) {
        Err(fault) => assert_eq!(fault.code(), Code::Corrupt, "{fault:?}"),
        Ok(_) => panic!("an open served a domain whose metadata and snapshot are lost"),
    }
    assert!(
        !data(&rig)
            .iter()
            .any(|(path, _)| path.ends_with("meta-2/meta.redb")),
        "the refusing open created a metadata database"
    );
}

// G6: a handoff that fails mid-restage (the swap came after the page was built) re-stages: every kept row once, no
// erased row.
// obligation: O110-14 kind=production
#[test]
fn a_feed_whose_handoff_fails_after_an_erasure_restages_without_loss_or_duplicates() {
    let rig = Rig::new(925);
    let t = Tenant::new();
    let s = slot(S);
    let engine = open_reads(
        &rig,
        &[S],
        ReadLimits {
            page_rows: 2,
            ..ReadLimits::default()
        },
        1,
    );
    for no in 1..=6u64 {
        put(&engine, &t, s, no, 0, 100 * no as i64, no);
    }
    engine
        .cut_now(&ctx(), s)
        .expect("a cut")
        .expect("something to seal");
    let mut feed = engine
        .subscribe(
            &ctx(),
            &t.scope(),
            SubscribeRequest {
                projects: vec![t.project],
                signal: Signal::Metric,
                selectors: Vec::new(),
                after: vec![sp_model::Cursor {
                    group: E::group_of(s),
                    index: 0,
                }],
            },
        )
        .expect("a feed");
    let (at_handoff, go) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    engine.set_read_hook(Some(Arc::new({
        let (at_handoff, go) = (at_handoff.clone(), go.clone());
        move |site| {
            if matches!(site, ReadSite::FeedBeforeHandoff { .. }) {
                at_handoff.store(true, Ordering::SeqCst);
                wait_until("the erasure to be over", || go.load(Ordering::SeqCst));
            }
        }
    })));
    let clock = rig.clock.clone();
    let poller = thread::spawn(move || {
        let first = {
            let ctx = Ctx::background().child(&*clock, Duration::ZERO);
            match feed.next_item(&ctx) {
                Ok(Some(sp_storage::live::FeedItem::Stale(fault))) => Err(fault),
                Ok(Some(sp_storage::live::FeedItem::Rows(_))) => Ok(()),
                other => panic!("unexpected {:?}", other.map(|_| ())),
            }
        };
        (feed, first)
    });
    wait_until("the page to be built", || at_handoff.load(Ordering::SeqCst));
    deny(
        &engine,
        &t,
        &[DeletePredicate::Range {
            project: t.project,
            signal: Signal::Metric,
            start_ns: 250,
            end_ns: 450,
        }],
    );
    engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    go.store(true, Ordering::SeqCst);
    let (mut feed, first) = poller.join().expect("the poller");
    engine.set_read_hook(None);
    let fault = first.expect_err("the page built before the swap was handed over");
    assert_eq!(fault.code(), Code::Stale, "{fault:?}");
    // the feed goes on from where it stood: the staging was let go, the rest is selected again
    let mut values: Vec<u64> = Vec::new();
    loop {
        match poll(&mut feed, &rig) {
            Polled::Rows(d) => values.extend(d.rows.iter().map(|r| r.value)),
            Polled::Idle | Polled::End => break,
            Polled::Gap(_) | Polled::Stale(_) => {}
            Polled::Revoked => panic!("revoked"),
        }
    }
    values.sort_unstable();
    assert_eq!(
        values,
        vec![1, 2, 5, 6],
        "every kept row once, no erased row"
    );
    engine.close().ok();
}

// Canary and residual coverage: every file the store writes has a decoder or an explicit opaque classification, and
// a file of no known format fails the gate; the residual report has no unknown file after a full workload.
// obligation: O110-1 kind=production
#[test]
#[should_panic(expected = "canary gate")]
fn the_canary_gate_fails_closed_on_a_file_of_no_known_format() {
    let files = vec![("data/g30/mystery.bin".to_owned(), b"?".to_vec())];
    let _ = scan(&files, DEAD);
}

// obligation: O110-1 kind=production
#[test]
fn every_file_the_store_writes_has_a_classification_and_the_residual_report_knows_it() {
    let rig = Rig::new(926);
    let t = Tenant::new();
    let dead = project_tenant(&t, project_id(7));
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &dead, 1, DEAD, 10);
    put_log(&engine, &t, 2, KEEP, 20);
    engine
        .cut_now(&ctx(), slot(S))
        .expect("a cut")
        .expect("something to seal");
    deny(&engine, &t, &[retire(&dead)]);
    engine
        .erase(&ctx(), &admin(&t, 1), &NoGuard)
        .expect("erased");
    let found = scan(&data(&rig), DEAD);
    assert!(found.nowhere(), "{found:?}");
    let unknown: Vec<String> = engine
        .residual()
        .files
        .iter()
        .filter(|f| f.class == FileClass::Other)
        .map(|f| f.path.clone())
        .collect();
    assert!(unknown.is_empty(), "files of no known class: {unknown:?}");
    engine.close().ok();
}

// obligation: O15-2 kind=production
#[test]
fn the_production_driver_schedules_the_background_verification_pass() {
    let rig = Rig::new(910);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    put_log(&engine, &t, 1, KEEP, 10);
    engine
        .cut_now(&ctx(), slot(S))
        .expect("a cut")
        .expect("something to seal");
    assert!(matches!(engine.background_passes(slot(S)), Some((0, None))));
    // the startup pass begins after the delay, on the engine's own clock
    rig.clock
        .advance_to(rig.clock.now_mono().plus(Duration::from_secs(31)));
    wait_until("the startup pass", || {
        engine
            .background_passes(slot(S))
            .is_some_and(|(passes, _)| passes >= 1)
    });
    assert!(matches!(engine.background_passes(slot(S)), Some((_, None))));
    // a byte of a sealed file rots after the node is ready; the pass of the next day finds it and the store fails closed
    let victim = engine
        .residual()
        .files
        .iter()
        .find(|f| f.live && f.class == FileClass::Segment)
        .map(|f| f.path.clone())
        .expect("a sealed segment");
    rig.disk.with(|d| {
        use sp_sim::Disk;
        let path = std::path::PathBuf::from(format!("data/g{S:02}")).join(&victim);
        let file = d.open(&path).expect("the segment");
        let mut byte = [0u8; 1];
        d.read_exact_at(file, 140, &mut byte).expect("a byte");
        d.write_all_at(file, 140, &[byte[0] ^ 0x40]).expect("rot");
        d.sync_data(file).expect("sync");
    });
    rig.clock
        .advance_to(rig.clock.now_mono().plus(Duration::from_secs(25 * 3600)));
    wait_until("the pass to find the rot", || {
        engine
            .background_passes(slot(S))
            .is_some_and(|(_, fault)| fault.is_some())
    });
    let (_, fault) = engine.background_passes(slot(S)).expect("a slot");
    assert_eq!(fault.expect("a fault").code(), Code::Corrupt);
    engine.close().ok();
}

// ---------------------------------------------------------------------------------------------------------------
// Process kill at the named steps of an erasure

mod kill {
    use super::*;
    #[cfg(target_os = "linux")]
    use sp_durablefs::{HookCrash, LinuxDisk, child_scenario, report_result};
    #[cfg(target_os = "linux")]
    use sp_storage::engine::{Engine, EngineConfig};
    #[cfg(target_os = "linux")]
    use sp_storage::store::SharedCrash;

    /// The names of the steps of an erasure, in order (the crash points of `sp_storage::erase`).
    pub const POINTS: [&str; 4] = [
        "snapshot_sealed",
        "generation_staged",
        "root_committed",
        "reclaimed",
    ];

    #[cfg(target_os = "linux")]
    pub fn engine(
        root: &str,
        crash: SharedCrash,
        incarnation: u64,
    ) -> std::sync::Arc<Engine<LinuxDisk>> {
        let root = root.to_owned();
        Engine::open(EngineConfig {
            dir: "data".to_owned(),
            disks: Box::new(move |_| {
                LinuxDisk::new(&root).expect("a disk on the scratch directory")
            }),
            clock: super::group_support::clock(),
            slots: vec![slot(S)],
            limits: limits(),
            incarnation,
            crash,
            reads: sp_storage::scan::ReadLimits::default(),
            erase_guard: std::sync::Arc::new(sp_storage::erase_guard::NoGuard),
            on_reply: None,
        })
        .unwrap_or_else(|e| panic!("open: {e}"))
    }

    fn dead() -> Tenant {
        project_tenant(&Tenant::new(), project_id(7))
    }

    /// Writes the data, denies the dead project and erases: killed at `point` while the erasure runs.
    #[cfg(target_os = "linux")]
    fn blocked_run(root: &str, point: &str) -> String {
        // the open reclaims what an earlier erasure left behind and reports the point `reclaimed` as well: the
        // reclamation of this erasure is the second time it is reported
        let occurrence = if point == "reclaimed" { 2 } else { 1 };
        let hook = HookCrash::at_occurrence(point, occurrence, std::io::stdout());
        let engine = engine(root, SharedCrash::new(hook), 1);
        let (t, dead) = (Tenant::new(), dead());
        put_log(&engine, &dead, 1, DEAD, 10);
        put_log(&engine, &dead, 2, DEAD, 20);
        engine
            .cut_now(&ctx(), slot(S))
            .expect("a cut")
            .expect("something to seal");
        put_log(&engine, &dead, 3, DEAD, 30);
        put_log(&engine, &t, 4, KEEP, 40);
        let changed = batch(
            &dead,
            slot(S),
            2,
            99,
            vec![marked(&dead, slot(S), REJ, 0, 5)],
        );
        let _ = engine.append(&ctx(), &dead.scope(), &changed);
        deny(&engine, &t, &[retire(&dead)]);
        let erased = engine.erase(&ctx(), &admin(&t, 1), &NoGuard);
        format!("the erasure ended before {point}: {erased:?}")
    }

    /// A fresh process after the kill: it serves exactly one generation, the one the root named; it converges on rerun.
    #[cfg(target_os = "linux")]
    fn check(root: &str, point: &str) -> String {
        let engine = engine(root, SharedCrash::none(), 2);
        let (t, dead) = (Tenant::new(), dead());
        let dir = std::path::Path::new(root)
            .join("data")
            .join(format!("g{S:02}"));
        let residual = engine.residual();
        let committed = matches!(point, "root_committed" | "reclaimed");
        // never an old generation once the root named the new one, never the new one before
        let wanted = if committed { "wal-2/" } else { "wal/" };
        let live: Vec<&str> = residual
            .files
            .iter()
            .filter(|f| f.live && f.class == FileClass::Wal)
            .map(|f| f.path.as_str())
            .collect();
        if live.is_empty() || !live.iter().all(|p| p.starts_with(wanted)) {
            return format!("error: after {point} the live WAL is {live:?}, expected {wanted}");
        }
        let files = fs_files(&dir);
        let found = scan(&files, DEAD);
        let superseded: Vec<&str> = residual.superseded().map(|f| f.path.as_str()).collect();
        let in_live = found
            .raw
            .iter()
            .filter(|path| !superseded.iter().any(|s| path.ends_with(s)))
            .count();
        match point {
            "reclaimed" if !found.nowhere() => {
                return format!("error: bytes after reclaim: {found:?}");
            }
            "root_committed" if in_live != 0 => {
                return format!("error: the new generation serves erased bytes: {found:?}");
            }
            "snapshot_sealed" | "generation_staged" if found.wal_records == 0 => {
                return format!(
                    "error: the old generation lost its bytes before the commit: {found:?}"
                );
            }
            _ => {}
        }
        match engine.scan(
            &ctx(),
            &dead.scope(),
            request_of(vec![dead.project], Signal::Log, 0, 100),
        ) {
            Err(fault) if fault.code() == Code::Forbidden => {}
            _ => return "error: the retired project is not denied".to_owned(),
        }
        // rerun: converges on the same state, whatever the kill left
        let report = match engine.erase(&ctx(), &admin(&t, 1), &NoGuard) {
            Ok(report) if report.complete => report,
            other => return format!("error: the rerun gave {other:?}"),
        };
        let files = fs_files(&dir);
        for needle in [DEAD, REJ] {
            let found = scan(&files, needle);
            if !found.nowhere() {
                return format!("error: after the rerun {found:?}");
            }
        }
        if scan(&files, KEEP).segment_rows == 0 || !engine.residual().is_clean() {
            return "error: the staying row or the cleanliness is wrong after the rerun".to_owned();
        }
        match read_bodies(&engine, &t, i64::MIN, i64::MAX) {
            Ok(rows) if rows.len() == 1 => {}
            other => return format!("error: the staying rows read back {other:?}"),
        }
        // and the group takes writes again
        match engine.append(&ctx(), &t.scope(), &log_batch(&t, 5, KEEP, 50)) {
            Outcome::Applied(_) => {}
            other => return format!("error: a write after the rerun gave {other:?}"),
        }
        let _ = engine.close();
        format!("ok {}", report.slots.len())
    }

    #[cfg(target_os = "linux")]
    pub fn run_from_env() {
        let Some(scenario) = child_scenario() else {
            return;
        };
        let parts: Vec<&str> = scenario.split('|').collect();
        match parts.as_slice() {
            ["kill", root, point] => panic!("{}", blocked_run(root, point)),
            ["check", root, point] => report_result(&check(root, point)),
            _ => panic!("unknown crash-child scenario {scenario:?}"),
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn run_from_env() {
        assert!(
            sp_durablefs::child_scenario().is_none(),
            "the process-kill children run on Linux only"
        );
    }
}

/// The crash child: the test binary re-executes itself and runs only this test, with the scenario in the environment.
#[test]
#[ignore = "the crash child of the process-kill tests, run by KillHarness"]
fn erase_kill_child_entry() {
    kill::run_from_env();
}

// obligation: O110-2 kind=process-kill suite=erase-kill
#[test]
fn a_process_kill_at_each_erase_step_converges_on_rerun_and_never_serves_an_old_generation() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    #[cfg(target_os = "linux")]
    {
        use sp_durablefs::KillHarness;
        let _serial = common::serial();
        let harness = KillHarness::reexec("erase_kill_child_entry").expect("the test binary path");
        for point in kill::POINTS {
            let root = common::scratch(&format!("erase-kill-{point}"));
            let root_str = root.to_str().expect("a UTF-8 scratch path").to_owned();
            harness
                .kill_at(&["kill", &root_str, point].join("|"), point)
                .unwrap_or_else(|e| panic!("{point}: {e}"));
            let answer = harness
                .run(&["check", &root_str, point].join("|"))
                .unwrap_or_else(|e| panic!("{point}: the fresh process failed: {e}"));
            assert!(answer.starts_with("ok"), "{point}: {answer}");
            let _ = std::fs::remove_dir_all(root);
        }
    }
}
