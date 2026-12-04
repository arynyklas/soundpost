//! The production engine over a simulated disk: append, receipts, the applied view and what is persisted (Task 1.6).
//! Every test cites the obligation row it checks; the evidence is the real engine with its threads, queues and pools.

mod group_support;

use std::sync::Arc;
use std::time::Duration;

use group_support::*;
use sp_model::{Code, Ctx, Cursor, Fault, Outcome, Receipt, RouteSlot, Signal, Value};
use sp_sim::Mono;

// obligation: D6-4, D6-7
#[test]
fn a_receipt_replay_returns_the_identical_cursor_after_restart() {
    let rig = Rig::new(1);
    let t = Tenant::new();
    let s = slot(9);
    let first = {
        let engine = rig.open(&[9], limits(), 1);
        let b = one(&t, s, 1, 0, 100, 7);
        let receipt = applied(engine.append(&ctx(), &t.scope(), &b));
        assert_eq!(receipt.batch_id, b.batch);
        assert_eq!(receipt.hash, b.hash);
        assert_eq!(receipt.cursor.index, 1);
        // the retry of an ACKed batch returns the original receipt, in every field
        let again = applied(engine.append(&ctx(), &t.scope(), &b));
        assert_eq!(again, receipt);
        engine.close().expect("close");
        receipt
    };
    // after a restart: the same receipt by replay and by lookup, with the same cursor and deadlines
    let engine = rig.open(&[9], limits(), 2);
    let b = one(&t, s, 1, 0, 100, 7);
    let replay = applied(engine.append(&ctx(), &t.scope(), &b));
    assert_eq!(replay, first);
    let looked_up = engine
        .lookup_receipt(&ctx(), &t.scope(), &request(&t, &b))
        .expect("the original receipt");
    assert_eq!(looked_up, first);
    assert_eq!(looked_up.cursor, first.cursor);
    assert_eq!(looked_up.signal_deadlines, first.signal_deadlines);
    assert_eq!(looked_up.dedup_until_ns, first.dedup_until_ns);
    engine.close().expect("close");
}

// obligation: D6-4
#[test]
fn a_receipt_lives_exactly_until_its_dedup_deadline() {
    let rig = Rig::new(2);
    let t = Tenant::new();
    let s = slot(3);
    let engine = rig.open(&[3], limits(), 1);
    let b = one(&t, s, 1, 0, 100, 7);
    let receipt = applied(engine.append(&ctx(), &t.scope(), &b));
    let req = request(&t, &b);
    // one nanosecond before the deadline the receipt is still the answer, even with its data past its own deadline
    let deadline = receipt.dedup_until_ns;
    rig.clock
        .advance_to(Mono::from_nanos(deadline - 1 - ADMITTED));
    assert_eq!(
        engine
            .lookup_receipt(&ctx(), &t.scope(), &req)
            .expect("alive"),
        receipt
    );
    // at the deadline it is gone: not found, and a retry is a new admission
    rig.clock.advance_to(Mono::from_nanos(deadline - ADMITTED));
    let gone = engine
        .lookup_receipt(&ctx(), &t.scope(), &req)
        .expect_err("expired");
    assert_eq!(gone.code(), Code::NotFound);
    engine.close().expect("close");
}

// obligation: I-meta-21
#[test]
fn after_dedup_until_a_lookup_answers_not_found_whatever_its_hash() {
    let rig = Rig::new(21);
    let t = Tenant::new();
    let s = slot(3);
    let engine = rig.open(&[3], limits(), 1);
    let b = one(&t, s, 1, 0, 100, 7);
    let receipt = applied(engine.append(&ctx(), &t.scope(), &b));
    let same = request(&t, &b);
    let mut changed = same;
    changed.original_hash = hash_of(1, 99);
    // before the deadline a changed hash is a conflict
    rig.clock
        .advance_to(Mono::from_nanos(receipt.dedup_until_ns - 1 - ADMITTED));
    assert_eq!(
        engine
            .lookup_receipt(&ctx(), &t.scope(), &changed)
            .expect_err("a conflict")
            .code(),
        Code::Conflict
    );
    // from the deadline on the identity is absent: both hashes answer not found (ruling R-7)
    rig.clock
        .advance_to(Mono::from_nanos(receipt.dedup_until_ns - ADMITTED));
    for req in [&same, &changed] {
        assert_eq!(
            engine
                .lookup_receipt(&ctx(), &t.scope(), req)
                .expect_err("expired")
                .code(),
            Code::NotFound
        );
    }
    engine.close().expect("close");
}

// obligation: D6-5, O109-5
#[test]
fn changed_content_with_the_same_identity_is_applied_rejected_conflict() {
    let rig = Rig::new(3);
    let t = Tenant::new();
    let s = slot(5);
    let engine = rig.open(&[5], limits(), 1);
    let a = one(&t, s, 1, 0, 100, 7);
    let receipt = applied(engine.append(&ctx(), &t.scope(), &a));
    // the same identity with changed content: an ordered durable rejection, never retryable, never an ACK
    let changed = one(&t, s, 1, 0, 100, 8);
    match engine.append(&ctx(), &t.scope(), &changed) {
        Outcome::AppliedRejected(fault) => {
            assert_eq!(fault.code(), Code::Conflict);
            assert!(!fault.retryable());
        }
        other => panic!("expected an applied-rejected conflict, got {other:?}"),
    }
    // the stored batch is unchanged, and so is its receipt
    let handle = engine
        .read_at_least(&ctx(), &t.scope(), receipt.cursor)
        .expect("a view");
    let key = series_key(&t, s, 0);
    let rows = handle
        .records(t.project, Signal::Metric, &key)
        .expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].record.payload,
        sp_model::Payload::Sample(Value::Count(7))
    );
    assert_eq!(
        engine
            .lookup_receipt(&ctx(), &t.scope(), &request(&t, &a))
            .expect("receipt"),
        receipt
    );
    // the lookup of the same batch ID with another original hash is a conflict
    let wrong = request(&t, &changed);
    let fault = engine
        .lookup_receipt(&ctx(), &t.scope(), &wrong)
        .expect_err("a hash mismatch");
    assert_eq!(fault.code(), Code::Conflict);
    engine.close().expect("close");
}

// obligation: C03-5
#[test]
fn a_batch_with_a_wrong_or_mixed_owner_is_refused_with_zero_records_applied_and_no_receipt() {
    let rig = Rig::new(4);
    let t = Tenant::new();
    let s = slot(6);
    let other = slot(7);
    let engine = rig.open(&[6], limits(), 1);
    // a record whose owner key hashes to another slot than the batch's
    let wrong = batch(
        &t,
        s,
        1,
        1,
        vec![metric(&t, other, 0, 10, Value::Count(1), RETAIN)],
    );
    // a mixed batch: one record of the slot, one of another
    let mixed = batch(
        &t,
        s,
        2,
        1,
        vec![
            metric(&t, s, 0, 10, Value::Count(1), RETAIN),
            metric(&t, other, 0, 10, Value::Count(1), RETAIN),
        ],
    );
    for b in [&wrong, &mixed] {
        match engine.append(&ctx(), &t.scope(), b) {
            Outcome::NotCommitted(fault) => assert_eq!(fault.code(), Code::Invalid),
            other => panic!("expected a refusal, got {other:?}"),
        }
        let fault = engine
            .lookup_receipt(&ctx(), &t.scope(), &request(&t, b))
            .expect_err("no receipt");
        assert_eq!(fault.code(), Code::NotFound);
    }
    // nothing was applied: the next batch is the first entry of the log
    let next = applied(engine.append(&ctx(), &t.scope(), &one(&t, s, 3, 0, 10, 1)));
    assert_eq!(next.cursor.index, 1);
    let handle = engine
        .read_at_least(&ctx(), &t.scope(), next.cursor)
        .expect("view");
    let key_other = series_key(&t, other, 0);
    assert!(
        handle
            .records(t.project, Signal::Metric, &key_other)
            .expect("rows")
            .is_empty()
    );
    engine.close().expect("close");
}

// obligation: D6-15
#[test]
fn the_engine_refuses_a_slot_it_does_not_serve_and_no_slot_is_above_63() {
    assert_eq!(
        RouteSlot::new(64).expect_err("slot 64").code(),
        Code::Invalid
    );
    let rig = Rig::new(5);
    let t = Tenant::new();
    let engine = rig.open(&[1], limits(), 1);
    let b = one(&t, slot(2), 1, 0, 10, 1);
    match engine.append(&ctx(), &t.scope(), &b) {
        Outcome::NotCommitted(fault) => assert!(!fault.latched()),
        other => panic!("a slot the engine does not serve was accepted: {other:?}"),
    }
    engine.close().expect("close");
}

// obligation: C03-6
#[test]
fn the_seam_refuses_another_org_project_or_source_and_keeps_the_original_receipt_after_a_policy_change()
 {
    let rig = Rig::new(6);
    let t = Tenant::new();
    let s = slot(11);
    let engine = rig.open(&[11], limits(), 1);
    let b = one(&t, s, 1, 0, 10, 1);

    // another org
    let other_org = Tenant { org: id(9), ..t };
    // another project than the batch's
    let other_project = Tenant {
        project: id(8),
        ..t
    };
    // another source than the batch's
    let other_source = Tenant { source: id(7), ..t };
    for (name, scope) in [
        ("org", other_org.scope()),
        ("project", other_project.scope()),
        ("source", other_source.scope()),
        ("no grant", t.scope_without_grant()),
    ] {
        match engine.append(&ctx(), &scope, &b) {
            Outcome::NotCommitted(fault) => assert_eq!(fault.code(), Code::Forbidden, "{name}"),
            other => panic!("{name}: a scope that is not the batch's appended: {other:?}"),
        }
        let fault = engine
            .lookup_receipt(&ctx(), &scope, &request(&t, &b))
            .expect_err(name);
        // A receipt is keyed by the org of the scope that asks, and a lookup request names no org: another org's scope
        // asks for a receipt of its own org's namespace, which holds none (`not_found`, the same answer as for an
        // identity that never existed). Every other scope fails the grant, project or source check.
        let expected = if name == "org" {
            Code::NotFound
        } else {
            Code::Forbidden
        };
        assert_eq!(fault.code(), expected, "{name}");
    }
    // nothing of the refused calls was written
    let receipt = applied(engine.append(&ctx(), &t.scope(), &b));
    assert_eq!(receipt.cursor.index, 1);
    // with the receipt stored, another org still finds nothing: it never reads the first org's receipt
    let fault = engine
        .lookup_receipt(&ctx(), &other_org.scope(), &request(&t, &b))
        .expect_err("another org's namespace");
    assert_eq!(fault.code(), Code::NotFound);

    // a restrictive policy change (a later policy epoch of the same source) does not stop the lookup of the original
    let later = t.scope_at(2);
    assert_eq!(
        engine
            .lookup_receipt(&ctx(), &later, &request(&t, &b))
            .expect("the original receipt"),
        receipt
    );
    engine.close().expect("close");
}

// obligation: C03-3, C03-7, D12-11
#[test]
fn a_receipt_holds_the_per_signal_deadlines_and_their_minimum_and_nothing_internal() {
    let rig = Rig::new(7);
    let t = Tenant::new();
    let s = slot(12);
    let engine = rig.open(&[12], limits(), 1);
    let metric_late = metric(&t, s, 0, 10, Value::Count(1), RETAIN + 50);
    let metric_early = metric(&t, s, 1, 11, Value::Count(2), RETAIN + 10);
    let log = log_record(&t, s, 0, 12, b"line");
    let log_deadline = log.retain_until_ns;
    let b = batch(&t, s, 1, 1, vec![metric_late, log, metric_early]);
    let receipt = applied(engine.append(&ctx(), &t.scope(), &b));
    // the public receipt is exactly the contract's fields: this pattern names every one of them, so another field would
    // not compile
    let Receipt {
        version,
        batch_id,
        hash,
        cursor,
        retain_until_ns,
        signal_deadlines,
        dedup_until_ns,
    } = receipt;
    assert_eq!(version, 1);
    assert_eq!(batch_id, b.batch);
    assert_eq!(hash, b.hash);
    assert_eq!(cursor.index, 1);
    // per kind: the minimum of the records of that kind, zero for a kind the batch holds none of
    assert_eq!(
        signal_deadlines[usize::from(Signal::Metric.code())],
        RETAIN + 10
    );
    assert_eq!(
        signal_deadlines[usize::from(Signal::Log.code())],
        log_deadline
    );
    assert_eq!(signal_deadlines[usize::from(Signal::Span.code())], 0);
    // the receipt's minimum is the minimum of the deadlines, not a promise that all records disappear together
    assert_eq!(retain_until_ns, log_deadline.min(RETAIN + 10));
    assert_eq!(dedup_until_ns, ADMITTED + DEDUP);

    // the batch is stored with its admission metadata as internal seam state: read the WAL frame back
    let handle = engine
        .read_at_least(&ctx(), &t.scope(), cursor)
        .expect("view");
    let rows = handle
        .records(t.project, Signal::Log, &b.records[1].owner_key)
        .expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].batch, b.batch);
    assert_eq!(rows[0].record, b.records[1]);
    engine.close().expect("close");
}

fn read_series(
    engine: &E,
    t: &Tenant,
    s: RouteSlot,
    series: usize,
    cursor: Cursor,
) -> Vec<sp_storage::view::StoredRecord> {
    let handle = engine
        .read_at_least(&ctx(), &t.scope(), cursor)
        .expect("a view");
    handle
        .records(t.project, Signal::Metric, &series_key(t, s, series))
        .expect("rows")
}

// obligation: C01-2
#[test]
fn float_bits_and_large_counts_are_stored_losslessly_through_wal_apply_sealing_and_read() {
    let rig = Rig::new(8);
    let t = Tenant::new();
    let s = slot(13);
    let values = [
        Value::Float {
            bits: 0x7ff8_0000_dead_beef,
        },
        // the stale marker stays distinct from an ordinary NaN
        Value::Float {
            bits: 0x7ff0_0000_0000_0002,
        },
        Value::Count((1u64 << 53) + 1),
        Value::Count(u64::MAX),
    ];
    let records: Vec<_> = values
        .iter()
        .enumerate()
        .map(|(i, v)| metric(&t, s, i, 10 + i as i64, v.clone(), RETAIN))
        .collect();
    let check = |engine: &E, cursor: Cursor, stage: &str| {
        for (i, v) in values.iter().enumerate() {
            let rows = read_series(engine, &t, s, i, cursor);
            assert_eq!(rows.len(), 1, "{stage}: series {i}");
            assert_eq!(
                rows[0].record.payload,
                sp_model::Payload::Sample(v.clone()),
                "{stage}: series {i}"
            );
        }
    };
    let engine = rig.open(&[13], limits(), 1);
    let receipt = applied(engine.append(&ctx(), &t.scope(), &batch(&t, s, 1, 1, records)));
    // from the WAL frame the window row references
    check(&engine, receipt.cursor, "window");
    // sealed into a segment of a new generation
    let report = engine
        .cut_now(&ctx(), s)
        .expect("a cut")
        .expect("there was something to seal");
    assert_eq!(report.cut, receipt.cursor.index);
    check(&engine, receipt.cursor, "segment");
    engine.close().expect("close");
    // and rebuilt after a restart from the sealed segment
    let engine = rig.open(&[13], limits(), 2);
    check(&engine, receipt.cursor, "reopened");
    engine.close().expect("close");
}

// obligation: D6-3
#[test]
fn equal_time_samples_collapse_conflicting_ones_reject_the_whole_batch_and_out_of_order_ones_stay()
{
    let rig = Rig::new(9);
    let t = Tenant::new();
    let s = slot(14);
    let engine = rig.open(&[14], limits(), 1);
    let put = |no: u64, producer_other: bool, records: Vec<sp_model::Record>| {
        let mut b = batch(&t, s, no, no, records);
        if producer_other {
            b.producer = id(44);
        }
        engine.append(&ctx(), &t.scope(), &b)
    };
    let sample = |series: usize, time: i64, v: Value| metric(&t, s, series, time, v, RETAIN);
    let a = applied(put(1, false, vec![sample(0, 100, Value::Count(5))]));
    // the same series, time, type and value from another producer collapses: applied, no second row
    let b = applied(put(2, true, vec![sample(0, 100, Value::Count(5))]));
    assert!(b.cursor.index > a.cursor.index);
    // a conflicting value at the same time rejects the whole batch, including its other, harmless sample
    match put(
        3,
        false,
        vec![
            sample(1, 50, Value::Count(9)),
            sample(0, 100, Value::Count(6)),
        ],
    ) {
        Outcome::AppliedRejected(fault) => assert_eq!(fault.code(), Code::Conflict),
        other => panic!("a conflicting sample was admitted: {other:?}"),
    }
    // the same bits as another type is a conflict too
    match put(4, false, vec![sample(0, 100, Value::Float { bits: 5 })]) {
        Outcome::AppliedRejected(fault) => assert_eq!(fault.code(), Code::Conflict),
        other => panic!("a sample of another type was admitted: {other:?}"),
    }
    // an out-of-order, non-conflicting sample is kept
    let d = applied(put(5, false, vec![sample(0, 50, Value::Count(1))]));
    let rows = read_series(&engine, &t, s, 0, d.cursor);
    let times: Vec<i64> = rows.iter().map(|r| r.record.time_ns).collect();
    assert_eq!(
        times,
        vec![100, 50],
        "the collapse stored one row, the late sample stayed"
    );
    // the rejected batch left nothing behind, not even its harmless sample
    assert!(read_series(&engine, &t, s, 1, d.cursor).is_empty());
    engine.close().expect("close");
}

// obligation: D6-3
#[test]
fn the_equal_time_rule_holds_against_the_samples_a_cut_sealed_and_a_restart_loaded() {
    let rig = Rig::new(48);
    let t = Tenant::new();
    let s = slot(17);
    let sample = |series: usize, time: i64, v: Value| metric(&t, s, series, time, v, RETAIN);
    let engine = rig.open(&[17], limits(), 1);
    // two series at the same time, a counter and a float, sealed by a cut; the window is empty after it
    applied(engine.append(
        &ctx(),
        &t.scope(),
        &batch(
            &t,
            s,
            1,
            1,
            vec![
                sample(0, 100, Value::Count(5)),
                sample(1, 100, Value::Float { bits: 7 }),
            ],
        ),
    ));
    engine.cut_now(&ctx(), s).expect("a cut");
    engine.close().expect("close");
    // after a restart the series state is what the sealed segment holds: the same bits of another type, and another value
    // of the same type, conflict with it, whichever series they are in
    let engine = rig.open(&[17], limits(), 2);
    let put = |no: u64, records: Vec<sp_model::Record>| {
        engine.append(&ctx(), &t.scope(), &batch(&t, s, no, no, records))
    };
    for (no, record) in [
        (2, sample(0, 100, Value::Count(6))),
        (3, sample(0, 100, Value::Float { bits: 5 })),
        (4, sample(1, 100, Value::Count(7))),
        (5, sample(1, 100, Value::Float { bits: 8 })),
    ] {
        match put(no, vec![record]) {
            Outcome::AppliedRejected(fault) => assert_eq!(fault.code(), Code::Conflict, "{no}"),
            other => panic!("batch {no} conflicts with a sealed sample and was answered {other:?}"),
        }
    }
    // the same type and value collapse into the sealed row (no second row), and a time of its own is kept
    let same = applied(put(
        6,
        vec![
            sample(0, 100, Value::Count(5)),
            sample(1, 100, Value::Float { bits: 7 }),
            sample(0, 101, Value::Count(9)),
        ],
    ));
    let times = |series: usize| -> Vec<i64> {
        read_series(&engine, &t, s, series, same.cursor)
            .iter()
            .map(|r| r.record.time_ns)
            .collect()
    };
    assert_eq!(times(0), vec![100, 101], "one row at 100, one at 101");
    assert_eq!(times(1), vec![100]);
    engine.close().expect("close");
}

// obligation: D7.2-1
#[test]
fn a_read_that_asks_for_a_cursor_not_yet_applied_waits_and_then_answers_stale() {
    let rig = Rig::new(10);
    let t = Tenant::new();
    let s = slot(15);
    let engine = rig.open(&[15], limits(), 1);
    let receipt = applied(engine.append(&ctx(), &t.scope(), &one(&t, s, 1, 0, 10, 1)));
    // a cursor that is applied answers at once
    engine
        .read_at_least(&ctx(), &t.scope(), receipt.cursor)
        .expect("an applied cursor");
    // one that is not waits until the deadline and then answers `stale`, retryable, never an empty answer
    let ahead = Cursor {
        group: receipt.cursor.group,
        index: receipt.cursor.index + 100,
    };
    let clock = rig.clock.clone();
    let mover = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        clock.advance_to(Mono::from_nanos(3_000_000_000));
    });
    let bounded = ctx().child(&*rig.clock, Duration::from_secs(1));
    let fault: Fault = match engine.read_at_least(&bounded, &t.scope(), ahead) {
        Err(fault) => fault,
        Ok(_) => panic!("a view that does not cover the cursor was returned"),
    };
    mover.join().expect("the clock thread");
    assert_eq!(fault.code(), Code::Stale);
    assert!(fault.retryable());
    engine.close().expect("close");
}

// obligation: D12-11
#[test]
fn a_read_does_not_return_data_past_its_retention_deadline_but_the_receipt_keeps_its_deadlines() {
    let rig = Rig::new(11);
    let t = Tenant::new();
    let s = slot(16);
    let engine = rig.open(&[16], limits(), 1);
    let three_days = 3 * 24 * 3600 * 1_000_000_000u64;
    let b = batch(
        &t,
        s,
        1,
        1,
        vec![metric(&t, s, 0, 10, Value::Count(1), ADMITTED + three_days)],
    );
    let receipt = applied(engine.append(&ctx(), &t.scope(), &b));
    assert_eq!(read_series(&engine, &t, s, 0, receipt.cursor).len(), 1);
    rig.clock.advance_to(Mono::from_nanos(three_days));
    // the data is past its deadline: not returned from the window, nor from a sealed segment
    assert!(read_series(&engine, &t, s, 0, receipt.cursor).is_empty());
    engine.cut_now(&ctx(), s).expect("a cut");
    assert!(read_series(&engine, &t, s, 0, receipt.cursor).is_empty());
    // the receipt is the original one, with its deadlines, until its own dedup deadline
    let again = engine
        .lookup_receipt(&ctx(), &t.scope(), &request(&t, &b))
        .expect("the receipt");
    assert_eq!(again, receipt);
    assert_eq!(again.retain_until_ns, ADMITTED + three_days);
    engine.close().expect("close");
}

// obligation: O110-5
#[test]
fn a_batch_payload_is_written_once_in_the_wal_and_in_no_second_log_at_ack_time() {
    let rig = Rig::new(12);
    let t = Tenant::new();
    let s = slot(17);
    let engine = rig.open(&[17], limits(), 1);
    let canary = b"PAYLOAD-CANARY-7f3a91c25be04d68a1e9".to_vec();
    let mut body = vec![b'.'; 1500];
    body.extend_from_slice(&canary);
    body.extend_from_slice(&[b'.'; 1500]);
    let record = log_record(&t, s, 0, 10, &body);
    applied(engine.append(&ctx(), &t.scope(), &batch(&t, s, 1, 1, vec![record])));
    // in the group's WAL once, and in no other file of the write domain (not the metadata, not a second payload log)
    let in_wal = count_in_files(&rig.disk, &["data/g17/wal"], &canary);
    let elsewhere = count_in_files(&rig.disk, &["data/g17", "data/g17/meta"], &canary);
    assert_eq!(in_wal, 1, "the payload is in the WAL exactly once");
    assert_eq!(elsewhere, 0, "no second payload log before a cut");
    engine.close().expect("close");
}

/// Appends `n` one-sample batches from `threads` threads, so that the WAL groups them into cohorts.
fn prefill(engine: &Arc<E>, t: &Tenant, s: RouteSlot, n: u64, threads: u64) {
    let mut workers = Vec::new();
    for w in 0..threads {
        let engine = engine.clone();
        let t = *t;
        workers.push(std::thread::spawn(move || {
            let scope = t.scope();
            let mut no = w;
            while no < n {
                let b = one(&t, s, 1000 + no, (no % 64) as usize, 1000 + no as i64, no);
                applied(engine.append(&Ctx::background(), &scope, &b));
                no += threads;
            }
        }));
    }
    for worker in workers {
        worker.join().expect("a prefill thread");
    }
}

/// The bytes the disk is handed by one ACK on an engine that already holds `prior` receipts, and the engine's reopen
/// read-back of them.
fn bytes_of_one_ack(prior: u64, stride: u64) -> u64 {
    let rig = Rig::new(100 + prior);
    let t = Tenant::new();
    let s = slot(18);
    // The production cut cadence. The metadata store holds the terminal outcome of each entry since the last cut (it is
    // bounded by the window, as the window itself is), so an engine that never cuts would pile the whole history into
    // that table and the path of an ACK would grow with it: that is not the engine this obligation is about.
    let cadence = sp_storage::engine::Limits {
        cut_commands: 4096,
        ..limits()
    };
    let engine = rig.open(&[18], cadence, 1);
    prefill(&engine, &t, s, prior, 16);
    engine.flush(&ctx()).expect("flush");
    // Both arms are measured on the same window, an empty one: the path of an ACK in the table of outcomes is one page
    // longer for a window of thousands of entries than for one of hundreds, which is the window's cost (bounded by the
    // cut cadence), not the history's, and the history is what this obligation varies.
    assert!(
        engine.cut_now(&ctx(), s).expect("a cut").is_some(),
        "the window was not sealed"
    );
    let before = rig.disk.with(|d| sp_sim::Disk::bytes_submitted(d));
    let b = one(&t, s, 1, 3, 5_000_000, 99);
    let receipt = applied(engine.append(&ctx(), &t.scope(), &b));
    let after = rig.disk.with(|d| sp_sim::Disk::bytes_submitted(d));
    engine.close().expect("close");

    // exact read-back after reopen: every receipt (every `stride`-th of the prior ones, and the last) is there
    let engine = rig.open(&[18], cadence, 2);
    let mut no = 0;
    while no < prior {
        let b = one(&t, s, 1000 + no, (no % 64) as usize, 1000 + no as i64, no);
        let found = engine
            .lookup_receipt(&ctx(), &t.scope(), &request(&t, &b))
            .unwrap_or_else(|e| panic!("receipt {no}: {e}"));
        assert_eq!(found.hash, b.hash);
        no += stride;
    }
    assert_eq!(
        engine
            .lookup_receipt(&ctx(), &t.scope(), &request(&t, &b))
            .expect("the measured receipt"),
        receipt
    );
    engine.close().expect("close");
    after - before
}

// obligation: O81-1
#[test]
fn bytes_per_ack_are_bounded_and_independent_of_history() {
    let small = bytes_of_one_ack(1_000, 1);
    let large = bytes_of_one_ack(100_000, 97);
    eprintln!("bytes per ACK with 1,000 prior receipts: {small}; with 100,000: {large}");
    let (lo, hi) = (small.min(large) as f64, small.max(large) as f64);
    assert!(
        hi / lo < 1.25,
        "the bytes per ACK grew with history: {small} versus {large}"
    );
}

// obligation: O109-5
#[test]
fn a_batch_larger_than_the_byte_bound_is_refused_with_a_retryable_refusal_and_nothing_is_appended()
{
    let rig = Rig::new(13);
    let t = Tenant::new();
    let s = slot(19);
    let mut small = limits();
    small.max_bytes = 300;
    let engine = rig.open(&[19], small, 1);
    let big = batch(&t, s, 1, 1, vec![log_record(&t, s, 0, 10, &[7u8; 1000])]);
    match engine.append(&ctx(), &t.scope(), &big) {
        Outcome::NotCommitted(fault) => {
            assert!(fault.retryable());
            assert_eq!(fault.code(), Code::Unavailable);
        }
        other => panic!("a batch above the byte bound was queued: {other:?}"),
    }
    assert_eq!(
        engine
            .lookup_receipt(&ctx(), &t.scope(), &request(&t, &big))
            .expect_err("nothing was appended")
            .code(),
        Code::NotFound
    );
    engine.close().expect("close");
}

// An append that passed the closing check while `close` looked at the operations in flight was accepted after `close`
// saw none, and when it was sent to a loop that had just stopped nobody answered it: the caller waited for good (found
// as a hang of `gap_cancel` under load, Task 1.9 Step 4). Now it is counted before `close` looks, or refused `closing`.
// obligation: I-mut-7
#[test]
fn an_append_racing_with_close_is_answered_and_never_left_waiting() {
    use std::sync::mpsc;
    use std::thread;
    let t = Tenant::new();
    for round in 0..60u64 {
        let rig = Rig::new(7000 + round);
        let engine = rig.open(&[9], limits(), 1);
        let (done, answers) = mpsc::channel();
        let writers: Vec<_> = (0..4u64)
            .map(|w| {
                let (engine, done) = (engine.clone(), done.clone());
                thread::spawn(move || {
                    for no in 1..=10_000u64 {
                        let b = one(&t, slot(9), w * 1_000_000 + no, 0, 100, no);
                        if let Outcome::NotCommitted(fault) = engine.append(&ctx(), &t.scope(), &b)
                            && fault.detail() == "closing"
                        {
                            break;
                        }
                    }
                    let _ = done.send(());
                })
            })
            .collect();
        thread::sleep(Duration::from_millis(1 + round % 5));
        engine.close().expect("close");
        for _ in &writers {
            answers
                .recv_timeout(Duration::from_secs(60))
                .unwrap_or_else(|_| panic!("round {round}: an append was never answered"));
        }
        for writer in writers {
            writer.join().expect("a writer");
        }
    }
}
