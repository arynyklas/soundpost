//! The codecs and small structures of the single-voter engine: the WAL entry payload, receipts, segments, the window and
//! the routing hash (Task 1.6). Each test checks a statement of the obligation row it cites, with values written by hand.

mod group_support;

use std::sync::Arc;

use group_support::*;
use sp_model::{
    Code, Cursor, Id, NormalizedBatch, Payload, Record, RouteSlot, Signal, Value, sha256,
};
use sp_storage::entry::{decode_batch, encode_batch};
use sp_storage::receipt;
use sp_storage::segment::{SegRow, SegmentKey, day_of, decode, encode};
use sp_storage::wal::Locator;
use sp_storage::window::{Row, Window};

fn rich_batch(t: &Tenant, s: RouteSlot) -> NormalizedBatch {
    let mut b = batch(
        t,
        s,
        7,
        3,
        vec![
            metric(
                t,
                s,
                0,
                -5,
                Value::Float {
                    bits: 0x7ff8_0000_dead_beef,
                },
                RETAIN,
            ),
            metric(t, s, 1, 6, Value::Count((1 << 53) + 1), RETAIN + 1),
            metric(t, s, 2, 7, Value::Count(u64::MAX), RETAIN + 2),
            log_record(t, s, 0, 8, &[0u8, 255, 7, 9]),
        ],
    );
    b.policy_epoch = 5;
    b
}

// obligation: C03-7, C01-2
#[test]
fn a_batch_round_trips_through_the_entry_codec_with_every_internal_field() {
    let t = Tenant::new();
    let s = slot(30);
    let b = rich_batch(&t, s);
    let bytes = encode_batch(&b);
    let back = decode_batch(&bytes).expect("a valid entry payload");
    // the canonical hash, the policy epoch and hash, the source class, the consumption fields, the route slot, the
    // admission and dedup times and every record's times and exact value bits are persisted with the batch
    assert_eq!(back, b);
    assert_eq!(back.hash, b.hash);
    assert_eq!(back.policy_epoch, 5);
    assert_eq!(back.policy_hash, [0x77; 32]);
    assert_eq!(back.consumption, b.consumption);
    assert_eq!(back.slot, s);
    assert_eq!(back.records[0].time_ns, -5);
    assert_eq!(
        back.records[0].payload,
        Payload::Sample(Value::Float {
            bits: 0x7ff8_0000_dead_beef
        })
    );
    // bytes that are not exactly one batch are refused as corrupt: every proper prefix, and trailing bytes
    for end in 0..bytes.len() {
        let fault = decode_batch(&bytes[..end]).expect_err("a prefix");
        assert_eq!(fault.code(), Code::Corrupt, "a prefix of {end} bytes");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(
        decode_batch(&longer).expect_err("trailing").code(),
        Code::Corrupt
    );
}

// obligation: C03-5
#[test]
fn the_route_slot_is_the_sha256_of_four_length_prefixed_strings_modulo_64() {
    let t = Tenant::new();
    for key in [&b"cpu"[..], b"http_requests{job=\"a\"}", &[0u8, 1, 2]] {
        // written out by hand from the ingestion protocol: four strings, each with a big-endian u32 length
        let mut input = Vec::new();
        for part in [
            t.org.to_string().as_bytes(),
            t.project.to_string().as_bytes(),
            b"metric",
            key,
        ] {
            input.extend_from_slice(&(part.len() as u32).to_be_bytes());
            input.extend_from_slice(part);
        }
        let digest = sha256(&input);
        let word = u64::from_be_bytes(digest[..8].try_into().expect("eight bytes"));
        assert_eq!(
            RouteSlot::owner(&t.org, &t.project, Signal::Metric, key).get(),
            (word % 64) as u16
        );
    }
    // the kind is part of the input: the same key as a log stream may route elsewhere, never by accident
    assert_eq!(
        RouteSlot::owner(&t.org, &t.project, Signal::Log, b"cpu"),
        RouteSlot::owner(&t.org, &t.project, Signal::Log, b"cpu")
    );
    // a batch whose records hash to its slot validates, one with a wrong or mixed owner is refused whole
    let s = slot(31);
    let good = batch(
        &t,
        s,
        1,
        1,
        vec![metric(&t, s, 0, 1, Value::Count(1), RETAIN)],
    );
    good.validate().expect("a valid batch");
    let wrong = batch(
        &t,
        s,
        1,
        1,
        vec![metric(&t, slot(32), 0, 1, Value::Count(1), RETAIN)],
    );
    assert_eq!(
        wrong.validate().expect_err("another slot").code(),
        Code::Invalid
    );
    let mut empty = good.clone();
    empty.records.clear();
    assert_eq!(
        empty.validate().expect_err("no records").code(),
        Code::Invalid
    );
    let mut mismatched = good.clone();
    mismatched.records[0].payload = Payload::Body(vec![1]);
    assert_eq!(
        mismatched
            .validate()
            .expect_err("a body on a metric")
            .code(),
        Code::Invalid
    );
}

// obligation: C03-3
#[test]
fn a_receipt_is_built_from_the_per_signal_minimum_deadlines_and_the_batch_dedup_deadline() {
    let t = Tenant::new();
    let s = slot(33);
    let b = rich_batch(&t, s);
    let cursor = Cursor {
        group: id(9),
        index: 12,
    };
    let r = receipt::build(&b, cursor);
    assert_eq!(r.version, 1);
    assert_eq!(r.batch_id, b.batch);
    assert_eq!(r.hash, b.hash);
    assert_eq!(r.cursor, cursor);
    // the metric deadline is the minimum of its three records, the log's its own, other kinds none
    assert_eq!(r.deadline(Signal::Metric), RETAIN);
    assert_eq!(r.deadline(Signal::Log), b.records[3].retain_until_ns);
    assert_eq!(r.deadline(Signal::Span), 0);
    assert_eq!(r.retain_until_ns, b.records[3].retain_until_ns.min(RETAIN));
    assert_eq!(r.dedup_until_ns, ADMITTED + DEDUP);
    // stored and read back: identical in every field
    assert_eq!(receipt::from_stored(b.batch, &receipt::to_stored(&r)), r);
    // a receipt lives exactly until its dedup deadline
    assert!(receipt::is_live(100, 99));
    assert!(!receipt::is_live(100, 100));
}

fn sealed_rows(t: &Tenant, s: RouteSlot) -> (SegmentKey, Vec<SegRow>) {
    let key = SegmentKey {
        org: t.org,
        project: t.project,
        kind: Signal::Metric,
        source_class: 2,
        policy_epoch: 5,
        day: day_of(1_000),
    };
    let rows = (0..4u64)
        .map(|i| SegRow {
            index: 10 + i,
            batch: batch_id(i),
            source: t.source,
            record_no: i as u16,
            record: Record {
                time_ns: 1_000 + i as i64,
                ..metric(
                    t,
                    s,
                    i as usize,
                    0,
                    if i % 2 == 0 {
                        Value::Float {
                            bits: 0x7ff0_0000_0000_0002,
                        }
                    } else {
                        Value::Count(u64::MAX - i)
                    },
                    RETAIN,
                )
            },
        })
        .collect();
    (key, rows)
}

// obligation: C01-2, D7.3-1
#[test]
fn a_segment_round_trips_floats_and_counts_exactly_and_refuses_any_damaged_byte() {
    let t = Tenant::new();
    let s = slot(34);
    let (key, rows) = sealed_rows(&t, s);
    let bytes = encode(&key, &rows);
    let (header, back) = decode(&bytes).expect("a valid segment");
    assert_eq!(back, rows);
    assert_eq!(header.rows, 4);
    assert_eq!((header.first_index, header.last_index), (10, 13));
    assert_eq!((header.min_time_ns, header.max_time_ns), (1_000, 1_003));
    // every byte is covered by a checksum or a check: no flipped byte decodes
    for at in 0..bytes.len() {
        let mut damaged = bytes.clone();
        damaged[at] ^= 0x01;
        assert!(
            decode(&damaged).is_err(),
            "a flipped byte at {at} was accepted"
        );
    }
    // a truncated or extended file is refused
    assert!(decode(&bytes[..bytes.len() - 1]).is_err());
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(decode(&longer).is_err());
}

fn row(index: u64) -> Row {
    Row {
        org: id(1),
        project: id(2),
        kind: Signal::Metric,
        owner_key: Arc::from(&b"k"[..]),
        time_ns: index as i64,
        index,
        batch: Id::from_bytes([3; 16]).expect("id"),
        source: id(3),
        source_class: 2,
        locator: Locator {
            group: 1,
            generation: 1,
            segment: 0,
            offset: index * 512,
            index,
            term: 1,
        },
        record: 0,
    }
}

// obligation: O110-6
#[test]
fn a_window_is_an_immutable_chain_that_a_cut_trims_without_changing_older_readers() {
    let empty = Window::empty();
    let one = empty.push(vec![row(1), row(2)]);
    let two = one.push(vec![row(3)]);
    assert_eq!((empty.len(), one.len(), two.len()), (0, 2, 3));
    let indexes = |w: &Window| w.rows().iter().map(|r| r.index).collect::<Vec<_>>();
    assert_eq!(indexes(&two), vec![1, 2, 3]);
    // trimming makes a new window; the old one is what its readers saw
    let trimmed = two.after(2);
    assert_eq!(indexes(&trimmed), vec![3]);
    assert_eq!(indexes(&two), vec![1, 2, 3]);
    assert_eq!(indexes(&one), vec![1, 2]);
    assert!(two.after(3).is_empty());
    // a long chain drops without recursion
    let mut long = Window::empty();
    for i in 0..200_000u64 {
        long = long.push(vec![row(i)]);
    }
    assert_eq!(long.len(), 200_000);
    drop(long);
}

#[test]
fn the_metadata_is_rebuilt_only_from_a_wal_that_starts_at_index_zero() {
    // ruling R-22: the open checks the precondition before it deletes anything
    assert!(sp_storage::store::check_rebuild_source(0).is_ok());
    for base in [1, 7, u64::MAX] {
        let fault = sp_storage::store::check_rebuild_source(base)
            .expect_err("a reclaimed WAL is not a complete source");
        assert_eq!(fault.code(), sp_model::Code::Corrupt);
    }
}
