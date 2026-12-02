//! Replicated entry format, `MAX_ENTRY` limits, consumption validation, and pinned erasure probe
//! tests (Task 2.9, obligation `D6-18`; Phase 2 erasure modes `retire_org`, `retire_project`,
//! `historical_range`, and Phase 5 entity-mode refusal).

mod group_support;

use std::sync::Arc;

use group_support::*;
use sp_auth::PolicyEpoch;
use sp_auth::testing::issue_erase;
use sp_model::{
    Code, Id, MAX_BATCH_BYTES, MAX_BODY, MAX_OWNER_KEY, MAX_RECORDS, Outcome, Payload,
    QuotaConsumption, Record, RouteSlot, Signal, Value,
};
use sp_sim::{Rng, Seed, World, WorldConfig};
use sp_storage::deny::{DeletePredicate, DenyEpoch, fence_payload};
use sp_storage::entry::{
    BATCH_HEADER_LEN, CANCEL_FENCE_LEN, CancelFence, EntityKind, EntryProbe, ErasureModePredicate,
    MAX_BATCH_ENTRY_LEN, MAX_ENTRY, MAX_PEER_MESSAGE_LEN, MAX_TRANSPORT_FRAME_LEN,
    PEER_MSG_OVERHEAD, RAFT_MAX_COMMITTED_SIZE_PER_READY, RAFT_MAX_SIZE_PER_MSG,
    RAFT_MAX_UNCOMMITTED_SIZE, ReplicatedEntry, SignalMask, check_entry_bound,
    check_peer_message_bound, decode_batch, decode_cancel_fence, decode_entry, decode_probe,
    encode_batch, encode_batch_checked, encode_cancel_fence, encoded_batch_len,
};
use sp_storage::erase::ErasePredicate;
use sp_storage::erase_guard::NoGuard;
use sp_storage::group::OpMeta;
use sp_storage::meta::OutcomeKind;
use sp_storage::sim_suite::{ProbeState, SimEvent, SimGroup, SimGroupConfig};
use sp_storage::wal::MAX_PAYLOAD;

fn routed_key(org: &Id, project: &Id, kind: Signal, slot: RouteSlot, index: usize) -> Vec<u8> {
    let mut seen = 0usize;
    for i in 0u64.. {
        let key = format!("k-{kind_code}-{i}", kind_code = kind.code()).into_bytes();
        if RouteSlot::owner(org, project, kind, &key) == slot {
            if seen == index {
                return key;
            }
            seen += 1;
        }
    }
    unreachable!("routing hash reaches every slot")
}

fn routed_sized_key(
    org: &Id,
    project: &Id,
    kind: Signal,
    slot: RouteSlot,
    target_len: usize,
) -> Vec<u8> {
    assert!(target_len >= 12);
    let mut key = vec![b'k'; target_len];
    for i in 0u64.. {
        let suffix = format!("{i:010}");
        let start = target_len - suffix.len();
        key[start..].copy_from_slice(suffix.as_bytes());
        if RouteSlot::owner(org, project, kind, &key) == slot {
            return key;
        }
    }
    unreachable!("routing hash reaches every slot")
}

fn make_record(
    org: &Id,
    project: &Id,
    slot: RouteSlot,
    kind: Signal,
    ordinal: usize,
    time_ns: i64,
    body_len: usize,
) -> Record {
    let owner_key = routed_key(org, project, kind, slot, ordinal);
    let payload = if kind == Signal::Metric {
        if ordinal.is_multiple_of(2) {
            Payload::Sample(Value::Float {
                bits: 0x7ff8_0000_0000_0001 ^ (ordinal as u64),
            })
        } else {
            Payload::Sample(Value::Count(u64::MAX - ordinal as u64))
        }
    } else {
        Payload::Body(vec![(ordinal & 0xff) as u8; body_len])
    };
    Record {
        kind,
        owner_key,
        time_ns,
        admitted_ns: ADMITTED,
        retain_until_ns: RETAIN,
        payload,
    }
}

// obligation: D6-18
#[test]
fn the_largest_legal_normalized_batch_encodes_below_the_entry_bound_and_round_trips() {
    let t = Tenant::new();
    let s = slot(7);

    // 1. Exact supremum: 512 Log records summing to exactly MAX_BATCH_BYTES (4 MiB).
    //    Each record has owner_key.len() + body.len() == 4_194_304 / 512 == 8_192 bytes.
    let key = routed_key(&t.org, &t.project, Signal::Log, s, 0);
    let per_record_budget = MAX_BATCH_BYTES / MAX_RECORDS;
    let body_len = per_record_budget - key.len();
    assert!(body_len <= MAX_BODY);
    let records: Vec<Record> = (0..MAX_RECORDS)
        .map(|i| Record {
            kind: Signal::Log,
            owner_key: key.clone(),
            time_ns: 1_000_000 + i as i64,
            admitted_ns: ADMITTED,
            retain_until_ns: RETAIN,
            payload: Payload::Body(vec![(i % 251) as u8; body_len]),
        })
        .collect();
    let max_batch = batch(&t, s, 1, 1, records);
    assert_eq!(max_batch.canonical_admitted_bytes(), MAX_BATCH_BYTES as u64);
    max_batch.validate().expect("largest legal batch validates");

    let encoded = encode_batch_checked(&max_batch).expect("encodes below MAX_ENTRY");
    assert_eq!(encoded.len(), encoded_batch_len(&max_batch));
    assert_eq!(encoded.len(), MAX_BATCH_ENTRY_LEN);
    assert!(
        encoded.len() < MAX_ENTRY,
        "largest legal batch ({}) must encode strictly below MAX_ENTRY ({MAX_ENTRY})",
        encoded.len()
    );
    assert!(
        MAX_ENTRY < MAX_PAYLOAD as usize,
        "MAX_ENTRY ({MAX_ENTRY}) must be strictly below WAL MAX_PAYLOAD ({MAX_PAYLOAD})"
    );
    assert!(
        MAX_TRANSPORT_FRAME_LEN < MAX_PAYLOAD as usize,
        "transport frame bound ({MAX_TRANSPORT_FRAME_LEN}) must stay below WAL MAX_PAYLOAD"
    );
    assert!(RAFT_MAX_SIZE_PER_MSG >= MAX_ENTRY as u64);
    assert!(RAFT_MAX_UNCOMMITTED_SIZE >= MAX_ENTRY as u64);
    assert!(RAFT_MAX_COMMITTED_SIZE_PER_READY >= MAX_ENTRY as u64);

    let decoded = decode_batch(&encoded).expect("round-trip decode_batch");
    assert_eq!(decoded, max_batch);
    let decoded_entry = decode_entry(&encoded).expect("round-trip decode_entry");
    assert_eq!(decoded_entry, ReplicatedEntry::Batch(max_batch));

    // 2. 16 maximal-body records (each body near 256 KiB, total == MAX_BATCH_BYTES).
    let span_key = routed_key(&t.org, &t.project, Signal::Span, s, 0);
    let body_cap = (MAX_BATCH_BYTES / 16) - span_key.len();
    assert!(body_cap <= MAX_BODY);
    let sixteen_records: Vec<Record> = (0..16)
        .map(|i| Record {
            kind: Signal::Span,
            owner_key: span_key.clone(),
            time_ns: -500 + i as i64,
            admitted_ns: ADMITTED,
            retain_until_ns: RETAIN,
            payload: Payload::Body(vec![0x5A; body_cap]),
        })
        .collect();
    let sixteen_batch = batch(&t, s, 2, 2, sixteen_records);
    sixteen_batch.validate().expect("16 max-body records valid");
    let sixteen_bytes = encode_batch_checked(&sixteen_batch).expect("encodes below MAX_ENTRY");
    assert!(sixteen_bytes.len() < MAX_ENTRY);
    assert_eq!(decode_batch(&sixteen_bytes).expect("decode"), sixteen_batch);

    // 3. 64 maximal-owner-key records (each owner_key == MAX_OWNER_KEY = 64 KiB, total == 4 MiB).
    let big_key = routed_sized_key(&t.org, &t.project, Signal::Log, s, MAX_OWNER_KEY);
    let key_records: Vec<Record> = (0..64)
        .map(|i| Record {
            kind: Signal::Log,
            owner_key: big_key.clone(),
            time_ns: i as i64,
            admitted_ns: ADMITTED,
            retain_until_ns: RETAIN,
            payload: Payload::Body(Vec::new()),
        })
        .collect();
    let key_batch = batch(&t, s, 3, 3, key_records);
    key_batch
        .validate()
        .expect("64 max-owner-key records valid");
    let key_bytes = encode_batch_checked(&key_batch).expect("encodes below MAX_ENTRY");
    assert!(key_bytes.len() < MAX_ENTRY);
    assert_eq!(decode_batch(&key_bytes).expect("decode"), key_batch);

    // 4. 512 metric sample records filling MAX_BATCH_BYTES.
    let metric_key = routed_sized_key(
        &t.org,
        &t.project,
        Signal::Metric,
        s,
        (MAX_BATCH_BYTES / MAX_RECORDS) - 16,
    );
    let metric_records: Vec<Record> = (0..MAX_RECORDS)
        .map(|i| Record {
            kind: Signal::Metric,
            owner_key: metric_key.clone(),
            time_ns: i as i64,
            admitted_ns: ADMITTED,
            retain_until_ns: RETAIN,
            payload: Payload::Sample(Value::Float {
                bits: 0x7ff0_0000_0000_0002,
            }),
        })
        .collect();
    let metric_batch = batch(&t, s, 4, 4, metric_records);
    metric_batch.validate().expect("512 metric records valid");
    let metric_bytes = encode_batch_checked(&metric_batch).expect("encodes below MAX_ENTRY");
    assert!(metric_bytes.len() < MAX_ENTRY);
    assert_eq!(decode_batch(&metric_bytes).expect("decode"), metric_batch);
}

// obligation: D6-18
#[test]
fn a_batch_above_the_bound_is_refused_before_proposal() {
    let t = Tenant::new();
    let s = slot(8);

    // Entry and peer message bound guards refuse one byte over the limit, non-retryable TooLarge.
    check_entry_bound(MAX_ENTRY).expect("exact MAX_ENTRY is allowed");
    let err = check_entry_bound(MAX_ENTRY + 1).expect_err("MAX_ENTRY + 1 refused");
    assert_eq!(err.code(), Code::TooLarge);
    assert!(!err.retryable());

    check_peer_message_bound(MAX_PEER_MESSAGE_LEN).expect("exact peer message bound allowed");
    let err = check_peer_message_bound(MAX_PEER_MESSAGE_LEN + 1)
        .expect_err("MAX_PEER_MESSAGE_LEN + 1 refused");
    assert_eq!(err.code(), Code::TooLarge);
    assert!(!err.retryable());

    // decode_entry refuses an oversized buffer before decode with non-retryable TooLarge.
    let oversized_raw = vec![0u8; MAX_ENTRY + 1];
    let err = decode_entry(&oversized_raw).expect_err("oversized raw refused before decode");
    assert_eq!(err.code(), Code::TooLarge);
    assert!(!err.retryable());

    // Build an oversized batch (17 * 256 KiB = 4.25 MiB > MAX_ENTRY).
    let key = routed_key(&t.org, &t.project, Signal::Log, s, 0);
    let oversized_records: Vec<Record> = (0..17)
        .map(|i| Record {
            kind: Signal::Log,
            owner_key: key.clone(),
            time_ns: 100 + i as i64,
            admitted_ns: ADMITTED,
            retain_until_ns: RETAIN,
            payload: Payload::Body(vec![b'z'; MAX_BODY]),
        })
        .collect();
    let oversized = batch(&t, s, 10, 10, oversized_records);
    assert!(encoded_batch_len(&oversized) > MAX_ENTRY);

    let err = encode_batch_checked(&oversized).expect_err("encode_batch_checked refuses oversized");
    assert_eq!(err.code(), Code::TooLarge);
    assert!(!err.retryable());

    // Through Engine::append: refused before proposal as non-retryable TooLarge, zero WAL writes.
    let rig = Rig::new(291);
    let engine = rig.open(&[8], limits(), 1);
    match engine.append(&ctx(), &t.scope(), &oversized) {
        Outcome::NotCommitted(fault) => {
            assert_eq!(fault.code(), Code::TooLarge);
            assert!(!fault.retryable());
        }
        other => panic!("expected NotCommitted(TooLarge), got {other:?}"),
    }
    assert_eq!(
        engine
            .lookup_receipt(&ctx(), &t.scope(), &request(&t, &oversized))
            .expect_err("nothing proposed or stored")
            .code(),
        Code::NotFound
    );
    // Next legal batch gets index 1, proving nothing entered the WAL.
    let ok = applied(engine.append(&ctx(), &t.scope(), &one(&t, s, 11, 0, 10, 42)));
    assert_eq!(ok.cursor.index, 1);
    engine.close().expect("close");
}

// obligation: D6-18
#[test]
fn the_erasure_probe_is_derived_from_the_header_without_decoding_records() {
    let t = Tenant::new();
    let s = slot(9);
    let mut b = batch(
        &t,
        s,
        20,
        20,
        vec![
            make_record(&t.org, &t.project, s, Signal::Metric, 0, -42, 0),
            make_record(&t.org, &t.project, s, Signal::Log, 0, 999_999, 32),
            make_record(&t.org, &t.project, s, Signal::Span, 0, 500, 16),
            make_record(&t.org, &t.project, s, Signal::Error, 0, 123, 8),
        ],
    );
    b.policy_epoch = 17;

    let bytes = encode_batch(&b);
    let mut expected_signals = SignalMask::EMPTY;
    for sig in [Signal::Metric, Signal::Log, Signal::Span, Signal::Error] {
        expected_signals.insert(sig);
    }

    // 1. Full entry probe.
    let EntryProbe::Batch(probe) = decode_probe(&bytes).expect("probe from full bytes") else {
        panic!("expected batch probe");
    };
    assert_eq!(probe.org, t.org);
    assert_eq!(probe.project, t.project);
    assert_eq!(probe.source, t.source);
    assert_eq!(probe.signals, expected_signals);
    assert_eq!(probe.min_time_ns, -42);
    assert_eq!(probe.max_time_ns, 999_999);
    assert_eq!(probe.policy_epoch, 17);
    assert_eq!(probe.record_count, 4);

    // 2. Header-only prefix (zero record bytes supplied): identical probe!
    let EntryProbe::Batch(header_only) =
        decode_probe(&bytes[..BATCH_HEADER_LEN]).expect("probe from header bytes alone")
    else {
        panic!("expected batch probe");
    };
    assert_eq!(header_only, probe);

    // 3. Completely corrupted record bytes after BATCH_HEADER_LEN: decode_batch fails,
    //    but decode_probe STILL returns the identical probe without touching record bytes!
    let mut garbled = bytes.clone();
    garbled[BATCH_HEADER_LEN..].fill(0xFF);
    assert_eq!(
        decode_batch(&garbled)
            .expect_err("garbled records must fail full decode")
            .code(),
        Code::Corrupt
    );
    let EntryProbe::Batch(from_garbled) =
        decode_probe(&garbled).expect("probe reads only fixed header")
    else {
        panic!("expected batch probe");
    };
    assert_eq!(from_garbled, probe);

    // 4. Truncated header fails closed as Corrupt.
    for end in 0..BATCH_HEADER_LEN {
        assert_eq!(
            decode_probe(&bytes[..end])
                .expect_err("truncated header")
                .code(),
            Code::Corrupt,
            "prefix len {end}"
        );
    }

    // 5. Tampering with pinned header probe (signals or time bounds) makes full decode_batch fail
    //    closed as Corrupt so a forged header can never hide records from erasure.
    let mut bad_signals = bytes.clone();
    // Flip a signal bit off (offset 162..164 is signals bitmask).
    bad_signals[162] ^= 1 << Signal::Log.code();
    assert_eq!(
        decode_batch(&bad_signals)
            .expect_err("mismatched signal mask")
            .code(),
        Code::Corrupt
    );

    let mut bad_min = bytes.clone();
    // Raise min_time_ns above an actual record's time (offset 164..172).
    bad_min[164..172].copy_from_slice(&0i64.to_le_bytes());
    assert_eq!(
        decode_batch(&bad_min)
            .expect_err("mismatched min_time_ns")
            .code(),
        Code::Corrupt
    );

    let mut bad_max = bytes.clone();
    // Lower max_time_ns below an actual record's time (offset 172..180).
    bad_max[172..180].copy_from_slice(&100i64.to_le_bytes());
    assert_eq!(
        decode_batch(&bad_max)
            .expect_err("mismatched max_time_ns")
            .code(),
        Code::Corrupt
    );

    // 6. Header structural checks in decode_probe: nonzero reserved, unknown signal bits,
    //    inverted min/max time range.
    let mut bad_reserved = bytes[..BATCH_HEADER_LEN].to_vec();
    bad_reserved[161] = 1;
    assert_eq!(
        decode_probe(&bad_reserved)
            .expect_err("nonzero reserved byte")
            .code(),
        Code::Corrupt
    );

    let mut bad_unknown_sig = bytes[..BATCH_HEADER_LEN].to_vec();
    bad_unknown_sig[163] |= 0x04; // bit 10 is outside SIGNALS (0..10)
    assert_eq!(
        decode_probe(&bad_unknown_sig)
            .expect_err("unknown signal bit")
            .code(),
        Code::Corrupt
    );

    let mut inverted_bounds = bytes[..BATCH_HEADER_LEN].to_vec();
    inverted_bounds[164..172].copy_from_slice(&500i64.to_le_bytes());
    inverted_bounds[172..180].copy_from_slice(&100i64.to_le_bytes());
    assert_eq!(
        decode_probe(&inverted_bounds)
            .expect_err("min_time_ns > max_time_ns")
            .code(),
        Code::Corrupt
    );
}

// obligation: D6-18
#[test]
fn a_probe_never_misses_a_matching_record() {
    let mut rng = Seed(0x29_06_18).rng();
    let orgs = [id(1), id(2), id(3)];
    let projects = [id(10), id(11), id(12)];
    let sources = [id(20), id(21)];
    let s = slot(12);

    let time_pool: [i64; 12] = [
        i64::MIN,
        i64::MIN + 1,
        -1_000_000,
        -1,
        0,
        1,
        100,
        500,
        10_000,
        1_700_000_000_000_000_000,
        i64::MAX - 1,
        i64::MAX,
    ];

    let mut total_checks = 0usize;
    let mut true_positives = 0usize;
    let mut true_negatives = 0usize;

    for case in 0..300u64 {
        let org = orgs[rng.below(orgs.len() as u64) as usize];
        let project = projects[rng.below(projects.len() as u64) as usize];
        let source = sources[rng.below(sources.len() as u64) as usize];
        let t = Tenant {
            org,
            project,
            source,
            producer: id(30),
        };
        let count = 1 + rng.below(16) as usize;
        let mut records = Vec::with_capacity(count);
        for i in 0..count {
            let kind = Signal::ALL[rng.below(Signal::ALL.len() as u64) as usize];
            let time_ns = if rng.below(3) == 0 {
                time_pool[rng.below(time_pool.len() as u64) as usize]
            } else {
                (rng.below(2_000) as i64) - 1_000
            };
            let body_len = rng.below(32) as usize;
            records.push(make_record(
                &org,
                &project,
                s,
                kind,
                i % 4,
                time_ns,
                body_len,
            ));
        }
        let mut b = batch(&t, s, case + 1, case + 1, records);
        b.policy_epoch = 1 + rng.below(10);

        let bytes = encode_batch(&b);
        let probe = decode_probe(&bytes).expect("probe");
        let decoded = decode_batch(&bytes).expect("full decode");

        // Build test predicates covering retire_org, retire_project, and historical_range.
        let mut predicates: Vec<ErasureModePredicate> = Vec::new();
        for &o in &orgs {
            predicates.push(ErasureModePredicate::RetireOrg { org: o });
            for &p in &projects {
                predicates.push(ErasureModePredicate::RetireProject { org: o, project: p });
            }
        }
        for _ in 0..24 {
            let o = orgs[rng.below(orgs.len() as u64) as usize];
            let p = projects[rng.below(projects.len() as u64) as usize];
            let sig = Signal::ALL[rng.below(Signal::ALL.len() as u64) as usize];
            let a = if rng.below(3) == 0 {
                time_pool[rng.below(time_pool.len() as u64) as usize]
            } else {
                (rng.below(2_200) as i64) - 1_100
            };
            let b_t = if rng.below(3) == 0 {
                time_pool[rng.below(time_pool.len() as u64) as usize]
            } else {
                (rng.below(2_200) as i64) - 1_100
            };
            let (start_ns, end_ns) = if a < b_t {
                (a, b_t)
            } else if b_t < a {
                (b_t, a)
            } else if a < i64::MAX {
                (a, a + 1)
            } else {
                (i64::MAX - 1, i64::MAX)
            };
            predicates.push(ErasureModePredicate::HistoricalRange {
                org: o,
                project: p,
                signal: sig,
                start_ns,
                end_ns,
            });
        }

        // Exact boundary checks around every record's time: [t, t+1), [t-1, t), [t+1, t+2).
        for rec in &decoded.records {
            if rec.time_ns < i64::MAX {
                predicates.push(ErasureModePredicate::HistoricalRange {
                    org: decoded.org,
                    project: decoded.project,
                    signal: rec.kind,
                    start_ns: rec.time_ns,
                    end_ns: rec.time_ns + 1,
                });
            }
            if rec.time_ns > i64::MIN {
                predicates.push(ErasureModePredicate::HistoricalRange {
                    org: decoded.org,
                    project: decoded.project,
                    signal: rec.kind,
                    start_ns: rec.time_ns - 1,
                    end_ns: rec.time_ns,
                });
            }
        }

        for pred in &predicates {
            let full_matches = match *pred {
                ErasureModePredicate::RetireOrg { org } => decoded.org == org,
                ErasureModePredicate::RetireProject { org, project } => {
                    decoded.org == org && decoded.project == project
                }
                ErasureModePredicate::HistoricalRange {
                    org,
                    project,
                    signal,
                    start_ns,
                    end_ns,
                } => {
                    decoded.org == org
                        && decoded.project == project
                        && decoded.records.iter().any(|r| {
                            r.kind == signal && r.time_ns >= start_ns && r.time_ns < end_ns
                        })
                }
                ErasureModePredicate::Entity { .. } => unreachable!(),
            };
            let probe_matches = probe.may_match(pred).expect("valid phase 2 predicate");
            total_checks += 1;
            if full_matches {
                assert!(
                    probe_matches,
                    "case {case}: probe MISSED matching record! probe={probe:?} pred={pred:?}"
                );
                true_positives += 1;
            } else if !probe_matches {
                true_negatives += 1;
            }
        }
    }

    assert!(total_checks > 10_000);
    assert!(true_positives > 500, "must exercise matching cases");
    assert!(
        true_negatives > 5_000,
        "probe must filter non-matching entries, not trivially return true"
    );
}

// obligation: D6-18
#[test]
fn the_consumption_fields_round_trip_and_a_mismatch_with_the_batch_is_applied_rejected() {
    let t = Tenant::new();
    let s = slot(15);

    // 1. Round-trip of QuotaConsumption fields.
    let res_id = id(0x99);
    let mut b = batch(
        &t,
        s,
        1,
        1,
        vec![
            metric(&t, s, 0, 100, Value::Count(10), RETAIN),
            metric(&t, s, 1, 101, Value::Count(20), RETAIN),
            log_record(&t, s, 0, 102, b"hello"),
        ],
    );
    b.consumption = QuotaConsumption {
        reservation_id: res_id,
        admitted_bytes: b.canonical_admitted_bytes(),
        new_series_count: 2,
    };
    let encoded = encode_batch(&b);
    let back = decode_batch(&encoded).expect("decode with consumption");
    assert_eq!(back.consumption, b.consumption);
    assert_eq!(back.consumption.reservation_id, res_id);
    assert_eq!(
        back.consumption.admitted_bytes,
        b.canonical_admitted_bytes()
    );
    assert_eq!(back.consumption.new_series_count, 2);

    // 2. Ordered apply via SimGroup: consumption mismatches are applied-rejected (never WAL corrupt!).
    let (disk, _) = sim_disk(295);
    let deny = Arc::new(DenyEpoch::new());
    let mut world: World<SimEvent> = World::new(Seed(295), WorldConfig::default());
    let cfg = SimGroupConfig {
        slot: s,
        incarnation: world.incarnation(),
        segment_bytes: 1 << 20,
        cut_every: u64::MAX,
        acknowledge: false,
    };
    let mut group = SimGroup::open(
        probe(&disk, &ProbeState::new()),
        "w/g15",
        &cfg,
        deny.clone(),
        Arc::new(world.clock().clone()),
    )
    .expect("open group");
    let meta = OpMeta {
        scope: t.scope(),
        org: t.org,
        project: t.project,
        source: t.source,
    };

    // Case A: admitted_bytes too small.
    let mut wrong_bytes_low = one(&t, s, 10, 0, 100, 1);
    wrong_bytes_low.consumption.admitted_bytes -= 1;
    // Case B: admitted_bytes too large.
    let mut wrong_bytes_high = one(&t, s, 11, 0, 101, 2);
    wrong_bytes_high.consumption.admitted_bytes += 1;
    // Case C: new_series_count exceeds distinct metric series in the batch.
    let mut wrong_series_over = one(&t, s, 12, 0, 102, 3);
    wrong_series_over.consumption.new_series_count = 2;
    // Case D: new_series_count under-declares unseen metric series (0 for a brand-new series).
    let mut wrong_series_under = one(&t, s, 13, 0, 103, 4);
    wrong_series_under.consumption.new_series_count = 0;

    for (tok, bad) in [
        (1u64, &wrong_bytes_low),
        (2, &wrong_bytes_high),
        (3, &wrong_series_over),
        (4, &wrong_series_under),
    ] {
        // Encoding & decoding succeed (not WAL corruption).
        let payload = encode_batch(bad);
        decode_batch(&payload).expect("mismatched consumption decodes cleanly");
        group.propose(&mut world, tok, meta.clone(), payload);
    }
    group.run(&mut world);
    let replies = group.take_replies();
    assert_eq!(replies.len(), 4);
    for (idx, (tok, outcome)) in replies.iter().enumerate() {
        assert_eq!(*tok, (idx + 1) as u64);
        match outcome {
            Outcome::AppliedRejected(fault) => {
                assert_eq!(fault.code(), Code::Invalid, "tok {tok}");
                assert!(!fault.retryable(), "tok {tok}");
            }
            other => panic!("tok {tok}: expected AppliedRejected(Invalid), got {other:?}"),
        }
        let stored = group
            .outcome((idx + 1) as u64)
            .expect("outcome read")
            .expect("outcome stored");
        assert_eq!(stored.kind, OutcomeKind::InvalidBatch, "tok {tok}");
    }

    // Group is healthy (not latched/corrupted): a valid batch introducing series 0 with
    // new_series_count = 1 is admitted!
    let valid_first = one(&t, s, 14, 0, 200, 10);
    group.propose(&mut world, 5, meta.clone(), encode_batch(&valid_first));
    group.run(&mut world);
    let replies = group.take_replies();
    assert!(matches!(replies.as_slice(), [(5, Outcome::Applied(_))]));

    // Now that series 0 is known, a second batch for series 0 with new_series_count = 0 IS admitted!
    let mut valid_existing = one(&t, s, 15, 0, 201, 11);
    valid_existing.consumption.new_series_count = 0;
    group.propose(&mut world, 6, meta.clone(), encode_batch(&valid_existing));
    group.run(&mut world);
    let replies = group.take_replies();
    assert!(matches!(replies.as_slice(), [(6, Outcome::Applied(_))]));

    // CancelFence { reservation } ordered before a batch with the same reservation_id rejects it!
    let cancelled_res = id(0xAB);
    group.propose_fence(&mut world, 7, encode_cancel_fence(cancelled_res));
    let mut fenced_batch = one(&t, s, 16, 1, 202, 12);
    fenced_batch.consumption.reservation_id = cancelled_res;
    group.propose(&mut world, 8, meta.clone(), encode_batch(&fenced_batch));
    group.run(&mut world);
    let replies = group.take_replies();
    assert_eq!(replies.len(), 2);
    assert!(matches!(replies[0], (7, Outcome::Applied(_))));
    match &replies[1] {
        (8, Outcome::AppliedRejected(fault)) => {
            assert_eq!(fault.code(), Code::Forbidden);
            assert!(!fault.retryable());
        }
        other => panic!("expected AppliedRejected(Forbidden) after CancelFence, got {other:?}"),
    }

    // Reopen cleanly: WAL and metadata are intact and restore all applied-rejected and admitted outcomes.
    drop(group);
    let group = SimGroup::open(
        probe(&disk, &ProbeState::new()),
        "w/g15",
        &SimGroupConfig {
            incarnation: world.incarnation() + 1,
            ..cfg
        },
        deny,
        Arc::new(world.clock().clone()),
    )
    .expect("reopen after consumption rejections and cancel fence");
    assert_eq!(group.published(), 8);

    // 3. Through Engine::append: under-declared new_series_count (0 for a brand-new series) passes
    //    stateless preflight, commits to WAL, and is durably AppliedRejected at ordered apply.
    let rig = Rig::new(297);
    let engine = rig.open(&[15], limits(), 1);
    let mut under = one(&t, s, 90, 0, 500, 77);
    under.consumption.new_series_count = 0;
    match engine.append(&ctx(), &t.scope(), &under) {
        Outcome::AppliedRejected(fault) => {
            assert_eq!(fault.code(), Code::Invalid);
            assert!(!fault.retryable());
        }
        other => panic!("expected AppliedRejected(Invalid) from Engine::append, got {other:?}"),
    }
    let admitted = applied(engine.append(&ctx(), &t.scope(), &one(&t, s, 91, 0, 501, 78)));
    assert_eq!(admitted.cursor.index, 2);
    engine.close().expect("close");
}

// obligation: D6-18
#[test]
fn an_entity_mode_predicate_is_refused_by_phase_2_erasure_with_a_typed_error() {
    let t = Tenant::new();
    let s = slot(16);
    let b = one(&t, s, 1, 0, 100, 1);
    let batch_probe = decode_probe(&encode_batch(&b)).expect("batch probe");
    let cancel_probe = decode_probe(&encode_cancel_fence(id(0x55))).expect("cancel probe");
    let cap = issue_erase(t.org, t.source, PolicyEpoch::new(1));
    let fence_bytes = fence_payload(
        &cap,
        id(0x66),
        &[DeletePredicate::Project { project: t.project }],
    )
    .expect("fence");
    let fence_probe = decode_probe(&fence_bytes).expect("fence probe");

    let rig = Rig::new(296);
    let engine = rig.open(&[16], limits(), 1);
    let r = applied(engine.append(&ctx(), &t.scope(), &b));
    assert_eq!(r.cursor.index, 1);

    for kind in [
        EntityKind::Replay,
        EntityKind::Profile,
        EntityKind::Artifact,
    ] {
        let entity_pred = ErasureModePredicate::Entity {
            org: t.org,
            project: t.project,
            kind,
            entity_id: id(0x77),
        };

        // 1. Direct predicate validation refuses entity mode with typed non-retryable Unsupported.
        let err = entity_pred
            .validate_phase2()
            .expect_err("entity mode refused by Phase 2");
        assert_eq!(err.code(), Code::Unsupported, "{kind:?}");
        assert!(!err.retryable(), "{kind:?}");

        // 2. Erasure probe evaluation refuses entity mode on every entry kind.
        for probe in [&batch_probe, &fence_probe, &cancel_probe] {
            let err = probe
                .may_match(&entity_pred)
                .expect_err("probe refuses entity mode");
            assert_eq!(err.code(), Code::Unsupported, "{kind:?}");
            assert!(!err.retryable(), "{kind:?}");
        }

        // 3. ErasePredicate conversion refuses entity mode.
        let err = ErasePredicate::from_mode(&entity_pred)
            .expect_err("ErasePredicate refuses entity mode");
        assert_eq!(err.code(), Code::Unsupported, "{kind:?}");
        assert!(!err.retryable(), "{kind:?}");

        // 4. Engine Phase 2 erasure entry point refuses entity mode with typed Unsupported
        //    without pausing admission or disturbing stored rows.
        let err = engine
            .erase_with_mode(&ctx(), &cap, &entity_pred, &NoGuard)
            .expect_err("Engine::erase_with_mode refuses entity mode");
        assert_eq!(err.code(), Code::Unsupported, "{kind:?}");
        assert!(!err.retryable(), "{kind:?}");
    }

    // Invalid HistoricalRange (start_ns >= end_ns) is refused as Invalid.
    for (start_ns, end_ns) in [(100, 100), (200, 100)] {
        let bad_range = ErasureModePredicate::HistoricalRange {
            org: t.org,
            project: t.project,
            signal: Signal::Metric,
            start_ns,
            end_ns,
        };
        assert_eq!(
            batch_probe
                .may_match(&bad_range)
                .expect_err("invalid range")
                .code(),
            Code::Invalid
        );
        assert_eq!(
            ErasePredicate::from_mode(&bad_range)
                .expect_err("invalid range")
                .code(),
            Code::Invalid
        );
    }

    // Store still serves normally after refused entity-mode erasure attempts, and accepts valid
    // Phase 2 modes (`historical_range`, `retire_project`, `retire_org`).
    let r2 = applied(engine.append(&ctx(), &t.scope(), &one(&t, s, 2, 0, 200, 2)));
    assert_eq!(r2.cursor.index, 2);
    let range_mode = ErasureModePredicate::HistoricalRange {
        org: t.org,
        project: t.project,
        signal: Signal::Metric,
        start_ns: 90,
        end_ns: 150,
    };
    let report = engine
        .erase_with_mode(&ctx(), &cap, &range_mode, &NoGuard)
        .expect("Phase 2 historical_range mode succeeds");
    assert_eq!(report.rows_erased, 1);
    let org_mode = ErasureModePredicate::RetireOrg { org: t.org };
    let report = engine
        .erase_with_mode(&ctx(), &cap, &org_mode, &NoGuard)
        .expect("Phase 2 retire_org mode succeeds");
    assert_eq!(report.rows_erased, 1);
    engine.close().expect("close");
}

// obligation: D6-18
#[test]
fn cancel_fence_and_deny_fence_round_trip_and_probe_cleanly() {
    let t = Tenant::new();
    let res = id(0xCC);
    let cancel_bytes = encode_cancel_fence(res);
    assert_eq!(cancel_bytes.len(), CANCEL_FENCE_LEN);
    assert!(cancel_bytes.len() < MAX_ENTRY);

    let decoded = decode_cancel_fence(&cancel_bytes).expect("decode_cancel_fence");
    assert_eq!(decoded, CancelFence { reservation: res });
    assert_eq!(
        decode_entry(&cancel_bytes).expect("decode_entry cancel fence"),
        ReplicatedEntry::CancelFence(CancelFence { reservation: res })
    );

    // Every proper prefix, trailing byte, wrong magic/version, nonzero reserved, and zero ID fail.
    for end in 0..CANCEL_FENCE_LEN {
        assert_eq!(
            decode_cancel_fence(&cancel_bytes[..end])
                .expect_err("prefix")
                .code(),
            Code::Corrupt
        );
    }
    let mut longer = cancel_bytes.clone();
    longer.push(0);
    assert_eq!(
        decode_cancel_fence(&longer).expect_err("trailing").code(),
        Code::Corrupt
    );
    let mut bad_reserved = cancel_bytes.clone();
    bad_reserved[6] = 1;
    assert_eq!(
        decode_cancel_fence(&bad_reserved)
            .expect_err("nonzero reserved")
            .code(),
        Code::Corrupt
    );
    let mut zero_id = cancel_bytes.clone();
    zero_id[8..24].fill(0);
    assert_eq!(
        decode_cancel_fence(&zero_id).expect_err("zero id").code(),
        Code::Corrupt
    );

    // CancelFence probe: carries reservation ID and never matches Phase 2 deletion modes.
    let cancel_probe = decode_probe(&cancel_bytes).expect("probe cancel fence");
    assert_eq!(
        cancel_probe,
        EntryProbe::CancelFence(CancelFence { reservation: res })
    );
    for pred in [
        ErasureModePredicate::RetireOrg { org: t.org },
        ErasureModePredicate::RetireProject {
            org: t.org,
            project: t.project,
        },
        ErasureModePredicate::HistoricalRange {
            org: t.org,
            project: t.project,
            signal: Signal::Log,
            start_ns: i64::MIN,
            end_ns: i64::MAX,
        },
    ] {
        assert!(!cancel_probe.may_match(&pred).expect("valid phase 2 pred"));
    }

    // Deny Fence (`SPDN`) round-trip and header-only probe without decoding predicates.
    let cap = issue_erase(t.org, t.source, PolicyEpoch::new(9));
    let op = id(0xDD);
    let fence_bytes = fence_payload(
        &cap,
        op,
        &[
            DeletePredicate::Project { project: t.project },
            DeletePredicate::Range {
                project: t.project,
                signal: Signal::Log,
                start_ns: 10,
                end_ns: 20,
            },
        ],
    )
    .expect("fence_payload");
    assert!(fence_bytes.len() < MAX_ENTRY);
    let ReplicatedEntry::Fence(fence) = decode_entry(&fence_bytes).expect("decode_entry fence")
    else {
        panic!("expected Fence entry");
    };
    assert_eq!(fence.org, t.org);
    assert_eq!(fence.principal, t.source);
    assert_eq!(fence.operation, op);
    assert_eq!(fence.epoch, 9);
    assert_eq!(fence.predicates.len(), 2);

    let EntryProbe::Fence(fp) = decode_probe(&fence_bytes).expect("probe fence") else {
        panic!("expected FenceProbe");
    };
    assert_eq!(fp.org, t.org);
    assert_eq!(fp.principal, t.source);
    assert_eq!(fp.operation, op);
    assert_eq!(fp.policy_epoch, 9);
    assert_eq!(fp.predicate_count, 2);

    // Garbling predicate bytes after the 64-byte fence header still decodes the header probe.
    let mut garbled_fence = fence_bytes.clone();
    garbled_fence[64..].fill(0xFF);
    assert_eq!(
        decode_probe(&garbled_fence).expect("header-only fence probe"),
        EntryProbe::Fence(fp)
    );
    assert!(
        !EntryProbe::Fence(fp)
            .may_match(&ErasureModePredicate::RetireOrg { org: t.org })
            .expect("valid phase 2 pred")
    );
}

// obligation: D6-18
#[test]
fn group_rt_refuses_entry_above_max_entry_before_wal_append_without_latching() {
    let t = Tenant::new();
    let s = slot(17);
    let (disk, _) = sim_disk(298);
    let deny = Arc::new(DenyEpoch::new());
    let mut world: World<SimEvent> = World::new(Seed(298), WorldConfig::default());
    let cfg = SimGroupConfig {
        slot: s,
        incarnation: world.incarnation(),
        segment_bytes: 1 << 20,
        cut_every: u64::MAX,
        acknowledge: false,
    };
    let mut group = SimGroup::open(
        probe(&disk, &ProbeState::new()),
        "w/g17",
        &cfg,
        deny,
        Arc::new(world.clock().clone()),
    )
    .expect("open group");
    let meta = OpMeta {
        scope: t.scope(),
        org: t.org,
        project: t.project,
        source: t.source,
    };

    // Propose a payload one byte above MAX_ENTRY (still well below WAL MAX_PAYLOAD = 16 MiB).
    // GroupCore must refuse before WAL append with non-retryable TooLarge and stay unlatched.
    group.propose(&mut world, 1, meta.clone(), vec![0u8; MAX_ENTRY + 1]);
    group.run(&mut world);
    let replies = group.take_replies();
    assert_eq!(replies.len(), 1);
    match &replies[0] {
        (1, Outcome::NotCommitted(fault)) => {
            assert_eq!(fault.code(), Code::TooLarge);
            assert!(!fault.retryable());
        }
        other => panic!("expected NotCommitted(TooLarge), got {other:?}"),
    }

    // Group is unlatched and zero entries entered the WAL: the next legal batch gets index 1.
    let ok_batch = one(&t, s, 1, 0, 100, 7);
    group.propose(&mut world, 2, meta, encode_batch(&ok_batch));
    group.run(&mut world);
    let replies = group.take_replies();
    match &replies[0] {
        (2, Outcome::Applied(receipt)) => assert_eq!(receipt.cursor.index, 1),
        other => panic!("group latched or wrote oversized entry: {other:?}"),
    }
}

// obligation: D6-18
#[test]
fn metadata_rebuild_after_consumption_rejection_and_cut_stays_deterministic() {
    use sp_sim::Disk;
    use std::path::Path;

    let t = Tenant::new();
    let s = slot(18);
    let rig = Rig::new(299);
    let engine = rig.open(&[18], limits(), 1);

    // Entry 1: under-declared new_series_count = 0 for brand-new series 0 -> AppliedRejected!
    let mut rejected_first = one(&t, s, 1, 0, 100, 11);
    rejected_first.consumption.new_series_count = 0;
    match engine.append(&ctx(), &t.scope(), &rejected_first) {
        Outcome::AppliedRejected(fault) => {
            assert_eq!(fault.code(), Code::Invalid);
            assert!(!fault.retryable());
        }
        other => panic!("expected AppliedRejected(Invalid), got {other:?}"),
    }
    assert_eq!(
        engine
            .lookup_receipt(&ctx(), &t.scope(), &request(&t, &rejected_first))
            .expect_err("rejected batch has no receipt")
            .code(),
        Code::NotFound
    );

    // Entry 2: valid batch introducing series 0 at t=200 -> Admitted!
    let admitted_second = one(&t, s, 2, 0, 200, 22);
    let r2 = applied(engine.append(&ctx(), &t.scope(), &admitted_second));
    assert_eq!(r2.cursor.index, 2);

    // Seal entry 2 into a segment (`sealed_cut = 2`).
    let cut = engine
        .cut_now(&ctx(), s)
        .expect("cut")
        .expect("rows sealed");
    assert_eq!(cut.cut, 2);
    engine.close().expect("close");

    // Delete `meta.redb` to force a deterministic rebuild from the certified WAL (`O110-12`).
    rig.disk.with(|d| {
        d.remove(Path::new("data/g18/meta/meta.redb"))
            .expect("remove meta.redb");
        d.sync_dir(Path::new("data/g18/meta"))
            .expect("sync meta dir");
    });

    let reopened = rig.open(&[18], limits(), 2);
    // Entry 1 MUST still be rejected after rebuild (never falsely admitted from future sealed segment!).
    assert_eq!(
        reopened
            .lookup_receipt(&ctx(), &t.scope(), &request(&t, &rejected_first))
            .expect_err("Entry 1 must remain rejected after metadata rebuild")
            .code(),
        Code::NotFound
    );
    // Entry 2 keeps its exact original receipt.
    let got_r2 = reopened
        .lookup_receipt(&ctx(), &t.scope(), &request(&t, &admitted_second))
        .expect("Entry 2 receipt survives rebuild");
    assert_eq!(got_r2, r2);
    // Series 0 is now known from Entry 2, so a new batch with new_series_count = 0 is admitted.
    let mut third = one(&t, s, 3, 0, 300, 33);
    third.consumption.new_series_count = 0;
    let r3 = applied(reopened.append(&ctx(), &t.scope(), &third));
    assert_eq!(r3.cursor.index, 3);
    reopened.close().expect("close reopened");
}

// obligation: D6-18
#[test]
fn edge_cases_of_limits_probe_auth_order_and_known_series_lifecycle() {
    let t = Tenant::new();
    let s = slot(19);

    // 1. Peer message overhead provably covers worst-case raft-rs MsgAppend packed with 4-byte
    //    empty election no-op entries (2 bytes outer protobuf framing per 4-byte entry = 50%).
    const {
        assert!(PEER_MSG_OVERHEAD >= (MAX_ENTRY / 2) + 4096);
        assert!(MAX_TRANSPORT_FRAME_LEN < MAX_PAYLOAD as usize);
    }

    // 2. Every entry decoder returns non-retryable TooLarge above MAX_ENTRY.
    let too_big = vec![0u8; MAX_ENTRY + 1];
    for err in [
        decode_batch(&too_big).expect_err("decode_batch"),
        decode_cancel_fence(&too_big).expect_err("decode_cancel_fence"),
        decode_entry(&too_big).expect_err("decode_entry"),
        decode_probe(&too_big).expect_err("decode_probe"),
    ] {
        assert_eq!(err.code(), Code::TooLarge);
        assert!(!err.retryable());
    }

    // 3. Impossible SPBE header: count == 1 with 2 signal bits set fails decode_probe as Corrupt.
    let one_rec = one(&t, s, 1, 0, 100, 1);
    let mut bad_popcount = encode_batch(&one_rec)[..BATCH_HEADER_LEN].to_vec();
    let mut two_sigs = SignalMask::EMPTY;
    two_sigs.insert(Signal::Metric);
    two_sigs.insert(Signal::Log);
    bad_popcount[162..164].copy_from_slice(&two_sigs.bits().to_le_bytes());
    assert_eq!(
        decode_probe(&bad_popcount)
            .expect_err("signals popcount > record_count")
            .code(),
        Code::Corrupt
    );

    // 4. Empty-record SPBE (`count == 0`): decodes cleanly, HistoricalRange never matches,
    //    RetireOrg/RetireProject match by org/project, and ordered apply rejects without corruption.
    let empty_batch = batch(&t, s, 2, 2, Vec::new());
    let empty_bytes = encode_batch(&empty_batch);
    assert_eq!(
        decode_batch(&empty_bytes).expect("empty decode"),
        empty_batch
    );
    let empty_probe = decode_probe(&empty_bytes).expect("empty probe");
    assert!(
        !empty_probe
            .may_match(&ErasureModePredicate::HistoricalRange {
                org: t.org,
                project: t.project,
                signal: Signal::Metric,
                start_ns: i64::MIN,
                end_ns: i64::MAX,
            })
            .expect("valid range")
    );
    assert!(
        empty_probe
            .may_match(&ErasureModePredicate::RetireOrg { org: t.org })
            .expect("valid retire_org")
    );
    assert!(
        empty_probe
            .may_match(&ErasureModePredicate::RetireProject {
                org: t.org,
                project: t.project,
            })
            .expect("valid retire_project")
    );

    // 5. Auth precedes size/mode validation in Engine::append and Engine::erase_with_mode.
    let rig = Rig::new(300);
    let engine = rig.open(&[19], limits(), 1);
    let key = routed_key(&t.org, &t.project, Signal::Log, s, 0);
    let oversized_records: Vec<Record> = (0..17)
        .map(|i| Record {
            kind: Signal::Log,
            owner_key: key.clone(),
            time_ns: 100 + i as i64,
            admitted_ns: ADMITTED,
            retain_until_ns: RETAIN,
            payload: Payload::Body(vec![b'z'; MAX_BODY]),
        })
        .collect();
    let oversized = batch(&t, s, 3, 3, oversized_records);
    match engine.append(&ctx(), &t.scope_without_grant(), &oversized) {
        Outcome::NotCommitted(fault) => {
            assert_eq!(fault.code(), Code::Forbidden);
            assert!(!fault.retryable());
        }
        other => panic!("unauthenticated oversized append must be Forbidden, got {other:?}"),
    }

    let other_org = id(99);
    let foreign_cap = issue_erase(other_org, id(98), PolicyEpoch::new(1));
    let err = engine
        .erase_with_mode(
            &ctx(),
            &foreign_cap,
            &ErasureModePredicate::Entity {
                org: t.org,
                project: t.project,
                kind: EntityKind::Replay,
                entity_id: id(77),
            },
            &NoGuard,
        )
        .expect_err("cross-org erase_with_mode must be Forbidden");
    assert_eq!(err.code(), Code::Forbidden);

    // 6. known_series refcounting under equal-time collapse, partial erasure, and full erasure;
    //    plus RetireOrg erasing multiple projects of target org without touching another org.
    let b1 = batch(
        &t,
        s,
        10,
        10,
        vec![
            metric(&t, s, 0, 100, Value::Count(1), RETAIN),
            metric(&t, s, 0, 200, Value::Count(2), RETAIN),
        ],
    );
    applied(engine.append(&ctx(), &t.scope(), &b1));
    // Duplicate equal-time sample collapses; new_series_count = 0 is valid.
    let mut dup = one(&t, s, 11, 0, 100, 1);
    dup.consumption.new_series_count = 0;
    applied(engine.append(&ctx(), &t.scope(), &dup));

    // Partial erasure removes t=100 only; series 0 still has t=200 so new_series_count = 0 works!
    let cap = issue_erase(t.org, t.source, PolicyEpoch::new(1));
    let r = engine
        .erase_with_mode(
            &ctx(),
            &cap,
            &ErasureModePredicate::HistoricalRange {
                org: t.org,
                project: t.project,
                signal: Signal::Metric,
                start_ns: 90,
                end_ns: 150,
            },
            &NoGuard,
        )
        .expect("partial erasure");
    assert_eq!(r.rows_erased, 1);
    let mut still_known = one(&t, s, 12, 0, 250, 3);
    still_known.consumption.new_series_count = 0;
    applied(engine.append(&ctx(), &t.scope(), &still_known));

    // Erase all remaining samples of series 0 -> series 0 is forgotten; new_series_count = 0 now fails!
    let r = engine
        .erase_with_mode(
            &ctx(),
            &cap,
            &ErasureModePredicate::HistoricalRange {
                org: t.org,
                project: t.project,
                signal: Signal::Metric,
                start_ns: 150,
                end_ns: 300,
            },
            &NoGuard,
        )
        .expect("full series erasure");
    assert_eq!(r.rows_erased, 2);
    let mut now_unseen = one(&t, s, 13, 0, 350, 4);
    now_unseen.consumption.new_series_count = 0;
    match engine.append(&ctx(), &t.scope(), &now_unseen) {
        Outcome::AppliedRejected(fault) => {
            assert_eq!(fault.code(), Code::Invalid);
            assert!(!fault.retryable());
        }
        other => panic!("expected AppliedRejected after series forgotten, got {other:?}"),
    }

    // RetireOrg erases two projects of t.org while leaving other_org intact.
    let t_p2 = Tenant {
        project: id(22),
        ..t
    };
    let t_other = Tenant {
        org: other_org,
        project: id(55),
        source: id(56),
        producer: id(57),
    };
    applied(engine.append(&ctx(), &t.scope(), &one(&t, s, 20, 0, 400, 1)));
    applied(engine.append(&ctx(), &t_p2.scope(), &one(&t_p2, s, 21, 0, 401, 2)));
    let other_r =
        applied(engine.append(&ctx(), &t_other.scope(), &one(&t_other, s, 22, 0, 402, 3)));
    let org_report = engine
        .erase_with_mode(
            &ctx(),
            &cap,
            &ErasureModePredicate::RetireOrg { org: t.org },
            &NoGuard,
        )
        .expect("retire_org");
    assert_eq!(org_report.rows_erased, 2);
    assert_eq!(
        engine
            .lookup_receipt(
                &ctx(),
                &t_other.scope(),
                &request(&t_other, &one(&t_other, s, 22, 0, 402, 3))
            )
            .expect("other org untouched"),
        other_r
    );
    engine.close().expect("close");

    // 7. Same-cohort multi-batch admission: batch 1 introduces a series and batch 2 in the SAME
    //    apply cohort writes to that series with new_series_count = 0 (both admitted!), plus
    //    empty-record SPBE is applied-rejected in ordered apply without corrupting the WAL.
    let (disk, _) = sim_disk(301);
    let deny = Arc::new(DenyEpoch::new());
    let mut world: World<SimEvent> = World::new(Seed(301), WorldConfig::default());
    let cfg = SimGroupConfig {
        slot: s,
        incarnation: world.incarnation(),
        segment_bytes: 1 << 20,
        cut_every: u64::MAX,
        acknowledge: false,
    };
    let mut group = SimGroup::open(
        probe(&disk, &ProbeState::new()),
        "w/g19",
        &cfg,
        deny,
        Arc::new(world.clock().clone()),
    )
    .expect("open group");
    let meta = OpMeta {
        scope: t.scope(),
        org: t.org,
        project: t.project,
        source: t.source,
    };
    let cohort_first = one(&t, s, 30, 0, 500, 1);
    let mut cohort_second = one(&t, s, 31, 0, 501, 2);
    cohort_second.consumption.new_series_count = 0;
    group.propose(&mut world, 1, meta.clone(), encode_batch(&cohort_first));
    group.propose(&mut world, 2, meta.clone(), encode_batch(&cohort_second));
    group.propose(&mut world, 3, meta, empty_bytes);
    group.run(&mut world);
    let replies = group.take_replies();
    assert_eq!(replies.len(), 3);
    assert!(matches!(replies[0], (1, Outcome::Applied(_))));
    assert!(matches!(replies[1], (2, Outcome::Applied(_))));
    assert!(matches!(
        &replies[2],
        (3, Outcome::AppliedRejected(fault)) if fault.code() == Code::Invalid && !fault.retryable()
    ));
}
