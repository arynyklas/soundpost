//! Sealed page codec verification (`design` §7.3; `plan2` Task 2.20; obligation `D7.3-2`).
//!
//! Verifies bit-exact round-trip across every `Signal`, `Payload`, `Value` (`Float` with arbitrary
//! IEEE-754 NaN payloads, `-0.0` vs `+0.0`, subnormals, `±Inf`, and Prometheus `STALE_NAN_BITS`;
//! `Count` including values above `2^53` and `u64::MAX`; `NativeHistogram` in Integer Delta,
//! Integer Absolute, and Float flavors with standard & custom-bounds schemas, positive/negative
//! spans, counter reset hints, and independent stale distinctions), extreme & out-of-order
//! timestamps, dictionary-coded safe strings, optional RFC 8878 zstd compression, and safe refusal
//! of corrupted, truncated, overlong, and decompression-bomb inputs.

use sp_model::{
    BatchHash, CounterResetHint, HistogramFlavor, HistogramSpan, Id, IntegerBuckets,
    NativeHistogram, NormalizedBatch, Payload, Record, RouteSlot, STALE_NAN_BITS, Signal, Value,
};
use sp_sim::{Rng, Seed, SimRng};
use sp_storage::codec::delta::{
    decode_float_bits_column, decode_i64_column, decode_u64_column, encode_float_bits_column,
    encode_i64_column, encode_u64_column,
};
use sp_storage::codec::dict::{decode_dict, encode_dict};
use sp_storage::codec::zstd::{MAX_DECODED_PAGE_BYTES, compress, decompress};
use sp_storage::codec::{PageCompression, decode_page, encode_page};
use sp_storage::entry::{decode_batch, encode_batch};
use sp_storage::segment::{
    ENCODING_PAGES_V1, ENCODING_PAGES_ZSTD_V1, ENCODING_ROWS_V1, SegRow, Segment, SegmentEncoding,
    SegmentKey, day_of, decode as decode_segment, encode_with_encoding,
};

fn id(byte: u8) -> Id {
    let mut raw = [0u8; 16];
    raw[0] = byte.max(1);
    raw[15] = byte.wrapping_mul(17).max(1);
    Id::from_bytes(raw).expect("nonzero id")
}

fn seg_key(kind: Signal, day: i64) -> SegmentKey {
    SegmentKey {
        org: id(1),
        project: id(2),
        kind,
        source_class: 3,
        policy_epoch: 11,
        day,
    }
}

fn all_signals() -> [Signal; 10] {
    [
        Signal::Metric,
        Signal::Log,
        Signal::Span,
        Signal::Error,
        Signal::ReplayChunk,
        Signal::ProfileChunk,
        Signal::JobAttempt,
        Signal::Capability,
        Signal::Loss,
        Signal::Condition,
    ]
}

fn edge_float_bits() -> Vec<u64> {
    vec![
        0.0f64.to_bits(),      // +0.0
        (-0.0f64).to_bits(),   // -0.0
        1u64,                  // smallest positive subnormal
        0x8000_0000_0000_0001, // smallest negative subnormal
        0x000f_ffff_ffff_ffff, // largest subnormal
        f64::MIN_POSITIVE.to_bits(),
        f64::EPSILON.to_bits(),
        std::f64::consts::PI.to_bits(),
        (-std::f64::consts::E).to_bits(),
        123_456_789.987_654_32f64.to_bits(),
        f64::MAX.to_bits(),
        f64::MIN.to_bits(),
        f64::INFINITY.to_bits(),
        f64::NEG_INFINITY.to_bits(),
        STALE_NAN_BITS,        // Prometheus stale NaN marker (0x7ff0_0000_0000_0002)
        0x7ff8_0000_0000_0000, // canonical quiet NaN
        0x7ff8_0000_0000_0001, // quiet NaN payload 1
        0x7ff8_dead_beef_cafe, // arbitrary quiet NaN payload
        0xfff8_1234_5678_9abc, // negative quiet NaN payload
        0x7ff0_0000_0000_0001, // signaling NaN payload 1
        0x7ff0_0000_0000_0003, // signaling NaN payload 3 (adjacent to stale NaN)
        0xfff0_0000_0000_0002, // negative signaling NaN with stale low bits
        0x7ff7_ffff_ffff_ffff, // max signaling NaN payload
    ]
}

fn edge_counts() -> Vec<u64> {
    vec![
        0,
        1,
        2,
        127,
        128,
        u32::MAX as u64,
        (1u64 << 53),
        (1u64 << 53) + 1,
        (1u64 << 53) + 3,
        i64::MAX as u64,
        (i64::MAX as u64) + 1,
        u64::MAX - 1,
        u64::MAX,
        5, // counter reset down from u64::MAX
        0, // reset to zero
    ]
}

fn edge_histograms() -> Vec<NativeHistogram> {
    let hints = [
        CounterResetHint::Unknown,
        CounterResetHint::Reset,
        CounterResetHint::NotReset,
        CounterResetHint::Gauge,
    ];
    let mut out = Vec::new();
    for (ix, &hint) in hints.iter().enumerate() {
        // 1. Integer Delta flavor (standard schemas -4, 0, 3, 8)
        let schema = [-4, 0, 3, 8][ix];
        out.push(NativeHistogram {
            schema,
            zero_threshold_bits: [0.0f64, -0.0f64, 1e-128, 2.938735877055719e-39][ix].to_bits(),
            sum_bits: [
                42.5f64.to_bits(),
                (-0.0f64).to_bits(),
                0x7ff8_cafe_babe_0001,
                STALE_NAN_BITS,
            ][ix],
            reset_hint: hint,
            positive_spans: vec![
                HistogramSpan {
                    offset: -3 + ix as i32,
                    length: 3,
                },
                HistogramSpan {
                    offset: 2,
                    length: 2,
                },
            ],
            negative_spans: vec![HistogramSpan {
                offset: -1,
                length: 2,
            }],
            custom_bounds_bits: Vec::new(),
            stale: ix % 2 == 1,
            flavor: HistogramFlavor::Integer {
                count: (1u64 << 53) + (ix as u64) * 31 + 1,
                zero_count: if ix == 0 {
                    0
                } else {
                    (1u64 << 53) + (ix as u64) * 17
                },
                positive_buckets: IntegerBuckets::Delta(vec![
                    10,
                    -4,
                    7,
                    -(1i64 << 40),
                    (1i64 << 40),
                ]),
                negative_buckets: IntegerBuckets::Delta(vec![5, -5]),
            },
        });

        // 2. Integer Absolute flavor with u64::MAX and values above 2^53
        out.push(NativeHistogram {
            schema: 2,
            zero_threshold_bits: 0.001f64.to_bits(),
            sum_bits: if ix == 0 {
                STALE_NAN_BITS
            } else {
                f64::INFINITY.to_bits()
            },
            reset_hint: hint,
            positive_spans: vec![HistogramSpan {
                offset: 0,
                length: 3,
            }],
            negative_spans: Vec::new(),
            custom_bounds_bits: Vec::new(),
            // Explicitly distinguish `stale: false` with `sum_bits = STALE_NAN_BITS` vs `stale: true`!
            stale: ix >= 2,
            flavor: HistogramFlavor::Integer {
                count: u64::MAX,
                zero_count: u64::MAX - ix as u64,
                positive_buckets: IntegerBuckets::Absolute(vec![0, (1u64 << 53) + 1, u64::MAX]),
                negative_buckets: IntegerBuckets::Absolute(Vec::new()),
            },
        });

        // 3. Integer Custom-Bounds flavor (schema = -53)
        out.push(NativeHistogram {
            schema: -53,
            zero_threshold_bits: 0u64,
            sum_bits: 999.125f64.to_bits(),
            reset_hint: hint,
            positive_spans: vec![HistogramSpan {
                offset: 0,
                length: 3,
            }],
            negative_spans: Vec::new(),
            custom_bounds_bits: vec![
                (-0.0f64).to_bits(),
                0.005f64.to_bits(),
                0.1f64.to_bits(),
                1.0f64.to_bits(),
                f64::INFINITY.to_bits(),
            ],
            stale: false,
            flavor: HistogramFlavor::Integer {
                count: 175,
                zero_count: 0,
                positive_buckets: IntegerBuckets::Delta(vec![100, -50, 25]),
                negative_buckets: IntegerBuckets::Delta(Vec::new()),
            },
        });

        // 4. Float flavor (both standard schema and custom-bounds schema -53) with exact float bits
        let is_custom = ix % 2 == 1;
        out.push(NativeHistogram {
            schema: if is_custom { -53 } else { 4 },
            zero_threshold_bits: if is_custom { 0u64 } else { 1e-9f64.to_bits() },
            sum_bits: if ix == 3 {
                STALE_NAN_BITS
            } else {
                0x7ff8_0000_0000_0042 + ix as u64
            },
            reset_hint: hint,
            positive_spans: vec![HistogramSpan {
                offset: 1,
                length: 3,
            }],
            negative_spans: if is_custom {
                Vec::new()
            } else {
                vec![HistogramSpan {
                    offset: -2,
                    length: 2,
                }]
            },
            custom_bounds_bits: if is_custom {
                vec![0.01f64.to_bits(), 0.25f64.to_bits(), 2.5f64.to_bits()]
            } else {
                Vec::new()
            },
            stale: ix == 3,
            flavor: HistogramFlavor::Float {
                count_bits: (100.5f64 + ix as f64).to_bits(),
                zero_count_bits: [
                    0.0f64.to_bits(),
                    (-0.0f64).to_bits(),
                    1u64, // subnormal
                    0x7ff8_0000_0000_0099,
                ][ix],
                positive_buckets: vec![
                    (-0.0f64).to_bits(),
                    1.25f64.to_bits(),
                    0x7ff0_0000_0000_0003, // signaling NaN distinct from stale
                ],
                negative_buckets: if is_custom {
                    Vec::new()
                } else {
                    vec![STALE_NAN_BITS, f64::MAX.to_bits()]
                },
            },
        });
    }
    out
}

fn build_exhaustive_metric_rows() -> Vec<SegRow> {
    let base_day_ns: i64 = 1_700_000_000_000_000_000;
    let timestamps = [
        base_day_ns,
        base_day_ns + 15_000_000_000,
        base_day_ns + 5_000_000_000, // out-of-order negative delta
        base_day_ns + 30_000_000_000,
        base_day_ns + 30_000_000_000, // duplicate timestamp
        base_day_ns - 1,
    ];
    let mut rows = Vec::new();
    let mut idx = 1u64;
    let mut push_val = |owner: Vec<u8>, value: Value| {
        let t = timestamps[(idx as usize) % timestamps.len()];
        rows.push(SegRow {
            index: idx,
            batch: id((idx % 250 + 1) as u8),
            source: id(((idx / 3) % 10 + 1) as u8),
            record_no: (idx % 17) as u16,
            record: Record {
                kind: Signal::Metric,
                owner_key: owner,
                time_ns: t,
                admitted_ns: 1_700_000_100_000_000_000 + idx * 1_000,
                retain_until_ns: 1_701_209_700_000_000_000 + idx * 1_000,
                payload: Payload::Sample(value),
            },
        });
        idx += 1;
    };

    for (i, bits) in edge_float_bits().into_iter().enumerate() {
        let owner = format!(
            "http_request_duration_seconds{{env=\"prod\",shard=\"{}\"}}",
            i % 4
        )
        .into_bytes();
        push_val(owner, Value::Float { bits });
    }
    for (i, n) in edge_counts().into_iter().enumerate() {
        let owner = format!("http_requests_total{{code=\"{}\"}}", 200 + (i % 5) * 100).into_bytes();
        push_val(owner, Value::Count(n));
    }
    for (i, hist) in edge_histograms().into_iter().enumerate() {
        let owner = format!("rpc_latency_histogram{{method=\"op_{}\"}}", i % 4).into_bytes();
        push_val(owner, Value::Histogram(Box::new(hist)));
    }
    rows
}

fn build_extreme_timestamp_rows() -> Vec<SegRow> {
    let extreme_times = [
        i64::MIN,
        i64::MAX,
        i64::MIN + 1,
        i64::MAX - 1,
        0,
        -1,
        1,
        i64::MIN,
        i64::MAX,
    ];
    extreme_times
        .into_iter()
        .enumerate()
        .map(|(i, time_ns)| SegRow {
            index: (i as u64) + 1,
            batch: id(77),
            source: id(88),
            record_no: i as u16,
            record: Record {
                kind: Signal::Metric,
                owner_key: b"extreme_ts_series".to_vec(),
                time_ns,
                admitted_ns: 100 + i as u64,
                retain_until_ns: 10_000 + i as u64,
                payload: Payload::Sample(Value::Float {
                    bits: if i % 2 == 0 {
                        STALE_NAN_BITS
                    } else {
                        (-0.0f64).to_bits()
                    },
                }),
            },
        })
        .collect()
}

fn random_row(rng: &mut SimRng, kind: Signal, index: u64, record_no: u16) -> SegRow {
    let series_pool = [
        b"svc=api,env=prod,region=eu-1".as_slice(),
        b"svc=worker,env=prod,region=us-2".as_slice(),
        b"svc=ingester,env=staging,region=eu-1".as_slice(),
        b"svc=query,env=prod,region=ap-1".as_slice(),
    ];
    let owner_key = series_pool[rng.below(series_pool.len() as u64) as usize].to_vec();
    let base_day_ns: i64 = 1_700_000_000_000_000_000;
    let time_ns = base_day_ns + (rng.next_u64() % 3_600_000_000_000) as i64;
    let admitted_ns = 1_700_000_000_000_000_000u64 + (rng.next_u64() % 1_000_000);
    let retain_until_ns = admitted_ns + 86_400_000_000_000;

    let payload = if kind == Signal::Metric {
        match rng.below(5) {
            0 => {
                let floats = edge_float_bits();
                let bits = if rng.below(2) == 0 {
                    floats[rng.below(floats.len() as u64) as usize]
                } else {
                    rng.next_u64()
                };
                Payload::Sample(Value::Float { bits })
            }
            1 => {
                let counts = edge_counts();
                let n = if rng.below(2) == 0 {
                    counts[rng.below(counts.len() as u64) as usize]
                } else {
                    rng.next_u64()
                };
                Payload::Sample(Value::Count(n))
            }
            _ => {
                let hists = edge_histograms();
                let h = hists[rng.below(hists.len() as u64) as usize].clone();
                Payload::Sample(Value::Histogram(Box::new(h)))
            }
        }
    } else {
        let body = match rng.below(4) {
            0 => Vec::new(),
            1 => format!(
                "level=info service=api trace_id={:016x} msg=\"request completed\"",
                rng.next_u64() & 0xff
            )
            .into_bytes(),
            2 => format!(
                "{{\"checkpoint_seq\":{},\"prev_hash\":\"{:016x}\",\"dep\":{}}}",
                index,
                rng.next_u64(),
                record_no
            )
            .into_bytes(),
            _ => {
                let len = rng.below(512) as usize;
                let mut raw = vec![0u8; len];
                rng.fill_bytes(&mut raw);
                raw
            }
        };
        Payload::Body(body)
    };

    SegRow {
        index,
        batch: id(((rng.next_u64() % 200) + 1) as u8),
        source: id(((rng.next_u64() % 5) + 1) as u8),
        record_no,
        record: Record {
            kind,
            owner_key,
            time_ns,
            admitted_ns,
            retain_until_ns,
            payload,
        },
    }
}

// obligation: D7.3-2
#[test]
fn every_page_encoding_round_trips_every_value_exactly_including_nan_payloads_stale_markers_and_every_histogram_flavor()
 {
    // 1. Exhaustive Metric values (all float edge bits, counts > 2^53, all native histogram flavors)
    let metric_rows = build_exhaustive_metric_rows();
    for compression in [
        PageCompression::None,
        PageCompression::ZstdIfSmaller,
        PageCompression::ZstdAlways,
    ] {
        let encoded =
            encode_page(Signal::Metric, &metric_rows, compression).expect("metric page encodes");
        let (hdr, decoded) = decode_page(&encoded).expect("metric page decodes");
        assert_eq!(hdr.kind, Signal::Metric);
        assert_eq!(
            decoded, metric_rows,
            "bit-exact mismatch for metric page with compression={compression:?}"
        );
    }

    // Verify stale flag and STALE_NAN_BITS vs arbitrary NaN payload are never conflated.
    let stale_vs_nan_rows: Vec<SegRow> = metric_rows
        .iter()
        .filter(|r| matches!(r.record.payload, Payload::Sample(Value::Histogram(_))))
        .cloned()
        .collect();
    assert!(
        stale_vs_nan_rows.iter().any(|r| matches!(
            &r.record.payload,
            Payload::Sample(Value::Histogram(h)) if h.stale
        )) && stale_vs_nan_rows.iter().any(|r| matches!(
            &r.record.payload,
            Payload::Sample(Value::Histogram(h)) if !h.stale && h.sum_bits == STALE_NAN_BITS
        )),
        "fixture must test both stale=true and stale=false with STALE_NAN_BITS sum"
    );

    // 2. Extreme signed i64 timestamps (i64::MIN <-> i64::MAX alternating, negative & zero deltas)
    let extreme_rows = build_extreme_timestamp_rows();
    for compression in [
        PageCompression::None,
        PageCompression::ZstdIfSmaller,
        PageCompression::ZstdAlways,
    ] {
        let page = encode_page(Signal::Metric, &extreme_rows, compression)
            .expect("extreme timestamps encode without overflow");
        let (_, back) = decode_page(&page).expect("extreme timestamps decode");
        assert_eq!(back, extreme_rows);
    }

    // Direct primitive delta/bitpack checks across empty, 1, 63, 64, 65, 130 elements.
    for len in [0usize, 1, 2, 63, 64, 65, 130] {
        let mut s = Seed(1000 + len as u64).rng();
        let i64s: Vec<i64> = (0..len)
            .map(|i| match i % 5 {
                0 => i64::MIN,
                1 => i64::MAX,
                2 => -1,
                3 => 0,
                _ => s.next_u64() as i64,
            })
            .collect();
        let enc_i = encode_i64_column(&i64s);
        assert_eq!(decode_i64_column(&enc_i, len).unwrap(), i64s);

        let u64s: Vec<u64> = (0..len)
            .map(|i| match i % 4 {
                0 => 0,
                1 => u64::MAX,
                2 => (1u64 << 53) + 1,
                _ => s.next_u64(),
            })
            .collect();
        let enc_u = encode_u64_column(&u64s);
        assert_eq!(decode_u64_column(&enc_u, len).unwrap(), u64s);

        let enc_f = encode_float_bits_column(&u64s);
        assert_eq!(decode_float_bits_column(&enc_f, len).unwrap(), u64s);
    }

    // 3. WAL batch encode/decode round-trip for every NativeHistogram flavor and float edge bit.
    let wal_owner = b"wal_roundtrip_series".to_vec();
    let slot = RouteSlot::owner(&id(1), &id(2), Signal::Metric, &wal_owner);
    let wal_records: Vec<Record> = metric_rows
        .iter()
        .map(|r| {
            let mut rec = r.record.clone();
            rec.owner_key = wal_owner.clone();
            rec
        })
        .collect();
    let consumption = sp_model::QuotaConsumption::for_records(id(6), &wal_records);
    let batch = NormalizedBatch {
        org: id(1),
        project: id(2),
        source: id(3),
        producer: id(5),
        batch: id(4),
        slot,
        source_class: 1,
        policy_epoch: 7,
        policy_hash: [0xCD; 32],
        hash: BatchHash::from_stored([0xAB; 32]),
        admitted_ns: 1_700_000_000_000_000_000,
        dedup_until_ns: 1_800_000_000_000_000_000,
        records: wal_records,
        consumption,
    };
    batch.check().expect("native histogram batch is valid");
    let encoded_wal = encode_batch(&batch);
    let decoded_wal = decode_batch(&encoded_wal).expect("wal batch decodes");
    assert_eq!(decoded_wal, batch);

    // 4. All 10 Signal variants across RowsV1, PagesV1, and PagesZstdV1 segments (and multiple page sizes).
    let encodings = [
        (SegmentEncoding::RowsV1, ENCODING_ROWS_V1),
        (SegmentEncoding::PagesV1 { page_rows: 1 }, ENCODING_PAGES_V1),
        (SegmentEncoding::PagesV1 { page_rows: 7 }, ENCODING_PAGES_V1),
        (
            SegmentEncoding::PagesV1 { page_rows: 64 },
            ENCODING_PAGES_V1,
        ),
        (
            SegmentEncoding::PagesZstdV1 { page_rows: 1 },
            ENCODING_PAGES_ZSTD_V1,
        ),
        (
            SegmentEncoding::PagesZstdV1 { page_rows: 7 },
            ENCODING_PAGES_ZSTD_V1,
        ),
        (
            SegmentEncoding::PagesZstdV1 { page_rows: 64 },
            ENCODING_PAGES_ZSTD_V1,
        ),
    ];

    for (sig_ix, signal) in all_signals().into_iter().enumerate() {
        let mut s = Seed(0xD732_0000 + sig_ix as u64).rng();
        let rows: Vec<SegRow> = if signal == Signal::Metric {
            metric_rows.clone()
        } else {
            (0..35)
                .map(|i| random_row(&mut s, signal, i as u64 + 1, (i % 5) as u16))
                .collect()
        };
        let key = seg_key(signal, day_of(rows[0].record.time_ns));
        for (encoding, expected_code) in encodings {
            let bytes = encode_with_encoding(&key, &rows, encoding).expect("segment encodes");
            let (header, decoded_rows) = decode_segment(&bytes).expect("segment decodes");
            assert_eq!(header.encoding, expected_code);
            assert_eq!(header.kind, signal);
            assert_eq!(header.rows, rows.len() as u64);
            assert_eq!(decoded_rows, rows);
            let seg = Segment::open("gen-1/test.seg", &bytes).expect("segment opens");
            assert_eq!(seg.index.len(), rows.len());
            assert_eq!(seg.header, header);
        }
    }

    // 5. Property sweep over 64 deterministic seeds across all signals & mixed page encodings.
    for seed_no in 0..64u64 {
        let mut s = Seed(0x501D_0000 + seed_no).rng();
        let signal = all_signals()[s.below(10) as usize];
        let count = 1 + s.below(90) as usize;
        let mut rows = Vec::with_capacity(count);
        for i in 0..count {
            rows.push(random_row(&mut s, signal, i as u64 + 1, (i % 9) as u16));
        }
        let key = seg_key(signal, day_of(rows[0].record.time_ns));
        let page_rows = [1usize, 3, 16, 64][s.below(4) as usize];
        for encoding in [
            SegmentEncoding::PagesV1 { page_rows },
            SegmentEncoding::PagesZstdV1 { page_rows },
        ] {
            let bytes = encode_with_encoding(&key, &rows, encoding).expect("prop segment encodes");
            let (header, back) = decode_segment(&bytes).expect("prop segment decodes");
            assert_eq!(header.rows, count as u64);
            assert_eq!(
                back, rows,
                "seed {seed_no} signal {signal:?} encoding {encoding:?}"
            );
            // Verify deterministic re-encoding produces byte-for-byte identical output.
            let bytes2 = encode_with_encoding(&key, &back, encoding).expect("re-encode");
            assert_eq!(bytes, bytes2, "codec output must be strictly deterministic");
        }
    }

    // 6. Adversarial / corruption / truncation / overlong-varint / decompression-bomb refusal.
    // 6a. Every single-byte flip and every truncation of uncompressed & zstd-compressed pages fails closed.
    let small_rows = &metric_rows[..8];
    for compression in [PageCompression::None, PageCompression::ZstdAlways] {
        let page = encode_page(Signal::Metric, small_rows, compression).expect("page");
        // Every prefix truncation refused.
        for cut in 0..page.len() {
            let err = decode_page(&page[..cut]).unwrap_err();
            assert_eq!(err.code(), sp_model::Code::Corrupt, "truncation at {cut}");
        }
        // Trailing byte refused.
        let mut extended = page.clone();
        extended.push(0);
        assert_eq!(
            decode_page(&extended).unwrap_err().code(),
            sp_model::Code::Corrupt
        );
        // Flipping every byte position refused.
        for at in 0..page.len() {
            let mut damaged = page.clone();
            damaged[at] ^= 0x55;
            assert_eq!(
                decode_page(&damaged).unwrap_err().code(),
                sp_model::Code::Corrupt,
                "byte flip at {at} with {compression:?}"
            );
        }
    }

    // 6b. Overlong varint in dictionary header rejected.
    let overlong_dict = [0x80u8, 0x00]; // non-canonical varint encoding of 0
    assert_eq!(
        decode_dict(&overlong_dict, 0).unwrap_err().code(),
        sp_model::Code::Corrupt
    );

    // 6c. Deterministic dictionary round-trip + unsorted/duplicate/bomb dictionary rejection.
    let dict_buf = encode_dict(&[b"beta".as_slice(), b"alpha", b"beta"]);
    assert_eq!(
        decode_dict(&dict_buf, 3).unwrap(),
        vec![b"beta".to_vec(), b"alpha".to_vec(), b"beta".to_vec()]
    );
    // Unsorted dictionary entries rejected cleanly without panic:
    let mut bad_dict = Vec::new();
    bad_dict.push(2); // 2 dict entries
    bad_dict.push(9); // total bytes
    bad_dict.push(4);
    bad_dict.extend_from_slice(b"beta");
    bad_dict.push(5);
    bad_dict.extend_from_slice(b"alpha");
    bad_dict.push(0); // bit-packed indices
    assert_eq!(
        decode_dict(&bad_dict, 1).unwrap_err().code(),
        sp_model::Code::Corrupt
    );
    // Huge declared dict entry count rejected before allocating.
    let bomb_dict = [0xff, 0xff, 0xff, 0x0f]; // 268M entries in 4 bytes
    assert_eq!(
        decode_dict(&bomb_dict, 1).unwrap_err().code(),
        sp_model::Code::Corrupt
    );

    // 6d. Zstd decompression bomb refused cleanly without allocating past `max_decoded`.
    let zeros = vec![0u8; 2 * 1024 * 1024];
    let bomb = compress(&zeros);
    assert!(
        bomb.len() < 4096,
        "2 MiB of zeros must compress to tiny bomb frame (got {} bytes)",
        bomb.len()
    );
    assert_eq!(
        decompress(&bomb, 4096).unwrap_err().code(),
        sp_model::Code::Corrupt
    );
    // Crafted RFC 8878 frame header with 1 GiB window descriptor (exponent=20 -> 1<<30 bytes):
    let huge_window_frame = [0x28u8, 0xb5, 0x2f, 0xfd, 0x00, 20 << 3, 0x01, 0x00, 0x00];
    assert_eq!(
        decompress(&huge_window_frame, MAX_DECODED_PAGE_BYTES)
            .unwrap_err()
            .code(),
        sp_model::Code::Corrupt
    );
    // Crafted RFC 8878 single-segment frame header declaring 1 GiB Frame_Content_Size:
    let mut huge_fcs_frame = vec![0x28u8, 0xb5, 0x2f, 0xfd, 0xA0]; // fcs_flag=2 (4B), single_segment=1
    huge_fcs_frame.extend_from_slice(&(1u32 << 30).to_le_bytes());
    huge_fcs_frame.extend_from_slice(&[0x01, 0x00, 0x00]);
    assert_eq!(
        decompress(&huge_fcs_frame, MAX_DECODED_PAGE_BYTES)
            .unwrap_err()
            .code(),
        sp_model::Code::Corrupt
    );
    // Zstd frame with trailing garbage byte rejected:
    let mut zstd_trailing = compress(b"soundpost telemetry page payload");
    zstd_trailing.push(0x42);
    assert_eq!(
        decompress(&zstd_trailing, 1024).unwrap_err().code(),
        sp_model::Code::Corrupt
    );

    // 6e. Page envelope claiming uncompressed_len > MAX_DECODED_PAGE_BYTES rejected immediately.
    let mut fake_page = encode_page(Signal::Metric, small_rows, PageCompression::None).unwrap();
    fake_page[12..16].copy_from_slice(&((MAX_DECODED_PAGE_BYTES as u32) + 1).to_le_bytes());
    assert_eq!(
        decode_page(&fake_page).unwrap_err().code(),
        sp_model::Code::Corrupt
    );

    // 7. Adaptive byte-bounded page chunking + dictionary amplification bomb + oversized histogram guards.
    // 7a. 70 legal 250 KiB logs (17.5 MiB > MAX_DECODED_PAGE_BYTES, << DEFAULT_PAGE_ROWS=1024)
    //     and 70 identical 250 KiB replay chunks must split cleanly across multiple SPPG pages.
    let base_day_ns: i64 = 1_700_000_000_000_000_000;
    let unique_large_logs: Vec<SegRow> = (0..70u64)
        .map(|i| {
            let mut body = vec![(i % 251) as u8; 250 * 1024];
            body[0..8].copy_from_slice(&i.to_le_bytes());
            SegRow {
                index: i + 1,
                batch: id(((i % 250) + 1) as u8),
                source: id(3),
                record_no: 0,
                record: Record {
                    kind: Signal::Log,
                    owner_key: b"large-log-stream".to_vec(),
                    time_ns: base_day_ns + (i as i64) * 1_000,
                    admitted_ns: 1_700_000_100_000_000_000,
                    retain_until_ns: 1_701_209_700_000_000_000,
                    payload: Payload::Body(body),
                },
            }
        })
        .collect();
    let log_key = seg_key(Signal::Log, day_of(base_day_ns));
    for encoding in [
        SegmentEncoding::default_pages(),
        SegmentEncoding::default_pages_zstd(),
    ] {
        let seg_bytes = encode_with_encoding(&log_key, &unique_large_logs, encoding)
            .expect("large logs encode");
        let (hdr, back) = decode_segment(&seg_bytes).expect("large logs decode");
        assert_eq!(hdr.rows, 70);
        assert_eq!(back, unique_large_logs);
        let opened = Segment::open("gen-1/large-logs.seg", &seg_bytes).expect("open large logs");
        let distinct_pages: std::collections::BTreeSet<u64> =
            opened.index.iter().map(|e| e.offset).collect();
        assert!(
            distinct_pages.len() >= 4,
            "17.5 MiB of 250 KiB logs must split into multiple bounded pages, got {}",
            distinct_pages.len()
        );
    }

    let dup_large_replays: Vec<SegRow> = (0..70u64)
        .map(|i| SegRow {
            index: i + 1,
            batch: id(((i % 250) + 1) as u8),
            source: id(4),
            record_no: 0,
            record: Record {
                kind: Signal::ReplayChunk,
                owner_key: b"large-replay-session".to_vec(),
                time_ns: base_day_ns + (i as i64) * 1_000,
                admitted_ns: 1_700_000_100_000_000_000,
                retain_until_ns: 1_701_209_700_000_000_000,
                payload: Payload::Body(vec![0xCDu8; 250 * 1024]),
            },
        })
        .collect();
    let replay_key = seg_key(Signal::ReplayChunk, day_of(base_day_ns));
    let replay_seg = encode_with_encoding(
        &replay_key,
        &dup_large_replays,
        SegmentEncoding::default_pages_zstd(),
    )
    .expect("70 identical 250 KiB replay chunks encode cleanly across multiple pages");
    let (_, replay_back) = decode_segment(&replay_seg).expect("decode large replay seg");
    assert_eq!(replay_back, dup_large_replays);

    // 7b. Dictionary memory-amplification bomb refused cleanly without allocating gigabytes:
    //     1 unique 128 KiB entry referenced 512 times (64 MiB materialized > 16 MiB cap).
    let bomb_entry = vec![0xABu8; 128 * 1024];
    let dict_bomb_items: Vec<&[u8]> = vec![bomb_entry.as_slice(); 512];
    let dict_bomb_wire = encode_dict(&dict_bomb_items);
    assert!(
        dict_bomb_wire.len() < 140 * 1024,
        "bomb dictionary wire size should stay small (~128 KiB)"
    );
    assert_eq!(
        decode_dict(&dict_bomb_wire, 512).unwrap_err().code(),
        sp_model::Code::Corrupt,
        "64 MiB materialized dictionary amplification bomb must be refused before allocating"
    );
    // Direct `encode_page` also refuses a single page whose materialized body bytes exceed 16 MiB.
    assert_eq!(
        encode_page(
            Signal::ReplayChunk,
            &dup_large_replays,
            PageCompression::ZstdIfSmaller
        )
        .unwrap_err()
        .code(),
        sp_model::Code::TooLarge
    );

    // 7c. Oversized NativeHistogram (> MAX_BODY = 256 KiB) refused cleanly on encode and decode.
    let oversized_hist = NativeHistogram {
        schema: 3,
        zero_threshold_bits: 0,
        sum_bits: 0,
        reset_hint: CounterResetHint::Unknown,
        positive_spans: Vec::new(),
        negative_spans: Vec::new(),
        custom_bounds_bits: Vec::new(),
        stale: false,
        flavor: HistogramFlavor::Integer {
            count: 1,
            zero_count: 0,
            positive_buckets: IntegerBuckets::Delta(vec![0i64; 40_000]), // 320 KiB > 256 KiB MAX_BODY
            negative_buckets: IntegerBuckets::Delta(Vec::new()),
        },
    };
    let oversized_row = SegRow {
        index: 1,
        batch: id(1),
        source: id(2),
        record_no: 0,
        record: Record {
            kind: Signal::Metric,
            owner_key: b"oversized-hist".to_vec(),
            time_ns: base_day_ns,
            admitted_ns: 1_700_000_100_000_000_000,
            retain_until_ns: 1_701_209_700_000_000_000,
            payload: Payload::Sample(Value::Histogram(Box::new(oversized_hist))),
        },
    };
    assert_eq!(
        encode_page(Signal::Metric, &[oversized_row], PageCompression::None)
            .unwrap_err()
            .code(),
        sp_model::Code::TooLarge
    );
}
