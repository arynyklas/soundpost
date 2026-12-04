//! Wire DTOs, canonical decimal/float codecs, clock domains, native histogram wire codec, and the
//! ten closed C04 telemetry payloads (Task 3.2: `C01-3`, `C01-5`, `C01-6`, `C04-1`).

use sp_model::{
    AcquisitionScope, BatchHash, Capability, CapabilityStatus, ClockDomain, ClockStamp, Code,
    Condition, ConditionStatus, CounterResetHint, Cursor, ErrorOccurrence, ExceptionEdge,
    ExceptionEdgeKind, ExceptionGraph, ExceptionNode, HistogramFlavor, HistogramSpan, Id,
    IntegerBuckets, JobAttemptEvent, JobAttemptState, Label, Labels, LogRecord, LossReason,
    LossReport, MAX_BATCH_BYTES, MaskedEvent, MaskedNode, MetricPoint, MetricSampleKind,
    NativeHistogram, ProfileChunk, ProfileFrame, ProfileInterval, ProfileSample, ProfileStack,
    RECEIPT_VERSION, REPLAY_RECORDER_VERSION, Receipt, ReplayChunk, RouteSlot, SIGNALS,
    STALE_NAN_BITS, SanitizedFrame, Signal, SourceClass, Span, SpanId, SpanLink, SpanStatus, Value,
    WIRE_BATCH_VERSION, WireBatch, WireCursor, WirePayload, WireReceipt, WireRecord, WireResource,
    decode_native_histogram_json, duration_between, encode_native_histogram_json,
    format_canonical_i64, format_canonical_u64, format_float_bits_hex, hash_canonical,
    parse_canonical_i64, parse_canonical_u64, parse_float_bits_hex,
};

fn id(tag: u8) -> Id {
    Id::from_bytes([tag; 16]).expect("nonzero id")
}

fn span_id(tag: u8) -> SpanId {
    SpanId::from_bytes([tag; 8]).expect("nonzero span id")
}

fn sample_resource() -> WireResource {
    WireResource {
        service_id: id(0x11),
        environment_id: id(0x22),
        build_id: id(0x33),
        instance_pseudonym: "worker-alpha".to_owned(),
        labels: Labels::new(vec![Label {
            name: "env".to_owned(),
            value: "prod".to_owned(),
        }])
        .expect("sorted labels"),
    }
}

fn sample_clock(mono_ns: u64) -> ClockStamp {
    ClockStamp {
        wall_ns: 1_700_000_000_000_000_000 + mono_ns as i64,
        mono_ns,
        domain: ClockDomain::RuntimeMonotonic {
            host: id(0xa1),
            boot: id(0xb2),
            runtime: id(0xc3),
        },
        uncertainty_ns: 500,
    }
}

// obligation: C01-3
#[test]
fn canonical_decimal_and_float_bits_codecs_and_clock_domains() {
    // Lossless u64 including values strictly above 2^53 (9007199254740992) and u64::MAX.
    let valid_u64 = [
        ("0", 0u64),
        ("1", 1),
        ("9007199254740993", (1u64 << 53) + 1),
        ("9007199254740995", (1u64 << 53) + 3),
        ("18446744073709551615", u64::MAX),
    ];
    for (text, val) in valid_u64 {
        assert_eq!(parse_canonical_u64(text).expect(text), val);
        assert_eq!(format_canonical_u64(val), text);
    }
    for bad in [
        "",
        "00",
        "01",
        "+0",
        "+1",
        "-0",
        "-1",
        "1.0",
        "1e2",
        "1E2",
        " 1",
        "1 ",
        "18446744073709551616",
        "99999999999999999999999",
        "abc",
    ] {
        let err = parse_canonical_u64(bad).expect_err(bad);
        assert_eq!(err.code(), Code::Invalid, "u64 bad={bad:?}");
        assert!(!err.retryable());
    }

    // Lossless signed i64 including negative values, i64::MIN, and i64::MAX.
    let valid_i64 = [
        ("0", 0i64),
        ("1", 1),
        ("-1", -1),
        ("9007199254740993", (1i64 << 53) + 1),
        ("-9007199254740993", -((1i64 << 53) + 1)),
        ("9223372036854775807", i64::MAX),
        ("-9223372036854775808", i64::MIN),
    ];
    for (text, val) in valid_i64 {
        assert_eq!(parse_canonical_i64(text).expect(text), val);
        assert_eq!(format_canonical_i64(val), text);
    }
    for bad in [
        "",
        "-",
        "-0",
        "-01",
        "00",
        "01",
        "+0",
        "+1",
        "1.0",
        "-1.5",
        "1e3",
        " 0",
        "0 ",
        "9223372036854775808",
        "-9223372036854775809",
    ] {
        let err = parse_canonical_i64(bad).expect_err(bad);
        assert_eq!(err.code(), Code::Invalid, "i64 bad={bad:?}");
    }

    // Exact 16 lowercase hex IEEE-754 FloatBits: preserves +0.0, -0.0, ordinary NaN, stale NaN.
    for (hex, bits) in [
        ("0000000000000000", 0.0f64.to_bits()),
        ("8000000000000000", (-0.0f64).to_bits()),
        ("3ff0000000000000", 1.0f64.to_bits()),
        ("7ff0000000000002", STALE_NAN_BITS),
        ("7ff8000000000001", 0x7ff8_0000_0000_0001u64),
        ("ffffffffffffffff", u64::MAX),
    ] {
        assert_eq!(parse_float_bits_hex(hex).expect(hex), bits);
        assert_eq!(format_float_bits_hex(bits), hex);
    }
    assert_ne!(
        parse_float_bits_hex("7ff8000000000001").unwrap(),
        STALE_NAN_BITS
    );
    for bad in [
        "",
        "3FF0000000000000",
        "0x3ff0000000000000",
        "3ff000000000000",
        "3ff00000000000000",
        " 3ff0000000000000",
        "3ff000000000000g",
    ] {
        assert_eq!(
            parse_float_bits_hex(bad).expect_err(bad).code(),
            Code::Invalid
        );
    }

    // ClockDomain & duration_between: same monotonic domain succeeds; unlike domains refuse.
    let a = sample_clock(1_000);
    let b = sample_clock(4_500);
    assert_eq!(duration_between(&a, &b).expect("same domain"), 3_500);
    // Backward monotonic stamp is refused.
    assert_eq!(
        duration_between(&b, &a).expect_err("backward").code(),
        Code::Invalid
    );
    // Different runtime / boot / host / domain kind are all refused.
    let diff_runtime = ClockStamp {
        domain: ClockDomain::RuntimeMonotonic {
            host: id(0xa1),
            boot: id(0xb2),
            runtime: id(0xc4),
        },
        ..b.clone()
    };
    let diff_boot = ClockStamp {
        domain: ClockDomain::BootMonotonic {
            host: id(0xa1),
            boot: id(0xb2),
        },
        ..b.clone()
    };
    let diff_host = ClockStamp {
        domain: ClockDomain::HostMonotonic { host: id(0xa1) },
        ..b.clone()
    };
    let wall_a = ClockStamp {
        wall_ns: 100,
        mono_ns: 0,
        domain: ClockDomain::WallUnixNs,
        uncertainty_ns: 10,
    };
    let wall_b = ClockStamp {
        wall_ns: 350,
        mono_ns: 0,
        domain: ClockDomain::WallUnixNs,
        uncertainty_ns: 10,
    };
    for other in [&diff_runtime, &diff_boot, &diff_host, &wall_b] {
        assert_eq!(
            duration_between(&a, other)
                .expect_err("unlike domain")
                .code(),
            Code::Invalid
        );
    }
    assert_eq!(duration_between(&wall_a, &wall_b).expect("wall"), 250);
    // Wall overflow is checked.
    let wall_min = ClockStamp {
        wall_ns: i64::MIN,
        ..wall_a
    };
    let wall_max = ClockStamp {
        wall_ns: i64::MAX,
        ..wall_b
    };
    assert_eq!(
        duration_between(&wall_min, &wall_max)
            .expect_err("overflow")
            .code(),
        Code::Invalid
    );
}

// obligation: C01-5
#[test]
fn wire_cursor_and_receipt_serialize_index_as_canonical_decimal_string() {
    let big_index = (1u64 << 53) + 77;
    let cursor = Cursor {
        group: id(0x42),
        index: big_index,
    };
    let wire = WireCursor::new(cursor);
    let encoded = wire.encode_canonical_json();
    let text = std::str::from_utf8(&encoded).expect("utf8");
    assert_eq!(
        text,
        format!("{{\"group\":\"{}\",\"index\":\"{big_index}\"}}", id(0x42))
    );
    let decoded = WireCursor::decode_json(&encoded).expect("decode");
    assert_eq!(decoded, wire);
    assert_eq!(decoded.into_cursor(), cursor);

    // u64::MAX round-trips losslessly as a decimal string.
    let max_wire = WireCursor::new(Cursor {
        group: id(0x42),
        index: u64::MAX,
    });
    assert_eq!(
        WireCursor::decode_json(&max_wire.encode_canonical_json()).expect("max"),
        max_wire
    );

    // JSON number, null, leading zero, +1, -0, overflow, zero group ID are all strictly rejected.
    let group_hex = id(0x42).to_string();
    let bad_inputs = [
        format!("{{\"group\":\"{group_hex}\",\"index\":42}}"),
        format!("{{\"group\":\"{group_hex}\",\"index\":null}}"),
        format!("{{\"group\":\"{group_hex}\",\"index\":\"01\"}}"),
        format!("{{\"group\":\"{group_hex}\",\"index\":\"+1\"}}"),
        format!("{{\"group\":\"{group_hex}\",\"index\":\"-0\"}}"),
        format!("{{\"group\":\"{group_hex}\",\"index\":\"1e3\"}}"),
        format!("{{\"group\":\"{group_hex}\",\"index\":\"18446744073709551616\"}}"),
        "{\"group\":\"00000000000000000000000000000000\",\"index\":\"1\"}".to_owned(),
    ];
    for raw in &bad_inputs {
        let err = WireCursor::decode_json(raw.as_bytes()).expect_err(raw);
        assert_eq!(err.code(), Code::Invalid, "bad cursor {raw}");
    }

    // WireReceipt encodes cursor.index and deadlines as canonical decimal strings and round-trips.
    let mut deadlines = [0u64; SIGNALS];
    deadlines[usize::from(Signal::Metric.code())] = (1u64 << 53) + 100;
    let receipt = Receipt {
        version: RECEIPT_VERSION,
        batch_id: id(0x55),
        hash: BatchHash::from_stored([0xab; 32]),
        cursor,
        retain_until_ns: (1u64 << 53) + 100,
        signal_deadlines: deadlines,
        dedup_until_ns: (1u64 << 53) + 999,
    };
    let wire_receipt = WireReceipt::from_receipt(&receipt);
    let receipt_bytes = wire_receipt.encode_canonical_json();
    let receipt_text = std::str::from_utf8(&receipt_bytes).expect("utf8");
    assert!(receipt_text.contains(&format!("\"index\":\"{big_index}\"")));
    let decoded_receipt = WireReceipt::decode_json(&receipt_bytes).expect("decode receipt");
    assert!(!decoded_receipt.historical);
    assert_eq!(decoded_receipt.to_receipt().expect("to_receipt"), receipt);

    // Historical receipt lookup (`POST /ingest/v1/receipts`) preserves `"historical":true`.
    let mut hist_receipt = wire_receipt;
    hist_receipt.historical = true;
    let hist_bytes = hist_receipt.encode_canonical_json();
    assert!(
        std::str::from_utf8(&hist_bytes)
            .unwrap()
            .contains("\"historical\":true")
    );
    let decoded_hist = WireReceipt::decode_json(&hist_bytes).expect("decode historical receipt");
    assert!(decoded_hist.historical);
    assert_eq!(decoded_hist, hist_receipt);
}

// obligation: C01-6
#[test]
fn native_histogram_wire_codec_and_schema_validation() {
    // 1. Integer delta histogram with counts > 2^53 across standard schemas -4..=8.
    let huge = (1u64 << 53) + 1_000_003;
    for schema in -4..=8 {
        let h = NativeHistogram {
            schema,
            zero_threshold_bits: 0.001f64.to_bits(),
            sum_bits: 1234.5f64.to_bits(),
            reset_hint: CounterResetHint::NotReset,
            positive_spans: vec![
                HistogramSpan {
                    offset: -1,
                    length: 2,
                },
                HistogramSpan {
                    offset: 1,
                    length: 1,
                },
            ],
            negative_spans: vec![HistogramSpan {
                offset: 0,
                length: 1,
            }],
            custom_bounds_bits: Vec::new(),
            stale: false,
            flavor: HistogramFlavor::Integer {
                count: huge + 30,
                zero_count: huge,
                positive_buckets: IntegerBuckets::Delta(vec![10, -4, 3]), // 10, 6, 9 => sum 25
                negative_buckets: IntegerBuckets::Delta(vec![5]),         // 5 => total 30
            },
        };
        let bytes = encode_native_histogram_json(&h).expect("encode int delta");
        let text = std::str::from_utf8(&bytes).expect("utf8");
        assert!(text.contains("\"flavor\":\"int\""));
        assert!(text.contains(&format!("\"zero_count\":\"{huge}\"")));
        let decoded = decode_native_histogram_json(&bytes).expect("decode int delta");
        assert_eq!(decoded, h);
    }

    // 2. Integer absolute histogram with u64::MAX count and custom-bounds schema -53.
    let custom_int = NativeHistogram {
        schema: -53,
        zero_threshold_bits: 0,
        sum_bits: 42.0f64.to_bits(),
        reset_hint: CounterResetHint::Reset,
        positive_spans: vec![HistogramSpan {
            offset: 0,
            length: 2,
        }],
        negative_spans: Vec::new(),
        custom_bounds_bits: vec![0.1f64.to_bits(), 1.0f64.to_bits()],
        stale: false,
        flavor: HistogramFlavor::Integer {
            count: u64::MAX,
            zero_count: 0,
            positive_buckets: IntegerBuckets::Absolute(vec![(1u64 << 53) + 1, 100]),
            negative_buckets: IntegerBuckets::Absolute(Vec::new()),
        },
    };
    let custom_bytes = encode_native_histogram_json(&custom_int).expect("encode custom");
    assert_eq!(
        decode_native_histogram_json(&custom_bytes).expect("decode custom"),
        custom_int
    );

    // 3. Float histogram preserving exact IEEE-754 FloatBits.
    let float_hist = NativeHistogram {
        schema: 3,
        zero_threshold_bits: 1e-6f64.to_bits(),
        sum_bits: (-0.0f64).to_bits(),
        reset_hint: CounterResetHint::Gauge,
        positive_spans: vec![HistogramSpan {
            offset: 0,
            length: 2,
        }],
        negative_spans: Vec::new(),
        custom_bounds_bits: Vec::new(),
        stale: false,
        flavor: HistogramFlavor::Float {
            count_bits: 15.5f64.to_bits(),
            zero_count_bits: 0.5f64.to_bits(),
            positive_buckets: vec![10.0f64.to_bits(), 5.0f64.to_bits()],
            negative_buckets: Vec::new(),
        },
    };
    let float_bytes = encode_native_histogram_json(&float_hist).expect("encode float");
    assert!(
        std::str::from_utf8(&float_bytes)
            .unwrap()
            .contains("\"flavor\":\"float\"")
    );
    assert_eq!(
        decode_native_histogram_json(&float_bytes).expect("decode float"),
        float_hist
    );

    // 3b. Stale native histogram preserves stale marker and still validates schema & spans.
    let stale_hist = NativeHistogram {
        schema: 2,
        zero_threshold_bits: 0,
        sum_bits: STALE_NAN_BITS,
        reset_hint: CounterResetHint::Unknown,
        positive_spans: vec![HistogramSpan {
            offset: 0,
            length: 1,
        }],
        negative_spans: Vec::new(),
        custom_bounds_bits: Vec::new(),
        stale: true,
        flavor: HistogramFlavor::Float {
            count_bits: STALE_NAN_BITS,
            zero_count_bits: 0,
            positive_buckets: vec![STALE_NAN_BITS],
            negative_buckets: Vec::new(),
        },
    };
    let stale_bytes = encode_native_histogram_json(&stale_hist).expect("encode stale hist");
    assert_eq!(
        decode_native_histogram_json(&stale_bytes).expect("decode stale hist"),
        stale_hist
    );

    // 4. Schema, span, delta, count, and union tag violations are all refused BEFORE ACK.
    let mut bad_schema = float_hist.clone();
    bad_schema.schema = 9;
    assert_eq!(
        bad_schema.validate().expect_err("schema 9").code(),
        Code::Invalid
    );
    bad_schema.schema = -5;
    assert_eq!(
        bad_schema.validate().expect_err("schema -5").code(),
        Code::Invalid
    );

    let mut span_mismatch = float_hist.clone();
    span_mismatch.positive_spans = vec![HistogramSpan {
        offset: 0,
        length: 3,
    }];
    assert_eq!(
        span_mismatch.validate().expect_err("span mismatch").code(),
        Code::Invalid
    );

    let mut neg_second_span = float_hist.clone();
    neg_second_span.positive_spans = vec![
        HistogramSpan {
            offset: 0,
            length: 1,
        },
        HistogramSpan {
            offset: -1,
            length: 1,
        },
    ];
    assert_eq!(
        neg_second_span.validate().expect_err("neg offset").code(),
        Code::Invalid
    );

    let mut oob_index = float_hist.clone();
    oob_index.schema = -4;
    oob_index.positive_spans = vec![HistogramSpan {
        offset: 500,
        length: 2,
    }];
    assert_eq!(
        oob_index.validate().expect_err("oob index").code(),
        Code::Invalid
    );

    let neg_delta = NativeHistogram {
        schema: 0,
        zero_threshold_bits: 0,
        sum_bits: 0,
        reset_hint: CounterResetHint::Unknown,
        positive_spans: vec![HistogramSpan {
            offset: 0,
            length: 2,
        }],
        negative_spans: Vec::new(),
        custom_bounds_bits: Vec::new(),
        stale: false,
        flavor: HistogramFlavor::Integer {
            count: 100,
            zero_count: 0,
            positive_buckets: IntegerBuckets::Delta(vec![5, -6]), // running count = -1!
            negative_buckets: IntegerBuckets::Delta(Vec::new()),
        },
    };
    assert_eq!(
        neg_delta
            .validate()
            .expect_err("negative running count")
            .code(),
        Code::Invalid
    );

    let undercount = NativeHistogram {
        flavor: HistogramFlavor::Integer {
            count: 9,
            zero_count: 5,
            positive_buckets: IntegerBuckets::Absolute(vec![3, 2]), // 5 + 5 = 10 > 9
            negative_buckets: IntegerBuckets::Absolute(Vec::new()),
        },
        ..neg_delta.clone()
    };
    assert_eq!(
        undercount
            .validate()
            .expect_err("bucket sum > count")
            .code(),
        Code::Invalid
    );

    let mut bad_custom = custom_int.clone();
    bad_custom.custom_bounds_bits = vec![1.0f64.to_bits(), 0.5f64.to_bits()]; // non-increasing
    assert_eq!(
        bad_custom
            .validate()
            .expect_err("non-increasing bounds")
            .code(),
        Code::Invalid
    );

    // Wire cross-contamination (float flavor with integer deltas, or JSON number count) rejected.
    let bad_wire_float_with_deltas = br#"{"count":"3ff0000000000000","flavor":"float","negative_deltas":[],"negative_spans":[],"positive_deltas":["1"],"positive_spans":[{"length":1,"offset":0}],"reset_hint":"unknown","schema":0,"sum":"0000000000000000","zero_count":"0000000000000000","zero_threshold":"0000000000000000"}"#;
    assert_eq!(
        decode_native_histogram_json(bad_wire_float_with_deltas)
            .expect_err("mixed tag/fields")
            .code(),
        Code::Invalid
    );
    let bad_wire_json_number_count = br#"{"count":10,"flavor":"int","negative_deltas":[],"negative_spans":[],"positive_deltas":["1"],"positive_spans":[{"length":1,"offset":0}],"reset_hint":"unknown","schema":0,"sum":"0000000000000000","zero_count":"0","zero_threshold":"0000000000000000"}"#;
    assert_eq!(
        decode_native_histogram_json(bad_wire_json_number_count)
            .expect_err("json number count")
            .code(),
        Code::Invalid
    );

    // 5. Additional C01-6 boundary checks:
    // - Empty span (`length == 0`) rejected even with 0 buckets.
    let empty_span = NativeHistogram {
        positive_spans: vec![HistogramSpan {
            offset: i32::MAX,
            length: 0,
        }],
        flavor: HistogramFlavor::Integer {
            count: 0,
            zero_count: 0,
            positive_buckets: IntegerBuckets::Delta(Vec::new()),
            negative_buckets: IntegerBuckets::Delta(Vec::new()),
        },
        ..neg_delta.clone()
    };
    assert_eq!(
        empty_span.validate().expect_err("empty span").code(),
        Code::Invalid
    );

    // - Custom-bounds schema -53 rejects nonzero zero_count (both integer and float).
    let mut custom_nonzero_int = custom_int.clone();
    if let HistogramFlavor::Integer {
        ref mut zero_count, ..
    } = custom_nonzero_int.flavor
    {
        *zero_count = 1;
    }
    assert_eq!(
        custom_nonzero_int
            .validate()
            .expect_err("custom -53 nonzero int zero_count")
            .code(),
        Code::Invalid
    );
    let custom_nonzero_float = NativeHistogram {
        schema: -53,
        zero_threshold_bits: 0,
        sum_bits: 10.0f64.to_bits(),
        reset_hint: CounterResetHint::Gauge,
        positive_spans: vec![HistogramSpan {
            offset: 0,
            length: 1,
        }],
        negative_spans: Vec::new(),
        custom_bounds_bits: vec![1.0f64.to_bits()],
        stale: false,
        flavor: HistogramFlavor::Float {
            count_bits: 10.0f64.to_bits(),
            zero_count_bits: 1.0f64.to_bits(),
            positive_buckets: vec![5.0f64.to_bits()],
            negative_buckets: Vec::new(),
        },
    };
    assert_eq!(
        custom_nonzero_float
            .validate()
            .expect_err("custom -53 nonzero float zero_count")
            .code(),
        Code::Invalid
    );

    // - Float histogram rejects +Inf count/zero_count/buckets and total > count.
    let mut inf_float = float_hist.clone();
    inf_float.flavor = HistogramFlavor::Float {
        count_bits: 10.0f64.to_bits(),
        zero_count_bits: f64::INFINITY.to_bits(),
        positive_buckets: vec![1.0f64.to_bits(), 1.0f64.to_bits()],
        negative_buckets: Vec::new(),
    };
    assert_eq!(
        inf_float.validate().expect_err("inf zero_count").code(),
        Code::Invalid
    );
    inf_float.flavor = HistogramFlavor::Float {
        count_bits: 5.0f64.to_bits(),
        zero_count_bits: 2.0f64.to_bits(),
        positive_buckets: vec![2.0f64.to_bits(), 2.0f64.to_bits()], // 2+2+2=6 > 5
        negative_buckets: Vec::new(),
    };
    assert_eq!(
        inf_float
            .validate()
            .expect_err("float bucket sum > count")
            .code(),
        Code::Invalid
    );
    inf_float.flavor = HistogramFlavor::Float {
        count_bits: f64::INFINITY.to_bits(),
        zero_count_bits: 0.0f64.to_bits(),
        positive_buckets: vec![1.0f64.to_bits(), 1.0f64.to_bits()],
        negative_buckets: Vec::new(),
    };
    assert_eq!(
        inf_float.validate().expect_err("inf count").code(),
        Code::Invalid
    );

    // - Integer delta histogram with running bucket count > i64::MAX (still valid u64) succeeds.
    let u64_delta = NativeHistogram {
        schema: 0,
        zero_threshold_bits: 0,
        sum_bits: 0,
        reset_hint: CounterResetHint::NotReset,
        positive_spans: vec![HistogramSpan {
            offset: 0,
            length: 2,
        }],
        negative_spans: Vec::new(),
        custom_bounds_bits: Vec::new(),
        stale: false,
        flavor: HistogramFlavor::Integer {
            count: u64::MAX,
            zero_count: 0,
            // bucket[0] = i64::MAX/2, bucket[1] = i64::MAX + 9 (> i64::MAX, fits in u64)
            positive_buckets: IntegerBuckets::Delta(vec![i64::MAX / 2, i64::MAX / 2 + 10]),
            negative_buckets: IntegerBuckets::Delta(Vec::new()),
        },
    };
    let u64_delta_bytes = encode_native_histogram_json(&u64_delta).expect("u64 delta encode");
    assert_eq!(
        decode_native_histogram_json(&u64_delta_bytes).expect("u64 delta decode"),
        u64_delta
    );
}

// obligation: C04-1
#[test]
fn all_ten_closed_c04_wire_payloads_round_trip_and_enforce_invariants() {
    let res = sample_resource();
    let payloads: Vec<WirePayload> = vec![
        WirePayload::Metric(MetricPoint {
            name: "http_requests_total".to_owned(),
            labels: Labels::new(vec![Label {
                name: "method".to_owned(),
                value: "GET".to_owned(),
            }])
            .unwrap(),
            sample_kind: MetricSampleKind::Count,
            value: Value::Count((1u64 << 53) + 11),
            unit: "1".to_owned(),
            metric_type: "counter".to_owned(),
            exemplar_trace_id: Some(id(0x71)),
            exemplar_span_id: Some(span_id(0x72)),
        }),
        WirePayload::Log(LogRecord {
            timestamp_ns: 1_700_000_000_000_000_100,
            severity: "info".to_owned(),
            template_id: id(0x21),
            template_revision: 3,
            fields: Labels::new(vec![Label {
                name: "status".to_owned(),
                value: "200".to_owned(),
            }])
            .unwrap(),
            rendered_line: "request completed status=200".to_owned(),
            stream_labels: Labels::new(vec![Label {
                name: "component".to_owned(),
                value: "edge".to_owned(),
            }])
            .unwrap(),
            metadata: Labels::new(vec![Label {
                name: "region".to_owned(),
                value: "eu-1".to_owned(),
            }])
            .unwrap(),
            source_class: SourceClass::Structured,
            trace_id: Some(id(0x71)),
            span_id: Some(span_id(0x72)),
            run_id: None,
        }),
        WirePayload::Span(Span {
            trace_id: id(0x71),
            span_id: span_id(0x72),
            parent_span_id: Some(span_id(0x70)),
            kind: "server".to_owned(),
            operation: "http.ingest".to_owned(),
            start: sample_clock(1_000),
            end: Some(sample_clock(2_500)),
            status: SpanStatus::Ok,
            dependency_alias: Some("storage".to_owned()),
            links: vec![SpanLink {
                trace_id: id(0x73),
                span_id: span_id(0x74),
            }],
            sample_probability_bits: 0.25f64.to_bits(),
            sampled: true,
            job_run_id: None,
            replay_id: None,
            profile_id: None,
        }),
        WirePayload::Error(ErrorOccurrence {
            occurrence_id: id(0x81),
            exception_class: "TimeoutError".to_owned(),
            mechanism: "handler".to_owned(),
            frames: vec![SanitizedFrame {
                module_id: "mod.ingest".to_owned(),
                function: "admit".to_owned(),
                artifact_id: "src/ingest.rs".to_owned(),
                line: 42,
                column: Some(8),
                in_app: true,
                is_async: true,
            }],
            exception_graph: Some(ExceptionGraph {
                nodes: vec![
                    ExceptionNode {
                        id: 0,
                        exception_class: "TimeoutError".to_owned(),
                        frames: vec![SanitizedFrame {
                            module_id: "mod.ingest".to_owned(),
                            function: "admit".to_owned(),
                            artifact_id: "src/ingest.rs".to_owned(),
                            line: 42,
                            column: Some(8),
                            in_app: true,
                            is_async: true,
                        }],
                        context_suppressed: false,
                    },
                    ExceptionNode {
                        id: 1,
                        exception_class: "IoError".to_owned(),
                        frames: Vec::new(),
                        context_suppressed: true,
                    },
                ],
                edges: vec![ExceptionEdge {
                    from: 0,
                    to: 1,
                    kind: ExceptionEdgeKind::Cause,
                    ordinal: None,
                }],
                reasons: vec!["frame_limit".to_owned()],
            }),
            template_id: Some("err.timeout".to_owned()),
            code: Some("E_TIMEOUT".to_owned()),
            build_id: res.build_id,
            release_id: Some(id(0x83)),
            handled: true,
            fatal: false,
            trace_id: Some(id(0x71)),
            span_id: Some(span_id(0x72)),
            replay_id: None,
            profile_id: None,
            run_id: None,
        }),
        WirePayload::JobAttempt(JobAttemptEvent {
            job_id: id(0x91),
            run_id: id(0x92),
            attempt_id: id(0x93),
            schedule_key: "2026-12-04T12:00:00Z@UTC#0".to_owned(),
            ordinal: 1,
            producer_epoch: 2,
            producer_sequence: 7,
            state: JobAttemptState::Failed,
            observed_at_ns: 1_700_000_000_000_000_200,
            terminal_at_ns: Some(1_700_000_000_000_000_200),
            cause_trace_id: Some(id(0x71)),
            cause_error_id: Some(id(0x81)),
        }),
        WirePayload::ReplayChunk(ReplayChunk {
            replay_id: id(0xa1),
            session_id: id(0xa2),
            recorder_version: REPLAY_RECORDER_VERSION.to_owned(),
            sequence: 1,
            previous_hash: [0u8; 32],
            checkpoint_sequence: 1,
            checkpoint_hash: [0u8; 32],
            clock: sample_clock(5_000),
            nodes: vec![MaskedNode {
                id: 1,
                parent: 0,
                tag: "div".to_owned(),
                class: "masked".to_owned(),
                text: "[masked]".to_owned(),
            }],
            events: vec![MaskedEvent {
                at_ns: 5_010,
                kind: "checkpoint".to_owned(),
                target_node_id: Some(1),
                x: Some(120),
                y: Some(240),
            }],
            loss: 0,
            gap: false,
            capture_policy_revision: 1,
        }),
        WirePayload::ProfileChunk(ProfileChunk {
            profile_id: id(0xb1),
            process_id: id(0xb2),
            capability_id: id(0xb3),
            method: "cpu".to_owned(),
            units: "samples".to_owned(),
            requested_interval_ns: Some(10_000_000),
            start_ns: 1_000,
            end_ns: 2_000,
            clock: sample_clock(1_000),
            frames: vec![ProfileFrame {
                module_id: "sp_server".to_owned(),
                function: "run".to_owned(),
                artifact_id: id(0xb4).to_string(),
                offset: 128,
                reason: None,
            }],
            stacks: vec![ProfileStack { frames: vec![0] }],
            samples: vec![ProfileSample {
                at_ns: 1_500,
                stack: 0,
                count: 3,
                thread: "worker-0".to_owned(),
                native: None,
            }],
            intervals: vec![ProfileInterval {
                start_ns: 1_000,
                end_ns: 1_500,
                stack: Some(0),
                kind: "blocked".to_owned(),
                correction: false,
            }],
            loss: 0,
            truncated: false,
            native_domain: None,
            policy_revision: None,
            sequence: None,
            complete: None,
            native_capabilities: Vec::new(),
            native_loss: Vec::new(),
        }),
        WirePayload::Capability(Capability {
            runtime: "rustc".to_owned(),
            version: "1.100.1".to_owned(),
            build_id: res.build_id,
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            signal: Signal::ProfileChunk,
            method: "native_cpu".to_owned(),
            status: CapabilityStatus::Supported,
            reason_code: "ok".to_owned(),
            frame_coverage: "full".to_owned(),
            thread_coverage: "all".to_owned(),
            clock_domain: ClockDomain::BootMonotonic {
                host: id(0xa1),
                boot: id(0xb2),
            },
            expires_ns: 1_800_000_000_000_000_000,
            acquisition_scope: Some(AcquisitionScope::TargetOnly),
        }),
        WirePayload::Loss(LossReport {
            source: id(0x03),
            producer: id(0x04),
            producer_epoch: 5,
            start_ns: 1_000,
            end_ns: 2_000,
            signal: Signal::Metric,
            reason: LossReason::QueueFull,
            count: (1u64 << 53) + 5,
            last_acked_cursor: Some(WireCursor::new(Cursor {
                group: id(0x42),
                index: (1u64 << 53) + 9,
            })),
            queue_limit_bytes: 2 * 1024 * 1024,
            queue_limit_records: 1024,
        }),
        WirePayload::Condition(Condition {
            condition_id: id(0xd1),
            epoch: 3,
            sequence: 12,
            event_time_ns: 1_700_000_000_000_000_500,
            status: ConditionStatus::Unknown,
            severity: "critical".to_owned(),
            labels: Labels::new(vec![Label {
                name: "service".to_owned(),
                value: "checkout".to_owned(),
            }])
            .unwrap(),
            trace_id: None,
            error_id: Some(id(0x81)),
            run_id: None,
        }),
    ];

    assert_eq!(payloads.len(), SIGNALS);
    // Verify Unknown is distinct from Recovered (C04).
    assert!(!ConditionStatus::Unknown.is_recovered());
    assert!(ConditionStatus::Recovered.is_recovered());

    // Build a WireBatch carrying all 10 signal kinds and round-trip cleanly.
    let records: Vec<WireRecord> = payloads
        .into_iter()
        .enumerate()
        .map(|(i, payload)| WireRecord {
            id: id((i as u8) + 1),
            kind: payload.signal(),
            observed_at_ns: 1_700_000_000_000_000_000 + i as i64,
            resource: res.clone(),
            payload,
        })
        .collect();
    let batch = WireBatch {
        version: WIRE_BATCH_VERSION,
        project: id(0x02),
        source: id(0x03),
        producer: id(0x04),
        id: id(0x05),
        policy_revision: 7,
        route_slot: RouteSlot::new(12).unwrap(),
        records,
    };
    let encoded = batch
        .encode_canonical_json()
        .expect("encode 10-signal batch");
    // Canonical bytes hash identically before/after canonicalize.
    let h = hash_canonical(&encoded).expect("canonical hash");
    let decoded = WireBatch::decode_json(&encoded).expect("decode 10-signal batch");
    assert_eq!(decoded, batch);
    assert_eq!(
        hash_canonical(&decoded.encode_canonical_json().unwrap()).unwrap(),
        h
    );

    // Metric series identity is independent of producer identity (C04-1).
    let WirePayload::Metric(ref m) = batch.records[0].payload else {
        panic!("metric");
    };
    let key1 = m.series_owner_key();
    let mut m2 = m.clone();
    m2.value = Value::Count(99);
    assert_eq!(key1, m2.series_owner_key());

    // Real canonical fixture `batch.expected.json` decodes cleanly as a WireBatch!
    let fixture_path = format!(
        "{}/tests/fixtures/canonical/batch.expected.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let fixture_bytes = std::fs::read(&fixture_path).expect("read batch fixture");
    let fixture_batch = WireBatch::decode_json(&fixture_bytes).expect("decode fixture batch");
    assert_eq!(fixture_batch.records.len(), 1);
    assert_eq!(fixture_batch.records[0].kind, Signal::Metric);
    assert_eq!(
        fixture_batch.records[0].observed_at_ns,
        9_007_199_254_740_993
    );

    // ALL 14 unchanged SDK batches in `sdk-queue/matrix.tsv` (10 error + 4 profile_chunk)
    // decode cleanly as WireBatch!
    let matrix_path = format!(
        "{}/tests/fixtures/sdk-queue/matrix.tsv",
        env!("CARGO_MANIFEST_DIR")
    );
    let matrix = std::fs::read_to_string(&matrix_path).expect("read matrix");
    let mut decoded_errors = 0usize;
    let mut decoded_profiles = 0usize;
    for line in matrix.lines() {
        let mut cells = line.split('\t');
        let name = cells.next().unwrap();
        let _digest = cells.next().unwrap();
        let body = cells.next().unwrap();
        let b = WireBatch::decode_json(body.as_bytes())
            .unwrap_or_else(|e| panic!("failed to decode SDK fixture {name}: {e}"));
        if name.contains("-error-") {
            assert_eq!(b.records[0].kind, Signal::Error);
            decoded_errors += 1;
        } else if name.contains("-profile-") {
            assert_eq!(b.records[0].kind, Signal::ProfileChunk);
            decoded_profiles += 1;
        }
    }
    assert_eq!(decoded_errors, 10);
    assert_eq!(decoded_profiles, 4);

    // Incomplete/cancelled Span allows `end: None`; Ok/Error Span refuses `end: None`.
    let WirePayload::Span(ref base_span) = batch.records[2].payload else {
        panic!("span");
    };
    let mut incomplete_span = base_span.clone();
    incomplete_span.status = SpanStatus::Incomplete;
    incomplete_span.end = None;
    incomplete_span
        .validate()
        .expect("incomplete span without end");
    let mut ok_no_end = base_span.clone();
    ok_no_end.status = SpanStatus::Ok;
    ok_no_end.end = None;
    assert_eq!(
        ok_no_end
            .validate()
            .expect_err("ok span without end")
            .code(),
        Code::Invalid
    );

    // JobAttemptEvent refuses `terminal_at_ns < observed_at_ns`.
    let WirePayload::JobAttempt(ref base_job) = batch.records[4].payload else {
        panic!("job");
    };
    let mut bad_job = base_job.clone();
    bad_job.terminal_at_ns = Some(bad_job.observed_at_ns - 1);
    assert_eq!(
        bad_job
            .validate()
            .expect_err("terminal before observed")
            .code(),
        Code::Invalid
    );

    // ErrorOccurrence refuses unsafe frame artifact traversal and invalid exception_graph reason.
    let WirePayload::Error(ref base_err) = batch.records[3].payload else {
        panic!("error");
    };
    let mut bad_path_err = base_err.clone();
    bad_path_err.exception_graph = None;
    bad_path_err.frames[0].artifact_id = "../etc/passwd".to_owned();
    assert_eq!(
        bad_path_err.validate().expect_err("path traversal").code(),
        Code::Invalid
    );
    let mut bad_reason_err = base_err.clone();
    bad_reason_err
        .exception_graph
        .as_mut()
        .unwrap()
        .reasons
        .push("arbitrary_unlisted_reason".to_owned());
    assert_eq!(
        bad_reason_err
            .validate()
            .expect_err("bad graph reason")
            .code(),
        Code::Invalid
    );

    // Oversized wire batch (> 4 MiB MAX_BATCH_BYTES) is rejected with TooLarge before DOM parsing.
    let oversized = vec![b' '; MAX_BATCH_BYTES + 1];
    assert_eq!(
        WireBatch::decode_json(&oversized)
            .expect_err("oversized batch")
            .code(),
        Code::TooLarge
    );

    // Invariant refusals:
    // - Unknown/raw fields (e.g. `html` on replay, `message` on error) refused.
    let bad_err_raw = body_with_extra_error_field(&batch);
    assert_eq!(
        WireBatch::decode_json(bad_err_raw.as_bytes())
            .expect_err("extra message field")
            .code(),
        Code::Invalid
    );
    // - Unsupported replay recorder version -> Unsupported.
    let mut bad_replay = batch.clone();
    if let WirePayload::ReplayChunk(ref mut rc) = bad_replay.records[5].payload {
        rc.recorder_version = "99".to_owned();
    }
    assert_eq!(
        bad_replay
            .validate()
            .expect_err("unsupported recorder")
            .code(),
        Code::Unsupported
    );
    // - Mismatched kind/payload tag -> Invalid.
    let mut mismatched = batch.clone();
    mismatched.records[0].kind = Signal::Log;
    assert_eq!(
        mismatched.validate().expect_err("kind mismatch").code(),
        Code::Invalid
    );
    // - Mismatched error build_id vs resource build_id -> Invalid.
    let mut bad_build = batch.clone();
    if let WirePayload::Error(ref mut err) = bad_build.records[3].payload {
        err.build_id = id(0x99);
    }
    assert_eq!(
        bad_build.validate().expect_err("build_id mismatch").code(),
        Code::Invalid
    );
    // - LogRecord empty SDK label object `{}` normalizes to empty Labels; nonempty map denies.
    let mut log_only = batch.clone();
    log_only.records = vec![batch.records[1].clone()];
    let log_json = String::from_utf8(log_only.encode_canonical_json().unwrap()).unwrap();
    let with_empty_map = log_json.replacen(
        "\"stream_labels\":[{\"name\":\"component\",\"value\":\"edge\"}]",
        "\"stream_labels\":{}",
        1,
    );
    let normalized_log =
        WireBatch::decode_json(with_empty_map.as_bytes()).expect("empty log label map normalizes");
    let WirePayload::Log(ref lr) = normalized_log.records[0].payload else {
        panic!("log");
    };
    assert!(lr.stream_labels.as_slice().is_empty());
    let with_nonempty_map = log_json.replacen(
        "\"stream_labels\":[{\"name\":\"component\",\"value\":\"edge\"}]",
        "\"stream_labels\":{\"component\":\"edge\"}",
        1,
    );
    assert_eq!(
        WireBatch::decode_json(with_nonempty_map.as_bytes())
            .expect_err("nonempty log label map must deny")
            .code(),
        Code::Invalid
    );
    // - JSON number or null in decimal-string wire integer fields, duplicate keys, and bad slot deny.
    let numeric_obs = log_json.replacen(
        &format!(
            "\"observed_at_ns\":\"{}\"",
            log_only.records[0].observed_at_ns
        ),
        "\"observed_at_ns\":1700000000000000001",
        1,
    );
    assert_eq!(
        WireBatch::decode_json(numeric_obs.as_bytes())
            .expect_err("json number observed_at_ns")
            .code(),
        Code::Invalid
    );
    let null_rev = log_json.replacen("\"policy_revision\":\"7\"", "\"policy_revision\":null", 1);
    assert_eq!(
        WireBatch::decode_json(null_rev.as_bytes())
            .expect_err("null policy_revision")
            .code(),
        Code::Invalid
    );
    let bad_slot = log_json.replacen("\"route_slot\":12", "\"route_slot\":64", 1);
    assert_eq!(
        WireBatch::decode_json(bad_slot.as_bytes())
            .expect_err("slot 64")
            .code(),
        Code::Invalid
    );
    let dup_key = log_json.replacen("\"version\":1", "\"version\":1,\"version\":1", 1);
    assert_eq!(
        WireBatch::decode_json(dup_key.as_bytes())
            .expect_err("duplicate key")
            .code(),
        Code::Invalid
    );
}

fn body_with_extra_error_field(batch: &WireBatch) -> String {
    let mut single = batch.clone();
    single.records = vec![batch.records[3].clone()];
    let raw = String::from_utf8(single.encode_canonical_json().unwrap()).unwrap();
    raw.replacen(
        "\"fatal\":false",
        "\"fatal\":false,\"message\":\"secret\"",
        1,
    )
}
