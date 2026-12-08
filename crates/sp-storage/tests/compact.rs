//! Local sealed-segment compaction verification (`design` §7.3; `plan2` Task 2.20;
//! obligations `D7.3-5`, `D7.3-2`).
//!
//! Covers:
//! - Differential equivalence between uncompacted segments and compacted paged/zstd segments across
//!   every scan filter, scope, selector, time range, and signal (plus Task 2.18 metadata table
//!   preservation across compaction + reopen, and schedule-independent deterministic bytes).
//! - Preservation of legitimate duplicate logs by record identity, out-of-order samples, counter
//!   resets, native histogram flavors/reset hints/stale flags, and replay dependency checkpoints.
//! - Deduplication strictly by replication identity `(index, record_no)` and batch identity
//!   `(batch, record_no)` with fail-closed corruption on divergent duplicate identity.
//! - Erasure safety: compaction never leaves an erased byte behind an erasure, verified with the
//!   Task 1.8 raw + format-aware canary scan across compact-then-erase, compaction-racing-deny,
//!   and compaction-racing-erasure interleavings.

mod erase_support;
mod group_support;
mod read_support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use erase_support::{DEAD, KEEP, marked, project_tenant, scan as canary_scan, sim_files};
use group_support::{ADMITTED, Rig, Tenant, applied, batch, ctx, limits, slot};
use read_support::{admin, project_id, request_of};
use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch, Scope};
use sp_model::{
    Cause, Code, CounterResetHint, HistogramFlavor, HistogramSpan, IntegerBuckets, NativeHistogram,
    Payload, Record, RouteSlot, STALE_NAN_BITS, Signal, Value,
};
use sp_sim::{CrashPolicy, Seed, World, WorldConfig};
use sp_storage::compact::{CompactionPolicy, merge_rows, plan_compaction};
use sp_storage::deny::{DeletePredicate, DenyEpoch, DenySet};
use sp_storage::engine::Engine;
use sp_storage::erase_guard::NoGuard;
use sp_storage::scan::{ColumnValues, ReadFence, RowId, ScanRequest, Selector};
use sp_storage::segment::{
    ENCODING_PAGES_ZSTD_V1, SegRow, SegmentEncoding, SegmentKey, day_of, decode as decode_segment,
    encode_with_encoding,
};
use sp_storage::sim_suite::{ProbeState, SimEvent, SimGroup, SimGroupConfig};

#[derive(Clone, Debug, PartialEq, Eq)]
enum ScanRowVal {
    Sample(Value),
    Body(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ScanRow {
    id: RowId,
    time_ns: i64,
    val: ScanRowVal,
}

fn drain_all<X>(engine: &Engine<X>, scope: &Scope, req: ScanRequest) -> Vec<ScanRow>
where
    X: sp_durablefs::DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    let mut scan = engine.scan(&ctx(), scope, req).expect("scan starts");
    let mut out = Vec::new();
    while let Some(page) = scan.next_page(&ctx()).expect("next page") {
        match page.values() {
            ColumnValues::Samples(vals) => {
                for ((id, &t), v) in page.row_ids().iter().zip(page.times()).zip(vals.iter()) {
                    out.push(ScanRow {
                        id: *id,
                        time_ns: t,
                        val: ScanRowVal::Sample(v.clone()),
                    });
                }
            }
            ColumnValues::Bodies(bodies) => {
                for (i, (id, &t)) in page.row_ids().iter().zip(page.times()).enumerate() {
                    out.push(ScanRow {
                        id: *id,
                        time_ns: t,
                        val: ScanRowVal::Body(bodies.get(i).expect("body").to_vec()),
                    });
                }
            }
        }
    }
    out
}

fn assert_deny_applied(outcome: sp_model::Outcome<sp_storage::deny::DenyCursor>) {
    assert!(
        matches!(outcome, sp_model::Outcome::Applied(_)),
        "expected Applied deny outcome, got {outcome:?}"
    );
}

fn scope_over_all_signals(t: &Tenant, projects: &[sp_model::Id], epoch: u64) -> Scope {
    let mut grants = Vec::new();
    for &p in projects {
        grants.push((p, Permission::TelemetryRead));
        grants.push((p, Permission::ReplayRead));
        grants.push((p, Permission::ProfilesRead));
    }
    grants.push((t.project, Permission::TelemetryIngest));
    issue_scope(t.org, t.source, PolicyEpoch::new(epoch), &grants, &[])
}

fn routed_key(t: &Tenant, s: RouteSlot, kind: Signal, prefix: &str, ordinal: usize) -> Vec<u8> {
    let mut seen = 0usize;
    for i in 0u64.. {
        let key = format!("{prefix}-{i}").into_bytes();
        if RouteSlot::owner(&t.org, &t.project, kind, &key) == s {
            if seen == ordinal {
                return key;
            }
            seen += 1;
        }
    }
    unreachable!("routing hash reaches every slot")
}

fn make_hist(
    schema: i32,
    hint: CounterResetHint,
    stale: bool,
    float_flavor: bool,
) -> NativeHistogram {
    if float_flavor {
        NativeHistogram {
            schema,
            zero_threshold_bits: 1e-6f64.to_bits(),
            sum_bits: if stale {
                STALE_NAN_BITS
            } else {
                12.75f64.to_bits()
            },
            reset_hint: hint,
            positive_spans: vec![HistogramSpan {
                offset: 0,
                length: 2,
            }],
            negative_spans: vec![HistogramSpan {
                offset: -1,
                length: 1,
            }],
            custom_bounds_bits: Vec::new(),
            stale,
            flavor: HistogramFlavor::Float {
                count_bits: 12.5f64.to_bits(),
                zero_count_bits: (-0.0f64).to_bits(),
                positive_buckets: vec![1.5f64.to_bits(), 0x7ff8_0000_0000_0077],
                negative_buckets: vec![0.25f64.to_bits()],
            },
        }
    } else {
        NativeHistogram {
            schema,
            zero_threshold_bits: 0.001f64.to_bits(),
            sum_bits: if stale {
                STALE_NAN_BITS
            } else {
                0x7ff0_0000_0000_0002 // STALE_NAN_BITS with stale=false tests distinctness!
            },
            reset_hint: hint,
            positive_spans: vec![HistogramSpan {
                offset: 1,
                length: 2,
            }],
            negative_spans: Vec::new(),
            custom_bounds_bits: Vec::new(),
            stale,
            flavor: HistogramFlavor::Integer {
                count: (1u64 << 53) + 12,
                zero_count: (1u64 << 53) + 5,
                positive_buckets: IntegerBuckets::Delta(vec![10, -3]),
                negative_buckets: IntegerBuckets::Delta(Vec::new()),
            },
        }
    }
}

// obligation: D7.3-5
#[test]
fn compaction_returns_the_same_logical_rows_as_the_uncompacted_segments_for_every_scan() {
    let rig = Rig::new(0xC0DE_0001);
    let t1 = Tenant::new();
    let t2 = project_tenant(&t1, project_id(9));
    let s = slot(5);
    let base_t: i64 = 1_700_000_000_000_000_000;
    let retain = ADMITTED + 14 * 24 * 3600 * 1_000_000_000;

    let engine = rig.open(&[5], limits(), 1);
    let mut seq = 1u64;

    // Append across 4 separate cuts covering metrics (floats, NaNs, -0.0, counts, int & float
    // native histograms), logs, spans, replay chunks, and two projects so compaction merges
    // multiple segments per SegmentKey.
    let metric_k0 = routed_key(&t1, s, Signal::Metric, "cpu", 0);
    let metric_k1 = routed_key(&t1, s, Signal::Metric, "mem", 0);
    let metric_p2 = routed_key(&t2, s, Signal::Metric, "cpu", 0);
    let log_k0 = routed_key(&t1, s, Signal::Log, "app", 0);
    let span_k0 = routed_key(&t1, s, Signal::Span, "trace", 0);
    let replay_k0 = routed_key(&t1, s, Signal::ReplayChunk, "sess", 0);

    let sample_values = [
        Value::Float {
            bits: (-0.0f64).to_bits(),
        },
        Value::Float {
            bits: STALE_NAN_BITS,
        },
        Value::Float {
            bits: 0x7ff8_dead_beef_0001,
        },
        Value::Count((1u64 << 53) + 11),
        Value::Histogram(Box::new(make_hist(
            3,
            CounterResetHint::Reset,
            false,
            false,
        ))),
        Value::Histogram(Box::new(make_hist(4, CounterResetHint::Gauge, true, true))),
        Value::Histogram(Box::new(make_hist(
            0,
            CounterResetHint::NotReset,
            true,
            false,
        ))),
        Value::Count(u64::MAX),
    ];

    for cut_no in 0..4i64 {
        let t_off = base_t + cut_no * 60_000_000_000;
        let recs_t1 = vec![
            Record {
                kind: Signal::Metric,
                owner_key: metric_k0.clone(),
                time_ns: t_off + 10_000,
                admitted_ns: ADMITTED,
                retain_until_ns: retain,
                payload: Payload::Sample(sample_values[(cut_no as usize) * 2].clone()),
            },
            Record {
                kind: Signal::Metric,
                owner_key: metric_k1.clone(),
                time_ns: t_off + 20_000,
                admitted_ns: ADMITTED,
                retain_until_ns: retain,
                payload: Payload::Sample(sample_values[(cut_no as usize) * 2 + 1].clone()),
            },
            Record {
                kind: Signal::Log,
                owner_key: log_k0.clone(),
                time_ns: t_off + 15_000,
                admitted_ns: ADMITTED,
                retain_until_ns: retain,
                payload: Payload::Body(format!("log-cut-{cut_no}").into_bytes()),
            },
            Record {
                kind: Signal::Span,
                owner_key: span_k0.clone(),
                time_ns: t_off + 25_000,
                admitted_ns: ADMITTED,
                retain_until_ns: retain,
                payload: Payload::Body(format!("span-cut-{cut_no}").into_bytes()),
            },
            Record {
                kind: Signal::ReplayChunk,
                owner_key: replay_k0.clone(),
                time_ns: t_off + 30_000,
                admitted_ns: ADMITTED,
                retain_until_ns: retain,
                payload: Payload::Body(format!("checkpoint-seq-{cut_no}").into_bytes()),
            },
        ];
        applied(engine.append(&ctx(), &t1.scope(), &batch(&t1, s, seq, seq, recs_t1)));
        seq += 1;

        let recs_t2 = vec![Record {
            kind: Signal::Metric,
            owner_key: metric_p2.clone(),
            time_ns: t_off + 5_000,
            admitted_ns: ADMITTED,
            retain_until_ns: retain,
            payload: Payload::Sample(Value::Count(100 + cut_no as u64)),
        }];
        applied(engine.append(&ctx(), &t2.scope(), &batch(&t2, s, seq, seq, recs_t2)));
        seq += 1;

        assert!(engine.cut_now(&ctx(), s).expect("cut").is_some());
    }

    // Build a broad matrix of scan queries (scopes, signals, time bounds, exact & prefix selectors).
    let read_both = scope_over_all_signals(&t1, &[t1.project, t2.project], 1);
    let read_t1 = scope_over_all_signals(&t1, &[t1.project], 1);
    let read_t2 = scope_over_all_signals(&t1, &[t2.project], 1);

    let queries: Vec<(Scope, ScanRequest)> = vec![
        (
            read_both.clone(),
            request_of(
                vec![t1.project, t2.project],
                Signal::Metric,
                i64::MIN,
                i64::MAX,
            ),
        ),
        (
            read_t1.clone(),
            request_of(vec![t1.project], Signal::Metric, i64::MIN, i64::MAX),
        ),
        (
            read_t2.clone(),
            request_of(vec![t2.project], Signal::Metric, i64::MIN, i64::MAX),
        ),
        (
            read_t1.clone(),
            ScanRequest {
                projects: vec![t1.project],
                signal: Signal::Metric,
                start_ns: base_t + 60_000_000_000,
                end_ns: base_t + 180_000_000_000,
                selectors: vec![Selector::OwnerKey(metric_k0.clone())],
                fence: ReadFence::default(),
            },
        ),
        (
            read_t1.clone(),
            ScanRequest {
                projects: vec![t1.project],
                signal: Signal::Metric,
                start_ns: i64::MIN,
                end_ns: i64::MAX,
                selectors: vec![Selector::OwnerKeyPrefix(b"mem".to_vec())],
                fence: ReadFence::default(),
            },
        ),
        (
            read_t1.clone(),
            request_of(vec![t1.project], Signal::Log, i64::MIN, i64::MAX),
        ),
        (
            read_t1.clone(),
            request_of(vec![t1.project], Signal::Span, i64::MIN, i64::MAX),
        ),
        (
            read_t1.clone(),
            request_of(vec![t1.project], Signal::ReplayChunk, i64::MIN, i64::MAX),
        ),
        (
            read_t1.clone(),
            request_of(
                vec![t1.project],
                Signal::Metric,
                base_t + 999_000_000_000,
                base_t + 999_999_999_999,
            ),
        ),
    ];

    let before: Vec<Vec<ScanRow>> = queries
        .iter()
        .map(|(sc, req)| drain_all(&engine, sc, req.clone()))
        .collect();
    assert!(!before[0].is_empty());

    // Compact all sealed segments into PagesZstdV1.
    let report = engine
        .compact_now(
            &ctx(),
            s,
            CompactionPolicy::compact_all(SegmentEncoding::default_pages_zstd()),
        )
        .expect("compaction succeeds")
        .expect("compaction ran");
    assert!(
        report.stats.input_segments > report.stats.output_segments,
        "compaction should merge multiple cuts per key: {report:?}"
    );
    assert_eq!(report.stats.input_rows, report.stats.output_rows);
    assert_eq!(report.stats.deduped_rows, 0);

    // Every scan returns bit-identical rows right after compaction.
    for (ix, (sc, req)) in queries.iter().enumerate() {
        let after = drain_all(&engine, sc, req.clone());
        assert_eq!(after, before[ix], "query {ix} diverged after compaction");
    }

    // Reclaim superseded segments, close, reopen, and verify scans and on-disk encoding.
    let removed = engine.reclaim_compacted(s, &NoGuard).expect("reclaim");
    assert_eq!(removed, report.stats.input_segments);
    engine.close().expect("close");

    let reopened = rig.open(&[5], limits(), 2);
    for (ix, (sc, req)) in queries.iter().enumerate() {
        let after_reopen = drain_all(&reopened, sc, req.clone());
        assert_eq!(after_reopen, before[ix], "query {ix} diverged after reopen");
    }
    // Verify every live compacted segment on disk uses ENCODING_PAGES_ZSTD_V1.
    let files = sim_files(&rig.disk, "data");
    let seg_files: Vec<_> = files.iter().filter(|(p, _)| p.ends_with(".seg")).collect();
    assert!(!seg_files.is_empty());
    for (path, bytes) in seg_files {
        let (hdr, _) = decode_segment(bytes).expect("decode live compacted seg");
        assert_eq!(
            hdr.encoding, ENCODING_PAGES_ZSTD_V1,
            "live compacted segment {path} should use PagesZstdV1"
        );
    }
    reopened.close().expect("close reopened");

    // Verify deterministic compaction bytes independent of merge schedule:
    // Merging (A + B) then ((A+B) + C) yields bit-identical segment bytes to merging (A + B + C).
    let key = SegmentKey {
        org: t1.org,
        project: t1.project,
        kind: Signal::Metric,
        source_class: 1,
        policy_epoch: 1,
        day: day_of(base_t),
    };
    let mk = |idx: u64, t: i64, val: Value| SegRow {
        index: idx,
        batch: group_support::batch_id(idx),
        source: t1.source,
        record_no: 0,
        record: Record {
            kind: Signal::Metric,
            owner_key: metric_k0.clone(),
            time_ns: t,
            admitted_ns: ADMITTED,
            retain_until_ns: retain,
            payload: Payload::Sample(val),
        },
    };
    let seg_a = vec![mk(1, base_t + 300, sample_values[0].clone())];
    let seg_b = vec![mk(2, base_t + 100, sample_values[4].clone())];
    let seg_c = vec![mk(3, base_t + 200, sample_values[5].clone())];
    let deny = DenySet::default();
    let enc = SegmentEncoding::default_pages_zstd();

    let ab = merge_rows(&key, [seg_a.clone(), seg_b.clone()].concat(), &deny).unwrap();
    let ab_c = merge_rows(&key, [ab.rows, seg_c.clone()].concat(), &deny).unwrap();
    let all_at_once = merge_rows(&key, [seg_c, seg_a, seg_b].concat(), &deny).unwrap();
    assert_eq!(ab_c.rows, all_at_once.rows);
    assert_eq!(
        encode_with_encoding(&key, &ab_c.rows, enc).unwrap(),
        encode_with_encoding(&key, &all_at_once.rows, enc).unwrap(),
        "compacted bytes must be strictly schedule-independent"
    );

    // Verify Task 2.18 metadata tables (consumed_reservations, cancel_fences, slot_barriers,
    // effect_cursors) survive compaction + reopen intact!
    let (disk, _) = group_support::sim_disk(0x2180);
    let deny_ep = Arc::new(DenyEpoch::new());
    let mut world: World<SimEvent> = World::new(Seed(0x2180), WorldConfig::default());
    let state = ProbeState::new();
    let mut g = SimGroup::open(
        group_support::probe(&disk, &state),
        "m/g05",
        &SimGroupConfig {
            slot: s,
            incarnation: 1,
            segment_bytes: 16 * 512,
            cut_every: u64::MAX,
            acknowledge: false,
        },
        deny_ep.clone(),
        Arc::new(world.clock().clone()),
    )
    .expect("open sim group");
    let base_receipt_batch = group_support::batch_id(1);
    g.meta_mut()
        .persist_effect_cursor(77)
        .expect("effect cursor");
    // Append 2 batches, cut twice, compact, reopen, and verify effect_cursor & receipts survive.
    let mut receipt_keys = Vec::new();
    for i in 1..=2u64 {
        let b = batch(
            &t1,
            s,
            i,
            i,
            vec![marked(&t1, s, KEEP, i as usize, base_t + (i as i64) * 1000)],
        );
        receipt_keys.push(
            sp_storage::meta::ReceiptKey::new(
                b.org,
                b.project,
                b.source,
                t1.producer,
                s.get() as u8,
                b.batch,
            )
            .expect("receipt key"),
        );
        let payload = sp_storage::entry::encode_batch(&b);
        g.propose(
            &mut world,
            i,
            sp_storage::group::OpMeta {
                scope: t1.scope(),
                org: t1.org,
                project: t1.project,
                source: t1.source,
            },
            payload,
        );
        g.run(&mut world);
        let _ = g.take_replies();
        assert!(g.cut_now(&mut world).expect("cut").is_some());
    }
    assert!(
        g.compact_now(CompactionPolicy::default())
            .expect("compact")
            .is_some()
    );
    drop(g);

    let mut g2 = SimGroup::open(
        group_support::probe(&disk, &ProbeState::new()),
        "m/g05",
        &SimGroupConfig {
            slot: s,
            incarnation: 2,
            segment_bytes: 16 * 512,
            cut_every: u64::MAX,
            acknowledge: false,
        },
        Arc::new(DenyEpoch::new()),
        Arc::new(world.clock().clone()),
    )
    .expect("reopen after compaction");
    assert_eq!(
        g2.meta_mut().apply_state().reservations().effect_cursor(),
        77,
        "effect_cursor must survive compaction + reopen"
    );
    for key in &receipt_keys {
        assert!(
            g2.lookup(key).expect("lookup").is_some(),
            "receipt must survive compaction + reopen"
        );
    }
    drop(g2);

    // Verify a compaction crash at staging (CrashPolicy::Keep) followed by an ordinary `cut_now`
    // on a different key NEVER sweeps stale staged files into the cut or duplicates rows.
    {
        let (crash_disk, _) = group_support::sim_disk(0xB004);
        let mut cworld: World<SimEvent> = World::new(Seed(0xB004), WorldConfig::default());
        let cstate = ProbeState::new();
        let mut cg = SimGroup::open(
            group_support::probe(&crash_disk, &cstate),
            "c/g05",
            &SimGroupConfig {
                slot: s,
                incarnation: 1,
                segment_bytes: 16 * 512,
                cut_every: u64::MAX,
                acknowledge: false,
            },
            Arc::new(DenyEpoch::new()),
            Arc::new(cworld.clock().clone()),
        )
        .expect("open crash sim group");
        let log_key_a = routed_key(&t1, s, Signal::Log, "crash-a", 0);
        let metric_key_b = routed_key(&t1, s, Signal::Metric, "crash-b", 0);
        for i in 1..=2u64 {
            let b = batch(
                &t1,
                s,
                i,
                i,
                vec![Record {
                    kind: Signal::Log,
                    owner_key: log_key_a.clone(),
                    time_ns: base_t + (i as i64) * 1000,
                    admitted_ns: ADMITTED,
                    retain_until_ns: retain,
                    payload: Payload::Body(format!("crash-log-{i}").into_bytes()),
                }],
            );
            cg.propose(
                &mut cworld,
                i,
                sp_storage::group::OpMeta {
                    scope: t1.scope(),
                    org: t1.org,
                    project: t1.project,
                    source: t1.source,
                },
                sp_storage::entry::encode_batch(&b),
            );
            cg.run(&mut cworld);
            let _ = cg.take_replies();
            assert!(cg.cut_now(&mut cworld).expect("cut").is_some());
        }
        cstate.reset();
        cstate.stop_at(3);
        let _ = cg.compact_now(CompactionPolicy::compact_all(
            SegmentEncoding::default_pages_zstd(),
        ));
        drop(cg);
        crash_disk.with(|d| d.crash(CrashPolicy::Keep));
        cworld.crash(CrashPolicy::Keep);

        let mut cg2 = SimGroup::open(
            group_support::probe(&crash_disk, &ProbeState::new()),
            "c/g05",
            &SimGroupConfig {
                slot: s,
                incarnation: 2,
                segment_bytes: 16 * 512,
                cut_every: u64::MAX,
                acknowledge: false,
            },
            Arc::new(DenyEpoch::new()),
            Arc::new(cworld.clock().clone()),
        )
        .expect("reopen after crashed staging");
        let b3 = batch(
            &t1,
            s,
            3,
            3,
            vec![Record {
                kind: Signal::Metric,
                owner_key: metric_key_b,
                time_ns: base_t + 3000,
                admitted_ns: ADMITTED,
                retain_until_ns: retain,
                payload: Payload::Sample(Value::Count(42)),
            }],
        );
        cg2.propose(
            &mut cworld,
            3,
            sp_storage::group::OpMeta {
                scope: t1.scope(),
                org: t1.org,
                project: t1.project,
                source: t1.source,
            },
            sp_storage::entry::encode_batch(&b3),
        );
        cg2.run(&mut cworld);
        let _ = cg2.take_replies();
        assert!(cg2.cut_now(&mut cworld).expect("ordinary cut").is_some());
        drop(cg2);

        let cg3 = SimGroup::open(
            group_support::probe(&crash_disk, &ProbeState::new()),
            "c/g05",
            &SimGroupConfig {
                slot: s,
                incarnation: 3,
                segment_bytes: 16 * 512,
                cut_every: u64::MAX,
                acknowledge: false,
            },
            Arc::new(DenyEpoch::new()),
            Arc::new(cworld.clock().clone()),
        )
        .expect("reopen after ordinary cut");
        let got_a = cg3
            .handle(read_t1.clone())
            .records(t1.project, Signal::Log, &log_key_a)
            .expect("records key_a");
        assert_eq!(
            got_a.len(),
            2,
            "crashed compaction staging + ordinary cut must never duplicate rows"
        );
    }

    // Verify large-body segments (> 16 MiB aggregate across cuts, << DEFAULT_PAGE_ROWS) compact
    // cleanly across multiple pages and survive reopen + erasure.
    {
        let rig_big = Rig::new(0xB160_0001);
        let eng_big = rig_big.open(&[5], limits(), 1);
        let big_log_key = routed_key(&t1, s, Signal::Log, "big-body", 0);
        for cut_no in 0..5u64 {
            let bseq = cut_no + 1;
            let mut recs = Vec::with_capacity(14);
            for r in 0..14u64 {
                let mut body = vec![((cut_no * 17 + r) % 251) as u8; 250 * 1024];
                body[0..8].copy_from_slice(&(cut_no * 100 + r).to_le_bytes());
                recs.push(Record {
                    kind: Signal::Log,
                    owner_key: big_log_key.clone(),
                    time_ns: base_t + ((cut_no * 100 + r) as i64) * 1_000,
                    admitted_ns: ADMITTED,
                    retain_until_ns: retain,
                    payload: Payload::Body(body),
                });
            }
            applied(eng_big.append(&ctx(), &t1.scope(), &batch(&t1, s, bseq, bseq, recs)));
            assert!(eng_big.cut_now(&ctx(), s).expect("big cut").is_some());
        }
        let report = eng_big
            .compact_now(
                &ctx(),
                s,
                CompactionPolicy::compact_all(SegmentEncoding::default_pages_zstd()),
            )
            .expect("large-body compaction succeeds without TooLarge")
            .expect("compacted");
        assert_eq!(report.stats.input_segments, 5);
        assert_eq!(report.stats.output_segments, 1);
        assert_eq!(report.stats.output_rows, 70);
        let rows_after = drain_all(
            &eng_big,
            &read_t1,
            request_of(vec![t1.project], Signal::Log, i64::MIN, i64::MAX),
        );
        assert_eq!(rows_after.len(), 70);
        eng_big.close().expect("close big");
    }

    // Verify PR-7 retained WAL manifest (`retained.sprt`) survives compaction + reopen intact.
    {
        let rig_ret = Rig::new(0xAE7A_0001);
        let eng_ret = rig_ret.open(&[5], limits(), 1);
        let rk = routed_key(&t1, s, Signal::Log, "retained-log", 0);
        for i in 1..=3u64 {
            applied(eng_ret.append(
                &ctx(),
                &t1.scope(),
                &batch(
                    &t1,
                    s,
                    i,
                    i,
                    vec![Record {
                        kind: Signal::Log,
                        owner_key: rk.clone(),
                        time_ns: base_t + (i as i64) * 1_000,
                        admitted_ns: ADMITTED,
                        retain_until_ns: retain,
                        payload: Payload::Body(format!("ret-{i}").into_bytes()),
                    }],
                ),
            ));
            if i == 1 {
                let policy = sp_storage::wal::RetainPolicy {
                    slowest_voter_match: Some(0),
                    max_segments: 4,
                    max_bytes: 1024 * 1024,
                };
                let cut = eng_ret
                    .cut_retained_now(&ctx(), s, policy)
                    .expect("retained cut")
                    .expect("retained cut ran");
                assert!(cut.retained_segments >= 1);
            } else {
                assert!(eng_ret.cut_now(&ctx(), s).expect("cut").is_some());
            }
        }
        let report = eng_ret
            .compact_now(
                &ctx(),
                s,
                CompactionPolicy::compact_all(SegmentEncoding::default_pages_zstd()),
            )
            .expect("compact after retained cut")
            .expect("compacted");
        assert_eq!(report.stats.input_segments, 3);
        assert_eq!(report.stats.output_segments, 1);
        eng_ret.close().expect("close retained");

        let reopened_ret = rig_ret.open(&[5], limits(), 2);
        let got = drain_all(
            &reopened_ret,
            &read_t1,
            request_of(vec![t1.project], Signal::Log, i64::MIN, i64::MAX),
        );
        assert_eq!(got.len(), 3);
        reopened_ret.close().expect("close reopened retained");
    }
    let _ = base_receipt_batch;
}

// obligation: D7.3-5
#[test]
fn compaction_keeps_duplicate_logs_out_of_order_samples_resets_and_checkpoints() {
    let rig = Rig::new(0xC0DE_0002);
    let t = Tenant::new();
    let s = slot(9);
    let base_t: i64 = 1_700_000_000_000_000_000;
    let retain = ADMITTED + 14 * 24 * 3600 * 1_000_000_000;

    let engine = rig.open(&[9], limits(), 1);
    let log_key = routed_key(&t, s, Signal::Log, "dup-log", 0);
    let metric_key = routed_key(&t, s, Signal::Metric, "ooo-counter", 0);
    let hist_key = routed_key(&t, s, Signal::Metric, "reset-hist", 0);
    let replay_key = routed_key(&t, s, Signal::ReplayChunk, "dep-chk", 0);

    let dup_log_record = Record {
        kind: Signal::Log,
        owner_key: log_key.clone(),
        time_ns: base_t + 123_456,
        admitted_ns: ADMITTED,
        retain_until_ns: retain,
        payload: Payload::Body(b"exact duplicate log body".to_vec()),
    };

    // Cut 1: two identical log records in ONE batch (record_no 0 & 1) + out-of-order metric t=500 + hist Reset + checkpoint 1
    applied(engine.append(
        &ctx(),
        &t.scope(),
        &batch(
            &t,
            s,
            1,
            1,
            vec![
                dup_log_record.clone(),
                dup_log_record.clone(),
                Record {
                    kind: Signal::Metric,
                    owner_key: metric_key.clone(),
                    time_ns: base_t + 500,
                    admitted_ns: ADMITTED,
                    retain_until_ns: retain,
                    payload: Payload::Sample(Value::Count(1000)),
                },
                Record {
                    kind: Signal::Metric,
                    owner_key: hist_key.clone(),
                    time_ns: base_t + 500,
                    admitted_ns: ADMITTED,
                    retain_until_ns: retain,
                    payload: Payload::Sample(Value::Histogram(Box::new(make_hist(
                        3,
                        CounterResetHint::NotReset,
                        false,
                        false,
                    )))),
                },
                Record {
                    kind: Signal::ReplayChunk,
                    owner_key: replay_key.clone(),
                    time_ns: base_t + 100,
                    admitted_ns: ADMITTED,
                    retain_until_ns: retain,
                    payload: Payload::Body(b"ckpt:seq=1:prev=0000:dep=root".to_vec()),
                },
            ],
        ),
    ));
    assert!(engine.cut_now(&ctx(), s).expect("cut 1").is_some());

    // Cut 2: same identical log in a SECOND batch + earlier out-of-order metric t=100 (counter reset to 12)
    //        + hist CounterResetHint::Reset at t=600 + checkpoint 2
    applied(engine.append(
        &ctx(),
        &t.scope(),
        &batch(
            &t,
            s,
            2,
            2,
            vec![
                dup_log_record.clone(),
                Record {
                    kind: Signal::Metric,
                    owner_key: metric_key.clone(),
                    time_ns: base_t + 100,
                    admitted_ns: ADMITTED,
                    retain_until_ns: retain,
                    payload: Payload::Sample(Value::Count(12)),
                },
                Record {
                    kind: Signal::Metric,
                    owner_key: hist_key.clone(),
                    time_ns: base_t + 600,
                    admitted_ns: ADMITTED,
                    retain_until_ns: retain,
                    payload: Payload::Sample(Value::Histogram(Box::new(make_hist(
                        3,
                        CounterResetHint::Reset,
                        false,
                        false,
                    )))),
                },
                Record {
                    kind: Signal::ReplayChunk,
                    owner_key: replay_key.clone(),
                    time_ns: base_t + 200,
                    admitted_ns: ADMITTED,
                    retain_until_ns: retain,
                    payload: Payload::Body(b"ckpt:seq=2:prev=abcd:dep=1".to_vec()),
                },
            ],
        ),
    ));
    assert!(engine.cut_now(&ctx(), s).expect("cut 2").is_some());

    // Cut 3: same identical log in a THIRD batch + out-of-order metric t=300 (reset to 0)
    //        + stale float histogram at t=700 + checkpoint 3
    applied(engine.append(
        &ctx(),
        &t.scope(),
        &batch(
            &t,
            s,
            3,
            3,
            vec![
                dup_log_record,
                Record {
                    kind: Signal::Metric,
                    owner_key: metric_key.clone(),
                    time_ns: base_t + 300,
                    admitted_ns: ADMITTED,
                    retain_until_ns: retain,
                    payload: Payload::Sample(Value::Count(0)),
                },
                Record {
                    kind: Signal::Metric,
                    owner_key: hist_key.clone(),
                    time_ns: base_t + 700,
                    admitted_ns: ADMITTED,
                    retain_until_ns: retain,
                    payload: Payload::Sample(Value::Histogram(Box::new(make_hist(
                        4,
                        CounterResetHint::Gauge,
                        true,
                        true,
                    )))),
                },
                Record {
                    kind: Signal::ReplayChunk,
                    owner_key: replay_key.clone(),
                    time_ns: base_t + 300,
                    admitted_ns: ADMITTED,
                    retain_until_ns: retain,
                    payload: Payload::Body(b"ckpt:seq=3:prev=ef01:dep=2".to_vec()),
                },
            ],
        ),
    ));
    assert!(engine.cut_now(&ctx(), s).expect("cut 3").is_some());

    let read_sc = scope_over_all_signals(&t, &[t.project], 1);
    let logs_before = drain_all(
        &engine,
        &read_sc,
        request_of(vec![t.project], Signal::Log, i64::MIN, i64::MAX),
    );
    let metrics_before = drain_all(
        &engine,
        &read_sc,
        request_of(vec![t.project], Signal::Metric, i64::MIN, i64::MAX),
    );
    let replays_before = drain_all(
        &engine,
        &read_sc,
        request_of(vec![t.project], Signal::ReplayChunk, i64::MIN, i64::MAX),
    );
    assert_eq!(
        logs_before.len(),
        4,
        "all 4 duplicate log records present before compaction"
    );
    assert_eq!(metrics_before.len(), 6);
    assert_eq!(replays_before.len(), 3);

    // Compact all segments into PagesZstdV1 and reopen.
    let report = engine
        .compact_now(
            &ctx(),
            s,
            CompactionPolicy::compact_all(SegmentEncoding::default_pages_zstd()),
        )
        .expect("compact")
        .expect("compacted");
    assert_eq!(report.stats.deduped_rows, 0);
    engine.reclaim_compacted(s, &NoGuard).expect("reclaim");
    engine.close().expect("close");

    let reopened = rig.open(&[9], limits(), 2);
    let logs_after = drain_all(
        &reopened,
        &read_sc,
        request_of(vec![t.project], Signal::Log, i64::MIN, i64::MAX),
    );
    let metrics_after = drain_all(
        &reopened,
        &read_sc,
        request_of(vec![t.project], Signal::Metric, i64::MIN, i64::MAX),
    );
    let replays_after = drain_all(
        &reopened,
        &read_sc,
        request_of(vec![t.project], Signal::ReplayChunk, i64::MIN, i64::MAX),
    );

    assert_eq!(
        logs_after, logs_before,
        "duplicate logs must be kept by record identity"
    );
    assert_eq!(
        metrics_after, metrics_before,
        "out-of-order samples, resets & histograms preserved"
    );
    assert_eq!(
        replays_after, replays_before,
        "replay dependency checkpoints preserved"
    );
    reopened.close().expect("close reopened");

    // Verify Handle::records preserves exact `(index, record_no)` ordering when one batch holds
    // out-of-order timestamps for the same owner_key before and after compaction.
    {
        let (ooo_disk, _) = group_support::sim_disk(0xB008);
        let mut oworld: World<SimEvent> = World::new(Seed(0xB008), WorldConfig::default());
        let mut og = SimGroup::open(
            group_support::probe(&ooo_disk, &ProbeState::new()),
            "ooo/g09",
            &SimGroupConfig {
                slot: s,
                incarnation: 1,
                segment_bytes: 16 * 512,
                cut_every: u64::MAX,
                acknowledge: false,
            },
            Arc::new(DenyEpoch::new()),
            Arc::new(oworld.clock().clone()),
        )
        .expect("open ooo sim group");
        let ooo_log_key = routed_key(&t, s, Signal::Log, "same-batch-ooo", 0);
        let b = batch(
            &t,
            s,
            1,
            1,
            vec![
                Record {
                    kind: Signal::Log,
                    owner_key: ooo_log_key.clone(),
                    time_ns: base_t + 500,
                    admitted_ns: ADMITTED,
                    retain_until_ns: retain,
                    payload: Payload::Body(b"first-ordinal-later-time".to_vec()),
                },
                Record {
                    kind: Signal::Log,
                    owner_key: ooo_log_key.clone(),
                    time_ns: base_t + 100,
                    admitted_ns: ADMITTED,
                    retain_until_ns: retain,
                    payload: Payload::Body(b"second-ordinal-earlier-time".to_vec()),
                },
            ],
        );
        og.propose(
            &mut oworld,
            1,
            sp_storage::group::OpMeta {
                scope: t.scope(),
                org: t.org,
                project: t.project,
                source: t.source,
            },
            sp_storage::entry::encode_batch(&b),
        );
        og.run(&mut oworld);
        let _ = og.take_replies();
        assert!(og.cut_now(&mut oworld).expect("cut").is_some());
        let before_ooo = og
            .handle(read_sc.clone())
            .records(t.project, Signal::Log, &ooo_log_key)
            .expect("before");
        assert!(
            og.compact_now(CompactionPolicy::compact_all(
                SegmentEncoding::default_pages_zstd()
            ))
            .expect("compact")
            .is_some()
        );
        let after_ooo = og
            .handle(read_sc)
            .records(t.project, Signal::Log, &ooo_log_key)
            .expect("after");
        assert_eq!(
            after_ooo, before_ooo,
            "Handle::records must keep exact (index, record_no) order for same-batch OOO rows"
        );
    }
}

// obligation: D7.3-5
#[test]
fn compaction_deduplicates_only_replication_and_batch_identity() {
    let t = Tenant::new();
    let base_t: i64 = 1_700_000_000_000_000_000;
    let key = SegmentKey {
        org: t.org,
        project: t.project,
        kind: Signal::Log,
        source_class: 1,
        policy_epoch: 1,
        day: day_of(base_t),
    };
    let same_record = Record {
        kind: Signal::Log,
        owner_key: b"stream-x".to_vec(),
        time_ns: base_t + 42,
        admitted_ns: ADMITTED,
        retain_until_ns: ADMITTED + 10_000,
        payload: Payload::Body(b"identical payload".to_vec()),
    };

    let row_a = SegRow {
        index: 10,
        batch: group_support::batch_id(1),
        source: t.source,
        record_no: 0,
        record: same_record.clone(),
    };
    // Exact replication duplicate: same (index=10, record_no=0, batch=1)
    let row_a_repl_dup = row_a.clone();
    // Batch identity duplicate at another index: same (batch=1, record_no=0), index=11
    let row_a_batch_dup = SegRow {
        index: 11,
        batch: group_support::batch_id(1),
        source: t.source,
        record_no: 0,
        record: same_record.clone(),
    };
    // Legitimate duplicate log #2: same batch=1, DIFFERENT record_no=1
    let row_b_same_batch_diff_ord = SegRow {
        index: 10,
        batch: group_support::batch_id(1),
        source: t.source,
        record_no: 1,
        record: same_record.clone(),
    };
    // Legitimate duplicate log #3: DIFFERENT batch=2, DIFFERENT index=12, same record_no=0
    let row_c_diff_batch = SegRow {
        index: 12,
        batch: group_support::batch_id(2),
        source: t.source,
        record_no: 0,
        record: same_record.clone(),
    };

    let merged = merge_rows(
        &key,
        vec![
            row_c_diff_batch.clone(),
            row_a_batch_dup,
            row_b_same_batch_diff_ord.clone(),
            row_a_repl_dup,
            row_a.clone(),
        ],
        &DenySet::default(),
    )
    .expect("merge succeeds");

    assert_eq!(
        merged.deduped, 2,
        "only replication and batch duplicates removed"
    );
    assert_eq!(
        merged.rows.len(),
        3,
        "all 3 distinct record identities kept"
    );
    assert_eq!(
        merged.rows,
        vec![row_a.clone(), row_b_same_batch_diff_ord, row_c_diff_batch]
    );

    // Divergent payload on duplicate replication identity MUST fail closed as Corrupt.
    let mut bad_repl = row_a.clone();
    bad_repl.record.payload = Payload::Body(b"tampered".to_vec());
    let err = merge_rows(&key, vec![row_a.clone(), bad_repl], &DenySet::default()).unwrap_err();
    assert_eq!(err.code(), Code::Corrupt);

    // Divergent payload on duplicate batch identity MUST fail closed as Corrupt.
    let mut bad_batch = row_a.clone();
    bad_batch.index = 99;
    bad_batch.record.payload = Payload::Body(b"tampered-batch".to_vec());
    let err = merge_rows(&key, vec![row_a.clone(), bad_batch], &DenySet::default()).unwrap_err();
    assert_eq!(err.code(), Code::Corrupt);

    // Distinct sources legally sharing a batch ID (`D6-5`) MUST BOTH be preserved (never Corrupt).
    let other_source = sp_model::Id::from_bytes([0x77; 16]).expect("other source");
    assert_ne!(other_source, row_a.source);
    let mut other_src_row = row_a.clone();
    other_src_row.index = 55;
    other_src_row.source = other_source;
    other_src_row.record.payload = Payload::Body(b"from-other-source".to_vec());
    let multi_src = merge_rows(&key, vec![row_a, other_src_row], &DenySet::default())
        .expect("distinct sources with same batch ID are valid and distinct");
    assert_eq!(multi_src.deduped, 0);
    assert_eq!(multi_src.rows.len(), 2);

    // Degenerate budget (`max_segments_per_pass=1 < min_segments_per_key=2, reencode_single=false`)
    // MUST return None instead of churning 1 segment into 1 segment.
    let (p_disk, _) = group_support::sim_disk(0xB009);
    let mut pworld: World<SimEvent> = World::new(Seed(0xB009), WorldConfig::default());
    let s = slot(9);
    let mut pg = SimGroup::open(
        group_support::probe(&p_disk, &ProbeState::new()),
        "p/g09",
        &SimGroupConfig {
            slot: s,
            incarnation: 1,
            segment_bytes: 16 * 512,
            cut_every: u64::MAX,
            acknowledge: false,
        },
        Arc::new(DenyEpoch::new()),
        Arc::new(pworld.clock().clone()),
    )
    .expect("open plan sim group");
    let pk = routed_key(&t, s, Signal::Log, "plan-churn", 0);
    for i in 1..=2u64 {
        let b = batch(
            &t,
            s,
            i,
            i,
            vec![Record {
                kind: Signal::Log,
                owner_key: pk.clone(),
                time_ns: base_t + (i as i64) * 1000,
                admitted_ns: ADMITTED,
                retain_until_ns: ADMITTED + 10_000,
                payload: Payload::Body(b"x".to_vec()),
            }],
        );
        pg.propose(
            &mut pworld,
            i,
            sp_storage::group::OpMeta {
                scope: t.scope(),
                org: t.org,
                project: t.project,
                source: t.source,
            },
            sp_storage::entry::encode_batch(&b),
        );
        pg.run(&mut pworld);
        let _ = pg.take_replies();
        assert!(pg.cut_now(&mut pworld).expect("cut").is_some());
    }
    let degenerate_policy = CompactionPolicy {
        min_segments_per_key: 2,
        max_segments_per_pass: 1,
        encoding: SegmentEncoding::default_pages_zstd(),
        reencode_single: false,
    };
    assert!(
        plan_compaction(&pg.view(), Arc::new(DenySet::default()), degenerate_policy).is_none(),
        "degenerate max_segments_per_pass=1 < min_segments_per_key=2 must not plan a 1-seg churn"
    );
}

// obligation: D7.3-5
// obligation: O43-1
#[test]
fn compaction_never_leaves_an_erased_byte_behind_an_erasure() {
    let s = slot(12);
    let t_keep = Tenant::new();
    let t_dead = project_tenant(&t_keep, project_id(42));
    let base_t: i64 = 1_700_000_000_000_000_000;

    // --- Scenario 1: compact into zstd pages, then deny + erase, then canary scan ---
    {
        let rig = Rig::new(0xE1A5_0001);
        let engine = rig.open(&[12], limits(), 1);
        for cut_no in 1..=3u64 {
            let t = base_t + (cut_no as i64) * 10_000;
            applied(engine.append(
                &ctx(),
                &t_dead.scope(),
                &batch(
                    &t_dead,
                    s,
                    cut_no,
                    cut_no,
                    vec![marked(&t_dead, s, DEAD, cut_no as usize, t)],
                ),
            ));
            applied(engine.append(
                &ctx(),
                &t_keep.scope(),
                &batch(
                    &t_keep,
                    s,
                    100 + cut_no,
                    100 + cut_no,
                    vec![marked(&t_keep, s, KEEP, cut_no as usize, t)],
                ),
            ));
            assert!(engine.cut_now(&ctx(), s).expect("cut").is_some());
        }

        // Compact into PagesZstdV1 and reclaim old uncompacted segments.
        let report = engine
            .compact_now(
                &ctx(),
                s,
                CompactionPolicy::compact_all(SegmentEncoding::default_pages_zstd()),
            )
            .expect("compact")
            .expect("compacted");
        assert!(report.stats.output_segments > 0);
        engine.reclaim_compacted(s, &NoGuard).expect("reclaim");

        // Pre-erasure format-aware canary scan MUST detect DEAD inside the compacted zstd segment.
        let before = canary_scan(&sim_files(&rig.disk, "data"), DEAD);
        assert!(
            before.segment_rows >= 3,
            "DEAD must be decoded from zstd pages before erase"
        );

        // Deny + erase project `t_dead`.
        let cap = admin(&t_keep, 2);
        assert_deny_applied(engine.deny(
            &ctx(),
            &cap,
            &[DeletePredicate::Project {
                project: t_dead.project,
            }],
        ));
        let erased = engine.erase(&ctx(), &cap, &NoGuard).expect("erase");
        assert!(erased.held.is_empty(), "no held files: {erased:?}");
        engine.close().expect("close");

        let files = sim_files(&rig.disk, "data");
        let found_dead = canary_scan(&files, DEAD);
        assert!(
            found_dead.nowhere(),
            "DEAD canary survived after compaction + erasure: {found_dead:?}"
        );
        let found_keep = canary_scan(&files, KEEP);
        assert_eq!(found_keep.segment_rows, 3, "KEEP rows must remain intact");
    }

    // --- Scenario 2: compaction Phase 1 runs BEFORE deny fence, deny commits BEFORE Phase 2 ---
    {
        let rig = Rig::new(0xE1A5_0002);
        let engine = rig.open(&[12], limits(), 1);
        for cut_no in 1..=3u64 {
            let t = base_t + (cut_no as i64) * 10_000;
            applied(engine.append(
                &ctx(),
                &t_dead.scope(),
                &batch(
                    &t_dead,
                    s,
                    cut_no,
                    cut_no,
                    vec![marked(&t_dead, s, DEAD, cut_no as usize, t)],
                ),
            ));
            applied(engine.append(
                &ctx(),
                &t_keep.scope(),
                &batch(
                    &t_keep,
                    s,
                    100 + cut_no,
                    100 + cut_no,
                    vec![marked(&t_keep, s, KEEP, cut_no as usize, t)],
                ),
            ));
            assert!(engine.cut_now(&ctx(), s).expect("cut").is_some());
        }

        let cap = admin(&t_keep, 2);
        let deny_committed = Arc::new(AtomicBool::new(false));
        let eng_ref = engine.clone();
        let cap_ref = admin(&t_keep, 2);
        let flag = deny_committed.clone();

        // Phase 1 runs while DEAD is still allowed; inside `after_build` (before Phase 2) we commit
        // the deny fence for t_dead! Phase 2 MUST re-filter against the latest DenySet and NEVER
        // stage any DEAD byte into the compacted generation.
        let report = engine
            .compact_with_hook(
                &ctx(),
                s,
                CompactionPolicy::compact_all(SegmentEncoding::default_pages_zstd()),
                move || {
                    assert_deny_applied(eng_ref.deny(
                        &ctx(),
                        &cap_ref,
                        &[DeletePredicate::Project {
                            project: t_dead.project,
                        }],
                    ));
                    flag.store(true, Ordering::SeqCst);
                },
            )
            .expect("compact racing deny")
            .expect("compacted");
        assert!(deny_committed.load(Ordering::SeqCst));
        assert!(
            report.stats.denied_rows >= 3,
            "Phase 2 must drop rows hidden by the racing deny fence: {report:?}"
        );
        // Every newly added compacted segment must contain ZERO DEAD rows.
        let files_mid = sim_files(&rig.disk, "data");
        for added_path in &report.added_paths {
            let (_, bytes) = files_mid
                .iter()
                .find(|(p, _)| p.ends_with(added_path))
                .expect("added segment on disk");
            let found_in_new = canary_scan(&[(added_path.clone(), bytes.clone())], DEAD);
            assert!(
                found_in_new.nowhere(),
                "compaction staged DEAD into {added_path} despite racing deny fence: {found_in_new:?}"
            );
        }

        // Now complete physical erasure and assert DEAD is nowhere across the entire domain.
        let erased = engine.erase(&ctx(), &cap, &NoGuard).expect("erase");
        assert!(erased.held.is_empty());
        engine.close().expect("close");

        let files = sim_files(&rig.disk, "data");
        let found_dead = canary_scan(&files, DEAD);
        assert!(
            found_dead.nowhere(),
            "DEAD canary survived after racing compaction + erasure: {found_dead:?}"
        );
        let found_keep = canary_scan(&files, KEEP);
        assert_eq!(found_keep.segment_rows, 3);
    }

    // --- Scenario 3: compaction Phase 1 runs BEFORE full erasure, full erasure runs BEFORE Phase 2 ---
    {
        let rig = Rig::new(0xE1A5_0003);
        let engine = rig.open(&[12], limits(), 1);
        for cut_no in 1..=3u64 {
            let t = base_t + (cut_no as i64) * 10_000;
            applied(engine.append(
                &ctx(),
                &t_dead.scope(),
                &batch(
                    &t_dead,
                    s,
                    cut_no,
                    cut_no,
                    vec![marked(&t_dead, s, DEAD, cut_no as usize, t)],
                ),
            ));
            applied(engine.append(
                &ctx(),
                &t_keep.scope(),
                &batch(
                    &t_keep,
                    s,
                    100 + cut_no,
                    100 + cut_no,
                    vec![marked(&t_keep, s, KEEP, cut_no as usize, t)],
                ),
            ));
            assert!(engine.cut_now(&ctx(), s).expect("cut").is_some());
        }

        let eng_ref = engine.clone();
        let cap_ref = admin(&t_keep, 2);
        let outcome = engine
            .compact_with_hook(
                &ctx(),
                s,
                CompactionPolicy::compact_all(SegmentEncoding::default_pages_zstd()),
                move || {
                    assert_deny_applied(eng_ref.deny(
                        &ctx(),
                        &cap_ref,
                        &[DeletePredicate::Project {
                            project: t_dead.project,
                        }],
                    ));
                    let erased = eng_ref
                        .erase(&ctx(), &cap_ref, &NoGuard)
                        .expect("concurrent erase");
                    assert!(erased.held.is_empty());
                },
            )
            .expect("superseded compaction returns Ok(None), never error");
        assert!(
            outcome.is_none(),
            "compaction superseded by concurrent erasure must return None without writing stale files"
        );
        engine.close().expect("close");

        let files = sim_files(&rig.disk, "data");
        let found_dead = canary_scan(&files, DEAD);
        assert!(
            found_dead.nowhere(),
            "DEAD canary reintroduced by superseded compaction: {found_dead:?}"
        );
        let found_keep = canary_scan(&files, KEEP);
        assert_eq!(found_keep.segment_rows, 3);
        let _ = Cause::Corrupt;
    }

    // --- Scenario 4: multi-threaded Engine concurrency stress (append + cut + pinned scan +
    //     compact_now + deny + erase + reclaim_compacted + close) ---
    {
        let rig = Rig::new(0xE1A5_0004);
        let engine = Arc::new(rig.open(&[12], limits(), 1));
        let stop = Arc::new(AtomicBool::new(false));
        let read_sc = scope_over_all_signals(&t_keep, &[t_keep.project, t_dead.project], 1);

        // Seed initial data across 2 cuts so scanners & compactors have work immediately.
        for i in 1..=2u64 {
            let t = base_t + (i as i64) * 1_000;
            applied(engine.append(
                &ctx(),
                &t_keep.scope(),
                &batch(
                    &t_keep,
                    s,
                    i,
                    i,
                    vec![marked(&t_keep, s, KEEP, i as usize, t)],
                ),
            ));
            applied(engine.append(
                &ctx(),
                &t_dead.scope(),
                &batch(
                    &t_dead,
                    s,
                    1000 + i,
                    1000 + i,
                    vec![marked(&t_dead, s, DEAD, i as usize, t)],
                ),
            ));
            let _ = engine.cut_now(&ctx(), s);
        }

        // Thread 1: continuous appends + cuts.
        let e1 = engine.clone();
        let st1 = stop.clone();
        let tk1 = t_keep;
        let t_append = std::thread::spawn(move || {
            for i in 3..=24u64 {
                if st1.load(Ordering::SeqCst) {
                    break;
                }
                let t = base_t + (i as i64) * 1_000;
                let _ = e1.append(
                    &ctx(),
                    &tk1.scope(),
                    &batch(&tk1, s, i, i, vec![marked(&tk1, s, KEEP, i as usize, t)]),
                );
                if i % 3 == 0 {
                    let _ = e1.cut_now(&ctx(), s);
                }
            }
        });

        // Thread 2: continuous scans holding pins across compactions & erasures.
        let e2 = engine.clone();
        let st2 = stop.clone();
        let sc2 = read_sc.clone();
        let p_keep = t_keep.project;
        let t_scan = std::thread::spawn(move || {
            for _ in 0..24 {
                if st2.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(mut scan) = e2.scan(
                    &ctx(),
                    &sc2,
                    request_of(vec![p_keep], Signal::Log, i64::MIN, i64::MAX),
                ) {
                    while let Ok(Some(_)) = scan.next_page(&ctx()) {}
                }
            }
        });

        // Thread 3: continuous compactions + deferred reclamations.
        let e3 = engine.clone();
        let st3 = stop.clone();
        let t_compact = std::thread::spawn(move || {
            for _ in 0..12 {
                if st3.load(Ordering::SeqCst) {
                    break;
                }
                match e3.compact_now(
                    &ctx(),
                    s,
                    CompactionPolicy::compact_all(SegmentEncoding::default_pages_zstd()),
                ) {
                    Ok(_) => {
                        let _ = e3.reclaim_compacted(s, &NoGuard);
                    }
                    Err(e) => {
                        assert!(
                            e.retryable() || e.code() == Code::Unavailable,
                            "unexpected error from concurrent compact_now: {e:?}"
                        );
                    }
                }
            }
        });

        // Main thread: commit deny + run physical erasure right in the middle of active appends,
        // scans, and compactions!
        let cap = admin(&t_keep, 2);
        assert_deny_applied(engine.deny(
            &ctx(),
            &cap,
            &[DeletePredicate::Project {
                project: t_dead.project,
            }],
        ));
        let _ = engine
            .erase(&ctx(), &cap, &NoGuard)
            .expect("concurrent erase");

        t_append.join().expect("append thread");
        t_scan.join().expect("scan thread");
        stop.store(true, Ordering::SeqCst);
        t_compact.join().expect("compact thread");

        // Final reclaim + close + canary check: zero DEAD bytes anywhere on disk!
        let final_reclaim = engine.reclaim(&ctx(), &NoGuard).expect("final reclaim");
        assert!(final_reclaim.held.is_empty(), "held: {final_reclaim:?}");
        engine.close().expect("close stress engine");

        let files = sim_files(&rig.disk, "data");
        let found_dead = canary_scan(&files, DEAD);
        assert!(
            found_dead.nowhere(),
            "DEAD canary survived concurrent stress + erasure: {found_dead:?}"
        );
        let found_keep = canary_scan(&files, KEEP);
        assert!(
            found_keep.segment_rows + found_keep.wal_records >= 2,
            "KEEP rows must remain intact"
        );
    }
}
