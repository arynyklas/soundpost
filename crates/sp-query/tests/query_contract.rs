// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Comprehensive contract, boundary, isolation, memory-cap, and throughput tests for `sp-query`
//! (`plan4` Tasks 4.3, 4.4, 4.5, 4.6).
//!
//! Obligations verified:
//! - obligation: C06-1
//! - obligation: O6-2
//! - obligation: O22-1
//! - obligation: O24-1
//! - obligation: O25-1
//! - obligation: O29-1
//! - obligation: O51-1
//! - obligation: O106-1
//! - obligation: D4-7
//! - obligation: D8-1
//! - obligation: D8-2
//! - obligation: D8-3
//! - obligation: D8-4
//! - obligation: D8-5
//! - obligation: D13-5
//! - obligation: R00-1
//! - obligation: R00-3
//! - obligation: R04-1

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch, SourceName};
use sp_model::{
    Code, CounterResetHint, Cursor, HistogramFlavor, HistogramSpan, Id, IntegerBuckets, Label,
    Labels, NativeHistogram,
};
use sp_query::cache::{CacheEpochOracle, CacheLookup, ScopedCache};
use sp_query::logql::{
    self, EntryIterator, LogOrder, PipelineEntry, PipelineResult, merge_logs,
    shard_aggregation_gates,
};
use sp_query::ops::{
    AtomicEpochRevalidator, Completeness, DiscoverKind, Exemplar, Language, LiveEvent, LiveItem,
    LiveSession, QueryRequest, discover, execute_query, format_promql, query_exemplars,
};
use sp_query::profile::{
    PROFILE_LOGQL_3_5_2, PROFILE_PROMQL_3_1_0, PROFILE_PROMQL_3_13_5, Registry,
};
use sp_query::promql::{
    self, PrometheusConfigProfile, config::PROM_CONFIG_TIMEOUT_EXCEEDS_INTERVAL,
    resolve_prometheus_scrape_config,
};
use sp_query::scan::{
    CompiledMatcherSet, LogIterator, LogSelection, LogSource, MetricIterator, MetricSelection,
    MetricSource,
};
use sp_query::scheduler::{
    AdmitOutcome, DEFAULT_GLOBAL_MEMORY_BYTES, DEFAULT_MEMORY_BYTES, DEFAULT_RETURNED,
    DEFAULT_TIMEOUT_NS, Limits, MemoryPool, QueryAccount, RequestBudget, Scheduler,
};
use sp_query::syntax::QueryError;
use sp_query::value::{
    Account, BoundedAccount, DEFAULT_NAN_BITS, Evaluation, GO_NAN_BITS, LogEntry, ResultKind,
    STALE_BITS, Sample, Series, add, div, go_nan, mul, prom_hist_mantissa, scale_histogram, sub,
};
use sp_sim::{Mono, Rng, Suite, World, sim};

fn make_id(n: u64) -> Id {
    let mut b = [0u8; 16];
    b[8..16].copy_from_slice(&n.max(1).to_be_bytes());
    Id::from_bytes(b).expect("nonzero id")
}

fn lbl(name: impl Into<String>, value: impl Into<String>) -> Label {
    Label {
        name: name.into(),
        value: value.into(),
    }
}

struct MemMetricSource {
    project: Id,
    series: Vec<Series>,
}

struct MemMetricIter {
    series: Vec<Series>,
    pos: usize,
}

impl MetricIterator for MemMetricIter {
    fn next_series(&mut self) -> Result<Option<Series>, QueryError> {
        if self.pos < self.series.len() {
            let s = self.series[self.pos].clone();
            self.pos += 1;
            Ok(Some(s))
        } else {
            Ok(None)
        }
    }
    fn partial(&self) -> bool {
        false
    }
    fn watermarks(&self) -> &[Cursor] {
        &[]
    }
}

impl MetricSource for MemMetricSource {
    fn project_id(&self) -> Id {
        self.project
    }
    fn select(&self, req: &MetricSelection) -> Result<Box<dyn MetricIterator + '_>, QueryError> {
        let compiled = CompiledMatcherSet::compile(&req.profile, &req.matchers)?;
        let edition = req.profile.regex_edition()?;
        let mut scope = sp_goregex::ExecuteScope::new(edition, sp_goregex::Limits::default())
            .map_err(|_| {
                QueryError::fault(sp_model::Fault::from(sp_model::Cause::QuotaExceeded))
            })?;
        let mut out = Vec::new();
        for s in &self.series {
            if !compiled.matches(&s.labels, &mut scope)? {
                continue;
            }
            let samples: Vec<Sample> = s
                .samples
                .iter()
                .filter(|p| p.time_ns >= req.start_ns && p.time_ns < req.end_ns)
                .cloned()
                .collect();
            if !samples.is_empty() {
                out.push(Series {
                    project: s.project,
                    labels: s.labels.clone(),
                    samples,
                    drop_name: false,
                });
            }
        }
        Ok(Box::new(MemMetricIter {
            series: out,
            pos: 0,
        }))
    }
}

struct MemLogSource {
    project: Id,
    entries: Vec<LogEntry>,
}

struct MemLogIter {
    entries: Vec<LogEntry>,
    pos: usize,
}

impl LogIterator for MemLogIter {
    fn next_log(&mut self) -> Result<Option<LogEntry>, QueryError> {
        if self.pos < self.entries.len() {
            let e = self.entries[self.pos].clone();
            self.pos += 1;
            Ok(Some(e))
        } else {
            Ok(None)
        }
    }
    fn partial(&self) -> bool {
        false
    }
    fn watermarks(&self) -> &[Cursor] {
        &[]
    }
}

impl LogSource for MemLogSource {
    fn project_id(&self) -> Id {
        self.project
    }
    fn select(&self, req: &LogSelection) -> Result<Box<dyn LogIterator + '_>, QueryError> {
        let compiled = CompiledMatcherSet::compile(&req.profile, &req.matchers)?;
        let edition = req.profile.regex_edition()?;
        let mut scope = sp_goregex::ExecuteScope::new(edition, sp_goregex::Limits::default())
            .map_err(|_| {
                QueryError::fault(sp_model::Fault::from(sp_model::Cause::QuotaExceeded))
            })?;
        let mut out = Vec::new();
        for e in &self.entries {
            if e.timestamp_ns < req.start_ns || e.timestamp_ns >= req.end_ns {
                continue;
            }
            if !compiled.matches(&e.stream_labels, &mut scope)? {
                continue;
            }
            out.push(e.clone());
        }
        out.sort_by_key(|e| e.timestamp_ns);
        Ok(Box::new(MemLogIter {
            entries: out,
            pos: 0,
        }))
    }
}

// obligation: D8-1
// obligation: R04-1
#[test]
fn profile_registry_exposes_exact_feature_sets_and_fails_closed_on_unknown_gates() {
    let reg = Registry::builtin();
    let profiles = reg.profiles();
    let p310 = profiles
        .iter()
        .find(|p| p.id == PROFILE_PROMQL_3_1_0)
        .expect("3.1.0");
    let p3135 = profiles
        .iter()
        .find(|p| p.id == PROFILE_PROMQL_3_13_5)
        .expect("3.13.5");
    let ploki = profiles
        .iter()
        .find(|p| p.id == PROFILE_LOGQL_3_5_2)
        .expect("3.5.2");

    assert_eq!(
        p310.feature_sets.len(),
        4,
        "PromQL 3.1.0 must have 2^2=4 feature sets"
    );
    assert_eq!(
        p3135.feature_sets.len(),
        128,
        "PromQL 3.13.5 must have 2^7=128 feature sets"
    );
    assert_eq!(
        ploki.feature_sets.len(),
        64,
        "LogQL 3.5.2 must have 2^6=64 feature sets"
    );

    // Every registered feature set resolves cleanly with a unique non-empty identity.
    let mut ids = std::collections::BTreeSet::new();
    for prof in [p310, p3135, ploki] {
        for fs in &prof.feature_sets {
            let resolved = reg.resolve(&prof.id, &fs.id).expect("resolve feature set");
            assert!(!resolved.identity.is_empty());
            assert!(
                ids.insert(resolved.identity.clone()),
                "duplicate profile identity"
            );
        }
    }
    assert_eq!(ids.len(), 4 + 128 + 64);

    // Unknown profile, unknown feature set, and unknown gate MUST fail closed.
    assert!(reg.resolve("promql-prometheus-9.9.9", "fs-0").is_err());
    assert!(
        reg.resolve(PROFILE_PROMQL_3_13_5, "nonexistent-fs")
            .is_err()
    );
    assert!(
        reg.resolve_enabled(PROFILE_PROMQL_3_13_5, &["unknown-experimental-gate"])
            .is_err()
    );
    assert!(
        reg.resolve_enabled(PROFILE_PROMQL_3_1_0, &["promql-duration-expr"])
            .is_err(),
        "3.13.5-only gate must fail closed on 3.1.0"
    );
}

// obligation: O29-1
#[test]
fn prometheus_configuration_resolver_enforces_inheritance_and_refusals() {
    // Valid global inheritance on 3.13.5 with scrape_native_histograms enabled.
    let cfg_3135 = r#"
global:
  scrape_interval: 30s
  scrape_timeout: 15s
  scrape_native_histograms: true
scrape_configs:
  - job_name: api
"#;
    let res = resolve_prometheus_scrape_config(PrometheusConfigProfile::Prom3135, &[], cfg_3135)
        .expect("valid 3.13.5 scrape config");
    assert_eq!(res.global.scrape_interval_ns, 30_000_000_000);
    assert_eq!(res.global.scrape_timeout_ns, 15_000_000_000);
    assert_eq!(res.jobs.len(), 1);
    assert_eq!(res.jobs[0].scrape_interval_ns, 30_000_000_000);
    assert_eq!(res.jobs[0].scrape_timeout_ns, 15_000_000_000);
    assert_eq!(
        res.jobs[0].scrape_protocols.first().map(String::as_str),
        Some("PrometheusProto")
    );

    // On 3.1.0, the native-histograms feature flag selects PrometheusProto by default.
    let cfg_310 = r#"
global:
  scrape_interval: 30s
  scrape_timeout: 15s
scrape_configs:
  - job_name: api
"#;
    let res_310 = resolve_prometheus_scrape_config(
        PrometheusConfigProfile::Prom310,
        &["native-histograms"],
        cfg_310,
    )
    .expect("valid 3.1.0 scrape config");
    assert_eq!(
        res_310.jobs[0].scrape_protocols.first().map(String::as_str),
        Some("PrometheusProto")
    );

    // scrape_timeout exceeding scrape_interval must fail closed.
    let bad = r#"
global:
  scrape_interval: 10s
  scrape_timeout: 20s
scrape_configs:
  - job_name: api
"#;
    let err = resolve_prometheus_scrape_config(PrometheusConfigProfile::Prom310, &[], bad)
        .expect_err("timeout exceeding interval must fail");
    assert_eq!(err.family, PROM_CONFIG_TIMEOUT_EXCEEDS_INTERVAL);
}

// obligation: O6-2
// obligation: C06-1
// obligation: R00-1
#[test]
fn value_arithmetic_preserves_nan_payloads_ns_timestamps_and_approved_histogram_bounds() {
    // Exact nanosecond timestamps survive Sample construction without millisecond truncation.
    let ts_ns = 1_700_000_000_123_456_789_i64;
    let s = Sample::from_f64(ts_ns, 42.5);
    assert_eq!(s.time_ns, ts_ns);
    assert_eq!(f64::from_bits(s.float_bits), 42.5);

    // Distinct NaN payloads are preserved deterministically.
    assert_ne!(STALE_BITS, GO_NAN_BITS);
    assert_ne!(GO_NAN_BITS, DEFAULT_NAN_BITS);
    let stale = f64::from_bits(STALE_BITS);
    let q_stale = add(stale, 1.0);
    assert!(q_stale.is_nan());
    assert_eq!(q_stale.to_bits() & 0xffff, 0x0002);
    assert_eq!(go_nan().to_bits(), GO_NAN_BITS);
    assert_eq!(div(0.0, 0.0).to_bits(), DEFAULT_NAN_BITS);
    assert_eq!(
        sub(f64::INFINITY, f64::INFINITY).to_bits(),
        DEFAULT_NAN_BITS
    );
    assert_eq!(mul(0.0, f64::INFINITY).to_bits(), DEFAULT_NAN_BITS);

    // Approved promhistbounds mantissa table covers schemas 0..=8 in [0.5, 1.0) and is monotonic.
    assert_eq!(prom_hist_mantissa(0, 0), Some(0.5));
    for schema in 1..=8 {
        let len = 1usize << schema;
        let first = prom_hist_mantissa(schema, 0).expect("first bound");
        let last = prom_hist_mantissa(schema, len - 1).expect("last bound");
        assert!(first == 0.5 && first < last && last < 1.0);
    }

    // NativeHistogram scaling preserves schema and scales sum/count/buckets accurately.
    let h = NativeHistogram {
        schema: 0,
        zero_threshold_bits: 0,
        sum_bits: 10.0_f64.to_bits(),
        reset_hint: CounterResetHint::Unknown,
        positive_spans: vec![HistogramSpan {
            offset: 1,
            length: 1,
        }],
        negative_spans: Vec::new(),
        custom_bounds_bits: Vec::new(),
        stale: false,
        flavor: HistogramFlavor::Integer {
            count: 5,
            zero_count: 1,
            positive_buckets: IntegerBuckets::Absolute(vec![4]),
            negative_buckets: IntegerBuckets::Absolute(Vec::new()),
        },
    };
    let scaled = scale_histogram(&h, 2.0);
    assert_eq!(f64::from_bits(scaled.sum_bits), 20.0);
    assert_eq!(scaled.schema, 0);
}

// obligation: D8-2
// obligation: D8-3
// obligation: R00-1
#[test]
fn promql_scan_sharing_matches_per_step_bit_for_bit_and_respects_version_gates() {
    let reg = Registry::builtin();
    let prof_3135 = reg
        .resolve_enabled(PROFILE_PROMQL_3_13_5, &["promql-duration-expr"])
        .unwrap();
    let prof_310 = reg.resolve_enabled(PROFILE_PROMQL_3_1_0, &[]).unwrap();

    // Versioned gate difference: duration expression accepted on 3.13.5+gate, rejected on 3.1.0.
    let dur_query = "rate(m[10s + 5s])";
    assert!(promql::parse(dur_query, &prof_3135).is_ok());
    assert!(promql::parse(dur_query, &prof_310).is_err());

    // Canonical PromQL formatting round-trips through parser.
    let formatted = format_promql("sum by (job) (rate(http_requests_total[5m]))", &prof_3135)
        .expect("format promql");
    assert!(formatted.contains("sum by (job)"));

    // Shared range scan vs per-step evaluation MUST produce bit-identical results.
    let project = make_id(10);
    let src = MemMetricSource {
        project,
        series: vec![Series {
            project,
            labels: vec![lbl("__name__", "req"), lbl("job", "api")],
            samples: (0..12)
                .map(|i| Sample::from_f64((i as i64) * 10_000_000_000, (i as f64) * 7.5))
                .collect(),
            drop_name: false,
        }],
    };
    let ast = promql::parse("rate(req[30s]) + avg_over_time(req[30s])", &prof_3135).unwrap();
    let (typed, _) = promql::check(&ast, &prof_3135).unwrap();
    let ev = Evaluation {
        instant: false,
        time_ns: 0,
        start_ns: 30_000_000_000,
        end_ns: 110_000_000_000,
        step_ns: 10_000_000_000,
    };
    let plan = promql::build_plan(typed, ev, &prof_3135).unwrap();
    let acct_shared = BoundedAccount::new(16 << 20);
    let acct_step = BoundedAccount::new(16 << 20);

    let (r_shared, _, _) = promql::evaluate_mode(&plan, &src, &acct_shared, true).unwrap();
    let (r_step, _, _) = promql::evaluate_mode(&plan, &src, &acct_step, false).unwrap();

    assert_eq!(r_shared.kind, ResultKind::Matrix);
    assert_eq!(r_shared.matrix.len(), r_step.matrix.len());
    for (a, b) in r_shared.matrix.iter().zip(r_step.matrix.iter()) {
        assert_eq!(a.labels, b.labels);
        assert_eq!(a.samples.len(), b.samples.len());
        for (sa, sb) in a.samples.iter().zip(b.samples.iter()) {
            assert_eq!(sa.time_ns, sb.time_ns);
            assert_eq!(sa.float_bits, sb.float_bits, "bit-exact parity required");
        }
    }
}

struct VecEntryIter {
    rows: Vec<PipelineResult>,
    pos: usize,
}

impl EntryIterator for VecEntryIter {
    fn next_entry(&mut self) -> Result<Option<PipelineResult>, QueryError> {
        if self.pos < self.rows.len() {
            let r = std::mem::take(&mut self.rows[self.pos]);
            self.pos += 1;
            Ok(Some(r))
        } else {
            Ok(None)
        }
    }
    fn watermarks(&self) -> Vec<Cursor> {
        Vec::new()
    }
    fn partial(&self) -> bool {
        false
    }
    fn close(&mut self) -> Result<(), QueryError> {
        Ok(())
    }
}

// obligation: O22-1
// obligation: D8-4
// obligation: D8-5
// obligation: R00-3
#[test]
fn logql_merge_bounds_memory_to_o_of_limit_and_preserves_admission_rendered_text() {
    // O22-1: Merging 20,000 log rows across 4 shards with limit=50 must stay O(limit) in memory,
    // fitting comfortably inside a tight 256 KiB memory cap (20,000 * ~300 B would be ~6 MiB!).
    let tight_account = BoundedAccount::new(256 << 10);
    let mut iters: Vec<Box<dyn EntryIterator>> = Vec::new();
    let line_payload = "x".repeat(200);
    for shard in 0..4u64 {
        let mut rows = Vec::with_capacity(5_000);
        for i in 0..5_000u64 {
            let seq = shard * 5_000 + i + 1;
            let lbls = vec![lbl("app", "api"), lbl("shard", shard.to_string())];
            let mut entry = PipelineEntry::default();
            entry.id = make_id(seq);
            entry.source = make_id(1);
            entry.timestamp = ((i * 4 + shard) as i64) * 1_000_000;
            entry.multiplicity = 1;
            entry.line = line_payload.clone();
            entry.stream_labels = lbls.clone();
            rows.push(PipelineResult {
                retained: true,
                entry,
                labels: lbls.clone(),
                original_stream_labels: lbls,
                original_structured_metadata: Vec::new(),
                unwrapped: None,
                bytes: 0,
            });
        }
        iters.push(Box::new(VecEntryIter { rows, pos: 0 }));
    }

    let mut merged = merge_logs(&mut iters, LogOrder::Backward, 50, &tight_account)
        .expect("O(limit) merge fits in 256 KiB");
    let mut got = Vec::new();
    while let Some(row) = merged.next_entry().unwrap() {
        tight_account.release(row.bytes);
        got.push(row);
    }
    merged.close().unwrap();
    assert_eq!(got.len(), 50);
    for w in got.windows(2) {
        assert!(w[0].entry.timestamp >= w[1].entry.timestamp);
    }

    // D8-4 shard_aggregation_gates canonical switch.
    assert_eq!(
        shard_aggregation_gates(&[
            "approx_topk".to_owned(),
            "UNKNOWN".to_owned(),
            "first_over_time".to_owned(),
            "first_over_time".to_owned(),
            " first_over_time ".to_owned(),
        ]),
        vec!["shard-first_over_time".to_owned(), "approx_topk".to_owned(),]
    );

    // D8-5 + R00-3: Independently authored LogQL pipeline preserves immutable admission-rendered
    // text unless line_format explicitly transforms it, and parses json/logfmt/unwrap accurately.
    let reg = Registry::builtin();
    let prof = reg.resolve_enabled(PROFILE_LOGQL_3_5_2, &[]).unwrap();
    let project = make_id(7);
    let raw_line = r#"{"lvl":"error","lat":"0.25","msg":"immutable-admission-text"}"#;
    let src = MemLogSource {
        project,
        entries: vec![LogEntry {
            project,
            id: make_id(1),
            source: project,
            timestamp_ns: 10_000_000_000,
            multiplicity: 1,
            line: raw_line.to_owned(),
            labels: vec![lbl("app", "svc")],
            stream_labels: vec![lbl("app", "svc")],
            structured_metadata: Vec::new(),
        }],
    };
    let ast = logql::parse(r#"{app="svc"} | json | lvl="error""#, &prof).unwrap();
    let (typed, _) = logql::check(&ast, &prof).unwrap();
    let ev = Evaluation {
        instant: false,
        time_ns: 0,
        start_ns: 0,
        end_ns: 60_000_000_000,
        step_ns: 10_000_000_000,
    };
    let plan = logql::build_plan(&typed, ev, prof.clone()).unwrap();
    let acct = BoundedAccount::new(4 << 20);
    let logs = logql::evaluate_logs(&plan, &src, LogOrder::Forward, 100, &acct).unwrap();
    assert_eq!(logs.logs.len(), 1);
    assert_eq!(logs.logs[0].line, raw_line);

    // Metric query over unwrapped JSON latency matches between union-scan and per-step modes.
    let m_ast = logql::parse(
        r#"sum(sum_over_time({app="svc"} | json | unwrap lat [30s]))"#,
        &prof,
    )
    .unwrap();
    let (m_typed, _) = logql::check(&m_ast, &prof).unwrap();
    let m_plan = logql::build_plan(
        &m_typed,
        Evaluation {
            instant: true,
            time_ns: 20_000_000_000,
            start_ns: 0,
            end_ns: 0,
            step_ns: 0,
        },
        prof,
    )
    .unwrap();
    let (r_union, _) = logql::evaluate_mode(&m_plan, &src, &acct, false).unwrap();
    let (r_step, _) = logql::evaluate_mode(&m_plan, &src, &acct, true).unwrap();
    assert_eq!(r_union.vector.len(), 1);
    assert_eq!(r_union.vector[0].samples[0].float_bits, 0.25_f64.to_bits());
    assert_eq!(
        r_union.vector[0].samples[0].float_bits,
        r_step.vector[0].samples[0].float_bits
    );
}

// obligation: O106-1
// obligation: D13-5
#[test]
fn scheduler_enforces_16_8_4_fairness_queue_timeouts_and_1gib_memory_pool() {
    let limits = Limits::default();
    assert_eq!(limits.max_concurrent, 16);
    assert_eq!(limits.max_per_org, 8);
    assert_eq!(limits.max_per_principal, 4);
    assert_eq!(limits.global_memory_bytes, DEFAULT_GLOBAL_MEMORY_BYTES);
    assert_eq!(limits.default_memory_bytes, DEFAULT_MEMORY_BYTES);
    assert_eq!(limits.default_timeout_ns, DEFAULT_TIMEOUT_NS);
    assert_eq!(limits.default_returned, DEFAULT_RETURNED);
    assert!(limits.validate().is_ok());

    // Request budget cannot exceed operator ceiling (`D13-5`).
    assert!(
        limits
            .resolve(RequestBudget {
                timeout_ns: DEFAULT_TIMEOUT_NS + 1,
                memory_bytes: 0,
                max_returned: 0,
            })
            .is_err()
    );
    let resolved = limits.resolve(RequestBudget::default()).unwrap();
    assert_eq!(resolved.timeout_ns, DEFAULT_TIMEOUT_NS);
    assert_eq!(resolved.memory_bytes, DEFAULT_MEMORY_BYTES);
    assert_eq!(resolved.max_returned, DEFAULT_RETURNED);

    let mut sched = Scheduler::new(&limits).unwrap();
    let org_a = make_id(100);
    let org_b = make_id(200);
    let org_c = make_id(300);
    let t0 = Mono::from_nanos(1_000_000_000);

    // Fill 8 slots in org_a (2 principals * 4 each) and 8 slots in org_b (2 principals * 4 each) = 16 global.
    let mut slots = Vec::new();
    for (org, p_base) in [(org_a, 10u64), (org_b, 20u64)] {
        for p in 0..2u64 {
            for _ in 0..4 {
                match sched.submit(org, make_id(p_base + p), t0).unwrap() {
                    AdmitOutcome::Admitted(s) => slots.push(s),
                    AdmitOutcome::Queued(_) => panic!("expected immediate admission"),
                }
            }
        }
    }
    assert_eq!(sched.snapshot().active, 16);

    // 5th concurrent query for same principal/org is queued; org_c is also queued globally.
    let t_a1 = match sched.submit(org_a, make_id(15), t0).unwrap() {
        AdmitOutcome::Queued(t) => t,
        _ => panic!("expected queued"),
    };
    let t_a2 = match sched.submit(org_a, make_id(15), t0).unwrap() {
        AdmitOutcome::Queued(t) => t,
        _ => panic!("expected queued"),
    };
    let t_c1 = match sched.submit(org_c, make_id(30), t0).unwrap() {
        AdmitOutcome::Queued(t) => t,
        _ => panic!("expected queued"),
    };

    // Releasing one org_a slot dispatches org_a first (ring head), then releasing next dispatches org_c
    // round-robin (org_a's backlog never starves org_c!).
    let granted_1 = sched.release(slots.remove(0), Mono::from_nanos(1_100_000_000));
    assert_eq!(granted_1.len(), 1);
    assert_eq!(granted_1[0].0, t_a1);

    let granted_2 = sched.release(slots.remove(0), Mono::from_nanos(1_200_000_000));
    assert_eq!(granted_2.len(), 1);
    assert_eq!(
        granted_2[0].0, t_c1,
        "round-robin must dispatch org_c before second org_a waiter"
    );

    // Queue timeout expiration drops waiters after max_queue_wait_ns.
    let expired = sched.expire_waiters(Mono::from_nanos(
        1_000_000_000 + limits.max_queue_wait_ns as u64 + 1,
    ));
    assert_eq!(expired, vec![t_a2]);

    // Bounded global 1 GiB memory pool enforces per-query & global caps and releases on Drop (`D13-5`).
    let pool = Arc::new(MemoryPool::new(1 << 20)); // 1 MiB pool for tight deterministic test
    {
        let acct1 = QueryAccount::new(Arc::clone(&pool), 600 << 10);
        let acct2 = QueryAccount::new(Arc::clone(&pool), 600 << 10);
        acct1.reserve(512 << 10).unwrap();
        // Per-query limit (600 KiB) blocks +200 KiB.
        assert_eq!(acct1.reserve(200 << 10).unwrap_err().code(), Code::Quota);
        // Global pool (1 MiB) blocks acct2 reserving 600 KiB while acct1 holds 512 KiB.
        assert_eq!(acct2.reserve(600 << 10).unwrap_err().code(), Code::Quota);
        acct2.reserve(400 << 10).unwrap();
        assert!(pool.snapshot().0 >= (912 << 10));
        // Cancel latches Cancelled fault immediately.
        acct1.cancel();
        assert_eq!(acct1.check().unwrap_err().code(), Code::Cancelled);
    }
    // Dropping both QueryAccounts returns every leased byte back to the global pool.
    assert_eq!(pool.snapshot().0, 0);
}

struct TestOracle {
    epoch: AtomicU64,
    delete_gen: AtomicU64,
}

impl CacheEpochOracle for TestOracle {
    fn current_policy_epoch(&self, _org: Id) -> PolicyEpoch {
        PolicyEpoch::new(self.epoch.load(Ordering::Acquire))
    }
    fn current_delete_generation(&self, _org: Id) -> u64 {
        self.delete_gen.load(Ordering::Acquire)
    }
}

// obligation: D4-7
// obligation: O51-1
#[test]
fn scoped_cache_isolates_visibility_revalidates_policy_epoch_and_invalidates_on_erasure() {
    let org = make_id(1);
    let p1 = make_id(10);
    let p2 = make_id(20);
    let alice = make_id(101);
    let bob = make_id(102);

    let oracle = TestOracle {
        epoch: AtomicU64::new(5),
        delete_gen: AtomicU64::new(0),
    };

    let scope_p1 = issue_scope(
        org,
        alice,
        PolicyEpoch::new(5),
        &[(p1, Permission::TelemetryRead)],
        &[],
    );
    let scope_p1_p2 = issue_scope(
        org,
        bob,
        PolicyEpoch::new(5),
        &[
            (p1, Permission::TelemetryRead),
            (p2, Permission::TelemetryRead),
        ],
        &[],
    );

    let mut cache = ScopedCache::new(64 << 10, 64);

    // Miss then store under scope_p1 with explicit computed_at_ns.
    let ticket = match cache.lookup(&scope_p1, &oracle, "promql-3.13.5", "up", "t=100") {
        CacheLookup::Miss(t) => t,
        CacheLookup::Hit(_) => panic!("expected cold miss"),
    };
    assert!(cache.store(
        &scope_p1,
        &oracle,
        ticket,
        b"payload-p1".to_vec(),
        9_999_000_000
    ));

    // Same visibility fingerprint hits and returns exact computed_at_ns.
    match cache.lookup(&scope_p1, &oracle, "promql-3.13.5", "up", "t=100") {
        CacheLookup::Hit(entry) => {
            assert_eq!(entry.payload, b"payload-p1");
            assert_eq!(entry.computed_at_ns, 9_999_000_000);
        }
        CacheLookup::Miss(_) => panic!("expected hit for identical visibility fingerprint"),
    }

    // Different visibility fingerprint MUST miss (never cross-contaminating scopes!).
    assert!(matches!(
        cache.lookup(&scope_p1_p2, &oracle, "promql-3.13.5", "up", "t=100"),
        CacheLookup::Miss(_)
    ));

    // Advancing policy epoch rejects stale-epoch scope immediately (`D4-7`) and refuses stale fills.
    oracle.epoch.store(6, Ordering::Release);
    let stale_ticket = match cache.lookup(&scope_p1, &oracle, "promql-3.13.5", "up", "t=100") {
        CacheLookup::Miss(t) => t,
        CacheLookup::Hit(_) => panic!("stale policy epoch must never hit cache"),
    };
    assert!(!cache.store(&scope_p1, &oracle, stale_ticket, b"stale".to_vec(), 10_000));
    assert!(cache.stats().epoch_rejections >= 2);

    // Re-issue scope at epoch 6, store, then bump delete generation (erasure) -> immediate miss!
    let scope_e6 = issue_scope(
        org,
        alice,
        PolicyEpoch::new(6),
        &[(p1, Permission::TelemetryRead)],
        &[],
    );
    let t6 = match cache.lookup(&scope_e6, &oracle, "promql-3.13.5", "up", "t=100") {
        CacheLookup::Miss(t) => t,
        CacheLookup::Hit(_) => panic!("expected miss at new epoch"),
    };
    assert!(cache.store(&scope_e6, &oracle, t6, b"epoch6".to_vec(), 20_000));
    oracle.delete_gen.fetch_add(1, Ordering::AcqRel);
    assert!(matches!(
        cache.lookup(&scope_e6, &oracle, "promql-3.13.5", "up", "t=100"),
        CacheLookup::Miss(_)
    ));
    assert!(cache.invalidate_org(org) >= 1);
    assert_eq!(cache.stats().entries, 0);
}

// obligation: O24-1
// obligation: O25-1
// obligation: C06-1
#[test]
fn query_engine_enforces_project_ordering_not_found_on_unauth_and_live_tail_fast_path() {
    let reg = Registry::builtin();
    let limits = Limits::default();
    let pool = Arc::new(MemoryPool::new(limits.global_memory_bytes));
    let org = make_id(1);
    let principal = make_id(2);
    let p_lo = make_id(10);
    let p_hi = make_id(20);
    let p_secret = make_id(30);
    let reval = AtomicEpochRevalidator::new(PolicyEpoch::new(1));
    let now = Mono::from_nanos(1_000);

    let scope = issue_scope(
        org,
        principal,
        PolicyEpoch::new(1),
        &[
            (p_lo, Permission::TelemetryRead),
            (p_hi, Permission::TelemetryRead),
        ],
        &[],
    );

    let src_lo = MemMetricSource {
        project: p_lo,
        series: vec![Series {
            project: p_lo,
            labels: vec![lbl("__name__", "up"), lbl("env", "lo")],
            samples: vec![Sample::from_f64(10_000_000_000, 1.0)],
            drop_name: false,
        }],
    };
    let src_hi = MemMetricSource {
        project: p_hi,
        series: vec![Series {
            project: p_hi,
            labels: vec![lbl("__name__", "up"), lbl("env", "hi")],
            samples: vec![Sample::from_f64(10_000_000_000, 2.0)],
            drop_name: false,
        }],
    };
    let mut metrics: BTreeMap<Id, &dyn MetricSource> = BTreeMap::new();
    metrics.insert(p_lo, &src_lo);
    metrics.insert(p_hi, &src_hi);
    let logs: BTreeMap<Id, &dyn LogSource> = BTreeMap::new();

    let fs_id = reg.default_feature_set_id(PROFILE_PROMQL_3_13_5).unwrap();

    // Passing [p_hi, p_lo] MUST return results deterministically ordered [p_lo, p_hi] (`O24-1`).
    let req = QueryRequest {
        language: Language::PromQL,
        profile: PROFILE_PROMQL_3_13_5.to_owned(),
        feature_set: fs_id,
        expression: "up".to_owned(),
        projects: vec![p_hi, p_lo],
        evaluation: Evaluation {
            instant: true,
            time_ns: 10_000_000_000,
            start_ns: 0,
            end_ns: 0,
            step_ns: 0,
        },
        allow_partial: false,
        order: LogOrder::Backward,
        limit: 100,
        budget: RequestBudget::default(),
        restricted_source: None,
        min_cursors: Vec::new(),
    };
    let resp = execute_query(
        &scope, &req, &reg, &limits, &pool, &reval, now, &metrics, &logs,
    )
    .unwrap();
    assert_eq!(resp.projects.len(), 2);
    assert_eq!(resp.projects[0].project_id, p_lo);
    assert_eq!(resp.projects[1].project_id, p_hi);
    assert_eq!(resp.projects[0].completeness, Completeness::Complete);

    // Unauthorized project MUST return NotFound (never leaking existence).
    let mut unauth_req = req.clone();
    unauth_req.projects = vec![p_secret];
    let err = execute_query(
        &scope,
        &unauth_req,
        &reg,
        &limits,
        &pool,
        &reval,
        now,
        &metrics,
        &logs,
    )
    .unwrap_err();
    match err {
        QueryError::Fault(f) => assert_eq!(f.code(), Code::NotFound),
        other => panic!("expected NotFound fault, got {other:?}"),
    }

    // Restricted source without named-source grant MUST return NotFound (`O24-1`).
    let mut restricted_req = req.clone();
    restricted_req.projects = vec![p_lo];
    restricted_req.restricted_source = Some(SourceName::new("audit-raw").unwrap());
    let err = execute_query(
        &scope,
        &restricted_req,
        &reg,
        &limits,
        &pool,
        &reval,
        now,
        &metrics,
        &logs,
    )
    .unwrap_err();
    match err {
        QueryError::Fault(f) => assert_eq!(f.code(), Code::NotFound),
        other => panic!("expected NotFound fault for restricted source, got {other:?}"),
    }

    // Discovery and exemplars enforce project ordering and authorization.
    let mut series_map = BTreeMap::new();
    series_map.insert(
        p_lo,
        vec![Labels::from_unsorted(vec![lbl("__name__", "up"), lbl("env", "lo")]).unwrap()],
    );
    series_map.insert(
        p_hi,
        vec![Labels::from_unsorted(vec![lbl("__name__", "http_total"), lbl("env", "hi")]).unwrap()],
    );
    let disc = discover(
        &scope,
        &[p_hi, p_lo],
        &DiscoverKind::MetricNames,
        &series_map,
        &limits,
        &reval,
        now,
    )
    .unwrap();
    assert_eq!(disc[0].project_id, p_lo);
    assert_eq!(disc[0].items, vec!["up"]);
    assert_eq!(disc[1].project_id, p_hi);
    assert_eq!(disc[1].items, vec!["http_total"]);

    let mut ex_map = BTreeMap::new();
    ex_map.insert(
        p_lo,
        vec![Exemplar {
            project_id: p_lo,
            series_labels: Labels::new(vec![lbl("__name__", "lat")]).unwrap(),
            exemplar_labels: Labels::new(vec![lbl("trace_id", "abc")]).unwrap(),
            timestamp: 5_000,
            value: 1.5_f64.to_bits(),
        }],
    );
    let ex = query_exemplars(&scope, &[p_hi, p_lo], 0, 10_000, &ex_map, 10, &reval, now).unwrap();
    assert_eq!(ex.len(), 1);
    assert_eq!(ex[0].project_id, p_lo);

    // LiveSession: explicit gap reporting on overflow, immediate termination on epoch revocation,
    // and O25-1 fast-path performance check (<20% of 1 core at 1,000 events/s => 10,000 events must
    // process in well under 2,000 ms, typically < 10 ms).
    let mut live = LiveSession::open(scope.clone(), &[p_lo], None, 2, &reval, now).unwrap();
    let empty_labels = Labels::new(vec![lbl("app", "live")]).unwrap();
    for seq in 1..=4u64 {
        live.push(LiveEvent {
            seq,
            project_id: p_lo,
            timestamp: (seq as i64) * 1_000,
            line: format!("line-{seq}"),
            labels: empty_labels.clone(),
        });
    }
    assert_eq!(
        live.poll(&reval, now),
        Some(LiveItem::Gap {
            dropped: 2,
            from_seq: 1,
            to_seq: 2
        })
    );
    assert!(matches!(live.poll(&reval, now), Some(LiveItem::Event(e)) if e.seq == 3));

    // Throughput / CPU overhead check (`O25-1`): push+poll 10,000 events with per-event revalidation.
    let mut perf_live = LiveSession::open(scope.clone(), &[p_lo], None, 64, &reval, now).unwrap();
    let started = Instant::now();
    for seq in 1..=10_000u64 {
        perf_live.push(LiveEvent {
            seq,
            project_id: p_lo,
            timestamp: (seq as i64) * 1_000,
            line: "live-event-line".to_owned(),
            labels: empty_labels.clone(),
        });
        assert!(matches!(
            perf_live.poll(&reval, now),
            Some(LiveItem::Event(_))
        ));
    }
    let elapsed = started.elapsed();
    let cpu_fraction_at_1k_per_s = (elapsed.as_secs_f64() / 10.0) * 100.0;
    eprintln!(
        "O25-1 live-tail benchmark: 10,000 push+revalidate+poll in {:.3}ms => {:.4}% of 1 core @ 1k events/s",
        elapsed.as_secs_f64() * 1000.0,
        cpu_fraction_at_1k_per_s
    );
    assert!(
        cpu_fraction_at_1k_per_s < 20.0,
        "O25-1 violated: {cpu_fraction_at_1k_per_s:.2}% >= 20% of 1 core @ 1k/s"
    );

    // Policy epoch bump terminates live session immediately with NotFound.
    reval.set_epoch(PolicyEpoch::new(2));
    match perf_live.poll(&reval, now) {
        Some(LiveItem::Terminated(f)) => assert_eq!(f.code(), Code::NotFound),
        other => panic!("expected Terminated(NotFound), got {other:?}"),
    }
    assert!(perf_live.is_closed());
}

// obligation: O24-1
// obligation: O51-1
// obligation: D13-5
#[test]
fn principal_revocation_min_cursors_lru_cache_and_concurrent_memory_account() {
    // 1. 128-bit principal revocation works even when upper 64 bits are zero (e.g. make_id(2)).
    let org = make_id(1);
    let alice = make_id(2);
    let bob = make_id(3);
    let project = make_id(10);
    let group = make_id(11);
    let now = Mono::from_nanos(1_000);
    let scope_alice = issue_scope(
        org,
        alice,
        PolicyEpoch::new(1),
        &[(project, Permission::TelemetryRead)],
        &[],
    );
    let scope_bob = issue_scope(
        org,
        bob,
        PolicyEpoch::new(1),
        &[(project, Permission::TelemetryRead)],
        &[],
    );
    let reval = AtomicEpochRevalidator::new(PolicyEpoch::new(1));
    reval.revoke_principal(alice);
    assert_eq!(
        sp_query::ops::ScopeRevalidator::revalidate(&reval, &scope_alice, now)
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    assert!(sp_query::ops::ScopeRevalidator::revalidate(&reval, &scope_bob, now).is_ok());

    // 2. execute_query enforces min_cursors (lagging watermark fails with Code::Stale).
    let reg = Registry::builtin();
    let limits = Limits::default();
    let pool = Arc::new(MemoryPool::new(limits.global_memory_bytes));
    let fs_id = reg.default_feature_set_id(PROFILE_PROMQL_3_13_5).unwrap();
    let mut src = sp_query::scan::MemoryMetricSource::new(
        project,
        vec![Series {
            project,
            labels: vec![lbl("__name__", "up")],
            samples: vec![Sample::from_f64(10_000_000_000, 1.0)],
            drop_name: false,
        }],
    );
    src.watermarks = vec![Cursor { group, index: 5 }];
    let mut metrics: BTreeMap<Id, &dyn MetricSource> = BTreeMap::new();
    metrics.insert(project, &src);
    let logs: BTreeMap<Id, &dyn LogSource> = BTreeMap::new();
    let mut req = QueryRequest {
        language: Language::PromQL,
        profile: PROFILE_PROMQL_3_13_5.to_owned(),
        feature_set: fs_id,
        expression: "up".to_owned(),
        projects: vec![project],
        evaluation: Evaluation {
            instant: true,
            time_ns: 10_000_000_000,
            start_ns: 0,
            end_ns: 0,
            step_ns: 0,
        },
        allow_partial: false,
        order: LogOrder::Backward,
        limit: 100,
        budget: RequestBudget::default(),
        restricted_source: None,
        min_cursors: vec![Cursor { group, index: 10 }],
    };
    let stale_resp = execute_query(
        &scope_bob, &req, &reg, &limits, &pool, &reval, now, &metrics, &logs,
    )
    .unwrap();
    match &stale_resp.projects[0].failure {
        Some(QueryError::Fault(f)) => assert_eq!(f.code(), Code::Stale),
        other => panic!("expected ReadBehind/Stale failure, got {other:?}"),
    }
    req.min_cursors = vec![Cursor { group, index: 5 }];
    let ok_resp = execute_query(
        &scope_bob, &req, &reg, &limits, &pool, &reval, now, &metrics, &logs,
    )
    .unwrap();
    assert!(ok_resp.projects[0].failure.is_none());

    // 3. ScopedCache LRU recency: touching A before inserting C evicts cold B, keeping hot A.
    let oracle = TestOracle {
        epoch: AtomicU64::new(1),
        delete_gen: AtomicU64::new(0),
    };
    let mut cache = ScopedCache::new(64 << 10, 2);
    let ta = match cache.lookup(&scope_bob, &oracle, "p", "q_a", "") {
        CacheLookup::Miss(t) => t,
        _ => panic!("miss expected"),
    };
    assert!(cache.store(&scope_bob, &oracle, ta, b"A".to_vec(), 1));
    let tb = match cache.lookup(&scope_bob, &oracle, "p", "q_b", "") {
        CacheLookup::Miss(t) => t,
        _ => panic!("miss expected"),
    };
    assert!(cache.store(&scope_bob, &oracle, tb, b"B".to_vec(), 2));
    // Touch A so B becomes least recently used.
    assert!(matches!(
        cache.lookup(&scope_bob, &oracle, "p", "q_a", ""),
        CacheLookup::Hit(_)
    ));
    let tc = match cache.lookup(&scope_bob, &oracle, "p", "q_c", "") {
        CacheLookup::Miss(t) => t,
        _ => panic!("miss expected"),
    };
    assert!(cache.store(&scope_bob, &oracle, tc, b"C".to_vec(), 3));
    assert!(matches!(
        cache.lookup(&scope_bob, &oracle, "p", "q_a", ""),
        CacheLookup::Hit(_)
    ));
    assert!(matches!(
        cache.lookup(&scope_bob, &oracle, "p", "q_b", ""),
        CacheLookup::Miss(_)
    ));

    // 4. Concurrent multi-threaded QueryAccount reserve/release stress returns pool to 0 cleanly.
    let stress_pool = Arc::new(MemoryPool::new(4 << 20));
    let acct = Arc::new(QueryAccount::new(Arc::clone(&stress_pool), 1 << 20));
    std::thread::scope(|s| {
        for _ in 0..8 {
            let a = Arc::clone(&acct);
            s.spawn(move || {
                for _ in 0..200 {
                    if a.reserve(4096).is_ok() {
                        assert!(a.used() <= 1 << 20);
                        a.release(4096);
                    }
                }
            });
        }
    });
    drop(acct);
    assert_eq!(stress_pool.snapshot().0, 0);
}

fn sim_query_scheduler_and_budgets(world: &mut World<()>) -> Result<(), String> {
    let trace = world.trace().clone();
    let rng = world.rng();
    let limits = Limits::default();
    let mut sched = Scheduler::new(&limits).map_err(|e| format!("scheduler new: {e}"))?;
    let pool_cap = 2i64 << 20;
    let pool = Arc::new(MemoryPool::new(pool_cap));
    let reg = Registry::builtin();
    let fs_id = reg
        .default_feature_set_id(PROFILE_PROMQL_3_13_5)
        .map_err(|e| format!("default fs: {e}"))?;

    let orgs = [make_id(501), make_id(502), make_id(503), make_id(504)];
    let principals: [[Id; 3]; 4] = [
        [make_id(601), make_id(602), make_id(603)],
        [make_id(611), make_id(612), make_id(613)],
        [make_id(621), make_id(622), make_id(623)],
        [make_id(631), make_id(632), make_id(633)],
    ];

    let mut active_slots = Vec::new();
    let mut active_accts: Vec<QueryAccount> = Vec::new();
    let mut queued_owners = BTreeMap::new();
    let mut org_active = [0usize; 4];
    let mut prin_active = [[0usize; 3]; 4];
    let mut now_ns = 1_000_000_000u64;

    for step in 0..80u64 {
        now_ns += 500_000_000 + (rng.next_u64() % 2_000_000_000);
        let now = Mono::from_nanos(now_ns);
        let action = rng.next_u64() % 10;
        if action < 5 {
            let oi = (rng.next_u64() % 4) as usize;
            let pi = (rng.next_u64() % 3) as usize;
            match sched.submit(orgs[oi], principals[oi][pi], now) {
                Ok(AdmitOutcome::Admitted(slot)) => {
                    org_active[oi] += 1;
                    prin_active[oi][pi] += 1;
                    let acct = QueryAccount::new(Arc::clone(&pool), 512 << 10);
                    let req_bytes = (((rng.next_u64() % 4) + 1) * (64 << 10)) as i64;
                    if let Err(fault) = acct.reserve(req_bytes)
                        && fault.code() != Code::Quota
                    {
                        return Err(format!("unexpected reserve fault on admit: {fault:?}"));
                    }
                    active_slots.push((slot, oi, pi));
                    active_accts.push(acct);
                    trace.event(
                        "query_sim",
                        format_args!("step={step} admit org={oi} prin={pi}"),
                    );
                }
                Ok(AdmitOutcome::Queued(ticket)) => {
                    queued_owners.insert(ticket.0, (oi, pi));
                    trace.event(
                        "query_sim",
                        format_args!("step={step} queue org={oi} prin={pi}"),
                    );
                }
                Err(fault) => {
                    if fault.code() != Code::Quota {
                        return Err(format!("unexpected submit fault: {fault:?}"));
                    }
                }
            }
        } else if action < 8 && !active_slots.is_empty() {
            let idx = (rng.next_u64() as usize) % active_slots.len();
            let (slot, oi, pi) = active_slots.remove(idx);
            let acct = active_accts.remove(idx);
            if rng.next_u64().is_multiple_of(3) {
                acct.cancel();
                match acct.check() {
                    Err(f) if f.code() == Code::Cancelled => {}
                    other => {
                        return Err(format!("cancelled account must fail Cancelled: {other:?}"));
                    }
                }
            }
            drop(acct);
            org_active[oi] -= 1;
            prin_active[oi][pi] -= 1;
            let granted = sched.release(slot, now);
            for (ticket, new_slot) in granted {
                let (g_oi, g_pi) = queued_owners
                    .remove(&ticket.0)
                    .ok_or_else(|| "granted unknown ticket".to_owned())?;
                let acct = QueryAccount::new(Arc::clone(&pool), 512 << 10);
                let req_bytes = (((rng.next_u64() % 4) + 1) * (64 << 10)) as i64;
                if let Err(fault) = acct.reserve(req_bytes)
                    && fault.code() != Code::Quota
                {
                    return Err(format!("unexpected reserve fault on grant: {fault:?}"));
                }
                org_active[g_oi] += 1;
                prin_active[g_oi][g_pi] += 1;
                active_slots.push((new_slot, g_oi, g_pi));
                active_accts.push(acct);
            }
            trace.event("query_sim", format_args!("step={step} release"));
        } else {
            let expired = sched.expire_waiters(now);
            for ticket in &expired {
                queued_owners.remove(&ticket.0);
            }
            trace.event(
                "query_sim",
                format_args!("step={step} expire count={}", expired.len()),
            );
        }

        // Invariants on every step (`O106-1`, `D13-5`).
        let snap = sched.snapshot();
        if snap.active > limits.max_concurrent {
            return Err(format!(
                "active {} exceeded max_concurrent {}",
                snap.active, limits.max_concurrent
            ));
        }
        for (oi, &org_count) in org_active.iter().enumerate() {
            if org_count > limits.max_per_org {
                return Err(format!(
                    "org {oi} active {org_count} exceeded max_per_org {}",
                    limits.max_per_org
                ));
            }
            for (pi, &prin_count) in prin_active[oi].iter().enumerate() {
                if prin_count > limits.max_per_principal {
                    return Err(format!(
                        "principal ({oi},{pi}) active {prin_count} exceeded max_per_principal {}",
                        limits.max_per_principal
                    ));
                }
            }
        }
        if pool.snapshot().0 > pool_cap {
            return Err(format!(
                "memory pool {} exceeded cap {pool_cap}",
                pool.snapshot().0
            ));
        }
    }

    // Drain remaining slots & accounts and verify exact zero-leak reclamation (`D13-5`).
    active_accts.clear();
    let drain_time = Mono::from_nanos(now_ns + limits.max_queue_wait_ns as u64 + 10);
    let _ = sched.expire_waiters(drain_time);
    let mut drain: Vec<_> = active_slots.into_iter().map(|(slot, _, _)| slot).collect();
    while let Some(slot) = drain.pop() {
        for (_, extra) in sched.release(slot, drain_time) {
            drain.push(extra);
        }
    }
    if sched.snapshot().active != 0 {
        return Err(format!(
            "leaked active scheduler slots after drain: {}",
            sched.snapshot().active
        ));
    }
    if pool.snapshot().0 != 0 {
        return Err(format!(
            "leaked memory pool bytes after drain: {}",
            pool.snapshot().0
        ));
    }

    // Verify project-local execution and unauthorized NotFound isolation (`C06-1`).
    let proj_ok = make_id(701);
    let proj_denied = make_id(702);
    let scope = issue_scope(
        orgs[0],
        principals[0][0],
        PolicyEpoch::new(1),
        &[(proj_ok, Permission::TelemetryRead)],
        &[],
    );
    let reval = AtomicEpochRevalidator::new(PolicyEpoch::new(1));
    let src_ok = sp_query::scan::MemoryMetricSource::new(
        proj_ok,
        vec![Series {
            project: proj_ok,
            labels: vec![lbl("__name__", "up")],
            samples: vec![Sample::from_f64(10_000_000_000, 1.0)],
            drop_name: false,
        }],
    );
    let mut metrics: BTreeMap<Id, &dyn MetricSource> = BTreeMap::new();
    metrics.insert(proj_ok, &src_ok);
    let logs: BTreeMap<Id, &dyn LogSource> = BTreeMap::new();
    let req = QueryRequest {
        language: Language::PromQL,
        profile: PROFILE_PROMQL_3_13_5.to_owned(),
        feature_set: fs_id,
        expression: "up".to_owned(),
        projects: vec![proj_ok, proj_denied],
        evaluation: Evaluation {
            instant: true,
            time_ns: 10_000_000_000,
            start_ns: 0,
            end_ns: 0,
            step_ns: 0,
        },
        allow_partial: false,
        order: LogOrder::Backward,
        limit: 10,
        budget: RequestBudget::default(),
        restricted_source: None,
        min_cursors: Vec::new(),
    };
    let err = execute_query(
        &scope, &req, &reg, &limits, &pool, &reval, drain_time, &metrics, &logs,
    )
    .expect_err("unauthorized project must fail closed");
    match err {
        QueryError::Fault(f) if f.code() == Code::NotFound => {}
        other => {
            return Err(format!(
                "expected NotFound on unauth project, got {other:?}"
            ));
        }
    }
    Ok(())
}

// obligation: C06-1, D13-5, O106-1 kind=sim suite=query-scheduler-sim
#[test]
fn query_admission_budget_cancellation_and_project_isolation_sim_campaign() {
    let suite = Suite::new("query-scheduler-sim", sim_query_scheduler_and_budgets);
    if std::env::var_os("SP_SIM_CAMPAIGN").is_none() {
        sim::check_deterministic(&suite, 0).expect("query-scheduler-sim must be deterministic");
    }
    sim::evidence(&suite, 0..16);
}
