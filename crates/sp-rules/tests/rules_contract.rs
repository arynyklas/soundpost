// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Integration and throughput contract tests for `sp-rules` (`plan4` Task 4.7).
//!
//! Covers:
//! - obligation: C07-6
//! - obligation: D7.2-12
//! - obligation: D8-8
//! - obligation: O108-1

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch};
use sp_model::{
    Code, CounterResetHint, Cursor, HistogramFlavor, HistogramSpan, Id, IntegerBuckets, Label,
    Labels, NativeHistogram, WireResource,
};
use sp_query::ops::AtomicEpochRevalidator;
use sp_query::profile::{PROFILE_LOGQL_3_5_2, PROFILE_PROMQL_3_13_5, Registry};
use sp_query::scan::{
    CompiledMatcherSet, LogSource, MemoryLogSource, MemoryMetricSource, MetricSource,
};
use sp_query::scheduler::{Limits, MemoryPool, RequestBudget};
use sp_query::value::{LogEntry, Sample, Series};
use sp_rules::{
    AlertPhase, ConditionEventInput, ConditionFreshness, ConditionObservation, ConditionPhase,
    ConditionSeverityClass, EvalMode, EvalOutcome, Evidence, EvidenceChecker, FenceToken,
    InMemoryRuleStore, MissingData, NoopEvidenceChecker, ProjectWorkerPool, RecordingProducer,
    Rule, RuleEvaluator, RuleHealth, RuleKind, RuleScheduler, RuleState, RuleStore, StaticFencer,
    WorkerLimits, build_recording_batches, join_condition, map_severity_class, observe_condition,
    plan_grid, reduce, reduce_condition,
};
use sp_sim::{Mono, Rng, Suite, World, sim};

fn id_from(byte: u8) -> Id {
    let mut b = [0u8; 16];
    b[15] = byte.max(1);
    Id::from_bytes(b).unwrap()
}

fn default_fs() -> String {
    Registry::builtin()
        .default_feature_set_id(PROFILE_PROMQL_3_13_5)
        .unwrap()
}

fn make_alert_rule(project: Id, rule_id: Id, expr: &str, for_s: i64, hold_s: i64) -> Rule {
    Rule {
        id: rule_id,
        project,
        version: 1,
        kind: RuleKind::Alert,
        profile: PROFILE_PROMQL_3_13_5.to_owned(),
        feature_set: default_fs(),
        expression: expr.to_owned(),
        interval_ns: 10_000_000_000, // 10s
        for_ns: for_s * 1_000_000_000,
        keep_firing_for_ns: hold_s * 1_000_000_000,
        missing_data: MissingData::Unknown,
        severity: "critical".to_owned(),
        record_name: String::new(),
        labels: Vec::new(),
        budget: RequestBudget::default(),
    }
}

fn make_recording_rule(project: Id, rule_id: Id, expr: &str, record_name: &str) -> Rule {
    Rule {
        id: rule_id,
        project,
        version: 1,
        kind: RuleKind::Recording,
        profile: PROFILE_PROMQL_3_13_5.to_owned(),
        feature_set: default_fs(),
        expression: expr.to_owned(),
        interval_ns: 10_000_000_000,
        for_ns: 0,
        keep_firing_for_ns: 0,
        missing_data: MissingData::Unknown,
        severity: String::new(),
        record_name: record_name.to_owned(),
        labels: vec![Label {
            name: "env".to_owned(),
            value: "prod".to_owned(),
        }],
        budget: RequestBudget::default(),
    }
}

fn make_producer() -> RecordingProducer {
    RecordingProducer {
        source: id_from(50),
        producer: id_from(51),
        policy_revision: 1,
        resource: WireResource {
            service_id: id_from(52),
            environment_id: id_from(53),
            build_id: id_from(54),
            instance_pseudonym: "rules-worker-1".to_owned(),
            labels: Labels::new(Vec::new()).unwrap(),
        },
    }
}

fn series_with_samples(project: Id, name: &str, host: &str, points: &[(i64, f64)]) -> Series {
    Series {
        project,
        labels: vec![
            Label {
                name: "__name__".to_owned(),
                value: name.to_owned(),
            },
            Label {
                name: "host".to_owned(),
                value: host.to_owned(),
            },
        ],
        samples: points
            .iter()
            .map(|&(t, v)| Sample::from_f64(t, v))
            .collect(),
        drop_name: false,
    }
}

// obligation: C07-6
#[test]
fn rule_save_time_validation_rejects_non_vector_and_invalid_severity() {
    let reg = Registry::builtin();
    let project = id_from(1);
    let rule_id = id_from(2);

    let ok_rule = make_alert_rule(project, rule_id, "up > 0", 10, 10);
    assert!(ok_rule.check(&reg).is_ok());

    // Scalar expression must be refused at save time.
    let mut scalar_rule = ok_rule.clone();
    scalar_rule.expression = "1 + 2".to_owned();
    assert_eq!(scalar_rule.check(&reg).unwrap_err().code(), Code::Invalid);

    // Invalid severity must be refused.
    let mut bad_sev = ok_rule.clone();
    bad_sev.severity = "fatal".to_owned();
    assert_eq!(bad_sev.validate().unwrap_err().code(), Code::Invalid);

    // Recording rule with __name__ override label must be refused.
    let mut bad_rec = make_recording_rule(project, rule_id, "up", "job:up:avg");
    bad_rec.labels = vec![Label {
        name: "__name__".to_owned(),
        value: "evil".to_owned(),
    }];
    assert_eq!(bad_rec.validate().unwrap_err().code(), Code::Invalid);
}

// obligation: D7.2-12
// obligation: D8-8
#[test]
fn alert_state_machine_full_lifecycle_and_no_implicit_recovery_on_partial_or_unknown() {
    let org = id_from(10);
    let principal = id_from(11);
    let project = id_from(12);
    let rule_id = id_from(13);
    let group = id_from(14);
    let epoch = PolicyEpoch::new(1);
    let scope = issue_scope(
        org,
        principal,
        epoch,
        &[
            (project, Permission::TelemetryRead),
            (project, Permission::RulesWrite),
        ],
        &[],
    );
    let revalidator = AtomicEpochRevalidator::new(epoch);
    let fencer = StaticFencer::new(group, 1);
    let lease = FenceToken {
        group,
        term: 1,
        leader_id: id_from(99),
    };
    let store = InMemoryRuleStore::new();
    let pool = Arc::new(MemoryPool::new(Limits::default().global_memory_bytes));
    let evaluator = RuleEvaluator::new(Registry::builtin(), Limits::default(), pool);
    let scheduler = RuleScheduler::new(evaluator);
    let rule = make_alert_rule(project, rule_id, "cpu_hot > 0.8", 10, 20);
    let logs: BTreeMap<Id, &dyn LogSource> = BTreeMap::new();

    // t=100s: series hot -> Inactive -> Pending (for=10s)
    let mut src1 = MemoryMetricSource::new(
        project,
        vec![series_with_samples(
            project,
            "cpu_hot",
            "h1",
            &[(100_000_000_000, 0.95)],
        )],
    );
    src1.watermarks = vec![Cursor { group, index: 1 }];
    let mut metrics: BTreeMap<Id, &dyn MetricSource> = BTreeMap::new();
    metrics.insert(project, &src1);
    scheduler
        .run_once(
            &scope,
            &scope,
            &rule,
            100_000_000_000,
            Mono::from_nanos(1),
            lease,
            &store,
            Some(&fencer),
            &NoopEvidenceChecker,
            &revalidator,
            &metrics,
            &logs,
        )
        .unwrap();
    let st = store.read_state(&scope, rule_id).unwrap();
    assert_eq!(st.health, RuleHealth::Ok);
    assert_eq!(
        st.series.values().next().unwrap().phase,
        AlertPhase::Pending
    );

    // t=110s: still hot (elapsed 10s >= for=10s) -> Pending -> Firing
    let mut src2 = MemoryMetricSource::new(
        project,
        vec![series_with_samples(
            project,
            "cpu_hot",
            "h1",
            &[(110_000_000_000, 0.95)],
        )],
    );
    src2.watermarks = vec![Cursor { group, index: 2 }];
    metrics.insert(project, &src2);
    scheduler
        .run_once(
            &scope,
            &scope,
            &rule,
            110_000_000_000,
            Mono::from_nanos(2),
            lease,
            &store,
            Some(&fencer),
            &NoopEvidenceChecker,
            &revalidator,
            &metrics,
            &logs,
        )
        .unwrap();
    let st = store.read_state(&scope, rule_id).unwrap();
    assert_eq!(st.series.values().next().unwrap().phase, AlertPhase::Firing);

    // t=120s: PARTIAL source (missing shard) -> AllowPartial=false yields Unknown and MUST NOT recover!
    let mut partial_src = MemoryMetricSource::new(project, Vec::new());
    partial_src.partial = true;
    metrics.insert(project, &partial_src);
    scheduler
        .run_once(
            &scope,
            &scope,
            &rule,
            120_000_000_000,
            Mono::from_nanos(3),
            lease,
            &store,
            Some(&fencer),
            &NoopEvidenceChecker,
            &revalidator,
            &metrics,
            &logs,
        )
        .unwrap();
    let st = store.read_state(&scope, rule_id).unwrap();
    assert_eq!(st.health, RuleHealth::Unknown);
    assert_eq!(
        st.series.values().next().unwrap().phase,
        AlertPhase::Firing,
        "partial data MUST NEVER implicitly recover a firing alert"
    );

    // t=130s: complete empty result -> Firing -> Recovering (keep_firing_for=20s)
    let mut empty_complete = MemoryMetricSource::new(project, Vec::new());
    empty_complete.watermarks = vec![Cursor { group, index: 3 }];
    metrics.insert(project, &empty_complete);
    scheduler
        .run_once(
            &scope,
            &scope,
            &rule,
            130_000_000_000,
            Mono::from_nanos(4),
            lease,
            &store,
            Some(&fencer),
            &NoopEvidenceChecker,
            &revalidator,
            &metrics,
            &logs,
        )
        .unwrap();
    let st = store.read_state(&scope, rule_id).unwrap();
    assert_eq!(st.health, RuleHealth::Ok);
    assert_eq!(
        st.series.values().next().unwrap().phase,
        AlertPhase::Recovering
    );

    // t=140s: incomplete evidence checker blocks recovery while still absent
    struct IncompleteEvidence;
    impl EvidenceChecker for IncompleteEvidence {
        fn check(
            &self,
            _scope: &sp_auth::Scope,
            _project: Id,
            _from_ns: i64,
            _to_ns: i64,
        ) -> Result<Evidence, sp_model::Fault> {
            Ok(Evidence {
                incomplete: true,
                reason: "producer_stale".to_owned(),
            })
        }
    }
    scheduler
        .run_once(
            &scope,
            &scope,
            &rule,
            140_000_000_000,
            Mono::from_nanos(5),
            lease,
            &store,
            Some(&fencer),
            &IncompleteEvidence,
            &revalidator,
            &metrics,
            &logs,
        )
        .unwrap();
    let st = store.read_state(&scope, rule_id).unwrap();
    assert_eq!(st.health, RuleHealth::Unknown);
    assert_eq!(
        st.series.values().next().unwrap().phase,
        AlertPhase::Recovering
    );

    // t=150s: complete empty result, 150s - 130s = 20s >= keep_firing_for -> Resolved (removed)
    scheduler
        .run_once(
            &scope,
            &scope,
            &rule,
            150_000_000_000,
            Mono::from_nanos(6),
            lease,
            &store,
            Some(&fencer),
            &NoopEvidenceChecker,
            &revalidator,
            &metrics,
            &logs,
        )
        .unwrap();
    let st = store.read_state(&scope, rule_id).unwrap();
    assert_eq!(st.health, RuleHealth::Ok);
    assert!(
        st.series.is_empty(),
        "alert should resolve after keep_firing_for"
    );
}

// obligation: C07-6
// obligation: D8-8
#[test]
fn fenced_commit_enforces_first_commit_wins_stale_term_rejection_and_deterministic_recording() {
    let org = id_from(20);
    let principal = id_from(21);
    let project = id_from(22);
    let rule_id = id_from(23);
    let group = id_from(24);
    let epoch = PolicyEpoch::new(1);
    let scope = issue_scope(
        org,
        principal,
        epoch,
        &[
            (project, Permission::TelemetryRead),
            (project, Permission::RulesWrite),
        ],
        &[],
    );
    let revalidator = AtomicEpochRevalidator::new(epoch);
    let fencer = StaticFencer::new(group, 2);
    let stale_lease = FenceToken {
        group,
        term: 1,
        leader_id: id_from(98),
    };
    let valid_lease = FenceToken {
        group,
        term: 2,
        leader_id: id_from(99),
    };
    let store = InMemoryRuleStore::new();
    let pool = Arc::new(MemoryPool::new(Limits::default().global_memory_bytes));
    let evaluator = RuleEvaluator::new(Registry::builtin(), Limits::default(), pool)
        .with_producer(make_producer());
    let rule = make_recording_rule(project, rule_id, "req_total", "job:req_total:recorded");

    let src = MemoryMetricSource::new(
        project,
        vec![series_with_samples(
            project,
            "req_total",
            "web-1",
            &[(100_000_000_000, 42.0)],
        )],
    );
    let mut metrics: BTreeMap<Id, &dyn MetricSource> = BTreeMap::new();
    metrics.insert(project, &src);
    let logs: BTreeMap<Id, &dyn LogSource> = BTreeMap::new();

    // Stale fence term rejected before evaluation.
    let stale_err = evaluator
        .evaluate(
            &scope,
            &rule,
            100_000_000_000,
            100_000_000_000,
            Mono::from_nanos(1),
            stale_lease,
            &store,
            Some(&fencer),
            &NoopEvidenceChecker,
            &revalidator,
            &metrics,
            &logs,
        )
        .unwrap_err();
    assert_eq!(stale_err.code(), Code::Stale);

    // Valid evaluation & atomic commit.
    let ev = evaluator
        .evaluate(
            &scope,
            &rule,
            100_000_000_000,
            100_500_000_000,
            Mono::from_nanos(2),
            valid_lease,
            &store,
            Some(&fencer),
            &NoopEvidenceChecker,
            &revalidator,
            &metrics,
            &logs,
        )
        .unwrap();
    assert_eq!(ev.at_ns, 100_000_000_000, "immutable grid timestamp");
    assert_eq!(ev.outcome, EvalOutcome::Complete);
    assert_eq!(ev.recording_intents.len(), 1);

    let batches_a = build_recording_batches(&ev, &rule).unwrap();
    let batches_b = build_recording_batches(&ev, &rule).unwrap();
    assert_eq!(batches_a, batches_b, "deterministic recording batches");
    assert_eq!(
        batches_a[0].records[0].metric.name,
        "job:req_total:recorded"
    );

    store
        .commit_evaluation(&scope, &rule, &ev, valid_lease)
        .unwrap();
    assert_eq!(store.recording_batches().len(), 1);
    assert_eq!(store.outbox_intents().len(), 1);

    // Identical replay returns verbatim without duplicating batches/outbox.
    store
        .commit_evaluation(&scope, &rule, &ev, valid_lease)
        .unwrap();
    assert_eq!(store.recording_batches().len(), 1);
    assert_eq!(store.outbox_intents().len(), 1);

    // Conflicting payload at the same (rule, version, at) is rejected with Conflict.
    let mut conflicting = ev.clone();
    conflicting.recorded[0].float_bits = 99.0f64.to_bits();
    let conflict = store
        .commit_evaluation(&scope, &rule, &conflicting, valid_lease)
        .unwrap_err();
    assert_eq!(conflict.code(), Code::Conflict);

    // Evaluator readback returns first-committed evaluation verbatim even if now_ns moved.
    let replayed = evaluator
        .evaluate(
            &scope,
            &rule,
            100_000_000_000,
            200_000_000_000,
            Mono::from_nanos(3),
            valid_lease,
            &store,
            Some(&fencer),
            &NoopEvidenceChecker,
            &revalidator,
            &metrics,
            &logs,
        )
        .unwrap();
    assert_eq!(replayed, ev);
}

// obligation: C07-6
// obligation: D8-8
#[test]
fn conditions_reducer_severity_mapping_ordering_and_unknown_freshness() {
    assert_eq!(
        map_severity_class("critical"),
        Some(ConditionSeverityClass::Critical)
    );
    assert_eq!(
        map_severity_class("error"),
        Some(ConditionSeverityClass::Major)
    );
    assert_eq!(
        map_severity_class("warning"),
        Some(ConditionSeverityClass::Minor)
    );
    assert_eq!(
        map_severity_class("info"),
        Some(ConditionSeverityClass::Minor)
    );
    assert_eq!(map_severity_class("bogus"), None);

    let cond_id = id_from(60);
    let epoch = id_from(61);
    let s0 = sp_rules::ConditionState::empty(cond_id);

    let ev1 = ConditionEventInput {
        condition_id: cond_id,
        epoch,
        sequence: 1,
        at_ns: 100_000_000_000,
        status: "firing".to_owned(),
        severity: "error".to_owned(),
        labels: vec![Label {
            name: "host".to_owned(),
            value: "a".to_owned(),
        }],
        links: Vec::new(),
    };
    let s1 = reduce_condition(&s0, &ev1).unwrap();
    assert_eq!(s1.phase, ConditionPhase::Firing);
    assert_eq!(s1.severity_class, Some(ConditionSeverityClass::Major));
    assert!(s1.episode.is_some());

    // Duplicate event is idempotent (version unchanged).
    let s1_dup = reduce_condition(&s1, &ev1).unwrap();
    assert_eq!(s1_dup.version, s1.version);

    // Conflicting payload for same (epoch, sequence) is rejected.
    let mut ev1_conflict = ev1.clone();
    ev1_conflict.severity = "critical".to_owned();
    assert_eq!(
        reduce_condition(&s1, &ev1_conflict).unwrap_err().code(),
        Code::Conflict
    );

    // Unknown status marks freshness Unknown and does NOT implicitly recover.
    let ev2 = ConditionEventInput {
        condition_id: cond_id,
        epoch,
        sequence: 2,
        at_ns: 110_000_000_000,
        status: "unknown".to_owned(),
        severity: "critical".to_owned(),
        labels: ev1.labels.clone(),
        links: Vec::new(),
    };
    let s2 = reduce_condition(&s1, &ev2).unwrap();
    assert_eq!(s2.phase, ConditionPhase::Firing);
    assert_eq!(s2.freshness, ConditionFreshness::Unknown);
    assert_eq!(s2.severity_class, Some(ConditionSeverityClass::Critical));

    // Resolved maps to canonical Recovered and restores Fresh.
    let ev3 = ConditionEventInput {
        condition_id: cond_id,
        epoch,
        sequence: 3,
        at_ns: 120_000_000_000,
        status: "resolved".to_owned(),
        severity: "info".to_owned(),
        labels: ev1.labels,
        links: Vec::new(),
    };
    let s3 = reduce_condition(&s2, &ev3).unwrap();
    assert_eq!(s3.phase, ConditionPhase::Recovered);
    assert_eq!(s3.freshness, ConditionFreshness::Fresh);
    assert_eq!(s3.severity_class, Some(ConditionSeverityClass::Minor));
}

// obligation: O108-1
#[test]
fn bounded_per_project_worker_pool_and_grid_planner() {
    let p1 = id_from(70);
    let p2 = id_from(71);
    let mut pool = ProjectWorkerPool::new(WorkerLimits {
        max_global: 3,
        max_per_project: 2,
    })
    .unwrap();

    let s1 = pool.try_acquire(p1).unwrap();
    let s2 = pool.try_acquire(p1).unwrap();
    assert!(pool.try_acquire(p1).is_none(), "per-project cap enforced");
    let s3 = pool.try_acquire(p2).unwrap();
    assert!(pool.try_acquire(p2).is_none(), "global cap enforced");
    assert_eq!(pool.active_global(), 3);
    assert_eq!(pool.active_for_project(p1), 2);
    assert_eq!(pool.rejected(), 2);
    assert!(pool.release(s1));
    assert!(pool.release(s2));
    assert!(pool.release(s3));
    assert_eq!(pool.active_global(), 0);

    // Grid planner never invents history for new version, and bounds backfill.
    let rule = make_alert_rule(p1, id_from(72), "up", 0, 0);
    let empty = RuleState::empty(id_from(73), p1, rule.id);
    let plan0 = plan_grid(&rule, &empty, 105_000_000_000, 4);
    assert_eq!(plan0.due_ns, vec![100_000_000_000]);
    assert!(plan0.missed.is_none());

    // Pure reduce + backfill check after 5 missed intervals.
    let eval = sp_rules::Evaluation {
        org: id_from(73),
        project: p1,
        rule_id: rule.id,
        version: 1,
        at_ns: 100_000_000_000,
        observed_at_ns: 100_000_000_000,
        mode: EvalMode::Live,
        kind: RuleKind::Alert,
        signal: sp_model::Signal::Metric,
        definition: rule.digest(),
        lease: FenceToken {
            group: id_from(74),
            term: 1,
            leader_id: id_from(75),
        },
        outcome: EvalOutcome::Complete,
        reason: String::new(),
        recovery_blocked: false,
        cursors: Vec::new(),
        members: Vec::new(),
        recorded: Vec::new(),
        producer: None,
        recording_intents: Vec::new(),
        condition_intents: Vec::new(),
    };
    let tr = reduce(&empty, &eval, &rule).unwrap();
    let plan1 = plan_grid(&rule, &tr.state, 160_000_000_000, 2);
    assert_eq!(
        plan1.due_ns,
        vec![140_000_000_000, 150_000_000_000, 160_000_000_000]
    );
    assert_eq!(plan1.missed.unwrap().count, 5);
}

// obligation: O108-1
#[test]
fn throughput_benchmark_sustains_over_100_evals_per_min_under_100_rec_per_sec_concurrent_ingest() {
    let org = id_from(80);
    let principal = id_from(81);
    let project = id_from(82);
    let group = id_from(83);
    let epoch = PolicyEpoch::new(1);
    let scope = issue_scope(
        org,
        principal,
        epoch,
        &[
            (project, Permission::TelemetryRead),
            (project, Permission::RulesWrite),
        ],
        &[],
    );
    let revalidator = Arc::new(AtomicEpochRevalidator::new(epoch));
    let fencer = Arc::new(StaticFencer::new(group, 1));
    let lease = FenceToken {
        group,
        term: 1,
        leader_id: id_from(84),
    };
    let store = Arc::new(InMemoryRuleStore::new());
    let pool = Arc::new(MemoryPool::new(Limits::default().global_memory_bytes));
    let evaluator = RuleEvaluator::new(Registry::builtin(), Limits::default(), pool);
    let scheduler = RuleScheduler::new(evaluator);

    // Shared live metric store receiving >=100 rec/s concurrent ingest writes.
    struct SharedMetricSource {
        project: Id,
        data: Arc<RwLock<Vec<Series>>>,
    }
    impl MetricSource for SharedMetricSource {
        fn project_id(&self) -> Id {
            self.project
        }
        fn select(
            &self,
            req: &sp_query::scan::MetricSelection,
        ) -> Result<Box<dyn sp_query::scan::MetricIterator + '_>, sp_query::syntax::QueryError>
        {
            let compiled = CompiledMatcherSet::compile(&req.profile, &req.matchers)?;
            let edition = req.profile.regex_edition()?;
            let mut exec_scope =
                sp_goregex::ExecuteScope::new(edition, sp_goregex::Limits::default()).map_err(
                    |_| {
                        sp_query::syntax::QueryError::fault(sp_model::Fault::from(
                            sp_model::Cause::QuotaExceeded,
                        ))
                    },
                )?;
            let snap = self.data.read().unwrap().clone();
            let mut matched = Vec::new();
            for s in snap {
                if !compiled.matches(&s.labels, &mut exec_scope)? {
                    continue;
                }
                let samples: Vec<Sample> = s
                    .samples
                    .iter()
                    .filter(|p| p.time_ns >= req.start_ns && p.time_ns < req.end_ns)
                    .cloned()
                    .collect();
                if !samples.is_empty() {
                    matched.push(Series {
                        project: s.project,
                        labels: s.labels,
                        samples,
                        drop_name: false,
                    });
                }
            }
            struct OwnedIter {
                series: Vec<Series>,
                pos: usize,
            }
            impl sp_query::scan::MetricIterator for OwnedIter {
                fn next_series(&mut self) -> Result<Option<Series>, sp_query::syntax::QueryError> {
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
            Ok(Box::new(OwnedIter {
                series: matched,
                pos: 0,
            }))
        }
    }

    let base_t = 1_000_000_000_000i64;
    let shared_series = Arc::new(RwLock::new(vec![series_with_samples(
        project,
        "req_latency_ms",
        "node-1",
        &[(base_t, 120.0)],
    )]));

    let stop = Arc::new(AtomicBool::new(false));
    let ingested = Arc::new(AtomicU64::new(0));
    let ingest_data = Arc::clone(&shared_series);
    let ingest_stop = Arc::clone(&stop);
    let ingest_count = Arc::clone(&ingested);

    // Background ingest thread pushing > 100 records/s concurrently.
    let ingest_handle = std::thread::spawn(move || {
        let mut seq = 1u64;
        while !ingest_stop.load(Ordering::Relaxed) {
            {
                let mut guard = ingest_data.write().unwrap();
                let ts = base_t + (seq as i64) * 1_000_000;
                guard[0]
                    .samples
                    .push(Sample::from_f64(ts, 120.0 + (seq % 50) as f64));
                if guard[0].samples.len() > 256 {
                    guard[0].samples.drain(..128);
                }
            }
            ingest_count.fetch_add(1, Ordering::Relaxed);
            seq += 1;
            std::thread::sleep(std::time::Duration::from_millis(5)); // ~200 rec/s
        }
    });

    // Evaluate 120 rule evaluations across 10 rules (12 grid steps each) while ingest runs.
    let rules: Vec<Rule> = (0u8..10)
        .map(|i| {
            let mut r = make_alert_rule(project, id_from(100 + i), "req_latency_ms > 100", 0, 0);
            r.interval_ns = 1_000_000_000; // 1s
            r
        })
        .collect();

    let src = SharedMetricSource {
        project,
        data: Arc::clone(&shared_series),
    };
    let mut metrics: BTreeMap<Id, &dyn MetricSource> = BTreeMap::new();
    metrics.insert(project, &src);
    let logs: BTreeMap<Id, &dyn LogSource> = BTreeMap::new();

    let start = Instant::now();
    let mut evals_done = 0u64;
    for step in 0..12i64 {
        let now_ns = base_t + step * 1_000_000_000;
        for rule in &rules {
            let rep = scheduler
                .run_once(
                    &scope,
                    &scope,
                    rule,
                    now_ns,
                    Mono::from_nanos(step as u64 + 1),
                    lease,
                    store.as_ref(),
                    Some(fencer.as_ref()),
                    &NoopEvidenceChecker,
                    revalidator.as_ref(),
                    &metrics,
                    &logs,
                )
                .unwrap();
            evals_done += rep.committed_ns.len() as u64;
        }
    }
    let elapsed = start.elapsed();
    // Ensure at least ~150ms elapsed or wait briefly so ingest thread records >= 20 samples (~>=100/s).
    while ingested.load(Ordering::Relaxed) < 20 {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let total_elapsed = start.elapsed();
    stop.store(true, Ordering::Relaxed);
    ingest_handle.join().unwrap();

    let evals_per_min = (evals_done as f64) / elapsed.as_secs_f64().max(0.001) * 60.0;
    let ingest_per_sec =
        (ingested.load(Ordering::Relaxed) as f64) / total_elapsed.as_secs_f64().max(0.001);
    eprintln!(
        "O108-1 rules benchmark: {evals_done} evals in {:?} ({evals_per_min:.1} evals/min), concurrent ingest: {} recs ({ingest_per_sec:.1} rec/s)",
        elapsed,
        ingested.load(Ordering::Relaxed)
    );
    for rule in &rules {
        let st = store.read_state(&scope, rule.id).unwrap();
        assert_eq!(
            st.health,
            RuleHealth::Ok,
            "every rule must complete healthily"
        );
        assert!(
            !st.series.is_empty(),
            "every rule must evaluate firing series from live ingested samples"
        );
    }
    assert_eq!(evals_done, 120);
    assert!(
        evals_per_min >= 100.0,
        "expected >= 100 rule evals/min, got {evals_per_min:.1}"
    );
    assert!(
        ingest_per_sec >= 100.0,
        "expected >= 100 rec/s concurrent ingest, got {ingest_per_sec:.1}"
    );
}

// obligation: C07-6
// obligation: D7.2-12
// obligation: D8-8
#[test]
fn logql_rules_histogram_conflict_gap_reset_and_condition_join_guard() {
    let reg = Registry::builtin();
    let logql_fs = reg.default_feature_set_id(PROFILE_LOGQL_3_5_2).unwrap();
    let org = id_from(120);
    let principal = id_from(121);
    let project = id_from(122);
    let group = id_from(123);
    let epoch = PolicyEpoch::new(1);
    let scope = issue_scope(
        org,
        principal,
        epoch,
        &[
            (project, Permission::TelemetryRead),
            (project, Permission::RulesWrite),
        ],
        &[],
    );
    let reval = AtomicEpochRevalidator::new(epoch);
    let fencer = StaticFencer::new(group, 1);
    let lease = FenceToken {
        group,
        term: 1,
        leader_id: id_from(124),
    };
    let pool = Arc::new(MemoryPool::new(Limits::default().global_memory_bytes));
    let evaluator =
        RuleEvaluator::new(reg.clone(), Limits::default(), pool).with_producer(make_producer());
    let store = InMemoryRuleStore::new();

    // 1. LogQL alert rule end-to-end.
    let logql_rule = Rule {
        id: id_from(125),
        project,
        version: 1,
        kind: RuleKind::Alert,
        profile: PROFILE_LOGQL_3_5_2.to_owned(),
        feature_set: logql_fs,
        expression: r#"sum by (app) (count_over_time({app="api"}[30s])) > 0"#.to_owned(),
        interval_ns: 10_000_000_000,
        for_ns: 10_000_000_000,
        keep_firing_for_ns: 0,
        missing_data: MissingData::Error,
        severity: "error".to_owned(),
        record_name: String::new(),
        labels: Vec::new(),
        budget: RequestBudget::default(),
    };
    assert!(logql_rule.check(&reg).is_ok());

    let log_src = MemoryLogSource::new(
        project,
        vec![LogEntry {
            project,
            id: id_from(126),
            source: project,
            timestamp_ns: 95_000_000_000,
            multiplicity: 1,
            line: "boom".to_owned(),
            labels: vec![Label {
                name: "app".to_owned(),
                value: "api".to_owned(),
            }],
            stream_labels: vec![Label {
                name: "app".to_owned(),
                value: "api".to_owned(),
            }],
            structured_metadata: Vec::new(),
        }],
    );
    let metrics: BTreeMap<Id, &dyn MetricSource> = BTreeMap::new();
    let mut logs: BTreeMap<Id, &dyn LogSource> = BTreeMap::new();
    logs.insert(project, &log_src);

    let ev1 = evaluator
        .evaluate(
            &scope,
            &logql_rule,
            100_000_000_000,
            100_000_000_000,
            Mono::from_nanos(1),
            lease,
            &store,
            Some(&fencer),
            &NoopEvidenceChecker,
            &reval,
            &metrics,
            &logs,
        )
        .unwrap();
    assert_eq!(ev1.outcome, EvalOutcome::Complete);
    assert_eq!(ev1.members.len(), 1);
    let st1 = store
        .commit_evaluation(&scope, &logql_rule, &ev1, lease)
        .unwrap();
    assert_eq!(
        st1.series.values().next().unwrap().phase,
        AlertPhase::Pending
    );

    // Gap > interval_ns (t=120s after t=100s) MUST restart Pending frontier (stays Pending, not Firing!).
    let ev_gap = evaluator
        .evaluate(
            &scope,
            &logql_rule,
            120_000_000_000,
            120_000_000_000,
            Mono::from_nanos(2),
            lease,
            &store,
            Some(&fencer),
            &NoopEvidenceChecker,
            &reval,
            &metrics,
            &logs,
        )
        .unwrap();
    let st_gap = store
        .commit_evaluation(&scope, &logql_rule, &ev_gap, lease)
        .unwrap();
    assert_eq!(
        st_gap.series.values().next().unwrap().phase,
        AlertPhase::Pending,
        "gap > interval must restart pending hold frontier"
    );

    // Partial log source with MissingData::Error produces EvalOutcome::Error + RuleHealth::Error.
    let mut partial_logs = MemoryLogSource::new(project, Vec::new());
    partial_logs.partial = true;
    logs.insert(project, &partial_logs);
    let ev_partial = evaluator
        .evaluate(
            &scope,
            &logql_rule,
            130_000_000_000,
            130_000_000_000,
            Mono::from_nanos(3),
            lease,
            &store,
            Some(&fencer),
            &NoopEvidenceChecker,
            &reval,
            &metrics,
            &logs,
        )
        .unwrap();
    assert_eq!(ev_partial.outcome, EvalOutcome::Error);
    let st_err = store
        .commit_evaluation(&scope, &logql_rule, &ev_partial, lease)
        .unwrap();
    assert_eq!(st_err.health, RuleHealth::Error);
    assert_eq!(
        st_err.series.values().next().unwrap().phase,
        AlertPhase::Pending
    );

    // 2. Histogram recording rule conflict detection: two different histograms at same (rule, version, at) -> Conflict!
    let rec_rule = make_recording_rule(project, id_from(130), "hist_metric", "job:hist:rec");
    let make_hist = |sum: f64| NativeHistogram {
        schema: 0,
        zero_threshold_bits: 0,
        sum_bits: sum.to_bits(),
        reset_hint: CounterResetHint::Unknown,
        positive_spans: vec![HistogramSpan {
            offset: 1,
            length: 1,
        }],
        negative_spans: Vec::new(),
        custom_bounds_bits: Vec::new(),
        stale: false,
        flavor: HistogramFlavor::Integer {
            count: 2,
            zero_count: 0,
            positive_buckets: IntegerBuckets::Absolute(vec![2]),
            negative_buckets: IntegerBuckets::Absolute(Vec::new()),
        },
    };
    let mut hist_eval_a = sp_rules::Evaluation {
        org,
        project,
        rule_id: rec_rule.id,
        version: 1,
        at_ns: 100_000_000_000,
        observed_at_ns: 100_000_000_000,
        mode: EvalMode::Live,
        kind: RuleKind::Recording,
        signal: sp_model::Signal::Metric,
        definition: rec_rule.digest(),
        lease,
        outcome: EvalOutcome::Complete,
        reason: String::new(),
        recovery_blocked: false,
        cursors: Vec::new(),
        members: Vec::new(),
        recorded: vec![sp_rules::RecordedSample {
            labels: vec![Label {
                name: "host".to_owned(),
                value: "h1".to_owned(),
            }],
            float_bits: 0,
            histogram: Some(make_hist(10.0)),
            start_timestamp_ns: None,
        }],
        producer: Some(make_producer()),
        recording_intents: Vec::new(),
        condition_intents: Vec::new(),
    };
    let mut hist_eval_b = hist_eval_a.clone();
    hist_eval_b.recorded[0].histogram = Some(make_hist(99.0));
    assert_ne!(hist_eval_a.payload_digest(), hist_eval_b.payload_digest());
    store
        .commit_evaluation(&scope, &rec_rule, &hist_eval_a, lease)
        .unwrap();
    assert_eq!(
        store
            .commit_evaluation(&scope, &rec_rule, &hist_eval_b, lease)
            .unwrap_err()
            .code(),
        Code::Conflict
    );
    // Partial recording evaluation emits zero batches/intents.
    hist_eval_a.at_ns = 110_000_000_000;
    hist_eval_a.outcome = EvalOutcome::Unknown;
    let batches_before = store.recording_batches().len();
    store
        .commit_evaluation(&scope, &rec_rule, &hist_eval_a, lease)
        .unwrap();
    assert_eq!(store.recording_batches().len(), batches_before);

    // 3. Conditions join_condition / observe_condition refuse recovery from unhealthy evaluations (`D7.2-12`).
    let cond_id = id_from(140);
    let ep = id_from(141);
    let firing = reduce_condition(
        &sp_rules::ConditionState::empty(cond_id),
        &ConditionEventInput {
            condition_id: cond_id,
            epoch: ep,
            sequence: 1,
            at_ns: 100_000_000_000,
            status: "firing".to_owned(),
            severity: "critical".to_owned(),
            labels: Vec::new(),
            links: Vec::new(),
        },
    )
    .unwrap();
    for bad_status in ["recovering", "recovered", "resolved"] {
        let ev = ConditionEventInput {
            condition_id: cond_id,
            epoch: ep,
            sequence: 2,
            at_ns: 110_000_000_000,
            status: bad_status.to_owned(),
            severity: "critical".to_owned(),
            labels: Vec::new(),
            links: Vec::new(),
        };
        let bad_obs = ConditionObservation {
            at_ns: 110_000_000_000,
            health: RuleHealth::Unknown,
            reason: "partial_result".to_owned(),
        };
        assert_eq!(
            join_condition(&firing, &ev, &bad_obs).unwrap_err().code(),
            Code::Invalid
        );
    }
    let stale_obs = observe_condition(
        &firing,
        &ConditionObservation {
            at_ns: 110_000_000_000,
            health: RuleHealth::Unknown,
            reason: "producer_stale".to_owned(),
        },
    )
    .unwrap();
    assert_eq!(stale_obs.phase, ConditionPhase::Firing);
    assert_eq!(stale_obs.freshness, ConditionFreshness::Stale);
}

fn sim_rules_fencing_and_holds(world: &mut World<()>) -> Result<(), String> {
    let trace = world.trace().clone();
    let rng = world.rng();
    let org = id_from(150);
    let principal = id_from(151);
    let project = id_from(152);
    let group = id_from(153);
    let alert_id = id_from(154);
    let rec_id = id_from(155);
    let epoch = PolicyEpoch::new(1);
    let scope = issue_scope(
        org,
        principal,
        epoch,
        &[
            (project, Permission::TelemetryRead),
            (project, Permission::RulesWrite),
        ],
        &[],
    );
    let reval = AtomicEpochRevalidator::new(epoch);
    let reg = Registry::builtin();
    let pool = Arc::new(MemoryPool::new(Limits::default().global_memory_bytes));
    let evaluator = RuleEvaluator::new(reg, Limits::default(), pool).with_producer(make_producer());
    let store = InMemoryRuleStore::new();
    let alert_rule = make_alert_rule(project, alert_id, "up == 0", 20, 10);
    let rec_rule = make_recording_rule(project, rec_id, "up", "job:up:sim");

    let mut term = 1u64;
    let fencer = StaticFencer::new(group, term);
    let mut active_term = term;
    let mut prev_alert_phase: Option<AlertPhase> = None;

    for step in 0..30u64 {
        let eval_at_ns = 100_000_000_000i64 + (step as i64) * 10_000_000_000i64;
        // Randomly step leader term forward to depose stale workers.
        if rng.next_u64().is_multiple_of(5) {
            term += 1;
            fencer.advance_term(term);
            active_term = term;
        }
        let valid_lease = FenceToken {
            group,
            term: active_term,
            leader_id: id_from(160),
        };
        let stale_lease = FenceToken {
            group,
            term: active_term.saturating_sub(1),
            leader_id: id_from(161),
        };

        let is_firing_sample = !rng.next_u64().is_multiple_of(3);
        let is_partial = rng.next_u64().is_multiple_of(4);
        let sample_val = if is_firing_sample { 0.0 } else { 1.0 };
        let mut src = MemoryMetricSource::new(
            project,
            vec![series_with_samples(
                project,
                "up",
                "h1",
                &[(eval_at_ns, sample_val)],
            )],
        );
        src.partial = is_partial;
        let mut metrics: BTreeMap<Id, &dyn MetricSource> = BTreeMap::new();
        metrics.insert(project, &src);
        let logs: BTreeMap<Id, &dyn LogSource> = BTreeMap::new();

        // Stale lease MUST always fail with Code::Stale when term > 1 (`C07-6`, `D8-8`).
        if active_term > 1 {
            let stale_err = evaluator
                .evaluate(
                    &scope,
                    &alert_rule,
                    eval_at_ns,
                    eval_at_ns,
                    Mono::from_nanos(step + 1),
                    stale_lease,
                    &store,
                    Some(&fencer),
                    &NoopEvidenceChecker,
                    &reval,
                    &metrics,
                    &logs,
                )
                .expect_err("stale lease must be rejected");
            if stale_err.code() != Code::Stale {
                return Err(format!(
                    "expected Stale for deposed lease, got {stale_err:?}"
                ));
            }
        }

        // Valid leader evaluates and commits alert rule.
        let ev = evaluator
            .evaluate(
                &scope,
                &alert_rule,
                eval_at_ns,
                eval_at_ns,
                Mono::from_nanos(step + 1),
                valid_lease,
                &store,
                Some(&fencer),
                &NoopEvidenceChecker,
                &reval,
                &metrics,
                &logs,
            )
            .map_err(|e| format!("alert evaluate step {step}: {e}"))?;

        if is_partial && ev.outcome == EvalOutcome::Complete {
            return Err(format!(
                "step {step}: partial source must never produce Complete alert evaluation"
            ));
        }
        let st = store
            .commit_evaluation(&scope, &alert_rule, &ev, valid_lease)
            .map_err(|e| format!("alert commit step {step}: {e}"))?;
        let cur_phase = st.series.values().next().map(|s| s.phase);
        // Partial/unhealthy evaluation must never implicitly recover a Firing alert (`D8-8`).
        if is_partial
            && prev_alert_phase == Some(AlertPhase::Firing)
            && cur_phase != Some(AlertPhase::Firing)
        {
            return Err(format!(
                "step {step}: partial source implicitly transitioned Firing -> {cur_phase:?}"
            ));
        }
        prev_alert_phase = cur_phase;

        // First-committed-payload-wins: idempotent re-commit succeeds, differing payload conflicts (`C07-6`).
        let _ = store
            .commit_evaluation(&scope, &alert_rule, &ev, valid_lease)
            .map_err(|e| format!("idempotent re-commit step {step}: {e}"))?;
        let mut conflicting = ev.clone();
        conflicting.reason = format!("altered-step-{step}");
        match store.commit_evaluation(&scope, &alert_rule, &conflicting, valid_lease) {
            Err(f) if f.code() == Code::Conflict => {}
            other => {
                return Err(format!(
                    "step {step}: conflicting payload at same (rule, version, at) must fail Conflict, got {other:?}"
                ));
            }
        }

        // Also exercise recording rule idempotency and partial-emits-nothing on healthy vs partial ticks.
        let rec_ev = evaluator
            .evaluate(
                &scope,
                &rec_rule,
                eval_at_ns,
                eval_at_ns,
                Mono::from_nanos(step + 1),
                valid_lease,
                &store,
                Some(&fencer),
                &NoopEvidenceChecker,
                &reval,
                &metrics,
                &logs,
            )
            .map_err(|e| format!("rec evaluate step {step}: {e}"))?;
        let before_batches = store.recording_batches().len();
        store
            .commit_evaluation(&scope, &rec_rule, &rec_ev, valid_lease)
            .map_err(|e| format!("rec commit step {step}: {e}"))?;
        if is_partial && store.recording_batches().len() != before_batches {
            return Err(format!(
                "step {step}: partial recording evaluation must not emit batches"
            ));
        }
        trace.event(
            "rules_sim",
            format_args!("step={step} term={active_term} partial={is_partial} phase={cur_phase:?}"),
        );
    }
    Ok(())
}

// obligation: C07-6, D8-8 kind=sim suite=rules-fencing-sim
#[test]
fn rule_evaluation_fencing_first_commit_wins_and_alert_holds_sim_campaign() {
    let suite = Suite::new("rules-fencing-sim", sim_rules_fencing_and_holds);
    if std::env::var_os("SP_SIM_CAMPAIGN").is_none() {
        sim::check_deterministic(&suite, 0).expect("rules-fencing-sim must be deterministic");
    }
    sim::evidence(&suite, 0..16);
}
