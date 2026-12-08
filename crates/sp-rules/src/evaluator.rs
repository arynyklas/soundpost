// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Sans-IO fenced rule evaluator enforcing `AllowPartial=false` (`D7.2-12`),
//! immutable scheduled grid timestamps (`C07-6`), first-commit-wins replay (`D8-8`),
//! and explicit `Unknown`/`Error` outcomes without implicit recovery.

use std::collections::BTreeMap;
use std::sync::Arc;

use sp_auth::{Permission, Scope};
use sp_model::{Cause, Code, Fault, Id, InvalidReason, Label};
use sp_query::logql::LogOrder;
use sp_query::ops::{Completeness, QueryRequest, ScopeRevalidator, execute_query};
use sp_query::profile::Registry;
use sp_query::scan::{LogSource, MetricSource};
use sp_query::scheduler::{Limits, MemoryPool};
use sp_query::syntax::QueryError;
use sp_query::value::{Evaluation as QueryEvaluation, ResultKind};
use sp_sim::Mono;

use crate::commit::{Fencer, RuleStore};
use crate::recording::build_recording_batches;
use crate::reducer::reduce;
use crate::types::{
    EvalMode, EvalOutcome, Evaluation, FenceToken, MissingData, RecordedSample, RecordingIntent,
    RecordingProducer, Rule, RuleKind, RuleState, derive_id,
};

/// Input completeness evidence reported by an external producer/loss/gap checker.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Evidence {
    pub incomplete: bool,
    pub reason: String,
}

/// Checks whether telemetry input over `[from_ns, to_ns]` has declared loss or stale producers.
pub trait EvidenceChecker: Send + Sync {
    fn check(
        &self,
        scope: &Scope,
        project: Id,
        from_ns: i64,
        to_ns: i64,
    ) -> Result<Evidence, Fault>;
}

/// Default evidence checker reporting complete input.
pub struct NoopEvidenceChecker;

impl EvidenceChecker for NoopEvidenceChecker {
    fn check(
        &self,
        _scope: &Scope,
        _project: Id,
        _from_ns: i64,
        _to_ns: i64,
    ) -> Result<Evidence, Fault> {
        Ok(Evidence::default())
    }
}

/// Sans-IO rule evaluator over `sp-query` and a fenced [`RuleStore`].
pub struct RuleEvaluator {
    registry: Registry,
    limits: Limits,
    pool: Arc<MemoryPool>,
    producer: Option<RecordingProducer>,
}

impl RuleEvaluator {
    pub fn new(registry: Registry, limits: Limits, pool: Arc<MemoryPool>) -> Self {
        Self {
            registry,
            limits,
            pool,
            producer: None,
        }
    }

    pub fn with_producer(mut self, producer: RecordingProducer) -> Self {
        self.producer = Some(producer);
        self
    }

    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Evaluates `rule` at immutable scheduled grid time `at_ns` under leadership `lease`.
    ///
    /// - Always executes with `allow_partial: false` (`D7.2-12`).
    /// - If `(rule.id, rule.version, at_ns)` is already committed, returns the committed
    ///   evaluation verbatim (rejecting with `Conflict` if definition digest changed).
    /// - Uses `at_ns` (never `now_ns`) as the evaluation timestamp (`C07-6`, `D8-8`).
    /// - Incomplete/partial/unavailable query results produce explicit `Unknown` or `Error`
    ///   outcomes according to `rule.missing_data` — NEVER an empty vector that would recover firing alerts!
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate(
        &self,
        scope: &Scope,
        rule: &Rule,
        at_ns: i64,
        now_ns: i64,
        mono_now: Mono,
        lease: FenceToken,
        store: &dyn RuleStore,
        fencer: Option<&dyn Fencer>,
        evidence: &dyn EvidenceChecker,
        revalidator: &dyn ScopeRevalidator,
        metric_sources: &BTreeMap<Id, &dyn MetricSource>,
        log_sources: &BTreeMap<Id, &dyn LogSource>,
    ) -> Result<Evaluation, Fault> {
        rule.validate()?;
        if !scope.allows(rule.project, Permission::TelemetryRead) {
            return Err(Fault::from(Cause::NotFound));
        }
        if at_ns < 0 || at_ns % rule.interval_ns != 0 || lease.term == 0 {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        if rule.kind == RuleKind::Recording && self.producer.is_none() {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        if let Some(f) = fencer {
            f.validate_fence(lease)?;
        }

        let definition = rule.digest();
        if let Some(committed) = store.read_evaluation(scope, rule.id, rule.version, at_ns)? {
            if committed.definition != definition {
                return Err(Fault::from(Cause::Conflict));
            }
            return Ok(committed);
        }

        let state = store.read_state(scope, rule.id)?;
        if state.version > rule.version {
            return Err(Fault::from(Cause::ReadBehind));
        }
        let current = if state.version == rule.version {
            if state.definition != definition {
                return Err(Fault::from(Cause::Conflict));
            }
            if let Some(applied) = state.applied
                && at_ns <= applied.at_ns
            {
                return Err(Fault::from(Cause::ReadBehind));
            }
            state
        } else {
            RuleState {
                org: scope.org(),
                project: rule.project,
                rule_id: rule.id,
                version: rule.version,
                definition,
                revision: state.revision,
                applied: None,
                series: BTreeMap::new(),
                cursors: Vec::new(),
                health: crate::types::RuleHealth::Ok,
                reason: String::new(),
                sequence: state.sequence,
                replays: state.replays,
                missed: state.missed,
            }
        };

        if at_ns > now_ns {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        let mut mode = EvalMode::Live;
        if now_ns.saturating_sub(at_ns) >= rule.interval_ns {
            mode = EvalMode::Backfill;
            for w in &current.replays {
                if w.from_ns <= at_ns && at_ns <= w.to_ns {
                    mode = EvalMode::Replay;
                }
            }
        }

        let mut ev = Evaluation {
            org: scope.org(),
            project: rule.project,
            rule_id: rule.id,
            version: rule.version,
            at_ns,
            observed_at_ns: now_ns,
            mode,
            kind: rule.kind,
            signal: rule.signal(),
            definition,
            lease,
            outcome: EvalOutcome::Complete,
            reason: String::new(),
            recovery_blocked: false,
            cursors: Vec::new(),
            members: Vec::new(),
            recorded: Vec::new(),
            producer: if rule.kind == RuleKind::Recording {
                self.producer.clone()
            } else {
                None
            },
            recording_intents: Vec::new(),
            condition_intents: Vec::new(),
        };

        let lang = rule
            .language()
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let req = QueryRequest {
            language: lang,
            profile: rule.profile.clone(),
            feature_set: rule.feature_set.clone(),
            expression: rule.expression.clone(),
            projects: vec![rule.project],
            evaluation: QueryEvaluation {
                instant: true,
                time_ns: at_ns,
                start_ns: at_ns,
                end_ns: at_ns,
                step_ns: 0,
            },
            // Hard contract invariant (`D7.2-12`): rule evaluation NEVER permits partial reads.
            allow_partial: false,
            order: LogOrder::Backward,
            limit: 0,
            budget: rule.budget,
            restricted_source: None,
            min_cursors: current.cursors.clone(),
        };

        match execute_query(
            scope,
            &req,
            &self.registry,
            &self.limits,
            &self.pool,
            revalidator,
            mono_now,
            metric_sources,
            log_sources,
        ) {
            Err(qerr) => {
                let (outcome, reason) = classify_query_error(&qerr, rule)?;
                ev.outcome = outcome;
                ev.reason = reason;
            }
            Ok(resp) => {
                if let Some(pr) = resp.projects.first() {
                    ev.cursors = pr.watermarks.clone();
                    if let Some(ref fail) = pr.failure {
                        let (outcome, reason) = classify_query_error(fail, rule)?;
                        ev.outcome = outcome;
                        ev.reason = reason;
                    } else if pr.completeness != Completeness::Complete {
                        ev.outcome = missing_outcome(rule.missing_data);
                        ev.reason = "partial_result".to_owned();
                    } else if let Some(ref val) = pr.value {
                        if val.partial {
                            ev.outcome = missing_outcome(rule.missing_data);
                            ev.reason = "partial_result".to_owned();
                        } else if val.kind != ResultKind::Vector {
                            ev.outcome = EvalOutcome::Error;
                            ev.reason = "non_vector_result".to_owned();
                        } else {
                            match rule.kind {
                                RuleKind::Alert => {
                                    for s in &val.vector {
                                        if !s.samples.is_empty() {
                                            let mut labels: Vec<Label> = s.labels.clone();
                                            labels.sort_by(|a, b| a.name.cmp(&b.name));
                                            ev.members.push(labels);
                                        }
                                    }
                                }
                                RuleKind::Recording => {
                                    for s in &val.vector {
                                        if let Some(sample) = s.samples.first() {
                                            ev.recorded.push(RecordedSample {
                                                labels: s.labels.clone(),
                                                float_bits: sample.float_bits,
                                                histogram: sample.histogram.clone(),
                                                start_timestamp_ns: sample.start_timestamp_ns,
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        ev.outcome = missing_outcome(rule.missing_data);
                        ev.reason = "missing_value".to_owned();
                    }
                } else {
                    ev.outcome = missing_outcome(rule.missing_data);
                    ev.reason = "missing_project_result".to_owned();
                }
            }
        }

        // Check declared loss / stale producer evidence when query completed.
        if ev.outcome == EvalOutcome::Complete {
            let window_ns = rule
                .for_ns
                .saturating_add(rule.keep_firing_for_ns)
                .saturating_add(rule.interval_ns);
            let from_ns = at_ns.saturating_sub(window_ns).max(0);
            let ev_status = evidence.check(scope, rule.project, from_ns, at_ns)?;
            if ev_status.incomplete {
                ev.recovery_blocked = true;
                ev.reason = if ev_status.reason.is_empty() {
                    "incomplete_evidence".to_owned()
                } else {
                    ev_status.reason
                };
            }
        }

        // Populate deterministic recording intents for recording rules.
        if rule.kind == RuleKind::Recording && ev.outcome == EvalOutcome::Complete {
            let batches = build_recording_batches(&ev, rule)?;
            for b in batches {
                let intent_id = derive_id("recording-intent", &[b.batch_id.as_bytes()]);
                ev.recording_intents.push(RecordingIntent {
                    intent_id,
                    batch_id: b.batch_id,
                    route_slot: b.route_slot.get(),
                    record_count: b.records.len(),
                    payload_digest: b.payload_digest,
                });
            }
        }

        // Preview condition intents via pure reducer so `Evaluation` carries deterministic intents.
        let transition = reduce(&current, &ev, rule)?;
        ev.condition_intents = transition.conditions;

        Ok(ev)
    }
}

fn missing_outcome(policy: MissingData) -> EvalOutcome {
    match policy {
        MissingData::Unknown => EvalOutcome::Unknown,
        MissingData::Error => EvalOutcome::Error,
    }
}

fn classify_query_error(err: &QueryError, rule: &Rule) -> Result<(EvalOutcome, String), Fault> {
    match err {
        QueryError::Language(_) | QueryError::Profile(_) | QueryError::MetricPipeline { .. } => {
            Ok((EvalOutcome::Error, "query_language_error".to_owned()))
        }
        QueryError::Fault(f) => match f.code() {
            Code::NotFound | Code::Forbidden | Code::Unauthenticated => Err(*f),
            Code::Cancelled => Err(*f),
            Code::Unavailable | Code::Timeout | Code::Stale => Ok((
                missing_outcome(rule.missing_data),
                f.code().as_str().to_owned(),
            )),
            Code::Quota
            | Code::TooLarge
            | Code::Invalid
            | Code::Unsupported
            | Code::Conflict
            | Code::Corrupt => Ok((EvalOutcome::Error, f.code().as_str().to_owned())),
        },
    }
}
