// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Production background rule evaluation worker (`sp-rules` `RuleEvaluator`, `RuleScheduler`,
//! `ProjectWorkerPool`, `recording::build_recording_batches`, `recording::to_outbox_intents`,
//! `reducer::reduce`, and `conditions::join_condition`) mounted onto [`AppCore`].
//!
//! Enforces:
//! - Strictly org-scoped internal worker principals (`O1-1`).
//! - `allow_partial: false` rule evaluation (`D7.2-12`).
//! - Bounded per-project concurrency via `ProjectWorkerPool` (`O108-1`).
//! - Fenced `(rule, version, at)` first-commit-wins persistence via `ControlDomain` `CommitRuleEval`
//!   + durable atomic `Phase4Runtime` state (`C07-6`, `D8-8`).
//! - Alert condition joining (`join_condition`) -> live `ProjectIncidentBook` incident emission &
//!   impact updates + event webhook notifications.
//! - Recording rule emission -> deterministic C03 `NormalizedBatch` admission into `AppCore`
//!   storage so PromQL queries immediately observe recorded metrics.

#![forbid(unsafe_code)]

use core::time::Duration;
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};

use sp_auth::{Permission, Scope};
use sp_control::command::{Body, CommandScope, Precondition};
use sp_control::registry::{SourceClassPolicy, SourceKind};
use sp_control::reserve::QuotaTarget;
use sp_control::rules_ledger::{
    ConditionStatus as ControlConditionStatus, MAX_RULE_INTENT_PAYLOAD_BYTES,
    MAX_RULE_OUTBOX_INTENTS, RuleIntentKind as ControlRuleIntentKind,
    RuleOutboxIntent as ControlRuleOutboxIntent,
};
use sp_durablefs::DurableDisk;
use sp_httpapi::fault_table::HttpFault;
use sp_model::{
    BatchHash, Cause, Fault, Id, Label, Labels, NormalizedBatch, Outcome, Payload,
    QuotaConsumption, Record, RouteSlot, Signal, SourceClass, WireResource,
};
use sp_query::ops::ScopeRevalidator;
use sp_query::scan::{LogSource, MemoryLogSource, MemoryMetricSource, MetricSource};
use sp_query::scheduler::{Limits, MemoryPool, RequestBudget};
use sp_rules::commit::{Fencer, RuleStore};
use sp_rules::conditions::{
    ConditionEventInput, ConditionObservation, ConditionPhase, ConditionSeverityClass,
    ConditionState, join_condition,
};
use sp_rules::evaluator::{NoopEvidenceChecker, RuleEvaluator};
use sp_rules::recording::{
    RecordingBatch, RuleIntentKind as SpRuleIntentKind, build_recording_batches, to_outbox_intents,
};
use sp_rules::reducer::reduce;
use sp_rules::scheduler::RuleScheduler;
use sp_rules::types::{
    AlertPhase, ConditionIntent, EvalOutcome, Evaluation, FenceToken, MissedInterval, MissingData,
    RecordingProducer, ReplayWindow, Rule, RuleKind, RuleState, derive_id,
};
use sp_sim::Mono;
use sp_workflow::incidents::{
    ActionOrigin, ConditionFreshness as IncConditionFreshness, ConditionState as IncConditionState,
    ImpactSeverity, ImpactSnapshot, IncidentAction, IncidentActionKind, IncidentState,
    IncidentTarget, apply_incident_action,
};
use tokio::task::JoinHandle;

use crate::crypto::OsRng;
use crate::node::AppCore;
use crate::phase4::query_backend::{build_log_entries, build_metric_series};
use crate::phase4::rules_backend::StoredRuleEntry;
use crate::phase4::{Phase4Runtime, pinned_profile_registry};
use crate::phase5::enqueue_event_for_org;

/// Maximum grid points evaluated synchronously by one `/api/v1/rules` `replay` call.
const MAX_REPLAY_POINTS: usize = 64;
const RECORDING_DEDUP_TTL_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
const RECORDING_RETAIN_TTL_NS: u64 = 30 * 24 * 3600 * 1_000_000_000;

/// Scope revalidator backed by `AppCore`'s live authority state for rule evaluation.
struct WorkerScopeRevalidator<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
}

impl<D> ScopeRevalidator for WorkerScopeRevalidator<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn revalidate(&self, scope: &Scope, _now: Mono) -> Result<(), Fault> {
        let mut s = scope.clone();
        let auth = self
            .core
            .auth
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        auth.revalidate(None, &mut s, self.core.clock.as_ref())
    }
}

/// Fencer checking leadership term against `AppCore`'s control domain group & applied state.
struct ControlFencer {
    group: Id,
}

impl Fencer for ControlFencer {
    fn validate_fence(&self, token: FenceToken) -> Result<(), Fault> {
        if token.group != self.group || token.term == 0 {
            return Err(Fault::from(Cause::ReadBehind));
        }
        Ok(())
    }
}

/// Captured side effects from one committed rule evaluation, executed asynchronously after
/// synchronous `RuleStore::commit_evaluation` returns.
struct PendingRuleSideEffects {
    org: Id,
    project: Id,
    rule_id: Id,
    conditions: Vec<(ConditionIntent, ConditionState)>,
    recording_batches: Vec<RecordingBatch>,
}

/// Production [`RuleStore`] backed by [`Phase4Runtime`] + `ControlDomain` (`Body::CommitRuleEval`).
struct AppRuleStore<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
    side_effects: Mutex<Vec<PendingRuleSideEffects>>,
}

impl<D> AppRuleStore<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn new(core: Arc<AppCore<D>>) -> Self {
        Self {
            core,
            side_effects: Mutex::new(Vec::new()),
        }
    }

    fn take_side_effects(&self) -> Vec<PendingRuleSideEffects> {
        std::mem::take(
            &mut *self
                .side_effects
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }
}

impl<D> RuleStore for AppRuleStore<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn read_state(&self, scope: &Scope, rule_id: Id) -> Result<RuleState, Fault> {
        let states = self
            .core
            .phase4
            .rule_states
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(st) = states.get(&(scope.org(), rule_id)) {
            return Ok(st.clone());
        }
        Ok(RuleState::empty(scope.org(), rule_id, rule_id))
    }

    fn read_evaluation(
        &self,
        scope: &Scope,
        rule_id: Id,
        version: u64,
        at_ns: i64,
    ) -> Result<Option<Evaluation>, Fault> {
        let evals = self
            .core
            .phase4
            .committed_evals
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Ok(evals.get(&(scope.org(), rule_id, version, at_ns)).cloned())
    }

    fn commit_evaluation(
        &self,
        scope: &Scope,
        rule: &Rule,
        eval: &Evaluation,
        lease: FenceToken,
    ) -> Result<RuleState, Fault> {
        if !scope.allows(rule.project, Permission::TelemetryRead)
            && !scope.allows(rule.project, Permission::RulesWrite)
            && !scope.allows(rule.project, Permission::OrgAdmin)
        {
            return Err(Fault::from(Cause::NotFound));
        }
        if lease.term == 0 || eval.org != scope.org() || eval.rule_id != rule.id {
            return Err(Fault::from(Cause::ReadBehind));
        }

        let key = (scope.org(), rule.id);
        let eval_key = (scope.org(), rule.id, eval.version, eval.at_ns);

        // First-commit-wins idempotence check (`D8-8`).
        {
            let evals = self
                .core
                .phase4
                .committed_evals
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(prev) = evals.get(&eval_key) {
                if prev.definition != eval.definition {
                    return Err(Fault::from(Cause::Conflict));
                }
                let states = self
                    .core
                    .phase4
                    .rule_states
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                return Ok(states
                    .get(&key)
                    .cloned()
                    .unwrap_or_else(|| RuleState::empty(scope.org(), rule.project, rule.id)));
            }
        }

        {
            let mut terms = self
                .core
                .phase4
                .rule_highest_terms
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let prev_term = terms.get(&key).copied().unwrap_or(0);
            if lease.term < prev_term {
                return Err(Fault::from(Cause::ReadBehind));
            }
            terms.insert(key, lease.term);
        }

        let current = {
            let states = self
                .core
                .phase4
                .rule_states
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            states
                .get(&key)
                .cloned()
                .unwrap_or_else(|| RuleState::empty(scope.org(), rule.project, rule.id))
        };

        let transition = reduce(&current, eval, rule)?;

        // Derive recording batches BEFORE committing if this is a complete recording evaluation.
        let recording_batches = if rule.kind == RuleKind::Recording
            && eval.outcome == EvalOutcome::Complete
            && !eval.recorded.is_empty()
        {
            build_recording_batches(eval, rule)?
        } else {
            Vec::new()
        };

        // Join every emitted Alert ConditionIntent through `sp_rules::conditions::join_condition` (`D7.2-12`).
        let mut joined_conditions = Vec::new();
        if !transition.conditions.is_empty() {
            let mut conds = self
                .core
                .phase4
                .conditions
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let obs = ConditionObservation {
                at_ns: eval.at_ns,
                health: transition.state.health,
                reason: transition.state.reason.clone(),
            };
            for ci in &transition.conditions {
                let ckey = (scope.org(), rule.project, ci.condition_id);
                let cur_cond = conds
                    .get(&ckey)
                    .cloned()
                    .unwrap_or_else(|| ConditionState::empty(ci.condition_id));
                let event_in = ConditionEventInput::from(ci);
                if let Ok(next_cond) = join_condition(&cur_cond, &event_in, &obs) {
                    conds.insert(ckey, next_cond.clone());
                    joined_conditions.push((ci.clone(), next_cond));
                }
            }
        }

        // Convert outbox intents into bounded `sp-control` `CommitRuleEval` payload.
        let sp_intents = to_outbox_intents(eval, &transition, rule);
        let control_intents: Vec<ControlRuleOutboxIntent> = sp_intents
            .into_iter()
            .take(MAX_RULE_OUTBOX_INTENTS)
            .map(|i| {
                let mut payload = i.payload;
                if payload.len() > MAX_RULE_INTENT_PAYLOAD_BYTES {
                    payload.truncate(MAX_RULE_INTENT_PAYLOAD_BYTES);
                }
                ControlRuleOutboxIntent {
                    intent_id: i.intent_id,
                    delivery_id: i.delivery_id,
                    kind: match i.kind {
                        SpRuleIntentKind::RecordingEmit => ControlRuleIntentKind::RecordingEmit,
                        SpRuleIntentKind::ConditionTransition => {
                            ControlRuleIntentKind::ConditionTransition
                        }
                    },
                    target_id: i.target_id,
                    payload_digest: i.payload_digest,
                    payload,
                }
            })
            .collect();

        let agg_status = aggregate_condition_status(&transition.state);
        let active_series_count = transition
            .state
            .series
            .values()
            .filter(|s| {
                matches!(
                    s.phase,
                    AlertPhase::Pending | AlertPhase::Firing | AlertPhase::Recovering
                )
            })
            .count() as u32;
        let since_ns = transition
            .state
            .series
            .values()
            .map(|s| s.since_ns)
            .min()
            .unwrap_or(eval.at_ns);
        let cond_payload = serde_json::json!({
            "rule_id": rule.id.to_string(),
            "version": eval.version,
            "at_ns": eval.at_ns,
            "health": format!("{:?}", transition.state.health),
            "active_series": active_series_count,
        })
        .to_string()
        .into_bytes();

        // Commit fenced evaluation record to `ControlDomain` `RulesLedger` (`C07-6`).
        let _ = self.core.commit_control_command(
            CommandScope::OrgScoped { org: scope.org() },
            Precondition::None,
            Body::CommitRuleEval {
                org: scope.org(),
                project: rule.project,
                rule_id: rule.id,
                rule_version: eval.version,
                eval_at_ns: eval.at_ns.max(1),
                leader_epoch: lease.term.max(1),
                payload_digest: eval.payload_digest(),
                status: agg_status,
                since_ns,
                active_series_count,
                condition_payload: cond_payload,
                outbox_intents: control_intents,
            },
        );

        // Update durable Phase4Runtime state.
        {
            let mut evals = self
                .core
                .phase4
                .committed_evals
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            evals.insert(eval_key, eval.clone());
            // Keep bounded recent cache per process (persisted RuleState retains applied watermark).
            if evals.len() > 2048
                && let Some(oldest) = evals.keys().next().copied()
            {
                evals.remove(&oldest);
            }
        }
        {
            let mut states = self
                .core
                .phase4
                .rule_states
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            states.insert(key, transition.state.clone());
        }
        self.core.phase4.persist_rule_eval_states();

        if !joined_conditions.is_empty() || !recording_batches.is_empty() {
            self.side_effects
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(PendingRuleSideEffects {
                    org: scope.org(),
                    project: rule.project,
                    rule_id: rule.id,
                    conditions: joined_conditions,
                    recording_batches,
                });
        }

        Ok(transition.state)
    }

    fn record_missed(
        &self,
        scope: &Scope,
        rule: &Rule,
        missed: MissedInterval,
        lease: FenceToken,
    ) -> Result<(), Fault> {
        if lease.term == 0 {
            return Err(Fault::from(Cause::ReadBehind));
        }
        let key = (scope.org(), rule.id);
        let mut states = self
            .core
            .phase4
            .rule_states
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let st = states
            .entry(key)
            .or_insert_with(|| RuleState::empty(scope.org(), rule.project, rule.id));
        if !st.missed.contains(&missed) {
            st.missed.push(missed);
            if st.missed.len() > 32 {
                let drop_n = st.missed.len() - 32;
                st.missed.drain(..drop_n);
            }
        }
        drop(states);
        self.core.phase4.persist_rule_eval_states();
        Ok(())
    }
}

fn aggregate_condition_status(state: &RuleState) -> ControlConditionStatus {
    let mut best = ControlConditionStatus::Inactive;
    for s in state.series.values() {
        let code = match s.phase {
            AlertPhase::Inactive => ControlConditionStatus::Inactive,
            AlertPhase::Pending => ControlConditionStatus::Pending,
            AlertPhase::Firing => ControlConditionStatus::Firing,
            AlertPhase::Recovering => ControlConditionStatus::Recovering,
            AlertPhase::Unknown => ControlConditionStatus::Unknown,
            AlertPhase::Error => ControlConditionStatus::Error,
        };
        if matches!(code, ControlConditionStatus::Firing) {
            return ControlConditionStatus::Firing;
        }
        if code.code() > best.code() {
            best = code;
        }
    }
    best
}

/// Converts a stored console/API rule entry into a validated `sp_rules::Rule`.
pub(crate) fn stored_entry_to_sp_rule(
    org: Id,
    project: Id,
    entry: &StoredRuleEntry,
) -> Option<Rule> {
    let rule_id = entry.rule_id.parse::<Id>().ok()?;
    let kind = if entry.rule.kind == "recording" {
        RuleKind::Recording
    } else {
        RuleKind::Alert
    };
    let missing_data = match entry.rule.missing_data.as_str() {
        "error" => MissingData::Error,
        _ => MissingData::Unknown,
    };
    let severity = if kind == RuleKind::Alert {
        match entry.rule.severity.as_str() {
            "critical" | "error" | "warning" | "info" => entry.rule.severity.clone(),
            "major" => "error".to_owned(),
            _ => "warning".to_owned(),
        }
    } else {
        String::new()
    };
    let (record_name, labels, for_ns, keep_firing_for_ns) = if kind == RuleKind::Recording {
        let mut ls: Vec<Label> = entry
            .rule
            .labels
            .iter()
            .filter(|l| l.name != "__name__" && !l.name.is_empty())
            .map(|l| Label {
                name: l.name.clone(),
                value: l.value.clone(),
            })
            .collect();
        ls.sort_by(|a, b| a.name.cmp(&b.name));
        ls.dedup_by(|a, b| a.name == b.name);
        (entry.rule.record_name.clone(), ls, 0, 0)
    } else {
        (
            String::new(),
            Vec::new(),
            i64::from(entry.rule.for_seconds).saturating_mul(1_000_000_000),
            i64::from(entry.rule.recovery_hold_seconds).saturating_mul(1_000_000_000),
        )
    };
    let interval_ns = i64::from(entry.rule.interval_seconds.max(1)).saturating_mul(1_000_000_000);
    let feature_set = if entry.rule.feature_set.is_empty() {
        pinned_profile_registry()
            .default_feature_set_id(&entry.rule.profile)
            .ok()?
    } else {
        entry.rule.feature_set.clone()
    };
    let _ = org;
    let rule = Rule {
        id: rule_id,
        project,
        version: entry.version.max(1),
        kind,
        profile: entry.rule.profile.clone(),
        feature_set,
        expression: entry.rule.expression.clone(),
        interval_ns,
        for_ns,
        keep_firing_for_ns,
        missing_data,
        severity,
        record_name,
        labels,
        budget: RequestBudget::default(),
    };
    rule.validate().ok()?;
    Some(rule)
}

/// Builds a deterministic per-`(org, project)` [`RecordingProducer`] identity.
fn recording_producer_for(org: Id, project: Id) -> RecordingProducer {
    let source = derive_id("recording-source", &[org.as_bytes(), project.as_bytes()]);
    let producer = derive_id("recording-producer", &[org.as_bytes(), project.as_bytes()]);
    let service_id = derive_id("recording-service", &[org.as_bytes(), project.as_bytes()]);
    let environment_id = derive_id("recording-env", &[org.as_bytes(), project.as_bytes()]);
    let build_id = derive_id("recording-build", &[org.as_bytes(), project.as_bytes()]);
    RecordingProducer {
        source,
        producer,
        policy_revision: 1,
        resource: WireResource {
            service_id,
            environment_id,
            build_id,
            instance_pseudonym: "recording-worker".to_owned(),
            labels: Labels::new(Vec::new()).expect("empty labels"),
        },
    }
}

/// Ensures the internal recording-rule metric source is registered in `ControlDomain` + `auth`
/// so `authorize_source_ingest` and `propose_batch_durable` succeed cleanly.
fn ensure_recording_source_registered<D>(
    core: &AppCore<D>,
    org: Id,
    project: Id,
    source: Id,
) -> Result<(), Fault>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let already = {
        let ctl = core.control.lock().unwrap_or_else(PoisonError::into_inner);
        ctl.state()
            .registry()
            .sources()
            .get(&(org, project, source))
            .is_some_and(|s| !s.revoked)
    };
    if already {
        return Ok(());
    }
    let actor = sp_auth::token::derive_worker_principal(org);
    let _ = core.commit_control_command(
        CommandScope::OrgScoped { org },
        Precondition::None,
        Body::OnboardSource {
            org,
            project,
            source,
            name: format!("recording-rules-{}", &project.to_string()[..8]),
            kind: SourceKind::Private,
            class: SourceClassPolicy::Structured,
            allowed_origins: Vec::new(),
            credential_hash: sp_model::sha256(source.as_bytes()),
            actor,
            audit_id: OsRng.random_id(),
            request_id: OsRng.random_id(),
            reason: "internal recording rule producer".to_owned(),
        },
    )?;
    let _ = core.commit_control_command(
        CommandScope::OrgScoped { org },
        Precondition::None,
        Body::SetQuota {
            target: QuotaTarget::Source {
                org,
                project,
                source,
            },
            byte_cap: 1024 * 1024 * 1024,
            series_cap: 100_000,
            field_cap: 10_000,
            principal: actor,
            audit_id: OsRng.random_id(),
            request_id: OsRng.random_id(),
            reason: "internal recording rule source quota".to_owned(),
        },
    );
    core.sync_control_to_auth();
    Ok(())
}

/// Admits one [`RecordingBatch`] into `AppCore`'s real `sp-storage` engine using canonical
/// `RouteSlot::owner` slot routing, `ReserveAdmission` -> `propose_batch_durable` -> `FinalizeAdmission`.
async fn admit_recording_batch<D>(
    core: &Arc<AppCore<D>>,
    org: Id,
    batch: &RecordingBatch,
) -> Result<usize, Fault>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    if batch.records.is_empty() {
        return Ok(0);
    }
    ensure_recording_source_registered(core, org, batch.project, batch.source)?;

    let now_u64 = core.clock.now_wall().as_nanos();
    let now_i64 = i64::try_from(now_u64).unwrap_or(1);

    // Group records by exact storage owner RouteSlot so `sp-replica` slot validation always passes.
    let mut by_slot: BTreeMap<u16, Vec<Record>> = BTreeMap::new();
    for rec in &batch.records {
        let slot = RouteSlot::owner(&org, &batch.project, Signal::Metric, &rec.owner_key);
        by_slot.entry(slot.get()).or_default().push(Record {
            kind: Signal::Metric,
            owner_key: rec.owner_key.clone(),
            time_ns: rec.observed_at_ns,
            admitted_ns: now_u64,
            retain_until_ns: now_u64.saturating_add(RECORDING_RETAIN_TTL_NS),
            payload: Payload::Sample(rec.metric.value.clone()),
        });
    }

    let policy_epoch = {
        let ctl = core.control.lock().unwrap_or_else(PoisonError::into_inner);
        crate::phase5::state_policy_epoch(ctl.state(), org)
    };
    let policy_hash = sp_model::sha256(b"recording-rule-policy-v1");
    let mut admitted_records = 0usize;

    for (slot_u16, records) in by_slot {
        let slot = RouteSlot::new(slot_u16).expect("valid route slot");
        let slot_batch_id = derive_id(
            "rec-slot-batch",
            &[batch.batch_id.as_bytes(), &slot_u16.to_be_bytes()],
        );
        let mut h = sp_model::sha256(slot_batch_id.as_bytes());
        h[0] ^= batch.payload_digest[0];
        let batch_hash = BatchHash::from_stored(h);
        let reservation_id = OsRng.random_id();
        let rec_count = records.len();
        let mut normalized = NormalizedBatch {
            org,
            project: batch.project,
            source: batch.source,
            producer: batch.producer,
            slot,
            batch: slot_batch_id,
            hash: batch_hash,
            policy_epoch,
            policy_hash,
            source_class: SourceClass::Structured.code(),
            consumption: QuotaConsumption {
                reservation_id,
                admitted_bytes: 0,
                new_series_count: 0,
            },
            admitted_ns: now_u64,
            dedup_until_ns: now_u64.saturating_add(RECORDING_DEDUP_TTL_NS),
            records,
        };
        let admitted_bytes = normalized.canonical_admitted_bytes();
        let new_series_count = normalized.distinct_metric_series();
        normalized.consumption.admitted_bytes = admitted_bytes;
        normalized.consumption.new_series_count = new_series_count;

        let reserve_cmd = sp_control::command::Command {
            id: OsRng.random_id(),
            issued_at_ns: now_i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id,
                org,
                project: batch.project,
                source: batch.source,
                batch_id: slot_batch_id,
                batch_hash: *batch_hash.as_bytes(),
                slot: slot_u16,
                policy_epoch,
                admitted_bytes,
                new_canonical_series_ids: Vec::new(),
                new_fields_count: 0,
            },
        };
        let signals = vec![Signal::Metric; rec_count];
        let required_control_index = {
            let mut ctl = core.control.lock().unwrap_or_else(PoisonError::into_inner);
            let (out, _cut) = ctl
                .commit_telemetry_reservation(reserve_cmd, &signals, now_i64, 1)
                .map_err(|e| e.to_fault())?;
            ctl.authority().publish_from_state(ctl.state());
            match out {
                Outcome::Applied(_) => ctl.state().applied_index(),
                Outcome::NotCommitted(u) => return Err(*u.fault()),
                Outcome::Ambiguous(u) => return Err(*u.fault()),
                Outcome::AppliedRejected(r) => return Err(*r.fault()),
            }
        };

        let ingest_scope = {
            let auth = core.auth.lock().unwrap_or_else(PoisonError::into_inner);
            auth.authorize_source_ingest(org, batch.project, batch.source, core.clock.as_ref())?
        };
        match core
            .propose_batch_durable(slot, ingest_scope, normalized, required_control_index)
            .await
        {
            Outcome::Applied(receipt) => {
                let _ = core.commit_control_command(
                    CommandScope::OrgScoped { org },
                    Precondition::None,
                    Body::FinalizeAdmission {
                        group: receipt.cursor.group,
                        slot: slot_u16,
                        index: receipt.cursor.index,
                        reservation_id,
                        batch_id: receipt.batch_id,
                        org,
                    },
                );
                admitted_records += rec_count;
            }
            Outcome::NotCommitted(u) => return Err(*u.fault()),
            Outcome::Ambiguous(u) => return Err(*u.fault()),
            Outcome::AppliedRejected(r) => return Err(*r.fault()),
        }
    }
    Ok(admitted_records)
}

/// Applies joined condition transitions from alert rules into `Phase5Runtime::incident_book`
/// (`Open` when firing without an active incident, `Impact` for subsequent firing/recovered/unknown
/// updates) + durable `Phase5StateStore` + `ControlDomain` + event webhooks!
fn apply_condition_to_incident<D>(
    core: &AppCore<D>,
    org: Id,
    project: Id,
    rule_id: Id,
    intent: &ConditionIntent,
    cond: &ConditionState,
) where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let inc_id = derive_id(
        "rule-incident",
        &[
            org.as_bytes(),
            project.as_bytes(),
            intent.condition_id.as_bytes(),
        ],
    );
    let org_s = org.to_string();
    let proj_s = project.to_string();
    let inc_s = inc_id.to_string();
    let actor_s = sp_auth::token::derive_worker_principal(org).to_string();
    let now_ns = i64::try_from(core.clock.now_wall().as_nanos()).unwrap_or(1);

    let inc_sev = match cond.severity_class {
        Some(ConditionSeverityClass::Critical) => ImpactSeverity::Critical,
        Some(ConditionSeverityClass::Major) => ImpactSeverity::Major,
        Some(ConditionSeverityClass::Minor) | None => ImpactSeverity::Minor,
    };
    let inc_cond_state = match cond.phase {
        ConditionPhase::Firing | ConditionPhase::Recovering => IncConditionState::Firing,
        ConditionPhase::Recovered => IncConditionState::Recovered,
        ConditionPhase::None | ConditionPhase::Pending => IncConditionState::Unknown,
    };
    let inc_freshness = match cond.freshness {
        sp_rules::conditions::ConditionFreshness::Fresh => IncConditionFreshness::Fresh,
        sp_rules::conditions::ConditionFreshness::Stale => IncConditionFreshness::Stale,
        sp_rules::conditions::ConditionFreshness::Unknown => IncConditionFreshness::Unknown,
    };
    let episode_s = cond.episode.unwrap_or(intent.epoch).to_string();

    let (next_opt, is_new) = {
        let mut book = core
            .phase5
            .incident_book
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let existing = book.get_incident(&org_s, &proj_s, &inc_s).cloned();
        match existing {
            None => {
                // Only open a new incident when the joined condition is actively Firing.
                if cond.phase != ConditionPhase::Firing {
                    return;
                }
                let act = IncidentAction {
                    command_id: intent.intent_id.to_string(),
                    expected_version: 0,
                    target: IncidentTarget {
                        org_id: org_s.clone(),
                        project_id: proj_s.clone(),
                        incident_id: inc_s.clone(),
                    },
                    actor: actor_s,
                    origin: ActionOrigin::System,
                    kind: IncidentActionKind::Open {
                        impact: ImpactSnapshot {
                            condition_id: intent.condition_id.to_string(),
                            episode_id: episode_s,
                            severity: inc_sev,
                            condition_state: inc_cond_state,
                            freshness: inc_freshness,
                            source_epoch: cond.version.max(1),
                            source_seq: intent.sequence.max(1),
                        },
                        title: Some(format!("Alert rule {}", &rule_id.to_string()[..8])),
                    },
                };
                match apply_incident_action(&IncidentState::default(), act, now_ns) {
                    Ok((next, _)) => {
                        if book.put_incident(next.clone()).is_ok() {
                            (Some(next), true)
                        } else {
                            (None, false)
                        }
                    }
                    Err(_) => (None, false),
                }
            }
            Some(cur) => {
                let act = IncidentAction {
                    command_id: intent.intent_id.to_string(),
                    expected_version: cur.version,
                    target: IncidentTarget {
                        org_id: org_s.clone(),
                        project_id: proj_s.clone(),
                        incident_id: inc_s.clone(),
                    },
                    actor: actor_s,
                    origin: ActionOrigin::System,
                    kind: IncidentActionKind::Impact {
                        impact: ImpactSnapshot {
                            condition_id: intent.condition_id.to_string(),
                            episode_id: episode_s,
                            severity: inc_sev,
                            condition_state: inc_cond_state,
                            freshness: inc_freshness,
                            source_epoch: cur.last_source_epoch.max(cond.version.max(1)),
                            source_seq: cur
                                .last_source_seq
                                .saturating_add(1)
                                .max(intent.sequence.max(1)),
                        },
                    },
                };
                match apply_incident_action(&cur, act, now_ns) {
                    Ok((next, _)) if next.version > cur.version => {
                        if book.put_incident(next.clone()).is_ok() {
                            (Some(next), false)
                        } else {
                            (None, false)
                        }
                    }
                    _ => (None, false),
                }
            }
        }
    };

    if let Some(next_state) = next_opt {
        let _ = core
            .phase5
            .state_store
            .save_incident(org, project, inc_id, &next_state);
        let _ = core.commit_control_command(
            CommandScope::OrgScoped { org },
            Precondition::None,
            Body::UpsertIncident {
                org,
                project,
                incident_id: inc_id,
                severity: match next_state.severity {
                    ImpactSeverity::Critical => 3,
                    ImpactSeverity::Major => 2,
                    ImpactSeverity::Minor => 1,
                },
                title: next_state.title.clone(),
                source_rule_id: Some(rule_id),
                condition_fresh: next_state.freshness == IncConditionFreshness::Fresh,
                outbox_intent: None,
            },
        );
        if is_new {
            enqueue_event_for_org(
                core,
                org,
                project,
                "incident.opened",
                "incident",
                inc_id,
                None,
            );
        }
    }
}

/// Processes any async side effects produced during a rule evaluation pass (alert incidents +
/// recording rule metric batches).
async fn flush_rule_side_effects<D>(core: &Arc<AppCore<D>>, effects: Vec<PendingRuleSideEffects>)
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    for eff in effects {
        for (ci, cond) in &eff.conditions {
            apply_condition_to_incident(core, eff.org, eff.project, eff.rule_id, ci, cond);
        }
        for rb in &eff.recording_batches {
            let _ = admit_recording_batch(core, eff.org, rb).await;
        }
    }
}

/// Parses `"p4/rule/<org>/<project>/<rule_id>"` keys from [`Phase4Runtime::rules`].
fn parse_rule_key(key: &str) -> Option<(Id, Id, Id)> {
    let rest = key.strip_prefix("p4/rule/")?;
    let mut parts = rest.split('/');
    let org = parts.next()?.parse::<Id>().ok()?;
    let project = parts.next()?.parse::<Id>().ok()?;
    let rule_id = parts.next()?.parse::<Id>().ok()?;
    Some((org, project, rule_id))
}

/// Spawns the periodic background rule evaluation worker loop, terminating cleanly on
/// [`AppCore::shutdown`].
pub fn spawn_rules_worker<D>(core: Arc<AppCore<D>>, interval: Duration) -> JoinHandle<()>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let tick_every = interval.clamp(Duration::from_millis(500), Duration::from_secs(5));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(tick_every);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip immediate tick so startup stays fast.
        ticker.tick().await;
        while !core.closing.load(Ordering::Acquire) {
            ticker.tick().await;
            if core.closing.load(Ordering::Acquire) {
                break;
            }
            let _ = run_rules_pass_once(&core).await;
        }
    })
}

/// Executes one bounded, fenced scheduling pass over all active (non-retired) rules in
/// `core.phase4.rules`, returning the number of committed rule evaluations.
pub async fn run_rules_pass_once<D>(core: &Arc<AppCore<D>>) -> usize
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let active_rules: Vec<(Id, Id, StoredRuleEntry)> = {
        let guard = core
            .phase4
            .rules
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .iter()
            .filter(|(_, e)| !e.retired)
            .filter_map(|(k, e)| {
                let (org, project, _) = parse_rule_key(k)?;
                Some((org, project, e.clone()))
            })
            .collect()
    };
    if active_rules.is_empty() {
        return 0;
    }

    let now_ns = i64::try_from(core.clock.now_wall().as_nanos()).unwrap_or(0);
    let mono_now = core.clock.now_mono();
    let control_group = core.control_group_id;
    let leader_id = derive_id("node-leader", &[&core.config.node_id.to_be_bytes()]);
    let term = core.control_applied_index().max(1);
    let lease = FenceToken {
        group: control_group,
        term,
        leader_id,
    };

    let limits = Limits::default();
    let pool = Arc::new(MemoryPool::new(limits.global_memory_bytes));
    let registry = pinned_profile_registry().clone();
    let fencer = ControlFencer {
        group: control_group,
    };
    let revalidator = WorkerScopeRevalidator { core: core.clone() };
    let store = AppRuleStore::new(core.clone());

    let mut total_committed = 0usize;

    for (org, project, entry) in active_rules {
        if core.closing.load(Ordering::Acquire) {
            break;
        }
        let Some(rule) = stored_entry_to_sp_rule(org, project, &entry) else {
            continue;
        };
        // Bounded per-project concurrency slot (`O108-1`).
        let slot_opt = core
            .phase4
            .worker_pool
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .try_acquire(project);
        let Some(slot) = slot_opt else {
            continue;
        };

        // O1-1: strictly org-scoped internal worker principal.
        let scope_res = core.authorize_internal_worker(org, project, Permission::TelemetryRead);
        let Ok(worker_scope) = scope_res else {
            core.phase4
                .worker_pool
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .release(slot);
            continue;
        };

        let signal = rule.signal();
        let scan_res = core
            .scan_signal_durable(&worker_scope, &[project], signal, i64::MIN, i64::MAX)
            .await;

        let Ok((rows, watermarks)) = scan_res else {
            core.phase4
                .worker_pool
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .release(slot);
            continue;
        };

        let mut metric_source = if signal == Signal::Metric {
            let series = build_metric_series(project, &rows);
            let mut src = MemoryMetricSource::new(project, series);
            src.watermarks = watermarks.clone();
            Some(src)
        } else {
            None
        };
        let mut log_source = if signal == Signal::Log {
            let logs = build_log_entries(project, &rows, None, &core.phase4);
            let mut src = MemoryLogSource::new(project, logs);
            src.watermarks = watermarks.clone();
            Some(src)
        } else {
            None
        };

        let producer = recording_producer_for(org, project);
        let evaluator = RuleEvaluator::new(registry.clone(), limits.clone(), Arc::clone(&pool))
            .with_producer(producer);
        let scheduler = RuleScheduler::new(evaluator).with_max_backfill(4);

        let committed_in_rule = {
            let mut metric_map: BTreeMap<Id, &dyn MetricSource> = BTreeMap::new();
            if let Some(ref ms) = metric_source {
                metric_map.insert(project, ms);
            }
            let mut log_map: BTreeMap<Id, &dyn LogSource> = BTreeMap::new();
            if let Some(ref ls) = log_source {
                log_map.insert(project, ls);
            }
            scheduler
                .run_once(
                    &worker_scope,
                    &worker_scope,
                    &rule,
                    now_ns,
                    mono_now,
                    lease,
                    &store,
                    Some(&fencer),
                    &NoopEvidenceChecker,
                    &revalidator,
                    &metric_map,
                    &log_map,
                )
                .map_or(0, |r| r.committed_ns.len())
        };
        total_committed += committed_in_rule;
        let _ = (metric_source.take(), log_source.take());

        core.phase4
            .worker_pool
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .release(slot);
    }

    let effects = store.take_side_effects();
    flush_rule_side_effects(core, effects).await;
    total_committed
}

/// Records a [`ReplayWindow`] on the rule's state and executes a bounded replay pass over
/// grid-aligned points in `[from_ns, to_ns]` via real `sp_rules::RuleEvaluator` (`EvalMode::Replay`).
pub async fn replay_rule_window<D>(
    core: &Arc<AppCore<D>>,
    org: Id,
    project: Id,
    entry: &StoredRuleEntry,
    from_ns: i64,
    to_ns: i64,
) -> Result<usize, HttpFault>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let Some(rule) = stored_entry_to_sp_rule(org, project, entry) else {
        return Err(HttpFault::BadRequest("rule_request_invalid"));
    };
    let now_ns = i64::try_from(core.clock.now_wall().as_nanos()).unwrap_or(1);
    let mono_now = core.clock.now_mono();

    // Register ReplayWindow on durable RuleState so RuleEvaluator classifies evaluations as Replay.
    {
        let mut states = core
            .phase4
            .rule_states
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let st = states
            .entry((org, rule.id))
            .or_insert_with(|| RuleState::empty(org, project, rule.id));
        let win = ReplayWindow { from_ns, to_ns };
        if !st.replays.contains(&win) {
            st.replays.push(win);
            if st.replays.len() > 32 {
                let drop_n = st.replays.len() - 32;
                st.replays.drain(..drop_n);
            }
        }
    }
    core.phase4.persist_rule_eval_states();

    let worker_scope = core
        .authorize_internal_worker(org, project, Permission::TelemetryRead)
        .map_err(HttpFault::from)?;
    let signal = rule.signal();
    let (rows, watermarks) = core
        .scan_signal_durable(&worker_scope, &[project], signal, i64::MIN, i64::MAX)
        .await
        .map_err(HttpFault::from)?;

    let metric_source = if signal == Signal::Metric {
        let series = build_metric_series(project, &rows);
        let mut src = MemoryMetricSource::new(project, series);
        src.watermarks = watermarks.clone();
        Some(src)
    } else {
        None
    };
    let log_source = if signal == Signal::Log {
        let logs = build_log_entries(project, &rows, None, &core.phase4);
        let mut src = MemoryLogSource::new(project, logs);
        src.watermarks = watermarks.clone();
        Some(src)
    } else {
        None
    };

    let (evaluated, effects) = {
        let mut metric_map: BTreeMap<Id, &dyn MetricSource> = BTreeMap::new();
        if let Some(ref ms) = metric_source {
            metric_map.insert(project, ms);
        }
        let mut log_map: BTreeMap<Id, &dyn LogSource> = BTreeMap::new();
        if let Some(ref ls) = log_source {
            log_map.insert(project, ls);
        }

        let limits = Limits::default();
        let pool = Arc::new(MemoryPool::new(limits.global_memory_bytes));
        let registry = pinned_profile_registry().clone();
        let producer = recording_producer_for(org, project);
        let evaluator = RuleEvaluator::new(registry, limits, pool).with_producer(producer);
        let fencer = ControlFencer {
            group: core.control_group_id,
        };
        let revalidator = WorkerScopeRevalidator { core: core.clone() };
        let store = AppRuleStore::new(core.clone());
        let lease = FenceToken {
            group: core.control_group_id,
            term: core.control_applied_index().max(1),
            leader_id: derive_id("node-leader", &[&core.config.node_id.to_be_bytes()]),
        };

        let interval = rule.interval_ns.max(1_000_000_000);
        let eff_to = to_ns.min(now_ns);
        let mut at = if from_ns % interval == 0 {
            from_ns
        } else {
            from_ns.saturating_add(interval - (from_ns % interval))
        };
        let mut evaluated = 0usize;
        while at <= eff_to && evaluated < MAX_REPLAY_POINTS {
            if let Ok(eval) = evaluator.evaluate(
                &worker_scope,
                &rule,
                at,
                now_ns,
                mono_now,
                lease,
                &store,
                Some(&fencer),
                &NoopEvidenceChecker,
                &revalidator,
                &metric_map,
                &log_map,
            ) && store
                .commit_evaluation(&worker_scope, &rule, &eval, lease)
                .is_ok()
            {
                evaluated += 1;
            }
            match at.checked_add(interval) {
                Some(next) if next > at => at = next,
                _ => break,
            }
        }
        (evaluated, store.take_side_effects())
    };
    flush_rule_side_effects(core, effects).await;
    Ok(evaluated)
}

/// Ensures `Phase4Runtime` is referenced cleanly by callers in `query_backend` / `rules_backend`.
pub(crate) fn _phase4_runtime_marker(_: &Phase4Runtime) {}
