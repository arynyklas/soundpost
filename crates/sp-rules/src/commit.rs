// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Fenced `(rule, version, at)` leader commit store enforcing first-commit-wins
//! idempotence, stale fence rejection, and atomic recording/condition intent emission
//! (`C07-6`, `D8-8`).

use std::collections::BTreeMap;
use std::sync::Mutex;

use sp_auth::{Permission, Scope};
use sp_model::{Cause, Fault, Id, InvalidReason};

use crate::recording::{
    RecordingBatch, RuleOutboxIntent, build_recording_batches, to_outbox_intents,
};
use crate::reducer::reduce;
use crate::types::{
    EvalOutcome, Evaluation, FenceToken, MissedInterval, Rule, RuleKind, RuleState,
};

/// Leadership lease fence validator (`C07-6`).
pub trait Fencer: Send + Sync {
    fn validate_fence(&self, token: FenceToken) -> Result<(), Fault>;
}

/// Simple deterministic fencer accepting tokens at or above a configured `(group, term)`.
pub struct StaticFencer {
    group: Id,
    min_term: std::sync::atomic::AtomicU64,
}

impl StaticFencer {
    pub fn new(group: Id, initial_term: u64) -> Self {
        Self {
            group,
            min_term: std::sync::atomic::AtomicU64::new(initial_term),
        }
    }

    pub fn advance_term(&self, new_term: u64) {
        self.min_term
            .store(new_term, std::sync::atomic::Ordering::Release);
    }

    pub fn current_term(&self) -> u64 {
        self.min_term.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl Fencer for StaticFencer {
    fn validate_fence(&self, token: FenceToken) -> Result<(), Fault> {
        if token.group != self.group || token.term == 0 {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        let cur = self.current_term();
        if token.term < cur {
            return Err(Fault::from(Cause::ReadBehind));
        }
        Ok(())
    }
}

/// Durable rule evaluation state & fenced commit seam (`C07-6`, `D8-8`).
pub trait RuleStore: Send + Sync {
    fn read_state(&self, scope: &Scope, rule_id: Id) -> Result<RuleState, Fault>;
    fn read_evaluation(
        &self,
        scope: &Scope,
        rule_id: Id,
        version: u64,
        at_ns: i64,
    ) -> Result<Option<Evaluation>, Fault>;
    fn commit_evaluation(
        &self,
        scope: &Scope,
        rule: &Rule,
        eval: &Evaluation,
        lease: FenceToken,
    ) -> Result<RuleState, Fault>;
    fn record_missed(
        &self,
        scope: &Scope,
        rule: &Rule,
        missed: MissedInterval,
        lease: FenceToken,
    ) -> Result<(), Fault>;
}

#[derive(Default)]
struct StoreInner {
    states: BTreeMap<(Id, Id), RuleState>,
    evaluations: BTreeMap<(Id, Id, u64, i64), Evaluation>,
    highest_term: BTreeMap<(Id, Id), u64>,
    outbox: Vec<RuleOutboxIntent>,
    recording_batches: Vec<RecordingBatch>,
}

/// In-memory fenced rule state store enforcing exact `(rule, version, at)` first-commit-wins,
/// monotonic fence term validation, and atomic recording/condition intent capture.
pub struct InMemoryRuleStore {
    inner: Mutex<StoreInner>,
}

impl Default for InMemoryRuleStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryRuleStore {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(StoreInner::default()),
        }
    }

    pub fn outbox_intents(&self) -> Vec<RuleOutboxIntent> {
        self.inner.lock().expect("rule store lock").outbox.clone()
    }

    pub fn recording_batches(&self) -> Vec<RecordingBatch> {
        self.inner
            .lock()
            .expect("rule store lock")
            .recording_batches
            .clone()
    }

    pub fn committed_evaluation_count(&self) -> usize {
        self.inner
            .lock()
            .expect("rule store lock")
            .evaluations
            .len()
    }
}

impl RuleStore for InMemoryRuleStore {
    fn read_state(&self, scope: &Scope, rule_id: Id) -> Result<RuleState, Fault> {
        let g = self.inner.lock().map_err(|_| Fault::from(Cause::Corrupt))?;
        if let Some(st) = g.states.get(&(scope.org(), rule_id)) {
            if !scope.allows(st.project, Permission::TelemetryRead)
                && !scope.allows(st.project, Permission::RulesWrite)
            {
                return Err(Fault::from(Cause::NotFound));
            }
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
        let g = self.inner.lock().map_err(|_| Fault::from(Cause::Corrupt))?;
        if let Some(ev) = g.evaluations.get(&(scope.org(), rule_id, version, at_ns)) {
            if !scope.allows(ev.project, Permission::TelemetryRead)
                && !scope.allows(ev.project, Permission::RulesWrite)
            {
                return Err(Fault::from(Cause::NotFound));
            }
            return Ok(Some(ev.clone()));
        }
        Ok(None)
    }

    fn commit_evaluation(
        &self,
        scope: &Scope,
        rule: &Rule,
        eval: &Evaluation,
        lease: FenceToken,
    ) -> Result<RuleState, Fault> {
        if !scope.allows(rule.project, Permission::RulesWrite) {
            return Err(Fault::from(Cause::NotFound));
        }
        if lease.term == 0 || eval.org != scope.org() || eval.project != rule.project {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }

        let mut g = self.inner.lock().map_err(|_| Fault::from(Cause::Corrupt))?;
        let fence_key = (scope.org(), rule.id);
        let prev_term = g.highest_term.get(&fence_key).copied().unwrap_or(0);
        if lease.term < prev_term {
            return Err(Fault::from(Cause::ReadBehind));
        }

        let eval_key = (scope.org(), rule.id, eval.version, eval.at_ns);
        if let Some(existing) = g.evaluations.get(&eval_key) {
            // First-commit-wins idempotence for `(rule, version, at)` (`C07-6`, `D8-8`).
            if existing.payload_digest() == eval.payload_digest() {
                let st = g
                    .states
                    .get(&(scope.org(), rule.id))
                    .cloned()
                    .unwrap_or_else(|| RuleState::empty(scope.org(), rule.project, rule.id));
                return Ok(st);
            }
            return Err(Fault::from(Cause::Conflict));
        }

        let current = g
            .states
            .get(&(scope.org(), rule.id))
            .cloned()
            .unwrap_or_else(|| RuleState::empty(scope.org(), rule.project, rule.id));

        if current.version > eval.version {
            return Err(Fault::from(Cause::ReadBehind));
        }
        let base = if current.version == eval.version {
            if current.definition != eval.definition {
                return Err(Fault::from(Cause::Conflict));
            }
            current
        } else {
            RuleState {
                org: eval.org,
                project: eval.project,
                rule_id: eval.rule_id,
                version: eval.version,
                definition: eval.definition,
                revision: current.revision,
                applied: None,
                series: BTreeMap::new(),
                cursors: Vec::new(),
                health: crate::types::RuleHealth::Ok,
                reason: String::new(),
                sequence: current.sequence,
                replays: current.replays,
                missed: current.missed,
            }
        };

        let transition = reduce(&base, eval, rule)?;

        // Derive recording batches atomically before committing.
        let batches = if rule.kind == RuleKind::Recording && eval.outcome == EvalOutcome::Complete {
            build_recording_batches(eval, rule)?
        } else {
            Vec::new()
        };
        let intents = to_outbox_intents(eval, &transition, rule);

        // Atomic commit of state, evaluation record, fence term, batches, and outbox intents.
        g.highest_term.insert(fence_key, lease.term);
        g.evaluations.insert(eval_key, eval.clone());
        g.states
            .insert((scope.org(), rule.id), transition.state.clone());
        g.recording_batches.extend(batches);
        g.outbox.extend(intents);

        Ok(transition.state)
    }

    fn record_missed(
        &self,
        scope: &Scope,
        rule: &Rule,
        missed: MissedInterval,
        lease: FenceToken,
    ) -> Result<(), Fault> {
        if !scope.allows(rule.project, Permission::RulesWrite) {
            return Err(Fault::from(Cause::NotFound));
        }
        if lease.term == 0 {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        let mut g = self.inner.lock().map_err(|_| Fault::from(Cause::Corrupt))?;
        let fence_key = (scope.org(), rule.id);
        let prev_term = g.highest_term.get(&fence_key).copied().unwrap_or(0);
        if lease.term < prev_term {
            return Err(Fault::from(Cause::ReadBehind));
        }
        g.highest_term.insert(fence_key, lease.term);
        let st = g
            .states
            .entry((scope.org(), rule.id))
            .or_insert_with(|| RuleState::empty(scope.org(), rule.project, rule.id));
        st.missed.push(missed);
        Ok(())
    }
}
