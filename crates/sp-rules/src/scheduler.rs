// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Sans-IO rule evaluation grid planner, bounded per-project concurrency worker pool,
//! and retry-safe scheduler (`C07-6`, `D8-8`, `O108-1`).

use std::collections::{BTreeMap, HashMap};

use sp_auth::Scope;
use sp_model::{Cause, Code, Fault, Id, InvalidReason};
use sp_query::ops::ScopeRevalidator;
use sp_query::scan::{LogSource, MetricSource};
use sp_sim::Mono;

use crate::commit::{Fencer, RuleStore};
use crate::evaluator::{EvidenceChecker, RuleEvaluator};
use crate::types::{FenceToken, MissedInterval, Rule, RuleState};

/// Default maximum late grid points backfilled in one pass.
pub const DEFAULT_MAX_BACKFILL: usize = 16;
const MAX_COMMIT_ATTEMPTS: usize = 3;

/// Grid schedule computed for one pass of a rule at `now_ns`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GridPlan {
    pub due_ns: Vec<i64>,
    pub missed: Option<MissedInterval>,
}

/// Pure grid planner: computes exact multiples of `rule.interval_ns` due at `now_ns`.
///
/// - A new version starts fresh at `newest` and never invents history.
/// - Points skipped before `newest` are reported in `missed`; at most `max_backfill`
///   late points are evaluated before `newest`.
pub fn plan_grid(rule: &Rule, state: &RuleState, now_ns: i64, max_backfill: usize) -> GridPlan {
    let interval = rule.interval_ns;
    if interval <= 0 || now_ns < interval {
        return GridPlan::default();
    }
    let newest = now_ns - (now_ns % interval);
    let mut first = newest;
    if state.version == rule.version
        && let Some(applied) = state.applied
    {
        if newest.saturating_sub(applied.at_ns) < interval {
            return GridPlan::default();
        }
        first = applied.at_ns.saturating_add(interval);
    }
    let count = ((newest - first) / interval) as u64 + 1;
    let mut plan = GridPlan::default();
    if count > 1 {
        plan.missed = Some(MissedInterval {
            from_ns: first,
            to_ns: newest - interval,
            count: count - 1,
        });
    }
    let keep = (max_backfill as u64).saturating_add(1);
    if count > keep {
        first = newest.saturating_sub(((keep - 1) as i64).saturating_mul(interval));
    }
    let mut at = first;
    loop {
        plan.due_ns.push(at);
        if newest.saturating_sub(at) < interval {
            break;
        }
        at = at.saturating_add(interval);
    }
    plan
}

/// Summary of one [`RuleScheduler::run_once`] pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunReport {
    pub plan: GridPlan,
    pub missed_recorded: bool,
    pub committed_ns: Vec<i64>,
}

/// Bounds for per-project and global rule evaluation concurrency (`O108-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkerLimits {
    pub max_global: usize,
    pub max_per_project: usize,
}

impl Default for WorkerLimits {
    fn default() -> Self {
        Self {
            max_global: 16,
            max_per_project: 4,
        }
    }
}

/// Active concurrency slot granted by [`ProjectWorkerPool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WorkerSlot {
    pub id: u64,
    pub project: Id,
}

/// Pure sans-IO bounded per-project concurrency tracker for rule workers (`O108-1`).
pub struct ProjectWorkerPool {
    limits: WorkerLimits,
    next_id: u64,
    active_global: usize,
    active_by_project: HashMap<Id, usize>,
    slots: HashMap<u64, Id>,
    admitted: u64,
    rejected: u64,
}

impl ProjectWorkerPool {
    pub fn new(limits: WorkerLimits) -> Result<Self, Fault> {
        if limits.max_global == 0
            || limits.max_per_project == 0
            || limits.max_per_project > limits.max_global
        {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        Ok(Self {
            limits,
            next_id: 1,
            active_global: 0,
            active_by_project: HashMap::new(),
            slots: HashMap::new(),
            admitted: 0,
            rejected: 0,
        })
    }

    pub fn try_acquire(&mut self, project: Id) -> Option<WorkerSlot> {
        let proj_active = self.active_by_project.get(&project).copied().unwrap_or(0);
        if self.active_global >= self.limits.max_global
            || proj_active >= self.limits.max_per_project
        {
            self.rejected += 1;
            return None;
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.active_global += 1;
        *self.active_by_project.entry(project).or_insert(0) += 1;
        self.slots.insert(id, project);
        self.admitted += 1;
        Some(WorkerSlot { id, project })
    }

    pub fn release(&mut self, slot: WorkerSlot) -> bool {
        let Some(project) = self.slots.remove(&slot.id) else {
            return false;
        };
        self.active_global = self.active_global.saturating_sub(1);
        if let Some(c) = self.active_by_project.get_mut(&project) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.active_by_project.remove(&project);
            }
        }
        true
    }

    pub fn active_global(&self) -> usize {
        self.active_global
    }

    pub fn active_for_project(&self, project: Id) -> usize {
        self.active_by_project.get(&project).copied().unwrap_or(0)
    }

    pub fn admitted(&self) -> u64 {
        self.admitted
    }

    pub fn rejected(&self) -> u64 {
        self.rejected
    }
}

/// Sans-IO rule evaluation scheduler driving grid points through [`RuleEvaluator`] and [`RuleStore`].
pub struct RuleScheduler {
    evaluator: RuleEvaluator,
    max_backfill: usize,
}

impl RuleScheduler {
    pub fn new(evaluator: RuleEvaluator) -> Self {
        Self {
            evaluator,
            max_backfill: DEFAULT_MAX_BACKFILL,
        }
    }

    pub fn with_max_backfill(mut self, max_backfill: usize) -> Self {
        self.max_backfill = max_backfill;
        self
    }

    pub fn evaluator(&self) -> &RuleEvaluator {
        &self.evaluator
    }

    /// Executes one fenced scheduling pass for `rule` at `now_ns` under `lease`.
    #[allow(clippy::too_many_arguments)]
    pub fn run_once(
        &self,
        read_scope: &Scope,
        commit_scope: &Scope,
        rule: &Rule,
        now_ns: i64,
        mono_now: Mono,
        lease: FenceToken,
        store: &dyn RuleStore,
        fencer: Option<&dyn Fencer>,
        evidence: &dyn EvidenceChecker,
        revalidator: &dyn ScopeRevalidator,
        metric_sources: &BTreeMap<Id, &dyn MetricSource>,
        log_sources: &BTreeMap<Id, &dyn LogSource>,
    ) -> Result<RunReport, Fault> {
        rule.validate()?;
        if read_scope.org() != commit_scope.org() {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        let state = store.read_state(read_scope, rule.id)?;
        if state.version > rule.version {
            return Err(Fault::from(Cause::ReadBehind));
        }

        let plan = plan_grid(rule, &state, now_ns, self.max_backfill);
        let mut report = RunReport {
            plan: plan.clone(),
            missed_recorded: false,
            committed_ns: Vec::new(),
        };

        if let Some(missed) = plan.missed {
            store.record_missed(commit_scope, rule, missed, lease)?;
            report.missed_recorded = true;
        }

        for &at_ns in &plan.due_ns {
            let mut last_err = None;
            for _ in 0..MAX_COMMIT_ATTEMPTS {
                let eval = self.evaluator.evaluate(
                    read_scope,
                    rule,
                    at_ns,
                    now_ns,
                    mono_now,
                    lease,
                    store,
                    fencer,
                    evidence,
                    revalidator,
                    metric_sources,
                    log_sources,
                )?;
                match store.commit_evaluation(commit_scope, rule, &eval, lease) {
                    Ok(_) => {
                        last_err = None;
                        break;
                    }
                    Err(f) if f.code() == Code::Conflict => {
                        last_err = Some(f);
                    }
                    Err(f) => return Err(f),
                }
            }
            if let Some(err) = last_err {
                return Err(err);
            }
            report.committed_ns.push(at_ns);
        }

        Ok(report)
    }
}
