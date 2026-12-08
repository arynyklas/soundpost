// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! High-level query operations: authorized multi-project `QueryEngine` (project-ID ordering,
//! optional fields never widening authority), `discover`, `exemplars`, `format`, and `live`
//! streaming with fast-path O(1) authorization revalidation (`C06-1`, `D8-5`, `O24-1`, `O25-1`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use sp_auth::{Permission, PolicyEpoch, Scope, SourceName};
use sp_model::{Cause, Cursor, Fault, Id, InvalidReason, Labels};
use sp_sim::Mono;

use crate::logql::{self, LogOrder};
use crate::profile::{Profile, Registry};
use crate::promql::{self, ast::format_expr};
use crate::scan::{LogSource, MetricSource};
use crate::scheduler::{Limits, MemoryPool, QueryAccount, RequestBudget};
use crate::syntax::{Diagnostic, QueryError};
use crate::value::{EvalResult, Evaluation};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Language {
    PromQL,
    LogQL,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Completeness {
    Complete,
    Partial,
}

/// Query request across one or more authorized projects (`C06-1`, `O24-1`).
/// Optional fields (`min_cursors`, `budget`, `allow_partial`, `source`) NEVER widen authority.
#[derive(Clone, Debug)]
pub struct QueryRequest {
    pub language: Language,
    pub profile: String,
    pub feature_set: String,
    pub expression: String,
    pub projects: Vec<Id>,
    pub evaluation: Evaluation,
    pub allow_partial: bool,
    pub order: LogOrder,
    pub limit: u64,
    pub budget: RequestBudget,
    /// Optional restricted source name; requires `RawRead` + named source reader grant.
    pub restricted_source: Option<SourceName>,
    pub min_cursors: Vec<Cursor>,
}

#[derive(Clone, Debug)]
pub struct ProjectResult {
    pub project_id: Id,
    pub value: Option<EvalResult>,
    pub diagnostics: Vec<Diagnostic>,
    pub completeness: Completeness,
    pub failure: Option<QueryError>,
    pub watermarks: Vec<Cursor>,
}

#[derive(Clone, Debug)]
pub struct QueryResponse {
    pub profile_identity: String,
    /// Ordered deterministically by `project_id` ascending (`O24-1`).
    pub projects: Vec<ProjectResult>,
}

/// Fast-path O(1) authorization revalidation handle (`O25-1`).
///
/// Checking policy epoch + revocation generation + monotonic lease deadline takes a few
/// atomic loads (~nanoseconds), easily staying well below 20% of 1 core at 1,000 events/s.
pub trait ScopeRevalidator {
    fn revalidate(&self, scope: &Scope, now: Mono) -> Result<(), Fault>;
}

/// Atomic lock-free policy-epoch revalidator suitable for hot-path `live` streaming (`O25-1`).
pub struct AtomicEpochRevalidator {
    epoch: AtomicU64,
    delete_gen: AtomicU64,
    revoked_principal_hi: AtomicU64,
    revoked_principal_lo: AtomicU64,
}

impl AtomicEpochRevalidator {
    pub fn new(initial_epoch: PolicyEpoch) -> Self {
        Self {
            epoch: AtomicU64::new(initial_epoch.get()),
            delete_gen: AtomicU64::new(0),
            revoked_principal_hi: AtomicU64::new(0),
            revoked_principal_lo: AtomicU64::new(0),
        }
    }

    pub fn set_epoch(&self, epoch: PolicyEpoch) {
        self.epoch.store(epoch.get(), Ordering::Release);
    }

    pub fn bump_delete_generation(&self) -> u64 {
        self.delete_gen.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn delete_generation(&self) -> u64 {
        self.delete_gen.load(Ordering::Acquire)
    }

    /// Revokes a specific 128-bit principal ID atomically on the fast path.
    pub fn revoke_principal(&self, principal: Id) {
        let bytes = principal.as_bytes();
        let hi = u64::from_be_bytes(bytes[..8].try_into().expect("8 bytes"));
        let lo = u64::from_be_bytes(bytes[8..16].try_into().expect("8 bytes"));
        self.revoked_principal_hi.store(hi, Ordering::Release);
        self.revoked_principal_lo.store(lo, Ordering::Release);
    }

    pub fn revoke_principal_tag(&self, tag: u64) {
        self.revoked_principal_hi.store(0, Ordering::Release);
        self.revoked_principal_lo.store(tag, Ordering::Release);
    }
}

impl ScopeRevalidator for AtomicEpochRevalidator {
    #[inline]
    fn revalidate(&self, scope: &Scope, now: Mono) -> Result<(), Fault> {
        if !scope.lease_valid(now) {
            return Err(Fault::from(Cause::NotFound));
        }
        if self.epoch.load(Ordering::Acquire) != scope.policy_epoch().get() {
            return Err(Fault::from(Cause::NotFound));
        }
        let rev_lo = self.revoked_principal_lo.load(Ordering::Acquire);
        let rev_hi = self.revoked_principal_hi.load(Ordering::Acquire);
        if (rev_hi | rev_lo) != 0 {
            let principal = scope.principal();
            let bytes = principal.as_bytes();
            let hi = u64::from_be_bytes(bytes[..8].try_into().expect("8 bytes"));
            let lo = u64::from_be_bytes(bytes[8..16].try_into().expect("8 bytes"));
            if hi == rev_hi && lo == rev_lo {
                return Err(Fault::from(Cause::NotFound));
            }
        }
        Ok(())
    }
}

/// Validates caller scope against requested projects and optional restricted source (`O24-1`).
/// Unauthorized projects return `NotFound` (never leaking existence); optional fields never widen authority.
pub fn authorize_projects(
    scope: &Scope,
    projects: &[Id],
    restricted_source: Option<&SourceName>,
    revalidator: &dyn ScopeRevalidator,
    now: Mono,
) -> Result<Vec<Id>, Fault> {
    if projects.is_empty() {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    let mut ordered = projects.to_vec();
    ordered.sort_by_key(|id| *id.as_bytes());
    for (i, &p) in ordered.iter().enumerate() {
        if i > 0 && ordered[i - 1] == p {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
    }
    if let Some(src) = restricted_source {
        if ordered.len() != 1 {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        if !scope.allows_source(ordered[0], src) {
            return Err(Fault::from(Cause::NotFound));
        }
    } else {
        for &p in &ordered {
            if !scope.allows(p, Permission::TelemetryRead) {
                return Err(Fault::from(Cause::NotFound));
            }
        }
    }
    revalidator.revalidate(scope, now)?;
    Ok(ordered)
}

fn watermarks_satisfy_min_cursors(watermarks: &[Cursor], min_cursors: &[Cursor]) -> bool {
    for req in min_cursors {
        let satisfied = watermarks
            .iter()
            .any(|wm| wm.group == req.group && wm.index >= req.index);
        if !satisfied {
            return false;
        }
    }
    true
}

/// Executes a PromQL or LogQL query across authorized projects, returning results strictly ordered
/// by project ID ascending (`C06-1`, `O24-1`).
#[allow(clippy::too_many_arguments)]
pub fn execute_query(
    scope: &Scope,
    req: &QueryRequest,
    registry: &Registry,
    limits: &Limits,
    pool: &Arc<MemoryPool>,
    revalidator: &dyn ScopeRevalidator,
    now: Mono,
    metric_sources: &BTreeMap<Id, &dyn MetricSource>,
    log_sources: &BTreeMap<Id, &dyn LogSource>,
) -> Result<QueryResponse, QueryError> {
    limits.validate()?;
    if req.expression.is_empty() || req.expression.len() > limits.max_expression_bytes {
        return Err(QueryError::Fault(Fault::from(Cause::Invalid(
            InvalidReason::Batch,
        ))));
    }
    if req.projects.len() > limits.max_projects || req.min_cursors.len() > limits.max_min_cursors {
        return Err(QueryError::Fault(Fault::from(Cause::Invalid(
            InvalidReason::Batch,
        ))));
    }
    let projects = authorize_projects(
        scope,
        &req.projects,
        req.restricted_source.as_ref(),
        revalidator,
        now,
    )?;
    let budget = limits.resolve(req.budget)?;
    let profile = registry.resolve(&req.profile, &req.feature_set)?;
    let account = QueryAccount::new(Arc::clone(pool), budget.memory_bytes);

    let mut results = Vec::with_capacity(projects.len());
    for project_id in projects {
        revalidator.revalidate(scope, now)?;
        match req.language {
            Language::PromQL => {
                if !profile.id.starts_with("promql-") {
                    return Err(QueryError::Fault(Fault::from(Cause::Invalid(
                        InvalidReason::Batch,
                    ))));
                }
                let expr = promql::parse(&req.expression, &profile)?;
                let (typed, check_diags) = promql::check(&expr, &profile)?;
                let plan = promql::build_plan(typed, req.evaluation, &profile)?;
                let Some(&src) = metric_sources.get(&project_id) else {
                    return Err(QueryError::Fault(Fault::from(Cause::NotFound)));
                };
                match promql::evaluate(&plan, src, &account) {
                    Ok((val, eval_diags, _stats)) => {
                        let mut diags = check_diags;
                        diags.extend(eval_diags);
                        diags.truncate(limits.max_diagnostics);
                        let completeness = if val.partial {
                            Completeness::Partial
                        } else {
                            Completeness::Complete
                        };
                        if !req.min_cursors.is_empty()
                            && !watermarks_satisfy_min_cursors(&val.watermarks, &req.min_cursors)
                        {
                            results.push(ProjectResult {
                                project_id,
                                value: None,
                                diagnostics: diags,
                                completeness: Completeness::Partial,
                                failure: Some(QueryError::Fault(Fault::from(Cause::ReadBehind))),
                                watermarks: val.watermarks,
                            });
                        } else if completeness == Completeness::Partial && !req.allow_partial {
                            results.push(ProjectResult {
                                project_id,
                                value: None,
                                diagnostics: diags,
                                completeness,
                                failure: Some(QueryError::Fault(Fault::from(Cause::FailedClosed))),
                                watermarks: val.watermarks,
                            });
                        } else {
                            let wm = val.watermarks.clone();
                            results.push(ProjectResult {
                                project_id,
                                value: Some(val),
                                diagnostics: diags,
                                completeness,
                                failure: None,
                                watermarks: wm,
                            });
                        }
                    }
                    Err(e) => {
                        results.push(ProjectResult {
                            project_id,
                            value: None,
                            diagnostics: check_diags,
                            completeness: Completeness::Partial,
                            failure: Some(e),
                            watermarks: Vec::new(),
                        });
                    }
                }
            }
            Language::LogQL => {
                if !profile.id.starts_with("logql-") {
                    return Err(QueryError::Fault(Fault::from(Cause::Invalid(
                        InvalidReason::Batch,
                    ))));
                }
                let expr = logql::parse(&req.expression, &profile)?;
                let (typed, check_diags) = logql::check(&expr, &profile)?;
                let plan = logql::build_plan(&typed, req.evaluation, profile.clone())?;
                let Some(&src) = log_sources.get(&project_id) else {
                    return Err(QueryError::Fault(Fault::from(Cause::NotFound)));
                };
                let eval_res = if typed.value_type == logql::LogqlType::Logs {
                    let lim = if req.limit == 0 {
                        budget.max_returned
                    } else {
                        req.limit.min(budget.max_returned)
                    };
                    logql::evaluate_logs(&plan, src, req.order, lim, &account)
                        .map(|r| (r, Vec::new()))
                } else {
                    logql::evaluate(&plan, src, &account)
                };
                match eval_res {
                    Ok((val, eval_diags)) => {
                        let mut diags = check_diags;
                        diags.extend(eval_diags);
                        diags.truncate(limits.max_diagnostics);
                        let completeness = if val.partial {
                            Completeness::Partial
                        } else {
                            Completeness::Complete
                        };
                        if !req.min_cursors.is_empty()
                            && !watermarks_satisfy_min_cursors(&val.watermarks, &req.min_cursors)
                        {
                            results.push(ProjectResult {
                                project_id,
                                value: None,
                                diagnostics: diags,
                                completeness: Completeness::Partial,
                                failure: Some(QueryError::Fault(Fault::from(Cause::ReadBehind))),
                                watermarks: val.watermarks,
                            });
                        } else if completeness == Completeness::Partial && !req.allow_partial {
                            results.push(ProjectResult {
                                project_id,
                                value: None,
                                diagnostics: diags,
                                completeness,
                                failure: Some(QueryError::Fault(Fault::from(Cause::FailedClosed))),
                                watermarks: val.watermarks,
                            });
                        } else {
                            let wm = val.watermarks.clone();
                            results.push(ProjectResult {
                                project_id,
                                value: Some(val),
                                diagnostics: diags,
                                completeness,
                                failure: None,
                                watermarks: wm,
                            });
                        }
                    }
                    Err(e) => {
                        results.push(ProjectResult {
                            project_id,
                            value: None,
                            diagnostics: check_diags,
                            completeness: Completeness::Partial,
                            failure: Some(e),
                            watermarks: Vec::new(),
                        });
                    }
                }
            }
        }
    }

    Ok(QueryResponse {
        profile_identity: profile.identity,
        projects: results,
    })
}

/// Discovery request (`labels`, `label_values`, `metric_names`) bounded by `max_discovery_items`.
#[derive(Clone, Debug)]
pub enum DiscoverKind {
    LabelNames,
    LabelValues { label: String },
    MetricNames,
}

#[derive(Clone, Debug)]
pub struct DiscoverResult {
    pub project_id: Id,
    pub items: Vec<String>,
    pub truncated: bool,
}

/// Performs deterministic, scope-authorized label/metric discovery ordered by project ID (`C06-1`, `O24-1`).
pub fn discover(
    scope: &Scope,
    projects: &[Id],
    kind: &DiscoverKind,
    series_by_project: &BTreeMap<Id, Vec<Labels>>,
    limits: &Limits,
    revalidator: &dyn ScopeRevalidator,
    now: Mono,
) -> Result<Vec<DiscoverResult>, Fault> {
    let ordered = authorize_projects(scope, projects, None, revalidator, now)?;
    let cap = limits.max_discovery_items as usize;
    let mut out = Vec::with_capacity(ordered.len());
    for project_id in ordered {
        let mut set = BTreeSet::new();
        if let Some(series_list) = series_by_project.get(&project_id) {
            for labels in series_list {
                match kind {
                    DiscoverKind::LabelNames => {
                        for l in labels.as_slice() {
                            set.insert(l.name.clone());
                        }
                    }
                    DiscoverKind::LabelValues { label } => {
                        for l in labels.as_slice() {
                            if &l.name == label {
                                set.insert(l.value.clone());
                            }
                        }
                    }
                    DiscoverKind::MetricNames => {
                        for l in labels.as_slice() {
                            if l.name == "__name__" {
                                set.insert(l.value.clone());
                            }
                        }
                    }
                }
            }
        }
        let truncated = set.len() > cap;
        let items: Vec<String> = set.into_iter().take(cap).collect();
        out.push(DiscoverResult {
            project_id,
            items,
            truncated,
        });
    }
    Ok(out)
}

/// Exemplar observation attached to a metric series (`C06-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exemplar {
    pub project_id: Id,
    pub series_labels: Labels,
    pub exemplar_labels: Labels,
    pub timestamp: i64,
    pub value: u64,
}

/// Queries exemplars across authorized projects in deterministic `(project_id, timestamp)` order.
#[allow(clippy::too_many_arguments)]
pub fn query_exemplars(
    scope: &Scope,
    projects: &[Id],
    start: i64,
    end: i64,
    exemplars_by_project: &BTreeMap<Id, Vec<Exemplar>>,
    limit: usize,
    revalidator: &dyn ScopeRevalidator,
    now: Mono,
) -> Result<Vec<Exemplar>, Fault> {
    if end < start {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    let ordered = authorize_projects(scope, projects, None, revalidator, now)?;
    let mut out = Vec::new();
    for project_id in ordered {
        if let Some(list) = exemplars_by_project.get(&project_id) {
            let mut filtered: Vec<Exemplar> = list
                .iter()
                .filter(|ex| ex.timestamp >= start && ex.timestamp <= end)
                .cloned()
                .collect();
            filtered.sort_by_key(|ex| ex.timestamp);
            for ex in filtered {
                if out.len() >= limit {
                    return Ok(out);
                }
                out.push(ex);
            }
        }
    }
    Ok(out)
}

/// Formats a PromQL expression canonically against a pinned profile (`C06-1`).
pub fn format_promql(source: &str, profile: &Profile) -> Result<String, QueryError> {
    let ast = promql::parse(source, profile)?;
    Ok(format_expr(&ast))
}

/// Committed live-log event emitted to a [`LiveSession`] (`O25-1`, `D8-5`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveEvent {
    pub seq: u64,
    pub project_id: Id,
    pub timestamp: i64,
    pub line: String,
    pub labels: Labels,
}

/// Item yielded by [`LiveSession::poll`]: an authorized event, an explicit loss gap, or termination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LiveItem {
    Event(LiveEvent),
    Gap {
        dropped: u64,
        from_seq: u64,
        to_seq: u64,
    },
    Terminated(Fault),
}

/// Bounded sans-IO live log tail session with fast-path per-event authorization revalidation
/// (`O25-1`: <20% of 1 core at 1,000 events/s) and explicit gap reporting on buffer overflow.
pub struct LiveSession {
    scope: Scope,
    projects: Vec<Id>,
    restricted_source: Option<SourceName>,
    max_buffer: usize,
    buffer: VecDeque<LiveEvent>,
    dropped_total: u64,
    gap_from_seq: Option<u64>,
    gap_to_seq: u64,
    closed_reason: Option<Fault>,
    delivered: u64,
    revalidations: u64,
}

impl LiveSession {
    pub fn open(
        scope: Scope,
        projects: &[Id],
        restricted_source: Option<SourceName>,
        max_buffer: usize,
        revalidator: &dyn ScopeRevalidator,
        now: Mono,
    ) -> Result<Self, Fault> {
        let ordered = authorize_projects(
            &scope,
            projects,
            restricted_source.as_ref(),
            revalidator,
            now,
        )?;
        Ok(Self {
            scope,
            projects: ordered,
            restricted_source,
            max_buffer: max_buffer.max(1),
            buffer: VecDeque::with_capacity(max_buffer.clamp(1, 1024)),
            dropped_total: 0,
            gap_from_seq: None,
            gap_to_seq: 0,
            closed_reason: None,
            delivered: 0,
            revalidations: 1,
        })
    }

    /// Pushes a committed log event into the bounded session buffer. Never drops silently:
    /// overflow records an explicit gap range.
    pub fn push(&mut self, event: LiveEvent) {
        if self.closed_reason.is_some() {
            return;
        }
        if self
            .projects
            .binary_search_by_key(event.project_id.as_bytes(), |p| *p.as_bytes())
            .is_err()
        {
            return;
        }
        if self.buffer.len() >= self.max_buffer
            && let Some(evicted) = self.buffer.pop_front()
        {
            if self.gap_from_seq.is_none() {
                self.gap_from_seq = Some(evicted.seq);
            }
            self.gap_to_seq = evicted.seq;
            self.dropped_total += 1;
        }
        self.buffer.push_back(event);
    }

    /// Polls the next item, revalidating authorization on the fast path BEFORE emitting any event (`O25-1`).
    #[inline]
    pub fn poll(&mut self, revalidator: &dyn ScopeRevalidator, now: Mono) -> Option<LiveItem> {
        if let Some(ref f) = self.closed_reason {
            return Some(LiveItem::Terminated(*f));
        }
        self.revalidations += 1;
        if let Err(fault) = revalidator.revalidate(&self.scope, now) {
            self.buffer.clear();
            self.closed_reason = Some(fault);
            return Some(LiveItem::Terminated(fault));
        }
        if let Some(ref src) = self.restricted_source
            && !self.scope.allows_source(self.projects[0], src)
        {
            let f = Fault::from(Cause::NotFound);
            self.buffer.clear();
            self.closed_reason = Some(f);
            return Some(LiveItem::Terminated(f));
        }
        if let Some(from_seq) = self.gap_from_seq.take() {
            let dropped = std::mem::take(&mut self.dropped_total);
            let to_seq = self.gap_to_seq;
            return Some(LiveItem::Gap {
                dropped,
                from_seq,
                to_seq,
            });
        }
        let ev = self.buffer.pop_front()?;
        self.delivered += 1;
        Some(LiveItem::Event(ev))
    }

    pub fn delivered(&self) -> u64 {
        self.delivered
    }

    pub fn revalidations(&self) -> u64 {
        self.revalidations
    }

    pub fn projects(&self) -> &[Id] {
        &self.projects
    }

    pub fn is_closed(&self) -> bool {
        self.closed_reason.is_some()
    }
}
