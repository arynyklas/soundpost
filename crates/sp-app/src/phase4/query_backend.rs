// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Production [`sp_httpapi::QueryBackend`] backed by real Phase 4 `sp-query` (PromQL 3.1.0 /
//! 3.13.5 + LogQL 3.5.2), `AppCore::scan_signal_durable`, authenticated discovery cursors,
//! exemplar matching, and `ControlDomain` saved views.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError};
use std::time::Instant;

use sp_auth::{Permission, Scope};
use sp_control::command::{Body, CommandScope, Precondition};
use sp_durablefs::DurableDisk;
use sp_httpapi::backends::{
    BoxFuture, CallerIdentity, Completeness as HttpCompleteness, CursorDto, DiscoverRequest,
    DiscoverResponse, ExemplarsRequest, QueryBackend, QueryFormatRequest, QueryProjectResult,
    QueryRequest, QueryResponse, SavedViewsRequest,
};
use sp_httpapi::cursor::{CursorBinding, CursorKey, VerifiedCursor, issue_cursor};
use sp_httpapi::fault_table::{HttpFault, SourceRange as HttpSourceRange};
use sp_model::{
    Cause, CounterResetHint, Cursor, HistogramFlavor, Id, InvalidReason, Label, NativeHistogram,
    Payload, Signal, SourceClass, Value as ModelValue, WirePayload, format_canonical_i64,
    format_canonical_u64, parse_canonical_i64, parse_canonical_u64,
};
use sp_query::logql::{self, LogOrder, LogqlType};
use sp_query::ops::format_promql;
use sp_query::promql;
use sp_query::scan::{LabelMatcher, MatchOp, MemoryLogSource, MemoryMetricSource};
use sp_query::scheduler::{Limits, MemoryPool, QueryAccount};
use sp_query::syntax::{Diagnostic, QueryError};
use sp_query::value::{EvalResult, Evaluation, LogEntry, ResultKind, Sample, Series};
use sp_replica::engine::ScannedRow;

use crate::crypto::OsRng;
use crate::node::AppCore;
use crate::phase4::{Phase4Runtime, StoredExemplar, labels_from_pairs, pinned_profile_registry};
use crate::phase5::{
    authorize_caller_scope, caller_is_org_admin, decode_scanned_wire_record, parse_id,
};

/// Production Phase 4 [`QueryBackend`] mounted on [`AppCore`].
pub struct AppQueryBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
    limits: Limits,
    pool: Arc<MemoryPool>,
}

impl<D> AppQueryBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    pub fn new(core: Arc<AppCore<D>>) -> Self {
        let limits = Limits::default();
        let pool = Arc::new(MemoryPool::new(limits.global_memory_bytes));
        Self { core, limits, pool }
    }

    fn verify_restricted_source_access(
        &self,
        scope: &Scope,
        project: Id,
        source_raw: Option<&str>,
    ) -> Result<Option<Id>, HttpFault> {
        let Some(src_s) = source_raw.filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        if !scope.allows(project, Permission::RawRead) {
            return Err(HttpFault::from(Cause::NotFound));
        }
        let source_id = parse_id(src_s)?;
        let allowed = {
            let ctl = self
                .core
                .control
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let reg = ctl.state().registry();
            let src_ok = reg
                .sources()
                .get(&(scope.org(), project, source_id))
                .is_some_and(|s| {
                    !s.revoked && s.class == sp_control::registry::SourceClassPolicy::RestrictedRaw
                });
            let reader_ok = reg.restricted_readers().values().any(|r| {
                r.org == scope.org()
                    && r.project == project
                    && r.source == source_id
                    && r.principal == scope.principal()
                    && r.enabled
            });
            src_ok && reader_ok
        };
        if !allowed {
            return Err(HttpFault::from(Cause::NotFound));
        }
        Ok(Some(source_id))
    }

    async fn execute_query(
        &self,
        scope: &Scope,
        req: QueryRequest,
    ) -> Result<QueryResponse, HttpFault> {
        let registry = pinned_profile_registry();
        let language = req.language.as_str();
        if language != "promql" && language != "logql" {
            return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        if req.expression.is_empty() || req.expression.len() > self.limits.max_expression_bytes {
            return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        if req.projects.is_empty() || req.projects.len() > self.limits.max_projects {
            return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
        }

        let mut projects: Vec<Id> = Vec::with_capacity(req.projects.len());
        for p in &req.projects {
            projects.push(parse_id(p)?);
        }
        projects.sort_by_key(|id| *id.as_bytes());
        for i in 1..projects.len() {
            if projects[i] == projects[i - 1] {
                return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
            }
        }
        let restricted_source = if req.permission.as_deref() == Some("raw.read")
            || req.source.as_deref().is_some_and(|s| !s.is_empty())
        {
            if projects.len() != 1 {
                return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
            }
            self.verify_restricted_source_access(scope, projects[0], req.source.as_deref())?
        } else {
            None
        };

        let feature_set = req
            .feature_set
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or(HttpFault::BadRequest("invalid"))?
            .to_owned();
        let profile = registry
            .resolve(&req.profile, &feature_set)
            .map_err(map_query_err)?;
        if language == "promql" && !profile.id.starts_with("promql-") {
            return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        if language == "logql" && !profile.id.starts_with("logql-") {
            return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
        }

        let evaluation = parse_evaluation(req.evaluation.as_ref())?;
        let (max_returned, memory_bytes) = parse_budget(req.budget.as_ref(), &self.limits)?;
        let log_limit = match req.log_limit.as_deref().filter(|s| !s.is_empty()) {
            Some(raw) => {
                let n = parse_canonical_u64(raw)
                    .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                if n == 0 || n > max_returned {
                    return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
                }
                Some(n)
            }
            None => None,
        };
        let log_order = match req.log_order.as_deref().filter(|s| !s.is_empty()) {
            Some("forward") => LogOrder::Forward,
            Some("backward") | None => LogOrder::Backward,
            Some(_) => return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
        };
        let mut min_cursors = Vec::with_capacity(req.min_cursors.len());
        for c in &req.min_cursors {
            let group = parse_id(&c.group)?;
            let index = parse_canonical_u64(&c.index)
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            min_cursors.push(Cursor { group, index });
        }

        // Parse & type-check ONCE before touching storage so language errors return typed 400.
        let compiled_promql = if language == "promql" {
            let expr = promql::parse(&req.expression, &profile).map_err(map_query_err)?;
            let (typed, check_diags) = promql::check(&expr, &profile).map_err(map_query_err)?;
            let plan = promql::build_plan(typed, evaluation, &profile).map_err(map_query_err)?;
            Some((plan, check_diags))
        } else {
            None
        };
        let compiled_logql = if language == "logql" {
            let expr = logql::parse(&req.expression, &profile)
                .map_err(|e| map_query_err(QueryError::Language(e)))?;
            let (typed, check_diags) = logql::check(&expr, &profile).map_err(map_query_err)?;
            let is_logs = typed.value_type == LogqlType::Logs;
            let plan =
                logql::build_plan(&typed, evaluation, profile.clone()).map_err(map_query_err)?;
            Some((plan, check_diags, is_logs))
        } else {
            None
        };

        let account = QueryAccount::new(Arc::clone(&self.pool), memory_bytes);
        let mut out_projects = Vec::with_capacity(projects.len());

        for project_id in projects {
            let started = Instant::now();
            let signal = if language == "promql" {
                Signal::Metric
            } else {
                Signal::Log
            };
            let (rows, watermarks) = self
                .core
                .scan_signal_durable(scope, &[project_id], signal, i64::MIN, i64::MAX)
                .await
                .map_err(HttpFault::from)?;

            let stale = !watermarks_satisfy(&watermarks, &min_cursors);
            if stale && !req.allow_partial {
                return Err(HttpFault::from(Cause::ReadBehind));
            }
            let completeness = if stale {
                HttpCompleteness::Stale
            } else {
                HttpCompleteness::Complete
            };
            let rows_read = rows.len() as u64;

            if let Some((ref plan, ref check_diags)) = compiled_promql {
                let series = build_metric_series(project_id, &rows);
                let mut src = MemoryMetricSource::new(project_id, series);
                src.watermarks = watermarks.clone();
                let (val, eval_diags, _stats) =
                    promql::evaluate(plan, &src, &account).map_err(map_query_err)?;

                let returned_samples = count_eval_samples(&val);
                if returned_samples > max_returned {
                    return Err(HttpFault::from(Cause::QuotaExceeded));
                }

                let mut diags = check_diags.clone();
                diags.extend(eval_diags);
                diags.truncate(self.limits.max_diagnostics);

                let (series_ret, samples_ret) = match val.kind {
                    ResultKind::Vector => (val.vector.len() as u64, val.vector.len() as u64),
                    ResultKind::Matrix => (
                        val.matrix.len() as u64,
                        val.matrix.iter().map(|s| s.samples.len() as u64).sum(),
                    ),
                    ResultKind::Scalar => (0, 1),
                    _ => (0, 0),
                };

                let wm_dtos: Vec<CursorDto> =
                    watermarks.iter().copied().map(CursorDto::from).collect();
                let value_json = eval_result_to_wire_json(&val);
                let elapsed_ns = i64::try_from(started.elapsed().as_nanos()).unwrap_or(0);
                out_projects.push(QueryProjectResult {
                    project_id: project_id.to_string(),
                    value: value_json,
                    diagnostics: diags.iter().map(diagnostic_to_wire_json).collect(),
                    watermarks: wm_dtos,
                    completeness,
                    stale_shards: Vec::new(),
                    stats: build_stats_json(
                        rows_read,
                        series_ret,
                        samples_ret,
                        0,
                        elapsed_ns,
                        false,
                    ),
                    failure: None,
                });
            } else if let Some((ref plan, ref check_diags, is_logs)) = compiled_logql {
                let logs =
                    build_log_entries(project_id, &rows, restricted_source, &self.core.phase4);
                let mut src = MemoryLogSource::new(project_id, logs);
                src.watermarks = watermarks.clone();

                let (mut val, eval_diags, limit_reached) = if is_logs {
                    // Request one extra entry to detect exact limit_reached / quota breach.
                    let probe_limit = match log_limit {
                        Some(lim) => lim.saturating_add(1),
                        None => max_returned.saturating_add(1),
                    };
                    let mut r = logql::evaluate_logs(plan, &src, log_order, probe_limit, &account)
                        .map_err(map_query_err)?;
                    if let Some(lim) = log_limit {
                        let reached = (r.logs.len() as u64) > lim;
                        if reached {
                            r.logs.truncate(lim as usize);
                        }
                        (r, Vec::new(), reached)
                    } else if (r.logs.len() as u64) > max_returned {
                        return Err(HttpFault::from(Cause::QuotaExceeded));
                    } else {
                        (r, Vec::new(), false)
                    }
                } else {
                    let (r, ds) = logql::evaluate(plan, &src, &account).map_err(map_query_err)?;
                    if count_eval_samples(&r) > max_returned {
                        return Err(HttpFault::from(Cause::QuotaExceeded));
                    }
                    (r, ds, false)
                };

                // Re-stamp project watermarks cleanly.
                if val.watermarks.is_empty() {
                    val.watermarks = watermarks.clone();
                }

                let mut diags = check_diags.clone();
                diags.extend(eval_diags);
                diags.truncate(self.limits.max_diagnostics);

                let (series_ret, samples_ret, logs_ret) = match val.kind {
                    ResultKind::Streams => (0, 0, val.logs.len() as u64),
                    ResultKind::Vector => (val.vector.len() as u64, val.vector.len() as u64, 0),
                    ResultKind::Matrix => (
                        val.matrix.len() as u64,
                        val.matrix.iter().map(|s| s.samples.len() as u64).sum(),
                        0,
                    ),
                    ResultKind::Scalar => (0, 1, 0),
                    _ => (0, 0, 0),
                };

                let wm_dtos: Vec<CursorDto> =
                    watermarks.iter().copied().map(CursorDto::from).collect();
                let value_json = eval_result_to_wire_json(&val);
                let elapsed_ns = i64::try_from(started.elapsed().as_nanos()).unwrap_or(0);
                out_projects.push(QueryProjectResult {
                    project_id: project_id.to_string(),
                    value: value_json,
                    diagnostics: diags.iter().map(diagnostic_to_wire_json).collect(),
                    watermarks: wm_dtos,
                    completeness,
                    stale_shards: Vec::new(),
                    stats: build_stats_json(
                        rows_read,
                        series_ret,
                        samples_ret,
                        logs_ret,
                        elapsed_ns,
                        limit_reached,
                    ),
                    failure: None,
                });
            }
        }

        Ok(QueryResponse {
            projects: out_projects,
            next_cursor: None,
        })
    }
}

impl<D> QueryBackend for AppQueryBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn query<'a>(
        &'a self,
        scope: &'a Scope,
        req: QueryRequest,
        _cursor: Option<VerifiedCursor>,
    ) -> BoxFuture<'a, Result<QueryResponse, HttpFault>> {
        Box::pin(async move { self.execute_query(scope, req).await })
    }

    fn format<'a>(
        &'a self,
        _scope: &'a Scope,
        req: QueryFormatRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let registry = pinned_profile_registry();
            let fs = match req.feature_set.as_deref().filter(|s| !s.is_empty()) {
                Some(s) => s.to_owned(),
                None => registry
                    .default_feature_set_id(&req.profile)
                    .map_err(map_query_err)?,
            };
            let profile = registry.resolve(&req.profile, &fs).map_err(map_query_err)?;
            let formatted = match req.language.as_str() {
                "promql" => format_promql(&req.expression, &profile).map_err(map_query_err)?,
                "logql" => {
                    let expr = logql::parse(&req.expression, &profile)
                        .map_err(|e| map_query_err(QueryError::Language(e)))?;
                    let _ = logql::check(&expr, &profile).map_err(map_query_err)?;
                    req.expression.trim().to_owned()
                }
                _ => return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
            };
            Ok(serde_json::json!({
                "formatted": formatted,
                "diagnostics": [],
            }))
        })
    }

    fn discover<'a>(
        &'a self,
        scope: &'a Scope,
        req: DiscoverRequest,
        cursor: Option<VerifiedCursor>,
    ) -> BoxFuture<'a, Result<DiscoverResponse, HttpFault>> {
        Box::pin(async move {
            let mut projects = Vec::with_capacity(req.projects.len());
            for p in &req.projects {
                projects.push(parse_id(p)?);
            }
            if projects.is_empty() {
                return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
            }
            projects.sort_by_key(|id| *id.as_bytes());
            let restricted_source = if req.permission.as_deref() == Some("raw.read")
                || req.source.as_deref().is_some_and(|s| !s.is_empty())
            {
                if projects.len() != 1 {
                    return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
                }
                self.verify_restricted_source_access(scope, projects[0], req.source.as_deref())?
            } else {
                None
            };

            let (start_ns, end_ns) = parse_time_range(req.time.as_ref())?;
            let signal = match req.signal.as_str() {
                "metric" => Signal::Metric,
                "log" => Signal::Log,
                _ => return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
            };

            let matchers = parse_matchers(&req.matchers)?;
            let matcher_profile = if matchers.is_empty() {
                None
            } else {
                let registry = pinned_profile_registry();
                let prof_id = req.profile.as_deref().filter(|s| !s.is_empty()).unwrap_or(
                    if signal == Signal::Metric {
                        sp_query::profile::PROFILE_PROMQL_3_1_0
                    } else {
                        sp_query::profile::PROFILE_LOGQL_3_5_2
                    },
                );
                let fs = match req.feature_set.as_deref().filter(|s| !s.is_empty()) {
                    Some(s) => s.to_owned(),
                    None => registry
                        .default_feature_set_id(prof_id)
                        .map_err(map_query_err)?,
                };
                Some(registry.resolve(prof_id, &fs).map_err(map_query_err)?)
            };

            let (rows, watermarks) = self
                .core
                .scan_signal_durable(scope, &projects, signal, start_ns, end_ns)
                .await
                .map_err(HttpFault::from)?;

            let mut distinct = BTreeSet::new();

            if signal == Signal::Metric {
                for row in &rows {
                    let Some(labels) = decode_metric_owner_labels(&row.record.owner_key) else {
                        continue;
                    };
                    if !matchers.is_empty()
                        && !labels_match_set(
                            &labels,
                            &matchers,
                            matcher_profile.as_ref(),
                            &self.pool,
                        )?
                    {
                        continue;
                    }
                    match req.kind.as_str() {
                        "metric_names" => {
                            if let Some(l) = labels.iter().find(|l| l.name == "__name__") {
                                distinct.insert(l.value.clone());
                            }
                        }
                        "label_names" => {
                            for l in &labels {
                                distinct.insert(l.name.clone());
                            }
                        }
                        "label_values" => {
                            let want = req.field.as_deref().filter(|s| !s.is_empty()).ok_or_else(
                                || HttpFault::from(Cause::Invalid(InvalidReason::Batch)),
                            )?;
                            for l in &labels {
                                if l.name == want {
                                    distinct.insert(l.value.clone());
                                }
                            }
                        }
                        _ => {}
                    }
                }
            } else {
                for row in &rows {
                    let Some(wire) = decode_scanned_wire_record(row) else {
                        continue;
                    };
                    let WirePayload::Log(lr) = wire.payload else {
                        continue;
                    };
                    if let Some(want_src) = restricted_source {
                        if lr.source_class != SourceClass::RestrictedRaw {
                            continue;
                        }
                        if let Some(actual_src) =
                            self.core.phase4.restricted_raw_source_for_batch(row.batch)
                            && actual_src != want_src
                        {
                            continue;
                        }
                    } else if lr.source_class == SourceClass::RestrictedRaw {
                        continue;
                    }
                    let mut all_labels: Vec<Label> = lr.stream_labels.as_slice().to_vec();
                    for m in lr.metadata.as_slice() {
                        if !all_labels.iter().any(|l| l.name == m.name) {
                            all_labels.push(m.clone());
                        }
                    }
                    if !matchers.is_empty()
                        && !labels_match_set(
                            &all_labels,
                            &matchers,
                            matcher_profile.as_ref(),
                            &self.pool,
                        )?
                    {
                        continue;
                    }
                    match req.kind.as_str() {
                        "label_names" => {
                            for l in &all_labels {
                                distinct.insert(l.name.clone());
                            }
                        }
                        "label_values" => {
                            let want = req.field.as_deref().filter(|s| !s.is_empty()).ok_or_else(
                                || HttpFault::from(Cause::Invalid(InvalidReason::Batch)),
                            )?;
                            for l in &all_labels {
                                if l.name == want {
                                    distinct.insert(l.value.clone());
                                }
                            }
                        }
                        "templates" => {
                            let display_tid = {
                                let ctl = self
                                    .core
                                    .control
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                let reg = ctl.state().registry();
                                reg.sources()
                                    .values()
                                    .filter(|s| s.org == scope.org() && s.project == row.project)
                                    .find_map(|s| {
                                        reg.typed_policy(scope.org(), row.project, s.source)
                                            .and_then(|tp| {
                                                tp.templates.iter().find_map(|t| {
                                                    let tid = t
                                                        .template_id
                                                        .parse::<Id>()
                                                        .unwrap_or_else(|_| {
                                                            let h = sp_model::sha256(
                                                                t.template_id.as_bytes(),
                                                            );
                                                            let mut b = [0u8; 16];
                                                            b.copy_from_slice(&h[..16]);
                                                            b[0] |= 1;
                                                            Id::from_bytes(b)
                                                                .expect("nonzero template id")
                                                        });
                                                    (tid == lr.template_id)
                                                        .then(|| t.template_id.clone())
                                                })
                                            })
                                    })
                                    .unwrap_or_else(|| lr.template_id.to_string())
                            };
                            distinct.insert(display_tid);
                        }
                        "fields" => {
                            for f in lr.fields.as_slice() {
                                distinct.insert(f.name.clone());
                            }
                        }
                        _ => {}
                    }
                }
            }

            let cur_prefix = format!(
                "{}|{}|{}|",
                req.kind,
                req.signal,
                req.field.as_deref().unwrap_or("")
            );
            let after_item =
                cursor.and_then(|vc| vc.last_key.strip_prefix(&cur_prefix).map(str::to_owned));

            let limit = req.limit.unwrap_or(100).clamp(1, 1000) as usize;
            let filtered: Vec<String> = distinct
                .into_iter()
                .filter(|item| after_item.as_ref().is_none_or(|a| item > a))
                .collect();
            let more = filtered.len() > limit;
            let items: Vec<String> = filtered.into_iter().take(limit).collect();

            let next_cursor = if more && let Some(last_item) = items.last() {
                let cursor_key = self
                    .core
                    .keys
                    .cursor_key()
                    .unwrap_or_else(|_| CursorKey::from_bytes([0u8; 32]));
                let del_gen = {
                    let ctl = self
                        .core
                        .control
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    crate::phase5::state_delete_generation(ctl.state(), scope.org())
                };
                let binding = CursorBinding::from_scope(scope, &projects, del_gen, "discover");
                let last_key = format!("{cur_prefix}{last_item}");
                issue_cursor(
                    &cursor_key,
                    &binding,
                    items.len() as u64,
                    &last_key,
                    self.core.clock.now_wall(),
                    sp_httpapi::cursor::CURSOR_MAX_TTL,
                )
                .ok()
            } else {
                None
            };

            let wm_dtos: Vec<CursorDto> = watermarks.iter().copied().map(CursorDto::from).collect();
            Ok(DiscoverResponse {
                items,
                more,
                completeness: HttpCompleteness::Complete,
                stale_shards: Vec::new(),
                next_cursor,
                freshness: Some(serde_json::json!({
                    "completeness": "complete",
                    "watermarks": wm_dtos,
                    "cached": false,
                })),
            })
        })
    }

    fn exemplars<'a>(
        &'a self,
        scope: &'a Scope,
        req: ExemplarsRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let mut projects = Vec::with_capacity(req.projects.len());
            for p in &req.projects {
                projects.push(parse_id(p)?);
            }
            if projects.is_empty() {
                return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
            }
            projects.sort_by_key(|id| *id.as_bytes());
            let proj_set: BTreeSet<Id> = projects.iter().copied().collect();

            let registry = pinned_profile_registry();
            let prof_id = req
                .profile
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(sp_query::profile::PROFILE_PROMQL_3_1_0);
            let fs = match req.feature_set.as_deref().filter(|s| !s.is_empty()) {
                Some(s) => s.to_owned(),
                None => registry
                    .default_feature_set_id(prof_id)
                    .map_err(map_query_err)?,
            };
            let profile = registry.resolve(prof_id, &fs).map_err(map_query_err)?;
            let ast = promql::parse(&req.expression, &profile).map_err(map_query_err)?;
            let selector_sets = extract_promql_selector_matchers(&ast);

            let (start_ns, end_ns) = if let Some(ref w) = req.window {
                parse_time_range(Some(w))?
            } else {
                let s = req
                    .start
                    .as_deref()
                    .filter(|v| !v.is_empty())
                    .map(parse_canonical_i64)
                    .transpose()
                    .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
                    .unwrap_or(i64::MIN);
                let e = req
                    .end
                    .as_deref()
                    .filter(|v| !v.is_empty())
                    .map(parse_canonical_i64)
                    .transpose()
                    .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
                    .unwrap_or(i64::MAX);
                (s, e)
            };

            let limit = req.limit.unwrap_or(100).clamp(1, 1000) as usize;
            let all_ex: Vec<StoredExemplar> = self.core.phase4.snapshot_exemplars();
            let mut matched: Vec<StoredExemplar> = Vec::new();
            for ex in all_ex {
                if ex.org != scope.org() || !proj_set.contains(&ex.project) {
                    continue;
                }
                if ex.timestamp_ns < start_ns || ex.timestamp_ns >= end_ns {
                    continue;
                }
                if !selector_sets.is_empty() {
                    let labels = labels_from_pairs(&ex.labels);
                    let mut ok = false;
                    for ms in &selector_sets {
                        if labels_match_set(&labels, ms, Some(&profile), &self.pool)? {
                            ok = true;
                            break;
                        }
                    }
                    if !ok {
                        continue;
                    }
                }
                matched.push(ex);
            }
            matched.sort_by(|a, b| {
                a.project
                    .as_bytes()
                    .cmp(b.project.as_bytes())
                    .then_with(|| a.timestamp_ns.cmp(&b.timestamp_ns))
                    .then_with(|| a.record_id.as_bytes().cmp(b.record_id.as_bytes()))
            });
            let more = matched.len() > limit;
            let items: Vec<serde_json::Value> = matched
                .into_iter()
                .take(limit)
                .map(|ex| {
                    let labels_json: Vec<serde_json::Value> = ex
                        .labels
                        .iter()
                        .map(|(n, v)| serde_json::json!({ "name": n, "value": v }))
                        .collect();
                    let mut obj = serde_json::json!({
                        "project_id": ex.project.to_string(),
                        "labels": labels_json,
                        "sample": {
                            "time": format_canonical_i64(ex.timestamp_ns),
                            "float": format!("{:016x}", ex.float_bits),
                        },
                        "trace_id": ex.trace_id.to_string(),
                        "record_id": ex.record_id.to_string(),
                    });
                    if let Some(sid) = ex.span_id {
                        obj["span_id"] = serde_json::Value::String(sid.to_string());
                    }
                    obj
                })
                .collect();

            Ok(serde_json::json!({
                "exemplars": items,
                "more": more,
                "freshness": {
                    "completeness": "complete",
                    "watermarks": [],
                    "cached": false,
                },
            }))
        })
    }

    fn profiles<'a>(
        &'a self,
        _caller: &'a CallerIdentity,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let registry = pinned_profile_registry();
            let mut out = Vec::new();
            for p in registry.profiles() {
                let lang = p.id.split('-').next().unwrap_or("").to_owned();
                let mut features_set = BTreeSet::new();
                let mut sets_json = Vec::with_capacity(p.feature_sets.len());
                for set in &p.feature_sets {
                    for f in &set.enabled {
                        features_set.insert(f.clone());
                    }
                    sets_json.push(serde_json::json!({
                        "id": set.id,
                        "enabled": set.enabled,
                    }));
                }
                let features: Vec<String> = features_set.into_iter().collect();
                out.push(serde_json::json!({
                    "id": p.id,
                    "language": lang,
                    "features": features,
                    "feature_sets": sets_json,
                }));
            }
            Ok(serde_json::json!({ "profiles": out }))
        })
    }

    fn saved_views<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        req: SavedViewsRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let org = parse_id(&req.org)?;
            let project = parse_id(&req.project)?;
            let is_admin = caller_is_org_admin(&self.core, caller, org);
            if !is_admin {
                let _ = authorize_caller_scope(
                    &self.core,
                    caller,
                    org,
                    project,
                    Permission::TelemetryRead,
                )?;
            }
            let prefix = format!("p4/saved-view/{org}/{project}/");
            match req.action.as_str() {
                "list" => {
                    let mut views: Vec<serde_json::Value> = {
                        let map = self
                            .core
                            .phase4
                            .saved_views
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        map.iter()
                            .filter(|(k, _)| k.starts_with(&prefix))
                            .map(|(_, v)| v.clone())
                            .filter(|v| {
                                !v.get("deleted")
                                    .and_then(serde_json::Value::as_bool)
                                    .unwrap_or(false)
                            })
                            .collect()
                    };
                    views.sort_by(|a, b| {
                        let ca = a
                            .get("created_ns")
                            .and_then(serde_json::Value::as_str)
                            .and_then(|s| parse_canonical_i64(s).ok())
                            .unwrap_or(0);
                        let cb = b
                            .get("created_ns")
                            .and_then(serde_json::Value::as_str)
                            .and_then(|s| parse_canonical_i64(s).ok())
                            .unwrap_or(0);
                        ca.cmp(&cb).then_with(|| {
                            let ia = a
                                .get("id")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("");
                            let ib = b
                                .get("id")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("");
                            ia.cmp(ib)
                        })
                    });
                    Ok(serde_json::json!({
                        "state": if views.is_empty() { "empty" } else { "ready" },
                        "views": views,
                    }))
                }
                "save" => {
                    let cmd_key = req
                        .command_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .map(|cid| format!("{prefix}cmd/{cid}"));
                    if let Some(ref ck) = cmd_key
                        && let Some(prev) = self
                            .core
                            .phase4
                            .saved_view_cmds
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .get(ck)
                            .cloned()
                    {
                        return Ok(prev);
                    }
                    let name = req
                        .name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
                        .to_owned();
                    let expr = req
                        .query
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
                        .to_owned();
                    let language = req.language.clone().unwrap_or_else(|| "promql".to_owned());
                    let profile = req.profile.clone().unwrap_or_else(|| {
                        if language == "logql" {
                            sp_query::profile::PROFILE_LOGQL_3_5_2.to_owned()
                        } else {
                            sp_query::profile::PROFILE_PROMQL_3_1_0.to_owned()
                        }
                    });
                    let feature_set = match req.feature_set.as_deref().filter(|s| !s.is_empty()) {
                        Some(s) => s.to_owned(),
                        None => pinned_profile_registry()
                            .default_feature_set_id(&profile)
                            .unwrap_or_default(),
                    };
                    let view_id = match req.view_id.as_deref().filter(|s| !s.is_empty()) {
                        Some(s) => parse_id(s)?,
                        None => OsRng.random_id(),
                    };
                    let key = format!("{prefix}{view_id}");
                    let existing: Option<serde_json::Value> = self
                        .core
                        .phase4
                        .saved_views
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get(&key)
                        .cloned();
                    if let Some(ref ex) = existing
                        && !ex
                            .get("deleted")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false)
                    {
                        let owner_s = ex
                            .get("owner")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("");
                        if owner_s != caller.principal.to_string() && !is_admin {
                            return Err(HttpFault::from(Cause::Forbidden));
                        }
                    }
                    let cur_rev: u64 = existing
                        .as_ref()
                        .and_then(|v| v.get("revision").and_then(serde_json::Value::as_str))
                        .and_then(|s| parse_canonical_u64(s).ok())
                        .unwrap_or(0);
                    if let Some(exp_s) = req.expected_revision.as_deref() {
                        let exp = parse_canonical_u64(exp_s)
                            .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                        if cur_rev != exp {
                            return Err(HttpFault::VersionConflict {
                                detail: "saved_view_revision_conflict",
                                current_version: cur_rev,
                            });
                        }
                    }
                    let next_rev = cur_rev.saturating_add(1);
                    let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos()).unwrap_or(1);
                    let created_ns = existing
                        .as_ref()
                        .and_then(|v| v.get("created_ns").and_then(serde_json::Value::as_str))
                        .map(str::to_owned)
                        .unwrap_or_else(|| format_canonical_i64(now_ns));
                    let projects_list = if req.projects.is_empty() {
                        vec![project.to_string()]
                    } else {
                        req.projects.clone()
                    };
                    let owner_str = existing
                        .as_ref()
                        .filter(|ex| {
                            !ex.get("deleted")
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(false)
                        })
                        .and_then(|ex| ex.get("owner").and_then(serde_json::Value::as_str))
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .unwrap_or_else(|| caller.principal.to_string());
                    let mut view_doc = serde_json::json!({
                        "id": view_id.to_string(),
                        "org": org.to_string(),
                        "project": project.to_string(),
                        "name": name,
                        "language": language,
                        "profile": profile,
                        "feature_set": feature_set,
                        "expression": expr,
                        "projects": projects_list,
                        "mode": req.mode.unwrap_or_else(|| "instant".to_owned()),
                        "allow_partial": req.allow_partial,
                        "owner": owner_str,
                        "created_ns": created_ns,
                        "updated_ns": format_canonical_i64(now_ns),
                        "revision": format_canonical_u64(next_rev),
                    });
                    if let Some(ss) = req.step_seconds {
                        view_doc["step_seconds"] = serde_json::Value::String(ss);
                    }
                    if let Some(ll) = req.log_limit {
                        view_doc["log_limit"] = serde_json::Value::String(ll);
                    }
                    if let Some(lo) = req.log_order {
                        view_doc["log_order"] = serde_json::Value::String(lo);
                    }
                    let _ = self.core.commit_control_command(
                        CommandScope::OrgScoped { org },
                        Precondition::None,
                        Body::UpsertSavedView {
                            org,
                            project,
                            view_id,
                            name,
                            profile,
                            query_expr: expr,
                            owner: caller.principal,
                            shared: true,
                        },
                    );
                    let resp = serde_json::json!({
                        "state": "committed",
                        "view": view_doc,
                        "revision": format_canonical_u64(next_rev),
                    });
                    self.core
                        .phase4
                        .saved_views
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(key, view_doc);
                    if let Some(ck) = cmd_key {
                        self.core
                            .phase4
                            .saved_view_cmds
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(ck, resp.clone());
                    }
                    self.core.phase4.persist_saved_views();
                    Ok(resp)
                }
                "delete" => {
                    let view_id = req
                        .view_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    let key = format!("{prefix}{view_id}");
                    let existing: Option<serde_json::Value> = self
                        .core
                        .phase4
                        .saved_views
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get(&key)
                        .cloned();
                    if let Some(ref ex) = existing
                        && !ex
                            .get("deleted")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false)
                    {
                        let owner_s = ex
                            .get("owner")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("");
                        if owner_s != caller.principal.to_string() && !is_admin {
                            return Err(HttpFault::from(Cause::Forbidden));
                        }
                    }
                    let Some(ex) = existing else {
                        return Err(HttpFault::from(Cause::NotFound));
                    };
                    let owner_s = ex
                        .get("owner")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    if owner_s != caller.principal.to_string() && !is_admin {
                        return Err(HttpFault::from(Cause::Forbidden));
                    }
                    let cur_rev: u64 = ex
                        .get("revision")
                        .and_then(serde_json::Value::as_str)
                        .and_then(|s| parse_canonical_u64(s).ok())
                        .unwrap_or(1);
                    if let Some(exp_s) = req.expected_revision.as_deref() {
                        let exp = parse_canonical_u64(exp_s)
                            .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                        if cur_rev != exp {
                            return Err(HttpFault::VersionConflict {
                                detail: "saved_view_revision_conflict",
                                current_version: cur_rev,
                            });
                        }
                    }
                    let next_rev = cur_rev.saturating_add(1);
                    let _ = self.core.commit_control_command(
                        CommandScope::OrgScoped { org },
                        Precondition::None,
                        Body::DeleteSavedView {
                            org,
                            project,
                            view_id,
                        },
                    );
                    self.core
                        .phase4
                        .saved_views
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(
                            key,
                            serde_json::json!({
                                "deleted": true,
                                "revision": format_canonical_u64(next_rev),
                            }),
                        );
                    self.core.phase4.persist_saved_views();
                    Ok(serde_json::json!({
                        "state": "committed",
                        "revision": format_canonical_u64(next_rev),
                    }))
                }
                _ => Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
            }
        })
    }
}

pub(crate) fn map_query_err(err: QueryError) -> HttpFault {
    match err {
        QueryError::Language(le) => HttpFault::LanguageOwned {
            language_code: le.code,
            category: le.category,
            source_range: HttpSourceRange {
                start_byte: le.range.start_byte,
                end_byte: le.range.end_byte,
                start_rune: le.range.start_rune,
                end_rune: le.range.end_rune,
            },
            detail: le.safe_message,
        },
        QueryError::Fault(f) => HttpFault::Model(f),
        QueryError::Profile(_) => HttpFault::BadRequest("query_profile_invalid"),
        QueryError::MetricPipeline { .. } => HttpFault::BadRequest("metric_pipeline_error"),
    }
}

fn parse_evaluation(raw: Option<&serde_json::Value>) -> Result<Evaluation, HttpFault> {
    let Some(v) = raw else {
        return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
    };
    let instant = v
        .get("instant")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    let parse_opt_i64 = |k: &str| -> Result<i64, HttpFault> {
        match v.get(k) {
            None | Some(serde_json::Value::Null) => Ok(0),
            Some(serde_json::Value::String(s)) => {
                if s.is_empty() {
                    Ok(0)
                } else {
                    parse_canonical_i64(s)
                        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))
                }
            }
            Some(serde_json::Value::Number(n)) => n
                .as_i64()
                .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
            _ => Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
        }
    };
    let time_ns = parse_opt_i64("time")?;
    let start_ns = parse_opt_i64("start")?;
    let end_ns = parse_opt_i64("end")?;
    let step_ns = parse_opt_i64("step")?;
    if !instant && (end_ns < start_ns || step_ns <= 0) {
        return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    Ok(Evaluation {
        instant,
        time_ns,
        start_ns,
        end_ns,
        step_ns,
    })
}

fn parse_budget(raw: Option<&serde_json::Value>, limits: &Limits) -> Result<(u64, i64), HttpFault> {
    let Some(v) = raw else {
        return Ok((limits.default_returned, limits.default_memory_bytes));
    };
    let parse_u64 = |k: &str| -> Result<u64, HttpFault> {
        match v.get(k) {
            None | Some(serde_json::Value::Null) => Ok(0),
            Some(serde_json::Value::String(s)) if s.is_empty() => Ok(0),
            Some(serde_json::Value::String(s)) => parse_canonical_u64(s)
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
            Some(serde_json::Value::Number(n)) => n
                .as_u64()
                .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
            _ => Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
        }
    };
    let req_ret = parse_u64("max_returned")?;
    let req_mem = parse_u64("memory_bytes")?;
    if req_ret > limits.max_returned {
        return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    if req_mem > (limits.max_memory_bytes as u64) {
        return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    let eff_ret = if req_ret == 0 {
        limits.default_returned
    } else {
        req_ret
    };
    let eff_mem = if req_mem == 0 {
        limits.default_memory_bytes
    } else {
        req_mem as i64
    };
    Ok((eff_ret, eff_mem))
}

fn parse_time_range(raw: Option<&serde_json::Value>) -> Result<(i64, i64), HttpFault> {
    let Some(v) = raw else {
        return Ok((i64::MIN, i64::MAX));
    };
    let parse_field = |k: &str, default: i64| -> Result<i64, HttpFault> {
        match v.get(k) {
            None | Some(serde_json::Value::Null) => Ok(default),
            Some(serde_json::Value::String(s)) if s.is_empty() => Ok(default),
            Some(serde_json::Value::String(s)) => parse_canonical_i64(s)
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
            Some(serde_json::Value::Number(n)) => n
                .as_i64()
                .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
            _ => Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
        }
    };
    let s = parse_field("start", i64::MIN)?;
    let e = parse_field("end", i64::MAX)?;
    if e < s {
        return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    Ok((s, e))
}

fn parse_matchers(raw: &[serde_json::Value]) -> Result<Vec<LabelMatcher>, HttpFault> {
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let name = item
            .get("name")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
            .to_owned();
        let op_s = item
            .get("op")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let op = MatchOp::parse(op_s)
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let value = item
            .get("value")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        out.push(LabelMatcher { name, op, value });
    }
    Ok(out)
}

fn watermarks_satisfy(watermarks: &[Cursor], min_cursors: &[Cursor]) -> bool {
    for req in min_cursors {
        let ok = watermarks
            .iter()
            .any(|wm| wm.group == req.group && wm.index >= req.index);
        if !ok {
            return false;
        }
    }
    true
}

fn decode_metric_owner_labels(owner_key: &[u8]) -> Option<Vec<Label>> {
    let val: serde_json::Value = serde_json::from_slice(owner_key).ok()?;
    let name = val.get("name")?.as_str()?;
    let mut labels = Vec::new();
    labels.push(Label {
        name: "__name__".to_owned(),
        value: name.to_owned(),
    });
    if let Some(arr) = val.get("labels").and_then(serde_json::Value::as_array) {
        for item in arr {
            if let (Some(n), Some(v)) = (
                item.get("name").and_then(serde_json::Value::as_str),
                item.get("value").and_then(serde_json::Value::as_str),
            ) && n != "__name__"
            {
                labels.push(Label {
                    name: n.to_owned(),
                    value: v.to_owned(),
                });
            }
        }
    }
    labels.sort_by(|a, b| a.name.cmp(&b.name));
    Some(labels)
}

pub(crate) fn build_metric_series(project: Id, rows: &[ScannedRow]) -> Vec<Series> {
    let mut grouped: BTreeMap<Vec<(String, String)>, Vec<Sample>> = BTreeMap::new();
    for row in rows {
        let Some(labels) = decode_metric_owner_labels(&row.record.owner_key) else {
            continue;
        };
        let key: Vec<(String, String)> = labels
            .iter()
            .map(|l| (l.name.clone(), l.value.clone()))
            .collect();
        let sample = match &row.record.payload {
            Payload::Sample(ModelValue::Float { bits }) => Sample::float(row.record.time_ns, *bits),
            Payload::Sample(ModelValue::Count(c)) => {
                Sample::from_f64(row.record.time_ns, *c as f64)
            }
            Payload::Sample(ModelValue::Histogram(h)) => {
                Sample::histogram(row.record.time_ns, (**h).clone())
            }
            Payload::Body(_) => continue,
        };
        grouped.entry(key).or_default().push(sample);
    }
    grouped
        .into_iter()
        .map(|(key, mut samples)| {
            samples.sort_by_key(|s| s.time_ns);
            Series {
                project,
                labels: labels_from_pairs(&key),
                samples,
                drop_name: false,
            }
        })
        .collect()
}

pub(crate) fn build_log_entry_from_wire(
    project: Id,
    wire: sp_model::WireRecord,
    restricted_source: Option<Id>,
    batch_source: Option<Id>,
) -> Option<LogEntry> {
    let WirePayload::Log(lr) = wire.payload else {
        return None;
    };
    if let Some(want_src) = restricted_source {
        if lr.source_class != SourceClass::RestrictedRaw {
            return None;
        }
        if let Some(actual_src) = batch_source
            && actual_src != want_src
        {
            return None;
        }
    } else if lr.source_class == SourceClass::RestrictedRaw {
        return None;
    }
    let stream_labels: Vec<Label> = lr.stream_labels.as_slice().to_vec();
    let structured_metadata: Vec<Label> = lr.metadata.as_slice().to_vec();
    let mut combined = stream_labels.clone();
    for m in &structured_metadata {
        if !combined.iter().any(|l| l.name == m.name) {
            combined.push(m.clone());
        }
    }
    combined.sort_by(|a, b| a.name.cmp(&b.name));
    Some(LogEntry {
        project,
        id: wire.id,
        source: restricted_source
            .or(batch_source)
            .unwrap_or(wire.resource.service_id),
        timestamp_ns: if lr.timestamp_ns != 0 {
            lr.timestamp_ns
        } else {
            wire.observed_at_ns
        },
        multiplicity: 1,
        line: lr.rendered_line,
        labels: combined,
        stream_labels,
        structured_metadata,
    })
}

pub(crate) fn build_log_entries(
    project: Id,
    rows: &[ScannedRow],
    restricted_source: Option<Id>,
    phase4: &Phase4Runtime,
) -> Vec<LogEntry> {
    let mut out = Vec::new();
    for row in rows {
        let Some(wire) = decode_scanned_wire_record(row) else {
            continue;
        };
        let batch_src = phase4.restricted_raw_source_for_batch(row.batch);
        if let Some(entry) = build_log_entry_from_wire(project, wire, restricted_source, batch_src)
        {
            out.push(entry);
        }
    }
    out
}

fn count_eval_samples(val: &EvalResult) -> u64 {
    match val.kind {
        ResultKind::Vector => val.vector.len() as u64,
        ResultKind::Matrix => val.matrix.iter().map(|s| s.samples.len() as u64).sum(),
        ResultKind::Streams => val.logs.len() as u64,
        ResultKind::Scalar => 1,
        _ => 0,
    }
}

pub(crate) fn labels_to_wire_json(labels: &[Label]) -> serde_json::Value {
    let arr: Vec<serde_json::Value> = labels
        .iter()
        .map(|l| serde_json::json!({ "name": l.name, "value": l.value }))
        .collect();
    serde_json::Value::Array(arr)
}

fn reset_hint_str(hint: CounterResetHint) -> &'static str {
    match hint {
        CounterResetHint::Unknown => "unknown",
        CounterResetHint::Reset => "reset",
        CounterResetHint::NotReset => "not_reset",
        CounterResetHint::Gauge => "gauge",
    }
}

fn histogram_to_wire_json(h: &NativeHistogram) -> serde_json::Value {
    let pos_spans: Vec<serde_json::Value> = h
        .positive_spans
        .iter()
        .map(|s| serde_json::json!({ "offset": s.offset, "length": s.length }))
        .collect();
    let neg_spans: Vec<serde_json::Value> = h
        .negative_spans
        .iter()
        .map(|s| serde_json::json!({ "offset": s.offset, "length": s.length }))
        .collect();
    let custom_bounds: Vec<String> = h
        .custom_bounds_bits
        .iter()
        .map(|b| format!("{b:016x}"))
        .collect();
    let flavor_name = if h.reset_hint == CounterResetHint::Gauge {
        "gauge"
    } else {
        "counter"
    };
    match &h.flavor {
        HistogramFlavor::Float {
            count_bits,
            zero_count_bits,
            positive_buckets,
            negative_buckets,
        } => {
            let pos_b: Vec<String> = positive_buckets
                .iter()
                .map(|b| format!("{b:016x}"))
                .collect();
            let neg_b: Vec<String> = negative_buckets
                .iter()
                .map(|b| format!("{b:016x}"))
                .collect();
            let mut inner = serde_json::json!({
                "flavor": flavor_name,
                "schema": h.schema,
                "zero_threshold": format!("{:016x}", h.zero_threshold_bits),
                "sum": format!("{:016x}", h.sum_bits),
                "count": format!("{count_bits:016x}"),
                "zero_count": format!("{zero_count_bits:016x}"),
                "positive_spans": pos_spans,
                "negative_spans": neg_spans,
                "positive_buckets": pos_b,
                "negative_buckets": neg_b,
                "reset_hint": reset_hint_str(h.reset_hint),
            });
            if !custom_bounds.is_empty() {
                inner["custom_bounds"] = serde_json::json!(custom_bounds);
            }
            serde_json::json!({ "float": inner })
        }
        HistogramFlavor::Integer {
            count,
            zero_count,
            positive_buckets,
            negative_buckets,
        } => {
            let fmt_int_buckets = |ib: &sp_model::IntegerBuckets| -> Vec<String> {
                match ib {
                    sp_model::IntegerBuckets::Delta(v) => {
                        v.iter().map(|d| format_canonical_i64(*d)).collect()
                    }
                    sp_model::IntegerBuckets::Absolute(v) => {
                        v.iter().map(|a| format_canonical_u64(*a)).collect()
                    }
                }
            };
            let pos_b = fmt_int_buckets(positive_buckets);
            let neg_b = fmt_int_buckets(negative_buckets);
            let mut inner = serde_json::json!({
                "flavor": flavor_name,
                "schema": h.schema,
                "zero_threshold": format!("{:016x}", h.zero_threshold_bits),
                "sum": format!("{:016x}", h.sum_bits),
                "count": format_canonical_u64(*count),
                "zero_count": format_canonical_u64(*zero_count),
                "positive_spans": pos_spans,
                "negative_spans": neg_spans,
                "positive_buckets": pos_b,
                "negative_buckets": neg_b,
                "reset_hint": reset_hint_str(h.reset_hint),
            });
            if !custom_bounds.is_empty() {
                inner["custom_bounds"] = serde_json::json!(custom_bounds);
            }
            serde_json::json!({ "integer": inner })
        }
    }
}

fn sample_to_wire_json(s: &Sample) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "time": format_canonical_i64(s.time_ns),
    });
    if let Some(ref h) = s.histogram {
        obj["histogram"] = histogram_to_wire_json(h);
    } else {
        obj["float"] = serde_json::Value::String(format!("{:016x}", s.float_bits));
    }
    if let Some(st) = s.start_timestamp_ns {
        obj["start_timestamp"] = serde_json::Value::String(format_canonical_i64(st));
    }
    obj
}

fn eval_result_to_wire_json(val: &EvalResult) -> serde_json::Value {
    match val.kind {
        ResultKind::Scalar => {
            let s = val.scalar.clone().unwrap_or(Sample::float(0, 0));
            serde_json::json!({
                "type": "scalar",
                "scalar": sample_to_wire_json(&s),
            })
        }
        ResultKind::String => serde_json::json!({
            "type": "string",
            "string": val.string,
        }),
        ResultKind::Vector => {
            let elems: Vec<serde_json::Value> = val
                .vector
                .iter()
                .filter_map(|series| {
                    let sample = series.samples.first()?;
                    Some(serde_json::json!({
                        "labels": labels_to_wire_json(&series.labels),
                        "sample": sample_to_wire_json(sample),
                    }))
                })
                .collect();
            serde_json::json!({
                "type": "vector",
                "vector": elems,
            })
        }
        ResultKind::Matrix => {
            let mat: Vec<serde_json::Value> = val
                .matrix
                .iter()
                .map(|series| {
                    let samples: Vec<serde_json::Value> =
                        series.samples.iter().map(sample_to_wire_json).collect();
                    serde_json::json!({
                        "labels": labels_to_wire_json(&series.labels),
                        "samples": samples,
                    })
                })
                .collect();
            serde_json::json!({
                "type": "matrix",
                "matrix": mat,
            })
        }
        ResultKind::Streams => {
            // Group entries by resulting language labels in order of first appearance, preserving
            // each entry's global index in the ordered project result (`internal/query/types.go`).
            let mut order: Vec<Vec<(String, String)>> = Vec::new();
            let mut groups: BTreeMap<Vec<(String, String)>, Vec<serde_json::Value>> =
                BTreeMap::new();
            for (idx, entry) in val.logs.iter().enumerate() {
                let key: Vec<(String, String)> = entry
                    .labels
                    .iter()
                    .map(|l| (l.name.clone(), l.value.clone()))
                    .collect();
                if !groups.contains_key(&key) {
                    order.push(key.clone());
                }
                let e_json = serde_json::json!({
                    "index": format_canonical_u64(idx as u64),
                    "time": format_canonical_i64(entry.timestamp_ns),
                    "id": entry.id.to_string(),
                    "source": entry.source.to_string(),
                    "multiplicity": format_canonical_u64(entry.multiplicity.max(1)),
                    "line": entry.line,
                    "stream_labels": labels_to_wire_json(&entry.stream_labels),
                    "structured_metadata": labels_to_wire_json(&entry.structured_metadata),
                });
                groups.entry(key).or_default().push(e_json);
            }
            let streams: Vec<serde_json::Value> = order
                .into_iter()
                .map(|key| {
                    let labels = labels_from_pairs(&key);
                    let entries = groups.remove(&key).unwrap_or_default();
                    serde_json::json!({
                        "labels": labels_to_wire_json(&labels),
                        "entries": entries,
                    })
                })
                .collect();
            serde_json::json!({
                "type": "streams",
                "streams": streams,
            })
        }
        ResultKind::Empty => serde_json::json!({
            "type": "vector",
            "vector": [],
        }),
    }
}

fn diagnostic_to_wire_json(d: &Diagnostic) -> serde_json::Value {
    let sev = if d.category.ends_with("Info") {
        "info"
    } else {
        "warning"
    };
    let mut obj = serde_json::json!({
        "severity": sev,
        "code": d.category,
        "safe_message": d.safe_message,
    });
    if !d.range.is_empty() {
        obj["source_range"] = serde_json::json!({
            "start_byte": d.range.start_byte,
            "end_byte": d.range.end_byte,
            "start_rune": d.range.start_rune,
            "end_rune": d.range.end_rune,
        });
    }
    obj
}

fn build_stats_json(
    rows_read: u64,
    series_returned: u64,
    samples_returned: u64,
    logs_returned: u64,
    elapsed_ns: i64,
    limit_reached: bool,
) -> serde_json::Value {
    serde_json::json!({
        "scans_started": "1",
        "pages_read": if rows_read > 0 { "1" } else { "0" },
        "rows_read": format_canonical_u64(rows_read),
        "bytes_read": format_canonical_u64(rows_read.saturating_mul(64)),
        "series_returned": format_canonical_u64(series_returned),
        "samples_returned": format_canonical_u64(samples_returned),
        "logs_returned": format_canonical_u64(logs_returned),
        "peak_memory_bytes": "0",
        "elapsed_ns": format_canonical_i64(elapsed_ns),
        "queue_wait_ns": "0",
        "cached": false,
        "limit_reached": limit_reached,
    })
}

fn extract_promql_selector_matchers(node: &promql::ast::Node) -> Vec<Vec<LabelMatcher>> {
    use promql::ast::{Node, NodeKind};
    let mut out = Vec::new();
    fn visit(n: &Node, out: &mut Vec<Vec<LabelMatcher>>) {
        if n.kind == NodeKind::Selector {
            let mut ms = Vec::new();
            if !n.text.is_empty() {
                ms.push(LabelMatcher {
                    name: "__name__".to_owned(),
                    op: MatchOp::Eq,
                    value: n.text.clone(),
                });
            }
            for m in &n.matchers {
                if let Some(op) = MatchOp::parse(&m.op) {
                    ms.push(LabelMatcher {
                        name: m.name.clone(),
                        op,
                        value: m.value.clone(),
                    });
                }
            }
            out.push(ms);
        }
        for child in &n.children {
            visit(child, out);
        }
    }
    visit(node, &mut out);
    out
}

fn labels_match_set(
    labels: &[Label],
    matchers: &[LabelMatcher],
    profile: Option<&sp_query::profile::Profile>,
    pool: &Arc<MemoryPool>,
) -> Result<bool, HttpFault> {
    let mut has_regex = false;
    for m in matchers {
        let val = labels
            .iter()
            .find(|l| l.name == m.name)
            .map_or("", |l| l.value.as_str());
        match m.op {
            MatchOp::Eq => {
                if val != m.value {
                    return Ok(false);
                }
            }
            MatchOp::Neq => {
                if val == m.value {
                    return Ok(false);
                }
            }
            MatchOp::RegexEq | MatchOp::RegexNeq => {
                has_regex = true;
            }
        }
    }
    if !has_regex {
        return Ok(true);
    }
    let Some(prof) = profile else {
        return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
    };
    // Delegate regex matcher evaluation to sp-query's pinned regex engine via a 1-sample instant selector.
    let prom_prof = if prof.id.starts_with("promql-") {
        prof.clone()
    } else {
        let reg = pinned_profile_registry();
        let fs = reg
            .default_feature_set_id(sp_query::profile::PROFILE_PROMQL_3_1_0)
            .map_err(map_query_err)?;
        reg.resolve(sp_query::profile::PROFILE_PROMQL_3_1_0, &fs)
            .map_err(map_query_err)?
    };
    let mut parts = Vec::with_capacity(matchers.len());
    for m in matchers {
        let esc = serde_json::to_string(&m.value).unwrap_or_else(|_| "\"\"".to_owned());
        parts.push(format!("{}{}{}", m.name, m.op.as_str(), esc));
    }
    let expr_str = format!("{{{}}}", parts.join(","));
    let ast = promql::parse(&expr_str, &prom_prof).map_err(map_query_err)?;
    let (typed, _) = promql::check(&ast, &prom_prof).map_err(map_query_err)?;
    let eval = Evaluation {
        instant: true,
        time_ns: 1_000_000_000,
        start_ns: 0,
        end_ns: 0,
        step_ns: 0,
    };
    let plan = promql::build_plan(typed, eval, &prom_prof).map_err(map_query_err)?;
    let dummy_proj = Id::from_bytes([1u8; 16]).expect("nonzero id");
    let src = MemoryMetricSource::new(
        dummy_proj,
        vec![Series {
            project: dummy_proj,
            labels: labels.to_vec(),
            samples: vec![Sample::from_f64(1_000_000_000, 1.0)],
            drop_name: false,
        }],
    );
    let account = QueryAccount::new(Arc::clone(pool), 1 << 20);
    let (res, _, _) = promql::evaluate(&plan, &src, &account).map_err(map_query_err)?;
    Ok(!res.vector.is_empty())
}
