// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Production [`sp_httpapi::ConsoleBackend`] implementing all 14 Console D92 routes (`O92-1`,
//! `O93-1`, `C11-1`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError};

use sp_auth::Permission;
use sp_control::command::{Body, CommandScope, Precondition};
use sp_durablefs::DurableDisk;
use sp_httpapi::backends::{
    AuthContext, BoxFuture, CallerIdentity, ConsoleBackend, ScopedEntityRequest,
};
use sp_httpapi::fault_table::HttpFault;
use sp_model::{
    Cause, Id, InvalidReason, Signal, SpanStatus, WirePayload, format_canonical_i64,
    format_canonical_u64, parse_canonical_i64,
};
use sp_workflow::console::{
    IssueSearchQuery, RequestObservation, compute_service_red_metrics, escape_markdown_mentions,
    search_issues,
};
use sp_workflow::gitlab::{GitLabClient, GitLabTokenInfo, encode_project_path, issue_marker};
use sp_workflow::issues::IssueWorkflow;

use crate::crypto::OsRng;
use crate::node::AppCore;
use crate::phase5::outbox_worker::build_egress_dialer;
use crate::phase5::{
    EventWebhookMeta, GitLabEntityLinkState, GitLabOrgConfig, GitLabProjectMapping,
    IncidentExternalEvent, StoredEventDelivery, authorize_caller_scope, caller_has_release_write,
    caller_is_org_admin, caller_visible_projects, caller_visible_projects_or_org_admin,
    decode_scanned_wire_record, enqueue_event_for_org, parse_id,
};

/// Production [`ConsoleBackend`] wired into [`AppCore`].
pub struct AppConsoleBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
}

impl<D> AppConsoleBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    pub fn new(core: Arc<AppCore<D>>) -> Self {
        Self { core }
    }

    fn extract_org_project(
        &self,
        req: &ScopedEntityRequest,
    ) -> Result<(Id, Option<Id>), HttpFault> {
        let org_s = if !req.org.is_empty() {
            Some(req.org.as_str())
        } else {
            req.payload
                .get("org")
                .or_else(|| req.payload.get("org_id"))
                .and_then(serde_json::Value::as_str)
        }
        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let org = parse_id(org_s)?;
        let proj_s = req
            .project
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| req.projects.first().map(String::as_str))
            .or_else(|| {
                req.payload
                    .get("project")
                    .or_else(|| req.payload.get("project_id"))
                    .and_then(serde_json::Value::as_str)
            });
        let proj = proj_s.map(parse_id).transpose()?;
        Ok((org, proj))
    }

    async fn directory(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let org_filter = if !req.org.is_empty() {
            Some(parse_id(&req.org)?)
        } else {
            req.payload
                .get("org")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(parse_id)
                .transpose()?
        };
        let visible_orgs: Vec<(Id, String)> = {
            let candidates: Vec<(Id, String, bool)> = {
                let ctl = self
                    .core
                    .control
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let reg = ctl.state().registry();
                reg.orgs()
                    .values()
                    .filter(|o| o.enabled && org_filter.is_none_or(|want| o.org == want))
                    .map(|o| {
                        let is_member = reg
                            .membership(o.org, caller.principal)
                            .is_some_and(|m| m.active);
                        (o.org, o.name.clone(), is_member)
                    })
                    .collect()
            };
            candidates
                .into_iter()
                .filter(|(oid, _, is_member)| {
                    *is_member || caller_is_org_admin(&self.core, caller, *oid)
                })
                .map(|(oid, name, _)| (oid, name))
                .collect()
        };
        if org_filter.is_some() && visible_orgs.is_empty() {
            return Err(HttpFault::from(Cause::NotFound));
        }
        struct TopOrgInfo {
            org: Id,
            name: String,
            can_set_names: bool,
            projects: Vec<serde_json::Value>,
            members: Vec<serde_json::Value>,
        }
        let mut orgs_json = Vec::new();
        let mut top_org_info: Option<TopOrgInfo> = None;
        for (oid, name) in visible_orgs {
            let is_org_admin = caller_is_org_admin(&self.core, caller, oid);
            let vis_projects = caller_visible_projects_or_org_admin(
                &self.core,
                caller,
                oid,
                None,
                &req.projects,
                Permission::TelemetryRead,
            )
            .unwrap_or_default();
            let proj_set: BTreeSet<Id> = vis_projects.iter().copied().collect();
            let (projects_json, members_json): (Vec<serde_json::Value>, Vec<serde_json::Value>) = {
                let ctl = self
                    .core
                    .control
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let reg = ctl.state().registry();
                let projs = reg
                    .projects()
                    .values()
                    .filter(|p| p.org == oid && proj_set.contains(&p.project))
                    .map(|p| {
                        serde_json::json!({
                            "id": p.project.to_string(),
                            "name": p.name,
                            "enabled": p.enabled,
                        })
                    })
                    .collect();
                let mut member_ids: BTreeSet<Id> = BTreeSet::new();
                for m in reg.memberships().values() {
                    if m.org == oid && m.active {
                        member_ids.insert(m.user);
                    }
                }
                let mut mems = Vec::new();
                for uid in member_ids {
                    let key = format!("dir/name/{oid}/{uid}");
                    let dn = ctl
                        .state()
                        .instances()
                        .get(&key)
                        .and_then(|rec| std::str::from_utf8(&rec.value).ok())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    let mut entry = serde_json::json!({ "id": uid.to_string() });
                    if let Some(d) = dn {
                        entry["display_name"] = serde_json::Value::String(d);
                    }
                    mems.push(entry);
                }
                (projs, mems)
            };
            if org_filter == Some(oid) {
                top_org_info = Some(TopOrgInfo {
                    org: oid,
                    name: name.clone(),
                    can_set_names: is_org_admin,
                    projects: projects_json.clone(),
                    members: members_json,
                });
            }
            orgs_json.push(serde_json::json!({
                "id": oid.to_string(),
                "name": name,
                "projects": projects_json,
            }));
        }
        let mut resp = serde_json::json!({
            "organizations": orgs_json,
        });
        if let Some(info) = top_org_info {
            resp["org"] = serde_json::Value::String(info.org.to_string());
            resp["org_name"] = serde_json::Value::String(info.name);
            resp["can_set_names"] = serde_json::Value::Bool(info.can_set_names);
            resp["projects"] = serde_json::Value::Array(info.projects);
            resp["members"] = serde_json::Value::Array(info.members);
        }
        Ok(resp)
    }

    async fn directory_names(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = self.extract_org_project(&req)?;
        // D92 set/clear display name mode: `{ org, command_id, user, display_name }`.
        if let Some(user_s) = req
            .user
            .as_deref()
            .or_else(|| req.payload.get("user").and_then(serde_json::Value::as_str))
            .filter(|s| !s.is_empty())
        {
            if !caller_is_org_admin(&self.core, caller, org) {
                return Err(HttpFault::from(Cause::NotFound));
            }
            let user_id = parse_id(user_s)?;
            let raw_name = req
                .display_name
                .as_deref()
                .or_else(|| {
                    req.payload
                        .get("display_name")
                        .and_then(serde_json::Value::as_str)
                })
                .unwrap_or("");
            if raw_name.chars().any(char::is_control) || raw_name.len() > 160 {
                return Err(HttpFault::BadRequest("display_name_invalid"));
            }
            let trimmed = raw_name.trim();
            let key = format!("dir/name/{org}/{user_id}");
            self.core
                .commit_control_command(
                    CommandScope::InstanceAdmin,
                    Precondition::None,
                    Body::PutInstanceRecord {
                        key,
                        value: trimmed.as_bytes().to_vec(),
                    },
                )
                .map_err(HttpFault::from)?;
            return Ok(serde_json::json!({
                "user": user_id.to_string(),
                "state": if trimmed.is_empty() { "cleared" } else { "set" },
            }));
        }
        let projects = caller_visible_projects_or_org_admin(
            &self.core,
            caller,
            org,
            req_proj,
            &req.projects,
            Permission::TelemetryRead,
        )?;
        let proj_set: BTreeSet<Id> = projects.iter().copied().collect();
        let mut want_ids: BTreeSet<String> = BTreeSet::new();
        if let Some(arr) = req.payload.get("ids").and_then(serde_json::Value::as_array) {
            for v in arr {
                if let Some(s) = v.as_str() {
                    want_ids.insert(s.to_owned());
                }
            }
        }
        if let Some(ref id_s) = req.id {
            want_ids.insert(id_s.clone());
        }
        let ctl = self
            .core
            .control
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let reg = ctl.state().registry();
        let mut names: BTreeMap<String, String> = BTreeMap::new();
        let mut maybe_insert = |id: Id, name: &str| {
            let s = id.to_string();
            if want_ids.is_empty() || want_ids.contains(&s) {
                names.insert(s, name.to_owned());
            }
        };
        if let Some(o) = reg.orgs().get(&org) {
            maybe_insert(o.org, &o.name);
        }
        for p in reg.projects().values() {
            if p.org == org && proj_set.contains(&p.project) {
                maybe_insert(p.project, &p.name);
            }
        }
        for s in reg.sources().values() {
            if s.org == org && proj_set.contains(&s.project) {
                maybe_insert(s.source, &s.name);
            }
        }
        for r in ctl.state().workflow().releases().values() {
            if r.org == org && proj_set.contains(&r.project) {
                maybe_insert(r.release_id, &r.version_label);
            }
        }
        Ok(serde_json::json!({
            "org": org.to_string(),
            "names": names,
        }))
    }

    async fn services_red(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = self.extract_org_project(&req)?;
        let projects = caller_visible_projects_or_org_admin(
            &self.core,
            caller,
            org,
            req_proj,
            &req.projects,
            Permission::TelemetryRead,
        )?;
        let project = *projects
            .first()
            .ok_or_else(|| HttpFault::from(Cause::NotFound))?;
        let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos()).unwrap_or(1);
        let win_start = req.window.as_ref().and_then(|w| {
            w.get("start_ns")
                .or_else(|| w.get("start"))
                .and_then(serde_json::Value::as_str)
        });
        let win_end = req.window.as_ref().and_then(|w| {
            w.get("end_ns")
                .or_else(|| w.get("end"))
                .and_then(serde_json::Value::as_str)
        });
        let start_ns = win_start
            .filter(|s| !s.is_empty())
            .map(parse_canonical_i64)
            .transpose()
            .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
            .unwrap_or(0);
        let end_ns = win_end
            .filter(|s| !s.is_empty())
            .map(parse_canonical_i64)
            .transpose()
            .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
            .unwrap_or(now_ns.saturating_add(60_000_000_000));
        let window_ns = end_ns.saturating_sub(start_ns).max(1_000_000_000);

        let scope_opt =
            authorize_caller_scope(&self.core, caller, org, project, Permission::TelemetryRead)
                .ok();
        let rows = if let Some(ref scope) = scope_opt {
            self.core
                .scan_signal_durable(scope, &projects, Signal::Span, start_ns, end_ns)
                .await
                .map(|(r, _)| r)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut by_service: BTreeMap<String, Vec<RequestObservation>> = BTreeMap::new();
        let mut target_obs: Vec<RequestObservation> = Vec::new();
        for row in &rows {
            if let Some(wire) = decode_scanned_wire_record(row)
                && let WirePayload::Span(sp) = wire.payload
            {
                let svc = wire.resource.service_id.to_string();
                if let Some(ref want_svc) = req.service
                    && !want_svc.is_empty()
                    && want_svc != &svc
                {
                    continue;
                }
                let dur_ns = sp
                    .end
                    .as_ref()
                    .map(|e| e.wall_ns.saturating_sub(sp.start.wall_ns).max(0))
                    .unwrap_or(0);
                let obs = RequestObservation {
                    duration_ns: dur_ns,
                    is_error: sp.status == SpanStatus::Error,
                };
                target_obs.push(obs);
                by_service.entry(svc).or_default().push(obs);
            }
        }
        let services: Vec<_> = by_service
            .iter()
            .map(|(svc, obs)| compute_service_red_metrics(svc, window_ns, obs))
            .collect();
        let red_state = if target_obs.is_empty() {
            "empty"
        } else {
            "ready"
        };
        let req_count = target_obs.len() as u64;
        let err_count = target_obs.iter().filter(|o| o.is_error).count() as u64;
        let win_secs = (window_ns as f64 / 1_000_000_000.0).max(1.0);
        let rate_val = if req_count > 0 {
            Some(req_count as f64 / win_secs)
        } else {
            None
        };
        let err_ratio = if req_count > 0 {
            Some(err_count as f64 / req_count as f64)
        } else {
            None
        };
        Ok(serde_json::json!({
            "org": org.to_string(),
            "state": red_state,
            "step_seconds": req.step_seconds.unwrap_or(60),
            "requests": if req_count > 0 { serde_json::Value::String(format_canonical_u64(req_count)) } else { serde_json::Value::Null },
            "rate": { "state": red_state, "per_second": rate_val, "points": [] },
            "errors": {
                "state": red_state,
                "ratio": err_ratio,
                "count": if req_count > 0 { serde_json::Value::String(format_canonical_u64(err_count)) } else { serde_json::Value::Null },
                "points": [],
            },
            "duration": {
                "state": red_state,
                "p50_ms": serde_json::Value::Null,
                "p95_ms": serde_json::Value::Null,
                "p99_ms": serde_json::Value::Null,
                "points": [],
            },
            "gaps": [],
            "services": services,
        }))
    }

    async fn releases_list(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = self.extract_org_project(&req)?;
        let projects = caller_visible_projects_or_org_admin(
            &self.core,
            caller,
            org,
            req_proj,
            &req.projects,
            Permission::TelemetryRead,
        )?;
        let proj_set: BTreeSet<Id> = projects.iter().copied().collect();
        let ctl = self
            .core
            .control
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let wf = ctl.state().workflow();
        let releases: Vec<serde_json::Value> = wf
            .releases()
            .values()
            .filter(|r| r.org == org && proj_set.contains(&r.project))
            .map(|r| {
                let matching_deploys: Vec<_> = wf
                    .deploys()
                    .values()
                    .filter(|d| {
                        d.org == org && d.project == r.project && d.release_id == r.release_id
                    })
                    .collect();
                let deploy_count = matching_deploys.len();
                let mut deploy_by_env: BTreeMap<&str, i64> = BTreeMap::new();
                for d in &matching_deploys {
                    let ts = d.deployed_at_ns.max(1);
                    deploy_by_env
                        .entry(d.environment.as_str())
                        .and_modify(|cur| {
                            if ts > *cur {
                                *cur = ts;
                            }
                        })
                        .or_insert(ts);
                }
                let deploys_json: Vec<serde_json::Value> = deploy_by_env
                    .into_iter()
                    .map(|(env, ts)| {
                        serde_json::json!({
                            "environment": env,
                            "deployed_at": format_canonical_i64(ts),
                        })
                    })
                    .collect();
                let meta =
                    self.core
                        .phase5
                        .state_store
                        .load_release_meta(org, r.project, r.release_id);
                let build_id = meta
                    .as_ref()
                    .and_then(|m| m.get("build_id").and_then(serde_json::Value::as_str))
                    .map(str::to_owned);
                let build_time = meta
                    .as_ref()
                    .and_then(|m| m.get("build_time_ns").and_then(serde_json::Value::as_str))
                    .filter(|s| !s.is_empty() && *s != "0")
                    .map(str::to_owned)
                    .unwrap_or_else(|| format_canonical_i64(r.created_at_ns.max(1)));
                let mut item = serde_json::json!({
                    "id": r.release_id.to_string(),
                    "release_id": r.release_id.to_string(),
                    "project": r.project.to_string(),
                    "project_id": r.project.to_string(),
                    "version": r.version_label,
                    "label": r.version_label,
                    "commit_sha": r.commit_sha,
                    "parents": r.parent_releases.iter().map(Id::to_string).collect::<Vec<_>>(),
                    "build_time": build_time,
                    "created_at_ns": format_canonical_i64(r.created_at_ns),
                    "deploys": deploys_json,
                    "deploy_state": if deploys_json.is_empty() { "unknown" } else { "known" },
                    "deploy_count": deploy_count,
                    "counts_state": "complete",
                });
                if let Some(bid) = build_id {
                    item["build_id"] = serde_json::Value::String(bid);
                }
                item
            })
            .collect();
        let state_str = if releases.is_empty() {
            "empty"
        } else {
            "ready"
        };
        Ok(serde_json::json!({
            "org": org.to_string(),
            "state": state_str,
            "items": releases,
            "releases": releases,
            "more": false,
            "sections": [],
        }))
    }

    async fn releases_deploys(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = self.extract_org_project(&req)?;
        let op = req.action.as_deref().unwrap_or("list");
        if op == "record" {
            let project =
                req_proj.ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            if !caller_is_org_admin(&self.core, caller, org)
                && !caller_has_release_write(&self.core, caller, org, project)
            {
                return Err(HttpFault::from(Cause::NotFound));
            }
            let release_s = req
                .release
                .as_ref()
                .and_then(serde_json::Value::as_str)
                .or(req.id.as_deref())
                .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let release_id = parse_id(release_s)?;
            let env_s = req
                .environment
                .as_deref()
                .or_else(|| {
                    req.payload
                        .get("environment")
                        .and_then(serde_json::Value::as_str)
                })
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let env_id = parse_id(env_s)?;
            // Validate environment is listed in an active source policy of `(org, project)` and
            // release exists in `(org, project)`.
            let (env_allowed, release_exists) = {
                let ctl = self
                    .core
                    .control
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let env_str = env_id.to_string();
                let instances = ctl.state().instances();
                let env_ok = ctl.state().registry().sources().values().any(|s| {
                    s.org == org
                        && s.project == project
                        && !s.revoked
                        && crate::backends::load_source_resources(instances, s.source)
                            .is_some_and(|r| r.environment_ids.iter().any(|e| e == &env_str))
                });
                let rel_ok =
                    ctl.state().workflow().releases().values().any(|r| {
                        r.org == org && r.project == project && r.release_id == release_id
                    });
                (env_ok, rel_ok)
            };
            if !release_exists {
                return Err(HttpFault::from(Cause::NotFound));
            }
            if !env_allowed {
                return Err(HttpFault::BadRequest("environment_unknown"));
            }
            let deploy_id = req
                .command_id
                .as_deref()
                .and_then(|s| parse_id(s).ok())
                .unwrap_or_else(|| OsRng.random_id());
            self.core
                .commit_control_command(
                    CommandScope::OrgScoped { org },
                    Precondition::None,
                    Body::RecordDeploy {
                        org,
                        project,
                        deploy_id,
                        release_id,
                        environment: env_id.to_string(),
                        actor: caller.principal,
                    },
                )
                .map_err(HttpFault::from)?;
            let (count, first_ns, last_ns) = {
                let ctl = self
                    .core
                    .control
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let matching: Vec<i64> = ctl
                    .state()
                    .workflow()
                    .deploys()
                    .values()
                    .filter(|d| {
                        d.org == org
                            && d.project == project
                            && d.release_id == release_id
                            && d.environment == env_id.to_string()
                    })
                    .map(|d| d.deployed_at_ns.max(1))
                    .collect();
                let first = matching.iter().copied().min().unwrap_or(1);
                let last = matching.iter().copied().max().unwrap_or(1);
                (matching.len() as u64, first, last)
            };
            return Ok(serde_json::json!({
                "project_id": project.to_string(),
                "release_id": release_id.to_string(),
                "environment": env_id.to_string(),
                "count": format_canonical_u64(count.max(1)),
                "first_deployed_at": format_canonical_i64(first_ns),
                "last_deployed_at": format_canonical_i64(last_ns),
            }));
        }
        let projects = caller_visible_projects_or_org_admin(
            &self.core,
            caller,
            org,
            req_proj,
            &req.projects,
            Permission::TelemetryRead,
        )?;
        let proj_set: BTreeSet<Id> = projects.iter().copied().collect();
        let rel_filter = req
            .release
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .or(req.id.as_deref())
            .map(parse_id)
            .transpose()?;
        let ctl = self
            .core
            .control
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let deploys: Vec<serde_json::Value> = ctl
            .state()
            .workflow()
            .deploys()
            .values()
            .filter(|d| {
                d.org == org
                    && proj_set.contains(&d.project)
                    && rel_filter.is_none_or(|rid| d.release_id == rid)
            })
            .map(|d| {
                let ts = format_canonical_i64(d.deployed_at_ns.max(1));
                serde_json::json!({
                    "deploy_id": d.deploy_id.to_string(),
                    "project": d.project.to_string(),
                    "project_id": d.project.to_string(),
                    "release_id": d.release_id.to_string(),
                    "environment": d.environment,
                    "deployed_at_ns": format_canonical_i64(d.deployed_at_ns),
                    "first_deployed_at": ts,
                    "last_deployed_at": ts,
                    "count": "1",
                    "actor": d.actor.to_string(),
                })
            })
            .collect();
        Ok(serde_json::json!({
            "org": org.to_string(),
            "items": deploys,
            "deploys": deploys,
        }))
    }

    async fn issues_list(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = self.extract_org_project(&req)?;
        let projects = caller_visible_projects_or_org_admin(
            &self.core,
            caller,
            org,
            req_proj,
            &req.projects,
            Permission::TelemetryRead,
        )?;
        let org_s = org.to_string();
        let mut all_issues = Vec::new();
        {
            let book = self
                .core
                .phase5
                .issue_book
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for &p in &projects {
                if let Ok(list) = book.list_project(&org_s, &p.to_string()) {
                    all_issues.extend(list);
                }
            }
        }
        let wf_filter = req
            .workflow
            .as_ref()
            .and_then(|v| v.first())
            .map(String::as_str)
            .or(req.state.as_deref())
            .or_else(|| {
                req.payload
                    .get("status")
                    .and_then(serde_json::Value::as_str)
            });
        let workflow = match wf_filter {
            Some("open") => Some(IssueWorkflow::Open),
            Some("resolved") => Some(IssueWorkflow::Resolved),
            Some("ignored") => Some(IssueWorkflow::Ignored),
            _ => None,
        };
        let owner_raw = req
            .owner
            .as_deref()
            .or_else(|| req.payload.get("owner").and_then(serde_json::Value::as_str));
        let owner_none = owner_raw == Some("none");
        let filter = IssueSearchQuery {
            workflow,
            owner: if owner_none {
                None
            } else {
                owner_raw.map(str::to_owned)
            },
            query: req.query.clone(),
            limit: req.limit.unwrap_or(100) as usize,
        };
        let mut matched = search_issues(&all_issues, &filter);
        if owner_none {
            matched.retain(|iss| iss.owner.is_none());
        }
        let gitlab_by_issue: BTreeMap<(String, String), Vec<serde_json::Value>> = {
            let ctl = self
                .core
                .control
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut map: BTreeMap<(String, String), Vec<serde_json::Value>> = BTreeMap::new();
            for l in ctl.state().workflow().gitlab_links().values() {
                if l.org == org {
                    map.entry((l.project.to_string(), l.entity_id.to_string()))
                        .or_default()
                        .push(serde_json::json!({
                            "provider": "gitlab",
                            "state": "linked",
                            "project": l.project_path,
                            "gitlab_project": l.project_path,
                            "iid": l.external_iid.to_string(),
                            "url": l.external_url,
                        }));
                }
            }
            for l in self
                .core
                .phase5
                .gitlab_entity_links
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .values()
            {
                if l.org == org && l.kind == "issue" {
                    let key = (l.project.to_string(), l.entity_id.to_string());
                    let entry = map.entry(key).or_default();
                    if entry.is_empty() {
                        let mut ext = serde_json::json!({
                            "provider": "gitlab",
                            "state": l.state,
                            "project": l.gitlab_project,
                            "gitlab_project": l.gitlab_project,
                        });
                        if l.iid > 0 {
                            ext["iid"] = serde_json::Value::String(format_canonical_u64(l.iid));
                        }
                        if !l.url.is_empty() {
                            ext["url"] = serde_json::Value::String(l.url.clone());
                        }
                        if let Some(ref c) = l.code {
                            ext["code"] = serde_json::Value::String(c.clone());
                        }
                        entry.push(ext);
                    }
                }
            }
            map
        };
        let items: Vec<serde_json::Value> = matched
            .iter()
            .map(|iss| {
                let wf_str = match iss.workflow {
                    IssueWorkflow::Open => "open",
                    IssueWorkflow::Resolved => "resolved",
                    IssueWorkflow::Ignored => "ignored",
                };
                let mut item = serde_json::json!({
                    "id": iss.id,
                    "issue_id": iss.id,
                    "project": iss.project_id,
                    "project_id": iss.project_id,
                    "exception_class": iss.exception_class,
                    "title": iss.exception_class,
                    "title_state": "ready",
                    "workflow": wf_str,
                    "version": format_canonical_u64(iss.version),
                    "revision": format_canonical_u64(iss.version),
                    "first_seen": format_canonical_i64(iss.first_seen_ns.max(0)),
                    "first_seen_ns": format_canonical_i64(iss.first_seen_ns),
                    "last_seen": format_canonical_i64(iss.last_seen_ns.max(0)),
                    "last_seen_ns": format_canonical_i64(iss.last_seen_ns),
                    "occurrences": format_canonical_u64(iss.seen_occurrences.len() as u64),
                    "compacted": false,
                    "releases": iss.observed_releases,
                });
                if let Some(ref own) = iss.owner
                    && !own.is_empty()
                {
                    item["owner"] = serde_json::Value::String(own.clone());
                }
                if let Some(ext) = gitlab_by_issue.get(&(iss.project_id.clone(), iss.id.clone())) {
                    item["external"] = serde_json::Value::Array(ext.clone());
                }
                item
            })
            .collect();
        let state_str = if items.is_empty() { "empty" } else { "ready" };
        Ok(serde_json::json!({
            "org": org_s,
            "state": state_str,
            "items": items,
            "issues": items,
            "more": false,
            "sections": [],
        }))
    }

    async fn replays_list(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = self.extract_org_project(&req)?;
        let projects =
            caller_visible_projects(&self.core, caller, org, req_proj, Permission::ReplayRead)?;
        let project = *projects
            .first()
            .ok_or_else(|| HttpFault::from(Cause::NotFound))?;
        let scope =
            authorize_caller_scope(&self.core, caller, org, project, Permission::ReplayRead)?;
        let (rows, _wm) = self
            .core
            .scan_signal_durable(&scope, &projects, Signal::ReplayChunk, i64::MIN, i64::MAX)
            .await
            .map_err(HttpFault::from)?;
        struct ReplaySummary {
            session_id: Id,
            max_seq: u64,
            first_ns: i64,
            last_ns: i64,
            count: usize,
        }
        let mut summaries: BTreeMap<(Id, Id), ReplaySummary> = BTreeMap::new();
        for row in &rows {
            if let Some(wire) = decode_scanned_wire_record(row)
                && let WirePayload::ReplayChunk(chunk) = wire.payload
            {
                summaries
                    .entry((row.project, chunk.replay_id))
                    .and_modify(|e| {
                        e.max_seq = e.max_seq.max(chunk.sequence);
                        e.first_ns = e.first_ns.min(chunk.clock.wall_ns);
                        e.last_ns = e.last_ns.max(chunk.clock.wall_ns);
                        e.count += 1;
                    })
                    .or_insert(ReplaySummary {
                        session_id: chunk.session_id,
                        max_seq: chunk.sequence,
                        first_ns: chunk.clock.wall_ns,
                        last_ns: chunk.clock.wall_ns,
                        count: 1,
                    });
            }
        }
        let replays: Vec<serde_json::Value> = summaries
            .into_iter()
            .map(|((proj, rid), sum)| {
                serde_json::json!({
                    "replay_id": rid.to_string(),
                    "session_id": sum.session_id.to_string(),
                    "project": proj.to_string(),
                    "max_sequence": format_canonical_u64(sum.max_seq),
                    "chunk_count": sum.count,
                    "first_ns": format_canonical_i64(sum.first_ns),
                    "last_ns": format_canonical_i64(sum.last_ns),
                })
            })
            .collect();
        Ok(serde_json::json!({
            "org": org.to_string(),
            "replays": replays,
        }))
    }

    async fn profiles_list(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = self.extract_org_project(&req)?;
        let projects =
            caller_visible_projects(&self.core, caller, org, req_proj, Permission::ProfilesRead)?;
        let project = *projects
            .first()
            .ok_or_else(|| HttpFault::from(Cause::NotFound))?;
        let scope =
            authorize_caller_scope(&self.core, caller, org, project, Permission::ProfilesRead)?;
        let (rows, _wm) = self
            .core
            .scan_signal_durable(&scope, &projects, Signal::ProfileChunk, i64::MIN, i64::MAX)
            .await
            .map_err(HttpFault::from)?;
        let mut summaries: BTreeMap<(Id, Id), (Id, String, String, usize)> = BTreeMap::new();
        for row in &rows {
            if let Some(wire) = decode_scanned_wire_record(row)
                && let WirePayload::ProfileChunk(pc) = wire.payload
            {
                summaries
                    .entry((row.project, pc.profile_id))
                    .and_modify(|e| e.3 += 1)
                    .or_insert((pc.process_id, pc.method, pc.units, 1));
            }
        }
        let profiles: Vec<serde_json::Value> = summaries
            .into_iter()
            .map(|((proj, pid), (proc_id, method, units, chunks))| {
                serde_json::json!({
                    "profile_id": pid.to_string(),
                    "process_id": proc_id.to_string(),
                    "project": proj.to_string(),
                    "method": method,
                    "units": units,
                    "chunk_count": chunks,
                })
            })
            .collect();
        Ok(serde_json::json!({
            "org": org.to_string(),
            "profiles": profiles,
        }))
    }

    async fn incidents_markdown(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = self.extract_org_project(&req)?;
        let projects = caller_visible_projects_or_org_admin(
            &self.core,
            caller,
            org,
            req_proj,
            &req.projects,
            Permission::TelemetryRead,
        )?;
        let inc_s = req
            .id
            .as_deref()
            .or_else(|| {
                req.payload
                    .get("incident_id")
                    .or_else(|| req.payload.get("id"))
                    .and_then(serde_json::Value::as_str)
            })
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let inc_id = parse_id(inc_s)?;
        let org_s = org.to_string();
        let book = self
            .core
            .phase5
            .incident_book
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut found = None;
        for p in projects {
            if let Some(st) = book.get_incident(&org_s, &p.to_string(), &inc_id.to_string()) {
                found = Some(st.clone());
                break;
            }
        }
        let st = found.ok_or_else(|| HttpFault::from(Cause::NotFound))?;
        let markdown = match req.format.as_deref() {
            None => {
                let mut raw = format!(
                    "# Incident {}: {}\n\n- **Project**: {}\n- **Status**: {:?}\n- **Severity**: {:?}\n- **Version**: {}\n- **Link**: `#view=incidents&org={}&projects={}&incident={}:{}`\n",
                    st.id,
                    escape_markdown_mentions(&st.title),
                    st.project_id,
                    st.human_status,
                    st.severity,
                    st.version,
                    st.org_id,
                    st.project_id,
                    st.project_id,
                    st.id
                );
                for note in &st.notes {
                    let safe_note = escape_markdown_mentions(&note.text)
                        .replace('#', "#\u{200b}")
                        .replace('<', "&lt;")
                        .replace('>', "&gt;");
                    raw.push_str(&format!("\n- Note ({}): {}", note.actor, safe_note));
                }
                raw
            }
            Some("link") => format!(
                "[Incident {}](#view=incidents&org={}&projects={}&incident={}:{})",
                st.id, st.org_id, st.project_id, st.project_id, st.id
            ),
            Some("description") => format!(
                "# Incident {}\n\n- **Project**: {}\n- **Status**: {:?}\n- **Severity**: {:?}\n- **Version**: {}\n- **Link**: `#view=incidents&org={}&projects={}&incident={}:{}`\n",
                st.id,
                st.project_id,
                st.human_status,
                st.severity,
                st.version,
                st.org_id,
                st.project_id,
                st.project_id,
                st.id
            ),
            Some("timeline") => {
                let mut raw = format!(
                    "# Incident {} Timeline\n\n- **Status**: {:?}\n- **Severity**: {:?}\n- **Version**: {}\n",
                    st.id, st.human_status, st.severity, st.version
                );
                for note in &st.notes {
                    let safe_note = note
                        .text
                        .replace('@', "@\u{200b}")
                        .replace('#', "#\u{200b}")
                        .replace('<', "&lt;")
                        .replace('>', "&gt;");
                    raw.push_str(&format!("\n- Note ({}): {}", note.actor, safe_note));
                }
                raw
            }
            Some(_) => return Err(HttpFault::BadRequest("invalid_format")),
        };
        Ok(serde_json::json!({
            "state": "ready",
            "incident_id": st.id,
            "markdown": markdown,
        }))
    }

    async fn issues_markdown(
        &self,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = self.extract_org_project(&req)?;
        let projects = caller_visible_projects_or_org_admin(
            &self.core,
            caller,
            org,
            req_proj,
            &req.projects,
            Permission::TelemetryRead,
        )?;
        let fmt = req.format.as_deref().unwrap_or("description");
        if fmt != "link" && fmt != "description" {
            return Err(HttpFault::BadRequest("invalid_format"));
        }
        let iss_s = req
            .issue
            .as_deref()
            .or(req.id.as_deref())
            .or_else(|| {
                req.payload
                    .get("issue_id")
                    .and_then(serde_json::Value::as_str)
            })
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let iss_id = parse_id(iss_s)?;
        let org_s = org.to_string();
        let book = self
            .core
            .phase5
            .issue_book
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut found = None;
        for p in projects {
            if let Ok(Some(iss)) = book.get(&org_s, &p.to_string(), &iss_id.to_string()) {
                found = Some(iss);
                break;
            }
        }
        let iss = found.ok_or_else(|| HttpFault::from(Cause::NotFound))?;
        let markdown = if fmt == "link" {
            format!(
                "[Issue {}](#view=issues&org={}&projects={}&target={}:{})",
                iss.id, iss.org_id, iss.project_id, iss.project_id, iss.id
            )
        } else {
            let raw = format!(
                "# Issue {}\n\n- **Project**: {}\n- **Workflow**: {:?}\n- **Occurrences**: {}\n- **Version**: {}\n",
                iss.id,
                iss.project_id,
                iss.workflow,
                iss.seen_occurrences.len(),
                iss.version
            );
            escape_markdown_mentions(&raw)
        };
        Ok(serde_json::json!({
            "state": "ready",
            "issue_id": iss.id,
            "markdown": markdown,
        }))
    }

    async fn events_webhooks(
        &self,
        _ctx: AuthContext,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = self.extract_org_project(&req)?;
        let is_org_admin = caller_is_org_admin(&self.core, caller, org);
        let op = req.action.as_deref().unwrap_or("list");
        let event_names = serde_json::json!([
            "incident.opened",
            "incident.acknowledged",
            "incident.resolved",
            "issue.new",
            "issue.regressed",
            "issue.resolved",
            "release.registered",
            "issue.reopened"
        ]);
        let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos()).unwrap_or(1);

        let delivery_to_view = |d: &StoredEventDelivery| -> serde_json::Value {
            let mut v = serde_json::json!({
                "id": d.id.to_string(),
                "event": d.event,
                "entity_kind": d.entity_kind,
                "entity_id": d.entity_id.to_string(),
                "project": d.project.to_string(),
                "phase": d.phase,
                "status": d.status,
                "attempts": d.attempts,
                "eligible_at": format_canonical_i64(d.eligible_at_ns.max(1)),
            });
            if let Some(ref c) = d.code {
                v["code"] = serde_json::Value::String(c.clone());
            }
            if d.uncertain {
                v["uncertain"] = serde_json::Value::Bool(true);
            }
            if d.possible_duplicate {
                v["possible_duplicate"] = serde_json::Value::Bool(true);
            }
            if let Some(ref lo) = d.last_outcome {
                v["last_outcome"] = serde_json::Value::String(lo.clone());
            }
            if let Some(ref lc) = d.last_code {
                v["last_code"] = serde_json::Value::String(lc.clone());
            }
            if let Some(la) = d.last_at_ns {
                v["last_at"] = serde_json::Value::String(format_canonical_i64(la.max(1)));
            }
            if d.phase != "complete"
                && let Some(na) = d.next_at_ns
            {
                v["next_at"] = serde_json::Value::String(format_canonical_i64(na.max(1)));
            }
            v
        };

        let endpoint_to_view =
            |ep: &EventWebhookMeta, has_secret: bool, ep_deliveries: &[StoredEventDelivery]| {
                let host = ep
                    .url
                    .strip_prefix("https://")
                    .or_else(|| ep.url.strip_prefix("http://"))
                    .unwrap_or(&ep.url)
                    .split(['/', '?', '#'])
                    .next()
                    .unwrap_or("")
                    .to_owned();
                let (state_str, last_del) = if ep_deliveries.is_empty() {
                    ("no_deliveries", None)
                } else {
                    let mut chosen = None;
                    for d in ep_deliveries {
                        let st = match d.status.as_str() {
                            "accepted" => Some("working"),
                            "retrying" => Some("retrying"),
                            "failed" | "uncertain" => Some("failing"),
                            _ => None,
                        };
                        if let Some(s) = st {
                            chosen = Some((s, delivery_to_view(d)));
                            break;
                        }
                    }
                    chosen.map_or_else(
                        || ("pending", Some(delivery_to_view(&ep_deliveries[0]))),
                        |(s, v)| (s, Some(v)),
                    )
                };
                let mut v = serde_json::json!({
                    "id": ep.id.to_string(),
                    "name": ep.name,
                    "host": host,
                    "events": ep.events,
                    "enabled": ep.enabled,
                    "has_secret": has_secret,
                    "version": format_canonical_u64(ep.version.max(1)),
                    "state": state_str,
                });
                if let Some(rot) = ep.secret_rotated_at_ns
                    && rot > 0
                {
                    v["secret_rotated_at"] = serde_json::Value::String(format_canonical_i64(rot));
                }
                if let Some(until) = ep.previous_secret_until_ns
                    && until > now_ns
                {
                    v["previous_secret_until"] =
                        serde_json::Value::String(format_canonical_i64(until));
                }
                if let Some(ld) = last_del {
                    v["last_delivery"] = ld;
                }
                v
            };

        if op == "list" || op == "read" {
            if !is_org_admin {
                return Err(HttpFault::from(Cause::NotFound));
            }
            let secrets = self
                .core
                .phase5
                .webhook_secrets
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            let all_deliv = self
                .core
                .phase5
                .event_deliveries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            let meta_map = self
                .core
                .phase5
                .event_webhook_meta
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            let mut endpoints = Vec::new();
            let mut webhooks = Vec::new();
            for ep in meta_map.values().filter(|e| e.org == org) {
                let has_secret = secrets.contains_key(&(org, ep.project, ep.id))
                    || secrets.contains_key(&(org, org, ep.id));
                let mut ep_dels: Vec<StoredEventDelivery> = all_deliv
                    .values()
                    .filter(|d| d.org == org && d.endpoint_id == ep.id)
                    .cloned()
                    .collect();
                ep_dels.sort_by(|a, b| {
                    b.eligible_at_ns
                        .cmp(&a.eligible_at_ns)
                        .then_with(|| b.id.to_string().cmp(&a.id.to_string()))
                });
                endpoints.push(endpoint_to_view(ep, has_secret, &ep_dels));
                webhooks.push(serde_json::json!({
                    "id": ep.id.to_string(),
                    "org": ep.org.to_string(),
                    "project": ep.project.to_string(),
                    "name": ep.name,
                    "url": ep.url,
                    "events": ep.events,
                    "enabled": ep.enabled,
                    "has_secret": has_secret,
                    "version": format_canonical_u64(ep.version.max(1)),
                }));
            }
            return Ok(serde_json::json!({
                "org": org.to_string(),
                "state": "ready",
                "endpoints": endpoints,
                "events": event_names,
                "webhooks": webhooks,
            }));
        }

        if !is_org_admin {
            return Err(HttpFault::from(Cause::NotFound));
        }

        match op {
            "save" | "create" | "upsert" => {
                let ep_obj = req.endpoint.as_ref().unwrap_or(&req.payload);
                let webhook_id = req
                    .id
                    .as_deref()
                    .or_else(|| ep_obj.get("id").and_then(serde_json::Value::as_str))
                    .map(parse_id)
                    .transpose()?
                    .unwrap_or_else(|| OsRng.random_id());
                let existing_opt = self
                    .core
                    .phase5
                    .event_webhook_meta
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&(org, webhook_id))
                    .cloned();
                let project = req_proj
                    .or_else(|| existing_opt.as_ref().map(|e| e.project))
                    .unwrap_or(org);
                if let Some(exp_s) = req.expected_version.as_deref() {
                    let exp = sp_model::parse_canonical_u64(exp_s)
                        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    let cur_ver = existing_opt.as_ref().map_or(0, |e| e.version);
                    if cur_ver != exp {
                        return Err(HttpFault::VersionConflict {
                            detail: "event_endpoint_version_conflict",
                            current_version: cur_ver,
                        });
                    }
                }
                let name = req
                    .name
                    .as_deref()
                    .or_else(|| ep_obj.get("name").and_then(serde_json::Value::as_str))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or_else(|| existing_opt.as_ref().map(|e| e.name.clone()))
                    .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                let url_raw = ep_obj
                    .get("url")
                    .or_else(|| req.payload.get("url"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let url = match url_raw {
                    Some(u) => {
                        if !u.starts_with("https://") {
                            return Err(HttpFault::BadRequest("event_endpoint_invalid"));
                        }
                        if let Some(dialer) = build_egress_dialer(&self.core)
                            && let Err(e) = dialer.validate_url(u)
                        {
                            return Err(match e {
                                sp_workflow::WorkflowError::Forbidden(_) => {
                                    HttpFault::BadRequest("egress_blocked")
                                }
                                _ => HttpFault::BadRequest("event_endpoint_invalid"),
                            });
                        }
                        u.to_owned()
                    }
                    None => existing_opt
                        .as_ref()
                        .map(|e| e.url.clone())
                        .ok_or(HttpFault::BadRequest("event_endpoint_invalid"))?,
                };
                let events: Vec<String> = ep_obj
                    .get("events")
                    .or_else(|| req.payload.get("events"))
                    .and_then(serde_json::Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(serde_json::Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .filter(|v: &Vec<String>| !v.is_empty())
                    .unwrap_or_else(|| {
                        existing_opt.as_ref().map_or_else(
                            || {
                                vec![
                                    "incident.opened".to_owned(),
                                    "incident.acknowledged".to_owned(),
                                    "incident.resolved".to_owned(),
                                    "issue.new".to_owned(),
                                    "issue.regressed".to_owned(),
                                    "issue.resolved".to_owned(),
                                    "release.registered".to_owned(),
                                    "issue.reopened".to_owned(),
                                ]
                            },
                            |e| e.events.clone(),
                        )
                    });
                let enabled = req
                    .enabled
                    .or_else(|| ep_obj.get("enabled").and_then(serde_json::Value::as_bool))
                    .unwrap_or(true);
                let new_secret = ep_obj
                    .get("secret")
                    .or_else(|| req.payload.get("secret"))
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);

                let mut secret_rotated_at_ns =
                    existing_opt.as_ref().and_then(|e| e.secret_rotated_at_ns);
                let mut previous_secret_until_ns = existing_opt
                    .as_ref()
                    .and_then(|e| e.previous_secret_until_ns);
                let mut has_secret = {
                    let ws = self
                        .core
                        .phase5
                        .webhook_secrets
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    ws.contains_key(&(org, project, webhook_id))
                        || ws.contains_key(&(org, org, webhook_id))
                };
                if let Some(sec) = new_secret {
                    if sec.len() < sp_workflow::notify::MIN_WEBHOOK_SECRET_LEN {
                        return Err(HttpFault::BadRequest("webhook_secret_too_short"));
                    }
                    let old_secret = {
                        let mut ws = self
                            .core
                            .phase5
                            .webhook_secrets
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        let prev = ws
                            .get(&(org, project, webhook_id))
                            .or_else(|| {
                                existing_opt
                                    .as_ref()
                                    .and_then(|e| ws.get(&(org, e.project, webhook_id)))
                            })
                            .or_else(|| ws.get(&(org, org, webhook_id)))
                            .cloned();
                        if let Some(ref ex) = existing_opt
                            && ex.project != project
                        {
                            ws.remove(&(org, ex.project, webhook_id));
                        }
                        if project != org {
                            ws.remove(&(org, org, webhook_id));
                        }
                        ws.insert((org, project, webhook_id), sec.clone());
                        prev
                    };
                    if let Some(prev) = old_secret
                        && prev != sec
                    {
                        let until = now_ns.saturating_add(24 * 3600 * 1_000_000_000);
                        self.core
                            .phase5
                            .previous_webhook_secrets
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert((org, webhook_id), (prev, until));
                        secret_rotated_at_ns = Some(now_ns);
                        previous_secret_until_ns = Some(until);
                    }
                    has_secret = true;
                    self.core.phase5.persist_sealed_secrets();
                }

                let next_ver = existing_opt
                    .as_ref()
                    .map_or(1, |e| e.version.saturating_add(1));
                let ep_meta = EventWebhookMeta {
                    id: webhook_id,
                    org,
                    project,
                    name: name.clone(),
                    url: url.clone(),
                    events: events.clone(),
                    enabled,
                    version: next_ver,
                    secret_rotated_at_ns,
                    previous_secret_until_ns,
                };
                {
                    let mut map = self
                        .core
                        .phase5
                        .event_webhook_meta
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    map.insert((org, webhook_id), ep_meta.clone());
                    let _ = self.core.phase5.state_store.save_event_webhook_meta(&map);
                }
                let secret_key_id = if has_secret {
                    format!("whk-{webhook_id}")
                } else {
                    String::new()
                };
                self.core
                    .commit_control_command(
                        CommandScope::OrgScoped { org },
                        Precondition::None,
                        Body::UpsertEventWebhook {
                            org,
                            project,
                            webhook_id,
                            name: name.clone(),
                            url: url.clone(),
                            secret_key_id,
                            events_mask: 0xFFFF_FFFF,
                            enabled,
                        },
                    )
                    .map_err(HttpFault::from)?;
                let ep_view = endpoint_to_view(&ep_meta, has_secret, &[]);
                Ok(serde_json::json!({
                    "state": "committed",
                    "endpoint": ep_view,
                    "id": webhook_id.to_string(),
                    "name": name,
                    "url": url,
                    "events": events,
                    "enabled": enabled,
                    "has_secret": has_secret,
                }))
            }
            "test" => {
                let ep_id_s = req
                    .endpoint
                    .as_ref()
                    .and_then(serde_json::Value::as_str)
                    .or(req.id.as_deref())
                    .ok_or(HttpFault::BadRequest("event_request_invalid"))?;
                let ep_id = parse_id(ep_id_s)?;
                let ep = self
                    .core
                    .phase5
                    .event_webhook_meta
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&(org, ep_id))
                    .cloned()
                    .ok_or_else(|| HttpFault::from(Cause::NotFound))?;
                if !ep.enabled {
                    return Err(HttpFault::BadRequest("event_endpoint_disabled"));
                }
                let project = match req_proj {
                    Some(p) => p,
                    None => {
                        let ctl = self
                            .core
                            .control
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        let mut projs: Vec<Id> = ctl
                            .state()
                            .registry()
                            .projects()
                            .values()
                            .filter(|p| p.org == org && p.enabled)
                            .map(|p| p.project)
                            .collect();
                        projs.sort();
                        *projs
                            .first()
                            .ok_or(HttpFault::BadRequest("event_test_no_project"))?
                    }
                };
                enqueue_event_for_org(
                    &self.core,
                    org,
                    project,
                    "test.ping",
                    "endpoint",
                    ep_id,
                    Some(ep_id),
                );
                Ok(serde_json::json!({
                    "state": "requested",
                    "endpoint": ep_id.to_string(),
                    "project": project.to_string(),
                }))
            }
            "deliveries" => {
                let ep_id_s = req
                    .endpoint
                    .as_ref()
                    .and_then(serde_json::Value::as_str)
                    .or(req.id.as_deref())
                    .ok_or(HttpFault::BadRequest("event_request_invalid"))?;
                let ep_id = parse_id(ep_id_s)?;
                let exists = self
                    .core
                    .phase5
                    .event_webhook_meta
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .contains_key(&(org, ep_id));
                if !exists {
                    return Err(HttpFault::from(Cause::NotFound));
                }
                let limit = req.limit.unwrap_or(50).clamp(1, 200) as usize;
                let mut dels: Vec<StoredEventDelivery> = self
                    .core
                    .phase5
                    .event_deliveries
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .values()
                    .filter(|d| d.org == org && d.endpoint_id == ep_id)
                    .cloned()
                    .collect();
                dels.sort_by(|a, b| {
                    b.eligible_at_ns
                        .cmp(&a.eligible_at_ns)
                        .then_with(|| b.id.to_string().cmp(&a.id.to_string()))
                });
                let views: Vec<serde_json::Value> =
                    dels.iter().take(limit).map(delivery_to_view).collect();
                let mut resp = serde_json::json!({
                    "org": org.to_string(),
                    "endpoint": ep_id.to_string(),
                    "state": if views.is_empty() { "empty" } else { "ready" },
                    "deliveries": views,
                });
                if views.is_empty() {
                    resp["reason"] = serde_json::Value::String("no_deliveries".to_owned());
                }
                Ok(resp)
            }
            "delete" => {
                let ep_obj = req.endpoint.as_ref().unwrap_or(&req.payload);
                let webhook_id = req
                    .id
                    .as_deref()
                    .or_else(|| req.endpoint.as_ref().and_then(serde_json::Value::as_str))
                    .or_else(|| ep_obj.get("id").and_then(serde_json::Value::as_str))
                    .map(parse_id)
                    .transpose()?
                    .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                let removed_meta = {
                    let mut map = self
                        .core
                        .phase5
                        .event_webhook_meta
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let removed = map.remove(&(org, webhook_id));
                    let _ = self.core.phase5.state_store.save_event_webhook_meta(&map);
                    removed
                };
                let project = req_proj
                    .or_else(|| removed_meta.as_ref().map(|m| m.project))
                    .unwrap_or(org);
                self.core
                    .commit_control_command(
                        CommandScope::OrgScoped { org },
                        Precondition::None,
                        Body::DeleteEventWebhook {
                            org,
                            project,
                            webhook_id,
                        },
                    )
                    .map_err(HttpFault::from)?;
                {
                    let mut ws = self
                        .core
                        .phase5
                        .webhook_secrets
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    ws.remove(&(org, project, webhook_id));
                    ws.remove(&(org, org, webhook_id));
                    if let Some(ref rm) = removed_meta {
                        ws.remove(&(org, rm.project, webhook_id));
                    }
                }
                self.core
                    .phase5
                    .previous_webhook_secrets
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&(org, webhook_id));
                self.core.phase5.persist_sealed_secrets();
                Ok(serde_json::json!({ "deleted": true, "id": webhook_id.to_string() }))
            }
            _ => Err(HttpFault::BadRequest("event_request_invalid")),
        }
    }

    async fn gitlab_issues(
        &self,
        _ctx: AuthContext,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = self.extract_org_project(&req)?;
        let project =
            req_proj.ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let op = req.action.as_deref().unwrap_or("list");
        let ent_obj = req.entity.as_ref().unwrap_or(&req.payload);
        let ent_kind = ent_obj
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("incident");
        let ent_id_opt = ent_obj
            .get("id")
            .and_then(serde_json::Value::as_str)
            .or(req.id.as_deref())
            .or(req.issue.as_deref())
            .or_else(|| {
                req.payload
                    .get("entity_id")
                    .and_then(serde_json::Value::as_str)
            });

        let make_marker = |kind: &str, entity_id: Id| -> String {
            let digest = sp_model::sha256(format!("{org}:{kind}:{entity_id}").as_bytes());
            let hex = sp_model::format_hash_hex(&digest);
            format!("soundpost-ref-{}", &hex[..16])
        };

        let make_default_desc = |kind: &str, entity_id: Id| -> String {
            let short = &entity_id.to_string()[..8];
            let mut desc = format!(
                "Soundpost {kind} `{short}`\n\n- ID: `{entity_id}`\n- Project: `{project}`\n"
            );
            if kind == "incident"
                && let Some(st) = self
                    .core
                    .phase5
                    .incident_book
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get_incident(
                        &org.to_string(),
                        &project.to_string(),
                        &entity_id.to_string(),
                    )
            {
                let sev = match st.severity {
                    sp_workflow::incidents::ImpactSeverity::Critical => "critical",
                    sp_workflow::incidents::ImpactSeverity::Major => "major",
                    sp_workflow::incidents::ImpactSeverity::Minor => "minor",
                };
                let status = match st.human_status {
                    sp_workflow::incidents::HumanStatus::Open => "open",
                    sp_workflow::incidents::HumanStatus::Acknowledged => "acknowledged",
                    sp_workflow::incidents::HumanStatus::Resolved => "resolved",
                    sp_workflow::incidents::HumanStatus::Retired => "retired",
                };
                desc.push_str(&format!("- Severity: `{sev}`\n- Status: `{status}`\n"));
            } else if kind == "issue"
                && let Ok(Some(iss)) = self
                    .core
                    .phase5
                    .issue_book
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(
                        &org.to_string(),
                        &project.to_string(),
                        &entity_id.to_string(),
                    )
            {
                let wf = match iss.workflow {
                    IssueWorkflow::Open => "open",
                    IssueWorkflow::Resolved => "resolved",
                    IssueWorkflow::Ignored => "ignored",
                };
                desc.push_str(&format!("- Status: `{wf}`\n"));
            }
            desc
        };

        if op == "list" || op == "read" || op == "preview" {
            if !caller_is_org_admin(&self.core, caller, org) {
                let _scope = authorize_caller_scope(
                    &self.core,
                    caller,
                    org,
                    project,
                    Permission::TelemetryRead,
                )?;
            }
            if op == "preview" {
                let entity_id = ent_id_opt
                    .map(parse_id)
                    .transpose()?
                    .ok_or(HttpFault::BadRequest("gitlab_request_invalid"))?;
                let existing = self
                    .core
                    .phase5
                    .gitlab_entity_links
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&(org, project, ent_kind.to_owned(), entity_id))
                    .cloned();
                let existing_json = existing.as_ref().map(|l| {
                    let mut ev = serde_json::json!({
                        "state": l.state,
                        "gitlab_project": l.gitlab_project,
                    });
                    if !l.url.is_empty() {
                        ev["url"] = serde_json::Value::String(l.url.clone());
                    }
                    if l.iid > 0 {
                        ev["iid"] = serde_json::Value::String(format_canonical_u64(l.iid));
                    }
                    if let Some(ref c) = l.code {
                        ev["code"] = serde_json::Value::String(c.clone());
                    }
                    ev
                });
                let cfg_opt = self
                    .core
                    .phase5
                    .gitlab_org_configs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&org)
                    .cloned();
                let Some(cfg) = cfg_opt.filter(|c| c.enabled && !c.base_url.is_empty()) else {
                    return Ok(serde_json::json!({
                        "state": "not_available",
                        "reason": "gitlab_not_connected",
                        "title": "",
                        "description": "",
                        "labels": [],
                        "existing": existing_json,
                    }));
                };
                let proj_s = project.to_string();
                let Some(mapping) = cfg.mappings.iter().find(|m| m.project_id == proj_s) else {
                    return Ok(serde_json::json!({
                        "state": "not_available",
                        "reason": "gitlab_mapping_missing",
                        "title": "",
                        "description": "",
                        "labels": [],
                        "existing": existing_json,
                    }));
                };
                if !mapping.create_from.is_empty()
                    && !mapping.create_from.iter().any(|k| k == ent_kind)
                {
                    return Ok(serde_json::json!({
                        "state": "not_available",
                        "reason": "gitlab_kind_disabled",
                        "title": "",
                        "description": "",
                        "labels": [],
                        "existing": existing_json,
                    }));
                }
                let short = &entity_id.to_string()[..8];
                let default_title = format!("Soundpost {ent_kind} {short}");
                let default_desc = make_default_desc(ent_kind, entity_id);
                return Ok(serde_json::json!({
                    "state": "ready",
                    "gitlab_project": mapping.gitlab_project,
                    "title": default_title,
                    "description": default_desc,
                    "labels": mapping.labels,
                    "existing": existing_json,
                }));
            }
            let ctl = self
                .core
                .control
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let links: Vec<serde_json::Value> = ctl
                .state()
                .workflow()
                .gitlab_links()
                .values()
                .filter(|l| l.org == org && l.project == project)
                .map(|l| {
                    serde_json::json!({
                        "link_id": l.link_id.to_string(),
                        "entity_id": l.entity_id.to_string(),
                        "project_path": l.project_path,
                        "iid": l.external_iid,
                        "web_url": l.external_url,
                        "version": format_canonical_u64(l.version),
                    })
                })
                .collect();
            return Ok(serde_json::json!({ "links": links }));
        }

        let write_perm = if ent_kind == "issue" {
            Permission::IssuesWrite
        } else {
            Permission::IncidentsWrite
        };
        if !caller_is_org_admin(&self.core, caller, org) {
            let _scope = authorize_caller_scope(&self.core, caller, org, project, write_perm)?;
        }

        let record_inc_event = |kind: &str,
                                entity_id: Id,
                                result: Option<&str>,
                                gl_proj: Option<&str>,
                                iid: Option<u64>,
                                url: Option<&str>,
                                code: Option<&str>| {
            if ent_kind != "incident" {
                return;
            }
            let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos()).unwrap_or(1);
            let after_book_version = self
                .core
                .phase5
                .incident_book
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_incident(
                    &org.to_string(),
                    &project.to_string(),
                    &entity_id.to_string(),
                )
                .map_or(0, |st| st.version);
            let mut map = self
                .core
                .phase5
                .incident_external_events
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            map.entry((org, project, entity_id))
                .or_default()
                .push(IncidentExternalEvent {
                    kind: kind.to_owned(),
                    at_ns: now_ns,
                    actor: caller.principal.to_string(),
                    provider: "gitlab".to_owned(),
                    result: result.map(str::to_owned),
                    project: gl_proj.map(str::to_owned),
                    iid,
                    url: url.map(str::to_owned),
                    code: code.map(str::to_owned),
                    after_book_version,
                });
            let _ = self
                .core
                .phase5
                .state_store
                .save_incident_external_events(&map);
        };

        match op {
            "create" => {
                let entity_id = ent_id_opt
                    .map(parse_id)
                    .transpose()?
                    .ok_or(HttpFault::BadRequest("gitlab_request_invalid"))?;
                // Idempotent: never create a second issue if already linked.
                if let Some(existing) = self
                    .core
                    .phase5
                    .gitlab_entity_links
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&(org, project, ent_kind.to_owned(), entity_id))
                    .cloned()
                    && existing.state == "linked"
                {
                    return Ok(serde_json::json!({
                        "state": "linked",
                        "created": false,
                        "url": existing.url,
                        "gitlab_project": existing.gitlab_project,
                        "iid": format_canonical_u64(existing.iid),
                    }));
                }
                let cfg_opt = self
                    .core
                    .phase5
                    .gitlab_org_configs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&org)
                    .cloned();
                let Some(cfg) = cfg_opt.filter(|c| c.enabled && !c.base_url.is_empty()) else {
                    return Ok(serde_json::json!({
                        "state": "refused",
                        "created": false,
                        "code": "gitlab_not_connected",
                    }));
                };
                let proj_s = project.to_string();
                let Some(mapping) = cfg.mappings.iter().find(|m| m.project_id == proj_s) else {
                    return Ok(serde_json::json!({
                        "state": "refused",
                        "created": false,
                        "code": "gitlab_mapping_missing",
                    }));
                };
                if !mapping.create_from.is_empty()
                    && !mapping.create_from.iter().any(|k| k == ent_kind)
                {
                    return Ok(serde_json::json!({
                        "state": "refused",
                        "created": false,
                        "code": "gitlab_kind_disabled",
                    }));
                }
                let Some(token) = cfg.token_secret.as_deref().filter(|t| !t.is_empty()) else {
                    return Ok(serde_json::json!({
                        "state": "refused",
                        "created": false,
                        "code": "gitlab_unauthorized",
                    }));
                };
                let Some(dialer) = build_egress_dialer(&self.core) else {
                    return Ok(serde_json::json!({
                        "state": "refused",
                        "created": false,
                        "code": "gitlab_invalid",
                    }));
                };
                let client = match GitLabClient::new(&cfg.base_url, token, dialer) {
                    Ok(c) => c,
                    Err(sp_workflow::WorkflowError::Forbidden(_)) => {
                        return Ok(serde_json::json!({
                            "state": "refused",
                            "created": false,
                            "code": "gitlab_egress_blocked",
                        }));
                    }
                    Err(_) => {
                        return Ok(serde_json::json!({
                            "state": "refused",
                            "created": false,
                            "code": "gitlab_invalid",
                        }));
                    }
                };
                let marker = make_marker(ent_kind, entity_id);
                let short = &entity_id.to_string()[..8];
                let title = req
                    .title
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("Soundpost {ent_kind} {short}"));
                let description = req
                    .description
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| make_default_desc(ent_kind, entity_id));

                record_inc_event(
                    "external_begin",
                    entity_id,
                    None,
                    Some(&mapping.gitlab_project),
                    None,
                    None,
                    None,
                );

                // First check if already created under this marker, then create once.
                let found_res = client
                    .find_issue_by_marker(&mapping.gitlab_project, &marker)
                    .await;
                let (issue_res, created) = match found_res {
                    Ok(Some(existing_issue)) => (Ok(existing_issue), false),
                    Ok(None) => (
                        client
                            .create_issue(&mapping.gitlab_project, &title, &description, &marker)
                            .await,
                        true,
                    ),
                    Err(e) => (Err(e), false),
                };

                match issue_res {
                    Ok(issue_ref) => {
                        let link_id = OsRng.random_id();
                        let _ = self.core.commit_control_command(
                            CommandScope::OrgScoped { org },
                            Precondition::None,
                            Body::UpsertGitLabLink {
                                org,
                                project,
                                link_id,
                                entity_id,
                                project_path: mapping.gitlab_project.clone(),
                                external_iid: issue_ref.iid,
                                external_url: issue_ref.web_url.clone(),
                            },
                        );
                        {
                            let mut links = self
                                .core
                                .phase5
                                .gitlab_entity_links
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner);
                            links.insert(
                                (org, project, ent_kind.to_owned(), entity_id),
                                GitLabEntityLinkState {
                                    org,
                                    project,
                                    kind: ent_kind.to_owned(),
                                    entity_id,
                                    state: "linked".to_owned(),
                                    gitlab_project: mapping.gitlab_project.clone(),
                                    iid: issue_ref.iid,
                                    url: issue_ref.web_url.clone(),
                                    marker,
                                    code: None,
                                },
                            );
                            let _ = self
                                .core
                                .phase5
                                .state_store
                                .save_gitlab_entity_links(&links);
                        }
                        record_inc_event(
                            "external_end",
                            entity_id,
                            Some("linked"),
                            Some(&mapping.gitlab_project),
                            Some(issue_ref.iid),
                            Some(&issue_ref.web_url),
                            None,
                        );
                        Ok(serde_json::json!({
                            "state": "linked",
                            "created": created,
                            "url": issue_ref.web_url,
                            "gitlab_project": mapping.gitlab_project,
                            "iid": format_canonical_u64(issue_ref.iid),
                        }))
                    }
                    Err(gl_err) if gl_err.unknown => {
                        {
                            let mut links = self
                                .core
                                .phase5
                                .gitlab_entity_links
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner);
                            links.insert(
                                (org, project, ent_kind.to_owned(), entity_id),
                                GitLabEntityLinkState {
                                    org,
                                    project,
                                    kind: ent_kind.to_owned(),
                                    entity_id,
                                    state: "unknown".to_owned(),
                                    gitlab_project: mapping.gitlab_project.clone(),
                                    iid: 0,
                                    url: String::new(),
                                    marker,
                                    code: Some(gl_err.code.to_owned()),
                                },
                            );
                            let _ = self
                                .core
                                .phase5
                                .state_store
                                .save_gitlab_entity_links(&links);
                        }
                        record_inc_event(
                            "external_end",
                            entity_id,
                            Some("unknown"),
                            Some(&mapping.gitlab_project),
                            None,
                            None,
                            Some(gl_err.code),
                        );
                        Ok(serde_json::json!({
                            "state": "unknown",
                            "created": false,
                            "gitlab_project": mapping.gitlab_project,
                            "code": gl_err.code,
                        }))
                    }
                    Err(gl_err) => {
                        record_inc_event(
                            "external_end",
                            entity_id,
                            Some("refused"),
                            Some(&mapping.gitlab_project),
                            None,
                            None,
                            Some(gl_err.code),
                        );
                        Ok(serde_json::json!({
                            "state": "refused",
                            "created": false,
                            "code": gl_err.code,
                        }))
                    }
                }
            }
            "recheck" => {
                let entity_id = ent_id_opt
                    .map(parse_id)
                    .transpose()?
                    .ok_or(HttpFault::BadRequest("gitlab_request_invalid"))?;
                let prev_link = self
                    .core
                    .phase5
                    .gitlab_entity_links
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&(org, project, ent_kind.to_owned(), entity_id))
                    .cloned();
                if let Some(ref existing) = prev_link
                    && existing.state == "linked"
                {
                    return Ok(serde_json::json!({
                        "state": "linked",
                        "created": false,
                        "url": existing.url,
                        "gitlab_project": existing.gitlab_project,
                        "iid": format_canonical_u64(existing.iid),
                    }));
                }
                let cfg_opt = self
                    .core
                    .phase5
                    .gitlab_org_configs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&org)
                    .cloned();
                let Some(cfg) = cfg_opt.filter(|c| c.enabled && !c.base_url.is_empty()) else {
                    return Ok(serde_json::json!({
                        "state": "refused",
                        "created": false,
                        "code": "gitlab_not_connected",
                    }));
                };
                let proj_s = project.to_string();
                let gl_proj = prev_link
                    .as_ref()
                    .map(|l| l.gitlab_project.clone())
                    .or_else(|| {
                        cfg.mappings
                            .iter()
                            .find(|m| m.project_id == proj_s)
                            .map(|m| m.gitlab_project.clone())
                    });
                let Some(gitlab_project) = gl_proj else {
                    return Ok(serde_json::json!({
                        "state": "refused",
                        "created": false,
                        "code": "gitlab_mapping_missing",
                    }));
                };
                let Some(token) = cfg.token_secret.as_deref().filter(|t| !t.is_empty()) else {
                    return Ok(serde_json::json!({
                        "state": "refused",
                        "created": false,
                        "code": "gitlab_unauthorized",
                    }));
                };
                let Some(dialer) = build_egress_dialer(&self.core) else {
                    return Ok(serde_json::json!({
                        "state": "refused",
                        "created": false,
                        "code": "gitlab_invalid",
                    }));
                };
                let Ok(client) = GitLabClient::new(&cfg.base_url, token, dialer) else {
                    return Ok(serde_json::json!({
                        "state": "refused",
                        "created": false,
                        "code": "gitlab_invalid",
                    }));
                };
                let marker = prev_link
                    .as_ref()
                    .map(|l| l.marker.clone())
                    .unwrap_or_else(|| make_marker(ent_kind, entity_id));
                match client.find_issue_by_marker(&gitlab_project, &marker).await {
                    Ok(Some(issue_ref)) => {
                        let link_id = OsRng.random_id();
                        let _ = self.core.commit_control_command(
                            CommandScope::OrgScoped { org },
                            Precondition::None,
                            Body::UpsertGitLabLink {
                                org,
                                project,
                                link_id,
                                entity_id,
                                project_path: gitlab_project.clone(),
                                external_iid: issue_ref.iid,
                                external_url: issue_ref.web_url.clone(),
                            },
                        );
                        {
                            let mut links = self
                                .core
                                .phase5
                                .gitlab_entity_links
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner);
                            links.insert(
                                (org, project, ent_kind.to_owned(), entity_id),
                                GitLabEntityLinkState {
                                    org,
                                    project,
                                    kind: ent_kind.to_owned(),
                                    entity_id,
                                    state: "linked".to_owned(),
                                    gitlab_project: gitlab_project.clone(),
                                    iid: issue_ref.iid,
                                    url: issue_ref.web_url.clone(),
                                    marker,
                                    code: None,
                                },
                            );
                            let _ = self
                                .core
                                .phase5
                                .state_store
                                .save_gitlab_entity_links(&links);
                        }
                        record_inc_event(
                            "external_end",
                            entity_id,
                            Some("linked"),
                            Some(&gitlab_project),
                            Some(issue_ref.iid),
                            Some(&issue_ref.web_url),
                            None,
                        );
                        Ok(serde_json::json!({
                            "state": "linked",
                            "created": false,
                            "url": issue_ref.web_url,
                            "gitlab_project": gitlab_project,
                            "iid": format_canonical_u64(issue_ref.iid),
                        }))
                    }
                    Ok(None) => Ok(serde_json::json!({
                        "state": "not_linked",
                        "created": false,
                    })),
                    Err(gl_err) => Ok(serde_json::json!({
                        "state": if gl_err.unknown { "unknown" } else { "refused" },
                        "created": false,
                        "code": gl_err.code,
                    })),
                }
            }
            "link" => {
                let entity_id = ent_id_opt
                    .map(parse_id)
                    .transpose()?
                    .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                let project_path = ent_obj
                    .get("project_path")
                    .or_else(|| req.payload.get("project_path"))
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
                    .to_owned();
                let _ = encode_project_path(&project_path)
                    .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                let iid = ent_obj
                    .get("iid")
                    .or_else(|| req.payload.get("iid"))
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(1);
                let web_url = ent_obj
                    .get("web_url")
                    .or_else(|| req.payload.get("web_url"))
                    .and_then(serde_json::Value::as_str)
                    .filter(|u| u.starts_with("https://"))
                    .map(str::to_owned)
                    .unwrap_or_else(|| {
                        format!("https://gitlab.example.test/{project_path}/-/issues/{iid}")
                    });
                let link_id = OsRng.random_id();
                let marker = issue_marker(&org.to_string(), "entity", &entity_id.to_string());
                self.core
                    .commit_control_command(
                        CommandScope::OrgScoped { org },
                        Precondition::None,
                        Body::UpsertGitLabLink {
                            org,
                            project,
                            link_id,
                            entity_id,
                            project_path: project_path.clone(),
                            external_iid: iid,
                            external_url: web_url.clone(),
                        },
                    )
                    .map_err(HttpFault::from)?;
                Ok(serde_json::json!({
                    "link_id": link_id.to_string(),
                    "entity_id": entity_id.to_string(),
                    "project_path": project_path,
                    "iid": iid,
                    "web_url": web_url,
                    "marker": marker,
                }))
            }
            "delete" => {
                let link_id = req
                    .id
                    .as_deref()
                    .or_else(|| {
                        req.payload
                            .get("link_id")
                            .and_then(serde_json::Value::as_str)
                    })
                    .map(parse_id)
                    .transpose()?
                    .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                self.core
                    .commit_control_command(
                        CommandScope::OrgScoped { org },
                        Precondition::None,
                        Body::DeleteGitLabLink {
                            org,
                            project,
                            link_id,
                        },
                    )
                    .map_err(HttpFault::from)?;
                Ok(serde_json::json!({ "deleted": true, "link_id": link_id.to_string() }))
            }
            _ => Err(HttpFault::BadRequest("gitlab_op_unknown")),
        }
    }

    async fn gitlab_settings(
        &self,
        _ctx: AuthContext,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = self.extract_org_project(&req)?;
        let is_org_admin = caller_is_org_admin(&self.core, caller, org);
        let is_org_member = is_org_admin || {
            let ctl = self
                .core
                .control
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            ctl.state()
                .registry()
                .membership(org, caller.principal)
                .is_some_and(|m| m.active)
        };
        let op = req.action.as_deref().unwrap_or("read");
        let build_settings_view = |cfg: &GitLabOrgConfig, can_edit: bool, committed: bool| {
            let base_host = cfg
                .base_url
                .strip_prefix("https://")
                .or_else(|| cfg.base_url.strip_prefix("http://"))
                .unwrap_or(&cfg.base_url)
                .split(['/', '?', '#'])
                .next()
                .unwrap_or("")
                .to_owned();
            let mut token_view = serde_json::json!({ "has_token": cfg.has_token });
            if let Some(ref exp) = cfg.token_expires_at
                && !exp.is_empty()
            {
                token_view["expires_at"] = serde_json::Value::String(exp.clone());
            }
            if !cfg.token_scopes.is_empty() {
                token_view["scopes"] = serde_json::json!(cfg.token_scopes);
            }
            let mut resp = serde_json::json!({
                "connected": cfg.enabled && !cfg.base_url.is_empty(),
                "base_host": base_host,
                "mappings": cfg.mappings,
                "token": token_view,
                "epoch": format_canonical_u64(self.core.control_applied_index().max(1)),
                "can_edit": can_edit,
                "org": org.to_string(),
                "settings": cfg,
            });
            if committed {
                resp["state"] = serde_json::Value::String("committed".to_owned());
                resp["ok"] = serde_json::Value::Bool(true);
            }
            resp
        };

        if op == "read" || op == "get" {
            if !is_org_member {
                return Err(HttpFault::from(Cause::NotFound));
            }
            let cfg = self
                .core
                .phase5
                .gitlab_org_configs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&org)
                .cloned()
                .unwrap_or_default();
            return Ok(build_settings_view(&cfg, is_org_admin, false));
        }

        if !is_org_admin {
            return Err(HttpFault::from(Cause::NotFound));
        }

        if op == "disconnect" {
            let empty = GitLabOrgConfig::default();
            let prev_cfg = {
                let mut map = self
                    .core
                    .phase5
                    .gitlab_org_configs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let prev = map.remove(&org);
                let _ = self.core.phase5.state_store.save_gitlab_org_configs(&map);
                prev
            };
            let legacy_projects: Vec<Id> = {
                let mut legacy = self
                    .core
                    .phase5
                    .gitlab_configs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let mut pids: Vec<Id> = legacy
                    .keys()
                    .filter(|(o, _)| *o == org)
                    .map(|(_, p)| *p)
                    .collect();
                if let Some(ref pc) = prev_cfg {
                    for m in &pc.mappings {
                        if let Ok(pid) = parse_id(&m.project_id)
                            && !pids.contains(&pid)
                        {
                            pids.push(pid);
                        }
                    }
                }
                legacy.retain(|(o, _), _| *o != org);
                pids
            };
            self.core.phase5.persist_sealed_secrets();
            if let Ok(encoded_empty_proj) =
                serde_json::to_vec(&super::GitLabProjectConfig::default())
            {
                for pid in legacy_projects {
                    let _ = self.core.commit_control_command(
                        CommandScope::InstanceAdmin,
                        Precondition::None,
                        Body::PutInstanceRecord {
                            key: format!("cfg/gitlab/{org}/{pid}"),
                            value: encoded_empty_proj.clone(),
                        },
                    );
                }
            }
            if let Ok(encoded_empty_org) = serde_json::to_vec(&empty) {
                let _ = self.core.commit_control_command(
                    CommandScope::InstanceAdmin,
                    Precondition::None,
                    Body::PutInstanceRecord {
                        key: format!("cfg/gitlab/{org}"),
                        value: encoded_empty_org,
                    },
                );
            }
            return Ok(build_settings_view(&empty, true, true));
        }

        if op == "test" {
            let cfg_opt = self
                .core
                .phase5
                .gitlab_org_configs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&org)
                .cloned();
            let Some(cfg) = cfg_opt.filter(|c| c.enabled && !c.base_url.is_empty()) else {
                return Ok(serde_json::json!({
                    "ok": false,
                    "code": "gitlab_not_connected",
                }));
            };
            let Some(token) = cfg.token_secret.as_deref().filter(|t| !t.is_empty()) else {
                return Ok(serde_json::json!({
                    "ok": false,
                    "code": "gitlab_unauthorized",
                }));
            };
            let Some(dialer) = build_egress_dialer(&self.core) else {
                return Ok(serde_json::json!({
                    "ok": false,
                    "code": "gitlab_invalid",
                }));
            };
            let url = format!(
                "{}/api/v4/personal_access_tokens/self",
                cfg.base_url.trim_end_matches('/')
            );
            let headers = [("private-token", token.to_owned())];
            match dialer
                .send_https(
                    sp_httpapi::Method::GET,
                    &url,
                    &headers,
                    sp_httpapi::Bytes::new(),
                )
                .await
            {
                Ok((status, _, body)) => {
                    let code = status.as_u16();
                    if code == 200 {
                        let parsed: GitLabTokenInfo = match serde_json::from_slice(&body) {
                            Ok(p) => p,
                            Err(_) => {
                                return Ok(serde_json::json!({
                                    "ok": false,
                                    "code": "gitlab_bad_response",
                                }));
                            }
                        };
                        {
                            let mut map = self
                                .core
                                .phase5
                                .gitlab_org_configs
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner);
                            if let Some(entry) = map.get_mut(&org) {
                                entry.token_scopes = parsed.scopes.clone();
                                entry.token_expires_at = parsed.expires_at.clone();
                            }
                            let _ = self.core.phase5.state_store.save_gitlab_org_configs(&map);
                        }
                        let mut resp = serde_json::json!({
                            "ok": parsed.active,
                            "scopes": parsed.scopes,
                        });
                        if let Some(exp) = parsed.expires_at {
                            resp["expires_at"] = serde_json::Value::String(exp);
                        }
                        if !parsed.active {
                            resp["code"] =
                                serde_json::Value::String("gitlab_token_inactive".to_owned());
                        }
                        Ok(resp)
                    } else {
                        let err_code = match code {
                            401 => "gitlab_unauthorized",
                            403 => "gitlab_forbidden",
                            404 => "gitlab_not_found",
                            300..=399 => "gitlab_redirect_refused",
                            _ => "gitlab_server_error",
                        };
                        Ok(serde_json::json!({
                            "ok": false,
                            "code": err_code,
                        }))
                    }
                }
                Err(sp_workflow::notify::EgressHttpError::Blocked) => Ok(serde_json::json!({
                    "ok": false,
                    "code": "gitlab_egress_blocked",
                })),
                Err(_) => Ok(serde_json::json!({
                    "ok": false,
                    "code": "gitlab_unreachable",
                })),
            }
        } else {
            // `save` / `upsert` / `set`
            let conn_obj = req.connection.as_ref().unwrap_or(&req.payload);
            let base_url = conn_obj
                .get("base_url")
                .or_else(|| conn_obj.get("url"))
                .or_else(|| req.payload.get("base_url"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|u| u.starts_with("https://"))
                .ok_or(HttpFault::BadRequest("gitlab_base_url_invalid"))?
                .trim_end_matches('/')
                .to_owned();
            if let Some(dialer) = build_egress_dialer(&self.core)
                && let Err(e) = dialer.validate_url(&base_url)
            {
                return Err(match e {
                    sp_workflow::WorkflowError::Forbidden(_) => {
                        HttpFault::BadRequest("gitlab_egress_blocked")
                    }
                    _ => HttpFault::BadRequest("gitlab_base_url_invalid"),
                });
            }
            let mut mappings = Vec::new();
            if let Some(arr) = conn_obj
                .get("mappings")
                .or_else(|| req.payload.get("mappings"))
                .and_then(serde_json::Value::as_array)
            {
                for item in arr {
                    let pid = item
                        .get("project_id")
                        .or_else(|| item.get("project"))
                        .and_then(serde_json::Value::as_str)
                        .ok_or(HttpFault::BadRequest("gitlab_request_invalid"))?;
                    let _ = parse_id(pid)?;
                    let glp = item
                        .get("gitlab_project")
                        .or_else(|| item.get("project_path"))
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or(HttpFault::BadRequest("gitlab_request_invalid"))?;
                    let _ = encode_project_path(glp)
                        .map_err(|_| HttpFault::BadRequest("gitlab_request_invalid"))?;
                    let create_from: Vec<String> = item
                        .get("create_from")
                        .and_then(serde_json::Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(serde_json::Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        })
                        .filter(|v: &Vec<String>| !v.is_empty())
                        .unwrap_or_else(|| vec!["incident".to_owned(), "issue".to_owned()]);
                    let labels: Vec<String> = item
                        .get("labels")
                        .and_then(serde_json::Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(serde_json::Value::as_str)
                                .map(|s| s.trim().to_owned())
                                .filter(|s| !s.is_empty())
                                .collect()
                        })
                        .unwrap_or_default();
                    mappings.push(GitLabProjectMapping {
                        project_id: pid.to_owned(),
                        gitlab_project: glp.to_owned(),
                        create_from,
                        labels,
                    });
                }
            } else if let Some(pp) = conn_obj
                .get("project_path")
                .or_else(|| req.payload.get("project_path"))
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                let _ = encode_project_path(pp)
                    .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                let pid = req_proj.unwrap_or(org);
                mappings.push(GitLabProjectMapping {
                    project_id: pid.to_string(),
                    gitlab_project: pp.trim().to_owned(),
                    create_from: vec!["incident".to_owned(), "issue".to_owned()],
                    labels: Vec::new(),
                });
            }
            let token_opt = conn_obj
                .get("token")
                .or_else(|| conn_obj.get("secret"))
                .or_else(|| req.payload.get("token"))
                .and_then(serde_json::Value::as_str)
                .filter(|t| !t.is_empty())
                .map(str::to_owned);
            let enabled = req
                .enabled
                .or_else(|| conn_obj.get("enabled").and_then(serde_json::Value::as_bool))
                .unwrap_or(true);
            let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos()).unwrap_or(1);
            let cfg = {
                let mut map = self
                    .core
                    .phase5
                    .gitlab_org_configs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let entry = map.entry(org).or_default();
                entry.base_url = base_url;
                entry.mappings = mappings;
                entry.enabled = enabled;
                if let Some(tok) = token_opt {
                    entry.has_token = true;
                    entry.token_secret = Some(tok);
                }
                entry.updated_at_ns = now_ns;
                let snap = entry.clone();
                let _ = self.core.phase5.state_store.save_gitlab_org_configs(&map);
                snap
            };
            {
                let mut legacy = self
                    .core
                    .phase5
                    .gitlab_configs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for m in &cfg.mappings {
                    if let Ok(pid) = parse_id(&m.project_id) {
                        legacy.insert(
                            (org, pid),
                            super::GitLabProjectConfig {
                                base_url: cfg.base_url.clone(),
                                project_path: m.gitlab_project.clone(),
                                enabled: cfg.enabled,
                                has_token: cfg.has_token,
                                token_secret: cfg.token_secret.clone(),
                                updated_at_ns: cfg.updated_at_ns,
                            },
                        );
                    }
                }
                if let Some(pid) = req_proj {
                    let project_path = cfg
                        .mappings
                        .iter()
                        .find(|m| m.project_id == pid.to_string())
                        .map(|m| m.gitlab_project.clone())
                        .unwrap_or_default();
                    legacy.insert(
                        (org, pid),
                        super::GitLabProjectConfig {
                            base_url: cfg.base_url.clone(),
                            project_path,
                            enabled: cfg.enabled,
                            has_token: cfg.has_token,
                            token_secret: cfg.token_secret.clone(),
                            updated_at_ns: cfg.updated_at_ns,
                        },
                    );
                }
            }
            if cfg.has_token {
                self.core.phase5.persist_sealed_secrets();
            }
            for m in &cfg.mappings {
                if let Ok(pid) = parse_id(&m.project_id) {
                    let leg = super::GitLabProjectConfig {
                        base_url: cfg.base_url.clone(),
                        project_path: m.gitlab_project.clone(),
                        enabled: cfg.enabled,
                        has_token: cfg.has_token,
                        token_secret: None,
                        updated_at_ns: cfg.updated_at_ns,
                    };
                    if let Ok(encoded) = serde_json::to_vec(&leg) {
                        let _ = self.core.commit_control_command(
                            CommandScope::InstanceAdmin,
                            Precondition::None,
                            Body::PutInstanceRecord {
                                key: format!("cfg/gitlab/{org}/{pid}"),
                                value: encoded,
                            },
                        );
                    }
                }
            }
            if let Ok(encoded) = serde_json::to_vec(&cfg) {
                let _ = self.core.commit_control_command(
                    CommandScope::InstanceAdmin,
                    Precondition::None,
                    Body::PutInstanceRecord {
                        key: format!("cfg/gitlab/{org}"),
                        value: encoded,
                    },
                );
            }
            Ok(build_settings_view(&cfg, true, true))
        }
    }

    async fn cutover(
        &self,
        _ctx: AuthContext,
        caller: &CallerIdentity,
        req: ScopedEntityRequest,
    ) -> Result<serde_json::Value, HttpFault> {
        let (org, req_proj) = self.extract_org_project(&req)?;
        let is_admin = caller_is_org_admin(&self.core, caller, org);
        let op = req.action.as_deref().unwrap_or("read");
        if (op == "read" || op == "status")
            && let Some(project) = req_proj
        {
            if !is_admin {
                let _ = authorize_caller_scope(
                    &self.core,
                    caller,
                    org,
                    project,
                    Permission::PolicyWrite,
                )?;
            }
            let (pending, claimed, unknown) = {
                let ctl = self
                    .core
                    .control
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let mut p = 0u32;
                let mut c = 0u32;
                let mut u = 0u32;
                for intent in ctl.state().workflow().outbox_intents().values() {
                    if intent.org != org {
                        continue;
                    }
                    match intent.outcome {
                        sp_control::workflow_ledger::OutboxDeliveryOutcome::Pending => {
                            p = p.saturating_add(1);
                        }
                        sp_control::workflow_ledger::OutboxDeliveryOutcome::Claimed => {
                            c = c.saturating_add(1);
                        }
                        sp_control::workflow_ledger::OutboxDeliveryOutcome::Unknown => {
                            u = u.saturating_add(1);
                        }
                        _ => {}
                    }
                }
                (p, c, u)
            };
            let empty_digest = sp_model::format_hash_hex(&sp_model::sha256(b""));
            return Ok(serde_json::json!({
                "org": org.to_string(),
                "project": project.to_string(),
                "cutover": serde_json::Value::Null,
                "accounting": {
                    "pending": pending,
                    "claimed": claimed,
                    "lapsed": 0u32,
                    "unknown": unknown,
                    "unknown_digest": empty_digest,
                },
                "shadow": {
                    "observing": false,
                    "decisions": 0u32,
                    "by_kind": {},
                    "recent": [],
                },
                "history": {
                    "legacy_history": "read_only",
                    "importer": false,
                    "spans": [],
                },
            }));
        }
        if !is_admin {
            return Err(HttpFault::from(Cause::NotFound));
        }
        let key = format!("cfg/cutover/{org}");
        if op == "read" || op == "status" {
            let ctl = self
                .core
                .control
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let val = ctl
                .state()
                .instances()
                .get(&key)
                .and_then(|v| serde_json::from_slice::<serde_json::Value>(&v.value).ok())
                .unwrap_or_else(|| {
                    serde_json::json!({
                        "org": org.to_string(),
                        "stage": "shadow",
                        "ready": true,
                    })
                });
            return Ok(val);
        }
        let stage = req
            .state
            .as_deref()
            .or_else(|| req.payload.get("stage").and_then(serde_json::Value::as_str))
            .unwrap_or("dual");
        if !matches!(stage, "shadow" | "dual" | "primary" | "complete") {
            return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos()).unwrap_or(1);
        let doc = serde_json::json!({
            "org": org.to_string(),
            "stage": stage,
            "ready": true,
            "updated_at_ns": format_canonical_i64(now_ns),
            "actor": caller.principal.to_string(),
        });
        let encoded = serde_json::to_vec(&doc).unwrap_or_default();
        self.core
            .commit_control_command(
                CommandScope::InstanceAdmin,
                Precondition::None,
                Body::PutInstanceRecord {
                    key,
                    value: encoded,
                },
            )
            .map_err(HttpFault::from)?;
        Ok(doc)
    }
}

impl<D> ConsoleBackend for AppConsoleBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn handle_console_route<'a>(
        &'a self,
        ctx: AuthContext,
        route: &'static str,
        caller: &'a CallerIdentity,
        req: ScopedEntityRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            match route {
                "directory" => self.directory(caller, req).await,
                "directory_names" => self.directory_names(caller, req).await,
                "services_red" => self.services_red(caller, req).await,
                "releases_list" => self.releases_list(caller, req).await,
                "releases_deploys" => self.releases_deploys(caller, req).await,
                "issues_list" => self.issues_list(caller, req).await,
                "replays_list" => self.replays_list(caller, req).await,
                "profiles_list" => self.profiles_list(caller, req).await,
                "incidents_markdown" => self.incidents_markdown(caller, req).await,
                "issues_markdown" => self.issues_markdown(caller, req).await,
                "events_webhooks" => self.events_webhooks(ctx, caller, req).await,
                "gitlab_issues" => self.gitlab_issues(ctx, caller, req).await,
                "gitlab_settings" => self.gitlab_settings(ctx, caller, req).await,
                "cutover" => self.cutover(ctx, caller, req).await,
                _ => Err(HttpFault::from(Cause::Unsupported)),
            }
        })
    }
}
